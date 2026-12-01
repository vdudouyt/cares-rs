//! Channel lifecycle/config shims, the per-channel recursive lock, and the
//! reactor turn shared by `ares_process*` and the optional event thread
//! (`event_thread.rs`).

use super::*;
use crate::core::async_client::{normalize_port, AsyncClient, ServerSpec};
use crate::core::fds::{clamp_timeout, getsock_mask, TimeoutChoice};
use crate::async_runtime::Runtime;
use crate::ffi::ares_options::{ares_sock_state_cb, ARES_OPT_SORTLIST};
use crate::ffi::ares_socket::SocketConfig;
use crate::ffi::event_thread::{self, EventThread};
use std::cell::{Cell, RefCell};
use crate::mem::Vec;
use std::sync::{Condvar, Mutex};

/// Copying a registered callback needs no allocation and holds no channel borrow.
#[derive(Clone, Copy)]
pub(crate) struct ServerStateHook { callback: AresServerStateCallback, arg: *mut c_void }

impl ServerStateHook {
    pub(crate) fn call(self, server: std::net::SocketAddr, ok: bool, tcp: bool) {
        let mut buf = [0u8; 80];
        if std::io::Write::write_fmt(&mut &mut buf[..79], format_args!("{server}")).is_err() { return; }
        let flags = if tcp { ARES_SERV_STATE_TCP } else { ARES_SERV_STATE_UDP };
        // SAFETY: the application registered callback/arg; buf outlives this call.
        unsafe { (self.callback)(buf.as_ptr().cast(), c_int::from(ok), flags, self.arg) };
    }
}

/// The C-visible channel: core state plus the channel-level C callbacks.
///
/// Every field is interior-mutable because a C callback may re-enter the
/// channel while an outer API call is still on the stack. Methods borrow a
/// cell only for the operation itself and never across a callback; re-entrant
/// calls therefore get shared `&ChannelData` access and their own short
/// borrows instead of a second `&mut`.
pub struct ChannelData {
    pub(crate) state: RefCell<AsyncClient>,
    /// Concrete handle to the same factory held as `Rc<dyn SocketFactory>` in
    /// `state`; rebuilt copy-on-write. Deep-cloned by ares_dup (`Rc` isn't atomic).
    pub(crate) socket_factory: RefCell<crate::mem::Rc<CSocketFactory>>,
    pub(crate) server_state_callback: Cell<ares_server_state_callback>,
    pub(crate) server_state_callback_arg: Cell<*mut libc::c_void>,
    pub(crate) pending_write_cb: Cell<ares_pending_write_cb>,
    pub(crate) pending_write_arg: Cell<*mut libc::c_void>,
    pub(crate) sock_state_cb: Cell<ares_sock_state_cb>,
    pub(crate) sock_state_cb_data: Cell<*mut libc::c_void>,
    rt: Runtime<libc::c_int>,
    /// `ARES_OPT_EVENT_THREAD` was requested (carried over by `ares_dup`).
    pub(crate) event_mode: Cell<bool>,
    /// The `ares_evsys_t` requested with the event thread (carried over by `ares_dup`).
    pub(crate) evsys: Cell<libc::c_int>,
    /// The running event thread, when `event_mode` is set.
    pub(crate) event: RefCell<Option<EventThread>>,
    /// Per-channel recursive lock; user callbacks fire while it is held.
    pub(crate) lock: ReentrantMutex,
}

// SAFETY: the C handle is never shared without the per-channel ReentrantMutex.
// `channel_access` takes it, and the event thread only forms `&ChannelData`
// while holding it; all fields are therefore accessed serially even though
// `Cell`, `RefCell` and `Rc` are `!Sync`. This type is not exposed as a safe
// Rust API — only as the opaque C channel pointer.
unsafe impl Sync for ChannelData {}

impl ChannelData {
    pub(crate) fn new(state: AsyncClient, socket_factory: crate::mem::Rc<CSocketFactory>, rt: Runtime<c_int>) -> Self {
        ChannelData {
            state: RefCell::new(state),
            socket_factory: RefCell::new(socket_factory),
            server_state_callback: Cell::new(None),
            server_state_callback_arg: Cell::new(std::ptr::null_mut()),
            pending_write_cb: Cell::new(None),
            pending_write_arg: Cell::new(std::ptr::null_mut()),
            sock_state_cb: Cell::new(None),
            sock_state_cb_data: Cell::new(std::ptr::null_mut()),
            rt,
            event_mode: Cell::new(false),
            evsys: Cell::new(crate::ffi::ARES_EVSYS_DEFAULT),
            event: RefCell::new(None),
            lock: ReentrantMutex::new(),
        }
    }

    /// ares_dup: deep-clone the factory rather than sharing its `Rc` (duplicated
    /// event channels each have their own thread; `Rc` refcounts aren't atomic).
    pub(crate) fn dup_from(&self) -> Result<Self, crate::core::AresError> {
        let socket_factory = crate::mem::rc((**self.socket_factory.borrow()).try_clone()?)?;
        let rt = Runtime::try_new()?;
        let mut state = self.state.borrow().duplicate(rt.handle())?;
        state.set_socket_factory(crate::mem::rc_factory_rc(socket_factory.clone()));
        let dup = ChannelData {
            state: RefCell::new(state),
            socket_factory: RefCell::new(socket_factory),
            server_state_callback: Cell::new(self.server_state_callback.get()),
            server_state_callback_arg: Cell::new(self.server_state_callback_arg.get()),
            pending_write_cb: Cell::new(self.pending_write_cb.get()),
            pending_write_arg: Cell::new(self.pending_write_arg.get()),
            sock_state_cb: Cell::new(self.sock_state_cb.get()),
            sock_state_cb_data: Cell::new(self.sock_state_cb_data.get()),
            rt,
            event_mode: Cell::new(self.event_mode.get()),
            evsys: Cell::new(self.evsys.get()),
            event: RefCell::new(None),
            lock: ReentrantMutex::new(),
        };
        // The duplicate has fresh core state: rebuild its hook (not an `Rc`
        // clone — a duplicated event channel runs on its own thread).
        dup.install_server_state_hook();
        Ok(dup)
    }

    /// Wake the event thread; a full pipe means it is already awake.
    pub(crate) fn wake(&self) {
        if let Some(thread) = self.event.borrow().as_ref() {
            thread.wake();
        }
    }

    /// Push socket settings into a rebuilt factory after option setters.
    pub(crate) fn refresh_socket_config(&self) -> Result<(), crate::core::AresError> {
        let socket = {
            let state = self.state.borrow();
            SocketConfig {
                send_buf: state.socket_send_buffer_size,
                recv_buf: state.socket_receive_buffer_size,
                local_ip4: state.local_ip4,
                local_ip6: state.local_ip6,
                local_dev: state.local_dev.clone_in(crate::mem::allocator())?,
                sock_state_cb: self.sock_state_cb.get(),
                sock_state_cb_data: self.sock_state_cb_data.get(),
                pending_write_cb: self.pending_write_cb.get(),
                pending_write_arg: self.pending_write_arg.get(),
            }
        };
        let factory = self.socket_factory.borrow().with_config(socket)?;
        self.apply_socket_factory(factory);
        Ok(())
    }

    /// Fresh channel before the no-nameserver fallback; options are applied
    /// first so ARES_FLAG_NO_DFLT_SVR and explicit servers win.
    pub(crate) fn new_unfinalized(resolvconf: Option<&str>) -> Result<Self, crate::core::AresError> {
        let factory = crate::mem::rc(CSocketFactory::default())?;
        let rt = Runtime::try_new()?;
        let state = AsyncClient::from_sysconfig_path(
            crate::mem::rc_factory_rc(factory.clone()),
            resolvconf,
            rt.handle(),
        )?;
        Ok(ChannelData::new(state, factory, rt))
    }

    pub(crate) fn new_default() -> Result<Self, crate::core::AresError> {
        let channel = ChannelData::new_unfinalized(None)?;
        channel.state.borrow_mut().apply_defaults()?;
        Ok(channel)
    }

    /// Install a rebuilt factory, keeping the concrete handle and core `Rc` in sync.
    pub(crate) fn apply_socket_factory(&self, factory: crate::mem::Rc<CSocketFactory>) {
        self.state
            .borrow_mut()
            .set_socket_factory(crate::mem::rc_factory_rc(factory.clone()));
        *self.socket_factory.borrow_mut() = factory;
    }

    /// Drop conns evicted by a server-list change after the state borrow ends.
    /// Closing a conn fires the socket-state callback, which may re-enter.
    fn settle_server_change(&self) {
        let drops = self.state.borrow().take_pending_drops();
        drop(drops);
    }

    /// Spawn a task and drive it once; `on` may fire inline on this first poll.
    pub(crate) fn spawn<T: 'static>(
        &self,
        fut: impl std::future::Future<Output = T> + 'static,
        on: impl FnOnce(Result<T, c_int>) + 'static,
    ) {
        if let Err((crate::async_runtime::SpawnError::NoMemory, on)) = self.rt.try_spawn(fut, on) {
            on(Err(ARES_ENOMEM));
        }
        self.rt.run_ready();
        // New fds/timers may have been published: wake now rather than waiting
        // for the idle poll to expire.
        self.wake();
    }

    fn drive_fd_futures(
        &self,
        read_fds: &mut libc::fd_set,
        write_fds: &mut libc::fd_set,
        skip_timeouts: bool,
    ) {
        let rf: &libc::fd_set = &*read_fds;
        let wf: &libc::fd_set = &*write_fds;
        self.turn(skip_timeouts, |fd, writable| {
            // An out-of-range fd must not reach FD_ISSET: it would read out
            // of bounds of the caller's fixed fd_set.
            if !crate::core::fds::fdset_index_valid(fd) {
                return false;
            }
            let set = if writable { wf } else { rf };
            unsafe { libc::FD_ISSET(fd, set as *const libc::fd_set as *mut libc::fd_set) }
        });
    }

    /// One `ares_process*` turn: hand the caller's readiness to the reactor
    /// (waking io waiters and, unless skipped, due timers), then run every woken task.
    fn turn(&self, skip_timeouts: bool, ready: impl Fn(i32, bool) -> bool) {
        self.rt.process((!skip_timeouts).then(Instant::now), ready);
    }

    pub(crate) fn abort_all(&self, status: c_int) {
        if status == ARES_EDESTRUCTION {
            self.rt.shutdown(|| status);
        } else {
            self.rt.cancel_all(|| status);
        }
        // Conns are dropped after each pool borrow ends: closing one fires the
        // socket-state callback, which may re-enter (e.g. ares_cancel → here).
        let shared = self.state.borrow().shared.clone();
        let tcp = shared.tcp_pool.borrow_mut().take_all();
        drop(tcp);
        let udp = shared.udp_pool.borrow_mut().take_all();
        drop(udp);
        let drops = self.state.borrow().take_pending_drops();
        drop(drops);
    }

    pub(crate) fn all_poll_fds(&self) -> Result<Vec<(i32, bool)>, crate::mem::NoMemory> {
        crate::mem::collect_vec(self.rt.interests()?).map_err(|_| crate::mem::NoMemory)
    }

    /// Called as the event thread starts: turn on the reactor's change log (the
    /// thread's source of interest updates) and return the requested `evsys`.
    pub(crate) fn begin_event_mode(&self) -> Result<libc::c_int, crate::mem::NoMemory> {
        self.rt.enable_change_tracking()?;
        Ok(self.evsys.get())
    }

    /// Interest changes since the last call — O(changes), unlike `all_poll_fds`.
    pub(crate) fn take_interest_changes(
        &self,
    ) -> Result<crate::async_runtime::InterestChanges, crate::mem::NoMemory> {
        self.rt.take_interest_changes()
    }

    /// DNS queries still in flight: every reserved transaction id corresponds to
    /// one active query, including the A and AAAA siblings of an AF_UNSPEC
    /// lookup. The borrows are released before returning (no callback runs here).
    pub(crate) fn active_queries(&self) -> usize {
        let shared = self.state.borrow().shared.clone();
        let count = shared.qids.borrow().len();
        drop(shared);
        count
    }

    pub(crate) fn next_timeout_ms(&self) -> Option<u128> {
        self.rt.timeout(Instant::now()).map(|delay| delay.as_millis())
    }

    pub(crate) fn process_channel(
        &self,
        read_fds: &mut libc::fd_set,
        write_fds: &mut libc::fd_set,
        skip_timeouts: bool,
    ) {
        self.drive_fd_futures(read_fds, write_fds, skip_timeouts);
    }

    /// Drive explicit fd/event pairs without an `fd_set` (upstream
    /// `ares_process_fds` semantics): `FD_SET` would index out of bounds past
    /// `FD_SETSIZE` on a high custom-socket fd and abort the process.
    pub(crate) fn process_events(
        &self,
        events: &[crate::ffi::ares_socket::ares_fd_events_t],
        skip_timeouts: bool,
    ) {
        use crate::ffi::ares_socket::{ARES_FD_EVENT_READ, ARES_FD_EVENT_WRITE};
        self.turn(skip_timeouts, |fd, writable| {
            let bit = if writable { ARES_FD_EVENT_WRITE } else { ARES_FD_EVENT_READ };
            events.iter().any(|ev| ev.fd == fd && ev.events & bit != 0)
        });
    }

    /// The event thread's turn: the backend already says *which* fds are ready,
    /// so each finds its waiters through the reactor's fd index (O(ready fds)).
    pub(crate) fn process_fd_events(&self, events: &[crate::ffi::ares_socket::ares_fd_events_t]) {
        use crate::ffi::ares_socket::{ARES_FD_EVENT_READ, ARES_FD_EVENT_WRITE};
        let ready = events.iter().map(|ev| (ev.fd, ev.events & ARES_FD_EVENT_READ != 0, ev.events & ARES_FD_EVENT_WRITE != 0));
        self.rt.process_events(Instant::now(), ready);
    }

    /// Fire the server-state callback if installed; a stale index is skipped.
    /// ares_set_server_state_callback: store the C callback and hand it to core.
    fn set_server_state_callback(&self, callback: ares_server_state_callback, arg: *mut libc::c_void) {
        self.server_state_callback.set(callback);
        self.server_state_callback_arg.set(arg);
        self.install_server_state_hook();
    }

    /// Give core the C server-state callback as a closure. Core calls it
    /// synchronously from inside a task's poll whenever a query to a server
    /// succeeds or fails; the callback may re-enter the channel.
    fn install_server_state_hook(&self) {
        let arg = self.server_state_callback_arg.get();
        let hook = self.server_state_callback.get().map(|callback| ServerStateHook { callback, arg });
        *self.state.borrow().shared.server_state_hook.borrow_mut() = hook;
    }
}

/// Per-channel recursive lock: completion callbacks fire while it is held, so the
/// same thread must be able to re-enter a channel API.
pub(crate) struct ReentrantMutex {
    state: Mutex<LockState>,
    available: Condvar,
}

struct LockState {
    /// Non-allocating platform thread identity (see `thread_token`).
    owner: Option<usize>,
    depth: usize,
}

fn thread_token() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: pthread_self has no preconditions and cannot fail.
        unsafe { libc::pthread_self() as usize }
    }
    #[cfg(not(unix))]
    {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (unsafe { libc::pthread_self() } as usize).hash(&mut hasher);
        hasher.finish() as usize
    }
}

impl ReentrantMutex {
    fn new() -> Self {
        ReentrantMutex {
            state: Mutex::new(LockState { owner: None, depth: 0 }),
            available: Condvar::new(),
        }
    }

    pub(crate) fn lock(&self) -> ReentrantGuard<'_> {
        let me = thread_token();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match state.owner {
                None => {
                    state.owner = Some(me);
                    state.depth = 1;
                    break;
                }
                Some(owner) if owner == me => {
                    state.depth += 1;
                    break;
                }
                Some(_) => {
                    state = self.available.wait(state).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
        drop(state);
        ReentrantGuard { lock: self }
    }
}

pub(crate) struct ReentrantGuard<'a> {
    lock: &'a ReentrantMutex,
}

impl Drop for ReentrantGuard<'_> {
    fn drop(&mut self) {
        let me = thread_token();
        let mut state = self.lock.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.owner != Some(me) {
            return;
        }
        if state.depth > 1 {
            state.depth -= 1;
            return;
        }
        state.depth = 0;
        state.owner = None;
        drop(state);
        self.lock.available.notify_one();
    }
}

/// Lock a channel and return the guard plus a shared view; `None` for NULL.
/// The channel must remain alive for the returned view and lock guard.
/// Re-entrant calls get another shared view; all mutation goes through the
/// channel's interior mutability, so no second `&mut ChannelData` is minted.
///
/// # Safety
/// `channel` must be NULL or a live channel handle.
pub(crate) unsafe fn channel_access<'a>(channel: *const ChannelData) -> Option<(ReentrantGuard<'a>, &'a ChannelData)> {
    if channel.is_null() { return None; }
    // SAFETY: caller guarantees a live channel for the duration of this access.
    let data = unsafe { &*channel };
    Some((data.lock.lock(), data))
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_init(out_channel: *mut Channel) -> c_int {
    if out_channel.is_null() { return ARES_ENODATA; }
    unsafe { *out_channel = std::ptr::null_mut() };
    match ChannelData::new_default().and_then(|data| Ok(crate::mem::new_raw(data)?)) {
        Ok(channel) => { unsafe { *out_channel = channel }; ARES_SUCCESS }
        Err(e) => e.code(),
    }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_dup(dest: *mut Channel, source: *const ChannelData) -> c_int {
    dup_impl(dest, source)
}

fn dup_impl(dest: *mut Channel, source: *const ChannelData) -> c_int {
    if dest.is_null() || source.is_null() { return ARES_ENOTINITIALIZED; }
    unsafe { *dest = std::ptr::null_mut() };
    let Some((guard, source)) = (unsafe { channel_access(source) }) else { return ARES_ENOTINITIALIZED; };
    let channeldata = source.dup_from();
    drop(guard);
    let channel = match channeldata.and_then(|data| Ok(crate::mem::new_raw(data)?)) {
        Ok(channel) => channel,
        Err(e) => return e.code(),
    };
    let event_mode = unsafe { (*channel).event_mode.get() };
    if event_mode && !event_thread::start(channel) {
        unsafe { crate::mem::drop_box(channel) };
        return ARES_ENOMEM;
    }
    unsafe { *dest = channel };
    ARES_SUCCESS
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_cancel(channel: Channel) {
    cancel_impl(channel)
}

fn cancel_impl(channel: *mut ChannelData) {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    channeldata.abort_all(ARES_ECANCELLED);
    channeldata.wake();
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_destroy(channel: Channel) {
    destroy_impl(channel)
}

/// Stop and join the event thread without holding the lock across the join,
/// abort every query, then free the channel.
fn destroy_impl(channel: *mut ChannelData) {
    if channel.is_null() { return; }
    let Some((guard, data)) = (unsafe { channel_access(channel) }) else { return; };
    let thread = data.event.borrow_mut().take();
    drop(guard);
    if let Some(thread) = thread {
        event_thread::stop(thread);
    }
    let Some((guard, data)) = (unsafe { channel_access(channel) }) else { return; };
    data.abort_all(ARES_EDESTRUCTION);
    // Release the recursive lock before freeing the channel (and the lock).
    drop(guard);
    unsafe { crate::mem::drop_box(channel) };
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_fds(channel: *const ChannelData, read_fds: &mut libc::fd_set, write_fds: &mut libc::fd_set) -> libc::c_int {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return 0; };
    // The caller owns initialization (FD_ZERO); descriptors already set in the
    // caller's sets must remain set (ares_fds.3).
    let Ok(fds) = channeldata.all_poll_fds() else { return 0 };
    let mut max: i32 = 0;
    for (fd, wants_write) in &fds {
        // FD_SET indexes the fixed FD_SETSIZE-bit fd_set without bounds
        // checks: a descriptor at or above FD_SETSIZE (raised RLIMIT_NOFILE,
        // a custom socket table) would write out of bounds of the caller's
        // set. Skip it — select() cannot watch it anyway; ares_process_fds
        // has no such limit.
        if !crate::core::fds::fdset_index_valid(*fd) {
            continue;
        }
        max = max.max(fd.saturating_add(1));
        unsafe { if *wants_write { libc::FD_SET(*fd, write_fds) } else { libc::FD_SET(*fd, read_fds) } };
    }
    // nfds covers only the descriptors actually set (an out-of-range fd would
    // make select() itself reject the whole set).
    max
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_timeout(channel: Channel, maxtv: *mut libc::timeval, tv: *mut libc::timeval) -> *mut libc::timeval {
    if tv.is_null() || channel.is_null() { return std::ptr::null_mut(); }
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return std::ptr::null_mut(); };
    let maxtv_ms = (!maxtv.is_null())
        .then(|| unsafe { (*maxtv).tv_sec as u128 * 1000 + (*maxtv).tv_usec as u128 / 1000 });
    match clamp_timeout(channeldata.next_timeout_ms(), maxtv_ms) {
        TimeoutChoice::NoTasks => {
            if maxtv.is_null() { return std::ptr::null_mut(); }
            maxtv
        }
        TimeoutChoice::Wait { ms, use_max } => {
            unsafe {
                (*tv).tv_sec = (ms / 1000) as i64;
                (*tv).tv_usec = 1000 * (ms % 1000) as i64;
            };
            if use_max { maxtv } else { tv }
        }
    }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_servers(channel: Channel, head: *const ares_addr_node) -> c_int {
    let mut head = head;
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_ENODATA; };
    let mut servers = Vec::new_in(crate::mem::allocator());
    while !head.is_null() {
        let node = unsafe { &(*head) };
        match node.family {
            libc::AF_INET => {
                let oct4 = unsafe { node.addr.addr4 }.s_addr.to_ne_bytes();
                if servers.push(ServerSpec { ip: IpAddr::from(oct4), udp_port: None, tcp_port: None, scope_id: 0 }).is_err() { return ARES_ENOMEM; }
            }
            libc::AF_INET6 => {
                let oct16 = unsafe { node.addr.addr6._S6_un._S6_u8 };
                if servers.push(ServerSpec { ip: IpAddr::from(oct16), udp_port: None, tcp_port: None, scope_id: 0 }).is_err() { return ARES_ENOMEM; }
            }
            _ => {}
        }
        head = unsafe { (*head).next as *const ares_addr_node };
    }
    let status = channeldata.state.borrow_mut().set_servers(servers);
    channeldata.settle_server_change();
    channeldata.wake();
    status.map_or_else(|e| e.code(), |_| ARES_SUCCESS)
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_servers_ports(channel: Channel, head: *const AresAddrPortNode) -> c_int {
    let mut head = head;
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_ENODATA; };
    let mut servers = Vec::new_in(crate::mem::allocator());
    while !head.is_null() {
        let node = unsafe { &*head };
        let udp_port = normalize_port(node.udp_port as u16);
        let tcp_port = normalize_port(node.tcp_port as u16);
        match node.family {
            libc::AF_INET => {
                let octets = unsafe { node.addr.addr4.s_addr.to_ne_bytes() };
                if servers.push(ServerSpec { ip: IpAddr::from(octets), udp_port, tcp_port, scope_id: 0 }).is_err() { return ARES_ENOMEM; }
            }
            libc::AF_INET6 => {
                let octets = unsafe { node.addr.addr6._S6_un._S6_u8 };
                if servers.push(ServerSpec { ip: IpAddr::from(octets), udp_port, tcp_port, scope_id: 0 }).is_err() { return ARES_ENOMEM; }
            }
            _ => {}
        }
        head = node.next as *const AresAddrPortNode;
    }
    let status = channeldata.state.borrow_mut().set_servers(servers);
    channeldata.settle_server_change();
    channeldata.wake();
    status.map_or_else(|e| e.code(), |_| ARES_SUCCESS)
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_get_servers_ports(channel: *const ChannelData, out: *mut *mut AresAddrPortNode) -> c_int {
    if out.is_null() { return ARES_ENODATA; }
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_ENODATA; };
    unsafe { ares_fn_wrapper(out, || get_servers_ports_ptr(channeldata)) }
}

fn get_servers_ports_ptr(channeldata: &ChannelData) -> Result<*mut AresAddrPortNode, c_int> {
    let mut data = clinkedlist::ReplyList::new();
    for (ip, udp_port, tcp_port, _scope) in channeldata.state.borrow().server_list() {
        let (family, addr) = match ip {
            IpAddr::V4(v4) => {
                let s_addr = u32::from_ne_bytes(v4.octets());
                (libc::AF_INET, AresAddrUnion { addr4: libc::in_addr { s_addr } })
            }
            IpAddr::V6(v6) => {
                (libc::AF_INET6, AresAddrUnion { addr6: ares_in6_addr::from_octets(v6.octets()) })
            }
        };
        data.push(AresAddrPortNode {
            next: std::ptr::null_mut(),
            family,
            addr,
            udp_port: udp_port as c_int,
            tcp_port: tcp_port as c_int,
        })?;
    }
    Ok(data.into_raw())
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_servers_ports_csv(channel: Channel, servers: *const c_char) -> c_int {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_ENODATA; };
    let status = unsafe { set_servers_ports_csv_impl(channeldata, servers) };
    channeldata.settle_server_change();
    channeldata.wake();
    status
}

/// Unlocked body of `ares_set_servers[_ports]_csv` (both public wrappers lock).
unsafe fn set_servers_ports_csv_impl(channeldata: &ChannelData, servers: *const c_char) -> c_int {
    if servers.is_null() {
        return set_servers_csv_none(channeldata);
    }
    let Some(s) = (unsafe { cstr_opt(servers) }) else { return ARES_EBADSTR };
    set_servers_csv_str(channeldata, s)
}

fn set_servers_csv_none(channeldata: &ChannelData) -> c_int {
    channeldata.state.borrow_mut().clear_servers().map_or_else(|e| e.code(), |_| ARES_SUCCESS)
}

fn set_servers_csv_str(channeldata: &ChannelData, s: &str) -> c_int {
    if s.is_empty() {
        return set_servers_csv_none(channeldata);
    }
    let mut cursor = Cursor::new(s);
    let parsed = match servers_csv::parse_from_reader_scoped(&mut cursor) {
        Ok(parsed) => parsed,
        Err(e) => return e.code(),
    };
    // Resolve `%<iface>` through the channel's current socket factory. An
    // entry whose interface cannot be resolved (unknown name, or a custom
    // table without an if-name adapter) is skipped, keeping the rest of the
    // list, matching c-ares.
    let mut specs = match Vec::with_capacity_in(parsed.len(), crate::mem::allocator()) {
        Ok(specs) => specs,
        Err(_) => return ARES_ENOMEM,
    };
    // Clone the handle: the adapter callback may re-enter and replace the
    // factory, so no RefCell borrow may span it.
    let factory = match channeldata.socket_factory.borrow().try_clone() {
        Ok(factory) => factory,
        Err(_) => return ARES_ENOMEM,
    };
    for entry in parsed.into_iter() {
        let scope_id = match entry.iface.as_deref() {
            Some(iface) => match factory.if_nametoindex(iface) {
                Ok(Some(index)) => index,
                Ok(None) => continue,
                Err(e) => return e.code(),
            },
            None => 0,
        };
        if specs.push(ServerSpec {
            ip: entry.ip,
            udp_port: entry.port,
            tcp_port: entry.port,
            scope_id,
        }).is_err() {
            return ARES_ENOMEM;
        }
    }
    channeldata.state.borrow_mut().install_csv_servers(specs).map_or_else(|e| e.code(), |_| ARES_SUCCESS)
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_servers_csv(channel: Channel, servers: *const c_char) -> c_int {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_ENODATA; };
    let status = unsafe { set_servers_ports_csv_impl(channeldata, servers) };
    channeldata.settle_server_change();
    channeldata.wake();
    status
}

/// # Safety
/// `channel` must be a valid channel and `socks` must point to at least `numsocks` writable slots.
#[no_mangle]
pub unsafe extern "C" fn ares_getsock(channel: *const ChannelData, socks: *mut ares_socket_t, numsocks: c_int) -> c_int {
    if numsocks <= 0 || channel.is_null() { return 0; }
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return 0; };
    let n = min(ARES_GETSOCK_MAXNUM, numsocks as usize);

    let Ok(fds) = channeldata.all_poll_fds() else { return 0 };
    for i in 0..n {
        let fd = fds.get(i).map(|(fd, _)| *fd).unwrap_or(ARES_SOCKET_BAD);
        unsafe { std::ptr::write(socks.add(i), fd) };
    }
    getsock_mask(&fds, n)
}

/// # Safety
/// `channel` must be NULL or a live channel handle.
#[no_mangle]
pub unsafe extern "C" fn ares_set_local_ip4(channel: Channel, local_ip: u32) {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    set_local_ip4_state(channeldata, local_ip);
}

/// # Safety
/// `channel` must be NULL or a live channel handle; `local_ip6` must be NULL
/// or point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn ares_set_local_ip6(channel: Channel, local_ip6: *const u8) {
    if local_ip6.is_null() || channel.is_null() { return; }
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    set_local_ip6_state(channeldata, unsafe { std::slice::from_raw_parts(local_ip6, 16) });
}

/// # Safety
/// `channel` must be NULL or a live channel handle; `local_dev_name` must be
/// NULL or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn ares_set_local_dev(channel: Channel, local_dev_name: *const c_char) {
    if local_dev_name.is_null() || channel.is_null() { return; }
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    if let Some(name) = unsafe { cstr_opt(local_dev_name) } {
        set_local_dev_state(channeldata, name);
    }
}

fn set_local_ip4_state(channeldata: &ChannelData, local_ip: u32) {
    let old = std::mem::replace(&mut channeldata.state.borrow_mut().local_ip4, local_ip);
    if channeldata.refresh_socket_config().is_err() { channeldata.state.borrow_mut().local_ip4 = old; }
}

fn set_local_ip6_state(channeldata: &ChannelData, bytes: &[u8]) {
    let old = channeldata.state.borrow().local_ip6;
    channeldata.state.borrow_mut().local_ip6.copy_from_slice(bytes);
    if channeldata.refresh_socket_config().is_err() { channeldata.state.borrow_mut().local_ip6 = old; }
}

fn set_local_dev_state(channeldata: &ChannelData, name: &str) {
    // Upstream's local_dev_name buffer is 32 bytes including the NUL.
    let Ok(dev) = crate::mem::collect_string(name.chars().take(31)) else { return };
    let old = std::mem::replace(&mut channeldata.state.borrow_mut().local_dev, dev);
    if channeldata.refresh_socket_config().is_err() { channeldata.state.borrow_mut().local_dev = old; }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_socket_callback(channel: Channel, callback: ares_sock_create_callback, arg: *mut c_void) {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    let factory = channeldata.socket_factory.borrow().with_create_cb(callback, arg);
    if let Ok(factory) = factory { channeldata.apply_socket_factory(factory); }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_get_servers(channel: *const ChannelData, out: *mut *mut ares_addr_node) -> c_int {
    if out.is_null() { return ARES_ENODATA; }
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_ENODATA; };
    unsafe { ares_fn_wrapper(out, || get_servers_ptr(channeldata)) }
}

/// Build the ares_addr_node chain for ares_get_servers (wrapped in `AresData` so
/// the caller can free it with ares_free_data, the c-ares contract).
fn get_servers_ptr(channeldata: &ChannelData) -> Result<*mut ares_addr_node, c_int> {
    let mut data = clinkedlist::ReplyList::new();
    for (ip, _, _, _scope) in channeldata.state.borrow().server_list() {
        let (family, addr) = match ip {
            IpAddr::V4(v4) => {
                let s_addr = u32::from_ne_bytes(v4.octets());
                (libc::AF_INET, AresAddrUnion { addr4: libc::in_addr { s_addr } })
            }
            IpAddr::V6(v6) => (libc::AF_INET6, AresAddrUnion { addr6: ares_in6_addr::from_octets(v6.octets()) }),
        };
        data.push(ares_addr_node { next: std::ptr::null_mut(), family, addr })?;
    }
    Ok(data.into_raw())
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_get_servers_csv(channel: *const ChannelData) -> *mut c_char {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return std::ptr::null_mut(); };
    let Some(csv) = servers_csv(channeldata) else { return std::ptr::null_mut(); };
    // CSV of IP/port strings never contains a NUL; null return on OOM is the sentinel.
    unsafe { malloc_cstr(csv.as_bytes()) }
}

/// Render the server list. This backs a pointer-returning C API, so allocation
/// failure is reported as NULL; callers that need a status use a different path.
fn servers_csv(channeldata: &ChannelData) -> Option<crate::mem::String> {
    use std::fmt::Write;
    // Snapshot the list and clone the factory handle before either the state or
    // factory RefCell could be borrowed across a re-entrant adapter callback.
    let servers: Vec<_> = crate::mem::collect_vec(channeldata.state.borrow().server_list()).ok()?;
    let factory = channeldata.socket_factory.borrow().try_clone().ok()?;
    let mut csv = crate::mem::String::new_in(crate::mem::allocator());
    for (i, (ip, udp_port, _tcp_port, scope)) in servers.into_iter().enumerate() {
        if i != 0 { csv.push_str(",").ok()?; }
        match ip {
            IpAddr::V6(_) if scope != 0 => {
                let mut buf = [0; 64];
                match factory.if_indextoname(scope, &mut buf) {
                    Some(name) => {
                        write!(csv, "[{ip}%").ok()?;
                        let lossy = crate::mem::string_from_utf8_lossy(name.to_bytes()).ok()?;
                        csv.push_str(&lossy).ok()?;
                        write!(csv, "]:{udp_port}").ok()?;
                    }
                    None => write!(csv, "[{ip}%{scope}]:{udp_port}").ok()?,
                }
            }
            IpAddr::V6(_) => write!(csv, "[{ip}]:{udp_port}").ok()?,
            _ => write!(csv, "{ip}:{udp_port}").ok()?,
        }
    }
    Some(csv)
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_sortlist(channel: Channel, sortstr: *const c_char) -> c_int {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_ENODATA; };
    let mut state = channeldata.state.borrow_mut();
    if sortstr.is_null() {
        state.sortlist = Vec::new_in(crate::mem::allocator());
        // An explicit clear is still an explicit sortlist option: reinit must not
        // repopulate it from resolv.conf, and save_options reports it.
        state.optmask |= ARES_OPT_SORTLIST;
        return ARES_SUCCESS;
    }
    let Some(s) = (unsafe { cstr_opt(sortstr) }) else { return ARES_EBADSTR };
    match parse_sortlist(s) {
        Ok(entries) => {
            state.sortlist = entries;
            state.optmask |= ARES_OPT_SORTLIST;
            ARES_SUCCESS
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_reinit(channel: Channel) -> c_int {
    if channel.is_null() {
        return ARES_EFORMERR;
    }
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return ARES_EFORMERR; };
    let status = reinit_channel(channeldata);
    channeldata.settle_server_change();
    channeldata.wake();
    status
}

fn reinit_channel(channeldata: &ChannelData) -> c_int {
    match channeldata.state.borrow_mut().reinit() {
        Ok(()) => ARES_SUCCESS,
        Err(e) => e.code(),
    }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_socket_configure_callback(channel: Channel, callback: ares_sock_config_callback, arg: *mut c_void) {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    // The event thread owns socket setup; the configure callback cannot be used.
    if channeldata.event_mode.get() { return; }
    let factory = channeldata.socket_factory.borrow().with_config_cb(callback, arg);
    if let Ok(factory) = factory { channeldata.apply_socket_factory(factory); }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_server_state_callback(channel: Channel, callback: ares_server_state_callback, arg: *mut c_void) {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    channeldata.set_server_state_callback(callback, arg);
}

/// In-flight DNS queries. Every reserved transaction id is one query, so an
/// AF_UNSPEC `ares_getaddrinfo` racing A and AAAA reports two (upstream counts
/// per-family query objects).
///
/// # Safety
/// `channel` must be null or a valid channel handle returned by
/// `ares_init`/`ares_init_options` and not yet destroyed.
#[no_mangle]
pub unsafe extern "C" fn ares_queue_active_queries(channel: *const ChannelData) -> libc::size_t {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return 0; };
    channeldata.active_queries()
}

/// Store the pending-write callback and push it into the socket factory so
/// sockets created later fire it before queueing TCP bytes. `ares_process_pending_write`
/// stays a no-op because writes are completed inline in this architecture.
#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_set_pending_write_cb(
    channel: Channel,
    callback: ares_pending_write_cb,
    arg: *mut c_void,
) {
    let Some((_guard, channeldata)) = (unsafe { channel_access(channel) }) else { return; };
    // The event thread injects its own write completions; this hook is unused.
    if channeldata.event_mode.get() { return; }
    let old_cb = channeldata.pending_write_cb.replace(callback);
    let old_arg = channeldata.pending_write_arg.replace(arg);
    if channeldata.refresh_socket_config().is_err() {
        channeldata.pending_write_cb.set(old_cb);
        channeldata.pending_write_arg.set(old_arg);
    }
}

/// Everything is written inline, so there is nothing to drain; accepting NULL
/// matches the upstream contract.
#[no_mangle]
pub extern "C" fn ares_process_pending_write(channel: Channel) {
    if channel.is_null() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::future::poll_fn;
    use std::task::Poll;

    /// A server-state/completion callback may start queries while the task that
    /// fired it is still being polled. This used to reallocate the executor's
    /// slot table under `poll(&mut self)` (a stale pointer in release, an
    /// aliasing violation for Miri). The test needs no sockets, so Miri can run
    /// it directly and Tree Borrows can see any re-entrant `&mut ChannelData`.
    #[test]
    fn reentrant_spawn_from_poll_is_aliasing_clean() {
        let channel = crate::mem::new_raw(ChannelData::new_default().unwrap()).unwrap();
        // SAFETY: `channel` is a live Box for the whole test; the guards are
        // dropped before it is.
        let (guard, outer) = unsafe { channel_access(channel) }.expect("live channel");
        let spawned = Cell::new(false);
        let fut = poll_fn(move |_| {
            if !spawned.replace(true) {
                // Re-enter the channel from inside the poll. Before the fix this
                // minted a second `&mut ChannelData` and grew the slot table
                // while the outer poll still used a pointer into it.
                let (inner_guard, inner) =
                    unsafe { channel_access(channel) }.expect("live channel");
                for _ in 0..64 {
                    inner.spawn(std::future::pending::<()>(), |_| {});
                }
                drop(inner_guard);
            }
            Poll::Ready(())
        });
        outer.spawn(fut, |_| {});
        drop(guard);
        // SAFETY: the last guard is gone and nothing else references the Box.
        unsafe { crate::mem::drop_box(channel) };
    }
}
