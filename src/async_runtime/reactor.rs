//! Per-channel reactor, shaped after async-io's `Reactor`: fd `Source`s with
//! per-direction waker slabs and event ticks, plus a timer map. Where async-io
//! blocks in `polling::Poller::wait`, the host calls [`Reactor::set_ready_fds_with`] with
//! the readiness the caller handed to `ares_process*`, and reads interest back
//! through [`Reactor::interests`] / [`Reactor::next_deadline`]. One reactor per
//! channel (no global), owned by [`Runtime`](super::Runtime).

use std::cell::{Cell, Ref, RefCell};
use crate::mem::{ByteBuf, HashMap, Vec};
use std::future::Future;
use std::marker::PhantomPinned;
use std::io;
use std::pin::{pin, Pin};
use crate::mem::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;
use super::timers::Timers;

use futures_util::{select_biased, FutureExt};

pub(crate) const READ: usize = 0;
pub(crate) const WRITE: usize = 1;

/// Maximum wakers moved out of the reactor per batch. The scratch vector is
/// allocated once at reactor construction; process turns never allocate.
const WAKE_BATCH: usize = 64;

/// Minimal slab (stable keys, reused holes), as async-io uses the `slab` crate.
pub(crate) struct Slab<T> {
    entries: Vec<SlabEntry<T>>,
    free: Option<usize>,
}

enum SlabEntry<T> { Occupied(T), Vacant(Option<usize>) }

impl<T> Default for Slab<T> {
    fn default() -> Self {
        Slab { entries: Vec::new_in(crate::mem::allocator()), free: None }
    }
}

impl<T> Slab<T> {
    /// The key the next `insert` will use.
    pub(crate) fn vacant_key(&self) -> usize {
        self.free.unwrap_or(self.entries.len())
    }

    pub(crate) fn insert(&mut self, value: T) -> Result<usize, crate::mem::NoMemory> {
        match self.free {
            Some(key) => {
                if let Some(slot) = self.entries.get_mut(key) {
                    if let SlabEntry::Vacant(next) = slot { self.free = *next; }
                    *slot = SlabEntry::Occupied(value);
                }
                Ok(key)
            }
            None => {
                self.entries.push(SlabEntry::Occupied(value))?;
                Ok(self.entries.len() - 1)
            }
        }
    }

    pub(crate) fn remove(&mut self, key: usize) -> Option<T> {
        let slot = self.entries.get_mut(key)?;
        if matches!(slot, SlabEntry::Vacant(_)) { return None; }
        let old = std::mem::replace(slot, SlabEntry::Vacant(self.free));
        self.free = Some(key);
        match old { SlabEntry::Occupied(value) => Some(value), SlabEntry::Vacant(_) => None }
    }

    pub(crate) fn get(&self, key: usize) -> Option<&T> {
        match self.entries.get(key)? { SlabEntry::Occupied(value) => Some(value), SlabEntry::Vacant(_) => None }
    }

    pub(crate) fn get_mut(&mut self, key: usize) -> Option<&mut T> {
        match self.entries.get_mut(key)? { SlabEntry::Occupied(value) => Some(value), SlabEntry::Vacant(_) => None }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        self.entries.iter().filter_map(|slot| match slot { SlabEntry::Occupied(v) => Some(v), SlabEntry::Vacant(_) => None })
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.entries.iter_mut().filter_map(|slot| match slot { SlabEntry::Occupied(v) => Some(v), SlabEntry::Vacant(_) => None })
    }
}

/// One direction (read or write) of a source: the tick of its last event and
/// the wakers of the [`Ready`] futures awaiting it (async-io's `Direction`).
/// `live` counts the wakers currently set, so "is anyone waiting" is O(1).
#[derive(Default)]
struct Direction {
    tick: usize,
    wakers: Slab<Option<Waker>>,
    live: usize,
    /// Process turn that fully drained this direction, so a waiter registered
    /// from a wake callback waits for the next turn.
    drained_turn: usize,
}

impl Direction {
    fn has_waiters(&self) -> bool {
        self.live > 0
    }

    /// Set (or refresh) the waker at `index`, inserting a slot if there is none.
    /// Returns the slot and whether the direction just gained its first waiter.
    fn register(&mut self, index: Option<usize>, waker: &Waker) -> (usize, bool, Option<Waker>) {
        let was_waiting = self.has_waiters();
        let mut replaced = None;
        let existing = index.filter(|&i| self.wakers.get_mut(i).is_some());
        let slot = match existing {
            Some(i) => {
                if let Some(slot) = self.wakers.get_mut(i) {
                    match slot {
                        Some(w) => {
                            if !w.will_wake(waker) {
                                replaced = Some(std::mem::replace(w, waker.clone()));
                            }
                        }
                        // The slot was emptied by a readiness wake; waiting again.
                        None => {
                            *slot = Some(waker.clone());
                            self.live += 1;
                        }
                    }
                }
                i
            }
            None => {
                let Ok(slot) = self.wakers.insert(Some(waker.clone())) else {
                    return (usize::MAX, false, replaced);
                };
                self.live += 1;
                slot
            }
        };
        (slot, !was_waiting && self.has_waiters(), replaced)
    }

    /// Drop the slot at `index`. Returns its waker (to drop outside any borrow)
    /// and whether the direction just lost its last waiter.
    fn deregister(&mut self, index: usize) -> (Option<Waker>, bool) {
        let removed = self.wakers.remove(index).flatten();
        let had_waker = removed.is_some();
        if had_waker {
            self.live = self.live.saturating_sub(1);
        }
        (removed, had_waker && self.live == 0)
    }

    /// Move wakers into `out` until it reaches capacity. Returns whether the
    /// direction just went idle, and whether more wakers remain for a later
    /// batch. This never allocates: `out` is the reactor's preallocated scratch.
    fn take_wakers(&mut self, out: &mut Vec<Waker>) -> (bool, bool) {
        let was_waiting = self.has_waiters();
        for slot in self.wakers.iter_mut() {
            if out.len() >= out.capacity() {
                break;
            }
            if let Some(w) = slot.take() {
                self.live = self.live.saturating_sub(1);
                match out.push_within_capacity(w) {
                    Ok(_) => {}
                    Err(w) => {
                        *slot = Some(w);
                        self.live += 1;
                        break;
                    }
                }
            }
        }
        (was_waiting && self.live == 0, self.live > 0)
    }
}

/// A non-owning registration ID. The generation prevents an old socket or
/// readiness future from accessing a reused slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Source {
    fd: i32,
    key: usize,
    /// Reactor-unique, never reused: tells a fresh registration of a recycled
    /// fd number from the old one (see [`InterestUpdate::generation`]).
    generation: u64,
}

/// Registration storage belongs to the reactor, not its socket or waiters.
struct SourceState {
    id: Source,
    /// Interest changed since the last [`Reactor::take_interest_changes`].
    dirty: Cell<bool>,
    state: RefCell<[Direction; 2]>,
}

/// One source's current interest, as of
/// [`Runtime::take_interest_changes`](super::Runtime::take_interest_changes).
/// `read == write == false` means "watch nothing".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterestUpdate {
    pub fd: i32,
    /// Reactor-unique registration id; a recycled fd number gets a new one.
    pub generation: u64,
    pub read: bool,
    pub write: bool,
}

/// What changed since the host last asked: sources that were dropped, and
/// sources whose interest differs from (or may differ from) what it was.
#[derive(Debug)]
pub struct InterestChanges {
    /// `(fd, generation)` of every dropped source.
    pub removed: crate::mem::Vec<(i32, u64)>,
    pub updates: crate::mem::Vec<InterestUpdate>,
}

impl Default for InterestChanges {
    fn default() -> Self {
        Self {
            removed: crate::mem::empty_vec(),
            updates: crate::mem::empty_vec(),
        }
    }
}

pub(super) struct Reactor {
    /// Bumped once per `set_ready_fds_with`; a direction's `tick` records the ticker
    /// value of its last event.
    ticker: Cell<usize>,
    sources: RefCell<Slab<SourceState>>,
    timers: RefCell<Timers>,
    next_timer: Cell<usize>,
    next_generation: Cell<u64>,
    /// fd → keys of its live sources, so a ready fd finds its waiters in O(1).
    by_fd: RefCell<HashMap<i32, Vec<usize>>>,
    /// Change log for a host that keeps a persistent interest set (the event
    /// thread). Off unless [`Reactor::enable_change_tracking`] ran, so channels
    /// driven by `ares_process*` never accumulate entries nobody drains.
    tracking: Cell<bool>,
    dirty: RefCell<crate::mem::Vec<usize>>,
    removed: RefCell<crate::mem::Vec<(i32, u64)>>,
    /// Set when a change-log push failed under OOM: a dropped entry would
    /// silently desync a persistent poller, so the next
    /// [`Reactor::take_interest_changes`] reports failure and the event
    /// thread stops cleanly (queries still time out; `ares_process*` callers
    /// keep working).
    change_log_overflow: Cell<bool>,
    /// Reused waker batch for process turns. Fixed capacity: a turn never
    /// allocates, and more wakers are handled in additional batches.
    wake: RefCell<crate::mem::Vec<Waker>>,
    /// Receive scratch (grown to 64 KB on first use), lent out for one
    /// synchronous recv at a time — avoids zeroing 64 KB per call.
    scratch: Cell<ByteBuf>,
}

impl Reactor {
    pub fn new() -> Result<Rc<Self>, crate::mem::NoMemory> {
        crate::mem::rc(Reactor {
            // Starts above every direction's initial tick (0), so a fresh
            // source never looks reported in the current turn.
            ticker: Cell::new(1),
            sources: RefCell::new(Slab::default()),
            timers: RefCell::new(Timers::default()),
            next_timer: Cell::new(0),
            next_generation: Cell::new(0),
            by_fd: RefCell::new(crate::mem::hash_map()),
            tracking: Cell::new(false),
            dirty: RefCell::new(crate::mem::Vec::new_in(crate::mem::allocator())),
            removed: RefCell::new(crate::mem::Vec::new_in(crate::mem::allocator())),
            change_log_overflow: Cell::new(false),
            wake: RefCell::new(Vec::with_capacity_in(WAKE_BATCH, crate::mem::allocator())?),
            scratch: Cell::new(Vec::new_in(crate::mem::allocator())),
        })
    }

    /// Run `fut` until it completes or `deadline` expires. Readiness is polled
    /// before the timer, so a ready source wins when both are ready.
    pub(crate) async fn wait_until<F, T>(self: &Rc<Self>, fut: F, deadline: Instant) -> io::Result<T>
    where
        F: Future<Output = T>,
    {
        let mut fut = pin!(fut.fuse());
        let mut timer = pin!(Timer::at(self, deadline).fuse());

        select_biased! {
            out = fut => Ok(out),
            result = timer => { result?; Err(io::ErrorKind::TimedOut.into()) },
        }
    }

    pub(crate) fn ticker(&self) -> usize {
        self.ticker.get()
    }

    pub(crate) fn insert_io(&self, fd: i32) -> Result<Source, crate::mem::NoMemory> {
        let generation = self.next_generation.get().wrapping_add(1);
        self.next_generation.set(generation);
        let key = {
            let mut sources = self.sources.borrow_mut();
            let key = sources.vacant_key();
            if self.tracking.get() {
                self.dirty.borrow_mut().reserve(1)?;
                self.removed.borrow_mut().reserve(1)?;
            }
            sources.insert(SourceState { id: Source { fd, key, generation }, dirty: Cell::new(false), state: RefCell::default() })?;
            key
        };
        let source = Source { fd, key, generation };
        let mut by_fd = self.by_fd.borrow_mut();
        let Ok(keys) = by_fd.entry(fd) else {
            drop(by_fd);
            // Without the fd-index entry the slab slot would be unreachable
            // (no `Source` handle was returned to remove it); roll it back so
            // the slot, its scans and its change-log reservation do not leak.
            self.sources.borrow_mut().remove(key);
            return Err(crate::mem::NoMemory);
        };
        let keys = keys.or_insert_with(crate::mem::empty_vec);
        if keys.push(key).is_err() {
            drop(by_fd);
            self.sources.borrow_mut().remove(key);
            return Err(crate::mem::NoMemory);
        }
        Ok(source)
    }

    fn source(&self, id: Source) -> Option<Ref<'_, SourceState>> {
        Ref::filter_map(self.sources.borrow(), |sources| {
            sources.get(id.key).filter(|source| source.id == id)
        }).ok()
    }

    pub(crate) fn source_tick(&self, id: Source, dir: usize) -> Option<usize> {
        let source = self.source(id)?;
        let state = source.state.borrow();
        state.get(dir).map(|d| d.tick)
    }

    pub(crate) fn remove_io(&self, source: &Source) {
        let removed = {
            let mut sources = self.sources.borrow_mut();
            if !sources.get(source.key).is_some_and(|s| s.id == *source) {
                return;
            }
            sources.remove(source.key)
        };
        {
            let mut by_fd = self.by_fd.borrow_mut();
            if let Some(keys) = by_fd.get_mut(&source.fd) {
                keys.retain(|&k| k != source.key);
                if keys.is_empty() {
                    by_fd.remove(&source.fd);
                }
            }
        }
        if removed.is_some()
            && self.tracking.get()
            && self.removed.borrow_mut().push((source.fd, source.generation)).is_err()
        {
            // Capacity is reserved on insert, so this is OOM only; record it
            // rather than drop the removal silently (see
            // `change_log_overflow`).
            self.change_log_overflow.set(true);
        }
        // Waker drops (and any socket they keep alive) run with no borrow live.
        drop(removed);
    }

    /// Record that `source`'s interest may have changed (a direction gained its
    /// first waiter or lost its last one).
    fn interest_changed(&self, source: &SourceState) {
        if self.tracking.get()
            && !source.dirty.replace(true)
            && self.dirty.borrow_mut().push(source.id.key).is_err()
        {
            // Capacity is reserved on insert, so this is OOM only; record it
            // rather than drop the update silently (see
            // `change_log_overflow`).
            self.change_log_overflow.set(true);
        }
    }

    /// Start logging interest changes for [`Reactor::take_interest_changes`];
    /// every source that already exists is reported by the first call.
    pub fn enable_change_tracking(&self) -> Result<(), crate::mem::NoMemory> {
        self.tracking.set(true);
        let count = self.sources.borrow().iter().count();
        self.dirty.borrow_mut().reserve(count)?;
        self.removed.borrow_mut().reserve(count)?;
        for source in self.sources.borrow().iter() {
            self.interest_changed(source);
        }
        Ok(())
    }

    /// The sources whose interest may have changed since the last call, with
    /// their interest *now* (an off-then-on blip inside one turn reads as
    /// unchanged), plus the sources dropped since. O(changes), not O(sources).
    pub fn take_interest_changes(&self) -> Result<InterestChanges, crate::mem::NoMemory> {
        if self.change_log_overflow.replace(false) {
            // An entry was dropped under OOM: the change log is no longer a
            // faithful mirror of the reactor state. Report failure so the
            // consumer (the event thread) stops instead of acting on a
            // diverged interest set.
            return Err(crate::mem::NoMemory);
        }
        let removed = {
            let mut removed = self.removed.borrow_mut();
            let drained = removed.drain(..).map_err(|_| crate::mem::NoMemory)?;
            crate::mem::collect_vec(drained)?
        };
        let keys = {
            let mut dirty = self.dirty.borrow_mut();
            let drained = dirty.drain(..).map_err(|_| crate::mem::NoMemory)?;
            crate::mem::collect_vec(drained)?
        };
        let sources = self.sources.borrow();
        let mut updates = crate::mem::Vec::with_capacity_in(keys.len(), crate::mem::allocator())?;
        for key in keys.into_iter() {
            let Some(source) = sources.get(key) else { continue };
            if !source.dirty.replace(false) {
                continue; // already reported (a stale or duplicate key)
            }
            let state = source.state.borrow();
            updates.push(InterestUpdate {
                fd: source.id.fd,
                generation: source.id.generation,
                read: state[READ].has_waiters(),
                write: state[WRITE].has_waiters(),
            })?;
        }
        Ok(InterestChanges { removed, updates })
    }

    /// Wake the wakers currently in the scratch batch, one at a time so no
    /// reactor borrow is live while a callback can re-enter.
    fn wake_scratch(&self) {
        loop {
            let waker = self.wake.borrow_mut().pop();
            let Some(waker) = waker else { break };
            waker.wake();
        }
    }

    /// Feed one turn of caller-reported fd readiness (async-io's `react`, minus
    /// the wait): directions with waiters whose `(fd, writable)` is `ready` get
    /// this turn's tick and are woken. Timers are advanced separately with
    /// [`advance_timers`](Self::advance_timers). Wakers fire after every borrow
    /// is released.
    pub fn set_ready_fds_with(&self, ready: impl Fn(i32, bool) -> bool) {
        let tick = self.ticker.get().wrapping_add(1);
        self.ticker.set(tick);
        let mut more = false;
        {
            let mut wake = self.wake.borrow_mut();
            for source in self.sources.borrow().iter() {
                let mut state = source.state.borrow_mut();
                for (dir, d) in state.iter_mut().enumerate() {
                    if d.tick == tick || !d.has_waiters() || !ready(source.id.fd, dir == WRITE) {
                        continue;
                    }
                    d.tick = tick;
                    let (idle, remaining) = d.take_wakers(&mut wake);
                    more |= remaining;
                    if idle {
                        d.drained_turn = tick;
                        self.interest_changed(source);
                    }
                }
            }
        }
        self.wake_scratch();
        while more {
            more = false;
            {
                let mut wake = self.wake.borrow_mut();
                for source in self.sources.borrow().iter() {
                    let mut state = source.state.borrow_mut();
                    for d in state.iter_mut() {
                        if d.tick != tick || d.drained_turn == tick || !d.has_waiters() {
                            continue;
                        }
                        let (idle, remaining) = d.take_wakers(&mut wake);
                        more |= remaining;
                        if idle {
                            d.drained_turn = tick;
                            self.interest_changed(source);
                        }
                    }
                }
            }
            self.wake_scratch();
        }
    }

    /// [`set_ready_fds_with`](Self::set_ready_fds_with) for a host that already knows *which* fds are
    /// ready (the event thread): each `(fd, readable, writable)` finds its source
    /// through the fd index, so a turn costs O(ready fds), not O(sources).
    pub fn set_ready_fds(&self, events: impl IntoIterator<Item = (i32, bool, bool)>) {
        let tick = self.ticker.get().wrapping_add(1);
        self.ticker.set(tick);
        let mut more = false;
        {
            let mut wake = self.wake.borrow_mut();
            let by_fd = self.by_fd.borrow();
            let sources = self.sources.borrow();
            for (fd, readable, writable) in events {
                let Some(keys) = by_fd.get(&fd) else { continue };
                for source in keys.iter().filter_map(|&key| sources.get(key)) {
                    let mut state = source.state.borrow_mut();
                    for (dir, hit) in [(READ, readable), (WRITE, writable)] {
                        let Some(d) = state.get_mut(dir) else { continue };
                        if !hit || d.tick == tick || !d.has_waiters() {
                            continue;
                        }
                        d.tick = tick;
                        let (idle, remaining) = d.take_wakers(&mut wake);
                        more |= remaining;
                        if idle {
                            d.drained_turn = tick;
                            self.interest_changed(source);
                        }
                    }
                }
            }
        }
        self.wake_scratch();
        while more {
            more = false;
            {
                let mut wake = self.wake.borrow_mut();
                for source in self.sources.borrow().iter() {
                    let mut state = source.state.borrow_mut();
                    for d in state.iter_mut() {
                        if d.tick != tick || d.drained_turn == tick || !d.has_waiters() {
                            continue;
                        }
                        let (idle, remaining) = d.take_wakers(&mut wake);
                        more |= remaining;
                        if idle {
                            d.drained_turn = tick;
                            self.interest_changed(source);
                        }
                    }
                }
            }
            self.wake_scratch();
        }
    }

    /// Wake every timer whose deadline is at or before `now`, removing it from
    /// the timer map. Callers that must not advance non-fd timers (for example
    /// `ARES_PROCESS_FLAG_SKIP_NON_FD`) simply skip this call.
    pub fn advance_timers(&self, now: Instant) {
        loop {
            let due = self.timers.borrow_mut().pop_due(now);
            let Some(waker) = due else { break };
            waker.wake();
        }
    }

    /// Every `(fd, wants_write)` some live [`Ready`] is waiting on.
    pub fn interests(&self) -> Result<crate::mem::Vec<(i32, bool)>, crate::mem::NoMemory> {
        let mut out = crate::mem::Vec::new_in(crate::mem::allocator());
        for source in self.sources.borrow().iter() {
            let state = source.state.borrow();
            for (dir, d) in state.iter().enumerate() {
                if d.has_waiters() {
                    out.push((source.id.fd, dir == WRITE))?;
                }
            }
        }
        Ok(out)
    }

    /// The earliest registered timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.timers.borrow().deadline()
    }

    fn insert_timer(&self, when: Instant, waker: &Waker) -> io::Result<usize> {
        let id = self.next_timer.get().wrapping_add(1);
        self.next_timer.set(id);
        self.update_timer(when, id, waker)?;
        Ok(id)
    }

    /// Refresh (or, after `advance_timers` fired and removed it, re-insert) a timer's waker.
    fn update_timer(&self, when: Instant, id: usize, waker: &Waker) -> io::Result<()> {
        let replaced = self.timers.borrow_mut().insert(when, id, waker)?;
        drop(replaced);
        Ok(())
    }

    fn remove_timer(&self, _when: Instant, id: usize) {
        let removed = self.timers.borrow_mut().remove(id);
        drop(removed);
    }

    /// Run `f` with the shared receive scratch, taken out for the call so a
    /// re-entrant socket callback never finds it borrowed.
    pub(crate) fn with_scratch<R>(&self, f: impl FnOnce(&mut ByteBuf) -> R) -> R {
        let mut scratch = self.scratch.replace(crate::mem::empty_vec());
        let r = f(&mut scratch);
        self.scratch.set(scratch);
        r
    }
}

/// Resolves once `dir` of `source` has an event newer than its registration
/// (async-io's `Ready`); dropping it removes its waker (so `interests` only
/// ever lists live waiters).
///
/// `!Unpin`, with its mutable state in `Cell`s and `poll` working through
/// `&Self`: it is pinned inside async state machines that `select_biased!`
/// reads through shared references, and a `&mut` to an `Unpin` type would be
/// treated as unique there (Tree Borrows), making the next self-write UB.
pub struct Ready {
    reactor: Rc<Reactor>,
    source: Source,
    dir: usize,
    ticks: Cell<Option<(usize, usize)>>,
    index: Cell<Option<usize>>,
    _pin: PhantomPinned,
}

impl Ready {
    pub(super) fn new(reactor: Rc<Reactor>, source: Source, dir: usize) -> Self {
        Ready { reactor, source, dir, ticks: Cell::new(None), index: Cell::new(None), _pin: PhantomPinned }
    }
}

impl Future for Ready {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.into_ref().get_ref();
        let Some(source) = this.reactor.source(this.source) else { return Poll::Ready(()) };
        let mut state = source.state.borrow_mut();
        let Some(d) = state.get_mut(this.dir) else { return Poll::Ready(()) };
        match this.ticks.get() {
            Some((a, b)) if d.tick != a && d.tick != b => {
                if let Some(i) = this.index.take() {
                    let (waker, idle) = d.deregister(i);
                    if idle {
                        this.reactor.interest_changed(&source);
                    }
                    drop(state);
                    drop(source);
                    drop(waker);
                }
                return Poll::Ready(());
            }
            Some(_) => {}
            None => this.ticks.set(Some((this.reactor.ticker(), d.tick))),
        }
        let (slot, gained, replaced) = d.register(this.index.get(), cx.waker());
        this.index.set(Some(slot));
        if gained {
            this.reactor.interest_changed(&source);
        }
        drop(state);
        drop(source);
        drop(replaced);
        Poll::Pending
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        if let Some(i) = self.index.take() {
            let Some(source) = self.reactor.source(self.source) else { return };
            let (removed, idle) = match source.state.borrow_mut().get_mut(self.dir) {
                Some(d) => d.deregister(i),
                None => (None, false),
            };
            if idle {
                self.reactor.interest_changed(&source);
            }
            drop(source);
            drop(removed);
        }
    }
}

/// Resolves at `when` (async-io's `Timer::at`). Registered on first `Pending`,
/// deregistered on completion or drop. Reads the clock on every poll, so a task
/// polled for another reason still observes its expiry. `!Unpin` with `Cell`
/// state, for the same reason as [`Ready`].
pub struct Timer {
    reactor: Rc<Reactor>,
    when: Instant,
    id: Cell<Option<usize>>,
    _pin: PhantomPinned,
}

impl Timer {
    pub(super) fn at(reactor: &Rc<Reactor>, when: Instant) -> Self {
        Timer { reactor: reactor.clone(), when, id: Cell::new(None), _pin: PhantomPinned }
    }
}

impl Future for Timer {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.into_ref().get_ref();
        if Instant::now() >= this.when {
            if let Some(id) = this.id.take() {
                this.reactor.remove_timer(this.when, id);
            }
            return Poll::Ready(Ok(()));
        }
        match this.id.get() {
            Some(id) => this.reactor.update_timer(this.when, id, cx.waker())?,
            None => this.id.set(Some(this.reactor.insert_timer(this.when, cx.waker())?)),
        }
        Poll::Pending
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.reactor.remove_timer(self.when, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::{vec, Vec};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::Wake;
    use std::time::Duration;

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn counter() -> (Arc<Count>, Waker) {
        let c = Arc::new(Count(AtomicUsize::new(0)));
        (c.clone(), Waker::from(c))
    }
    fn poll<F: Future>(f: &mut Pin<Box<F>>, w: &Waker) -> Poll<F::Output> {
        f.as_mut().poll(&mut Context::from_waker(w))
    }

    #[test]
    fn ready_completes_only_after_a_newer_event() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(7).unwrap();
        let (count, w) = counter();
        let mut rd = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut rd, &w).is_pending());
        assert_eq!(r.interests().unwrap(), vec![(7, false)]);

        // Write readiness does not complete a read waiter (C3).
        r.set_ready_fds_with(|fd, wr| fd == 7 && wr);
        assert_eq!(count.0.load(Ordering::SeqCst), 0);
        assert!(poll(&mut rd, &w).is_pending());

        r.set_ready_fds_with(|fd, wr| fd == 7 && !wr);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(poll(&mut rd, &w).is_ready());
        assert!(r.interests().unwrap().is_empty());
    }

    #[test]
    fn ready_registered_after_event_waits_for_next_turn() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(7).unwrap();
        let (_c, w) = counter();
        let mut first = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut first, &w).is_pending());
        r.set_ready_fds_with(|_, wr| !wr);
        // A waiter registered after this turn's event must not see it (C2).
        let mut late = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut late, &w).is_pending());
        assert!(poll(&mut first, &w).is_ready());
    }

    #[test]
    fn dropping_waiters_clears_interest_and_deadline() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(9).unwrap();
        let (_c, w) = counter();
        let mut rd = Box::pin(Ready::new(r.clone(), src, WRITE));
        let mut t = Box::pin(Timer::at(&r, Instant::now() + Duration::from_secs(60)));
        assert!(poll(&mut rd, &w).is_pending());
        assert!(poll(&mut t, &w).is_pending());
        assert_eq!(r.interests().unwrap(), vec![(9, true)]);
        assert!(r.next_deadline().is_some());
        drop(rd);
        drop(t);
        assert!(r.interests().unwrap().is_empty());
        assert!(r.next_deadline().is_none());
    }

    #[test]
    fn skip_timeouts_leaves_due_timer_unwoken() {
        let r = Reactor::new().unwrap();
        let (count, w) = counter();
        // Far enough out that the real clock can't reach it even under Miri;
        // expiry is then driven by the synthetic `now` handed to `advance_timers`.
        let when = Instant::now() + Duration::from_secs(60);
        let mut t = Box::pin(Timer::at(&r, when));
        assert!(poll(&mut t, &w).is_pending());
        let later = when + Duration::from_millis(5);
        r.set_ready_fds_with(|_, _| false);
        assert_eq!(count.0.load(Ordering::SeqCst), 0);
        r.set_ready_fds_with(|_, _| false);
        r.advance_timers(later);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(r.next_deadline().is_none());
    }

    #[test]
    fn wake_batches_do_not_lose_waiters() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(4).unwrap();
        let (count, w) = counter();
        let mut waiters: Vec<_> = crate::mem::collect_vec(
            (0..(super::WAKE_BATCH + 40)).map(|_| Box::pin(Ready::new(r.clone(), src, READ))),
        ).unwrap();
        for waiter in &mut waiters {
            assert!(poll(waiter, &w).is_pending());
        }
        r.set_ready_fds([(4, true, false)]);
        assert_eq!(count.0.load(Ordering::SeqCst), waiters.len());
    }

    #[test]
    fn one_event_wakes_every_waiter_on_a_shared_fd() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(4).unwrap();
        let (ca, wa) = counter();
        let (cb, wb) = counter();
        let mut a = Box::pin(Ready::new(r.clone(), src, READ));
        let mut b = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut a, &wa).is_pending());
        assert!(poll(&mut b, &wb).is_pending());
        assert_eq!(r.interests().unwrap(), vec![(4, false)]);
        r.set_ready_fds_with(|_, _| true);
        assert_eq!(ca.0.load(Ordering::SeqCst) + cb.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn removed_source_reports_no_interest() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(3).unwrap();
        let (_c, w) = counter();
        let mut rd = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut rd, &w).is_pending());
        r.remove_io(&src);
        assert!(r.interests().unwrap().is_empty());
    }

    #[test]
    fn set_ready_fds_wakes_only_the_named_fd_and_direction() {
        let r = Reactor::new().unwrap();
        let (a, b) = (r.insert_io(5).unwrap(), r.insert_io(6).unwrap());
        let (ca, wa) = counter();
        let (cb, wb) = counter();
        let mut ra = Box::pin(Ready::new(r.clone(), a, READ));
        let mut rb = Box::pin(Ready::new(r.clone(), b, READ));
        assert!(poll(&mut ra, &wa).is_pending());
        assert!(poll(&mut rb, &wb).is_pending());

        r.set_ready_fds([(5, false, true)]); // write only: a read waiter stays
        r.set_ready_fds([(99, true, true)]); // unknown fd
        assert_eq!((ca.0.load(Ordering::SeqCst), cb.0.load(Ordering::SeqCst)), (0, 0));

        r.set_ready_fds([(6, true, false)]);
        assert_eq!((ca.0.load(Ordering::SeqCst), cb.0.load(Ordering::SeqCst)), (0, 1));
        assert!(poll(&mut rb, &wb).is_ready());
        assert!(poll(&mut ra, &wa).is_pending());
        assert_eq!(r.interests().unwrap(), vec![(5, false)]);
    }

    #[test]
    fn change_log_is_off_until_enabled() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(3).unwrap();
        let (_c, w) = counter();
        let mut rd = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut rd, &w).is_pending());
        drop(rd);
        r.remove_io(&src);
        let c = r.take_interest_changes().unwrap();
        assert!(c.updates.is_empty() && c.removed.is_empty(), "nothing may accumulate for hosts that never drain");
    }

    #[test]
    fn change_log_reports_current_interest_once() {
        let r = Reactor::new().unwrap();
        r.enable_change_tracking().unwrap();
        let src = r.insert_io(8).unwrap();
        let (_c, w) = counter();
        let mut rd = Box::pin(Ready::new(r.clone(), src, READ));
        let mut wr = Box::pin(Ready::new(r.clone(), src, WRITE));
        assert!(poll(&mut rd, &w).is_pending());
        assert!(poll(&mut wr, &w).is_pending());
        let c = r.take_interest_changes().unwrap();
        assert_eq!(c.updates, vec![InterestUpdate { fd: 8, generation: src.generation, read: true, write: true }]);
        assert!(c.removed.is_empty());
        assert!(r.take_interest_changes().unwrap().updates.is_empty(), "drained");

        // Off and on again inside one turn: the same interest, reported once.
        r.set_ready_fds([(8, true, false)]);
        assert!(poll(&mut rd, &w).is_ready());
        let mut again = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut again, &w).is_pending());
        let c = r.take_interest_changes().unwrap();
        assert_eq!(c.updates, vec![InterestUpdate { fd: 8, generation: src.generation, read: true, write: true }]);

        // Waiters gone: reported as no interest; dropping the source is a removal.
        drop(again);
        drop(wr);
        let c = r.take_interest_changes().unwrap();
        assert_eq!(c.updates, vec![InterestUpdate { fd: 8, generation: src.generation, read: false, write: false }]);
        r.remove_io(&src);
        let c = r.take_interest_changes().unwrap();
        assert_eq!(c.removed, vec![(8, src.generation)]);
        assert!(c.updates.is_empty());
    }

    #[test]
    fn enabling_the_log_reports_existing_sources() {
        let r = Reactor::new().unwrap();
        let src = r.insert_io(2).unwrap();
        let (_c, w) = counter();
        let mut rd = Box::pin(Ready::new(r.clone(), src, READ));
        assert!(poll(&mut rd, &w).is_pending());
        r.enable_change_tracking().unwrap();
        let c = r.take_interest_changes().unwrap();
        assert_eq!(c.updates, vec![InterestUpdate { fd: 2, generation: src.generation, read: true, write: false }]);
    }

    #[test]
    fn recycled_fd_number_gets_a_new_generation() {
        let r = Reactor::new().unwrap();
        let first = r.insert_io(4).unwrap();
        r.remove_io(&first);
        let second = r.insert_io(4).unwrap();
        assert_ne!(first.generation, second.generation);
    }

    /// A dropped change-log entry (OOM during `interest_changed`/`remove_io`)
    /// must surface as a `take_interest_changes` failure so the event thread
    /// stops cleanly instead of acting on a diverged interest set; the flag is
    /// consumed by the failed take.
    #[test]
    fn change_log_overflow_fails_take_interest_changes() {
        let r = Reactor::new().unwrap();
        r.enable_change_tracking().unwrap();
        let src = r.insert_io(9).unwrap();
        let mut waiter = Box::pin(Ready::new(r.clone(), src, READ));
        let (_, waker) = counter();
        assert!(poll(&mut waiter, &waker).is_pending());
        assert!(r.take_interest_changes().is_ok());

        // Simulate the push failure the release build must handle explicitly.
        r.change_log_overflow.set(true);
        assert!(r.take_interest_changes().is_err());
        // The flag is consumed: subsequent takes succeed again.
        assert!(r.take_interest_changes().is_ok());
    }

    #[test]
    fn stale_source_and_waiter_cannot_modify_reused_slot() {
        let r = Reactor::new().unwrap();
        r.enable_change_tracking().unwrap();
        let first = r.insert_io(4).unwrap();
        let mut old_waiter = Box::pin(Ready::new(r.clone(), first, READ));
        let (_, waker) = counter();
        assert!(poll(&mut old_waiter, &waker).is_pending());
        r.remove_io(&first);

        let second = r.insert_io(4).unwrap();
        assert_eq!(first.key, second.key, "exercise slot reuse as well as fd reuse");
        let mut waiter = Box::pin(Ready::new(r.clone(), second, READ));
        assert!(poll(&mut waiter, &waker).is_pending());
        r.take_interest_changes().unwrap();

        r.remove_io(&first);
        drop(old_waiter);
        assert!(r.source_tick(first, READ).is_none());
        assert_eq!(r.interests().unwrap(), vec![(4, false)]);
        let changes = r.take_interest_changes().unwrap();
        assert!(changes.removed.is_empty());
        assert!(changes.updates.is_empty());

        r.set_ready_fds([(4, true, false)]);
        assert!(poll(&mut waiter, &waker).is_ready());
    }

    /// `cargo test --lib -- --ignored --nocapture set_ready_fds_with_cost`: the closure-scanning
    /// `set_ready_fds_with` is O(sources × events); `set_ready_fds` is O(events).
    #[test]
    #[ignore]
    fn set_ready_fds_with_cost_scales_with_ready_fds_not_sources() {
        let sources: i32 = 20_000;
        let ready_fds: i32 = 200;
        let r = Reactor::new().unwrap();
        let (_c, w) = counter();
        let held: Vec<_> = crate::mem::collect_vec((0..sources)
            .map(|fd| {
                let src = r.insert_io(fd).unwrap();
                let mut f = Box::pin(Ready::new(r.clone(), src, READ));
                assert!(poll(&mut f, &w).is_pending());
                (src, f)
            })).unwrap();
        let events: Vec<(i32, bool, bool)> = crate::mem::collect_vec((0..ready_fds).map(|fd| (fd, true, false))).unwrap();

        let started = Instant::now();
        r.set_ready_fds_with(|fd, wr| !wr && events.iter().any(|e| e.0 == fd));
        let scanning = started.elapsed();
        drop(held);

        let held: Vec<_> = crate::mem::collect_vec((0..sources)
            .map(|fd| {
                let src = r.insert_io(100_000 + fd).unwrap();
                let mut f = Box::pin(Ready::new(r.clone(), src, READ));
                assert!(poll(&mut f, &w).is_pending());
                (src, f)
            })).unwrap();
        let events: Vec<(i32, bool, bool)> = crate::mem::collect_vec((0..ready_fds).map(|fd| (100_000 + fd, true, false))).unwrap();
        let started = Instant::now();
        r.set_ready_fds(events);
        let indexed = started.elapsed();
        drop(held);
        println!("{sources} sources, {ready_fds} ready: set_ready_fds_with {scanning:?}, set_ready_fds {indexed:?}");
        assert!(indexed * 20 < scanning, "set_ready_fds should be far cheaper");
    }

    /// Randomized model check of the change log. A shadow registry, edited only by
    /// the drained `InterestChanges` (the way a backend is), must always equal the
    /// ground truth from a full scan (`interests()`) — through registering, waking,
    /// dropping, removing sources, recycled fd numbers, recycled slab keys, and
    /// tracking being switched on while sources already exist.
    #[test]
    fn change_log_never_loses_an_update() {
        struct Live {
            src: Source,
            readers: Vec<Pin<Box<Ready>>>,
            writers: Vec<Pin<Box<Ready>>>,
        }

        struct Rng(u64);
        impl Rng {
            fn next(&mut self, bound: usize) -> usize {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 % bound as u64) as usize
            }
        }

        // (read, write, generation) per fd, built only from drained changes.
        type Shadow = HashMap<i32, (bool, bool, u64)>;
        fn apply(shadow: &mut Shadow, c: InterestChanges) {
            for (fd, generation) in c.removed.into_iter() {
                if shadow.get(&fd).is_some_and(|e| e.2 == generation) {
                    shadow.remove(&fd);
                }
            }
            for u in c.updates.into_iter() {
                match (u.read || u.write, shadow.get(&u.fd).copied()) {
                    (true, Some((_, _, g))) if g > u.generation => {} // a newer source owns the fd
                    (true, _) => {
                        shadow.insert(u.fd, (u.read, u.write, u.generation)).unwrap();
                    }
                    (false, Some((_, _, g))) if g == u.generation => {
                        shadow.remove(&u.fd);
                    }
                    (false, _) => {}
                }
            }
        }
        fn truth(r: &Reactor, live: &[Live]) -> Shadow {
            let mut out = crate::mem::hash_map();
            for (fd, write) in r.interests().unwrap().into_iter() {
                let generation = live.iter().find(|l| l.src.fd == fd).map_or(0, |l| l.src.generation);
                let e = out.entry(fd).unwrap().or_insert((false, false, generation));
                if write {
                    e.1 = true;
                } else {
                    e.0 = true;
                }
            }
            out
        }

        let (_c, w) = counter();
        // Miri is ~1000x slower: a few seeds still cover every operation under its checks.
        let (seeds, steps) = if cfg!(miri) { (6u64, 150) } else { (300, 400) };
        for seed in 1..=seeds {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let r = Reactor::new().unwrap();
            let mut live: Vec<Live> = Vec::new_in(crate::mem::allocator());
            let mut shadow = crate::mem::hash_map();
            let enable_at = rng.next(steps / 6);

            for step in 0..steps {
                if step == enable_at {
                    r.enable_change_tracking().unwrap();
                }
                match rng.next(9) {
                    0 | 1 => {
                        // A new source; a small fd range forces recycled numbers.
                        let fd = rng.next(6) as i32;
                        if !live.iter().any(|l| l.src.fd == fd) {
                            live.push(Live { src: r.insert_io(fd).unwrap(), readers: vec![], writers: vec![] }).unwrap();
                        }
                    }
                    2 | 3 if !live.is_empty() => {
                        let n = rng.next(live.len());
                        let l = &mut live[n];
                        let dir = rng.next(2);
                        let mut f = Box::pin(Ready::new(r.clone(), l.src, if dir == 0 { READ } else { WRITE }));
                        if f.as_mut().poll(&mut Context::from_waker(&w)).is_pending() {
                            if dir == 0 { l.readers.push(f).unwrap() } else { l.writers.push(f).unwrap() }
                        }
                    }
                    4 if !live.is_empty() => {
                        // Re-poll one (registers again after a wake; completes if an event came).
                        let n = rng.next(live.len());
                        let l = &mut live[n];
                        let dir = rng.next(2);
                        let list = if dir == 0 { &mut l.readers } else { &mut l.writers };
                        if !list.is_empty() {
                            let k = rng.next(list.len());
                            if list[k].as_mut().poll(&mut Context::from_waker(&w)).is_ready() {
                                let _ = list.remove(k);
                            }
                        }
                    }
                    5 if !live.is_empty() => {
                        let n = rng.next(live.len());
                        let l = &mut live[n];
                        let dir = rng.next(2);
                        let list = if dir == 0 { &mut l.readers } else { &mut l.writers };
                        if !list.is_empty() {
                            let k = rng.next(list.len());
                            drop(list.remove(k).unwrap());
                        }
                    }
                    6 => {
                        let events: Vec<(i32, bool, bool)> =
                            crate::mem::collect_vec((0..1 + rng.next(3)).map(|_| (rng.next(6) as i32, rng.next(2) == 0, rng.next(2) == 0))).unwrap();
                        r.set_ready_fds(events);
                    }
                    7 if !live.is_empty() => {
                        let n = rng.next(live.len());
                        let l = live.remove(n).unwrap();
                        let Live { src, readers, writers } = l;
                        drop(readers);
                        drop(writers);
                        r.remove_io(&src);
                    }
                    _ => {}
                }
                if rng.next(4) == 0 && r.tracking.get() {
                    apply(&mut shadow, r.take_interest_changes().unwrap());
                    assert_eq!(shadow, truth(&r, &live), "seed {seed} step {step}: change log diverged from a full scan");
                }
            }
        }
    }
}
