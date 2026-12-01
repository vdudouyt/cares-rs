//! `AsyncClient` is both the ffi channel state and the resolver client; every
//! lookup runs on a [`AsyncClient::derive`]d copy (same runtime handle, the
//! same [`ChannelShared`], the same server list).
//!
//! This file holds the struct, `derive`, the shared result types and the
//! hosts-file helpers. The rest lives in child modules (which see the private
//! fields through `use super::*`):
//! - `config`   — construction, `ares_reinit`, defaults, `ares_dup`, the
//!   `ares_options` mapping, server-list exports;
//! - `packet`   — query packet builders, qid reservation;
//! - `lookups`  — `query_raw`, `gethostbyaddr`, `getnameinfo`, `search*`;
//! - `addrinfo` — `gethostbyname` / `getaddrinfo` over `resolve_addrinfo`;
//! - `request`  — the single-query engine, failover probes, transport helpers.

mod addrinfo;
mod config;
mod lookups;
mod packet;
mod request;

pub(crate) use addrinfo::*;
pub(crate) use config::*;
pub(crate) use lookups::*;
pub(crate) use packet::*;

use std::cell::{Cell, OnceCell, RefCell};
use std::ffi::c_int;

use crate::mem::{CString, String, Vec};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::pin;
use std::task::Poll;
use crate::mem::Rc;
use std::time::{Duration, Instant};

use crate::mem::{BufMut, ByteBuf};
use futures_util::{select_biased, FutureExt};

use crate::core::cache::{CacheKey, QueryCache};
use crate::core::conn::Conn;
use crate::core::tcp_pool::{TcpConn, TcpPool};
use crate::core::udp_pool::{UdpConn, UdpPool};
use crate::async_runtime::Runtime;
use crate::core::hostent::Hostent;
use crate::core::hostfile::{AddressFamily, HostLookup, Hosts};
use crate::core::lookup::{
    is_localhost, is_onion_domain, qid_matches, same_questions, summarize, SearchPlan, ServerHealth, ServerId,
    AF_INET, AF_INET6, RCODE_NOTIMP, RCODE_REFUSED, RCODE_SERVFAIL, RTYPE_A, RTYPE_AAAA,
};
use crate::core::dns_record::{ares_dns_record_t, class_isvalid, parse_record, rec_type_isvalid, write_record};
use crate::plugins::edns::wire::EDNS_PACKETSZ;
use crate::plugins::{Ctx, Plugin, Reply, Resend, ReceiveVerdict};
use crate::core::packets::AddrRecord;
use crate::core::nameinfo::{
    assemble_nameinfo, format_ip_with_scope, get_service_string, nameinfo_from_hostname, AddrInfo, NameinfoReply,
};
use crate::core::qid::{QidLease, QidRegistry, ReservedQuery};
use crate::core::response::{addr_reply, push_synthetic_ptr, CnameEntry, ParsedRRs, ReplyRequire};
use crate::core::services::Services;
use crate::async_runtime::socket::{SocketFactory, SocketKind};
use crate::core::sortlist::{parse_sortlist, sort_addrinfo, SortlistEntry};
use crate::core::sysconfig::SysConfig;
use crate::core::AresError;
use crate::ffi::dns_record::ARES_CLASS_IN;
use crate::ffi::ares_options::{
    ARES_FLAG_EDNS, ARES_FLAG_IGNTC, ARES_FLAG_NO_DFLT_SVR, ARES_FLAG_NOALIASES,
    ARES_FLAG_NOCHECKRESP, ARES_FLAG_NORECURSE, ARES_FLAG_NOSEARCH, ARES_FLAG_PRIMARY,
    ARES_FLAG_STAYOPEN, ARES_FLAG_USEVC, ARES_OPT_DOMAINS, ARES_OPT_EDNSPSZ,
    ARES_OPT_EVENT_THREAD, ARES_OPT_FLAGS,
    ARES_OPT_HOSTS_FILE, ARES_OPT_LOOKUPS, ARES_OPT_MAXTIMEOUTMS, ARES_OPT_NDOTS,
    ARES_OPT_NOROTATE, ARES_OPT_QUERY_CACHE, ARES_OPT_RESOLVCONF, ARES_OPT_ROTATE,
    ARES_OPT_SERVERS, ARES_OPT_SERVER_FAILOVER, ARES_OPT_SOCK_RCVBUF,
    ARES_OPT_SOCK_SNDBUF, ARES_OPT_SORTLIST, ARES_OPT_TCP_PORT,
    ARES_OPT_TIMEOUT, ARES_OPT_TIMEOUTMS, ARES_OPT_TRIES,
    ARES_OPT_UDP_MAX_QUERIES, ARES_OPT_UDP_PORT,
};
use crate::ffi::error::{
    ARES_ECONNREFUSED, ARES_EBADFLAGS, ARES_EBADNAME, ARES_EBADQUERY, ARES_EFILE,
    ARES_EFORMERR, ARES_ENODATA, ARES_ENOMEM, ARES_ENOSERVER, ARES_ENOTFOUND, ARES_ENOTIMP, ARES_EREFUSED,
    ARES_ESERVFAIL, ARES_ETIMEOUT,
};
use crate::ffi::{
    ARES_NI_LOOKUPHOST, ARES_NI_LOOKUPSERVICE, ARES_NI_NAMEREQD,
    ARES_NI_NUMERICHOST, ARES_SUCCESS, RECORD_TYPE_PTR,
};

/// THE channel: the state the ffi `ChannelData` wraps, and the resolver client
/// the async lifecycles run on. Each lookup uses a `derive`d copy (shared `Rc`s
/// and the same runtime handle).
pub(crate) struct AsyncClient {
    pub config: SysConfig,
    /// A non-owning handle to the channel's unified runtime.
    pub rt: Runtime<c_int>,
    /// The socket table used for this channel's new sockets. Kept outside the
    /// runtime so the default system I/O and custom tables are just two
    /// implementations of the same factory.
    pub factory: Rc<dyn SocketFactory>,
    /// Lazily loaded `/etc/hosts`; already initialized on a lookup copy.
    hosts: OnceCell<Rc<Hosts>>,
    pub default_udp_port: u16,
    pub default_tcp_port: u16,
    pub socket_send_buffer_size: i32,
    pub socket_receive_buffer_size: i32,
    pub local_ip4: u32,
    pub local_ip6: [u8; 16],
    pub local_dev: String,
    /// Channel-wide mutable state, shared by every lookup copy.
    pub shared: Rc<ChannelShared>,
    /// The registered query plugins ([`AsyncClient::add_plugin`]), in run
    /// order; shared by every lookup copy.
    plugins: Vec<Rc<dyn Plugin>>,
    pub sortlist: Vec<SortlistEntry>,
    pub flags: i32,
    /// `ARES_OPT_EDNSPSZ` kept full-width until query construction, where
    /// values above 65535 are rejected with `ARES_EFORMERR`.
    pub ednspsz: i32,
    pub maxtimeout: i32,
    /// Option mask the channel was initialized with; `ares_reinit` preserves
    /// explicitly-set values.
    pub optmask: i32,
    pub lookups: String,
    pub resolvconf_path: String,
    pub hosts_path: String,
    /// `ARES_OPT_UDP_MAX_QUERIES`: max in-flight queries per UDP socket; 0 =
    /// unlimited (upstream default).
    pub udp_max_queries: usize,
    /// The configured servers, in config order, duplicates skipped: resolved
    /// once per server-list change (`servers_changed`) and shared by every
    /// lookup copy, which keeps the list it started with.
    pub servers: Rc<Vec<ServerId>>,
    pub server_failover_retry_chance: u16, // 1/N probability; 0 = disabled
    pub server_failover_retry_delay: u64,  // milliseconds
    /// Conns evicted by a server-list change, dropped by the caller after it
    /// releases the channel state borrow (closing one fires a C callback that
    /// may re-enter the channel).
    pub(crate) pending_drops: RefCell<Vec<DroppedConn>>,
}

/// A pooled conn evicted from a server-list change.
// The conns are held only so they are dropped at the right time.
#[allow(dead_code)]
pub(crate) enum DroppedConn {
    Tcp(Rc<RefCell<TcpConn>>),
    Udp(Rc<RefCell<UdpConn>>),
}

/// The channel's mutable state, shared (one `Rc`) by the channel-owned
/// `AsyncClient` and every `derive`d lookup copy, and by the handles that must
/// outlive a lookup step (probe, UDP lease, qid lease). Each part has its own
/// `RefCell`: borrows of different parts overlap, and none is held across an
/// `.await`.
pub(crate) struct ChannelShared {
    /// Per-server failure counts and probe marks: server selection, failover
    /// and probes all read and update the same view.
    pub health: RefCell<ServerHealth>,
    /// The answer cache (`ARES_OPT_QUERY_CACHE`).
    pub cache: RefCell<QueryCache>,
    /// Shared TCP sockets (parallel lookups to one server share a connection).
    pub tcp_pool: RefCell<TcpPool>,
    /// Shared UDP sockets (parallel lookups to one server share a socket, split
    /// across several once [`udp_max_queries`](AsyncClient::udp_max_queries) is reached).
    pub udp_pool: RefCell<UdpPool>,
    /// The application's server-state callback (`ares_set_server_state_callback`),
    /// installed by the ffi; [`AsyncClient::notify`] calls it directly.
    pub server_state_hook: RefCell<Option<ServerStateHook>>,
    /// The channel's in-flight transaction ids.
    pub qids: RefCell<QidRegistry>,
    /// Channel-owned, nonallocating RNG state (ChaCha12). Seeded once from the
    /// OS; all per-query randomness comes from this instance.
    pub rng: RefCell<rand::rngs::StdRng>,
}

impl ChannelShared {
    pub(crate) fn new() -> Result<Rc<Self>, AresError> {
        use rand::{RngCore, SeedableRng};
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Ok(crate::mem::rc(ChannelShared {
            health: RefCell::new(ServerHealth::default()),
            cache: RefCell::new(QueryCache::default()),
            tcp_pool: RefCell::new(TcpPool::new()),
            udp_pool: RefCell::new(UdpPool::new()),
            server_state_hook: RefCell::new(None),
            qids: RefCell::new(QidRegistry::default()),
            rng: RefCell::new(rand::rngs::StdRng::from_seed(seed)),
        })?)
    }

    pub(crate) fn next_u16(&self) -> u16 {
        use rand::Rng;
        self.rng.borrow_mut().r#gen()
    }
}

impl AsyncClient {
    /// Mint the per-lookup copy every entry shim runs on: clone config and
    /// shared `Rc`s (the server list included).
    pub(crate) fn derive(&self) -> Result<Self, AresError> {
        self.hosts()?;
        self.copy()
    }

    /// Hand the caller the conns evicted by the last server-list change. The
    /// caller drops them after releasing the channel state borrow: closing a
    /// conn fires the socket-state callback, which may re-enter the channel.
    pub(crate) fn take_pending_drops(&self) -> Vec<DroppedConn> {
        std::mem::replace(&mut *self.pending_drops.borrow_mut(), crate::mem::empty_vec())
    }

    /// The per-lookup copy without the lazy hosts load: `derive` minus the
    /// hosts load, for a lookup copy (hosts already loaded) that needs a copy
    /// of its own, e.g. to spawn a failover probe.
    fn copy(&self) -> Result<Self, AresError> {
        let alloc = crate::mem::allocator();
        Ok(AsyncClient {
            config: self.config.try_clone()?,
            rt: self.rt.handle(),
            factory: self.factory.clone(),
            hosts: self.hosts.clone(),
            default_udp_port: self.default_udp_port,
            default_tcp_port: self.default_tcp_port,
            socket_send_buffer_size: self.socket_send_buffer_size,
            socket_receive_buffer_size: self.socket_receive_buffer_size,
            local_ip4: self.local_ip4,
            local_ip6: self.local_ip6,
            local_dev: self.local_dev.clone_in(alloc)?,
            shared: self.shared.clone(),
            plugins: self.plugins.clone_in(alloc)?,
            sortlist: self.sortlist.clone_in(alloc)?,
            flags: self.flags,
            ednspsz: self.ednspsz,
            maxtimeout: self.maxtimeout,
            optmask: self.optmask,
            lookups: self.lookups.clone_in(alloc)?,
            resolvconf_path: self.resolvconf_path.clone_in(alloc)?,
            hosts_path: self.hosts_path.clone_in(alloc)?,
            udp_max_queries: self.udp_max_queries,
            servers: self.servers.clone(),
            server_failover_retry_chance: self.server_failover_retry_chance,
            server_failover_retry_delay: self.server_failover_retry_delay,
            pending_drops: RefCell::new(crate::mem::empty_vec()),
        })
    }

    /// The hosts table; empty only on the channel-owned instance before first use.
    fn hostsfile(&self) -> Option<&Hosts> {
        self.hosts.get().map(|h| &**h)
    }

    /// Hosts lookup honouring ARES_AI_ENVHOSTS (`CARES_HOSTS`); HOSTALIASES
    /// remains on the legacy alias path.
    fn hosts_lookup(
        &self,
        name: &str,
        family: AddressFamily,
        use_env: bool,
    ) -> Result<Option<HostLookup>, AresError> {
        if use_env {
            if let Ok(Some(path)) = fallible_collections2::env::var_in("CARES_HOSTS", crate::mem::allocator()) {
                return match Hosts::from_path(path.as_str()) {
                    Ok(hosts) => hosts.lookup(name, family),
                    Err(e) if e.kind() == std::io::ErrorKind::OutOfMemory => {
                        Err(ARES_ENOMEM.into())
                    }
                    Err(_) => Ok(None),
                };
            }
        }
        match self.hostsfile() {
            Some(hosts) => hosts.lookup(name, family),
            None => Ok(None),
        }
    }

    /// ares_gethostbyname_file: a synchronous hosts-file-only lookup.
    pub(crate) fn gethostbyname_file(&self, name: &str, family: i32) -> Result<Hostent, AresError> {
        hosts_file_lookup(self, name, family).and_then(Hostent::from_lookup)
    }

    /// ARES_FLAG_NORECURSE clears the RD bit in constructed queries.
    pub(crate) fn recursion_desired(&self) -> bool {
        self.flags & ARES_FLAG_NORECURSE == 0
    }

    /// Report a server success/failure to the server-state callback, right
    /// now: it runs inside the task's poll, so callers must not hold a
    /// `RefCell` borrow across this call. The hook is cloned out of its cell
    /// first, so even a callback that replaces itself cannot hit a live borrow.
    /// Upstream reports the server's UDP address for either transport
    /// (`ares_get_server_addr`); the transport is `tcp`. A server no longer in
    /// the list (it changed under the query) is not reported.
    fn fire_server_state_callbacks(&self, server: ServerId, ok: bool, tcp: bool) {
        let hook = *self.shared.server_state_hook.borrow();
        let Some(hook) = hook else { return };
        if self.servers.contains(&server) {
            hook.call(server.udp_addr(), ok, tcp);
        }
    }
}

/// The server-state callback as core sees it: `(server address, ok, tcp)`.
pub(crate) type ServerStateHook = crate::ffi::channel::ServerStateHook;

/// A hostent lifecycle's result plus its timeout count, for `ares_host_callback`.
pub(crate) type HostReply = (Result<Hostent, AresError>, c_int);

/// What the raw (ares_query / ares_send) lifecycle delivers to C.
pub(crate) enum Delivery {
    Raw { result: Result<crate::mem::ByteBuf, c_int>, timeouts: c_int },
}

fn hosts_file_lookup(st: &AsyncClient, name: &str, family: i32) -> Result<HostLookup, AresError> {
    let family_filter = AddressFamily::from_af(family).ok_or(ARES_ENOTFOUND)?;

    let lookup = st.hosts()?.lookup(name, family_filter)?.ok_or(ARES_ENOTFOUND)?;
    if lookup.addrs.is_empty() {
        return Err(ARES_ENOTFOUND.into());
    }
    Ok(lookup)
}

fn no_servers(st: &AsyncClient) -> bool {
    st.config.nameservers.is_empty()
}

/// One `run_reserved_query()`'s result plus its timed-out attempt count.
type QueryOutcome = (Result<crate::mem::ByteBuf, c_int>, c_int);
