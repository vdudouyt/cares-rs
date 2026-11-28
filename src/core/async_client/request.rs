//! The single-query engine behind every lookup: `AsyncClient::run_reserved_query()`
//! runs attempts over a [`QueryState`] until one reaches a verdict. Each attempt
//! is a `request()` — connect with failover, send once, wait for this query's
//! response — which reports the server it reached and the [`Response`], takes a
//! failed conn out of service, and decides nothing else. `run_reserved_query()`
//! makes every decision (retry, fail over, deliver), performs its channel side
//! effects (health, server-state callback) and makes every change to the query
//! state, in one place (`run_reserved_query_impl()`). A failover probe runs the same loop with
//! `no_retry` set (`probe()`). Protocol extensions are not handled here: the
//! registered [`Plugin`]s are run at each hook. A child of `async_client`, so it
//! uses the client's private fields and helpers directly.

use super::*;

/// ares_init_options(3): timeouts below 250 ms are raised to 250 ms for the
/// query machinery, while `ares_save_options` still reports the stored value.
const MIN_TIMEOUT_MS: u32 = 250;

/// Return `Pending` once (with the current waker) so the executor can apply a
/// cancel recorded during the current poll, then complete on the next poll.
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

impl AsyncClient {
    // The single-query driver every lookup runs on
    pub(super) async fn run_reserved_query(&self, query: ReservedQuery, cancelled: &Cell<bool>) -> QueryOutcome {
        // A packet over the 16-bit wire length cannot be framed; upstream's TCP
        // writer reports EBADQUERY rather than truncating the length prefix.
        if query.payload.len() > u16::MAX as usize {
            return (Err(ARES_EBADQUERY), 0);
        }
        let q = match self.create_query_state(query) {
            Ok(q) => q,
            Err(e) => return (Err(e.code()), 0),
        };
        self.maybe_spawn_probe(&q);
        self.run_reserved_query_impl(q, cancelled).await
    }

    fn maybe_spawn_probe(&self, q: &QueryState) {
        let chance = q.opts.failover_chance;
        if chance == 0 || !self.shared.next_u16().is_multiple_of(chance) {
            return;
        }
        let Some(server) = self.shared.health.borrow().pick_probe(q.opts.failover_delay, q.server) else { return };
        let Ok(payload) = Vec::from_slice_in(&q.payload, crate::mem::allocator()) else { return };
        let Ok(query) = self.reserve(payload) else { return };
        self.shared.health.borrow_mut().set_probing(server, true);
        let Ok(client) = self.copy() else { return };
        let probe = Probe { query: Some(query), server, shared: self.shared.clone() };
        let _ = self.rt.spawn(client.probe(probe), |_| {});
    }

    async fn probe(self, mut probe: Probe) {
        let Some(query) = probe.query.take() else { return };
        let Ok(mut q) = self.create_query_state(query) else { return };
        q.server = probe.server;
        q.no_retry = true;
        let _ = self.run_reserved_query_impl(q, &Cell::new(false)).await;
    }

    async fn run_reserved_query_impl(&self, mut q: QueryState, cancelled: &Cell<bool>) -> QueryOutcome {
        // Counters only this loop reads and changes (`q.try_count` also feeds
        // the backoff in `request()`, so it lives in the state).
        let mut tries = 0u32; // retries counted against `opts.attempts`
        let mut failover_tries = 0u32; // server-error failovers, against the send budget
        let mut timeouts: c_int = 0; // timed-out attempts, reported to the caller
        loop {
            // A-cancels-AAAA: the sibling answered, so don't (re)send. A reply
            // already in flight is still delivered: this runs between attempts.
            if cancelled.get() {
                return (Err(ARES_ETIMEOUT), timeouts);
            }
            let (server, response) = match self.request(&q).await {
                Ok(exchange) => exchange,
                Err(e) => return (Err(e), timeouts),
            };
            q.server = server;

            let resend = self.plugins_on_reply(&mut q, &response);
            if matches!(response, Response::Rejected) {
                q.rejections += 1;
            }
            if let Some(resend) = resend {
                q.use_tcp |= resend == Resend::OverTcp;
                continue;
            }

            // Decide. A failure yields (counts as a timeout, error on expiry)
            // for the shared failover below; everything else returns or
            // retries right here.
            let (counts_timeout, expire) = match response {
                // Unclaimed: re-send uncounted.
                Response::Rejected => continue,
                Response::Answer(buf) => {
                    let summary = summarize(&buf, 0);
                    // Truncated UDP reply: retry over TCP (IGNTC accepts it as
                    // is). Checked before the rcode, so an error rcode on a
                    // truncated reply still upgrades, and the server is marked
                    // neither good nor bad.
                    if summary.truncated && !q.use_tcp && !q.opts.ignore_tc {
                        q.use_tcp = true;
                        continue;
                    }
                    // NOCHECKRESP passes server-error rcodes through (upstream
                    // still marks the server good and delivers).
                    let server_error = !q.opts.no_check_resp
                        && matches!(summary.rcode, RCODE_SERVFAIL | RCODE_NOTIMP | RCODE_REFUSED);
                    if server_error {
                        // Fail over while the send budget (`nservers * attempts`,
                        // monotonic, so a single server is retried in place) lasts.
                        let next = {
                            let mut health = self.shared.health.borrow_mut();
                            health.record_failure(q.server);
                            (!q.no_retry && (failover_tries as usize + 1) < health.len() * q.opts.attempts as usize)
                                .then(|| health.pick_next())
                        };
                        self.fire_server_state_callbacks(q.server, false, q.use_tcp);
                        if let Some(server) = next {
                            q.server = server;
                            failover_tries += 1;
                            q.try_count += 1;
                            continue;
                        }
                    } else {
                        self.shared.health.borrow_mut().record_success(q.server);
                        self.fire_server_state_callbacks(q.server, true, q.use_tcp);
                    }
                    return (Ok(buf), timeouts);
                }
                // The send itself failed: retry on the next server while the
                // attempt budget lasts.
                Response::SendFailed => {
                    if q.no_retry || tries + 1 >= q.opts.attempts.max(1) {
                        return (Err(ARES_ECONNREFUSED), timeouts);
                    }
                    tries += 1;
                    q.try_count += 1;
                    if self.shared.health.borrow().len() > 1 {
                        self.shared.health.borrow_mut().record_failure(q.server);
                        q.server = self.shared.health.borrow().pick_next();
                    }
                    continue;
                }
                Response::TimedOut => (true, ARES_ETIMEOUT),
                // A dead TCP conn is a counted timeout.
                Response::Unreachable if q.use_tcp => (true, ARES_ETIMEOUT),
                // UDP unreachable is ICMP port-unreachable (upstream issue
                // #819): a critical failure, not a timeout, so the retry is
                // uncounted and expiry reports ECONNREFUSED.
                Response::Unreachable => (false, ARES_ECONNREFUSED),
            };

            // Shared failover: report the server down, then retry on the next
            // server or expire with `expire`.
            self.fire_server_state_callbacks(q.server, false, q.use_tcp);
            if tries >= q.opts.attempts {
                return (Err(expire), timeouts);
            }
            // With several servers the failure counts against this one and the
            // retry moves on; a lone server is retried in place.
            {
                let mut health = self.shared.health.borrow_mut();
                if health.len() > 1 {
                    health.record_failure(q.server);
                    q.server = health.pick_next();
                }
            }
            if q.no_retry {
                return (Err(expire), timeouts);
            }
            tries += 1;
            q.try_count += 1;
            if counts_timeout {
                timeouts += 1;
            }
        }
    }

    /// Per-query state before the first attempt: starting transport, first
    /// server, and the packet as the plugins' `on_start` hooks leave it.
    fn create_query_state(&self, query: ReservedQuery) -> Result<QueryState, AresError> {
        let use_tcp = self.config.options.use_vc;
        let server = self.shared.health.borrow().pick_next();
        let mut payload = Vec::from_slice_in(&query.payload, crate::mem::allocator())?;
        let cx = Ctx { client: self, server, use_tcp, rejections: 0 };
        for plugin in &self.plugins {
            plugin.on_start(&cx, &mut payload);
        }
        Ok(QueryState {
            opts: self.opts(),
            qid: query.lease,
            payload,
            use_tcp,
            server,
            try_count: 0,
            rejections: 0,
            no_retry: false,
        })
    }

    /// Offer an accepted or rejected reply to the plugins; the first to claim
    /// it as a re-send wins (and may have rewritten the query packet).
    fn plugins_on_reply(&self, q: &mut QueryState, response: &Response) -> Option<Resend> {
        let reply = match response {
            Response::Rejected => Reply::Rejected,
            Response::Answer(buf) => Reply::Answer(buf),
            _ => return None,
        };
        let cx = Ctx { client: self, server: q.server, use_tcp: q.use_tcp, rejections: q.rejections };
        self.plugins.iter().find_map(|plugin| plugin.on_reply(&cx, reply, &mut q.payload))
    }

    /// One attempt: connect (with failover) to `q.server`, send once and wait
    /// for this query's response. Returns the server reached (it may differ from
    /// `q.server` after a connect failover) and the [`Response`]; `Err` only when
    /// no conn could be had. Reads the query state, never changes it.
    async fn request(&self, q: &QueryState) -> Result<(ServerId, Response), c_int> {
        // A retry follows a callback (server-state, socket-state) that may have
        // called ares_cancel. Sending immediately here would race that cancel
        // and put a packet on the wire after the application cancelled; give
        // the executor one turn to deliver the abort first. The initial send
        // stays immediate (upstream semantics; hosts such as Node register
        // poll interest only for directions c-ares requested).
        if q.try_count > 0 {
            yield_once().await;
        }

        let tries = if q.no_retry { 1 } else { q.opts.attempts };
        let (mut conn, server) =
            self.connect_with_failover(q.qid.id(), q.server, q.use_tcp, tries)?;

        // The plugins rewrite this send's copy of the packet.
        let cx = Ctx { client: self, server, use_tcp: q.use_tcp, rejections: q.rejections };
        let mut wire = q.payload.clone_in(crate::mem::allocator()).map_err(|_| ARES_ENOMEM)?;
        for plugin in &self.plugins {
            plugin.on_send(&cx, &mut wire)?;
        }
        let deadline = Instant::now()
            + calc_query_timeout(
                q.opts.timeout,
                q.try_count,
                self.servers.len(),
                q.opts.maxtimeout,
                self.shared.next_u16(),
            );
        let sent = if q.use_tcp {
            let framed = frame_tcp(&wire).map_err(|e| e.code())?;
            conn.send(&framed, deadline).await
        } else {
            conn.send(&wire, deadline).await
        };
        if let Err(e) = sent {
            self.discard_conn(server, q.use_tcp, &conn);
            if e.kind() == io::ErrorKind::OutOfMemory { return Err(ARES_ENOMEM); }
            return Ok((server, Response::SendFailed));
        }

        loop {
            let timer = self.rt.timer_at(deadline);
            match recv_reply(&mut conn, timer).await {
                Ok(buf) => {
                    // Not this query's response (wrong id or question), or a
                    // plugin drops it as stray/spoofed: keep listening. A
                    // malformed question is not a mismatch; response parsing
                    // then reports EBADRESP rather than timing out.
                    if !qid_matches(&buf, &q.payload, false)
                        || same_questions(&buf, &wire, false) == Some(false)
                    {
                        continue;
                    }
                    let verdict = self
                        .plugins
                        .iter()
                        .map(|plugin| plugin.on_receive(&cx, &wire, &buf))
                        .find(|&verdict| verdict != ReceiveVerdict::Accept)
                        .unwrap_or(ReceiveVerdict::Accept);
                    match verdict {
                        ReceiveVerdict::Drop => continue,
                        ReceiveVerdict::Reject => return Ok((server, Response::Rejected)),
                        ReceiveVerdict::Accept => return Ok((server, Response::Answer(buf))),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::OutOfMemory => return Err(ARES_ENOMEM),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    if q.use_tcp {
                        return Ok((server, Response::TimedOut));
                    }
                    // If any UDP socket to this server already died, a timeout
                    // is the same unreachable condition (the kernel may
                    // rate-limit ICMP across parallel sockets).
                    if self.optmask & ARES_OPT_EVENT_THREAD != 0 && self.shared.udp_pool.borrow().has_dead(server) {
                        self.discard_conn(server, q.use_tcp, &conn);
                        return Ok((server, Response::Unreachable));
                    }
                    // A retry goes out on a fresh socket (new source port).
                    self.remove_udp_conn(server, &conn);
                    return Ok((server, Response::TimedOut));
                }
                Err(_) => {
                    self.discard_conn(server, q.use_tcp, &conn);
                    return Ok((server, Response::Unreachable));
                }
            }
        }
    }

    /// Take a failed conn out of service: TCP leaves the pool; an event-thread
    /// UDP conn stays pooled but marked dead (so a burst of retries fails fast
    /// instead of each socket waiting for its own ICMP error); otherwise the UDP
    /// conn is retired.
    fn discard_conn(&self, server: ServerId, use_tcp: bool, conn: &Conn) {
        if use_tcp {
            let evicted = self.shared.tcp_pool.borrow_mut().remove(server);
            drop(evicted); // after the borrow: closing may fire C callbacks
        } else if self.optmask & ARES_OPT_EVENT_THREAD != 0 {
            conn.mark_dead();
        } else {
            self.remove_udp_conn(server, conn);
        }
    }
}

/// How one `request()` ended.
enum Response {
    /// This query's answer, accepted by every plugin.
    Answer(crate::mem::ByteBuf),
    /// A genuine reply a plugin rejected: re-send.
    Rejected,
    /// The send itself failed.
    SendFailed,
    /// No response before the deadline.
    TimedOut,
    /// The socket died: EOF or a hard error (for UDP, ICMP port-unreachable,
    /// also assumed on a timeout once a sibling socket to the server died).
    Unreachable,
}

/// What each attempt of one `run_reserved_query()` is built from (upstream
/// `ares_query_t`). `request()` only reads it; `run_reserved_query_impl()` (for a
/// failover probe too) changes it. The loop's own counters (`tries`,
/// `failover_tries`, `timeouts`) are locals there, not fields.
struct QueryState {
    opts: QueryOpts,
    /// The channel-unique transaction id, reserved for the query's whole life.
    qid: QidLease,
    /// The query as sent; plugins may rewrite it (on_start / on_reply).
    payload: crate::mem::ByteBuf,
    /// Starts at ARES_FLAG_USEVC; a TC reply or a plugin upgrades.
    use_tcp: bool,
    server: ServerId,
    /// Upstream `query->try_count`: every retry across servers; drives backoff.
    try_count: u32,
    /// Replies a plugin rejected so far.
    rejections: u32,
    /// A failover probe: one server, no failover or retries.
    no_retry: bool,
}

/// A pending failover probe (see [`AsyncClient::maybe_spawn_probe`]): its packet,
/// target server, and the probe-in-flight mark it clears when dropped, whether
/// it ran to completion or was aborted with the channel.
struct Probe {
    query: Option<ReservedQuery>,
    server: ServerId,
    shared: Rc<ChannelShared>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.shared.health.borrow_mut().set_probing(self.server, false);
    }
}

/// Timeout-biased receive, with a last non-blocking read when the timer and
/// socket readiness land in the same reactor turn: a pending ICMP error must
/// not report as a timeout.
async fn recv_reply(conn: &mut Conn, timer: crate::async_runtime::Timer) -> io::Result<crate::mem::ByteBuf> {
    match conn.recv(timer).await {
        Err(e) if e.kind() == io::ErrorKind::TimedOut => match conn.try_recv() {
            Poll::Ready(result) => result,
            Poll::Pending => Err(e),
        },
        other => other,
    }
}

// ---- Transport helpers: connection checkout, timeouts ----

impl AsyncClient {
    /// The retry/timeout knobs an async lifecycle needs.
    pub(super) fn opts(&self) -> QueryOpts {
        QueryOpts {
            attempts: self.config.options.attempts,
            // ares_init_options(3) documents a 250 ms minimum effective
            // timeout; the stored/saved option keeps the caller's value.
            timeout: Duration::from_millis(u64::from(
                self.config.options.timeout_ms.max(MIN_TIMEOUT_MS),
            )),
            maxtimeout: (self.maxtimeout > 0)
                .then(|| Duration::from_millis(self.maxtimeout as u64)),
            failover_chance: self.server_failover_retry_chance,
            failover_delay: self.server_failover_retry_delay,
            ignore_tc: self.flags & ARES_FLAG_IGNTC != 0,
            no_check_resp: self.flags & ARES_FLAG_NOCHECKRESP != 0,
        }
    }

    /// Remove a dead/timed-out shared UDP conn so the next attempt opens a fresh
    /// socket. The `Rc` drops after the pool borrow ends (it may close a socket).
    fn remove_udp_conn(&self, server: ServerId, conn: &Conn) {
        let Some(c) = conn.shared_udp_handle() else { return };
        let retired = self.shared.udp_pool.borrow_mut().remove(server, &c);
        drop(retired);
    }

    /// Check out a pooled conn (or open one) to the `preferred` server, failing
    /// over to the healthiest other server when a socket cannot be created, for
    /// up to `tries` servers. Returns the conn and the server it reached, or
    /// `None` once the budget is spent. Shared conns open an inbox slot for `qid`.
    fn connect_with_failover(&self, qid: u16, preferred: ServerId, use_tcp: bool, tries: u32) -> Result<(Conn, ServerId), c_int> {
        let stayopen = self.flags & ARES_FLAG_STAYOPEN != 0;
        let event_driven = self.optmask & ARES_OPT_EVENT_THREAD != 0;
        let mut s = preferred;
        for _ in 0..tries.max(1) {
            if !self.servers.contains(&s) {
                break;
            }
            // A lookup from before a server-list change may still reach a server
            // that left the list: use its conn unpooled, so none lingers there.
            let current = self.shared.health.borrow().contains(s);
            let conn = if use_tcp {
                // Checkout-then-release: no pool guard is live while the C socket
                // callbacks fire during creation, nor while `Conn::shared` borrows.
                let pooled = self.shared.tcp_pool.borrow().get(s);
                let checked_out = pooled.map(Ok).unwrap_or_else(|| -> io::Result<_> {
                    let sock = self.rt.create_custom_socket(SocketKind::Tcp, s.bind_addr(), self.factory.clone())?;
                    // `connect` runs the create callback and is optimistic for
                    // EINPROGRESS; a refusal fails this attempt, so the socket
                    // is dropped instead of pooled and the loop moves on.
                    sock.get_ref().connect(s.tcp_addr())?;
                    let c = TcpConn::new(sock)?;
                    if current {
                        let replaced = self.shared.tcp_pool.borrow_mut().insert(s, c.clone())?;
                        drop(replaced); // after the borrow: closing may fire C callbacks
                    }
                    Ok(c)
                });
                checked_out.and_then(|c| Conn::shared(c, qid).map_err(Into::into))
            } else {
                // Checkout an existing shared datagram conn (pruning idle ones when
                // not staying open), or create one if `udp_max_queries` is hit.
                // Creation runs with the pool unborrowed so C callbacks fire cleanly.
                let (pooled, retired) = {
                    let mut pool = self.shared.udp_pool.borrow_mut();
                    pool.pick_or_none(s, self.udp_max_queries, stayopen)?
                };
                drop(retired);
                let checked_out = pooled.map(Ok).unwrap_or_else(|| -> io::Result<_> {
                    let sk = self.rt.create_custom_socket(SocketKind::Udp, s.bind_addr(), self.factory.clone())?;
                    // A create-callback refusal drops this socket (never
                    // pooled) and the failover loop retries with a fresh one.
                    sk.get_ref().connect(s.udp_addr())?;
                    let c = UdpConn::new(sk, event_driven)?;
                    if current {
                        self.shared.udp_pool.borrow_mut().insert(s, c.clone())?;
                    }
                    Ok(c)
                });
                checked_out.and_then(|c| -> io::Result<Conn> {
                    let conn = Conn::shared_udp(c, qid)?;
                    Ok(if current {
                        conn.with_udp_lease(self.shared.clone(), s, stayopen, self.udp_max_queries)
                    } else {
                        conn
                    })
                })
            };
            match conn {
                Ok(conn) => return Ok((conn, s)),
                Err(e) if e.kind() == io::ErrorKind::OutOfMemory => return Err(ARES_ENOMEM),
                Err(_) => {},
            }
            if self.shared.health.borrow().len() > 1 {
                self.shared.health.borrow_mut().record_failure(s);
                s = self.shared.health.borrow().pick_next();
            }
        }
        Err(ARES_ECONNREFUSED)
    }
}

/// The retry/timeout knobs a query needs, snapshotted at launch.
#[derive(Clone, Copy)]
pub(crate) struct QueryOpts {
    pub attempts: u32,
    pub timeout: Duration,
    pub maxtimeout: Option<Duration>,
    pub failover_chance: u16,
    pub failover_delay: u64,
    pub ignore_tc: bool,
    pub no_check_resp: bool,
}

/// Upstream `ares_calc_query_timeout`: base timeout doubled per full server
/// round, capped by ARES_OPT_MAXTIMEOUTMS, jittered into [0.5, 1.0]× for retries.
/// Never below the base.
fn calc_query_timeout(
    base: Duration,
    try_count: u32,
    nservers: usize,
    maxtimeout: Option<Duration>,
    jitter: u16,
) -> Duration {
    let mut timeout = base;
    let rounds = (try_count as usize)
        .checked_div(nservers)
        .unwrap_or(0);
    if rounds > 0 {
        let factor = 1u32.checked_shl(rounds as u32).unwrap_or(u32::MAX);
        timeout = timeout.saturating_mul(factor);
        if let Some(max) = maxtimeout.filter(|m| !m.is_zero()) {
            if timeout > max {
                timeout = max;
            }
        }
        // Jitter: r / u16::MAX * 0.5 subtracted (upstream float arithmetic).
        let delta_multiplier = (jitter as f64 / u16::MAX as f64) * 0.5;
        timeout = timeout.mul_f64(1.0 - delta_multiplier);
    }
    if timeout < base {
        timeout = base;
    }
    timeout
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::vec;
    use std::net::SocketAddr;

    fn qid_of(payload: &[u8]) -> u16 {
        u16::from_be_bytes([payload[0], payload[1]])
    }

    struct TestSock;
    impl crate::async_runtime::socket::Socket for TestSock {
        fn as_raw_fd(&self) -> i32 {
            21
        }
        fn connect(&self, _addr: SocketAddr) -> io::Result<()> {
            Ok(())
        }
        fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
        fn send(&self, data: &[u8]) -> io::Result<usize> {
            Ok(data.len())
        }
    }

    struct TestFactory;
    impl SocketFactory for TestFactory {
        fn create_udp(&self, _bind: SocketAddr) -> io::Result<Rc<dyn crate::async_runtime::socket::Socket>> {
            Ok(crate::mem::rc_socket(TestSock)?)
        }
        fn create_tcp(&self, _bind: SocketAddr) -> io::Result<Rc<dyn crate::async_runtime::socket::Socket>> {
            Ok(crate::mem::rc_socket(TestSock)?)
        }
    }

    /// Concurrent queries get distinct channel-wide ids stamped on their
    /// payloads, share one UDP socket without clashing, and free the id on drop.
    #[test]
    fn reserved_qids_are_unique_and_share_a_socket() {
        let config = SysConfig {
            nameservers: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), None)],
            ..SysConfig::default()
        };
        let client = AsyncClient::build(config, crate::mem::rc_factory(TestFactory).unwrap(), 53, 53, Runtime::try_new().unwrap()).unwrap();

        let payload = || ByteBuf::from(crate::mem::vec_from_array([0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
        let first = client.reserve(payload()).expect("first reserve");
        let second = client.reserve(payload()).expect("second reserve");
        assert_ne!(first.qid(), second.qid());
        assert_eq!(qid_of(&first.payload), first.qid(), "the reserved id is stamped");
        assert_eq!(qid_of(&second.payload), second.qid());

        let (conn_a, _) = client.connect_with_failover(first.qid(), ServerId::test(0), false, 1).expect("first checkout");
        let (conn_b, _) = client.connect_with_failover(second.qid(), ServerId::test(0), false, 1).expect("second checkout");
        let shared = conn_a.shared_udp_handle().expect("pooled UDP");
        assert!(Rc::ptr_eq(&shared, &conn_b.shared_udp_handle().expect("pooled UDP")), "one shared socket");
        assert!(shared.borrow().has_waiter(first.qid()) && shared.borrow().has_waiter(second.qid()));

        drop(conn_a);
        drop(conn_b);
        assert_eq!(client.shared.qids.borrow().len(), 2, "ids stay reserved while the queries live");
        drop(first);
        assert_eq!(client.shared.qids.borrow().len(), 1);
    }

    #[test]
    fn query_timeout_doubles_per_round_and_caps() {
        let base = Duration::from_millis(100);
        // First attempt: exactly the base timeout.
        assert_eq!(calc_query_timeout(base, 0, 2, None, 0), base);
        // After one full round: 2x, jittered into [1x, 2x].
        let t = calc_query_timeout(base, 2, 2, None, u16::MAX / 2);
        assert!(t >= Duration::from_millis(100) && t <= Duration::from_millis(200));
        // Two rounds: 4x, capped at 250ms, jittered into [125, 250].
        let t = calc_query_timeout(base, 4, 2, Some(Duration::from_millis(250)), u16::MAX / 2);
        assert!(t >= Duration::from_millis(125) && t <= Duration::from_millis(250));
        // A cap below the base never reduces the base timeout.
        let t = calc_query_timeout(base, 0, 1, Some(Duration::from_millis(10)), 0);
        assert_eq!(t, base);
    }
}
