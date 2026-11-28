//! Pure, safe DNS reply/reactor truth tables reused by the async engine, with
//! no I/O: reply classification, search plans, server health, and verdicts.

use crate::mem::{HashMap, String, Vec};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

/// Header-level summary of a DNS reply buffer.
pub struct ReplySummary {
    pub rcode: u8,
    pub ancount: u16,
    pub truncated: bool,
}

/// Classify a reply by its header fields alone. `default_rcode` applies when the
/// buffer is too short; the failover probe passes 0xff so garbage is not success.
pub fn summarize(buf: &[u8], default_rcode: u8) -> ReplySummary {
    ReplySummary {
        rcode: if buf.len() >= 4 { buf[3] & 0x0f } else { default_rcode },
        ancount: if buf.len() >= 8 { u16::from_be_bytes([buf[6], buf[7]]) } else { 0 },
        truncated: is_truncated(buf),
    }
}

pub fn is_truncated(buf: &[u8]) -> bool {
    buf.len() >= 4 && (buf[2] & 0x02) != 0
}

/// Responses and queries too short to compare QIDs are accepted (historical
/// behavior); `is_tcp` skips the 2-byte TCP length prefix on the query.
pub fn qid_matches(resp: &[u8], writebuf: &[u8], is_tcp: bool) -> bool {
    if resp.len() < 2 {
        return true;
    }
    let query_qid_offset = if is_tcp { 2 } else { 0 };
    if writebuf.len() < query_qid_offset + 2 {
        return true;
    }
    let resp_qid = u16::from_be_bytes([resp[0], resp[1]]);
    let query_qid = u16::from_be_bytes([writebuf[query_qid_offset], writebuf[query_qid_offset + 1]]);
    resp_qid == query_qid
}

/// Compare a reply's question section with the query that was sent (upstream
/// `same_questions`): equal question counts and, per question, the same type,
/// class and name. Names compare case-insensitively unless `case_sensitive`
/// (DNS 0x20 over UDP), matching the spoofing defence of that extension.
///
/// `None` means the reply's header or question section is malformed, so the two
/// cannot be compared. Callers must treat that as "not a mismatch" and let the
/// reply reach response parsing, which reports it as `ARES_EBADRESP`: only a
/// well-formed reply that answers a different question may be ignored.
pub fn same_questions(resp: &[u8], query: &[u8], case_sensitive: bool) -> Option<bool> {
    if resp.len() < 12 || query.len() < 12 {
        return None;
    }
    let resp_count = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let query_count = u16::from_be_bytes([query[4], query[5]]) as usize;
    let common = resp_count.min(query_count);
    let mut resp_pos = 12usize;
    let mut query_pos = 12usize;
    let mut equal = resp_count == query_count;

    for _ in 0..common {
        let resp_name = resp_pos;
        let query_name = query_pos;
        resp_pos = skip_name(resp, resp_pos)?;
        query_pos = skip_name(query, query_pos)?;
        let resp_tail = resp.get(resp_pos..resp_pos + 4)?;
        let query_tail = query.get(query_pos..query_pos + 4)?;
        if !name_eq(resp, resp_name, query, query_name, case_sensitive)? {
            equal = false;
        }
        if resp_tail != query_tail {
            equal = false;
        }
        resp_pos += 4;
        query_pos += 4;
    }

    // Validate any remaining questions even when the counts differ, so a
    // malformed section still reports `None` like the old parser.
    for _ in common..resp_count {
        resp_pos = skip_name(resp, resp_pos)?;
        resp.get(resp_pos..resp_pos + 4)?;
        resp_pos += 4;
    }
    for _ in common..query_count {
        query_pos = skip_name(query, query_pos)?;
        query.get(query_pos..query_pos + 4)?;
        query_pos += 4;
    }
    Some(equal)
}

/// Advance past one wire-format name, following only its first compression
/// pointer (the target itself is validated by `name_eq` when needed).
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut labels = 0usize;
    loop {
        let len = *buf.get(pos)? as usize;
        match len & 0xc0 {
            0xc0 => {
                let low = *buf.get(pos.checked_add(1)?)? as usize;
                let target = ((len & 0x3f) << 8) | low;
                let mut reader = NameReader::new(buf, target);
                loop {
                    match reader.next_label()? {
                        Some(_) => {}
                        None => return Some(pos.checked_add(2)?),
                    }
                }
            }
            0 => {
                pos = pos.checked_add(1)?;
                if len == 0 {
                    return Some(pos);
                }
                if len > 63 {
                    return None;
                }
                pos = pos.checked_add(len)?;
                if pos > buf.len() {
                    return None;
                }
            }
            _ => return None,
        }
        labels += 1;
        if labels > 255 {
            return None;
        }
    }
}

/// A borrowed wire-name reader that follows compression pointers on demand.
struct NameReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> NameReader<'a> {
    fn new(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }

    /// Returns `Some(None)` at the root label, `Some(Some(label))` for a label,
    /// and `None` for malformed input. Pointer chains are bounded by the buffer
    /// size so a compression loop cannot spin.
    fn next_label(&mut self) -> Option<Option<&'a [u8]>> {
        for _ in 0..self.buf.len().saturating_add(1) {
            let len = *self.buf.get(self.pos)? as usize;
            match len & 0xc0 {
                0xc0 => {
                    let low = *self.buf.get(self.pos.checked_add(1)?)? as usize;
                    self.pos = ((len & 0x3f) << 8) | low;
                }
                0 => {
                    self.pos += 1;
                    if len == 0 {
                        return Some(None);
                    }
                    if len > 63 {
                        return None;
                    }
                    let end = self.pos.checked_add(len)?;
                    let label = self.buf.get(self.pos..end)?;
                    self.pos = end;
                    return Some(Some(label));
                }
                _ => return None,
            }
        }
        None
    }
}

/// Allocation-free DNS name equality. Compression pointers are followed on
/// either side; labels compare as raw bytes (ASCII case-folded when requested).
fn name_eq(
    a: &[u8],
    a_pos: usize,
    b: &[u8],
    b_pos: usize,
    case_sensitive: bool,
) -> Option<bool> {
    let mut a = NameReader::new(a, a_pos);
    let mut b = NameReader::new(b, b_pos);
    loop {
        match (a.next_label()?, b.next_label()?) {
            (None, None) => return Some(true),
            (Some(a_label), Some(b_label)) => {
                let matches = if case_sensitive {
                    a_label == b_label
                } else {
                    a_label.eq_ignore_ascii_case(b_label)
                };
                if !matches {
                    return Some(false);
                }
            }
            _ => return Some(false),
        }
    }
}

/// RFC 6761: "localhost" or any name under ".localhost".
///
/// Compares on bytes (like [`is_onion_domain`]) so a non-ASCII name can never
/// make us slice a `&str` at a non-UTF-8 boundary and panic.
pub fn is_localhost(name: &str) -> bool {
    let b = name.as_bytes();
    b.eq_ignore_ascii_case(b"localhost")
        || (b.len() >= 10 && b[b.len() - 10..].eq_ignore_ascii_case(b".localhost"))
}

/// RFC 7686: case-insensitive byte suffix match (no alloc/UTF-8 validation,
/// never panics on non-ASCII); tolerates a trailing dot and bare "onion".
pub fn is_onion_domain(name: &str) -> bool {
    let b = name.strip_suffix('.').unwrap_or(name).as_bytes();
    b.len() >= 6 && b[b.len() - 6..].eq_ignore_ascii_case(b".onion") || b.eq_ignore_ascii_case(b"onion")
}

fn append_domain(name: &str, domain: &str) -> Result<String, crate::core::AresError> {
    let mut out = crate::mem::string_from(name)?;
    out.push_str(".")?;
    out.push_str(domain)?;
    Ok(out)
}

/// Ordered names a lookup tries: current name, pending search domains, then a
/// bare-name fallback.
#[derive(Debug)]
pub struct SearchPlan {
    pub base_name: String,
    pub current: String,
    pub domains: Vec<String>,
}

impl SearchPlan {
    /// Trailing dot (or `no_search`) suppresses search; at or above `ndots` the
    /// bare name is tried first, below it the first search domain is appended.
    pub fn for_search(
        name_str: &str,
        ndots: u32,
        search: &[String],
        no_search: bool,
    ) -> Result<Self, crate::core::AresError> {
        let has_trailing_dot = name_str.ends_with('.');
        let name_clean = name_str.strip_suffix('.').unwrap_or(name_str);
        let dot_count = name_clean.chars().filter(|&c| c == '.').count() as u32;

        let mut domains = crate::mem::empty_vec();
        let mut current = crate::mem::string_from(name_clean)?;

        if !has_trailing_dot && !no_search && !search.is_empty() {
            for domain in search {
                domains.push(domain.clone_in(crate::mem::allocator())?)?;
            }
            if dot_count < ndots {
                let first_domain = domains.remove(0)?;
                current = append_domain(name_clean, &first_domain)?;
            }
        }

        Ok(SearchPlan { base_name: crate::mem::string_from(name_clean)?, current, domains })
    }

    /// Move to the next name; the bare base name is tried exactly once.
    pub fn advance(&mut self) -> Result<Option<String>, crate::core::AresError> {
        if !self.domains.is_empty() {
            let next_domain = self.domains.remove(0)?;
            let new_hostname = append_domain(&self.base_name, &next_domain)?;
            self.current = new_hostname.clone_in(crate::mem::allocator())?;
            Ok(Some(new_hostname))
        } else if self.current != self.base_name && !self.base_name.is_empty() {
            let bare_name = self.base_name.clone_in(crate::mem::allocator())?;
            self.current = bare_name.clone_in(crate::mem::allocator())?;
            self.base_name = String::new_in(crate::mem::allocator()); // Prevent infinite recursion
            Ok(Some(bare_name))
        } else {
            Ok(None)
        }
    }

    /// The full ordered candidate list (`current`, then each `advance`).
    pub fn into_names(mut self) -> Result<Vec<String>, crate::core::AresError> {
        let mut names = crate::mem::empty_vec();
        names.push(self.current.clone_in(crate::mem::allocator())?)?;
        while let Some(n) = self.advance()? {
            names.push(n)?;
        }
        Ok(names)
    }
}

pub use libc::{AF_INET, AF_INET6};

/// A / AAAA query rtypes.
pub(crate) const RTYPE_A: u16 = 0x01;
pub(crate) const RTYPE_AAAA: u16 = 0x1c;

/// Header RCODEs (RFC 1035 §4.1.1) that mark a server as failing: it could not
/// or would not answer, so the query fails over (see `ReplySummary::rcode`).
pub(crate) const RCODE_SERVFAIL: u8 = 2;
pub(crate) const RCODE_NOTIMP: u8 = 4;
pub(crate) const RCODE_REFUSED: u8 = 5;

/// A server's identity: its address and both ports, the fields upstream's
/// `ares_server_find` matches on, so a server keeps its identity (and its
/// per-server state) across server-list changes for as long as it stays
/// configured. It keys `ServerHealth`, plugin state and the pools, and is all a
/// lookup needs to connect. A distinct type so it cannot be swapped with the try
/// counters and ids it travels beside.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServerId {
    pub addr: IpAddr,
    pub udp_port: u16,
    pub tcp_port: u16,
    /// IPv6 scope id (`%iface` resolved through `aif_nametoindex`); 0 when
    /// unscoped. Part of the identity: link-local servers on different
    /// interfaces with the same address are distinct.
    pub scope_id: u32,
}

/// A placeholder that matches no configured server (`0.0.0.0`, ports 0), for
/// selection on an empty server list: connecting to it simply finds no server.
impl Default for ServerId {
    fn default() -> Self {
        ServerId {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            udp_port: 0,
            tcp_port: 0,
            scope_id: 0,
        }
    }
}

impl ServerId {
    fn socket_addr(&self, port: u16) -> SocketAddr {
        match self.addr {
            IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, self.scope_id)),
            IpAddr::V4(ip) => SocketAddr::from((ip, port)),
        }
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.socket_addr(self.udp_port)
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.socket_addr(self.tcp_port)
    }

    /// The wildcard local address of the server's family; local-address
    /// options are applied by the socket factory.
    pub fn bind_addr(&self) -> SocketAddr {
        if self.addr.is_ipv6() {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }
    }
}

#[cfg(test)]
impl ServerId {
    /// Test server `n`: `127.0.0.(n + 1)`, port 53 for both transports.
    pub fn test(n: usize) -> Self {
        ServerId {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, n as u8 + 1)),
            scope_id: 0,
            udp_port: 53,
            tcp_port: 53,
        }
    }
}

/// One server's failure bookkeeping.
#[derive(Clone, Copy, Debug, Default)]
struct ServerStats {
    failures: u32,
    last_failure: Option<Instant>,
    /// A probe to this server is in flight (upstream `probe_pending`).
    probing: bool,
}

/// Per-server failure bookkeeping and selection for failover/probing, keyed by
/// stable [`ServerId`] (like upstream's per-`ares_server_t` state): a server
/// that survives a server-list change keeps its stats. `order` is the current
/// list in config order; mutators on an ID that is no longer current (a lookup
/// from before a change) are no-ops.
pub struct ServerHealth {
    order: Vec<ServerId>,
    stats: HashMap<ServerId, ServerStats>,
}

impl Default for ServerHealth {
    fn default() -> Self {
        Self { order: crate::mem::empty_vec(), stats: crate::mem::hash_map() }
    }
}

impl ServerHealth {
    pub fn len(&self) -> usize {
        self.order.len()
    }

    #[allow(dead_code)] // clippy: len() without is_empty()
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Whether `server` is in the current server list.
    pub fn contains(&self, server: ServerId) -> bool {
        self.stats.contains_key(&server)
    }

    /// Adopt a new server list: kept IDs keep their stats, new ones start
    /// healthy, removed ones are dropped.
    pub fn sync(&mut self, order: &[ServerId]) -> Result<(), crate::core::AresError> {
        let mut stats = HashMap::with_capacity_in(order.len(), crate::mem::allocator())?;
        for &id in order {
            stats.insert(id, self.stats.get(&id).copied().unwrap_or_default())?;
        }
        self.order = crate::mem::collect_vec(order.iter().copied())?;
        self.stats = stats;
        Ok(())
    }

    /// `ares_dup`: take `src`'s failure counts position by position (the copy
    /// has the same server list); timestamps and probe marks start cleared.
    pub fn copy_failures_from(&mut self, src: &ServerHealth) {
        for (id, src_id) in self.order.iter().zip(&src.order) {
            let failures = src.stats.get(src_id).map_or(0, |s| s.failures);
            if let Some(s) = self.stats.get_mut(id) {
                s.failures = failures;
            }
        }
    }

    fn failures(&self, server: ServerId) -> u32 {
        self.stats.get(&server).map_or(0, |s| s.failures)
    }

    /// Lowest failure count, tie broken by config order; the first server
    /// (or `ServerId::default()`) when empty.
    pub fn pick_next(&self) -> ServerId {
        let mut best: Option<(u32, ServerId)> = None;
        for &id in &self.order {
            let failures = self.failures(id);
            if best.is_none_or(|(best_f, _)| failures < best_f) {
                best = Some((failures, id));
            }
        }
        best.map(|(_, id)| id).unwrap_or_default()
    }

    /// Lowest-failure server whose failure timestamp expired past `retry_delay`,
    /// excluding `exclude` and servers with a probe already in flight.
    pub fn pick_probe(&self, retry_delay_ms: u64, exclude: ServerId) -> Option<ServerId> {
        let now = Instant::now();
        let retry_delay = Duration::from_millis(retry_delay_ms);
        let mut best: Option<(u32, ServerId)> = None;
        for &id in &self.order {
            let Some(s) = self.stats.get(&id) else { continue };
            if s.failures == 0 || id == exclude || s.probing {
                continue;
            }
            let Some(last_fail) = s.last_failure else { continue };
            if now.duration_since(last_fail) < retry_delay {
                continue; // Not yet expired
            }
            if best.is_none_or(|(best_f, _)| s.failures < best_f) {
                best = Some((s.failures, id));
            }
        }
        best.map(|(_, id)| id)
    }

    /// Count a failure against `server`; `false` when it is no longer current
    /// (server list changed under the query).
    pub fn record_failure(&mut self, server: ServerId) -> bool {
        let Some(s) = self.stats.get_mut(&server) else { return false };
        s.failures += 1;
        s.last_failure = Some(Instant::now());
        true
    }

    /// Mark a probe to `server` as in flight (or finished); unknown IDs are a no-op.
    pub fn set_probing(&mut self, server: ServerId, on: bool) {
        if let Some(s) = self.stats.get_mut(&server) {
            s.probing = on;
        }
    }

    /// Mark `server` healthy; `false` when it is no longer current.
    pub fn record_success(&mut self, server: ServerId) -> bool {
        let Some(s) = self.stats.get_mut(&server) else { return false };
        s.failures = 0;
        s.last_failure = None;
        true
    }
}

#[cfg(test)]
impl ServerHealth {
    /// A fresh healthy list `ServerId::test(0)..ServerId::test(n)`.
    pub fn reset(&mut self, n: usize) {
        self.sync(&crate::mem::collect_vec((0..n).map(ServerId::test)).unwrap()).unwrap();
    }

    pub fn failure_counts(&self) -> Vec<u32> {
        crate::mem::collect_vec(self.order.iter().map(|&id| self.failures(id))).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::vec;

    #[test]
    fn summarize_short_buffers() {
        assert_eq!(summarize(&[], 0).rcode, 0);
        assert_eq!(summarize(&[], 0xff).rcode, 0xff);
        let hdr = [0x12, 0x34, 0x80, 0x03, 0, 1, 0, 2];
        let s = summarize(&hdr, 0);
        assert_eq!(s.rcode, 3);
        assert_eq!(s.ancount, 2);
        assert!(!s.truncated);
        assert!(is_truncated(&[0, 0, 0x02, 0]));
    }

    #[test]
    fn qid_match_rules() {
        let query = [0xab, 0xcd, 1, 0];
        assert!(qid_matches(&[0xab, 0xcd, 0, 0], &query, false));
        assert!(!qid_matches(&[0xab, 0xce, 0, 0], &query, false));
        // TCP query carries a 2-byte length prefix before the QID
        let tcp_query = [0x00, 0x04, 0xab, 0xcd, 1, 0];
        assert!(qid_matches(&[0xab, 0xcd, 0, 0], &tcp_query, true));
        assert!(!qid_matches(&[0xab, 0xce, 0, 0], &tcp_query, true));
        // Too-short response or query: accepted (historical behavior)
        assert!(qid_matches(&[0xab], &query, false));
        assert!(qid_matches(&[0xab, 0xcd], &[0x00], false));
    }

    fn message(questions: &[(&str, u16, u16)]) -> Vec<u8> {
        let mut buf = vec![0x12, 0x34, 0x01, 0x00];
        buf.extend_from_slice(&(questions.len() as u16).to_be_bytes()).unwrap();
        buf.extend_from_slice(&[0; 6]).unwrap();
        for &(name, qtype, qclass) in questions {
            for label in name.split('.').filter(|label| !label.is_empty()) {
                buf.push(label.len() as u8).unwrap();
                buf.extend_from_slice(label.as_bytes()).unwrap();
            }
            buf.push(0).unwrap();
            buf.extend_from_slice(&qtype.to_be_bytes()).unwrap();
            buf.extend_from_slice(&qclass.to_be_bytes()).unwrap();
        }
        buf
    }

    #[test]
    fn same_question_rules() {
        let query = message(&[("example.com", 1, 1)]);
        assert_eq!(same_questions(&query, &query, true), Some(true));
        // Case is ignored without DNS 0x20, but significant with it.
        let upper = message(&[("EXAMPLE.COM", 1, 1)]);
        assert_eq!(same_questions(&upper, &query, false), Some(true));
        assert_eq!(same_questions(&upper, &query, true), Some(false));
        // Type, class and question count must match.
        assert_eq!(same_questions(&message(&[("example.com", 28, 1)]), &query, false), Some(false));
        assert_eq!(same_questions(&message(&[("example.com", 1, 3)]), &query, false), Some(false));
        assert_eq!(same_questions(&message(&[]), &query, false), Some(false));
        assert_eq!(same_questions(&message(&[("other.test", 1, 1)]), &query, false), Some(false));
        assert_eq!(
            same_questions(
                &message(&[("example.com", 1, 1), ("example.com", 1, 1)]),
                &query,
                false,
            ),
            Some(false)
        );
        // A malformed reply cannot be compared: it must not be treated as a
        // mismatch, or response parsing never gets to report EBADRESP.
        assert_eq!(same_questions(&[], &query, false), None);
        assert_eq!(same_questions(&[0xff; 12], &query, false), None);
    }

    #[test]
    fn compressed_question_name_matches_wire_query() {
        let query = message(&[("example.com", 1, 1), ("example.com", 1, 1)]);
        let mut resp = crate::mem::vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in "example.com".split('.') {
            resp.push(label.len() as u8).unwrap();
            resp.extend_from_slice(label.as_bytes()).unwrap();
        }
        resp.push(0).unwrap();
        resp.extend_from_slice(&[0, 1, 0, 1]).unwrap();
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]).unwrap();
        assert_eq!(same_questions(&resp, &query, false), Some(true));

        resp[13] = b'E';
        assert_eq!(same_questions(&resp, &query, false), Some(true));
        assert_eq!(same_questions(&resp, &query, true), Some(false));
    }

    #[test]
    fn search_plan_low_dots_appends_first_domain() {
        let search = crate::mem::collect_vec(["a.com", "b.com"].into_iter().map(|s| crate::mem::string_from(s).unwrap())).unwrap();
        let mut p = SearchPlan::for_search("www", 1, &search, false).unwrap();
        assert_eq!(p.current, "www.a.com");
        assert_eq!(p.advance().unwrap(), Some(crate::mem::string_from("www.b.com").unwrap()));
        assert_eq!(p.advance().unwrap(), Some(crate::mem::string_from("www").unwrap())); // bare-name fallback
        assert_eq!(p.advance().unwrap(), None);
    }

    #[test]
    fn search_plan_high_dots_tries_bare_first() {
        let search = crate::mem::collect_vec(["a.com"].into_iter().map(|s| crate::mem::string_from(s).unwrap())).unwrap();
        let mut p = SearchPlan::for_search("x.y", 1, &search, false).unwrap();
        assert_eq!(p.current, "x.y");
        assert_eq!(p.advance().unwrap(), Some(crate::mem::string_from("x.y.a.com").unwrap()));
        // current != base ("x.y.a.com" vs "x.y") -> bare fallback fires once
        assert_eq!(p.advance().unwrap(), Some(crate::mem::string_from("x.y").unwrap()));
        assert_eq!(p.advance().unwrap(), None);
    }

    #[test]
    fn search_plan_trailing_dot_suppresses_search() {
        let search = crate::mem::collect_vec(["a.com"].into_iter().map(|s| crate::mem::string_from(s).unwrap())).unwrap();
        let mut p = SearchPlan::for_search("www.example.", 1, &search, false).unwrap();
        assert_eq!(p.current, "www.example");
        assert_eq!(p.advance().unwrap(), None);
    }

    #[test]
    fn search_plan_no_search_uses_name_as_is() {
        let search = crate::mem::collect_vec(["a.com"].into_iter().map(|s| crate::mem::string_from(s).unwrap())).unwrap();
        let mut p = SearchPlan::for_search("www", 1, &search, true).unwrap();
        assert_eq!(p.current, "www");
        assert_eq!(p.advance().unwrap(), None);
    }

    #[test]
    fn pick_next_lowest_failures_then_index() {
        let mut h = ServerHealth::default();
        assert_eq!(h.pick_next(), ServerId::default()); // empty -> placeholder
        h.reset(3);
        assert_eq!(h.pick_next(), ServerId::test(0));
        h.record_failure(ServerId::test(0));
        assert_eq!(h.pick_next(), ServerId::test(1));
        h.record_failure(ServerId::test(1));
        h.record_failure(ServerId::test(1));
        assert_eq!(h.pick_next(), ServerId::test(2));
        h.record_success(ServerId::test(0));
        assert_eq!(h.pick_next(), ServerId::test(0));
    }

    #[test]
    fn pick_probe_requires_expired_failure() {
        let mut h = ServerHealth::default();
        h.reset(3);
        assert_eq!(h.pick_probe(0, ServerId::test(0)), None); // no failures anywhere
        h.record_failure(ServerId::test(1));
        // failure recorded just now: not yet expired for a long delay
        assert_eq!(h.pick_probe(60_000, ServerId::test(0)), None);
        // zero delay: immediately eligible
        assert_eq!(h.pick_probe(0, ServerId::test(0)), Some(ServerId::test(1)));
        // the primary server is excluded
        assert_eq!(h.pick_probe(0, ServerId::test(1)), None);
        // a server with a probe already in flight is not probed twice
        h.set_probing(ServerId::test(1), true);
        assert_eq!(h.pick_probe(0, ServerId::test(0)), None);
        h.set_probing(ServerId::test(1), false);
        assert_eq!(h.pick_probe(0, ServerId::test(0)), Some(ServerId::test(1)));
    }

    #[test]
    fn record_out_of_bounds_is_noop() {
        let mut h = ServerHealth::default();
        h.reset(1);
        assert!(!h.record_failure(ServerId::test(5)));
        assert!(!h.record_success(ServerId::test(5)));
        h.set_probing(ServerId::test(5), true); // no panic
        assert_eq!(h.failure_counts(), vec![0]);
    }

    #[test]
    fn matches_onion_domains() {
        assert!(is_onion_domain("dontleak.onion"));
        assert!(is_onion_domain("DontLeak.ONION"));   // case-insensitive
        assert!(is_onion_domain("x.onion."));          // trailing-dot FQDN form
        assert!(is_onion_domain("onion"));             // bare single label
    }

    #[test]
    fn rejects_non_onion_domains() {
        assert!(!is_onion_domain("example.com"));
        assert!(!is_onion_domain("notonion"));          // suffix without the dot
        assert!(!is_onion_domain("onion.example.com")); // .onion not at the end
        assert!(!is_onion_domain(""));
    }

    #[test]
    fn non_ascii_names_do_not_panic() {
        // These byte sequences are exactly what made the old `name[len-6..]`
        // slice panic (len-6 lands inside a multibyte UTF-8 code point).
        assert!(!is_onion_domain("😀😀"));
        assert!(!is_onion_domain("café"));
        assert!(!is_onion_domain("日本語.example"));
        // A non-ASCII name that still ends in .onion is matched without panic.
        assert!(is_onion_domain("café.onion"));
        // The same hazard existed in `is_localhost`; it must not panic either.
        assert!(!is_localhost("😀😀😀"));
        assert!(!is_localhost("café.café"));
    }

    #[test]
    fn localhost_names() {
        assert!(is_localhost("localhost"));
        assert!(is_localhost("LOCALHOST"));
        assert!(is_localhost("foo.localhost"));
        assert!(!is_localhost("localhost.example.com"));
        assert!(!is_localhost("notlocalhost"));
    }
}
