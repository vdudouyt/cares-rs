//! NULL-argument contracts that upstream c-ares defines behavior for and the
//! old cares-rs shims dereferenced instead:
//! - `ares_query(channel, NULL, ...)` reports `ARES_EFORMERR` through the
//!   callback (upstream DefensiveCoding) instead of faulting.
//! - `ares_getaddrinfo(channel, NULL, service, ...)` is the POSIX
//!   service-only lookup (upstream `ares_append_nulladdr`): the wildcard
//!   address with `AI_PASSIVE`, the loopback without, per requested family.
//!
//! Both paths are synchronous and need no network, so the tests are hermetic
//! and Miri-clean.

use std::ffi::{c_int, c_void, CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use cares::*;

const ARES_SUCCESS: c_int = 0;
const ARES_EFORMERR: c_int = 2;

// ---------------------------------------------------------------------------
// ares_query(NULL name)
// ---------------------------------------------------------------------------

struct RawResult {
    done: bool,
    status: c_int,
}

unsafe extern "C" fn raw_cb(arg: *mut c_void, status: c_int, _timeouts: c_int, _buf: *mut u8, _len: c_int) {
    let out = unsafe { &mut *(arg as *mut RawResult) };
    out.done = true;
    out.status = status;
}

#[test]
fn ares_query_null_name_reports_eformerr_through_the_callback() {
    unsafe {
        let mut channel: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut channel), ARES_SUCCESS);
        let mut result = RawResult { done: false, status: 0 };
        ares_query(
            channel,
            ptr::null(),
            1, /* class IN */
            1, /* type A */
            Some(raw_cb),
            &mut result as *mut RawResult as *mut c_void,
        );
        assert!(result.done, "the callback must fire (upstream fires it inline)");
        assert_eq!(result.status, ARES_EFORMERR);
        ares_destroy(channel);
    }
}

// ---------------------------------------------------------------------------
// ares_getaddrinfo(NULL node)
// ---------------------------------------------------------------------------

struct AiNodeView {
    family: c_int,
    addr: Option<IpAddr>,
}

struct AiResult {
    done: bool,
    status: c_int,
    nodes: Vec<AiNodeView>,
}

unsafe extern "C" fn ai_cb(arg: *mut c_void, status: c_int, _timeouts: c_int, ai: *mut ares_addrinfo) {
    let result = unsafe { &mut *(arg as *mut AiResult) };
    result.done = true;
    result.status = status;
    if ai.is_null() {
        return;
    }
    let mut node = unsafe { &*ai }.nodes;
    while !node.is_null() {
        let entry = unsafe { &*node };
        let addr = match entry.ai_family {
            libc::AF_INET => {
                let sa = unsafe { &*(entry.ai_addr as *const libc::sockaddr_in) };
                Some(IpAddr::V4(Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes())))
            }
            libc::AF_INET6 => {
                let sa = unsafe { &*(entry.ai_addr as *const libc::sockaddr_in6) };
                Some(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)))
            }
            _ => None,
        };
        result.nodes.push(AiNodeView { family: entry.ai_family, addr });
        node = entry.ai_next;
    }
    unsafe { ares_freeaddrinfo(ai) };
}

unsafe fn null_node_getaddrinfo(
    channel: Channel,
    service: &CStr,
    ai_flags: c_int,
    ai_family: c_int,
) -> AiResult {
    let hints = ares_addrinfo_hints { ai_flags, ai_family, ai_socktype: libc::SOCK_STREAM, ai_protocol: 0 };
    let mut result = AiResult { done: false, status: 0, nodes: Vec::new() };
    unsafe {
        ares_getaddrinfo(
            channel,
            ptr::null(),
            service.as_ptr(),
            &hints as *const ares_addrinfo_hints,
            Some(ai_cb),
            &mut result as *mut AiResult as *mut c_void,
        );
    }
    assert!(result.done, "the NULL-node path must answer synchronously");
    result
}

#[test]
fn null_node_resolves_the_service_only_lookup() {
    unsafe {
        let mut channel: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut channel), ARES_SUCCESS);
        let service = CString::new("80").unwrap();

        // Without AI_PASSIVE: the loopback of each requested family.
        let r = null_node_getaddrinfo(channel, &service, 0, libc::AF_UNSPEC);
        assert_eq!(r.status, ARES_SUCCESS);
        let addrs: Vec<IpAddr> = r.nodes.iter().filter_map(|n| n.addr).collect();
        assert!(
            addrs.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
            "AF_UNSPEC must include ::1, got {addrs:?}"
        );
        assert!(
            addrs.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "AF_UNSPEC must include 127.0.0.1, got {addrs:?}"
        );

        // With AI_PASSIVE: the wildcard of each requested family.
        let r = null_node_getaddrinfo(channel, &service, ARES_AI_PASSIVE, libc::AF_UNSPEC);
        assert_eq!(r.status, ARES_SUCCESS);
        let addrs: Vec<IpAddr> = r.nodes.iter().filter_map(|n| n.addr).collect();
        assert!(
            addrs.contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            "AI_PASSIVE must include ::, got {addrs:?}"
        );
        assert!(
            addrs.contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            "AI_PASSIVE must include 0.0.0.0, got {addrs:?}"
        );

        // Family filters apply.
        let r = null_node_getaddrinfo(channel, &service, 0, libc::AF_INET);
        assert_eq!(r.status, ARES_SUCCESS);
        assert_eq!(r.nodes.len(), 1);
        assert_eq!(r.nodes[0].family, libc::AF_INET);
        assert_eq!(r.nodes[0].addr, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        let r = null_node_getaddrinfo(channel, &service, ARES_AI_PASSIVE, libc::AF_INET6);
        assert_eq!(r.status, ARES_SUCCESS);
        assert_eq!(r.nodes.len(), 1);
        assert_eq!(r.nodes[0].family, libc::AF_INET6);
        assert_eq!(r.nodes[0].addr, Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));

        ares_destroy(channel);
    }
}
