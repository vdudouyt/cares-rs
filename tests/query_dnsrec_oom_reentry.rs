//! The cache probe in `ares_query_dnsrec` fires the C callback from its
//! error arms. Match-scrutinee temporaries used to keep the `state` `Ref` and
//! the `cache` `RefMut` alive across that callback, so a re-entrant mutating
//! call from the callback (`ares_set_servers_ports_csv`, allowed by the
//! c-ares re-entrancy contract) hit `BorrowMutError` and aborted the process
//! through the `extern "C"` boundary.
//!
//! The error arm is reachable when the cached reply's clone fails to
//! allocate, which this test forces with a size-matched fault-injecting
//! allocator. Before the guard-hoist fix this test aborts; with it, the
//! callback reports `ARES_ENOMEM` and the re-entrant call succeeds.

use std::ffi::{c_int, c_void, CString};
use std::net::UdpSocket;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cares::ares_options::{
    ares_init_options, ares_options, ARES_OPT_QUERY_CACHE, ARES_OPT_TIMEOUTMS, ARES_OPT_TRIES,
};
use cares::dns_record::ares_dns_record_t;
use cares::error::ARES_ENOMEM;
use cares::*;

const ARES_SUCCESS: c_int = 0;
const T_A: u32 = 1;
const C_IN: u32 = 1;

/// Fault injection: allocations of exactly `FAIL_SIZE` bytes return NULL.
/// Everything else goes through libc, so the test's own storage is unaffected
/// (std uses the system allocator directly).
static FAIL_SIZE: AtomicUsize = AtomicUsize::new(usize::MAX);

unsafe extern "C" fn allocate(size: usize) -> *mut c_void {
    if size == FAIL_SIZE.load(Ordering::SeqCst) {
        return ptr::null_mut();
    }
    unsafe { libc::malloc(size) }
}

unsafe extern "C" fn release(p: *mut c_void) {
    unsafe { libc::free(p) };
}

unsafe extern "C" fn resize(p: *mut c_void, size: usize) -> *mut c_void {
    if size == FAIL_SIZE.load(Ordering::SeqCst) {
        return ptr::null_mut();
    }
    unsafe { libc::realloc(p, size) }
}

/// One cacheable A answer (TTL 600) answering the request's question: the
/// question is echoed verbatim (matching QID/name/type/class), the counts are
/// rewritten to one answer and no OPT, so the reply parses cleanly and the
/// query cache stores it (a nonzero minimum answer TTL).
fn craft_reply(req: &[u8]) -> Vec<u8> {
    // End of the question section: one wire-encoded name + type/class.
    let mut qend = 12;
    loop {
        let len = req[qend];
        if len == 0 {
            qend += 1;
            break;
        }
        qend += 1 + len as usize;
    }
    qend += 4;
    let mut r = Vec::with_capacity(qend + 16);
    r.extend_from_slice(&req[0..qend]);
    r[2] |= 0x80;                 // QR
    r[3] = (r[3] & 0xf0) | 0x80;  // RA, rcode NOERROR
    r[6] = 0;
    r[7] = 1;                      // ancount
    r[8] = 0;
    r[9] = 0;                      // nscount
    r[10] = 0;
    r[11] = 0;                     // arcount
    r.extend_from_slice(&[0xC0, 0x0C]); // answer name points at the question
    r.extend_from_slice(&[0, 1]); // type A
    r.extend_from_slice(&[0, 1]); // class IN
    r.extend_from_slice(&[0, 0, 2, 0x58]); // ttl 600
    r.extend_from_slice(&[0, 4, 127, 1, 2, 3]);
    r
}

/// Run the channel until `done`; returns the reply length the mock server
/// sent (the priming exchange's reply is deterministic).
unsafe fn drive(channel: Channel, server: &UdpSocket, done: &dyn Fn() -> bool) -> Option<usize> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 512];
    let mut reply_len = None;
    while !done() && Instant::now() < deadline {
        while let Ok((n, from)) = server.recv_from(&mut buf) {
            let reply = craft_reply(&buf[..n]);
            let _ = server.send_to(&reply, from);
            reply_len = Some(reply.len());
        }
        let mut socks = [ARES_SOCKET_BAD; ARES_GETSOCK_MAXNUM];
        let bitmask = ares_getsock(channel, socks.as_mut_ptr(), ARES_GETSOCK_MAXNUM as c_int);
        if bitmask == 0 {
            ares_process_fd(channel, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
        }
        for &sock in socks.iter().filter(|&&s| s != ARES_SOCKET_BAD) {
            ares_process_fd(channel, sock, sock);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    reply_len
}

struct Primed {
    done: bool,
    status: c_int,
}

unsafe extern "C" fn prime_cb(arg: *mut c_void, status: c_int, _timeouts: usize, _rec: *const ares_dns_record_t) {
    let out = unsafe { &mut *(arg as *mut Primed) };
    out.done = true;
    out.status = status;
}

struct Reentrant {
    channel: Channel,
    csv: *const libc::c_char,
    outer_done: bool,
    outer_status: c_int,
    reentry_status: c_int,
}

unsafe extern "C" fn outer_cb(arg: *mut c_void, status: c_int, _timeouts: usize, _rec: *const ares_dns_record_t) {
    let st = unsafe { &mut *(arg as *mut Reentrant) };
    st.outer_done = true;
    st.outer_status = status;
    // Disarm the fault so the re-entrant call's own allocations succeed, then
    // re-enter the channel with a mutating API — the call that used to hit
    // the live RefCell borrows and abort.
    FAIL_SIZE.store(usize::MAX, Ordering::SeqCst);
    st.reentry_status = unsafe { ares_set_servers_ports_csv(st.channel, st.csv) };
}

#[test]
#[cfg_attr(miri, ignore = "real reactor: UDP sockets + syscalls; Miri can't run them")]
fn oom_cache_probe_callback_may_reenter_mutating_apis() {
    unsafe {
        assert_eq!(
            ares_library_init_mem(0, Some(allocate), Some(release), Some(resize)),
            ARES_SUCCESS
        );

        let server = UdpSocket::bind("127.0.0.1:0").expect("bind mini server");
        server.set_nonblocking(true).expect("nonblocking");
        let port = server.local_addr().unwrap().port();

        let mut channel: Channel = ptr::null_mut();
        let mut opts: ares_options = std::mem::zeroed();
        opts.qcache_max_ttl = 3600;
        opts.timeout = 2000;
        opts.tries = 1;
        assert_eq!(
            ares_init_options(&mut channel, &opts, ARES_OPT_QUERY_CACHE | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES),
            ARES_SUCCESS
        );
        let csv = CString::new(format!("127.0.0.1:{port}")).unwrap();
        assert_eq!(ares_set_servers_ports_csv(channel, csv.as_ptr()), ARES_SUCCESS);

        // Prime the cache with a real exchange; the reply length observed on
        // the wire is exactly the size of the clone allocation the fault must
        // hit on the cache-hit path.
        let name = CString::new("oom-reentry.example").unwrap();
        let mut primed = Primed { done: false, status: -1 };
        ares_query_dnsrec(
            channel,
            name.as_ptr(),
            C_IN,
            T_A,
            Some(prime_cb),
            &mut primed as *mut Primed as *mut c_void,
            ptr::null_mut(),
        );
        let reply_len = drive(channel, &server, &|| primed.done)
            .expect("the priming exchange must observe its reply");
        assert!(primed.done, "priming query must complete");
        assert_eq!(primed.status, ARES_SUCCESS, "priming query must succeed");

        // Fail exactly the cached reply's clone: the cache probe's error arm
        // fires the callback, which re-enters with a mutating channel API.
        FAIL_SIZE.store(reply_len, Ordering::SeqCst);
        let mut st = Reentrant {
            channel,
            csv: csv.as_ptr(),
            outer_done: false,
            outer_status: -1,
            reentry_status: -1,
        };
        ares_query_dnsrec(
            channel,
            name.as_ptr(),
            C_IN,
            T_A,
            Some(outer_cb),
            &mut st as *mut Reentrant as *mut c_void,
            ptr::null_mut(),
        );
        eprintln!("SYNC_DONE {} STATUS {} REENTRY {}", st.outer_done, st.outer_status, st.reentry_status);
        // The cache probe is synchronous; drive only as a fallback.
        drive(channel, &server, &|| st.outer_done);

        assert!(st.outer_done, "the OOM callback must fire");
        assert_eq!(st.outer_status, ARES_ENOMEM, "the clone failure must surface as ENOMEM");
        assert_eq!(
            st.reentry_status, ARES_SUCCESS,
            "the re-entrant ares_set_servers_ports_csv must succeed (borrows dropped before the callback)"
        );

        FAIL_SIZE.store(usize::MAX, Ordering::SeqCst);
        ares_destroy(channel);
        ares_library_cleanup();
    }
}
