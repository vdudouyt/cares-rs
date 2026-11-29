//! `ares_fds`/`ares_process(fd_set)` must skip descriptors numbered at or
//! above `FD_SETSIZE`: `FD_SET`/`FD_ISSET` index the fixed 1024-bit `fd_set`
//! without bounds checks, so a high fd (custom socket table, raised
//! `RLIMIT_NOFILE`) would write/read out of bounds of the caller's set.
//!
//! A custom socket table hands the reactor a descriptor past the limit
//! without opening one; all callbacks are pure Rust so the test is hermetic.

use std::ffi::{c_int, c_void};
use std::ptr;

use cares::ares_socket::{ares_set_socket_functions, AresSocketFunctions};
use cares::*;

const ARES_SUCCESS: c_int = 0;
/// Past the fixed `fd_set` width (1024 on Linux).
const HIGH_FD: ares_socket_t = 1_500;

/// fd_set viewed as raw bytes (its fields are private in libc).
fn fd_set_bytes(set: &libc::fd_set) -> &[u8] {
    let len = std::mem::size_of::<libc::fd_set>();
    unsafe { std::slice::from_raw_parts(set as *const _ as *const u8, len) }
}

unsafe extern "C" fn fake_asocket(
    _domain: c_int,
    _sock_type: c_int,
    _protocol: c_int,
    _user: *mut c_void,
) -> ares_socket_t {
    HIGH_FD
}

unsafe extern "C" fn fake_aclose(_fd: ares_socket_t, _user: *mut c_void) -> c_int {
    0
}

unsafe extern "C" fn fake_aconnect(
    _fd: ares_socket_t,
    _addr: *const libc::sockaddr,
    _len: libc::socklen_t,
    _user: *mut c_void,
) -> c_int {
    0
}

unsafe extern "C" fn fake_arecvfrom(
    _fd: ares_socket_t,
    _buf: *mut c_void,
    _len: libc::size_t,
    _flags: c_int,
    _from: *mut libc::sockaddr,
    _from_len: *mut libc::socklen_t,
    _user: *mut c_void,
) -> libc::ssize_t {
    // Not ready: the query parks a read waiter on HIGH_FD, which is exactly
    // the state ares_fds must not hand to FD_SET.
    unsafe { *libc::__errno_location() = libc::EWOULDBLOCK };
    -1
}

unsafe extern "C" fn fake_asendv(
    _fd: ares_socket_t,
    vec: *const libc::iovec,
    len: c_int,
    _user: *mut c_void,
) -> libc::ssize_t {
    let mut total = 0usize;
    for i in 0..len.max(0) as usize {
        total += unsafe { *vec.add(i) }.iov_len;
    }
    total as libc::ssize_t
}

struct QueryResult {
    done: bool,
    status: c_int,
}

unsafe extern "C" fn query_cb(
    arg: *mut c_void,
    status: c_int,
    _timeouts: c_int,
    _abuf: *mut u8,
    _alen: c_int,
) {
    let out = unsafe { &mut *(arg as *mut QueryResult) };
    out.done = true;
    out.status = status;
}

#[test]
fn fdset_entry_points_skip_descriptors_past_fd_setsize() {
    unsafe {
        let mut channel: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut channel), ARES_SUCCESS);

        let funcs = AresSocketFunctions {
            asocket: Some(fake_asocket),
            aclose: Some(fake_aclose),
            aconnect: Some(fake_aconnect),
            arecvfrom: Some(fake_arecvfrom),
            asendv: Some(fake_asendv),
        };
        ares_set_socket_functions(channel, &funcs, ptr::null_mut());
        assert_eq!(ares_set_servers_ports_csv(channel, c"127.0.0.1:53".as_ptr()), ARES_SUCCESS);

        // The query's first poll runs synchronously: the packet is "sent" and
        // the recv attempt parks a read waiter on HIGH_FD.
        let mut result = QueryResult { done: false, status: 0 };
        ares_query(
            channel,
            c"high-fd.example".as_ptr(),
            1, /* class IN */
            1, /* type A */
            Some(query_cb),
            &mut result as *mut QueryResult as *mut c_void,
        );

        // Prove the reactor really holds the high descriptor (the exact
        // condition under which the old code called FD_SET(1500)): ares_getsock
        // reports raw fd numbers, no fd_set involved.
        let mut socks = [ARES_SOCKET_BAD; ARES_GETSOCK_MAXNUM];
        let mask = ares_getsock(channel, socks.as_mut_ptr(), ARES_GETSOCK_MAXNUM as c_int);
        assert_ne!(mask, 0, "the query must be waiting on the fake socket");
        assert!(socks.contains(&HIGH_FD), "waiter must be on the high fd");

        // ares_fds: no out-of-bounds FD_SET, and nothing below FD_SETSIZE is
        // set either, so both sets stay all-zero and nfds is 0.
        let mut read_fds: libc::fd_set = std::mem::zeroed();
        let mut write_fds: libc::fd_set = std::mem::zeroed();
        libc::FD_ZERO(&mut read_fds);
        libc::FD_ZERO(&mut write_fds);
        assert_eq!(ares_fds(channel, &mut read_fds, &mut write_fds), 0);
        assert!(
            fd_set_bytes(&read_fds).iter().all(|&b| b == 0),
            "no descriptor may be set in read_fds"
        );
        assert!(
            fd_set_bytes(&write_fds).iter().all(|&b| b == 0),
            "no descriptor may be set in write_fds"
        );

        // ares_process with those sets must not FD_ISSET the high fd either.
        ares_process(channel, &mut read_fds, &mut write_fds);

        ares_cancel(channel);
        assert!(result.done, "cancel must complete the query");
        ares_destroy(channel);
    }
}
