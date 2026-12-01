//! Hermetic memory-safety suite (also run under Miri): in-memory DNS messages
//! only, exercising every alloc/free path without sockets, files, or syscalls.

use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString};
use std::ptr;

use cares::ares_data::{ares_free_data, AresAddrPortNode, AresNaptrReply};
use cares::ares_options::{ares_destroy_options, ares_options, ares_save_options};
use cares::ares_socket::{ares_set_socket_functions_ex, AresSocketFunctionsEx};
use cares::dns_record::*;
use cares::error::{ares_strerror, ARES_EBADRESP};
use cares::*;

const ARES_SUCCESS: c_int = 0;
const AF_INET: c_int = libc::AF_INET;
const AF_INET6: c_int = libc::AF_INET6;

const T_A: u16 = 1;
const T_NS: u16 = 2;
const T_SOA: u16 = 6;
const T_PTR: u16 = 12;
const T_MX: u16 = 15;
const T_TXT: u16 = 16;
const T_AAAA: u16 = 28;
const T_SRV: u16 = 33;
const T_NAPTR: u16 = 35;

fn encode_name(buf: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

fn name_bytes(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    encode_name(&mut v, name);
    v
}

/// Answer RR whose owner name points to the question at offset 12.
fn rr(rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut v = vec![0xC0, 0x0C];
    v.extend_from_slice(&rtype.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&60u32.to_be_bytes());
    v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    v.extend_from_slice(rdata);
    v
}

fn response(qname: &str, qtype: u16, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x1234u16.to_be_bytes());
    b.extend_from_slice(&0x8180u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut b, qname);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    for a in answers {
        b.extend_from_slice(a);
    }
    b
}

#[test]
fn parse_a_reply_single_and_free() {
    let buf = response("example.com", T_A, &[rr(T_A, &[93, 184, 216, 34])]);
    unsafe {
        let mut he: *mut libc::hostent = ptr::null_mut();
        let rc =
            ares_parse_a_reply(buf.as_ptr(), buf.len() as c_int, &mut he, ptr::null_mut(), ptr::null_mut());
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!he.is_null());
        ares_free_hostent(he);
    }
}

#[test]
fn parse_a_reply_multi_with_addrttls_and_free() {
    let buf = response("example.com", T_A, &[rr(T_A, &[10, 0, 0, 1]), rr(T_A, &[10, 0, 0, 2])]);
    unsafe {
        let mut he: *mut libc::hostent = ptr::null_mut();
        let mut ttls: [ares_addrttl; 4] = std::mem::zeroed();
        let mut n: c_int = 4;
        let rc = ares_parse_a_reply(buf.as_ptr(), buf.len() as c_int, &mut he, ttls.as_mut_ptr(), &mut n);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!he.is_null());
        assert_eq!(n, 2, "both A records reported in the addrttl out-array");
        ares_free_hostent(he);
    }
}

#[test]
fn parse_aaaa_reply_and_free() {
    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let buf = response("example.com", T_AAAA, &[rr(T_AAAA, &v6)]);
    unsafe {
        let mut he: *mut libc::hostent = ptr::null_mut();
        let rc = ares_parse_aaaa_reply(
            buf.as_ptr(),
            buf.len() as c_int,
            &mut he,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!he.is_null());
        ares_free_hostent(he);
    }
}

#[test]
fn parse_ns_reply_and_free() {
    let buf = response("example.com", T_NS, &[rr(T_NS, &name_bytes("ns1.example.com"))]);
    unsafe {
        let mut he: *mut libc::hostent = ptr::null_mut();
        let rc = ares_parse_ns_reply(buf.as_ptr(), buf.len() as c_int, &mut he);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!he.is_null());
        ares_free_hostent(he);
    }
}

#[test]
fn parse_ptr_reply_and_free() {
    let buf = response("1.0.0.127.in-addr.arpa", T_PTR, &[rr(T_PTR, &name_bytes("host.example.com"))]);
    let addr: [u8; 4] = [127, 0, 0, 1];
    unsafe {
        let mut he: *mut libc::hostent = ptr::null_mut();
        let rc = ares_parse_ptr_reply(
            buf.as_ptr(),
            buf.len() as c_int,
            addr.as_ptr() as *const c_void,
            4,
            AF_INET,
            &mut he,
        );
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!he.is_null());
        ares_free_hostent(he);
    }
}

#[test]
fn parse_ptr_reply_without_address() {
    // pycares calls ares_parse_ptr_reply(NULL, 0, AF_UNSPEC) and expects the
    // names/aliases back; upstream permits a missing address.
    let buf = response("1.0.0.127.in-addr.arpa", T_PTR, &[rr(T_PTR, &name_bytes("host.example.com"))]);
    unsafe {
        let mut he: *mut libc::hostent = ptr::null_mut();
        let rc = ares_parse_ptr_reply(
            buf.as_ptr(),
            buf.len() as c_int,
            ptr::null(),
            0,
            libc::AF_UNSPEC,
            &mut he,
        );
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!he.is_null());
        let host = &*he;
        assert_eq!(CStr::from_ptr(host.h_name).to_str().unwrap(), "host.example.com");
        assert!(!host.h_aliases.is_null());
        assert_eq!(CStr::from_ptr(*host.h_aliases).to_str().unwrap(), "host.example.com");
        assert!((*host.h_aliases.add(1)).is_null());
        assert_eq!(host.h_length, 0, "no address was supplied");
        assert!(!host.h_addr_list.is_null());
        assert!((*host.h_addr_list).is_null());
        ares_free_hostent(he);
    }
}

#[test]
fn parse_srv_reply_without_srv_answers_writes_null_out() {
    // A non-empty answer section with no SRV records: upstream returns
    // ARES_SUCCESS and *out == NULL. Node's resolveAny path calls this for
    // every ANY response and dereferences the out-list on success.
    //
    // Prefill with a non-null dangling pointer so a missing write fails
    // deterministically under both plain `cargo test` and Miri (a MaybeUninit
    // slot only catches it reliably under Miri).
    let buf = response("example.com", T_SRV, &[rr(T_A, &[1, 2, 3, 4])]);
    let mut out: *mut cares::ares_data::AresSrvReply =
        std::ptr::NonNull::dangling().as_ptr();
    let rc = unsafe {
        ares_parse_srv_reply(buf.as_ptr(), buf.len() as c_int, &mut out)
    };
    assert_eq!(rc, ARES_SUCCESS);
    assert!(out.is_null(), "success must write a NULL out-list");
}

#[test]
fn parse_error_clears_out_pointer() {
    // Upstream clears the out parameter before parsing; an error must not
    // leave a caller sentinel (or uninitialized stack slot) in place.
    let mut out: *mut cares::ares_data::AresSrvReply =
        std::ptr::NonNull::dangling().as_ptr();
    let buf = [0u8; 12];
    let rc = unsafe {
        ares_parse_srv_reply(buf.as_ptr(), -1, &mut out)
    };
    assert_eq!(rc, ARES_EBADRESP);
    assert!(out.is_null());
}

// The optional extended-table interface callbacks are user code. They must be
// callable while the CSV helpers are running, including if they re-enter a
// factory-mutating channel API. Previously both CSV paths held a live
// `RefCell` borrow of the socket factory across the callback (panic/abort).
unsafe extern "C" fn reenter_asocket(_domain: c_int, _ty: c_int, _proto: c_int, _user: *mut c_void) -> c_int {
    -1
}
unsafe extern "C" fn reenter_aclose(_fd: c_int, _user: *mut c_void) -> c_int { 0 }
unsafe extern "C" fn reenter_asetsockopt(_fd: c_int, _opt: c_uint, _val: *const c_void, _len: libc::socklen_t, _user: *mut c_void) -> c_int { -1 }
unsafe extern "C" fn reenter_aconnect(_fd: c_int, _addr: *const libc::sockaddr, _len: libc::socklen_t, _flags: c_uint, _user: *mut c_void) -> c_int { -1 }
unsafe extern "C" fn reenter_arecvfrom(_fd: c_int, _buf: *mut c_void, _len: libc::size_t, _flags: c_int, _addr: *mut libc::sockaddr, _alen: *mut libc::socklen_t, _user: *mut c_void) -> libc::ssize_t { -1 }
unsafe extern "C" fn reenter_asendto(_fd: c_int, _buf: *const c_void, _len: libc::size_t, _flags: c_int, _addr: *const libc::sockaddr, _alen: libc::socklen_t, _user: *mut c_void) -> libc::ssize_t { -1 }

unsafe extern "C" fn reenter_aif_nametoindex(_name: *const c_char, user: *mut c_void) -> c_uint {
    // Re-enter the channel while the CSV parser is calling the adapter.
    unsafe { ares_set_socket_callback(user as Channel, None, ptr::null_mut()) };
    7
}

unsafe extern "C" fn reenter_aif_indextoname(_index: c_uint, _buf: *mut c_char, _len: libc::size_t, user: *mut c_void) -> *const c_char {
    unsafe { ares_set_socket_callback(user as Channel, None, ptr::null_mut()) };
    c"reenter".as_ptr()
}

#[test]
fn aif_interface_callbacks_may_reenter_the_channel() {
    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut ch), ARES_SUCCESS);
        let funcs = AresSocketFunctionsEx {
            version: 1,
            flags: 0,
            asocket: Some(reenter_asocket),
            aclose: Some(reenter_aclose),
            asetsockopt: Some(reenter_asetsockopt),
            aconnect: Some(reenter_aconnect),
            arecvfrom: Some(reenter_arecvfrom),
            asendto: Some(reenter_asendto),
            agetsockname: None,
            abind: None,
            aif_nametoindex: Some(reenter_aif_nametoindex),
            aif_indextoname: Some(reenter_aif_indextoname),
        };
        assert_eq!(ares_set_socket_functions_ex(ch, &funcs, ch as *mut c_void), ARES_SUCCESS);
        let csv = CString::new("[fe80::1%reenter]:53").unwrap();
        assert_eq!(ares_set_servers_ports_csv(ch, csv.as_ptr()), ARES_SUCCESS);
        let out = ares_get_servers_csv(ch);
        assert!(!out.is_null());
        ares_free_string(out as *mut c_void);
        ares_destroy(ch);
    }
}

#[test]
fn get_servers_empty_is_success_with_null() {
    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut ch), ARES_SUCCESS);
        let empty = CString::new("").unwrap();
        assert_eq!(ares_set_servers_csv(ch, empty.as_ptr()), ARES_SUCCESS);

        let mut nodes: *mut ares_addr_node =
            std::ptr::NonNull::dangling().as_ptr();
        assert_eq!(ares_get_servers(ch, &mut nodes), ARES_SUCCESS);
        assert!(nodes.is_null());

        let mut pnodes: *mut AresAddrPortNode =
            std::ptr::NonNull::dangling().as_ptr();
        assert_eq!(ares_get_servers_ports(ch, &mut pnodes), ARES_SUCCESS);
        assert!(pnodes.is_null());

        ares_destroy(ch);
    }
}

#[test]
fn parse_txt_reply_and_free() {
    let rdata = [0x05u8, b'h', b'e', b'l', b'l', b'o'];
    let buf = response("example.com", T_TXT, &[rr(T_TXT, &rdata)]);
    unsafe {
        let mut out: *mut c_void = ptr::null_mut();
        let rc = ares_parse_txt_reply(buf.as_ptr(), buf.len() as c_int, &mut out as *mut _ as *mut *mut _);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!out.is_null());
        ares_free_data(out); // exercises the NUL-terminated TXT Drop chain
    }
}

#[test]
fn parse_mx_reply_and_free() {
    let mut rdata = vec![0x00u8, 0x0A];
    rdata.extend(name_bytes("mail.example.com"));
    let buf = response("example.com", T_MX, &[rr(T_MX, &rdata)]);
    unsafe {
        let mut out: *mut c_void = ptr::null_mut();
        let rc = ares_parse_mx_reply(buf.as_ptr(), buf.len() as c_int, &mut out as *mut _ as *mut *mut _);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!out.is_null());
        ares_free_data(out);
    }
}

#[test]
fn parse_srv_reply_and_free() {
    let mut rdata = vec![0x00u8, 0x0A, 0x00, 0x05, 0x00, 0x50];
    rdata.extend(name_bytes("srv.example.com"));
    let buf = response("example.com", T_SRV, &[rr(T_SRV, &rdata)]);
    unsafe {
        let mut out: *mut c_void = ptr::null_mut();
        let rc = ares_parse_srv_reply(buf.as_ptr(), buf.len() as c_int, &mut out as *mut _ as *mut *mut _);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!out.is_null());
        ares_free_data(out);
    }
}

/// NAPTR rdata: order, preference, three character-strings, then the
/// `<domain-name>` replacement (encoded by `replacement`).
fn naptr_rdata(order: u16, preference: u16, flags: &str, service: &str, regexp: &str, replacement: &[u8]) -> Vec<u8> {
    let mut v = order.to_be_bytes().to_vec();
    v.extend_from_slice(&preference.to_be_bytes());
    for s in [flags, service, regexp] {
        v.push(s.len() as u8);
        v.extend_from_slice(s.as_bytes());
    }
    v.extend_from_slice(replacement);
    v
}

#[test]
fn parse_naptr_reply_expands_multi_label_replacement() {
    // RFC 2915: the replacement is a <domain-name>, not a character-string;
    // a multi-label value must be delivered whole rather than truncated to
    // its first label.
    let rdata = naptr_rdata(100, 10, "S", "SIP+D2U", "!^.*$!sip:example.com!", &name_bytes("replace.example.com"));
    let buf = response("example.com", T_NAPTR, &[rr(T_NAPTR, &rdata)]);
    unsafe {
        let mut out: *mut AresNaptrReply = ptr::null_mut();
        let rc = ares_parse_naptr_reply(buf.as_ptr(), buf.len() as c_int, &mut out);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!out.is_null());
        assert_eq!(
            CStr::from_ptr((*out).replacement).to_bytes(),
            b"replace.example.com",
            "the multi-label replacement must survive whole"
        );
        assert_eq!((*out).order, 100);
        assert_eq!((*out).preference, 10);
        ares_free_data(out.cast());
    }
}

#[test]
fn parse_naptr_reply_follows_compressed_replacement() {
    // A compression pointer inside the replacement is relative to the message
    // start (upstream ares_expand_name): here it names the question itself.
    let rdata = naptr_rdata(100, 10, "S", "SIP+D2U", "!^.*$!sip:example.com!", &[0xC0, 0x0C]);
    let buf = response("example.com", T_NAPTR, &[rr(T_NAPTR, &rdata)]);
    unsafe {
        let mut out: *mut AresNaptrReply = ptr::null_mut();
        let rc = ares_parse_naptr_reply(buf.as_ptr(), buf.len() as c_int, &mut out);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!out.is_null());
        assert_eq!(
            CStr::from_ptr((*out).replacement).to_bytes(),
            b"example.com",
            "the compressed replacement must resolve against the message"
        );
        ares_free_data(out.cast());
    }
}

#[test]
fn parse_soa_reply_and_free() {
    let mut rdata = Vec::new();
    rdata.extend(name_bytes("ns1.example.com"));
    rdata.extend(name_bytes("hostmaster.example.com"));
    rdata.extend_from_slice(&1u32.to_be_bytes());
    rdata.extend_from_slice(&3600u32.to_be_bytes());
    rdata.extend_from_slice(&600u32.to_be_bytes());
    rdata.extend_from_slice(&86400u32.to_be_bytes());
    rdata.extend_from_slice(&60u32.to_be_bytes());
    let buf = response("example.com", T_SOA, &[rr(T_SOA, &rdata)]);
    unsafe {
        let mut out: *mut c_void = ptr::null_mut();
        let rc = ares_parse_soa_reply(buf.as_ptr(), buf.len() as c_int, &mut out as *mut _ as *mut *mut _);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!out.is_null());
        ares_free_data(out);
    }
}

#[test]
fn dns_record_create_write_parse_duplicate_free() {
    unsafe {
        let mut rec = ptr::null_mut();
        assert_eq!(ares_dns_record_create(&mut rec, 0x1234, 0, 0, 0), ARES_SUCCESS);
        assert!(!rec.is_null());

        let qname = CString::new("example.com").unwrap();
        assert_eq!(ares_dns_record_query_add(rec, qname.as_ptr(), T_A as u32, 1), ARES_SUCCESS);

        let mut rr_ptr = ptr::null_mut();
        assert_eq!(
            ares_dns_record_rr_add(&mut rr_ptr, rec, ARES_SECTION_ANSWER, qname.as_ptr(), T_A as u32, 1, 60),
            ARES_SUCCESS
        );
        let addr = libc::in_addr { s_addr: u32::from_ne_bytes([93, 184, 216, 34]) };
        assert_eq!(ares_dns_rr_set_addr(rr_ptr, ARES_RR_A_ADDR, &addr), ARES_SUCCESS);

        let mut buf: *mut u8 = ptr::null_mut();
        let mut buflen: libc::size_t = 0;
        assert_eq!(ares_dns_write(rec, &mut buf, &mut buflen), ARES_SUCCESS);
        assert!(!buf.is_null() && buflen > 12);

        let mut rec2 = ptr::null_mut();
        assert_eq!(ares_dns_parse(buf, buflen, 0, &mut rec2), ARES_SUCCESS);
        assert!(!rec2.is_null());

        let rec3 = ares_dns_record_duplicate(rec);
        assert!(!rec3.is_null());

        ares_dns_record_destroy(rec3);
        ares_dns_record_destroy(rec2);
        ares_dns_record_destroy(rec);
        ares_free_string(buf as *mut c_void);
    }
}

#[test]
fn expand_name_and_free() {
    let mut msg = vec![0u8; 12];
    encode_name(&mut msg, "ab.cd");
    unsafe {
        let mut s: *mut c_char = ptr::null_mut();
        let mut enclen: c_long = 0;
        let rc =
            ares_expand_name(msg.as_ptr().add(12), msg.as_ptr(), msg.len() as c_int, &mut s, &mut enclen);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!s.is_null());
        assert_eq!(CStr::from_ptr(s).to_str().unwrap(), "ab.cd");
        ares_free_string(s as *mut c_void);
    }
}

#[test]
fn inet_pton_ntop_roundtrip() {
    unsafe {
        let src = CString::new("127.0.0.1").unwrap();
        let mut v4 = [0u8; 4];
        assert_eq!(ares_inet_pton(AF_INET, src.as_ptr(), v4.as_mut_ptr() as *mut c_void), 1);
        assert_eq!(v4, [127, 0, 0, 1]);
        let mut out = [0 as c_char; 64];
        let p = ares_inet_ntop(
            AF_INET,
            v4.as_ptr() as *const c_void,
            out.as_mut_ptr(),
            out.len() as libc::socklen_t,
        );
        assert!(!p.is_null());
        assert_eq!(CStr::from_ptr(out.as_ptr()).to_str().unwrap(), "127.0.0.1");

        let src6 = CString::new("2001:db8::1").unwrap();
        let mut v6 = [0u8; 16];
        assert_eq!(ares_inet_pton(AF_INET6, src6.as_ptr(), v6.as_mut_ptr() as *mut c_void), 1);
        let mut out6 = [0 as c_char; 64];
        let p6 = ares_inet_ntop(
            AF_INET6,
            v6.as_ptr() as *const c_void,
            out6.as_mut_ptr(),
            out6.len() as libc::socklen_t,
        );
        assert!(!p6.is_null());
        assert_eq!(CStr::from_ptr(out6.as_ptr()).to_str().unwrap(), "2001:db8::1");
    }
}

#[test]
fn truncated_replies_error_cleanly_no_leak() {
    // Truncated right after the header; every parser must error and allocate nothing.
    let short = [0x12u8, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0x00];
    unsafe {
        let mut he: *mut libc::hostent = ptr::null_mut();
        assert_ne!(
            ares_parse_a_reply(short.as_ptr(), short.len() as c_int, &mut he, ptr::null_mut(), ptr::null_mut()),
            ARES_SUCCESS
        );
        assert!(he.is_null());
        he = ptr::null_mut();
        assert_ne!(
            ares_parse_aaaa_reply(short.as_ptr(), short.len() as c_int, &mut he, ptr::null_mut(), ptr::null_mut()),
            ARES_SUCCESS
        );
        assert!(he.is_null());
        he = ptr::null_mut();
        assert_ne!(ares_parse_ns_reply(short.as_ptr(), short.len() as c_int, &mut he), ARES_SUCCESS);
        assert!(he.is_null());

        let mut out: *mut c_void = ptr::null_mut();
        for rc in [
            ares_parse_mx_reply(short.as_ptr(), short.len() as c_int, &mut out as *mut _ as *mut *mut _),
            ares_parse_txt_reply(short.as_ptr(), short.len() as c_int, &mut out as *mut _ as *mut *mut _),
            ares_parse_srv_reply(short.as_ptr(), short.len() as c_int, &mut out as *mut _ as *mut *mut _),
            ares_parse_soa_reply(short.as_ptr(), short.len() as c_int, &mut out as *mut _ as *mut *mut _),
            ares_parse_naptr_reply(short.as_ptr(), short.len() as c_int, &mut out as *mut _ as *mut *mut _),
            ares_parse_caa_reply(short.as_ptr(), short.len() as c_int, &mut out as *mut _ as *mut *mut _),
            ares_parse_uri_reply(short.as_ptr(), short.len() as c_int, &mut out as *mut _ as *mut *mut _),
        ] {
            assert_ne!(rc, ARES_SUCCESS);
            assert!(out.is_null());
        }
    }
}

#[test]
fn dns_record_accessors_roundtrip() {
    const T_CAA: u16 = 257;
    const T_OPT: u16 = 41;
    unsafe {
        let mut rec = ptr::null_mut();
        assert_eq!(ares_dns_record_create(&mut rec, 0x1234, 0, 0, 0), ARES_SUCCESS);

        let apex = CString::new("example.com").unwrap();
        assert_eq!(ares_dns_record_query_add(rec, apex.as_ptr(), T_A as u32, 1), ARES_SUCCESS);

        let mut rr_a = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr_a, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_A as u32, 1, 300), ARES_SUCCESS);
        let a4 = libc::in_addr { s_addr: u32::from_ne_bytes([10, 0, 0, 7]) };
        assert_eq!(ares_dns_rr_set_addr(rr_a, ARES_RR_A_ADDR, &a4), ARES_SUCCESS);

        let mut rr_aaaa = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr_aaaa, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_AAAA as u32, 1, 300), ARES_SUCCESS);
        let v6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        assert_eq!(ares_dns_rr_set_addr6(rr_aaaa, ARES_RR_AAAA_ADDR, v6.as_ptr() as *const _), ARES_SUCCESS);

        let mut rr_mx = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr_mx, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_MX as u32, 1, 300), ARES_SUCCESS);
        let mx_ex = CString::new("mail.example.com").unwrap();
        assert_eq!(ares_dns_rr_set_u16(rr_mx, ARES_RR_MX_PREFERENCE, 10), ARES_SUCCESS);
        assert_eq!(ares_dns_rr_set_str(rr_mx, ARES_RR_MX_EXCHANGE, mx_ex.as_ptr()), ARES_SUCCESS);

        let mut rr_soa = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr_soa, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_SOA as u32, 1, 300), ARES_SUCCESS);
        let mname = CString::new("ns1.example.com").unwrap();
        assert_eq!(ares_dns_rr_set_u32(rr_soa, ARES_RR_SOA_SERIAL, 2024), ARES_SUCCESS);
        assert_eq!(ares_dns_rr_set_str(rr_soa, ARES_RR_SOA_MNAME, mname.as_ptr()), ARES_SUCCESS);

        let mut rr_caa = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr_caa, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_CAA as u32, 1, 300), ARES_SUCCESS);
        let tag = CString::new("issue").unwrap();
        assert_eq!(ares_dns_rr_set_u8(rr_caa, ARES_RR_CAA_CRITICAL, 128), ARES_SUCCESS);
        assert_eq!(ares_dns_rr_set_str(rr_caa, ARES_RR_CAA_TAG, tag.as_ptr()), ARES_SUCCESS);
        let caa_val = b"ca.example.com";
        assert_eq!(ares_dns_rr_set_bin(rr_caa, ARES_RR_CAA_VALUE, caa_val.as_ptr(), caa_val.len()), ARES_SUCCESS);

        let mut rr_txt = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr_txt, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_TXT as u32, 1, 300), ARES_SUCCESS);
        let txt = b"hello";
        assert_eq!(ares_dns_rr_set_bin(rr_txt, ARES_RR_TXT_DATA, txt.as_ptr(), txt.len()), ARES_SUCCESS);

        let mut rr_opt = ptr::null_mut();
        // OPT's public class is IN; the wire class carries ARES_RR_OPT_UDP_SIZE.
        assert_eq!(ares_dns_record_rr_add(&mut rr_opt, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_OPT as u32, ARES_CLASS_IN as u32, 0), ARES_SUCCESS);
        assert_eq!(ares_dns_rr_set_u16(rr_opt, ARES_RR_OPT_UDP_SIZE, 1232), ARES_SUCCESS);
        let optval = b"optdata";
        assert_eq!(ares_dns_rr_set_opt(rr_opt, ARES_RR_OPT_OPTIONS, 5, optval.as_ptr(), optval.len()), ARES_SUCCESS);

        // RRs are individually allocated, so the pointers returned by rr_add
        // stay valid across later additions; rr_get returns the same addresses.
        let rr_a = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 0);
        let rr_aaaa = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 1);
        let rr_mx = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 2);
        let rr_soa = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 3);
        let rr_caa = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 4);
        let rr_txt = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 5);
        let rr_opt = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 6);

        // Getters return borrowed pointers into the record (no freeing).
        assert!(!ares_dns_rr_get_addr(rr_a, ARES_RR_A_ADDR).is_null());
        assert!(!ares_dns_rr_get_addr6(rr_aaaa, ARES_RR_AAAA_ADDR).is_null());
        assert_eq!(ares_dns_rr_get_u16(rr_mx, ARES_RR_MX_PREFERENCE), 10);
        assert_eq!(CStr::from_ptr(ares_dns_rr_get_str(rr_mx, ARES_RR_MX_EXCHANGE)).to_str().unwrap(), "mail.example.com");
        assert_eq!(ares_dns_rr_get_u32(rr_soa, ARES_RR_SOA_SERIAL), 2024);
        assert_eq!(ares_dns_rr_get_u8(rr_caa, ARES_RR_CAA_CRITICAL), 128);
        let mut blen: libc::size_t = 0;
        assert!(!ares_dns_rr_get_bin(rr_caa, ARES_RR_CAA_VALUE, &mut blen).is_null());
        assert!(!ares_dns_rr_get_bin(rr_txt, ARES_RR_TXT_DATA, &mut blen).is_null());
        if ares_dns_rr_get_abin_cnt(rr_txt, ARES_RR_TXT_DATA) > 0 {
            let mut alen: libc::size_t = 0;
            assert!(!ares_dns_rr_get_abin(rr_txt, ARES_RR_TXT_DATA, 0, &mut alen).is_null());
        }
        assert!(ares_dns_rr_get_opt_cnt(rr_opt, ARES_RR_OPT_OPTIONS) >= 1);
        let mut oval: *const u8 = ptr::null();
        let mut olen: libc::size_t = 0;
        let _ = ares_dns_rr_get_opt(rr_opt, ARES_RR_OPT_OPTIONS, 0, &mut oval, &mut olen);
        let _ = ares_dns_rr_get_opt_byid(rr_opt, ARES_RR_OPT_OPTIONS, 5, &mut oval, &mut olen);
        let _ = ares_dns_rr_del_opt_byid(rr_opt, ARES_RR_OPT_OPTIONS, 5);

        for &rr in &[rr_a, rr_aaaa, rr_mx, rr_soa, rr_caa, rr_txt, rr_opt] {
            assert!(!ares_dns_rr_get_name(rr).is_null());
            let _ = ares_dns_rr_get_type(rr);
            let _ = ares_dns_rr_get_class(rr);
            let _ = ares_dns_rr_get_ttl(rr);
        }
        let mut kcnt: libc::size_t = 0;
        assert!(!ares_dns_rr_get_keys(T_A as u32, &mut kcnt).is_null());
        assert!(kcnt >= 1);

        assert_eq!(ares_dns_record_get_id(rec), 0x1234);
        ares_dns_record_set_id(rec, 0x5678);
        assert_eq!(ares_dns_record_get_id(rec), 0x5678);
        let _ = ares_dns_record_get_flags(rec);
        let _ = ares_dns_record_get_opcode(rec);
        let _ = ares_dns_record_get_rcode(rec);
        assert_eq!(ares_dns_record_query_cnt(rec), 1);
        let mut qname: *const c_char = ptr::null();
        let mut qtype: c_uint = 0;
        let mut qclass: c_uint = 0;
        assert_eq!(ares_dns_record_query_get(rec, 0, &mut qname, &mut qtype, &mut qclass), ARES_SUCCESS);
        let newq = CString::new("other.example.com").unwrap();
        assert_eq!(ares_dns_record_query_set_name(rec, 0, newq.as_ptr()), ARES_SUCCESS);
        assert_eq!(ares_dns_record_query_set_type(rec, 0, T_AAAA as u32), ARES_SUCCESS);
        let n = ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER);
        assert!(n >= 7);
        assert!(!ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 0).is_null());
        assert!(!ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, 0).is_null());
        assert_eq!(ares_dns_record_rr_del(rec, ARES_SECTION_ANSWER, n - 1), ARES_SUCCESS);

        ares_dns_record_destroy(rec);
    }
}

#[test]
fn dns_record_converters() {
    unsafe {
        assert!(!ares_dns_rec_type_tostr(T_A as u32).is_null());
        let a = CString::new("A").unwrap();
        let mut rt: c_uint = 0;
        assert_ne!(ares_dns_rec_type_fromstr(&mut rt, a.as_ptr()), 0); // ares_bool_t (true)
        assert_eq!(rt, T_A as u32);

        assert!(!ares_dns_class_tostr(1).is_null());
        let inc = CString::new("IN").unwrap();
        let mut cl: c_uint = 0;
        assert_ne!(ares_dns_class_fromstr(&mut cl, inc.as_ptr()), 0); // ares_bool_t (true)

        assert!(!ares_dns_opcode_tostr(0).is_null());
        assert!(!ares_dns_rcode_tostr(0).is_null());
        assert!(!ares_dns_section_tostr(ARES_SECTION_ANSWER).is_null());
        assert!(!ares_dns_rr_key_tostr(ARES_RR_A_ADDR).is_null());
        let _ = ares_dns_rr_key_datatype(ARES_RR_A_ADDR);
        assert_eq!(ares_dns_rr_key_to_rec_type(ARES_RR_A_ADDR), T_A as u32);
    }
}

#[test]
fn library_globals_and_strerror() {
    unsafe {
        let mut v: c_int = 0;
        assert!(!ares_version(&mut v).is_null());
        assert!(!ares_version(ptr::null_mut()).is_null());
        let _ = ares_threadsafety();
        assert_eq!(ares_library_init(0), ARES_SUCCESS);
        let _ = ares_library_initialized();
        ares_library_cleanup();
        for code in 0..25 {
            assert!(!ares_strerror(code).is_null());
        }
        ares_free(ptr::null_mut());
        let p = libc::malloc(16);
        ares_free(p);
    }
}

#[test]
fn init_options_ignores_unmasked_pointer_fields() {
    // Xymon passes a partially initialized ares_options with only timeout/tries
    // set.  Unmasked pointer fields must never be read.
    unsafe {
        let mut opts: ares_options = std::mem::zeroed();
        opts.timeout = 1000;
        opts.tries = 1;
        opts.lookups = std::ptr::NonNull::<c_char>::dangling().as_ptr();
        opts.resolvconf_path = std::ptr::NonNull::<c_char>::dangling().as_ptr();
        opts.hosts_path = std::ptr::NonNull::<c_char>::dangling().as_ptr();

        let mut ch: Channel = ptr::null_mut();
        let mask = cares::ares_options::ARES_OPT_TIMEOUTMS
            | cares::ares_options::ARES_OPT_TRIES;
        assert_eq!(cares::ares_options::ares_init_options(&mut ch, &opts, mask), ARES_SUCCESS);
        assert!(!ch.is_null());
        ares_destroy(ch);
    }
}

#[test]
fn mkquery_roundtrip() {
    let name = CString::new("example.com").unwrap();
    unsafe {
        let mut buf: *mut u8 = ptr::null_mut();
        let mut buflen: c_int = 0;
        let rc = ares_mkquery(name.as_ptr(), 1, 1, 0x1234, 1, &mut buf, &mut buflen);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!buf.is_null() && buflen > 12);
        ares_free_string(buf as *mut c_void);
    }
}

unsafe extern "C" fn ai_capture(arg: *mut c_void, _status: c_int, _t: c_int, res: *mut ares_addrinfo) {
    (*(arg as *mut *mut ares_addrinfo)) = res;
}

#[test]
fn channel_config_smoke() {
    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut ch), ARES_SUCCESS);

        let csv = CString::new("8.8.8.8,1.1.1.1").unwrap();
        assert_eq!(ares_set_servers_csv(ch, csv.as_ptr()), ARES_SUCCESS);
        assert_eq!(ares_set_servers_ports_csv(ch, csv.as_ptr()), ARES_SUCCESS);

        let node = ares_addr_node {
            next: ptr::null_mut(),
            family: AF_INET,
            addr: AresAddrUnion { addr4: libc::in_addr { s_addr: u32::from_ne_bytes([8, 8, 4, 4]) } },
        };
        assert_eq!(ares_set_servers(ch, &node), ARES_SUCCESS);

        let pnode = AresAddrPortNode {
            next: ptr::null_mut(),
            family: AF_INET,
            addr: AresAddrUnion { addr4: libc::in_addr { s_addr: u32::from_ne_bytes([1, 1, 1, 1]) } },
            udp_port: 53,
            tcp_port: 53,
        };
        assert_eq!(ares_set_servers_ports(ch, &pnode), ARES_SUCCESS);

        let mut servers: *mut ares_addr_node = ptr::null_mut();
        if ares_get_servers(ch, &mut servers) == ARES_SUCCESS && !servers.is_null() {
            ares_free_data(servers as *mut c_void);
        }
        let scsv = ares_get_servers_csv(ch);
        if !scsv.is_null() {
            ares_free_string(scsv as *mut c_void);
        }
        let mut sp: *mut AresAddrPortNode = ptr::null_mut();
        if ares_get_servers_ports(ch, &mut sp) == ARES_SUCCESS && !sp.is_null() {
            ares_free_data(sp as *mut c_void);
        }

        // Store-only config; no sockets.
        let sortlist = CString::new("130.155.160.0/255.255.240.0").unwrap();
        let _ = ares_set_sortlist(ch, sortlist.as_ptr());
        ares_set_local_ip4(ch, 0x7f000001);
        let ip6 = [0u8; 16];
        ares_set_local_ip6(ch, ip6.as_ptr());
        let dev = CString::new("lo").unwrap();
        ares_set_local_dev(ch, dev.as_ptr());
        ares_set_socket_callback(ch, None, ptr::null_mut());
        ares_set_socket_configure_callback(ch, None, ptr::null_mut());
        // NULL funcs is misuse: upstream returns ARES_EFORMERR (2).
        assert_eq!(ares_set_socket_functions_ex(ch, ptr::null(), ptr::null_mut()), 2);

        let mut opts: ares_options = std::mem::zeroed();
        let mut optmask: c_int = 0;
        assert_eq!(ares_save_options(ch, &mut opts, &mut optmask), ARES_SUCCESS);
        ares_destroy_options(&mut opts);

        let mut ch2: Channel = ptr::null_mut();
        assert_eq!(ares_dup(&mut ch2, ch), ARES_SUCCESS);
        assert!(!ch2.is_null());
        ares_destroy(ch2);

        let _ = ares_reinit(ch);
        let _ = ares_queue_active_queries(ch);
        let _ = ares_queue_wait_empty(ch, 0);

        ares_destroy(ch);
    }
}

#[test]
fn gethostbyname_file_and_free() {
    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut ch), ARES_SUCCESS);
        let name = CString::new("localhost").unwrap();
        let mut he: *mut libc::hostent = ptr::null_mut();
        let _ = ares_gethostbyname_file(ch, name.as_ptr(), AF_INET, &mut he);
        if !he.is_null() {
            ares_free_hostent(he);
        }
        ares_destroy(ch);
    }
}

#[test]
fn getaddrinfo_ip_literal_freeaddrinfo() {
    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut ch), ARES_SUCCESS);
        let mut got: *mut ares_addrinfo = ptr::null_mut();
        let name = CString::new("127.0.0.1").unwrap();
        ares_getaddrinfo(
            ch,
            name.as_ptr(),
            ptr::null(),
            ptr::null(),
            Some(ai_capture),
            &mut got as *mut _ as *mut c_void,
        );
        if !got.is_null() {
            ares_freeaddrinfo(got);
        }
        ares_freeaddrinfo(ptr::null_mut());
        ares_destroy(ch);
    }
}

#[test]
fn set_servers_stack_chain_no_bad_free() {
    // USER-ALLOCATED role: stack-built chains passed to ares_set_servers[_ports]
    // are never freed via ares_free_data, so Drop must not walk the chain.
    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut ch), ARES_SUCCESS);

        let mut n2 = ares_addr_node {
            next: ptr::null_mut(),
            family: AF_INET,
            addr: AresAddrUnion { addr4: libc::in_addr { s_addr: u32::from_ne_bytes([1, 1, 1, 1]) } },
        };
        let n1 = ares_addr_node {
            next: &mut n2,
            family: AF_INET,
            addr: AresAddrUnion { addr4: libc::in_addr { s_addr: u32::from_ne_bytes([8, 8, 8, 8]) } },
        };
        assert_eq!(ares_set_servers(ch, &n1), ARES_SUCCESS);

        let mut p2 = AresAddrPortNode {
            next: ptr::null_mut(),
            family: AF_INET,
            addr: AresAddrUnion { addr4: libc::in_addr { s_addr: u32::from_ne_bytes([1, 0, 0, 1]) } },
            udp_port: 53,
            tcp_port: 53,
        };
        let p1 = AresAddrPortNode {
            next: &mut p2,
            family: AF_INET,
            addr: AresAddrUnion { addr4: libc::in_addr { s_addr: u32::from_ne_bytes([9, 9, 9, 9]) } },
            udp_port: 53,
            tcp_port: 53,
        };
        assert_eq!(ares_set_servers_ports(ch, &p1), ARES_SUCCESS);

        ares_destroy(ch);
    }
}

#[test]
fn get_servers_result_is_freed_with_ares_free_data() {
    // c-ares-ALLOCATED role: returned chains are freed with ares_free_data; a
    // two-node chain exercises the tail walk that once corrupted the heap.
    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(ares_init(&mut ch), ARES_SUCCESS);
        let csv = CString::new("8.8.8.8,1.1.1.1").unwrap();
        assert_eq!(ares_set_servers_csv(ch, csv.as_ptr()), ARES_SUCCESS);

        let mut nodes: *mut ares_addr_node = ptr::null_mut();
        assert_eq!(ares_get_servers(ch, &mut nodes), ARES_SUCCESS);
        assert!(!nodes.is_null());
        let mut n = 0;
        let mut cur = nodes;
        while !cur.is_null() {
            n += 1;
            cur = (*cur).next;
        }
        assert!(n >= 2, "multi-node chain so the tail-walk actually runs (got {n})");
        ares_free_data(nodes as *mut c_void);

        let mut pnodes: *mut AresAddrPortNode = ptr::null_mut();
        assert_eq!(ares_get_servers_ports(ch, &mut pnodes), ARES_SUCCESS);
        assert!(!pnodes.is_null());
        let mut pn = 0;
        let mut pcur = pnodes;
        while !pcur.is_null() {
            pn += 1;
            pcur = (*pcur).next;
        }
        assert!(pn >= 2, "multi-node port chain (got {pn})");
        ares_free_data(pnodes as *mut c_void);

        ares_destroy(ch);
    }
}

#[test]
fn parse_multi_record_reply_freed_via_free_chain() {
    // Two MX records -> a 2-node chain; free_chain must walk the tail and free
    // each node's field exactly once (Miri: no leak / no double-free).
    let mut mx1 = vec![0x00u8, 0x0A];
    mx1.extend(name_bytes("mail1.example.com"));
    let mut mx2 = vec![0x00u8, 0x14];
    mx2.extend(name_bytes("mail2.example.com"));
    let buf = response("example.com", T_MX, &[rr(T_MX, &mx1), rr(T_MX, &mx2)]);
    unsafe {
        let mut out: *mut c_void = ptr::null_mut();
        let rc = ares_parse_mx_reply(buf.as_ptr(), buf.len() as c_int, &mut out as *mut _ as *mut *mut _);
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!out.is_null());
        ares_free_data(out);
    }
}

/// An RR pointer returned by `ares_dns_record_rr_add`/`rr_get` must stay valid
/// when a later `rr_add` grows the section. The section stores boxed RRs, so
/// reallocating the section's pointer array never moves an RR (and therefore
/// never invalidates an RR's cached address storage either).
#[test]
fn dns_record_rr_pointer_survives_section_growth() {
    unsafe {
        let mut rec = ptr::null_mut();
        assert_eq!(ares_dns_record_create(&mut rec, 1, 0, 0, 0), ARES_SUCCESS);
        let apex = CString::new("example.com").unwrap();

        let mut first = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut first, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_A as u32, 1, 60), ARES_SUCCESS);
        assert!(!first.is_null());
        // Grow well past any small initial capacity.
        for _ in 0..16 {
            let mut rr = ptr::null_mut();
            assert_eq!(ares_dns_record_rr_add(&mut rr, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_A as u32, 1, 60), ARES_SUCCESS);
        }
        assert_eq!(
            ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 0),
            first,
            "rr_get must return the same address as the original rr_add"
        );
        let a4 = libc::in_addr { s_addr: u32::from_ne_bytes([192, 0, 2, 9]) };
        assert_eq!(ares_dns_rr_set_addr(first, ARES_RR_A_ADDR, &a4), ARES_SUCCESS);
        let p = ares_dns_rr_get_addr(first, ARES_RR_A_ADDR);
        assert!(!p.is_null());
        assert_eq!((*p).s_addr, a4.s_addr);
        ares_dns_record_destroy(rec);
    }
}

/// Deleting an earlier RR must not move the surviving RRs: their C pointers
/// remain valid (and rr_get returns the same addresses).
#[test]
fn dns_record_rr_pointers_survive_deletion() {
    unsafe {
        let mut rec = ptr::null_mut();
        assert_eq!(ares_dns_record_create(&mut rec, 1, 0, 0, 0), ARES_SUCCESS);
        let apex = CString::new("example.com").unwrap();
        let mut ptrs = [ptr::null_mut(); 3];
        for rr in &mut ptrs {
            assert_eq!(ares_dns_record_rr_add(rr, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_A as u32, 1, 60), ARES_SUCCESS);
        }
        assert_eq!(ares_dns_record_rr_del(rec, ARES_SECTION_ANSWER, 0), ARES_SUCCESS);
        assert_eq!(ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 0), ptrs[1]);
        assert_eq!(ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 1), ptrs[2]);
        let a4 = libc::in_addr { s_addr: u32::from_ne_bytes([198, 51, 100, 7]) };
        assert_eq!(ares_dns_rr_set_addr(ptrs[2], ARES_RR_A_ADDR, &a4), ARES_SUCCESS);
        ares_dns_record_destroy(rec);
    }
}

/// Cached in_addr/in6_addr getters must return a stable pointer valid while the
/// RR is alive (guards the Cell-backed refresh in dns_record/safe.rs).
#[test]
fn dns_record_cached_addr_pointer_stability() {
    const T_AAAA: u16 = 28;
    unsafe {
        let mut rec = ptr::null_mut();
        assert_eq!(ares_dns_record_create(&mut rec, 1, 0, 0, 0), ARES_SUCCESS);
        let apex = CString::new("example.com").unwrap();

        let mut rr = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_A as u32, 1, 300), ARES_SUCCESS);
        let first_rr = rr;
        let mut rr6 = ptr::null_mut();
        assert_eq!(ares_dns_record_rr_add(&mut rr6, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_AAAA as u32, 1, 300), ARES_SUCCESS);

        // The second rr_add must not move (or invalidate) the first RR.
        let rr = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 0);
        let rr6 = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 1);
        assert_eq!(rr, first_rr, "rr_add must not invalidate earlier RR pointers");

        let a4 = libc::in_addr { s_addr: u32::from_ne_bytes([192, 0, 2, 1]) };
        assert_eq!(ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &a4), ARES_SUCCESS);
        let v6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(ares_dns_rr_set_addr6(rr6, ARES_RR_AAAA_ADDR, v6.as_ptr() as *const _), ARES_SUCCESS);

        let p1 = ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR);
        let p2 = ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR);
        assert!(!p1.is_null());
        assert_eq!(p1, p2);
        assert_eq!((*p1).s_addr, a4.s_addr);
        assert_eq!((*p2).s_addr, a4.s_addr);

        let q1 = ares_dns_rr_get_addr6(rr6, ARES_RR_AAAA_ADDR);
        let q2 = ares_dns_rr_get_addr6(rr6, ARES_RR_AAAA_ADDR);
        assert!(!q1.is_null());
        assert_eq!(q1, q2);

        ares_dns_record_destroy(rec);
    }
}

/// An application compiled against an older c-ares has a smaller
/// `struct ares_options` ending at `hosts_path`.  `ares_save_options` must only
/// write fields that exist in that prefix (upstream intentionally does not
/// zero/overwrite the whole current struct).
#[cfg(miri)]
#[test]
fn save_options_does_not_write_past_older_struct_prefix() {
    use cares::ares_options::{apattern, ares_sock_state_cb};

    #[repr(C)]
    struct AresOptionsOld {
        flags: c_int,
        timeout: c_int,
        tries: c_int,
        ndots: c_int,
        udp_port: libc::c_ushort,
        tcp_port: libc::c_ushort,
        socket_send_buffer_size: c_int,
        socket_receive_buffer_size: c_int,
        servers: *mut libc::in_addr,
        nservers: c_int,
        domains: *mut *mut c_char,
        ndomains: c_int,
        lookups: *mut c_char,
        sock_state_cb: ares_sock_state_cb,
        sock_state_cb_data: *mut c_void,
        sortlist: *mut apattern,
        nsort: c_int,
        ednspsz: c_int,
        resolvconf_path: *mut c_char,
        hosts_path: *mut c_char,
    }

    unsafe {
        let mut ch: Channel = ptr::null_mut();
        assert_eq!(
            cares::ares_options::ares_init_options(&mut ch, ptr::null(), 0),
            ARES_SUCCESS
        );
        assert!(!ch.is_null());

        let mut older = Box::new(std::mem::zeroed::<AresOptionsOld>());
        let mut mask: c_int = 0;
        let rc = ares_save_options(
            ch,
            &mut *older as *mut AresOptionsOld as *mut ares_options,
            &mut mask,
        );
        assert_eq!(rc, ARES_SUCCESS);

        // Deliberately no ares_destroy_options() on the prefix: with the
        // channel's optmask empty, a correct ares_save_options allocates no
        // pointer fields and leaves the prefix's pointers NULL.  (Calling
        // ares_destroy_options with a full-size reference would itself be a
        // separate older-struct ABI test.)
        drop(older);
        ares_destroy(ch);
    }
}

/// Upstream treats `nservers <= 0` as "not supplied"; a negative count must not
/// become `usize::MAX` in `slice::from_raw_parts`.
#[cfg(miri)]
#[test]
fn init_options_negative_nservers_is_not_supplied() {
    let mut server = libc::in_addr {
        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
    };
    let mut opts: ares_options = unsafe { std::mem::zeroed() };
    opts.servers = &mut server;
    opts.nservers = -1;

    unsafe {
        let mut ch: Channel = ptr::null_mut();
        let rc = cares::ares_options::ares_init_options(
            &mut ch,
            &opts,
            cares::ares_options::ARES_OPT_SERVERS,
        );
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!ch.is_null());
        ares_destroy(ch);
    }
}

/// Same contract for `ndomains <= 0`: the array pointer may be valid, but a
/// negative count means the option was not supplied.
#[cfg(miri)]
#[test]
fn init_options_negative_ndomains_is_not_supplied() {
    let domain = CString::new("example.com").unwrap();
    let mut domains = [domain.as_ptr() as *mut c_char];
    let mut opts: ares_options = unsafe { std::mem::zeroed() };
    opts.domains = domains.as_mut_ptr();
    opts.ndomains = -1;

    unsafe {
        let mut ch: Channel = ptr::null_mut();
        let rc = cares::ares_options::ares_init_options(
            &mut ch,
            &opts,
            cares::ares_options::ARES_OPT_DOMAINS,
        );
        assert_eq!(rc, ARES_SUCCESS);
        assert!(!ch.is_null());
        ares_destroy(ch);
    }
}

/// rr_add -> rr_get -> rr_del over a growing/shrinking section: counts stay
/// consistent, survivors shift down, out-of-range accesses fail cleanly.
#[test]
fn dns_record_rr_add_get_del_sequence() {
    unsafe {
        let mut rec = ptr::null_mut();
        assert_eq!(ares_dns_record_create(&mut rec, 7, 0, 0, 0), ARES_SUCCESS);
        let apex = CString::new("example.com").unwrap();

        for i in 0..4 {
            let mut rr = ptr::null_mut();
            assert_eq!(ares_dns_record_rr_add(&mut rr, rec, ARES_SECTION_ANSWER, apex.as_ptr(), T_A as u32, 1, 100 + i), ARES_SUCCESS);
            assert!(!rr.is_null());
        }
        assert_eq!(ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER), 4);

        assert_eq!(ares_dns_record_rr_del(rec, ARES_SECTION_ANSWER, 1), ARES_SUCCESS);
        assert_eq!(ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER), 3);
        let rr = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 1);
        assert!(!rr.is_null());
        assert_eq!(ares_dns_rr_get_ttl(rr), 102);

        assert_ne!(ares_dns_record_rr_del(rec, ARES_SECTION_ANSWER, 9), ARES_SUCCESS);
        assert!(ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 9).is_null());

        ares_dns_record_destroy(rec);
    }
}
