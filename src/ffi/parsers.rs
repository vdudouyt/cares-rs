//! Legacy `ares_parse_*_reply` parsers, hostent building, and query construction.

use super::*;


/// A caller-array slot for one (address, ttl) pair; filtering/ordering happens in core.
pub(crate) trait AddrTTL {
    const WANT_V4: bool;
    fn write(&mut self, ip: &IpAddr, ttl: u32);
}

#[repr(C)]
pub struct ares_addrttl {
    pub ipaddr: libc::in_addr,
    pub ttl: c_int,
}

impl AddrTTL for ares_addrttl {
    const WANT_V4: bool = true;
    fn write(&mut self, ip: &IpAddr, ttl: u32) {
        if let IpAddr::V4(ipv4) = ip {
            self.ipaddr = libc::in_addr { s_addr: u32::from_ne_bytes(ipv4.octets()) };
            self.ttl = ttl as c_int;
        }
    }
}

#[repr(C)]
pub struct ares_addr6ttl {
    pub ip6addr: ares_in6_addr,
    pub ttl: c_int,
}

impl AddrTTL for ares_addr6ttl {
    const WANT_V4: bool = false;
    fn write(&mut self, ip: &IpAddr, ttl: u32) {
        if let IpAddr::V6(ipv6) = ip {
            self.ip6addr = ares_in6_addr::from_octets(ipv6.octets());
            self.ttl = ttl as c_int;
        }
    }
}

pub(crate) use crate::core::response::{ParsedRRs, ParsedResponse};
use crate::core::hostent::{addrttl_fill, Hostent};
use crate::core::async_client::build_query;
use crate::core::response::{
    addr_reply, empty_chain_status, expand_name_at, expand_string_at, soa_status, ReplyRequire,
};
use crate::ffi::convert::malloc_bytes;

/// Build the C hostent graph from a core blueprint; all policy decisions were made in core.
pub(crate) unsafe fn build_hostent(bp: Hostent) -> Result<*mut libc::hostent, c_int> {
    struct Building(*mut libc::hostent);
    impl Drop for Building { fn drop(&mut self) { unsafe { free_hostent(self.0) }; } }
    fn array(count: usize) -> Result<*mut *mut i8, c_int> {
        let values = fallible_collections2::Vec::from_elem_in(
            std::ptr::null_mut::<i8>(), count.checked_add(1).ok_or(ARES_ENOMEM)?, crate::mem::allocator(),
        ).map_err(|_| ARES_ENOMEM)?;
        let values = values.into_boxed_slice().map_err(|_| ARES_ENOMEM)?;
        let ptr = crate::mem::into_raw(values)? as *mut *mut i8;
        if ptr.is_null() { Err(ARES_ENOMEM) } else { Ok(ptr) }
    }
    let graph = Building(crate::mem::new_raw(libc::hostent {
        h_name: std::ptr::null_mut(), h_aliases: std::ptr::null_mut(),
        h_addrtype: bp.addrtype, h_length: bp.length as _, h_addr_list: std::ptr::null_mut(),
    })?);
    unsafe {
        (*graph.0).h_name = bp.name.into_raw();
        (*graph.0).h_aliases = array(bp.aliases.len())?;
        for (i, alias) in bp.aliases.into_iter().enumerate() { *(*graph.0).h_aliases.add(i) = alias.into_raw(); }
        let count = if bp.raw_addrs.is_empty() { bp.addrs.len() } else { bp.raw_addrs.len() };
        (*graph.0).h_addr_list = array(count)?;
        if bp.raw_addrs.is_empty() {
            for (i, ip) in bp.addrs.iter().enumerate() {
                let mut bytes = [0u8; 16];
                let len = match ip {
                    IpAddr::V4(v) => { bytes[..4].copy_from_slice(&v.octets()); 4 }
                    IpAddr::V6(v) => { bytes.copy_from_slice(&v.octets()); 16 }
                };
                let raw = fallible_collections2::Box::from_slice_in(&bytes[..len], crate::mem::allocator()).map_err(|_| ARES_ENOMEM)?;
                let ptr = crate::mem::into_raw(raw)? as *mut i8;
                if ptr.is_null() { return Err(ARES_ENOMEM); }
                *(*graph.0).h_addr_list.add(i) = ptr;
            }
        } else {
            for (i, raw) in bp.raw_addrs.into_iter().enumerate() {
                let ptr = crate::mem::into_raw(raw)? as *mut i8;
                if ptr.is_null() { return Err(ARES_ENOMEM); }
                *(*graph.0).h_addr_list.add(i) = ptr;
            }
        }
    }
    let ptr = graph.0;
    std::mem::forget(graph);
    Ok(ptr)
}


/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_mx_reply(abuf: *const u8, alen: c_int, out: *mut *mut AresMxReply) -> c_int {
    unsafe { parse_to_clinkedlist::<MxReply<'_>, AresMxReply>(abuf, alen, out, RECORD_TYPE_MX) }
}

fn checked_slice<'a>(abuf: *const u8, alen: c_int) -> Option<&'a [u8]> {
    if abuf.is_null() || alen < 0 {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(abuf, alen as usize) })
}

fn txt_reply_from_buf(buf: &[u8], ext: bool) -> Result<*mut c_void, c_int> {
    let rec = crate::ffi::dns_record::parse_record(buf, 0).map_err(|e| e.code())?;
    if rec.answers.is_empty() {
        return Err(ARES_ENODATA);
    }
    let is_txt = |rr: &crate::core::dns_record::ares_dns_rr_t| {
        (rr.rclass() == crate::ffi::dns_record::ARES_CLASS_IN
            || rr.rclass() == crate::ffi::dns_record::ARES_CLASS_CHAOS)
            && rr.rtype() == crate::ffi::dns_record::ARES_REC_TYPE_TXT as u32
    };
    if ext {
        let mut nodes = clinkedlist::ReplyList::new();
        for rr in rec.answers.iter().filter(|rr| is_txt(rr)) {
            let count = rr.abin_count(crate::ffi::dns_record::ARES_RR_TXT_DATA);
            for idx in 0..count {
                if let Some(data) =
                    rr.abin_at(crate::ffi::dns_record::ARES_RR_TXT_DATA, idx)
                {
                    nodes.push(txt_ext_node(data, idx == 0)?)?;
                }
            }
        }
        Ok(nodes.into_raw().cast())
    } else {
        let mut nodes = clinkedlist::ReplyList::new();
        for rr in rec.answers.iter().filter(|rr| is_txt(rr)) {
            let count = rr.abin_count(crate::ffi::dns_record::ARES_RR_TXT_DATA);
            for idx in 0..count {
                if let Some(data) =
                    rr.abin_at(crate::ffi::dns_record::ARES_RR_TXT_DATA, idx)
                {
                    nodes.push(txt_reply_node(data)?)?;
                }
            }
        }
        Ok(nodes.into_raw().cast())
    }
}

fn txt_reply_entry(
    abuf: *const u8,
    alen: c_int,
    ext: bool,
    out: *mut *mut c_void,
) -> c_int {
    let Some(buf) = checked_slice(abuf, alen) else { return ARES_EBADRESP; };
    if out.is_null() {
        return ARES_EBADRESP;
    }
    unsafe { *out = std::ptr::null_mut(); }
    match txt_reply_from_buf(buf, ext) {
        Ok(ptr) => {
            unsafe { *out = ptr; }
            ARES_SUCCESS
        }
        Err(err) => err,
    }
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_txt_reply(abuf: *const u8, alen: c_int, out: *mut *mut AresTxtReply) -> c_int {
    txt_reply_entry(abuf, alen, false, out as *mut *mut c_void)
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_txt_reply_ext(abuf: *const u8, alen: c_int, out: *mut *mut AresTxtReplyExt) -> c_int {
    txt_reply_entry(abuf, alen, true, out as *mut *mut c_void)
}

unsafe fn parse_to_singleptr<'a, T1, T2>(abuf: *const u8, alen: c_int, out: *mut *mut T2, expected_record_type: u16) -> c_int
where T1: RRParser<'a> + IntoAresData<T2>, T2: DataType
{
    let build = || {
        if abuf.is_null() || alen < 0 {
            return Err(ARES_EBADRESP);
        }
        let buf: &'a [u8] = unsafe { std::slice::from_raw_parts(abuf, alen as usize) };
        single_reply::<T1, T2>(buf, expected_record_type)
    };
    unsafe { ares_fn_wrapper(out, build) }
}

fn single_reply<'a, T1, T2>(buf: &'a [u8], expected_record_type: u16) -> Result<*mut T2, c_int>
where T1: RRParser<'a> + IntoAresData<T2>, T2: DataType
{
    let res = ParsedResponse::from_buf(buf).map_err(|e| e.code())?;
    res.validate_names(buf)?;
    let mut reply = None;
    for answer in res.answers {
        if answer.class != dns_record::ARES_CLASS_IN || answer.record_type != expected_record_type { continue; }
        if let Some(parsed) = T1::parse_rr(&answer) {
            if reply.is_some() { return Err(ARES_EBADRESP); }
            reply = Some(parsed.into_ares_data(buf)?);
        }
    }
    let reply = reply.ok_or(ARES_ENODATA)?;
    let aresdata: AresData<T2> = AresData { data_type: T2::datatype(), data: reply };
    let aresdata = crate::mem::new_raw(aresdata)?;
    // SAFETY: `aresdata` is the live, uniquely owned box just leaked above.
    unsafe { Ok(&mut (*aresdata).data as *mut _) }
}

unsafe fn parse_to_clinkedlist<'a, T1, T2>(abuf: *const u8, alen: c_int, out: *mut *mut T2, expected_record_type: u16) -> c_int
where T1: RRParser<'a> + IntoAresData<T2>, T2: CLinkedList + DataType {
    let build = || {
        if abuf.is_null() || alen < 0 {
            return Err(ARES_EBADRESP);
        }
        let buf: &'a [u8] = unsafe { std::slice::from_raw_parts(abuf, alen as usize) };
        linkedlist_reply::<T1, T2>(buf, expected_record_type)
    };
    unsafe { ares_fn_wrapper(out, build) }
}

fn linkedlist_reply<'a, T1, T2>(buf: &'a [u8], expected_record_type: u16) -> Result<*mut T2, c_int>
where T1: RRParser<'a> + IntoAresData<T2>, T2: CLinkedList + DataType {
    let res = ParsedResponse::from_buf(buf).map_err(|e| e.code())?;
    res.validate_names(buf)?;
    let mut list = clinkedlist::ReplyList::new();
    let mut success = 0;
    for answer in res.answers {
        if answer.class != dns_record::ARES_CLASS_IN { continue; }
        if answer.record_type != expected_record_type {
            success += 1;
        } else if let Some(parsed) = T1::parse_rr(&answer) {
            list.push(parsed.into_ares_data(buf)?)?;
            success += 1;
        }
    }
    if list.is_empty() && success == 0 { return Err(empty_chain_status(success).code()); }
    Ok(list.into_raw())
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_caa_reply(abuf: *const u8, alen: c_int, out: *mut *mut AresCaaReply) -> c_int {
    unsafe { parse_to_clinkedlist::<CaaReply<'_>, AresCaaReply>(abuf, alen, out, RECORD_TYPE_CAA) }
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_naptr_reply(abuf: *const u8, alen: c_int, out: *mut *mut AresNaptrReply) -> c_int {
    unsafe { parse_to_clinkedlist::<NaptrReply<'_>, AresNaptrReply>(abuf, alen, out, RECORD_TYPE_NAPTR) }
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_srv_reply(abuf: *const u8, alen: c_int, out: *mut *mut AresSrvReply) -> c_int {
    unsafe { parse_to_clinkedlist::<SrvReply<'_>, AresSrvReply>(abuf, alen, out, RECORD_TYPE_SRV) }
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_uri_reply(abuf: *const u8, alen: c_int, out: *mut *mut AresUriReply) -> c_int {
    unsafe { parse_to_clinkedlist::<UriReply<'_>, AresUriReply>(abuf, alen, out, RECORD_TYPE_URI) }
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_ns_reply(abuf: *const u8, alen: c_int, out: *mut *mut libc::hostent) -> c_int {
    let parsed = if abuf.is_null() || alen < 0 {
        Err(ARES_EBADRESP)
    } else {
        // SAFETY: the caller guarantees `abuf` readable for `alen` bytes.
        let buf = unsafe { std::slice::from_raw_parts(abuf, alen as usize) };
        ns_reply(buf)
    };
    match parsed {
        Ok(hostent) => {
            if !out.is_null() {
                // SAFETY: `out` is a valid writable pointer by contract.
                match unsafe { build_hostent(hostent) } {
                    Ok(ptr) => unsafe { *out = ptr },
                    Err(e) => { unsafe { *out = std::ptr::null_mut() }; return e; }
                }
            }
            ARES_SUCCESS
        }
        Err(err) => {
            if !out.is_null() {
                // SAFETY: `out` is a valid writable pointer by contract.
                unsafe { *out = std::ptr::null_mut() };
            }
            err
        }
    }
}

fn ns_reply(buf: &[u8]) -> Result<Hostent, c_int> {
    let res = addr_reply(buf, RECORD_TYPE_NS, ReplyRequire::ItemsOrAliases).map_err(|e| e.code())?;
    // Upstream reports an IPv4-shaped hostent with no addresses for NS
    // replies, even though NS answers carry no address data.
    Hostent::from_parsed_explicit(
        res,
        libc::AF_INET,
        std::mem::size_of::<libc::in_addr>(),
        None,
    ).map_err(|e| e.code())
}

pub(crate) unsafe fn parse_to_hostent<T: AddrTTL>(expected_record_type: u16, abuf: *const u8, alen: c_int, out: *mut *mut libc::hostent, out_addrttls: *mut T, out_naddrttls: *mut c_int, family: c_int) -> c_int {
    let try_parse = || -> Result<ParsedRRs<AddrRecord>, c_int> {
        if abuf.is_null() || alen < 0 {
            return Err(ARES_EBADRESP);
        }
        let buf = unsafe { std::slice::from_raw_parts(abuf, alen as usize) };
        addr_reply(buf, expected_record_type, ReplyRequire::ItemsOrAliases).map_err(|e| e.code())
    };
    let on_success = |res: ParsedRRs<AddrRecord>| -> c_int {
        if !out_addrttls.is_null() && !out_naddrttls.is_null() {
            let pairs = match addrttl_fill(&res.items, T::WANT_V4, unsafe { *out_naddrttls }) { Ok(p) => p, Err(e) => return e.code() };
            for (i, (ip, ttl)) in pairs.iter().enumerate() {
                unsafe { (*out_addrttls.add(i)).write(ip, *ttl) };
            }
            unsafe { *out_naddrttls = pairs.len() as c_int };
        }
        if !out.is_null() {
            match Hostent::from_parsed(res, family).map_err(|e| e.code()).and_then(|h| unsafe { build_hostent(h) }) {
                Ok(ptr) => unsafe { *out = ptr },
                Err(e) => {
                    unsafe { *out = std::ptr::null_mut() };
                    if !out_naddrttls.is_null() { unsafe { *out_naddrttls = 0 }; }
                    return e;
                }
            }
        }
        ARES_SUCCESS
    };
    let on_error = |status: c_int| -> c_int {
        if !out.is_null() { unsafe { *out = std::ptr::null_mut(); } }
        if !out_naddrttls.is_null() { unsafe { *out_naddrttls = 0; } }
        status
    };
    match try_parse() {
        Ok(res) => on_success(res),
        Err(err) => on_error(err),
    }
}

/// # Safety
/// `abuf` must be valid for `alen` bytes; `out`, `addrttls`, and `out_naddrttls` must be valid, writable pointers.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_a_reply(abuf: *const u8, alen: c_int, out: *mut *mut libc::hostent, addrttls: *mut ares_addrttl, out_naddrttls: *mut c_int) -> c_int {
    unsafe { parse_to_hostent(RECORD_TYPE_A, abuf, alen, out, addrttls, out_naddrttls, libc::AF_INET) }
}

/// # Safety
/// `abuf` must be valid for `alen` bytes; `out`, `addrttls`, and `out_naddrttls` must be valid, writable pointers.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_aaaa_reply(abuf: *const u8, alen: c_int, out: *mut *mut libc::hostent, addrttls: *mut ares_addr6ttl, out_naddrttls: *mut c_int) -> c_int {
    unsafe { parse_to_hostent(RECORD_TYPE_AAAA, abuf, alen, out, addrttls, out_naddrttls, libc::AF_INET6) }
}

/// # Safety
/// `abuf` must be valid for `alen` bytes and `addr` for `addrlen` bytes; `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_ptr_reply(abuf: *const u8, alen: c_int, addr: *const c_void, addrlen: c_int, family: c_int, out: *mut *mut libc::hostent) -> c_int {
    let build = || {
        if abuf.is_null() || alen < 0 {
            return Err(ARES_EBADRESP);
        }
        let buf = unsafe { std::slice::from_raw_parts(abuf, alen as usize) };
        let addr_records = addr_reply(buf, RECORD_TYPE_PTR, ReplyRequire::Aliases).map_err(|e| e.code())?;
        // Upstream copies the caller's address bytes verbatim and reports the
        // caller's family/addrlen (even AF_UNSPEC or a non-4/16 length); a NULL
        // address still yields the names/aliases with an empty address list.
        let raw_addr = if !addr.is_null() && addrlen > 0 {
            Some(unsafe { std::slice::from_raw_parts(addr as *const u8, addrlen as usize) })
        } else {
            None
        };
        let length = addrlen.max(0) as usize;
        unsafe {
            build_hostent(Hostent::from_parsed_explicit(
                addr_records,
                family,
                length,
                raw_addr,
            ).map_err(|e| e.code())?)
        }
    };
    unsafe { ares_fn_wrapper(out, build) }
}

/// # Safety
/// `abuf` must point to `alen` readable bytes and `out` must be a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn ares_parse_soa_reply(abuf: *const u8, alen: c_int, out: *mut *mut AresSoaReply) -> c_int {
    soa_status(unsafe { parse_to_singleptr::<SoaReply<'_>, AresSoaReply>(abuf, alen, out, RECORD_TYPE_SOA) }.into()).code()
}

/// # Safety
/// `hostent` must be NULL or a pointer previously returned by this library.
#[no_mangle]
pub unsafe extern "C" fn ares_free_hostent(hostent: *mut libc::hostent) {
    unsafe { free_hostent(hostent) };
}

/// # Safety
/// `s` must be NULL or a pointer previously returned by this library.
#[no_mangle]
pub unsafe extern "C" fn ares_free_string(s: *mut libc::c_void) {
    // Paired with the callback-backed buffer helpers in convert.rs.
    if !s.is_null() {
        unsafe { crate::mem::free(s) };
    }
}

/// Set the C `errno`, matching the platform's `inet_pton` contract.
#[cfg(unix)]
unsafe fn set_errno(err: c_int) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        unsafe { *libc::__errno_location() = err; }
    }
    #[cfg(target_os = "macos")]
    {
        unsafe { *libc::__error() = err; }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = err;
    }
}

#[cfg(not(unix))]
unsafe fn set_errno(_err: c_int) {}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_inet_pton(af: c_int, src: *const c_char, dst: *mut c_void) -> c_int {
    if af != libc::AF_INET && af != libc::AF_INET6 {
        // Upstream's inet_pton sets EAFNOSUPPORT for unknown families.
        unsafe { set_errno(libc::EAFNOSUPPORT) };
        return -1;
    }
    if src.is_null() || dst.is_null() {
        return 0;
    }
    let Some(s) = (unsafe { cstr_opt(src) }) else { return 0 };
    if af == libc::AF_INET {
        let Ok(addr) = s.parse::<std::net::Ipv4Addr>() else { return 0 };
        unsafe { std::ptr::copy_nonoverlapping(addr.octets().as_ptr(), dst as *mut u8, 4) };
        1
    } else {
        let Ok(addr) = s.parse::<std::net::Ipv6Addr>() else { return 0 };
        unsafe { std::ptr::copy_nonoverlapping(addr.octets().as_ptr(), dst as *mut u8, 16) };
        1
    }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_expand_name(
    encoded: *const u8,
    abuf: *const u8,
    alen: c_int,
    s: *mut *mut c_char,
    enclen: *mut libc::c_long,
) -> c_int {
    if encoded.is_null() || abuf.is_null() || s.is_null() || enclen.is_null() || alen < 0 {
        return ARES_EBADNAME;
    }
    unsafe {
        *s = std::ptr::null_mut();
        *enclen = 0;
    }
    let full_buf = unsafe { std::slice::from_raw_parts(abuf, alen as usize) };
    let offset = unsafe { encoded.offset_from(abuf) };
    if offset < 0 || offset as usize >= full_buf.len() {
        return ARES_EBADNAME;
    }
    let (cname, consumed) = match expand_name_at(full_buf, offset as usize) {
        Ok(expanded) => expanded,
        Err(e) => return e.code(),
    };
    let out = unsafe { malloc_cstr(cname.as_bytes()) };
    if out.is_null() { return ARES_ENOMEM; }
    unsafe {
        *s = out;
        *enclen = consumed as libc::c_long;
    }
    ARES_SUCCESS
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_inet_ntop(af: c_int, src: *const c_void, dst: *mut c_char, size: libc::socklen_t) -> *const c_char {
    if src.is_null() || dst.is_null() { return std::ptr::null(); }
    match af {
        libc::AF_INET => {
            let addr = unsafe { *(src as *const [u8; 4]) };
            let mut s = crate::mem::String::new_in(crate::mem::allocator());
            use std::fmt::Write;
            if write!(s, "{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3]).is_err() {
                return std::ptr::null();
            }
            if s.len() + 1 > size as usize { return std::ptr::null(); }
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr(), dst as *mut u8, s.len());
                *dst.add(s.len()) = 0;
            }
            dst
        }
        libc::AF_INET6 => {
            let addr = unsafe { *(src as *const [u8; 16]) };
            let ip6 = std::net::Ipv6Addr::from(addr);
            let mut s = crate::mem::String::new_in(crate::mem::allocator());
            use std::fmt::Write;
            if write!(s, "{ip6}").is_err() {
                return std::ptr::null();
            }
            if s.len() + 1 > size as usize { return std::ptr::null(); }
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr(), dst as *mut u8, s.len());
                *dst.add(s.len()) = 0;
            }
            dst
        }
        _ => std::ptr::null(),
    }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_expand_string(
    encoded: *const u8,
    abuf: *const u8,
    alen: c_int,
    s: *mut *mut u8,
    enclen: *mut libc::c_long,
) -> c_int {
    if encoded.is_null() || abuf.is_null() || s.is_null() || enclen.is_null() || alen < 0 {
        return ARES_EBADSTR;
    }
    unsafe {
        *s = std::ptr::null_mut();
        *enclen = 0;
    }
    let full_buf = unsafe { std::slice::from_raw_parts(abuf, alen as usize) };
    let offset = unsafe { encoded.offset_from(abuf) };
    if offset < 0 || offset as usize >= full_buf.len() {
        return ARES_EBADSTR;
    }
    let Some((str_data, encoded_len)) = expand_string_at(full_buf, offset as usize) else {
        return ARES_EBADSTR;
    };
    let out = unsafe { malloc_cstr(str_data) };
    if out.is_null() { return ARES_ENOMEM; }
    unsafe {
        *s = out as *mut u8;
        *enclen = encoded_len as libc::c_long; // length byte + string bytes
    }
    ARES_SUCCESS
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_create_query(
    name: *const c_char,
    dnsclass: c_int,
    qtype: c_int,
    id: c_int,
    rd: c_int,
    buf: *mut *mut u8,
    buflen: *mut c_int,
    max_udp_size: c_int,
) -> c_int {
    if name.is_null() {
        return ARES_EFORMERR;
    }
    if buf.is_null() || buflen.is_null() {
        return ARES_EFORMERR;
    }
    unsafe {
        *buf = std::ptr::null_mut();
        *buflen = 0;
    }
    let Some(name_str) = (unsafe { cstr_opt(name) }) else { return ARES_EBADNAME };

    let packet = match build_query(name_str, dnsclass as u32, qtype as u32, id as u16, rd != 0, max_udp_size) {
        Ok(p) => p,
        Err(e) => return e.code(),
    };
    let ptr = unsafe { malloc_bytes(&packet) };
    if ptr.is_null() { return ARES_ENOMEM; }
    unsafe {
        *buf = ptr;
        *buflen = packet.len() as c_int;
    }
    ARES_SUCCESS
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_mkquery(
    name: *const c_char,
    dnsclass: c_int,
    qtype: c_int,
    id: c_int,
    rd: c_int,
    buf: *mut *mut u8,
    buflen: *mut c_int,
) -> c_int {
    unsafe { ares_create_query(name, dnsclass, qtype, id, rd, buf, buflen, 0) }
}
