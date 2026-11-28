//! ares_addrinfo structures, list builders and ares_freeaddrinfo.

use super::*;

#[repr(C)]
pub struct ares_addrinfo_hints {
    pub ai_flags: c_int,
    pub ai_family: c_int,
    pub ai_socktype: c_int,
    pub ai_protocol: c_int,
}

#[repr(C)]
pub struct ares_addrinfo_node {
    pub ai_ttl: c_int,
    pub ai_flags: c_int,
    pub ai_family: c_int,
    pub ai_socktype: c_int,
    pub ai_protocol: c_int,
    pub ai_addrlen: libc::socklen_t,
    pub ai_addr: *mut libc::sockaddr,
    pub ai_next: *mut ares_addrinfo_node,
}

#[repr(C)]
pub struct ares_addrinfo_cname {
    pub ttl: c_int,
    pub alias: *mut c_char,
    pub name: *mut c_char,
    pub next: *mut ares_addrinfo_cname,
}

#[repr(C)]
pub struct ares_addrinfo {
    pub cnames: *mut ares_addrinfo_cname,
    pub nodes: *mut ares_addrinfo_node,
    pub name: *mut c_char,
}

/// Build the C node list from AddrRecords at delivery time, preserving arrival
/// order and carrying ai_ttl from the answer records.
pub(crate) fn nodes_from_addr_records(
    records: &[AddrRecord],
    port: u16,
    socktype: c_int,
    protocol: c_int,
) -> *mut ares_addrinfo_node {
    let mut head: *mut ares_addrinfo_node = std::ptr::null_mut();
    let mut tail: *mut ares_addrinfo_node = std::ptr::null_mut();
    for record in records {
        let (ai_family, ai_addrlen, ai_addr): (c_int, libc::socklen_t, *mut libc::sockaddr) = match record.ip {
            IpAddr::V4(v4) => {
                let sa = crate::mem::boxed_infallible(libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) },
                    sin_zero: [0; 8],
                });
                (libc::AF_INET, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                 crate::mem::into_raw(sa) as *mut libc::sockaddr)
            }
            IpAddr::V6(v6) => {
                let sa = crate::mem::boxed_infallible(libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: port.to_be(),
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr { s6_addr: v6.octets() },
                    sin6_scope_id: 0,
                });
                (libc::AF_INET6, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                 crate::mem::into_raw(sa) as *mut libc::sockaddr)
            }
        };
        let node = crate::mem::into_raw(crate::mem::boxed_infallible(ares_addrinfo_node {
            ai_ttl: record.ttl as c_int,
            ai_flags: 0,
            ai_family,
            ai_socktype: socktype,
            ai_protocol: protocol,
            ai_addrlen,
            ai_addr,
            ai_next: std::ptr::null_mut(),
        }));
        if head.is_null() {
            head = node;
        } else {
            unsafe { (*tail).ai_next = node };
        }
        tail = node;
    }
    head
}

/// Build the CNAME chain in reply order; `alias` is the owner, `name` the target,
/// and absent strings stay NULL.
pub(crate) fn cnames_from_entries(entries: &[crate::core::response::CnameEntry]) -> *mut ares_addrinfo_cname {
    let mut head: *mut ares_addrinfo_cname = std::ptr::null_mut();
    let mut tail: *mut ares_addrinfo_cname = std::ptr::null_mut();
    for entry in entries {
        let alias = entry
            .alias
            .as_ref()
            .map(|s| s.clone().into_raw())
            .unwrap_or(std::ptr::null_mut());
        let name = entry
            .name
            .as_ref()
            .map(|s| s.clone().into_raw())
            .unwrap_or(std::ptr::null_mut());
        let node = crate::mem::into_raw(crate::mem::boxed_infallible(ares_addrinfo_cname {
            ttl: entry.ttl as c_int,
            alias,
            name,
            next: std::ptr::null_mut(),
        }));
        if head.is_null() {
            head = node;
        } else {
            unsafe { (*tail).next = node };
        }
        tail = node;
    }
    head
}

pub(crate) fn build_ares_addrinfo(
    name: &str,
    nodes: *mut ares_addrinfo_node,
    cnames: *mut ares_addrinfo_cname,
) -> *mut ares_addrinfo {
    crate::mem::into_raw(crate::mem::boxed_infallible(ares_addrinfo {
        cnames,
        nodes,
        name: CString::new(name.as_bytes()).unwrap_or_default().into_raw(),
    }))
}

pub(crate) unsafe fn free_addrinfo_nodes(mut node: *mut ares_addrinfo_node) {
    while !node.is_null() {
        let next = (unsafe { &*node }).ai_next;
        if !(unsafe { &*node }).ai_addr.is_null() {
            match (unsafe { &*node }).ai_family {
                libc::AF_INET => { unsafe { crate::mem::drop_box((*node).ai_addr as *mut libc::sockaddr_in) }; }
                libc::AF_INET6 => { unsafe { crate::mem::drop_box((*node).ai_addr as *mut libc::sockaddr_in6) }; }
                _ => {}
            }
        }
        unsafe { crate::mem::drop_box(node) };
        node = next;
    }
}

#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn ares_freeaddrinfo(ai: *mut ares_addrinfo) {
    if ai.is_null() { return; }
    let ai_ref = unsafe { &*ai };

    unsafe { free_addrinfo_nodes(ai_ref.nodes) };

    let mut cname = ai_ref.cnames;
    while !cname.is_null() {
        let next = unsafe { (*cname).next };
        if !unsafe { (*cname).alias }.is_null() {
            drop(unsafe { CString::from_raw((*cname).alias) });
        }
        if !unsafe { (*cname).name }.is_null() {
            drop(unsafe { CString::from_raw((*cname).name) });
        }
        unsafe { crate::mem::drop_box(cname) };
        cname = next;
    }

    if !ai_ref.name.is_null() {
        drop(unsafe { CString::from_raw(ai_ref.name) });
    }
    unsafe { crate::mem::drop_box(ai) };
}
