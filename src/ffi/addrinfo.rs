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

/// Own the whole partially constructed graph, so every failure unwinds without
/// allocating and before any pointer is handed to the application.
struct Building(*mut ares_addrinfo);
impl Drop for Building {
    fn drop(&mut self) { unsafe { ares_freeaddrinfo(self.0) }; }
}

pub(crate) fn build_ares_addrinfo(out: &crate::core::async_client::AddrInfoOut, port: u16) -> Result<*mut ares_addrinfo, c_int> {
    let graph = Building(crate::mem::new_raw(ares_addrinfo {
        cnames: std::ptr::null_mut(), nodes: std::ptr::null_mut(), name: std::ptr::null_mut(),
    })?);
    // SAFETY: graph owns all linked nodes until the final transfer. Link each
    // empty node before allocating its children so the guard reclaims it on OOM.
    unsafe {
        (*graph.0).name = CString::new(out.name.as_bytes()).map_err(|e| e.code())?.into_raw();
        let mut link = &mut (*graph.0).nodes;
        for record in &out.records {
            *link = crate::mem::new_raw(ares_addrinfo_node {
                ai_ttl: record.ttl as c_int, ai_flags: 0,
                ai_family: if record.ip.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 },
                ai_socktype: out.socktype, ai_protocol: out.protocol,
                ai_addrlen: 0, ai_addr: std::ptr::null_mut(), ai_next: std::ptr::null_mut(),
            })?;
            let node = &mut **link;
            node.ai_addr = match record.ip {
                IpAddr::V4(v4) => {
                    node.ai_addrlen = std::mem::size_of::<libc::sockaddr_in>() as _;
                    crate::mem::new_raw(libc::sockaddr_in {
                        sin_family: libc::AF_INET as _, sin_port: port.to_be(),
                        sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) }, sin_zero: [0; 8],
                    })?.cast()
                }
                IpAddr::V6(v6) => {
                    node.ai_addrlen = std::mem::size_of::<libc::sockaddr_in6>() as _;
                    crate::mem::new_raw(libc::sockaddr_in6 {
                        sin6_family: libc::AF_INET6 as _, sin6_port: port.to_be(), sin6_flowinfo: 0,
                        sin6_addr: libc::in6_addr { s6_addr: v6.octets() }, sin6_scope_id: 0,
                    })?.cast()
                }
            };
            link = &mut node.ai_next;
        }
        let mut link = &mut (*graph.0).cnames;
        for entry in &out.cnames {
            *link = crate::mem::new_raw(ares_addrinfo_cname {
                ttl: entry.ttl as _, alias: std::ptr::null_mut(), name: std::ptr::null_mut(), next: std::ptr::null_mut(),
            })?;
            let node = &mut **link;
            if let Some(s) = &entry.alias { node.alias = CString::new(s.as_bytes()).map_err(|e| e.code())?.into_raw(); }
            if let Some(s) = &entry.name { node.name = CString::new(s.as_bytes()).map_err(|e| e.code())?.into_raw(); }
            link = &mut node.next;
        }
    }
    let ptr = graph.0;
    std::mem::forget(graph);
    Ok(ptr)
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
