//! The pure shape of a hostent result: which names, aliases and addresses a
//! reply yields. The ffi layer only builds the C graph mechanically.

use std::net::IpAddr;

use crate::mem::{CString, Owned, Vec};

use crate::core::hostfile::HostLookup;
use crate::core::packets::AddrRecord;
use crate::core::response::ParsedRRs;
use crate::core::sortlist::{apply_sortlist_ips, SortlistEntry};
use crate::core::AresError;
use crate::ffi::error::ARES_ENODATA;

/// A fully decided hostent: family, address filter, and NUL-safe aliases.
pub(crate) struct Hostent {
    pub name: CString,
    pub aliases: Vec<CString>,
    pub addrtype: i32,
    pub length: usize,
    pub addrs: Vec<IpAddr>,
    /// Address bytes supplied verbatim (PTR replies); each box has exactly
    /// `length` bytes, which need not be 4 or 16.
    pub raw_addrs: Vec<Owned<[u8]>>,
}

impl Hostent {
    /// A synthetic result with no aliases (IP literal / localhost); `addrs`
    /// must be non-empty.
    pub fn new(canonical: &str, addrs: Vec<IpAddr>) -> Result<Self, crate::core::AresError> {
        Self::from_lookup(HostLookup {
            canonical: crate::mem::string_from(canonical)?,
            aliases: crate::mem::empty_vec(),
            addrs,
        })
    }

    /// A hosts-file/IP-literal result: family from the first address; aliases
    /// with an embedded NUL are dropped and such a canonical name becomes empty.
    pub fn from_lookup(lookup: HostLookup) -> Result<Self, crate::core::AresError> {
        // No caller may turn an empty address list into a hostent (panics are
        // aborts across the C boundary); report ENODATA instead.
        let first = lookup.addrs.first().copied().ok_or(AresError::from(ARES_ENODATA))?;
        let (addrtype, length) = match first {
            IpAddr::V4(_) => (libc::AF_INET, 4),
            IpAddr::V6(_) => (libc::AF_INET6, 16),
        };
        let addrs = crate::mem::collect_vec(
            lookup.addrs.iter().filter(|ip| ip_len(ip) == length).copied(),
        )?;
        let aliases = crate::mem::collect_vec(
            lookup
                .aliases
                .into_iter()
                .filter_map(|s| CString::new(s.as_bytes()).ok()), // drop NUL-containing aliases
        )?;
        Ok(Hostent {
            name: CString::new(lookup.canonical.as_bytes())?,
            aliases,
            addrtype,
            length,
            addrs,
            raw_addrs: crate::mem::empty_vec(),
        })
    }

    /// A DNS result for an explicit family; an unknown family emits no addresses.
    pub fn from_parsed(rrs: ParsedRRs<AddrRecord>, family: i32) -> Result<Self, crate::core::AresError> {
        let length = match family {
            libc::AF_INET => 4,
            libc::AF_INET6 => 16,
            _ => 0,
        };
        let addrs = crate::mem::collect_vec(
            rrs.items.iter().map(|r| r.ip).filter(|ip| ip_len(ip) == length),
        )?;
        Ok(Hostent {
            name: rrs.name,
            aliases: rrs.aliases,
            addrtype: family,
            length,
            addrs,
            raw_addrs: crate::mem::empty_vec(),
        })
    }

    /// A result whose metadata comes straight from the caller: `addrtype` and
    /// `length` are reported as given, and `raw_addr` (if any) is copied
    /// verbatim rather than decoded as an IPv4/IPv6 address. This is the PTR/NS
    /// contract, where the reply itself carries no address records.
    pub fn from_parsed_explicit(
        rrs: ParsedRRs<AddrRecord>,
        addrtype: i32,
        length: usize,
        raw_addr: Option<&[u8]>,
    ) -> Result<Self, crate::core::AresError> {
        let mut raw_addrs = crate::mem::empty_vec();
        if let Some(bytes) = raw_addr.filter(|bytes| !bytes.is_empty()) {
            let bytes = crate::mem::vec_from_slice(bytes)?;
            raw_addrs.push(bytes.into_boxed_slice()?)?;
        }
        Ok(Hostent {
            name: rrs.name,
            aliases: rrs.aliases,
            addrtype,
            length,
            addrs: crate::mem::empty_vec(),
            raw_addrs,
        })
    }

    /// Apply the channel sortlist, whether the addresses came from hosts or DNS.
    pub fn sort_addrs(&mut self, sortlist: &[SortlistEntry]) {
        if !sortlist.is_empty() {
            apply_sortlist_ips(sortlist, &mut self.addrs);
        }
    }
}

fn ip_len(ip: &IpAddr) -> usize {
    match ip {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    }
}

pub(crate) fn addrttl_fill(
    items: &[AddrRecord],
    want_v4: bool,
    max: i32,
) -> Result<Vec<(IpAddr, u32)>, crate::core::AresError> {
    // A negative capacity is "no entries", never a huge usize.
    let max = usize::try_from(max).unwrap_or(0);
    crate::mem::collect_vec(
        items
            .iter()
            .filter(|r| matches!(r.ip, IpAddr::V4(_)) == want_v4)
            .take(max)
            .map(|r| (r.ip, r.ttl)),
    ).map_err(crate::core::AresError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::sortlist::SortlistEntry;
    use std::net::Ipv4Addr;

    /// No caller may hand `from_lookup` an empty address list; if one does
    /// anyway, the answer is ENODATA, never an index panic (panics are
    /// aborts across the C boundary).
    #[test]
    fn from_lookup_with_no_addresses_reports_enodata() {
        let lookup = HostLookup {
            canonical: crate::mem::string_from("example.test").unwrap(),
            aliases: crate::mem::empty_vec(),
            addrs: crate::mem::empty_vec(),
        };
        let err = match Hostent::from_lookup(lookup) {
            Err(e) => e,
            Ok(_) => panic!("an empty address list must not produce a hostent"),
        };
        assert_eq!(err.code(), ARES_ENODATA);
    }

    #[test]
    fn channel_sortlist_applies_to_hosts_derived_hostent() {
        let lookup = HostLookup {
            canonical: crate::mem::string_from("example.test").unwrap(),
            aliases: crate::mem::empty_vec(),
            addrs: crate::mem::vec_from_array([
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            ]).unwrap(),
        };
        let mut host = Hostent::from_lookup(lookup).unwrap();
        let sortlist = vec![
            SortlistEntry::from_parts(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 0)), 24).unwrap(),
        ];
        host.sort_addrs(&sortlist);
        assert_eq!(host.addrs[0], IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    }
}
