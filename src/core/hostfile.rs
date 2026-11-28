use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use crate::core::AresError;
use crate::mem::{String, Vec};

fn fs_io_error(e: fallible_collections2::fs::Error) -> std::io::Error {
    match e {
        fallible_collections2::fs::Error::Os(n) => std::io::Error::from_raw_os_error(n),
        _ => std::io::ErrorKind::InvalidData.into(),
    }
}

/// Address family filter for lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
    Any,
}

impl AddressFamily {
    /// The lookup filter for a POSIX `AF_*` constant; callers map `None` to
    /// their own status (ENOTIMP, ENOTFOUND, or lenient `Any` for getaddrinfo).
    pub fn from_af(af: libc::c_int) -> Option<Self> {
        match af {
            libc::AF_INET => Some(Self::Ipv4),
            libc::AF_INET6 => Some(Self::Ipv6),
            libc::AF_UNSPEC => Some(Self::Any),
            _ => None,
        }
    }
}

/// A merged hosts entry: every IP and name upstream folds together across
/// lines that share an IP or any hostname.
#[derive(Debug, PartialEq, Eq)]
pub struct HostEntry {
    pub ips: Vec<IpAddr>,
    /// File order; the first name is the primary/canonical hostname.
    pub names: Vec<String>,
}

impl HostEntry {
    fn canonical(&self) -> &str {
        self.names.first().map(|name| name.as_str()).unwrap_or("")
    }

    pub fn has_name(&self, name: &str) -> bool {
        self.names.iter().any(|n| n.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HostLookup {
    pub canonical: String,
    pub aliases: Vec<String>,
    pub addrs: Vec<IpAddr>,
}

/// Upstream caps the alias list derived from one hosts entry at 100.
const MAX_HOST_ALIASES: usize = 100;

#[derive(Debug)]
pub struct Hosts {
    entries: Vec<HostEntry>,
}

impl Default for Hosts {
    fn default() -> Self {
        Self { entries: crate::mem::empty_vec() }
    }
}

impl Hosts {
    /// Parse hosts content, merging like upstream `ares_hosts_file_add`: an IP
    /// match is checked first, then any hostname match; names keep file order.
    pub fn parse(content: &str) -> Result<Self, crate::core::AresError> {
        let mut hosts = Self::default();

        for line in content.lines() {
            if let Some(entry) = Self::parse_line(line)? {
                hosts.add_entry(entry)?;
            }
        }

        Ok(hosts)
    }

    pub fn from_path<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let path = path.as_ref().to_str().ok_or(std::io::ErrorKind::InvalidInput)?;
        let bytes = fallible_collections2::fs::read_to_end_in(path, crate::mem::allocator())
            .map_err(fs_io_error)?;
        let content = std::str::from_utf8(&bytes)
            .map_err(|_| std::io::ErrorKind::InvalidData)?;
        Self::parse(content).map_err(|_| std::io::ErrorKind::OutOfMemory.into())
    }

    fn parse_line(line: &str) -> Result<Option<HostEntry>, crate::core::AresError> {
        let line = match line.find('#') {
            Some(pos) => &line[..pos],
            None => line,
        };

        let mut parts = line.split_whitespace();

        let Some(ip_str) = parts.next() else { return Ok(None) };
        let Ok(ip) = IpAddr::from_str(ip_str) else { return Ok(None) };

        let mut names = crate::mem::empty_vec();
        for name in parts {
            if !names.iter().any(|n: &String| n.eq_ignore_ascii_case(name)) {
                names.push(crate::mem::string_from(name)?)?;
            }
        }
        if names.is_empty() {
            return Ok(None);
        }

        Ok(Some(HostEntry { ips: crate::mem::vec_from_array([ip])?, names }))
    }

    fn add_entry(&mut self, entry: HostEntry) -> Result<(), crate::core::AresError> {
        let Some(ip) = entry.ips.first().copied() else { return Ok(()) };
        let Some(match_idx) = self.find_merge_target(ip, &entry.names) else {
            self.entries.push(entry)?;
            return Ok(());
        };

        let mut new_names = crate::mem::empty_vec();
        for name in entry.names.into_iter() {
            if self.entries[match_idx].has_name(&name) {
                continue;
            }
            // Upstream's host hash has first-wins semantics: a name already
            // owned by a different group is not moved into this one.
            if self
                .entries
                .iter()
                .enumerate()
                .any(|(i, e)| i != match_idx && e.has_name(&name))
            {
                continue;
            }
            new_names.push(name)?;
        }

        let target = &mut self.entries[match_idx];
        if !target.ips.contains(&ip) {
            target.ips.push(ip)?;
        }
        target.names.extend(new_names)?;
        Ok(())
    }

    /// IP matches win over hostname matches; hostnames are checked in file order.
    fn find_merge_target(&self, ip: IpAddr, names: &[String]) -> Option<usize> {
        if let Some(idx) = self.entries.iter().position(|e| e.ips.contains(&ip)) {
            return Some(idx);
        }
        for name in names {
            if let Some(idx) = self.entries.iter().position(|e| e.has_name(name)) {
                return Some(idx);
            }
        }
        None
    }

    pub fn lookup(
        &self,
        name: &str,
        family: AddressFamily,
    ) -> Result<Option<HostLookup>, AresError> {
        let Some(entry) = self.entries.iter().find(|e| e.has_name(name)) else {
            return Ok(None);
        };

        let addrs: Vec<IpAddr> = crate::mem::collect_vec(
            entry
                .ips
                .iter()
                .copied()
                .filter(|ip| match family {
                    AddressFamily::Any => true,
                    AddressFamily::Ipv4 => ip.is_ipv4(),
                    AddressFamily::Ipv6 => ip.is_ipv6(),
                }),
        )?;
        if addrs.is_empty() {
            return Ok(None);
        }

        Ok(Some(HostLookup {
            canonical: crate::mem::string_from(entry.canonical())?,
            aliases: entry_alias_list(entry)?,
            addrs,
        }))
    }

    pub fn reverse_lookup(&self, ip: IpAddr) -> Result<Option<HostLookup>, AresError> {
        let Some(entry) = self.entries.iter().find(|e| e.ips.contains(&ip)) else {
            return Ok(None);
        };
        let addrs: Vec<IpAddr> = crate::mem::collect_vec(
            entry
                .ips
                .iter()
                .copied()
                .filter(|candidate| candidate.is_ipv4() == ip.is_ipv4()),
        )?;

        Ok(Some(HostLookup {
            canonical: crate::mem::string_from(entry.canonical())?,
            aliases: entry_alias_list(entry)?,
            addrs,
        }))
    }
}

/// Names after the primary, capped at the upstream 100-alias limit.
fn entry_alias_list(entry: &HostEntry) -> Result<Vec<String>, AresError> {
    let mut out = crate::mem::empty_vec();
    for name in entry.names.iter().skip(1).take(MAX_HOST_ALIASES) {
        out.push(name.clone_in(crate::mem::allocator())?)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const SAMPLE_HOSTS: &str = r#"
# This is a comment
127.0.0.1       localhost localhost.localdomain loopback
::1             localhost ip6-localhost

# Server entries
192.168.1.10    myserver myserver.local
192.168.1.11    myserver
fd00::10        myserver

10.0.0.1        gateway router
"#;

    #[test]
    fn test_parse_basic() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();
        // Lines merge by shared hostname: localhost (v4+v6), the three
        // myserver lines, and gateway.
        assert_eq!(hosts.entries.len(), 3);
        assert_eq!(hosts.entries[0].ips.len(), 2);
        assert_eq!(hosts.entries[1].ips.len(), 3);
    }

    #[test]
    fn test_parse_line_with_comment() {
        let entry = Hosts::parse_line("127.0.0.1 localhost # this is a comment").unwrap();
        assert!(entry.is_some());
        let entry = entry.unwrap();
        assert_eq!(entry.ips.as_slice(), &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
        assert_eq!(entry.names.as_slice(), &["localhost"]);
        assert_eq!(entry.canonical(), "localhost");
    }

    #[test]
    fn test_parse_line_with_aliases() {
        let entry = Hosts::parse_line("127.0.0.1 localhost localhost.localdomain loopback").unwrap();
        assert!(entry.is_some());
        let entry = entry.unwrap();
        assert_eq!(entry.names[0], "localhost");
        assert_eq!(&entry.names[1..], &["localhost.localdomain", "loopback"]);
    }

    #[test]
    fn test_parse_ipv6() {
        let entry = Hosts::parse_line("::1 localhost").unwrap();
        assert!(entry.is_some());
        let entry = entry.unwrap();
        assert_eq!(
            entry.ips.as_slice(),
            &[IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1))]
        );
    }

    #[test]
    fn test_parse_empty_line() {
        assert!(Hosts::parse_line("").unwrap().is_none());
        assert!(Hosts::parse_line("   ").unwrap().is_none());
        assert!(Hosts::parse_line("# comment only").unwrap().is_none());
    }

    #[test]
    fn test_parse_malformed() {
        assert!(Hosts::parse_line("not-an-ip hostname").unwrap().is_none());
        assert!(Hosts::parse_line("127.0.0.1").unwrap().is_none()); // no hostname
    }

    #[test]
    fn test_lookup_localhost() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.lookup("localhost", AddressFamily::Any).unwrap();
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.addrs.len(), 2); // 127.0.0.1 and ::1
        assert_eq!(
            result.aliases.as_slice(),
            &["localhost.localdomain", "loopback", "ip6-localhost"]
        );
    }

    #[test]
    fn test_lookup_ipv4_only() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.lookup("localhost", AddressFamily::Ipv4).unwrap();
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.addrs.len(), 1);
        assert!(result.addrs[0].is_ipv4());
    }

    #[test]
    fn test_lookup_ipv6_only() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.lookup("localhost", AddressFamily::Ipv6).unwrap();
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.addrs.len(), 1);
        assert!(result.addrs[0].is_ipv6());
    }

    #[test]
    fn test_lookup_multiple_ips() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.lookup("myserver", AddressFamily::Any).unwrap();
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.addrs.len(), 3); // two IPv4, one IPv6
        assert_eq!(result.canonical, "myserver");
        assert_eq!(result.aliases.as_slice(), &["myserver.local"]);
    }

    #[test]
    fn test_merge_by_alias_and_ip_across_lines() {
        let hosts = Hosts::parse(
            "1.2.3.4 primary.example alias1 alias2\n\
             5.6.7.8 primary.example alias3\n",
        ).unwrap();
        assert_eq!(hosts.entries.len(), 1);

        let result = hosts.lookup("alias1", AddressFamily::Any).unwrap().unwrap();
        assert_eq!(result.canonical, "primary.example");
        assert_eq!(result.aliases.as_slice(), &["alias1", "alias2", "alias3"]);
        assert_eq!(
            result.addrs.as_slice(),
            &[
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)),
            ]
        );

        // A reverse lookup of the second line's address sees the whole group.
        let rev = hosts
            .reverse_lookup(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)))
            .unwrap().unwrap();
        assert_eq!(rev.canonical, "primary.example");
        assert_eq!(rev.aliases.as_slice(), &["alias1", "alias2", "alias3"]);
        assert_eq!(rev.addrs.len(), 2);
    }

    #[test]
    fn test_alias_output_is_capped_at_100() {
        let mut line = crate::mem::string_from("1.2.3.4 primary").unwrap();
        for i in 0..150 {
            line.push_str(&format!(" alias{i}")).unwrap();
        }
        let hosts = Hosts::parse(&line).unwrap();
        let result = hosts.lookup("primary", AddressFamily::Any).unwrap().unwrap();
        assert_eq!(result.aliases.len(), MAX_HOST_ALIASES);
    }

    #[test]
    fn test_lookup_by_alias() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.lookup("loopback", AddressFamily::Any).unwrap();
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.canonical, "localhost");
    }

    #[test]
    fn test_lookup_case_insensitive() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.lookup("LOCALHOST", AddressFamily::Any).unwrap();
        assert!(result.is_some());

        let result = hosts.lookup("MyServer", AddressFamily::Any).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn test_lookup_not_found() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.lookup("nonexistent", AddressFamily::Any).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_reverse_lookup() {
        let hosts = Hosts::parse(SAMPLE_HOSTS).unwrap();

        let result = hosts.reverse_lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).unwrap();
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.canonical, "gateway");
        assert!(result.aliases.iter().any(|alias| alias == "router"));
    }
}
