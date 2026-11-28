use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use crate::mem::{join, String, Vec};

#[derive(Debug, PartialEq, Eq)]
pub struct SysConfig {
    pub nameservers: Vec<(IpAddr, Option<u16>)>,
    // Parallel to `nameservers`.
    pub tcp_ports: Vec<Option<u16>>,
    /// IPv6 scope ids, parallel to `nameservers` (0 = unscoped). resolv.conf
    /// entries never carry a scope, so parsing pushes 0 for each nameserver.
    pub scopes: Vec<u32>,
    pub domain: Option<String>,
    pub search: Vec<String>,
    /// Raw `lookup`/`hostresorder` tokens mapped to c-ares's `b`/`f` order.
    pub lookups: Option<String>,
    pub sortlist: Option<String>,
    pub options: SysConfigOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysConfigOptions {
    pub ndots: u32,
    pub attempts: u32,
    pub timeout_ms: u32,
    /// Whether a usable `attempts`/`retry` token was present. Upstream keeps
    /// its sysconfig value unset when the token is absent or rejected, so
    /// `reinit` must preserve the channel's previous value in that case.
    pub attempts_set: bool,
    /// Whether a usable `timeout`/`retrans` token was present (same rule).
    pub timeout_ms_set: bool,
    pub use_vc: bool,
    pub rotate: bool,
    pub inet6: bool,
    pub edns0: bool,
}

impl Default for SysConfigOptions {
    fn default() -> Self {
        SysConfigOptions {
            ndots: 1,
            attempts: 3,
            timeout_ms: 2000,
            attempts_set: false,
            timeout_ms_set: false,
            use_vc: false,
            rotate: false,
            inet6: false,
            edns0: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    MissingValue { keyword: String },
    InvalidNumber { keyword: String, value: String },
    NoMemory,
}

impl From<fallible_collections2::ReserveError> for ParseError {
    fn from(_: fallible_collections2::ReserveError) -> Self { ParseError::NoMemory }
}
impl From<fallible_collections2::VecError> for ParseError {
    fn from(_: fallible_collections2::VecError) -> Self { ParseError::NoMemory }
}
impl From<fallible_collections2::StringError> for ParseError {
    fn from(_: fallible_collections2::StringError) -> Self { ParseError::NoMemory }
}

impl Default for SysConfig {
    fn default() -> Self {
        SysConfig {
            nameservers: crate::mem::empty_vec(),
            tcp_ports: crate::mem::empty_vec(),
            scopes: crate::mem::empty_vec(),
            domain: None,
            search: crate::mem::empty_vec(),
            lookups: None,
            sortlist: None,
            options: SysConfigOptions::default(),
        }
    }
}

impl SysConfig {
    pub(crate) fn try_clone(&self) -> Result<Self, crate::core::AresError> {
        let alloc = crate::mem::allocator();
        Ok(SysConfig {
            nameservers: crate::mem::collect_vec(self.nameservers.iter().copied())?,
            tcp_ports: crate::mem::collect_vec(self.tcp_ports.iter().copied())?,
            scopes: crate::mem::collect_vec(self.scopes.iter().copied())?,
            domain: self.domain.as_ref().map(|s| s.clone_in(alloc)).transpose()?,
            search: {
                let mut search = crate::mem::empty_vec();
                for s in &self.search {
                    search.push(s.clone_in(alloc)?)?;
                }
                search
            },
            lookups: self.lookups.as_ref().map(|s| s.clone_in(alloc)).transpose()?,
            sortlist: self.sortlist.as_ref().map(|s| s.clone_in(alloc)).transpose()?,
            options: self.options.clone(),
        })
    }
}

impl FromStr for SysConfig {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut conf = SysConfig::default();

        for raw_line in s.lines() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() { continue; }

            let mut parts = line.split_whitespace();
            let Some(keyword) = parts.next() else { continue };
            let rest = crate::mem::collect_vec(parts)?;
            let [arg1, ..] = rest[..] else { return Err(ParseError::MissingValue { keyword: crate::mem::string_from(keyword)? })  };

            match keyword {
                "nameserver" => {
                    for tok in &rest {
                        // Skip invalid tokens rather than failing on a malformed
                        // resolv.conf (matches upstream).
                        if let Some(ns) = parse_ns_addr(tok) {
                            conf.nameservers.push(ns)?;
                            conf.tcp_ports.push(None)?;
                            conf.scopes.push(0)?;
                        }
                    }
                }
                "domain" => conf.domain = Some(crate::mem::string_from(arg1)?),
                "search" => {
                    for token in &rest {
                        conf.search.push(crate::mem::string_from(*token)?)?;
                    }
                }
                "lookup" | "hostresorder" => {
                    let lookups = parse_lookups(&rest)?;
                    if !lookups.is_empty() {
                        conf.lookups = Some(lookups);
                    }
                }
                "sortlist" => conf.sortlist = Some(join(&rest, " ")?),
                "options" => parse_options_into(&mut conf.options, &join(&rest, " ")?)?,
                _ => continue,
            }
        }

        Ok(conf)
    }
}

/// Map resolv.conf `lookup`/`hostresorder` tokens to upstream's compact
/// order string (`b` = DNS, `f` = hosts file), de-duplicated in input order.
fn parse_lookups(tokens: &[&str]) -> Result<String, ParseError> {
    let mut out = String::new_in(crate::mem::allocator());
    for token in tokens {
        let ch = if ["dns", "bind", "resolv", "resolve"].iter().any(|v| token.eq_ignore_ascii_case(v)) {
            Some('b')
        } else if ["files", "file", "local"].iter().any(|v| token.eq_ignore_ascii_case(v)) {
            Some('f')
        } else {
            None
        };
        if let Some(ch) = ch {
            if !out.contains(ch) {
                out.push(ch)?;
            }
        }
    }
    Ok(out)
}

fn strip_comment(line: &str) -> &str {
    let idx = line.find(|c| ";#".contains(c)).unwrap_or(line.len());
    line[..idx].trim()
}

fn parse_options_into(opts: &mut SysConfigOptions, src: &str) -> Result<(), ParseError> {
    for token in src.split_whitespace() {
        let (key, val) = token.split_once(['=', ':']).unwrap_or((token, ""));

        match key {
            "ndots" => opts.ndots = take_num_arg(key, val)?,
            // Upstream rejects zero values for these options, leaving the
            // previous/default setting in place.
            "attempts" | "retry" => {
                let attempts = take_num_arg::<u32>(key, val)?;
                if attempts != 0 {
                    opts.attempts = attempts;
                    opts.attempts_set = true;
                }
            }
            // `secs * 1000` must not overflow: an out-of-range value is
            // ignored rather than wrapping to a tiny timeout.
            "timeout" | "retrans" => {
                let secs = take_num_arg::<u64>(key, val)?;
                if let Some(ms) = u32::try_from(secs).ok().and_then(|s| s.checked_mul(1000)) {
                    if ms != 0 {
                        opts.timeout_ms = ms;
                        opts.timeout_ms_set = true;
                    }
                }
            }
            "use-vc" | "usevc" => opts.use_vc = true,
            "rotate" => opts.rotate = true,
            "inet6" => opts.inet6 = true,
            "edns0" => opts.edns0 = true,
            _ => {},
        }
    }
    Ok(())
}

fn take_num_arg<T: FromStr>(keyword: &str, val: &str) -> Result<T, ParseError> {
    match val {
        "" => Err(ParseError::MissingValue { keyword: crate::mem::string_from(keyword)? }),
        _ => val.parse().map_err(|_| ParseError::InvalidNumber { keyword: crate::mem::string_from(keyword).unwrap_or_else(|_| crate::mem::string()), value: crate::mem::string_from(val).unwrap_or_else(|_| crate::mem::string()) }),
    }
    
}

pub fn apply_env_overrides(config: &mut SysConfig) -> Result<(), ParseError> {
    if let Ok(Some(val)) = fallible_collections2::env::var_in("LOCALDOMAIN", crate::mem::allocator()) {
        let val = val.trim();
        if !val.is_empty() {
            config.search.clear();
            for token in val.split_whitespace() {
                config.search.push(crate::mem::string_from(token)?)?;
            }
            config.domain = match config.search.first() {
                Some(domain) => Some(domain.clone_in(crate::mem::allocator())?),
                None => None,
            };
        }
    }

    if let Ok(Some(val)) = fallible_collections2::env::var_in("RES_OPTIONS", crate::mem::allocator()) {
        let val = val.trim();
        if !val.is_empty() {
            let opts_str = val.strip_prefix("options").map(|s| s.trim_start()).unwrap_or(val);
            parse_options_into(&mut config.options, opts_str)?;
        }
    }
    Ok(())
}

pub fn parse_ns_addr(s: &str) -> Option<(IpAddr, Option<u16>)> {
    if let Ok(sa) = SocketAddr::from_str(s) {
        return Some((sa.ip(), Some(sa.port())));
    }

    if let Ok(ip) = IpAddr::from_str(s) {
        return Some((ip, None))
    }

    // Bracketed IPv6 without a port, e.g. "[::1]".
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len()-1];
        if let Ok(ip) = IpAddr::from_str(inner) {
            return Some((ip, None));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Documented c-ares defaults: `DEFAULT_TIMEOUT` is 2000 ms,
    /// `DEFAULT_TRIES` is 3, and ndots is 1.
    #[test]
    fn defaults_match_documented_timeout_and_tries() {
        let opts = SysConfigOptions::default();
        assert_eq!(opts.ndots, 1, "documented default ndots");
        assert_eq!(opts.attempts, 3, "documented default tries");
        assert_eq!(opts.timeout_ms, 2000, "documented default timeout in ms");
    }

    #[test]
    fn skips_malformed_nameserver() {
        // A malformed nameserver token must be skipped, not panic on init/reinit.
        let input = "nameserver 8.8.8.8\nnameserver not-an-ip\nnameserver 1.1.1.1\n";
        let conf: SysConfig = input.parse().unwrap();
        assert_eq!(conf.nameservers.len(), 2, "the invalid token is skipped");
        assert_eq!(conf.nameservers.len(), conf.tcp_ports.len(), "parallel vecs stay in sync");
    }

    #[test]
    fn parse_minimal() {
        let input = "nameserver 1.1.1.1\n";
        let conf: SysConfig = input.parse().unwrap();
        assert_eq!(conf.nameservers.len(), 1);
        assert_eq!(conf.domain, None);
        assert!(conf.search.is_empty());
        assert_eq!(conf.options.timeout_ms, 2000);
        assert_eq!(conf.options.attempts, 3);
    }

    #[test]
    fn parse_multiple_nameservers_and_search() {
        let input = r#"
            # Sample resolv.conf
            nameserver 1.1.1.1 8.8.8.8
            nameserver 2001:4860:4860::8888 ; inline comment
            domain example.com
            search corp.local example.org
            options ndots:2 attempts:4 timeout:3 rotate use-vc
        "#;
        let conf: SysConfig = input.parse().unwrap();
        assert_eq!(conf.nameservers.len(), 3);
        assert_eq!(conf.search.as_slice(), &["corp.local", "example.org"]);
        assert_eq!(conf.options.ndots, 2);
        assert_eq!(conf.options.attempts, 4);
        assert_eq!(conf.options.timeout_ms, 3000);
        assert!(conf.options.rotate);
        assert!(conf.options.use_vc);
    }

    #[test]
    fn parse_options_variants() {
        let input = "options retrans=7 edns0 foo=bar baz:9 qux";
        let conf: SysConfig = input.parse().unwrap();
        assert_eq!(conf.options.timeout_ms, 7000);
        assert!(conf.options.edns0);
    }

    /// Upstream rejects zero timer values and an overflowing `* 1000`
    /// conversion; each ignored token leaves the prior/default value.
    #[test]
    fn ignores_zero_and_overflowing_timer_options() {
        let conf: SysConfig = "options timeout:0 attempts:0\n".parse().unwrap();
        assert_eq!(conf.options.timeout_ms, 2000);
        assert_eq!(conf.options.attempts, 3);
        assert!(!conf.options.timeout_ms_set);
        assert!(!conf.options.attempts_set);

        let conf: SysConfig = "options timeout:4294968 attempts:1\n".parse().unwrap();
        assert_eq!(conf.options.timeout_ms, 2000, "overflowing timeout is ignored");
        assert!(!conf.options.timeout_ms_set);
        assert_eq!(conf.options.attempts, 1);
        assert!(conf.options.attempts_set);

        // A later valid token still applies after an ignored one.
        let conf: SysConfig = "options timeout:0 retrans:2 attempts:0 retry:5\n".parse().unwrap();
        assert_eq!(conf.options.timeout_ms, 2000);
        assert_eq!(conf.options.attempts, 5);
        assert!(conf.options.timeout_ms_set);
        assert!(conf.options.attempts_set);
    }

    #[test]
    fn missing_value_errors() {
        let input = "domain\nsearch\noptions ndots";
        let err = input.parse::<SysConfig>().unwrap_err();
        match err {
            ParseError::MissingValue { .. } => {},
            _ => panic!("unexpected error: {:?}", err),
        }
    }

    #[test]
    fn parses_lookup_and_hostresorder_order() {
        let conf: SysConfig = "lookup bind files\n".parse().unwrap();
        assert_eq!(conf.lookups.as_deref(), Some("bf"));

        let conf: SysConfig = "hostresorder files bind\n".parse().unwrap();
        assert_eq!(conf.lookups.as_deref(), Some("fb"));

        // Unknown tokens are skipped; duplicates keep first position.
        let conf: SysConfig = "lookup garbage bind local bind\n".parse().unwrap();
        assert_eq!(conf.lookups.as_deref(), Some("bf"));
    }
}
