//! The address lookups: `gethostbyname` (preflight cascade, single-family
//! Hostent pick, cache store, sortlist) and `getaddrinfo`, sharing the
//! `resolve_addrinfo` DNS phase (search names x `query_families` A/AAAA race with
//! A-cancels-AAAA), mirroring upstream where `ares_gethostbyname` is a shell over
//! `ares_getaddrinfo`.

use super::*;

impl AsyncClient {
    /// ares_gethostbyname: the pre-DNS cascade (ASCII/onion/family/IP-literal/
    /// hosts/localhost/HOSTALIASES/no-servers/query-cache) then search-domain DNS.
    /// Preflight has no `.await`, so a sync hit fires re-entrantly on first poll.
    pub(crate) async fn gethostbyname(self, hostname: String, family: c_int) -> HostReply {
        let timeouts = Cell::new(0);
        let result = self.gethostbyname_inner(hostname, family, &timeouts).await;
        (result, timeouts.get())
    }

    async fn gethostbyname_inner(
        &self,
        hostname: String,
        family: c_int,
        timeouts: &Cell<c_int>,
    ) -> Result<Hostent, AresError> {
        if !hostname.is_ascii() {
            return Err(ARES_EBADNAME.into());
        }
        if is_onion_domain(&hostname) {
            return Err(ARES_ENOTFOUND.into());
        }
        let filter = AddressFamily::from_af(family).ok_or(ARES_ENOTIMP)?;

        // IP literal (a family mismatch falls through, not fails).
        if let Ok(ip) = hostname.parse::<IpAddr>() {
            let matches = match filter {
                AddressFamily::Ipv4 => ip.is_ipv4(),
                AddressFamily::Ipv6 => ip.is_ipv6(),
                AddressFamily::Any => true,
            };
            if matches {
                return Ok(self.finalize_hostent(Hostent::new(&hostname, crate::mem::vec_from_array([ip])?)?));
            }
        }

        // Resolver order (`lookup` from resolv.conf, default "fb"): 'f' = hosts
        // file, 'b' = DNS; unknown chars ignored (upstream next_lookup).
        let order: Vec<char> = crate::mem::collect_vec(self.lookups.chars())?;
        let mut last_error: AresError = ARES_ECONNREFUSED.into();
        for ch in order.into_iter() {
            match ch {
                'f' => {
                    let hosts_lookup = match self.hostsfile() {
                        Some(hosts) => hosts.lookup(&hostname, filter)?,
                        None => None,
                    };
                    if let Some(lookup) = hosts_lookup {
                        if !lookup.addrs.is_empty() {
                            return Ok(self.finalize_hostent(Hostent::from_lookup(lookup)?));
                        }
                    }

                    // RFC 6761: localhost / *.localhost → loopback (part of the
                    // upstream file lookup).
                    if is_localhost(&hostname) {
                        let addrs = match filter {
                            AddressFamily::Ipv4 => crate::mem::vec_from_array([IpAddr::V4(Ipv4Addr::LOCALHOST)])?,
                            AddressFamily::Ipv6 => crate::mem::vec_from_array([IpAddr::V6(Ipv6Addr::LOCALHOST)])?,
                            AddressFamily::Any => crate::mem::vec_from_array([IpAddr::V6(Ipv6Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::LOCALHOST)])?,
                        };
                        return Ok(self.finalize_hostent(Hostent::new(&hostname, addrs)?));
                    }
                }
                'b' => {
                    // RFC 6761: localhost names never reach the nameservers.
                    if is_localhost(&hostname) {
                        continue;
                    }

                    // HOSTALIASES (single-label names); NOALIASES disables it.
                    let (resolved, alias_found) = match hostaliases_lookup(
                        &hostname,
                        self.flags & ARES_FLAG_NOALIASES != 0,
                    ) {
                        Ok(Some(alias)) => (alias, true),
                        Ok(None) => (hostname.clone_in(crate::mem::allocator())?, false),
                        Err(status) => return Err(status.into()),
                    };

                    if self.servers.is_empty() {
                        last_error = ARES_ENOSERVER.into();
                        continue;
                    }

                    let cache_rtype = if matches!(filter, AddressFamily::Ipv4) { RTYPE_A } else { RTYPE_AAAA };
                    let cache_family = if matches!(filter, AddressFamily::Ipv4) { AF_INET } else { AF_INET6 };
                    let cache_key = CacheKey::new(
                        &resolved,
                        cache_rtype,
                        ARES_CLASS_IN,
                        0,
                        self.recursion_desired(),
                        false,
                    )?;
                    let cached = self.shared.cache.borrow_mut().get(&cache_key, Instant::now())?;
                    if let Some(cached) = cached {
                        if let Ok(rrs) = addr_reply(&cached, cache_rtype, ReplyRequire::Items) {
                            return Ok(self.finalize_hostent(Hostent::from_parsed(rrs, cache_family)?));
                        }
                    }

                    // Candidate names in order; trailing dots kept verbatim
                    // (unlike ares_search) so query/cache/store keys match.
                    let dots = resolved.chars().filter(|&c| c == '.').count() as u32;
                    let no_search = alias_found || self.flags & ARES_FLAG_NOSEARCH != 0;
                    let names = if !no_search && dots < self.config.options.ndots && !self.config.search.is_empty() {
                        let mut names = crate::mem::empty_vec();
                        for domain in &self.config.search {
                            let mut name = resolved.clone_in(crate::mem::allocator())?;
                            name.push_str(".")?;
                            name.push_str(domain)?;
                            names.push(name)?;
                        }
                        names.push(resolved.clone_in(crate::mem::allocator())?)?;
                        names
                    } else {
                        crate::mem::vec_from_array([resolved.clone_in(crate::mem::allocator())?])?
                    };
                    // AF_UNSPEC queries A+AAAA in parallel via the shared core;
                    // the Hostent holds one family, preferring IPv6.
                    let rtypes = match family {
                        AF_INET => crate::mem::vec_from_array([RTYPE_A])?,
                        AF_INET6 => crate::mem::vec_from_array([RTYPE_AAAA])?,
                        _ => crate::mem::vec_from_array([RTYPE_A, RTYPE_AAAA])?,
                    };
                    let lookup = self.resolve_addrinfo(&names, &rtypes).await?;
                    timeouts.set(lookup.timeouts);
                    if lookup.replies.is_empty() {
                        last_error = lookup.status;
                        continue;
                    }
                    let pick = lookup.replies.iter().position(|f| f.rtype == RTYPE_AAAA).unwrap_or(0);
                    let Some(reply) = lookup.replies.into_iter().nth(pick) else {
                        last_error = ARES_ENODATA.into();
                        continue;
                    };
                    let hfamily = if reply.rtype == RTYPE_AAAA { AF_INET6 } else { AF_INET };

                    if self.shared.cache.borrow().enabled() {
                        let mut store = crate::mem::empty_vec();
                        store.push(lookup.name.clone_in(crate::mem::allocator())?)?;
                        if resolved != lookup.name {
                            store.push(resolved.clone_in(crate::mem::allocator())?)?;
                        }
                        let ttl = reply.rrs.items.iter().map(|r| r.ttl).min().unwrap_or(0);
                        let template = CacheKey::new(
                            &lookup.name,
                            reply.rtype,
                            ARES_CLASS_IN,
                            0,
                            self.recursion_desired(),
                            false,
                        )?;
                        self.shared.cache.borrow_mut().store_names(store, &template, ttl, &reply.buf, Instant::now())?;
                    }
                    let rrs = reply.rrs;
                    return Ok(self.finalize_hostent(Hostent::from_parsed(rrs, hfamily)?));
                }
                _ => {}
            }
        }
        Err(last_error)
    }

    fn finalize_hostent(&self, mut hostent: Hostent) -> Hostent {
        hostent.sort_addrs(&self.sortlist);
        hostent
    }

    /// Query `name` for each family concurrently on the shared mailbox (replies
    /// self-demux by fd). An A answer with real records sets `cancelled` so the AAAA
    /// sibling stops retrying; IPv6 success does NOT cancel A.
    async fn query_families(&self, name: &str, rtypes: &[u16]) -> Result<Vec<QueryOutcome>, AresError> {
        let rd = self.recursion_desired();
        let a_idx = rtypes.iter().position(|&rt| rt == RTYPE_A);
        // Shared by both families: an A answer cancels the AAAA sibling's retries.
        let cancelled = Cell::new(false);
        let mut results: Vec<Option<QueryOutcome>> = crate::mem::collect_vec((0..rtypes.len()).map(|_| None))?;

        let cancelled = &cancelled;
        let sub = |i: usize| {
            let payload = dns_query_payload(name, u32::from(rtypes[i]), u32::from(ARES_CLASS_IN), rd, self.shared.next_u16())
                .and_then(|p| self.with_edns(p))
                .and_then(|p| self.reserve(p));
            async move {
                match payload {
                    Ok(q) => self.run_reserved_query(q, cancelled).await,
                    Err(e) => (Err(e.code()), 0),
                }
            }
        };
        if rtypes.len() == 1 {
            results[0] = Some(sub(0).await);
        } else {
            let mut f0 = pin!(sub(0).fuse());
            let mut f1 = pin!(sub(1).fuse());
            while results.iter().any(Option::is_none) {
                select_biased! {
                    r = f0 => {
                        // A completed: cancel the AAAA sibling on a real answer.
                        if Some(0) == a_idx {
                            if let (Ok(buf), _) = &r {
                                let s = summarize(buf, 0);
                                if s.rcode == 0 && s.ancount > 0 {
                                    cancelled.set(true);
                                }
                            }
                        }
                        results[0] = Some(r);
                    }
                    r = f1 => { results[1] = Some(r); }
                }
            }
        }
        crate::mem::collect_vec(results.into_iter().flatten()).map_err(AresError::from)
    }

    /// Shared address-resolution DNS phase for `gethostbyname`/`getaddrinfo`: try
    /// each candidate name, querying its families. A name succeeds if any family
    /// yields records.
    async fn resolve_addrinfo(&self, names: &[String], rtypes: &[u16]) -> Result<AddrLookup, AresError> {
        let mut timeouts: c_int = 0;
        let mut last_error: AresError = ARES_ENODATA.into();
        let mut had_nodata = false;

        for (i, name) in names.iter().enumerate() {
            let results = self.query_families(name, rtypes).await?;

            let mut replies: Vec<FamilyReply> = crate::mem::empty_vec();
            for (&rtype, (result, io_timeouts)) in rtypes.iter().zip(results) {
                match result {
                    Ok(buf) => match addr_reply(&buf, rtype, ReplyRequire::Items) {
                        Ok(rrs) => {
                            timeouts += io_timeouts;
                            replies.push(FamilyReply { rtype, buf, rrs })?;
                        }
                        Err(e) => {
                            if e.code() == ARES_ENODATA {
                                had_nodata = true;
                            }
                            last_error = e;
                        }
                    },
                    Err(status) => {
                        if status == ARES_ETIMEOUT {
                            timeouts += 1;
                        }
                        last_error = AresError::from(status);
                    }
                }
            }

            if !replies.is_empty() {
                return Ok(AddrLookup { name: name.clone_in(crate::mem::allocator())?, replies, status: ARES_SUCCESS.into(), timeouts });
            }

            // Advance while the aggregate code is retryable.
            let code = last_error.code();
            let retryable = matches!(
                code,
                ARES_ENODATA | ARES_ENOTFOUND | ARES_ETIMEOUT | ARES_ESERVFAIL | ARES_ENOTIMP | ARES_EREFUSED
            );
            if !(retryable && i + 1 < names.len()) {
                break;
            }
            last_error = ARES_ENODATA.into();
        }

        // Finalize: NXDOMAIN after an earlier empty answer reports as ENODATA.
        let code = last_error.code();
        let status = if had_nodata && code == ARES_ENOTFOUND { ARES_ENODATA } else { code };
        let name = match names.last() {
            Some(name) => name.clone_in(crate::mem::allocator())?,
            None => crate::mem::string(),
        };
        Ok(AddrLookup { name, replies: crate::mem::empty_vec(), status: status.into(), timeouts })
    }

    /// ares_getaddrinfo: preflight, then the configured lookup order (hosts `f` /
    /// DNS `b`), merging family records, RFC 6724 sorting unless ARES_AI_NOSORT,
    /// and carrying the CNAME chain + canonical name.
    pub(crate) async fn getaddrinfo(
        self,
        hostname_raw: String,
        ai_family: c_int,
        ai_flags: c_int,
        socktype: c_int,
        protocol: c_int,
    ) -> AddrInfoOut {
        let timeouts = Cell::new(0);
        match self
            .getaddrinfo_inner(hostname_raw, ai_family, ai_flags, socktype, protocol, &timeouts)
            .await
        {
            Ok(out) => out,
            Err(err) => fail(err.code(), timeouts.get()),
        }
    }

    async fn getaddrinfo_inner(
        &self,
        hostname_raw: String,
        ai_family: c_int,
        ai_flags: c_int,
        socktype: c_int,
        protocol: c_int,
        timeouts: &Cell<c_int>,
    ) -> Result<AddrInfoOut, AresError> {
        // The raw name keeps its trailing dot for the SearchPlan; checks and the
        // delivered canonical name use the stripped form.
        let hostname = hostname_raw.strip_suffix('.').unwrap_or(&hostname_raw);

        if !matches!(ai_family, libc::AF_INET | libc::AF_INET6 | libc::AF_UNSPEC) {
            return Ok(fail(ARES_ENOTIMP, 0));
        }
        if hostname.is_empty() || is_onion_domain(hostname) {
            return Ok(fail(ARES_ENOTFOUND, 0));
        }

        let can_name = ai_flags & crate::ffi::ARES_AI_CANONNAME != 0;
        let env_hosts = ai_flags & crate::ffi::ARES_AI_ENVHOSTS != 0;
        let no_sort = ai_flags & crate::ffi::ARES_AI_NOSORT != 0;

        // IP literal (a family mismatch fails — no fall-through).
        if let Ok(ip) = hostname.parse::<IpAddr>() {
            let matches = match ai_family {
                libc::AF_INET => ip.is_ipv4(),
                libc::AF_INET6 => ip.is_ipv6(),
                libc::AF_UNSPEC => true,
                _ => false,
            };
            if matches {
                let cnames = if can_name {
                    crate::mem::vec_from_array([CnameEntry {
                        ttl: 0,
                        alias: None,
                        name: CString::new(hostname.as_bytes()).ok(),
                    }])?
                } else {
                    crate::mem::empty_vec()
                };
                return Ok(AddrInfoOut::success(
                    crate::mem::string_from(hostname)?,
                    crate::mem::vec_from_array([AddrRecord { ip, ttl: 0 }])?,
                    cnames,
                    socktype,
                    protocol,
                    0,
                ));
            }
            return Ok(fail(ARES_ENOTFOUND, 0));
        }

        let family_filter = AddressFamily::from_af(ai_family).unwrap_or(AddressFamily::Any);
        let order: Vec<char> = crate::mem::collect_vec(self.lookups.chars())?;
        let mut last_error: AresError = ARES_ECONNREFUSED.into();

        for ch in order.into_iter() {
            match ch {
                'f' => {
                    // Hosts file, honouring ARES_AI_ENVHOSTS when requested.
                    if let Some(lookup) = self.hosts_lookup(hostname, family_filter, env_hosts)? {
                        if !lookup.addrs.is_empty() {
                            let mut records: Vec<AddrRecord> = crate::mem::collect_vec(
                                lookup.addrs.iter().map(|&ip| AddrRecord { ip, ttl: 0 }),
                            )?;
                            // Upstream merges the loopback fallback for localhost
                            // even when the hosts entry covered only one family.
                            if is_localhost(hostname) {
                                merge_loopback(&mut records, family_filter)?;
                            }
                            if !no_sort {
                                sort_addrinfo(&mut records);
                            }
                            let cnames = if can_name {
                                hosts_cnames(&lookup)?
                            } else {
                                crate::mem::empty_vec()
                            };
                            return Ok(AddrInfoOut::success(
                                crate::mem::string_from(hostname)?,
                                records,
                                cnames,
                                socktype,
                                protocol,
                                0,
                            ));
                        }
                    }

                    // RFC 6761 loopback fallback (also the whole answer when no
                    // hosts entry exists).
                    if is_localhost(hostname) {
                        let mut records: Vec<AddrRecord> = crate::mem::empty_vec();
                        merge_loopback(&mut records, family_filter)?;
                        if !no_sort {
                            sort_addrinfo(&mut records);
                        }
                        return Ok(AddrInfoOut::success(
                            crate::mem::string_from(hostname)?,
                            records,
                            crate::mem::empty_vec(),
                            socktype,
                            protocol,
                            0,
                        ));
                    }
                }
                'b' => {
                    if is_localhost(hostname) {
                        continue;
                    }
                    if self.servers.is_empty() {
                        last_error = ARES_ENOSERVER.into();
                        continue;
                    }

                    let rtypes = match ai_family {
                        libc::AF_INET => crate::mem::vec_from_array([RTYPE_A])?,
                        libc::AF_INET6 => crate::mem::vec_from_array([RTYPE_AAAA])?,
                        _ => crate::mem::vec_from_array([RTYPE_A, RTYPE_AAAA])?,
                    };
                    let no_aliases = self.flags & ARES_FLAG_NOALIASES != 0;
                    let (search_name, alias_found) = match hostaliases_lookup(&hostname_raw, no_aliases) {
                        Ok(Some(alias)) => (alias, true),
                        Ok(None) => (hostname_raw.clone_in(crate::mem::allocator())?, false),
                        Err(status) => return Ok(fail(status, timeouts.get())),
                    };
                    let no_search = alias_found || self.flags & ARES_FLAG_NOSEARCH != 0;
                    let names = SearchPlan::for_search(
                        &search_name,
                        self.config.options.ndots,
                        &self.config.search,
                        no_search,
                    )?
                    .into_names()?;
                    let lookup = self.resolve_addrinfo(&names, &rtypes).await?;
                    timeouts.set(lookup.timeouts);
                    if lookup.replies.is_empty() {
                        last_error = lookup.status;
                        continue;
                    }
                    let mut cnames: Vec<CnameEntry> = crate::mem::empty_vec();
                    let mut records: Vec<AddrRecord> = crate::mem::empty_vec();
                    for reply in lookup.replies.into_iter() {
                        records.extend(reply.rrs.items)?;
                        cnames.extend(reply.rrs.cnames)?;
                    }
                    let name = match cnames.iter().rev().find_map(|c| c.name.as_ref()) {
                        Some(c) => crate::mem::string_from_utf8_lossy(c.as_bytes())?,
                        None => lookup.name,
                    };
                    if !no_sort {
                        sort_addrinfo(&mut records);
                    }
                    return Ok(AddrInfoOut::success(name, records, cnames, socktype, protocol, lookup.timeouts));
                }
                _ => {}
            }
        }
        Ok(fail(last_error.code(), timeouts.get()))
    }
}

/// One family's reply within an address lookup: wire type, raw reply (kept for
/// the gethostbyname query cache), and parsed address records.
struct FamilyReply {
    rtype: u16,
    buf: crate::mem::ByteBuf,
    rrs: ParsedRRs<AddrRecord>,
}

/// Outcome of [`AsyncClient::resolve_addrinfo`]: the name that produced records
/// (or the last tried), per-family replies, status, and timeout count.
struct AddrLookup {
    name: String,
    replies: Vec<FamilyReply>,
    status: AresError,
    timeouts: c_int,
}

/// The safe result the FFI turns into an `ares_addrinfo`.
pub(crate) struct AddrInfoOut {
    pub name: String,
    pub records: Vec<AddrRecord>,
    pub cnames: Vec<CnameEntry>,
    pub socktype: c_int,
    pub protocol: c_int,
    pub status: AresError,
    /// Timeouts observed during the DNS phase, reported to the C callback.
    pub timeouts: c_int,
}

impl AddrInfoOut {
    pub(crate) fn success(
        name: String,
        records: Vec<AddrRecord>,
        cnames: Vec<CnameEntry>,
        socktype: c_int,
        protocol: c_int,
        timeouts: c_int,
    ) -> Self {
        AddrInfoOut {
            name,
            records,
            cnames,
            socktype,
            protocol,
            status: ARES_SUCCESS.into(),
            timeouts,
        }
    }
}

fn fail(status: c_int, timeouts: c_int) -> AddrInfoOut {
    AddrInfoOut {
        name: String::new_in(crate::mem::allocator()),
        records: Vec::new_in(crate::mem::allocator()),
        cnames: Vec::new_in(crate::mem::allocator()),
        socktype: 0,
        protocol: 0,
        status: status.into(),
        timeouts,
    }
}

/// Add RFC 6761 loopback addresses for any requested family the hosts entry did
/// not provide. IPv6 before IPv4, matching upstream.
fn merge_loopback(records: &mut Vec<AddrRecord>, filter: AddressFamily) -> Result<(), AresError> {
    let has_v4 = records.iter().any(|r| r.ip.is_ipv4());
    let has_v6 = records.iter().any(|r| r.ip.is_ipv6());
    if matches!(filter, AddressFamily::Any | AddressFamily::Ipv6) && !has_v6 {
        records.push(AddrRecord { ip: IpAddr::V6(Ipv6Addr::LOCALHOST), ttl: 0 })?;
    }
    if matches!(filter, AddressFamily::Any | AddressFamily::Ipv4) && !has_v4 {
        records.push(AddrRecord { ip: IpAddr::V4(Ipv4Addr::LOCALHOST), ttl: 0 })?;
    }
    Ok(())
}

/// Hosts-file CNAME chain: each alias points at the entry's primary host; with
/// no aliases, a single alias-less entry names the primary.
fn hosts_cnames(lookup: &HostLookup) -> Result<Vec<CnameEntry>, AresError> {
    let primary = CString::new(lookup.canonical.as_bytes()).ok();
    if lookup.aliases.is_empty() {
        return crate::mem::vec_from_array([CnameEntry { ttl: 0, alias: None, name: primary }])
            .map_err(AresError::from);
    }
    let mut out = crate::mem::empty_vec();
    for alias in &lookup.aliases {
        let name = match primary.as_ref() {
            Some(primary) => Some(primary.try_clone()?),
            None => None,
        };
        out.push(CnameEntry {
            ttl: 0,
            alias: CString::new(alias.as_bytes()).ok(),
            name,
        })?;
    }
    Ok(out)
}

/// HOSTALIASES for single-label names: `Ok(Some)` means use exactly that target
/// as the sole query name (no search-domain expansion); `Ok(None)` means normal
/// search applies. `PermissionDenied` → `ARES_EFILE`.
pub(super) fn hostaliases_lookup(hostname: &str, no_aliases: bool) -> Result<Option<String>, c_int> {
    if no_aliases || hostname.contains('.') {
        return Ok(None);
    }
    let Ok(Some(aliases_path)) = fallible_collections2::env::var_in("HOSTALIASES", crate::mem::allocator()) else {
        return Ok(None);
    };
    match fallible_collections2::fs::read_to_string_in(&aliases_path, crate::mem::allocator()) {
        Ok(content) => {
            for line in content.lines() {
                let parts: Vec<&str> = crate::mem::collect_vec(line.split_whitespace()).map_err(|_| ARES_ENOMEM)?;
                if parts.len() >= 2 && parts[0].eq_ignore_ascii_case(hostname) {
                    return Ok(Some(crate::mem::string_from(parts[1]).map_err(|_| ARES_ENOMEM)?));
                }
            }
            Ok(None)
        }
        Err(fallible_collections2::fs::Error::Os(e)) if e == libc::EACCES => Err(ARES_EFILE),
        Err(_) => Ok(None),
    }
}
