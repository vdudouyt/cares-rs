//! TTL-bounded cache of raw DNS replies keyed by the upstream qcache tuple
//! (opcode, RD/CD, qname, qtype, qclass), shared by the async engine and reactor.

use crate::mem::{ByteBuf, HashMap, String, Vec};
use std::time::{Duration, Instant};

use crate::core::response::ParsedResponse;

/// Upstream `ares_qcache_calc_key` tuple: opcode + RD/CD + each question's
/// (type, class, name). Separate fields keep CHAOS/CD/NORECURSE entries apart.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub opcode: u16,
    pub rd: bool,
    pub cd: bool,
}

impl CacheKey {
    /// The trailing dot is presentation-only: `example.com.` and `example.com`
    /// share an entry.
    pub fn new(
        name: &str,
        qtype: u16,
        qclass: u16,
        opcode: u16,
        rd: bool,
        cd: bool,
    ) -> Result<Self, crate::core::AresError> {
        Ok(CacheKey {
            name: crate::mem::string_from(name.strip_suffix('.').unwrap_or(name))?,
            qtype,
            qclass,
            opcode,
            rd,
            cd,
        })
    }

    pub fn with_name(&self, name: &str) -> Result<Self, crate::core::AresError> {
        CacheKey::new(name, self.qtype, self.qclass, self.opcode, self.rd, self.cd)
    }
}

/// TTL-bounded reply cache. `max_ttl == 0` disables it.
pub struct QueryCache {
    map: HashMap<CacheKey, (ByteBuf, Instant)>,
    max_ttl: u32,
}

impl Default for QueryCache {
    fn default() -> Self {
        Self { map: crate::mem::hash_map(), max_ttl: 0 }
    }
}

impl QueryCache {
    pub fn set_max_ttl(&mut self, ttl: u32) {
        self.max_ttl = ttl;
    }
    pub fn max_ttl(&self) -> u32 {
        self.max_ttl
    }
    pub fn enabled(&self) -> bool {
        self.max_ttl > 0
    }

    pub fn flush(&mut self) {
        self.map.clear();
    }

    pub fn get(
        &mut self,
        key: &CacheKey,
        now: Instant,
    ) -> Result<Option<ByteBuf>, crate::core::AresError> {
        if self.max_ttl == 0 {
            return Ok(None);
        }
        match self.map.get(key) {
            Some((buf, expires_at)) if now < *expires_at => {
                Ok(Some(buf.clone_in(crate::mem::allocator())?))
            }
            Some(_) => {
                self.map.remove(key);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    /// Store one reply under every name, clamping TTL to `min_item_ttl` and the
    /// channel limit (a no-op when the clamped TTL is 0).
    pub fn store_names(
        &mut self,
        names: Vec<String>,
        template: &CacheKey,
        min_item_ttl: u32,
        buf: &[u8],
        now: Instant,
    ) -> Result<(), crate::core::AresError> {
        let ttl = std::cmp::min(min_item_ttl, self.max_ttl);
        if ttl > 0 {
            let expires = now + Duration::from_secs(ttl as u64);
            for name in names.into_iter() {
                self.map.insert(
                    template.with_name(&name)?,
                    (Vec::from_slice_in(buf, crate::mem::allocator())?, expires),
                )?;
            }
        }
        Ok(())
    }

    /// Store under the request's key (not the echoed response header), clamped
    /// to the minimum answer TTL; a non-empty answer section is implied.
    pub fn store_reply(
        &mut self,
        request_key: &CacheKey,
        buf: &[u8],
        now: Instant,
    ) -> Result<(), crate::core::AresError> {
        if let Ok(parsed) = ParsedResponse::from_buf(buf) {
            let min_ttl = parsed.answers.iter().map(|a| a.ttl).min().unwrap_or(0);
            let mut names = crate::mem::empty_vec();
            names.push(request_key.name.clone_in(crate::mem::allocator())?)?;
            self.store_names(names, request_key, min_ttl, buf, now)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::dns_record::ARES_CLASS_IN;

    #[test]
    fn cache_key_isolates_class_flags_and_opcode() {
        let mut cache = QueryCache::default();
        cache.set_max_ttl(3600);
        let now = Instant::now();
        let key = CacheKey::new("example.com", 1, ARES_CLASS_IN, 0, true, false).unwrap();
        cache.store_names(crate::mem::vec![crate::mem::string_from("example.com").unwrap()], &key, 60, b"reply", now).unwrap();
        assert_eq!(cache.get(&key, now).unwrap().as_ref().map(|v| v.as_slice()), Some(&b"reply"[..]));

        // CHAOS must not hit the IN entry.
        assert!(cache
            .get(&CacheKey::new("example.com", 1, 3, 0, true, false).unwrap(), now).unwrap()
            .is_none());
        // NORECURSE must not hit the RD entry.
        assert!(cache
            .get(&CacheKey::new("example.com", 1, ARES_CLASS_IN, 0, false, false).unwrap(), now).unwrap()
            .is_none());
        // CD is part of upstream's key too.
        assert!(cache
            .get(&CacheKey::new("example.com", 1, ARES_CLASS_IN, 0, true, true).unwrap(), now).unwrap()
            .is_none());
        // A trailing dot is presentation-only.
        assert!(cache
            .get(&CacheKey::new("example.com.", 1, ARES_CLASS_IN, 0, true, false).unwrap(), now).unwrap()
            .is_some());
    }
}
