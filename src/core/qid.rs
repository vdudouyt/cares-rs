//! Channel-wide DNS transaction ids (upstream `generate_unique_qid` +
//! `channel->queries_by_qid`): every in-flight query holds a distinct id,
//! reserved once at creation, kept across retries and released when the query
//! ends. Because a shared socket only ever carries this channel's queries, a
//! per-socket inbox keyed by qid can never see a clash.

use crate::mem::{ByteBuf, HashSet, Rc};

use crate::core::async_client::ChannelShared;

/// Random draws before falling back to a linear scan for a free id.
const RANDOM_TRIES: usize = 64;

/// The channel's in-flight transaction ids.
pub(crate) struct QidRegistry {
    in_flight: HashSet<u16>,
}

impl Default for QidRegistry {
    fn default() -> Self {
        Self { in_flight: crate::mem::hash_set() }
    }
}

impl QidRegistry {

    /// Number of ids currently in flight (i.e. live DNS queries).
    pub(crate) fn len(&self) -> usize {
        self.in_flight.len()
    }

    /// A fresh id not in flight; `None` when all 65536 are taken or the set
    /// cannot grow.
    fn pick(&self, shared: &ChannelShared) -> Option<u16> {
        for _ in 0..RANDOM_TRIES {
            let id = shared.next_u16();
            if !self.in_flight.contains(&id) {
                return Some(id);
            }
        }
        (0..=u16::MAX).find(|id| !self.in_flight.contains(id))
    }
}

/// One reserved id; dropping it returns the id to the registry.
pub(crate) struct QidLease {
    id: u16,
    shared: Rc<ChannelShared>,
}

impl QidLease {
    /// Reserve a fresh id; an error when every id is in flight or the set
    /// cannot grow.
    pub(crate) fn reserve(shared: &Rc<ChannelShared>) -> Result<Self, crate::mem::NoMemory> {
        let mut reg = shared.qids.borrow_mut();
        let id = reg.pick(shared).ok_or(crate::mem::NoMemory)?;
        reg.in_flight.insert(id)?;
        Ok(QidLease { id, shared: shared.clone() })
    }

    pub(crate) fn id(&self) -> u16 {
        self.id
    }
}

impl Drop for QidLease {
    fn drop(&mut self) {
        self.shared.qids.borrow_mut().in_flight.remove(&self.id);
    }
}

/// A query packet stamped with its reserved id; the id stays reserved for as
/// long as this (or the request that consumes it) lives.
pub(crate) struct ReservedQuery {
    pub payload: ByteBuf,
    pub lease: QidLease,
}

impl ReservedQuery {
    /// The transaction id on the wire.
    pub(crate) fn qid(&self) -> u16 {
        self.lease.id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_leases_are_distinct_and_released_on_drop() {
        let sh = ChannelShared::new().unwrap();
        let a = QidLease::reserve(&sh).unwrap();
        let b = QidLease::reserve(&sh).unwrap();
        assert_ne!(a.id(), b.id());
        assert_eq!(sh.qids.borrow().in_flight.len(), 2);
        let freed = a.id();
        drop(a);
        assert!(!sh.qids.borrow().in_flight.contains(&freed));
        assert_eq!(sh.qids.borrow().in_flight.len(), 1);
    }

    #[test]
    // ~135k HashSet operations at ~3 ms each under Miri (about 8 minutes) for a test with no
    // unsafe code: native runs cover it in milliseconds.
    #[cfg_attr(miri, ignore)]
    fn exhaustion_returns_none_and_a_release_makes_room() {
        let sh = ChannelShared::new().unwrap();
        sh.qids.borrow_mut().in_flight.extend(0..=u16::MAX).unwrap();
        assert!(QidLease::reserve(&sh).is_err());
        sh.qids.borrow_mut().in_flight.remove(&4242);
        let lease = QidLease::reserve(&sh).unwrap();
        assert_eq!(lease.id(), 4242, "the scan finds the only free id");
    }
}
