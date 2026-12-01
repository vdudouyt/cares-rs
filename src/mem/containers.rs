//! Allocator-aware hash table aliases.
//!
//! Every constructor and every operation that may allocate is fallible. New
//! maps and sets must use the current library allocator; cloning uses
//! `clone_in`.

use fallible_collections2 as fc;

pub(crate) type HashMap<K, V> = fc::HashMap<K, V>;
pub(crate) type HashSet<K> = fc::HashSet<K>;

/// An empty hash map using the current library allocator.
pub(crate) fn hash_map<K, V>() -> HashMap<K, V> {
    HashMap::new_in(super::allocator())
}

/// An empty hash set using the current library allocator.
pub(crate) fn hash_set<K>() -> HashSet<K> {
    HashSet::new_in(super::allocator())
}
