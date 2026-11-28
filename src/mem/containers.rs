//! Hash tables backed by the allocator-aware fallible collections.
use std::ops::{Deref, DerefMut};

use fallible_collections2 as fc;

use super::{alloc, oom, reserve};

pub(crate) struct HashMap<K, V>(fc::HashMap<K, V>);

impl<K, V> HashMap<K, V> {
    pub(crate) fn new() -> Self {
        Self(fc::HashMap::new_in(alloc()))
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self
    where K: Eq + std::hash::Hash {
        Self(reserve(fc::HashMap::with_capacity_in(capacity, alloc())))
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V>
    where K: Eq + std::hash::Hash {
        self.0.insert(key, value).unwrap_or_else(|_| oom())
    }

    pub(crate) fn entry(&mut self, key: K) -> Entry<'_, K, V>
    where K: Eq + std::hash::Hash {
        Entry(self.0.entry(key).unwrap_or_else(|_| oom()))
    }
}

pub(crate) struct Entry<'a, K, V>(fc::hash_map::Entry<'a, K, V>);

impl<'a, K, V> Entry<'a, K, V> {
    #[allow(dead_code)]
    pub(crate) fn or_insert(self, default: V) -> &'a mut V { self.0.or_insert(default) }
    pub(crate) fn or_insert_with<F: FnOnce() -> V>(self, default: F) -> &'a mut V {
        self.0.or_insert_with(default)
    }
}

impl<'a, K, V: Default> Entry<'a, K, V> {
    pub(crate) fn or_default(self) -> &'a mut V { self.0.or_default() }
}

impl<K, V> Default for HashMap<K, V> {
    fn default() -> Self { Self::new() }
}

impl<K: Clone + Eq + std::hash::Hash, V: Clone> Clone for HashMap<K, V> {
    fn clone(&self) -> Self { Self(reserve(self.0.clone_in(alloc()))) }
}

impl<K: std::fmt::Debug, V: std::fmt::Debug> std::fmt::Debug for HashMap<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { self.0.fmt(f) }
}

impl<K: Eq + std::hash::Hash, V: PartialEq> PartialEq for HashMap<K, V> {
    fn eq(&self, other: &Self) -> bool { self.0 == other.0 }
}
impl<K: Eq + std::hash::Hash, V: Eq> Eq for HashMap<K, V> {}

impl<K, V> Deref for HashMap<K, V> {
    type Target = fc::HashMap<K, V>;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl<K, V> DerefMut for HashMap<K, V> {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}

impl<K, V> IntoIterator for HashMap<K, V> {
    type Item = (K, V);
    type IntoIter = <fc::HashMap<K, V> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        <fc::HashMap<K, V> as IntoIterator>::into_iter(self.0)
    }
}
impl<'a, K, V> IntoIterator for &'a HashMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = <&'a fc::HashMap<K, V> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        <&'a fc::HashMap<K, V> as IntoIterator>::into_iter(&self.0)
    }
}

pub(crate) struct HashSet<K>(fc::HashSet<K>);

impl<K> HashSet<K> {
    pub(crate) fn new() -> Self {
        Self(fc::HashSet::new_in(alloc()))
    }

    pub(crate) fn insert(&mut self, value: K) -> bool
    where K: Eq + std::hash::Hash {
        self.0.insert(value).unwrap_or_else(|_| oom())
    }
}

impl<K> Default for HashSet<K> {
    fn default() -> Self { Self::new() }
}

impl<K: Clone + Eq + std::hash::Hash> Clone for HashSet<K> {
    fn clone(&self) -> Self { Self(reserve(self.0.clone_in(alloc()))) }
}

impl<K: std::fmt::Debug> std::fmt::Debug for HashSet<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { self.0.fmt(f) }
}

impl<K> Deref for HashSet<K> {
    type Target = fc::HashSet<K>;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl<K> DerefMut for HashSet<K> {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}
