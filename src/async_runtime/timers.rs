//! Indexed min-heap: fallible admission, allocation-free expiry/cancellation.
use std::task::Waker;
use std::time::Instant;
use crate::mem::{Vec, NoMemory};

struct Entry { when: Instant, id: usize, waker: Waker }
impl Entry { fn key(&self) -> (Instant, usize) { (self.when, self.id) } }

pub(super) struct Timers { heap: Vec<Entry>, positions: Vec<(usize, usize)> }

impl Default for Timers {
    fn default() -> Self {
        Self { heap: crate::mem::empty_vec(), positions: crate::mem::empty_vec() }
    }
}

impl Timers {
    pub(super) fn deadline(&self) -> Option<Instant> { self.heap.first().map(|e| e.when) }

    /// Return any replaced waker to be dropped outside the reactor's borrow.
    pub(super) fn insert(&mut self, when: Instant, id: usize, waker: &Waker) -> Result<Option<Waker>, NoMemory> {
        if let Some(i) = self.position(id) {
            let slot = &mut self.heap[i].waker;
            return Ok(if slot.will_wake(waker) { None } else { Some(std::mem::replace(slot, waker.clone())) });
        }
        self.positions.reserve(1)?;
        self.heap.reserve(1)?;
        let index = self.heap.len();
        // Both containers have capacity; publishing this entry cannot allocate.
        if self.positions.push((id, index)).is_err() {
            return Err(NoMemory);
        }
        if self.heap.push(Entry { when, id, waker: waker.clone() }).is_err() {
            let _ = self.positions.pop();
            return Err(NoMemory);
        }
        self.up(index);
        Ok(None)
    }

    pub(super) fn remove(&mut self, id: usize) -> Option<Waker> {
        let at = self.position(id)?;
        let Ok((_, index)) = self.positions.swap_remove(at) else { return None };
        let Ok(removed) = self.heap.swap_remove(index) else { return None };
        if index < self.heap.len() {
            let moved = self.heap[index].id;
            self.set_position(moved, index);
            let index = self.up(index);
            self.down(index);
        }
        Some(removed.waker)
    }

    pub(super) fn pop_due(&mut self, now: Instant) -> Option<Waker> {
        let entry = self.heap.first()?;
        if entry.when > now { return None; }
        self.remove(entry.id)
    }

    fn position(&self, id: usize) -> Option<usize> {
        self.positions.iter().position(|&(key, _)| key == id)
    }
    fn set_position(&mut self, id: usize, index: usize) {
        if let Some((_, pos)) = self.positions.iter_mut().find(|(key, _)| *key == id) { *pos = index; }
    }
    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        for i in [a, b] {
            let id = self.heap[i].id;
            self.set_position(id, i);
        }
    }
    fn up(&mut self, mut i: usize) -> usize {
        while i != 0 {
            let parent = (i - 1) / 2;
            if self.heap[parent].key() <= self.heap[i].key() { break; }
            self.swap(parent, i);
            i = parent;
        }
        i
    }
    fn down(&mut self, mut i: usize) {
        while i < self.heap.len() / 2 {
            let mut child = i * 2 + 1;
            if child + 1 < self.heap.len() && self.heap[child + 1].key() < self.heap[child].key() { child += 1; }
            if self.heap[i].key() <= self.heap[child].key() { break; }
            self.swap(i, child);
            i = child;
        }
    }
}
