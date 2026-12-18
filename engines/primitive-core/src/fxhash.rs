// SPDX-License-Identifier: GPL-3.0-or-later
//! Fast non-cryptographic FxHash + open-addressed `FxMap` (`#![no_std]`, zero `unsafe`).

use alloc::vec;
use alloc::vec::Vec;
use core::hash::{BuildHasher, Hash, Hasher};

const K: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Clone, Copy, Default)]
pub struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline(always)]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let w = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            self.add(w);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let w = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64;
            self.add(w);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let w = u16::from_le_bytes(bytes[..2].try_into().unwrap()) as u64;
            self.add(w);
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add(b as u64);
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64);
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(i as u64);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(i as u64);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }
}

#[derive(Clone, Copy, Default)]
pub struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;
    #[inline]
    fn build_hasher(&self) -> FxHasher {
        FxHasher::default()
    }
}

#[inline]
pub fn fx_hash_one<T: Hash + ?Sized>(val: &T) -> u64 {
    let mut h = FxHasher::default();
    val.hash(&mut h);
    h.finish()
}

/// Compact open-addressed power-of-two map backed by contiguous `(u64, K, V)` arena.
/// Slot indices must cover the entry arena without colliding with either marker.
#[derive(Clone, Debug)]
pub struct FxMap<K, V> {
    slots: Vec<usize>,
    entries: Vec<(u64, K, V)>,
    tombstones: usize,
}

const EMPTY: usize = usize::MAX;
const TOMBSTONE: usize = usize::MAX - 1;

impl<K, V> Default for FxMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> FxMap<K, V> {
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            entries: Vec::new(),
            tombstones: 0,
        }
    }

    pub fn with_capacity(cap: usize) -> Self {
        if cap == 0 {
            return Self::new();
        }
        let tbl = (cap.saturating_mul(2)).next_power_of_two().max(16);
        Self {
            slots: vec![EMPTY; tbl],
            entries: Vec::with_capacity(cap),
            tombstones: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.slots.fill(EMPTY);
        self.tombstones = 0;
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(_, k, v)| (k, v))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.entries.iter_mut().map(|(_, k, v)| (&*k, v))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|(_, k, _)| k)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|(_, _, v)| v)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.entries.iter_mut().map(|(_, _, v)| v)
    }

    pub fn into_entries(self) -> impl Iterator<Item = (K, V)> {
        self.entries.into_iter().map(|(_, k, v)| (k, v))
    }

    fn rehash(&mut self, new_cap: usize) {
        let tbl = new_cap.next_power_of_two().max(16);
        let mask = tbl - 1;
        self.slots.clear();
        self.slots.resize(tbl, EMPTY);
        self.tombstones = 0;
        for (idx, &(h, _, _)) in self.entries.iter().enumerate() {
            let mut slot = (h as usize) & mask;
            while self.slots[slot] != EMPTY {
                slot = (slot + 1) & mask;
            }
            self.slots[slot] = idx;
        }
    }
}

impl<K: Hash + Eq, V> FxMap<K, V> {
    #[inline]
    fn ensure_room(&mut self) {
        if self.slots.is_empty() {
            self.slots.resize(16, EMPTY);
        } else if (self.entries.len() + self.tombstones + 1) * 10 >= self.slots.len() * 7 {
            let next = if (self.entries.len() + 1) * 2 < self.slots.len() {
                self.slots.len()
            } else {
                self.slots.len() * 2
            };
            self.rehash(next);
        }
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: core::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if self.slots.is_empty() {
            return None;
        }
        let h = fx_hash_one(key);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        loop {
            let cur = self.slots[slot];
            if cur == EMPTY {
                return None;
            }
            if cur != TOMBSTONE {
                let (eh, ref ek, ref ev) = self.entries[cur];
                if eh == h && ek.borrow() == key {
                    return Some(ev);
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: core::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if self.slots.is_empty() {
            return None;
        }
        let h = fx_hash_one(key);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        loop {
            let cur = self.slots[slot];
            if cur == EMPTY {
                return None;
            }
            if cur != TOMBSTONE {
                let (eh, ref ek, _) = self.entries[cur];
                if eh == h && ek.borrow() == key {
                    return Some(&mut self.entries[cur].2);
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: core::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get(key).is_some()
    }

    pub fn insert(&mut self, key: K, val: V) -> Option<V> {
        self.ensure_room();
        let h = fx_hash_one(&key);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        let mut first_tomb = None;
        loop {
            let cur = self.slots[slot];
            if cur == EMPTY {
                let target = match first_tomb {
                    Some(t) => {
                        self.tombstones -= 1;
                        t
                    }
                    None => slot,
                };
                let idx = self.entries.len();
                self.entries.push((h, key, val));
                self.slots[target] = idx;
                return None;
            }
            if cur == TOMBSTONE {
                if first_tomb.is_none() {
                    first_tomb = Some(slot);
                }
            } else {
                let (eh, ref ek, _) = self.entries[cur];
                if eh == h && *ek == key {
                    return Some(core::mem::replace(&mut self.entries[cur].2, val));
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    pub fn get_or_insert_with(&mut self, key: K, f: impl FnOnce() -> V) -> &mut V {
        self.ensure_room();
        let h = fx_hash_one(&key);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        let mut first_tomb = None;
        loop {
            let cur = self.slots[slot];
            if cur == EMPTY {
                let target = match first_tomb {
                    Some(t) => {
                        self.tombstones -= 1;
                        t
                    }
                    None => slot,
                };
                let idx = self.entries.len();
                self.entries.push((h, key, f()));
                self.slots[target] = idx;
                return &mut self.entries[idx].2;
            }
            if cur == TOMBSTONE {
                if first_tomb.is_none() {
                    first_tomb = Some(slot);
                }
            } else {
                let (eh, ref ek, _) = self.entries[cur];
                if eh == h && *ek == key {
                    return &mut self.entries[cur].2;
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: core::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if self.slots.is_empty() {
            return None;
        }
        let h = fx_hash_one(key);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        loop {
            let idx = self.slots[slot];
            if idx == EMPTY {
                return None;
            }
            if idx != TOMBSTONE {
                let (eh, ref ek, _) = self.entries[idx];
                if eh == h && ek.borrow() == key {
                    self.slots[slot] = TOMBSTONE;
                    self.tombstones += 1;
                    let last = self.entries.len() - 1;
                    let (_, _, removed) = self.entries.swap_remove(idx);
                    if idx < last {
                        let moved_h = self.entries[idx].0;
                        let mut ms = (moved_h as usize) & mask;
                        loop {
                            if self.slots[ms] == last {
                                self.slots[ms] = idx;
                                break;
                            }
                            ms = (ms + 1) & mask;
                        }
                    }
                    return Some(removed);
                }
            }
            slot = (slot + 1) & mask;
        }
    }
}

impl<K: Hash + Eq, V> core::iter::FromIterator<(K, V)> for FxMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let it = iter.into_iter();
        let mut map = Self::with_capacity(it.size_hint().0);
        for (k, v) in it {
            map.insert(k, v);
        }
        map
    }
}

/// Compact open-addressed power-of-two set backed by `FxMap<K, ()>`.
#[derive(Clone, Debug)]
pub struct FxSet<K>(FxMap<K, ()>);

impl<K> Default for FxSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> FxSet<K> {
    pub const fn new() -> Self {
        Self(FxMap::new())
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self(FxMap::with_capacity(cap))
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = &K> {
        self.0.keys()
    }
}

impl<K: Hash + Eq> FxSet<K> {
    #[inline]
    pub fn contains<Q>(&self, key: &Q) -> bool
    where
        K: core::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.contains_key(key)
    }

    #[inline]
    pub fn insert(&mut self, key: K) -> bool {
        self.0.insert(key, ()).is_none()
    }

    #[inline]
    pub fn remove<Q>(&mut self, key: &Q) -> bool
    where
        K: core::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.remove(key).is_some()
    }
}

impl<K: Hash + Eq> core::iter::FromIterator<K> for FxSet<K> {
    fn from_iter<I: IntoIterator<Item = K>>(iter: I) -> Self {
        let it = iter.into_iter();
        let mut set = Self::with_capacity(it.size_hint().0);
        for k in it {
            set.insert(k);
        }
        set
    }
}

impl<K: Hash + Eq, Q: Hash + Eq + ?Sized, V> core::ops::Index<&Q> for FxMap<K, V>
where
    K: core::borrow::Borrow<Q>,
{
    type Output = V;
    #[inline]
    fn index(&self, key: &Q) -> &V {
        self.get(key).expect("no entry found for key")
    }
}

impl<K, V> IntoIterator for FxMap<K, V> {
    type Item = (K, V);
    type IntoIter = core::iter::Map<alloc::vec::IntoIter<(u64, K, V)>, fn((u64, K, V)) -> (K, V)>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter().map(|(_, k, v)| (k, v))
    }
}

impl<'a, K, V> IntoIterator for &'a FxMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter =
        core::iter::Map<core::slice::Iter<'a, (u64, K, V)>, fn(&'a (u64, K, V)) -> (&'a K, &'a V)>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter().map(|(_, k, v)| (k, v))
    }
}

impl<K> IntoIterator for FxSet<K> {
    type Item = K;
    type IntoIter = core::iter::Map<alloc::vec::IntoIter<(u64, K, ())>, fn((u64, K, ())) -> K>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.0.entries.into_iter().map(|(_, k, _)| k)
    }
}

impl<'a, K> IntoIterator for &'a FxSet<K> {
    type Item = &'a K;
    type IntoIter = core::iter::Map<core::slice::Iter<'a, (u64, K, ())>, fn(&'a (u64, K, ())) -> &'a K>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.0.entries.iter().map(|(_, k, _)| k)
    }
}

#[cfg(test)]
mod tests {
    use super::{FxMap, FxSet};

    #[test]
    fn slot_markers_are_outside_the_entry_arena() {
        // Even an entry with zero-sized key and value contains a u64 hash.
        let capacity = isize::MAX as usize / size_of::<(u64, (), ())>();
        for marker in [super::EMPTY, super::TOMBSTONE] {
            assert!(marker as usize >= capacity, "slot {marker} aliases a live index");
        }
    }

    #[test]
    fn fxmap_tombstone_churn_never_fills_without_empty_slot() {
        let mut m = FxMap::new();
        for i in 0..1_000u32 {
            assert_eq!(m.insert(i, i * 3), None);
            assert_eq!(m.get(&i), Some(&(i * 3)));
            assert_eq!(m.remove(&i), Some(i * 3));
            assert_eq!(m.get(&i), None);
        }
        assert!(m.is_empty());
        assert!(m.slots.len() <= 32);

        let mut s: FxSet<u32> = (0..50).collect();
        assert_eq!(s.len(), 50);
        for i in 0..25 {
            assert!(s.remove(&i));
        }
        assert_eq!(s.into_iter().count(), 25);
    }
}
