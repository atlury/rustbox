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

#[inline]
pub fn fx_hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = FxHasher::default();
    h.write(bytes);
    h.finish()
}

/// Compact open-addressed power-of-two map backed by contiguous `(u64, K, V)` arena.
/// Supports `O(1)` lookup/insert/get_mut and deterministic insertion-order iteration!
pub struct FxMap<K, V> {
    slots: Vec<u32>,
    entries: Vec<(u64, K, V)>,
}

const EMPTY: u32 = u32::MAX;
const TOMBSTONE: u32 = u32::MAX - 1;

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
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(_, k, v)| (k, v))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|(_, k, _)| k)
    }

    fn rehash(&mut self, new_cap: usize) {
        let tbl = new_cap.next_power_of_two().max(16);
        let mask = tbl - 1;
        self.slots.clear();
        self.slots.resize(tbl, EMPTY);
        for (idx, &(h, _, _)) in self.entries.iter().enumerate() {
            let mut slot = (h as usize) & mask;
            while self.slots[slot] != EMPTY {
                slot = (slot + 1) & mask;
            }
            self.slots[slot] = idx as u32;
        }
    }
}

impl<K: Hash + Eq, V> FxMap<K, V> {
    #[inline]
    fn ensure_room(&mut self) {
        if self.slots.is_empty() {
            self.slots.resize(16, EMPTY);
        } else if (self.entries.len() + 1) * 10 >= self.slots.len() * 7 {
            self.rehash(self.slots.len() * 2);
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
                let (eh, ref ek, ref ev) = self.entries[cur as usize];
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
                let (eh, ref ek, _) = self.entries[cur as usize];
                if eh == h && ek.borrow() == key {
                    return Some(&mut self.entries[cur as usize].2);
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
                let target = first_tomb.unwrap_or(slot);
                let idx = self.entries.len() as u32;
                self.entries.push((h, key, val));
                self.slots[target] = idx;
                return None;
            }
            if cur == TOMBSTONE {
                if first_tomb.is_none() {
                    first_tomb = Some(slot);
                }
            } else {
                let (eh, ref ek, _) = self.entries[cur as usize];
                if eh == h && *ek == key {
                    return Some(core::mem::replace(&mut self.entries[cur as usize].2, val));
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
                let target = first_tomb.unwrap_or(slot);
                let idx = self.entries.len();
                self.entries.push((h, key, f()));
                self.slots[target] = idx as u32;
                return &mut self.entries[idx].2;
            }
            if cur == TOMBSTONE {
                if first_tomb.is_none() {
                    first_tomb = Some(slot);
                }
            } else {
                let (eh, ref ek, _) = self.entries[cur as usize];
                if eh == h && *ek == key {
                    return &mut self.entries[cur as usize].2;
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
            let cur = self.slots[slot];
            if cur == EMPTY {
                return None;
            }
            if cur != TOMBSTONE {
                let (eh, ref ek, _) = self.entries[cur as usize];
                if eh == h && ek.borrow() == key {
                    self.slots[slot] = TOMBSTONE;
                    let idx = cur as usize;
                    let last = self.entries.len() - 1;
                    let (_, _, removed) = self.entries.swap_remove(idx);
                    if idx < last {
                        let moved_h = self.entries[idx].0;
                        let mut ms = (moved_h as usize) & mask;
                        loop {
                            if self.slots[ms] == last as u32 {
                                self.slots[ms] = idx as u32;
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
