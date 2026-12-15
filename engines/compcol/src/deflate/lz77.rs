use alloc::boxed::Box;

use super::tables::{MAX_MATCH, MIN_MATCH, WINDOW_SIZE};

pub const HASH_BITS: u32 = 15;
pub const HASH_SIZE: usize = 1 << HASH_BITS;

pub const NIL: u32 = u32::MAX;

pub const PREV_SIZE: usize = WINDOW_SIZE;
const PREV_MASK: usize = PREV_SIZE - 1;

const MIN_HASH_BITS: u32 = 8;
const MAX_HASH_BITS: u32 = HASH_BITS;

#[inline(always)]
pub fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);
    let mut len = 0usize;
    for (ca, cb) in a.as_chunks::<8>().0.iter().zip(b.as_chunks::<8>().0) {
        let x = u64::from_le_bytes(*ca);
        let y = u64::from_le_bytes(*cb);
        let diff = x ^ y;
        if diff != 0 {
            return len + (diff.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    while len < n && a[len] == b[len] {
        len += 1;
    }
    len
}

pub struct MatchFinder {
    head: Box<[u32; HASH_SIZE]>,
    prev: Box<[u32; PREV_SIZE]>,
    max_distance: usize,
    hash_shift: u32,
}

impl MatchFinder {
    pub fn new() -> Self {
        Self::with_max_distance(WINDOW_SIZE)
    }

    pub fn with_max_distance(max_distance: usize) -> Self {
        Self::with_hash_bits(max_distance, HASH_BITS)
    }

    pub(crate) fn with_hash_bits(max_distance: usize, hash_bits: u32) -> Self {
        let hash_bits = hash_bits.clamp(MIN_HASH_BITS, MAX_HASH_BITS);
        Self {
            head: Box::new([NIL; HASH_SIZE]),
            prev: Box::new([NIL; PREV_SIZE]),
            max_distance: max_distance.clamp(1, WINDOW_SIZE),
            hash_shift: 32 - hash_bits,
        }
    }

    pub fn reset(&mut self) {
        let used = 1usize << (32 - self.hash_shift);
        self.head[..used].fill(NIL);
        self.prev.fill(NIL);
    }

    #[inline(always)]
    fn hash(&self, window: &[u8], rel: usize) -> usize {
        let v = match window.get(rel..rel + 4) {
            Some(s) => u32::from_le_bytes(s.try_into().unwrap()),
            None => {
                u32::from(window[rel])
                    | (u32::from(window[rel + 1]) << 8)
                    | (u32::from(window[rel + 2]) << 16)
            }
        };
        self.hash24(v)
    }

    #[inline(always)]
    fn hash24(&self, v: u32) -> usize {
        ((v << 8).wrapping_mul(0x9E37_79B1) >> self.hash_shift) as usize & (HASH_SIZE - 1)
    }

    #[inline(always)]
    pub fn insert(&mut self, window: &[u8], rel: usize, abs_pos: u32) -> u32 {
        let idx = self.hash(window, rel);
        self.link(idx, abs_pos)
    }

    #[inline(always)]
    fn link(&mut self, idx: usize, abs_pos: u32) -> u32 {
        let old = self.head[idx];
        self.prev[(abs_pos as usize) & PREV_MASK] = old;
        self.head[idx] = abs_pos;
        old
    }

    #[inline]
    pub fn insert_range(&mut self, window: &[u8], from: usize, to: usize, abs_base: u64) {
        let to = to.min(window.len().saturating_sub(2));
        if from >= to {
            return;
        }
        let mut abs = (abs_base + from as u64) as u32;
        let fast_end = to.min(window.len() - 3);
        if from < fast_end {
            for w in window[from..fast_end + 3].windows(4) {
                let v = u32::from_le_bytes(w.try_into().unwrap());
                let idx = self.hash24(v);
                self.link(idx, abs);
                abs = abs.wrapping_add(1);
            }
        }
        for k in fast_end.max(from)..to {
            self.insert(window, k, abs);
            abs = abs.wrapping_add(1);
        }
    }

    #[inline(always)]
    pub fn in_reach(&self, abs_pos: u32, cand: u32) -> bool {
        let max_dist = self.max_distance.min(abs_pos as usize) as u32;
        abs_pos.wrapping_sub(cand).wrapping_sub(1) < max_dist
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn longest_match(
        &self,
        window: &[u8],
        rel: usize,
        abs_pos: u32,
        mut cand: u32,
        best_len: usize,
        max_chain: usize,
        nice_match: usize,
    ) -> (usize, usize) {
        let max_len = MAX_MATCH.min(window.len() - rel);
        let mut best_len = best_len.max(MIN_MATCH - 1);
        if best_len >= max_len {
            return (0, 0);
        }
        let nice = nice_match.min(max_len);
        let max_dist = self.max_distance.min(abs_pos as usize) as u32;
        let cur = &window[rel..rel + max_len];
        let mut best_dist = 0usize;
        let mut chain_left = max_chain;
        let (mut scan_off, mut scan_mask) = scan_window(best_len);
        if max_len < 4 {
            scan_mask = 0;
        }
        let mut scan_end = load4(window, rel + scan_off) & scan_mask;

        loop {
            let dist = abs_pos.wrapping_sub(cand);
            if dist.wrapping_sub(1) >= max_dist {
                break;
            }
            let next = self.prev[cand as usize & PREV_MASK];
            let cpos = rel - dist as usize;
            if load4(window, cpos + scan_off) & scan_mask == scan_end {
                let len = common_prefix(&window[cpos..cpos + max_len], cur);
                if len > best_len {
                    best_len = len;
                    best_dist = dist as usize;
                    if len >= nice {
                        break;
                    }
                    (scan_off, scan_mask) = scan_window(best_len);
                    scan_end = load4(window, rel + scan_off) & scan_mask;
                }
            }
            chain_left -= 1;
            if chain_left == 0 {
                break;
            }
            cand = next;
        }

        if best_dist != 0 {
            (best_len, best_dist)
        } else {
            (0, 0)
        }
    }
}

#[inline(always)]
fn scan_window(best_len: usize) -> (usize, u32) {
    if best_len >= 3 {
        (best_len - 3, u32::MAX)
    } else {
        (0, 0x00FF_FFFF)
    }
}

#[inline(always)]
fn load4(s: &[u8], i: usize) -> u32 {
    match s.get(i..i + 4) {
        Some(b) => u32::from_le_bytes(b.try_into().unwrap()),
        None => 0,
    }
}

impl Default for MatchFinder {
    fn default() -> Self {
        Self::new()
    }
}
