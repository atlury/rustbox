//! Hash-chain Lazy (levels 5-12) and forward-DP Optimal (levels 13-22)
//! match finders for unified Zstandard compression in `zrip-encode`.
#![forbid(unsafe_code)]

use alloc::{vec, vec::Vec};

use crate::primitives;
use crate::strategy::LevelParams;
use zrip_core::Sequence;
use zrip_core::fse::{
    LL_BASELINE_TABLE, LL_BITS_TABLE, LL_DEFAULT_ACCURACY, LL_DEFAULT_DIST, ML_BASELINE_TABLE,
    ML_BITS_TABLE, ML_DEFAULT_ACCURACY, ML_DEFAULT_DIST, OF_DEFAULT_ACCURACY, OF_DEFAULT_DIST,
};

const MIN_MATCH: usize = 4;
const MAX_MATCH: usize = 65_535;
const PRICE_SHIFT: u32 = 8;
const PRICE_ONE: u32 = 1 << PRICE_SHIFT;

#[inline(always)]
fn hash4(src: &[u8], pos: usize, hash_log: u32) -> usize {
    (primitives::rd32(src, pos).wrapping_mul(0x9E37_79B1) >> (32 - hash_log)) as usize
}

#[inline(always)]
fn insert(src: &[u8], pos: usize, hash_log: u32, head: &mut [u32], prev: &mut [u32]) {
    if pos + 4 <= src.len() && !prev.is_empty() {
        let h = hash4(src, pos, hash_log);
        let mask = prev.len() - 1;
        prev[pos & mask] = head[h];
        head[h] = (pos + 1) as u32;
    }
}

pub(crate) fn prefill_chain_tables(
    src: &[u8],
    prefix_end: usize,
    hash_log: u32,
    head: &mut [u32],
    prev: &mut [u32],
) {
    let limit = prefix_end.min(src.len().saturating_sub(3));
    for pos in 0..limit {
        insert(src, pos, hash_log, head, prev);
    }
}

pub(crate) fn zero_chain_slots(
    window: &[u8],
    hash_log: u32,
    head: &mut [u32],
    prev: &mut [u32],
) {
    let limit = window.len().saturating_sub(3);
    let mask = prev.len().wrapping_sub(1);
    for pos in 0..limit {
        let h = hash4(window, pos, hash_log);
        if h < head.len() {
            head[h] = 0;
        }
        if !prev.is_empty() {
            prev[pos & mask] = 0;
        }
    }
}

pub(crate) fn reduce_tables(head: &mut [u32], prev: &mut [u32], shift: usize) {
    let s = shift as u32;
    for e in head.iter_mut() {
        *e = if *e <= s { 0 } else { *e - s };
    }
    if !prev.is_empty() {
        let mask = prev.len() - 1;
        prev.rotate_left(shift & mask);
        for e in prev.iter_mut() {
            *e = if *e <= s { 0 } else { *e - s };
        }
    }
}

#[inline(always)]
fn match_extend(buf: &[u8], a: usize, b: usize, max_len: usize) -> usize {
    let mut len = 0usize;
    while len + 8 <= max_len {
        let av = u64::from_le_bytes(buf[a + len..a + len + 8].try_into().unwrap());
        let bv = u64::from_le_bytes(buf[b + len..b + len + 8].try_into().unwrap());
        let diff = av ^ bv;
        if diff == 0 {
            len += 8;
        } else {
            return len + (diff.trailing_zeros() >> 3) as usize;
        }
    }
    while len < max_len && buf[a + len] == buf[b + len] {
        len += 1;
    }
    len
}

#[inline]
fn check_rep(buf: &[u8], pos: usize, block_end: usize, dist: usize) -> usize {
    if dist == 0 || dist > pos {
        return 0;
    }
    let max_len = MAX_MATCH.min(block_end - pos);
    if max_len < MIN_MATCH {
        return 0;
    }
    let a = pos - dist;
    if primitives::rd32(buf, a) != primitives::rd32(buf, pos) {
        return 0;
    }
    4 + match_extend(buf, a + 4, pos + 4, max_len - 4)
}

#[derive(Clone, Copy)]
struct Match {
    length: u16,
    distance: u32,
}

#[allow(clippy::too_many_arguments)]
fn find_match(
    buf: &[u8],
    pos: usize,
    block_end: usize,
    max_dist: usize,
    min_match: usize,
    hash_log: u32,
    max_chain: usize,
    nice_match: usize,
    head: &[u32],
    prev: &[u32],
) -> Option<Match> {
    if pos + 4 > block_end || prev.is_empty() {
        return None;
    }
    let max_len = MAX_MATCH.min(block_end - pos);
    if max_len < min_match {
        return None;
    }
    let h = hash4(buf, pos, hash_log);
    let mask = prev.len() - 1;
    let dist_cap = max_dist.min(pos).min(prev.len());
    let pat4 = primitives::rd32(buf, pos);
    let mut best_len = min_match - 1;
    let mut best_dist = 0usize;
    let mut cur = head[h];
    let mut steps = 0usize;
    while cur != 0 && steps < max_chain {
        let cur_pos = (cur - 1) as usize;
        if cur_pos >= pos {
            cur = prev[cur_pos & mask];
            continue;
        }
        let dist = pos - cur_pos;
        if dist > dist_cap {
            break;
        }
        if buf[cur_pos + best_len] == buf[pos + best_len]
            && primitives::rd32(buf, cur_pos) == pat4
        {
            let len = 4 + match_extend(buf, cur_pos + 4, pos + 4, max_len - 4);
            // A 4-byte match past 32 KiB costs more in offset extra bits than 4 literals.
            if len > best_len && (len >= 5 || dist <= 32_768) {
                best_len = len;
                best_dist = dist;
                if best_len >= nice_match || best_len == max_len {
                    break;
                }
            }
        }
        cur = prev[cur_pos & mask];
        steps += 1;
    }
    (best_len >= min_match).then_some(Match {
        length: best_len as u16,
        distance: best_dist as u32,
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_matches(
    buf: &[u8],
    pos: usize,
    block_end: usize,
    max_dist: usize,
    hash_log: u32,
    max_chain: usize,
    nice_match: usize,
    head: &[u8_or_u32::U32],
    prev: &[u32],
    out: &mut Vec<Match>,
) -> usize {
    let start_idx = out.len();
    if pos + 4 > block_end || prev.is_empty() {
        return 0;
    }
    let max_len = MAX_MATCH.min(block_end - pos);
    if max_len < MIN_MATCH {
        return 0;
    }
    let h = hash4(buf, pos, hash_log);
    let mask = prev.len() - 1;
    let dist_cap = max_dist.min(pos).min(prev.len());
    let pat4 = primitives::rd32(buf, pos);
    let mut best_len = MIN_MATCH - 1;
    let mut cur = head[h];
    let mut steps = 0usize;
    while cur != 0 && steps < max_chain {
        let cur_pos = (cur - 1) as usize;
        if cur_pos >= pos {
            cur = prev[cur_pos & mask];
            continue;
        }
        let dist = pos - cur_pos;
        if dist > dist_cap || best_len >= max_len {
            break;
        }
        if buf[cur_pos + best_len] == buf[pos + best_len]
            && primitives::rd32(buf, cur_pos) == pat4
        {
            let len = 4 + match_extend(buf, cur_pos + 4, pos + 4, max_len - 4);
            if len > best_len {
                out.push(Match {
                    length: len as u16,
                    distance: dist as u32,
                });
                best_len = len;
                if len >= nice_match {
                    break;
                }
            }
        }
        cur = prev[cur_pos & mask];
        steps += 1;
    }
    out.len() - start_idx
}

mod u8_or_u32 {
    pub(super) type U32 = u32;
}

#[allow(clippy::too_many_arguments)]
fn best_at(
    buf: &[u8],
    pos: usize,
    block_end: usize,
    max_dist: usize,
    min_match: usize,
    reps: &[u32; 3],
    hash_log: u32,
    max_chain: usize,
    nice_match: usize,
    head: &[u32],
    prev: &[u32],
) -> (usize, usize, bool) {
    let mut rep_len = 0usize;
    let mut rep_dist = 0usize;
    let mut rep_is_rep0 = false;
    for (i, &d) in reps.iter().enumerate() {
        if (d as usize) <= max_dist {
            let len = check_rep(buf, pos, block_end, d as usize);
            if len > rep_len {
                rep_len = len;
                rep_dist = d as usize;
                rep_is_rep0 = i == 0;
            }
        }
    }
    if rep_len >= nice_match {
        return (rep_dist, rep_len, rep_is_rep0);
    }
    match find_match(
        buf, pos, block_end, max_dist, min_match, hash_log, max_chain, nice_match, head, prev,
    ) {
        Some(m) if rep_len >= MIN_MATCH => {
            let m_len = m.length as usize;
            let m_dist = m.distance as usize;
            let log2d = 31 - (m.distance + 3).leading_zeros();
            let margin = ((2 * log2d) / 6).max(1) as usize;
            if m_len >= rep_len + margin {
                (m_dist, m_len, m_dist == reps[0] as usize)
            } else {
                (rep_dist, rep_len, rep_is_rep0)
            }
        }
        Some(m) => (
            m.distance as usize,
            m.length as usize,
            m.distance == reps[0],
        ),
        None => (rep_dist, rep_len, rep_is_rep0),
    }
}

#[inline]
fn rep_match_code(distance: u32, reps: &[u32; 3], ll: u32) -> Option<u8> {
    if ll > 0 {
        if distance == reps[0] {
            Some(0)
        } else if distance == reps[1] {
            Some(1)
        } else if distance == reps[2] {
            Some(2)
        } else {
            None
        }
    } else if distance == reps[1] {
        Some(0)
    } else if distance == reps[2] {
        Some(1)
    } else if reps[0] > 1 && distance == reps[0] - 1 {
        Some(2)
    } else {
        None
    }
}

#[inline]
fn advance_reps(distance: u32, ll: u32, reps: &[u32; 3]) -> [u32; 3] {
    let mut r = *reps;
    if ll > 0 {
        if distance == r[0] {
        } else if distance == r[1] {
            r.swap(0, 1);
        } else if distance == r[2] {
            r = [r[2], r[0], r[1]];
        } else {
            r = [distance, r[0], r[1]];
        }
    } else if distance == r[1] {
        r.swap(0, 1);
    } else if distance == r[2] {
        r = [r[2], r[0], r[1]];
    } else if r[0] > 1 && distance == r[0] - 1 {
        r = [r[0] - 1, r[0], r[1]];
    } else {
        r = [distance, r[0], r[1]];
    }
    r
}

/// Hash-chain lazy match finder (levels 5..=12).
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_lazy_block(
    src: &[u8],
    block_start: usize,
    block_end: usize,
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    head: &mut [u32],
    prev: &mut [u32],
    sequences: &mut Vec<Sequence>,
) {
    sequences.clear();
    let min_match = (params.min_match as usize).max(MIN_MATCH);
    if block_end.saturating_sub(block_start) < min_match + 1 {
        return;
    }
    let max_dist = 1usize << params.window_log;
    let max_chain = 1usize << params.search_log;
    let nice_match = (params.target_length as usize).max(min_match);
    let hash_log = params.hash_log;

    let mut lit_start = block_start;
    let mut pos = block_start;
    let mut next_insert = block_start;
    let mut reps = *rep_offsets;

    while pos + min_match <= block_end {
        while next_insert <= pos {
            insert(src, next_insert, hash_log, head, prev);
            next_insert += 1;
        }
        let (m_dist, m_len, m_rep0) = best_at(
            src, pos, block_end, max_dist, min_match, &reps, hash_log, max_chain, nice_match, head,
            prev,
        );
        if m_len == 0 {
            let step = 1 + ((pos - lit_start) >> 6);
            pos += step;
            continue;
        }
        let (mut best_pos, best_dist, mut best_len) =
            if m_len < nice_match && pos + 1 + min_match <= block_end {
                while next_insert <= pos + 1 {
                    insert(src, next_insert, hash_log, head, prev);
                    next_insert += 1;
                }
                let (n_dist, n_len, n_rep0) = best_at(
                    src,
                    pos + 1,
                    block_end,
                    max_dist,
                    min_match,
                    &reps,
                    hash_log,
                    max_chain,
                    nice_match,
                    head,
                    prev,
                );
                let margin = if m_rep0 && !n_rep0 { 2 } else { 1 };
                if n_len >= m_len + margin {
                    (pos + 1, n_dist, n_len)
                } else {
                    (pos, m_dist, m_len)
                }
            } else {
                (pos, m_dist, m_len)
            };

        while best_pos > lit_start
            && best_pos > best_dist
            && best_dist <= max_dist
            && best_len < MAX_MATCH
            && src[best_pos - 1] == src[best_pos - 1 - best_dist]
        {
            best_pos -= 1;
            best_len += 1;
        }

        let ll = (best_pos - lit_start) as u32;
        reps = advance_reps(best_dist as u32, ll, &reps);
        sequences.push(Sequence {
            literal_length: ll,
            offset: best_dist as u32,
            match_length: best_len as u32,
        });
        let match_end = best_pos + best_len;
        let hash_limit = match_end.min(block_end.saturating_sub(3));
        while next_insert < hash_limit {
            insert(src, next_insert, hash_log, head, prev);
            next_insert += 1;
        }
        pos = match_end;
        lit_start = pos;
    }
    while next_insert < block_end.saturating_sub(3) {
        insert(src, next_insert, hash_log, head, prev);
        next_insert += 1;
    }
}

#[inline]
fn log2_fp(x: u32) -> u32 {
    let x = x.max(1);
    let i = x.ilog2();
    let frac = (x << (31 - i)) >> (31 - PRICE_SHIFT) & (PRICE_ONE - 1);
    i * PRICE_ONE + frac
}

#[inline]
fn ll_code(v: u32) -> (u8, u32) {
    if v < 16 {
        return (v as u8, 0);
    }
    let mut hi = 35usize;
    let mut lo = 16usize;
    while lo < hi {
        let mid = (lo + hi + 1) >> 1;
        if LL_BASELINE_TABLE[mid] <= v {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    (lo as u8, LL_BITS_TABLE[lo] as u32)
}

#[inline]
fn ml_code(v: u32) -> (u8, u32) {
    let adj = v.saturating_sub(3);
    if adj < 32 {
        return (adj as u8, 0);
    }
    let mut hi = 52usize;
    let mut lo = 32usize;
    while lo < hi {
        let mid = (lo + hi + 1) >> 1;
        if ML_BASELINE_TABLE[mid] <= v {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    (lo as u8, ML_BITS_TABLE[lo] as u32)
}

struct PriceModel {
    ll: [u32; 36],
    ml: [u32; 53],
    of: [u32; 32],
    lit_byte: [u32; 256],
}

impl PriceModel {
    fn from_bytes(src: &[u8]) -> Self {
        let mut m = Self {
            ll: [6 * PRICE_ONE; 36],
            ml: [6 * PRICE_ONE; 53],
            of: [5 * PRICE_ONE; 32],
            lit_byte: [8 * PRICE_ONE; 256],
        };
        fill_costs(&mut m.ll, &LL_DEFAULT_DIST, LL_DEFAULT_ACCURACY);
        fill_costs(&mut m.ml, &ML_DEFAULT_DIST, ML_DEFAULT_ACCURACY);
        fill_costs(&mut m.of, &OF_DEFAULT_DIST, OF_DEFAULT_ACCURACY);
        // Estimate order-0 byte literal prices from the block's histogram so even pass 0
        // accurately weighs Huffman literal bits against sequence bits.
        if !src.is_empty() {
            let mut freq = [0u32; 256];
            for &b in src {
                freq[b as usize] += 1;
            }
            let log_tot = log2_fp(src.len() as u32);
            for (slot, &f) in m.lit_byte.iter_mut().zip(freq.iter()) {
                if f > 0 {
                    *slot = log_tot.saturating_sub(log2_fp(f)).clamp(PRICE_ONE, 11 * PRICE_ONE);
                } else {
                    *slot = 11 * PRICE_ONE;
                }
            }
        }
        m
    }

    fn from_sequences(
        src: &[u8],
        start: usize,
        end: usize,
        init_reps: &[u32; 3],
        seqs: &[Sequence],
    ) -> Self {
        let mut m = Self::from_bytes(&src[start..end]);
        if seqs.is_empty() {
            return m;
        }
        let mut ll_h = [0u32; 36];
        let mut ml_h = [0u32; 53];
        let mut of_h = [0u32; 32];
        let mut lit_freq = [0u32; 256];
        let mut lit_total = 0u32;
        let mut reps = *init_reps;
        let mut cur = start;
        for s in seqs {
            let ll = s.literal_length as usize;
            for &b in &src[cur..cur + ll] {
                lit_freq[b as usize] += 1;
            }
            lit_total += ll as u32;
            cur += ll + s.match_length as usize;
            let (lc, _) = ll_code(s.literal_length);
            let (mc, _) = ml_code(s.match_length);
            let oc = if let Some(rc) = rep_match_code(s.offset, &reps, s.literal_length) {
                rc
            } else {
                (31 - (s.offset + 3).leading_zeros()).min(31) as u8
            };
            reps = advance_reps(s.offset, s.literal_length, &reps);
            ll_h[lc as usize] += 1;
            ml_h[mc as usize] += 1;
            of_h[oc as usize] += 1;
        }
        for &b in &src[cur..end] {
            lit_freq[b as usize] += 1;
        }
        lit_total += (end - cur) as u32;

        let n = seqs.len() as u32;
        fill_hist_costs(&mut m.ll, &ll_h, n);
        fill_hist_costs(&mut m.ml, &ml_h, n);
        fill_hist_costs(&mut m.of, &of_h, n);

        if lit_total > 0 {
            let log_tot = log2_fp(lit_total);
            for (slot, &f) in m.lit_byte.iter_mut().zip(lit_freq.iter()) {
                if f > 0 {
                    *slot = log_tot.saturating_sub(log2_fp(f)).clamp(PRICE_ONE, 11 * PRICE_ONE);
                } else {
                    *slot = 11 * PRICE_ONE;
                }
            }
        }
        m
    }

    #[inline]
    fn offset_price(&self, dist: u32, reps: &[u32; 3], ll: u32) -> u32 {
        if let Some(code) = rep_match_code(dist, reps, ll) {
            return self.of[code as usize];
        }
        let code = (31 - (dist + 3).leading_zeros()).min(31);
        self.of[code as usize] + code * PRICE_ONE
    }

    #[inline]
    fn ll_ml_price(&self, ll: u32, ml: u32) -> u32 {
        let (lc, lb) = ll_code(ll);
        let (mc, mb) = ml_code(ml);
        self.ll[lc as usize] + self.ml[mc as usize] + (lb + mb) * PRICE_ONE
    }

    fn evaluate_parse(
        &self,
        src: &[u8],
        start: usize,
        end: usize,
        init_reps: &[u32; 3],
        seqs: &[Sequence],
    ) -> u64 {
        let mut cost = 0u64;
        let mut reps = *init_reps;
        let mut cur = start;
        for s in seqs {
            let ll = s.literal_length as usize;
            for &b in &src[cur..cur + ll] {
                cost += self.lit_byte[b as usize] as u64;
            }
            cost += self.offset_price(s.offset, &reps, s.literal_length) as u64;
            cost += self.ll_ml_price(s.literal_length, s.match_length) as u64;
            reps = advance_reps(s.offset, s.literal_length, &reps);
            cur += ll + s.match_length as usize;
        }
        for &b in &src[cur..end] {
            cost += self.lit_byte[b as usize] as u64;
        }
        cost
    }
}

fn fill_costs(dst: &mut [u32], counts: &[i16], al: u8) {
    let al_fp = (al as u32) * PRICE_ONE;
    for (d, &c) in dst.iter_mut().zip(counts.iter()) {
        *d = if c <= 0 {
            al_fp
        } else {
            al_fp.saturating_sub(log2_fp(c as u32))
        };
    }
}

fn fill_hist_costs(dst: &mut [u32], hist: &[u32], total: u32) {
    if total == 0 {
        return;
    }
    let log_tot = log2_fp(total);
    for (d, &h) in dst.iter_mut().zip(hist.iter()) {
        if h > 0 {
            *d = log_tot.saturating_sub(log2_fp(h)).max(PRICE_ONE / 2);
        } else {
            *d = log_tot + 2 * PRICE_ONE;
        }
    }
}

/// Forward-DP price-optimal match finder (levels 13..=22) with cached pass-0
/// match arena for O(M) multi-pass statistics repricing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_optimal_block(
    src: &[u8],
    block_start: usize,
    block_end: usize,
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    head: &mut [u32],
    prev: &mut [u32],
    sequences: &mut Vec<Sequence>,
) {
    sequences.clear();
    let m = block_end.saturating_sub(block_start);
    if m < MIN_MATCH + 1 {
        return;
    }
    let max_dist = 1usize << params.window_log;
    let max_chain = 1usize << params.search_log;
    let nice_match = (params.target_length as usize).max(MIN_MATCH);
    let hash_log = params.hash_log;
    let passes = (params.search_strength as usize) + 1;

    // Pass 0: collect all hash-chain match candidates once into a flat CSR arena.
    let hash_end = block_end.saturating_sub(3);
    let mut cand_arena: Vec<Match> = Vec::with_capacity(m * 2);
    let mut cand_offs: Vec<u32> = Vec::with_capacity(m + 1);
    cand_offs.push(0);
    let mut skip_until = 0usize;
    for j in 0..m {
        let i = block_start + j;
        if i < hash_end {
            insert(src, i, hash_log, head, prev);
        }
        if j < skip_until || i + MIN_MATCH > block_end {
            cand_offs.push(cand_arena.len() as u32);
            continue;
        }
        let added = collect_matches(
            src,
            i,
            block_end,
            max_dist,
            hash_log,
            max_chain,
            nice_match,
            head,
            prev,
            &mut cand_arena,
        );
        cand_offs.push(cand_arena.len() as u32);
        if added > 0 {
            let longest = cand_arena[cand_arena.len() - 1].length as usize;
            if longest >= nice_match {
                skip_until = j + longest;
            }
        }
    }

    let mut model = PriceModel::from_bytes(&src[block_start..block_end]);
    let mut price = vec![u32::MAX; m + 1];
    let mut back = vec![(0u32, 0u32, 0u32); m + 1];
    let mut reps_at = vec![*rep_offsets; m + 1];
    let mut runlen_at = vec![0u32; m + 1];
    let mut steps = Vec::new();
    let mut candidate_seqs = Vec::new();

    for pass in 0..passes {
        price.fill(u32::MAX);
        price[0] = 0;
        reps_at[0] = *rep_offsets;
        runlen_at[0] = 0;

        for j in 0..m {
            let base = price[j];
            if base == u32::MAX {
                continue;
            }
            let i = block_start + j;
            let cur_reps = reps_at[j];
            let lit_cand = base.saturating_add(model.lit_byte[src[i] as usize]);
            if lit_cand < price[j + 1] {
                price[j + 1] = lit_cand;
                back[j + 1] = (j as u32, 0, 0);
                reps_at[j + 1] = cur_reps;
                runlen_at[j + 1] = runlen_at[j] + 1;
            }
            if i + MIN_MATCH > block_end {
                continue;
            }
            let ll = runlen_at[j];

            for &d in &cur_reps {
                let du = d as usize;
                if du == 0 || du > i || du > max_dist {
                    continue;
                }
                let mm = check_rep(src, i, block_end, du);
                if mm >= MIN_MATCH {
                    let off = model.offset_price(d, &cur_reps, ll);
                    let next_reps = advance_reps(d, ll, &cur_reps);
                    let mut l = MIN_MATCH;
                    while l <= mm {
                        let cost = base
                            .saturating_add(off)
                            .saturating_add(model.ll_ml_price(ll, l as u32));
                        if cost < price[j + l] {
                            price[j + l] = cost;
                            back[j + l] = (j as u32, l as u32, d);
                            reps_at[j + l] = next_reps;
                            runlen_at[j + l] = 0;
                        }
                        if l == mm {
                            break;
                        }
                        let step = if l < 64 { 1 } else { 16 };
                        l = (l + step).min(mm);
                    }
                }
            }

            let c_start = cand_offs[j] as usize;
            let c_end = cand_offs[j + 1] as usize;
            let mut prev_max = MIN_MATCH - 1;
            for c in &cand_arena[c_start..c_end] {
                let clen = c.length as usize;
                let d = c.distance;
                if rep_match_code(d, &cur_reps, ll).is_some() {
                    prev_max = clen;
                    continue;
                }
                let off = model.offset_price(d, &cur_reps, ll);
                let next_reps = advance_reps(d, ll, &cur_reps);
                let mut l = (prev_max + 1).max(MIN_MATCH);
                while l <= clen {
                    let cost = base
                        .saturating_add(off)
                        .saturating_add(model.ll_ml_price(ll, l as u32));
                    if cost < price[j + l] {
                        price[j + l] = cost;
                        back[j + l] = (j as u32, l as u32, d);
                        reps_at[j + l] = next_reps;
                        runlen_at[j + l] = 0;
                    }
                    if l == clen {
                        break;
                    }
                    let step = if l < 64 { 1 } else { 16 };
                    l = (l + step).min(clen);
                }
                prev_max = clen;
            }
        }

        steps.clear();
        let mut j = m;
        while j > 0 {
            let (prev_j, mlen, mdist) = back[j];
            steps.push((mlen, mdist));
            j = prev_j as usize;
        }
        steps.reverse();

        candidate_seqs.clear();
        let mut pending_lits = 0u32;
        for &(mlen, mdist) in &steps {
            if mlen == 0 {
                pending_lits += 1;
            } else {
                candidate_seqs.push(Sequence {
                    literal_length: pending_lits,
                    offset: mdist,
                    match_length: mlen,
                });
                pending_lits = 0;
            }
        }

        let next_model =
            PriceModel::from_sequences(src, block_start, block_end, rep_offsets, &candidate_seqs);
        if pass == 0 {
            sequences.clear();
            sequences.extend_from_slice(&candidate_seqs);
        } else {
            let old_cost = next_model.evaluate_parse(src, block_start, block_end, rep_offsets, sequences);
            let new_cost =
                next_model.evaluate_parse(src, block_start, block_end, rep_offsets, &candidate_seqs);
            if new_cost < old_cost {
                sequences.clear();
                sequences.extend_from_slice(&candidate_seqs);
            } else {
                break;
            }
        }
        model = next_model;
    }
}
