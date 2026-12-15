#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::primitives::{self, first4};
use crate::strategy::LevelParams;
#[cfg(feature = "alloc")]
use crate::table::MatchTable;
use zrip_core::Sequence;
use zrip_core::hash::{PRIME32_1, PRIME64_1};
use zrip_core::hint::unlikely;

const PRIME6: u64 = 227_718_039_650_203;
const PRIME7: u64 = 58_295_818_150_454_627;

#[derive(Clone, Copy)]
pub(crate) struct AttachedDict<'a> {
    pub(crate) table: &'a [u32],
    pub(crate) hash_log: u32,
    pub(crate) prefix_len: usize,
}

impl AttachedDict<'_> {
    const NONE: AttachedDict<'static> = AttachedDict {
        table: &[],
        hash_log: 0,
        prefix_len: 0,
    };
}

pub(crate) fn compress_fast_block(
    src: &[u8],
    block_start: usize,
    block_end: usize,
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    hash_table: &mut [u32],
    sequences: &mut Vec<Sequence>,
) {
    crate::rebase::debug_assert_fits(block_end, params.window_log);
    sequences.clear();
    fast_block(
        src,
        block_start,
        block_end,
        params,
        rep_offsets,
        hash_table,
        AttachedDict::NONE,
        sequences,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_fast_block_attached(
    combined: &[u8],
    block_end: usize,
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    dict: AttachedDict<'_>,
    hash_table: &mut [u32],
    sequences: &mut Vec<Sequence>,
) {
    sequences.clear();
    fast_block(
        combined,
        dict.prefix_len,
        block_end,
        params,
        rep_offsets,
        hash_table,
        dict,
        sequences,
    );
}

#[allow(clippy::too_many_arguments)]
fn fast_block(
    src: &[u8],
    block_start: usize,
    block_end: usize,
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    hash_table: &mut [u32],
    dict: AttachedDict<'_>,
    sequences: &mut Vec<Sequence>,
) {
    let mls = (params.min_match as usize).clamp(4, 8);
    let confirm = if mls >= 8 { 8 } else { 4 };
    if block_end - block_start < 8 {
        return;
    }
    let hash_log = params.hash_log;
    let mask = (1usize << hash_log) - 1;
    let hash_table = &mut hash_table[..=mask];
    let has_dict = dict.prefix_len > 0 && !dict.table.is_empty();

    let (step_size, search_strength) = if !has_dict && hash_log == 14 && mls == 4 {
        (2usize, 8usize)
    } else {
        (
            params.target_length.max(1) as usize + 1,
            params.search_strength as usize,
        )
    };
    let skip_shift = if !has_dict && hash_log == 14 && mls == 4 {
        5
    } else if params.min_match == 4 && params.target_length == 1 {
        search_strength.min(3)
    } else {
        search_strength
    };

    let ilimit = (block_end - mls).min(src.len() - 8);
    let max_distance = 1usize << params.window_log;

    let mut rep1 = rep_offsets[0] as usize;
    let mut rep2 = rep_offsets[1] as usize;
    let mut anchor = block_start;
    let mut ip0 = block_start;

    primitives::assert_rep_valid(rep1 as u32, rep2 as u32);

    'start: loop {
        let mut ip1 = ip0 + 1;
        let mut ip2 = ip0 + step_size;
        if unlikely(ip2 + 1 >= ilimit) {
            break;
        }

        let mut v0 = primitives::rd64(src, ip0);
        let mut v1 = primitives::rd64(src, ip1);
        let mut h0 = hash_val(v0, mls, hash_log) & mask;
        let mut h1 = hash_val(v1, mls, hash_log) & mask;
        let mut match_idx = hash_table[h0] as usize;

        loop {
            hash_table[h0] = ip0 as u32;
            let v2 = primitives::rd64_ahead(src, ip2);

            if ip2 >= rep1 && confirms(src, ip2 - rep1, v2, mls) {
                let fill_pos = ip0;
                ip0 = ip2;
                if ip0 > anchor && ip0 > rep1 && src[ip0 - 1] == src[ip0 - rep1 - 1] {
                    ip0 -= 1;
                }
                hash_table[h1] = ip1 as u32;
                let back = ip2 - ip0;
                let mlen =
                    primitives::count_match(src, ip2 + confirm, ip2 - rep1 + confirm, block_end)
                        + confirm
                        + back;
                sequences.push(Sequence {
                    literal_length: (ip0 - anchor) as u32,
                    offset: rep1 as u32,
                    match_length: mlen as u32,
                });
                ip0 += mlen;
                anchor = ip0;
                if ip0 <= ilimit {
                    insert_hash(src, fill_pos + 2, mls, hash_log, mask, hash_table);
                    insert_hash(src, ip0 - 2, mls, hash_log, mask, hash_table);
                    rep2_match_loop(
                        src,
                        &mut ip0,
                        &mut anchor,
                        &mut rep1,
                        &mut rep2,
                        mls,
                        hash_log,
                        mask,
                        hash_table,
                        sequences,
                        ilimit,
                        block_end,
                    );
                }
                continue 'start;
            }

            if let Some(m_idx) = find_match(src, ip0, match_idx, v0, mls, max_distance, has_dict, dict)
            {
                hash_table[h1] = ip1 as u32;
                let fill_pos = ip0;
                let back = count_back(src, ip0, m_idx, (ip0 - anchor).min(m_idx));
                let match_start = ip0 - back;
                let offset = (match_start - (m_idx - back)) as u32;
                let mlen =
                    primitives::count_match(src, ip0 + confirm, m_idx + confirm, block_end)
                        + confirm
                        + back;
                sequences.push(Sequence {
                    literal_length: (match_start - anchor) as u32,
                    offset,
                    match_length: mlen as u32,
                });
                rep2 = rep1;
                rep1 = offset as usize;
                ip0 += mlen - back;
                anchor = ip0;
                if ip0 <= ilimit {
                    insert_hash(src, fill_pos + 2, mls, hash_log, mask, hash_table);
                    insert_hash(src, ip0 - 2, mls, hash_log, mask, hash_table);
                    rep2_match_loop(
                        src,
                        &mut ip0,
                        &mut anchor,
                        &mut rep1,
                        &mut rep2,
                        mls,
                        hash_log,
                        mask,
                        hash_table,
                        sequences,
                        ilimit,
                        block_end,
                    );
                }
                continue 'start;
            }

            match_idx = hash_table[h1] as usize;
            h0 = h1;
            let v2 = primitives::rd64_again(src, ip2, v2);
            h1 = hash_val(v2, mls, hash_log) & mask;
            v0 = v1;
            v1 = v2;
            ip0 = ip1;
            ip1 = ip2;
            ip2 += 1;

            hash_table[h0] = ip0 as u32;

            if let Some(m_idx) = find_match(src, ip0, match_idx, v0, mls, max_distance, has_dict, dict)
            {
                if step_size + ((ip0 - anchor) >> search_strength) <= 4 {
                    hash_table[h1] = ip1 as u32;
                }
                let fill_pos = ip0;
                let back = count_back(src, ip0, m_idx, (ip0 - anchor).min(m_idx));
                let match_start = ip0 - back;
                let offset = (match_start - (m_idx - back)) as u32;
                let mlen =
                    primitives::count_match(src, ip0 + confirm, m_idx + confirm, block_end)
                        + confirm
                        + back;
                sequences.push(Sequence {
                    literal_length: (match_start - anchor) as u32,
                    offset,
                    match_length: mlen as u32,
                });
                rep2 = rep1;
                rep1 = offset as usize;
                ip0 += mlen - back;
                anchor = ip0;
                if ip0 <= ilimit {
                    insert_hash(src, fill_pos + 2, mls, hash_log, mask, hash_table);
                    insert_hash(src, ip0 - 2, mls, hash_log, mask, hash_table);
                    rep2_match_loop(
                        src,
                        &mut ip0,
                        &mut anchor,
                        &mut rep1,
                        &mut rep2,
                        mls,
                        hash_log,
                        mask,
                        hash_table,
                        sequences,
                        ilimit,
                        block_end,
                    );
                }
                continue 'start;
            }

            match_idx = hash_table[h1] as usize;
            h0 = h1;
            let v2 = primitives::rd64(src, ip2);
            h1 = hash_val(v2, mls, hash_log) & mask;
            v0 = v1;
            v1 = v2;
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip0 + step_size + ((ip0 - anchor) >> skip_shift);

            if unlikely(ip2 + 1 >= ilimit) {
                break;
            }
        }
        break;
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn find_match(
    src: &[u8],
    ip: usize,
    idx: usize,
    v: u64,
    mls: usize,
    max_distance: usize,
    has_dict: bool,
    dict: AttachedDict<'_>,
) -> Option<usize> {
    if in_window(ip, idx, max_distance) && confirms(src, idx, v, mls) {
        return Some(idx);
    }
    if has_dict {
        let idx = dict.table[hash_val(v, mls, dict.hash_log)] as usize;
        if idx < dict.prefix_len && in_window(ip, idx, max_distance) && confirms(src, idx, v, mls) {
            return Some(idx);
        }
    }
    None
}

#[inline(always)]
fn confirms(src: &[u8], pos: usize, v: u64, mls: usize) -> bool {
    if mls >= 8 {
        primitives::rd64(src, pos) == v
    } else {
        primitives::rd32(src, pos) == first4(v)
    }
}

#[inline(always)]
pub(crate) fn in_window(ip: usize, idx: usize, max_distance: usize) -> bool {
    ip.wrapping_sub(idx).wrapping_sub(1) < max_distance
}

#[inline(always)]
pub(crate) fn count_back(src: &[u8], a: usize, b: usize, max: usize) -> usize {
    let mut back = 0usize;
    while back < max {
        let pa = a - back;
        let pb = b - back;
        if pb < 8 {
            while back < max && src[a - back - 1] == src[b - back - 1] {
                back += 1;
            }
            return back;
        }
        let diff = primitives::rd64(src, pa - 8) ^ primitives::rd64(src, pb - 8);
        if diff != 0 {
            let equal_bits = if cfg!(target_endian = "little") {
                diff.leading_zeros()
            } else {
                diff.trailing_zeros()
            };
            return (back + (equal_bits / 8) as usize).min(max);
        }
        back += 8;
    }
    max
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn rep2_match_loop(
    src: &[u8],
    ip: &mut usize,
    anchor: &mut usize,
    rep1: &mut usize,
    rep2: &mut usize,
    mls: usize,
    hash_log: u32,
    mask: usize,
    hash_table: &mut [u32],
    sequences: &mut Vec<Sequence>,
    ilimit: usize,
    block_end: usize,
) {
    if *rep2 == 0 {
        return;
    }
    while *ip <= ilimit && *ip >= *rep2 {
        if primitives::rd32(src, *ip) != primitives::rd32(src, *ip - *rep2) {
            break;
        }
        let rlen = primitives::count_match(src, *ip + 4, *ip - *rep2 + 4, block_end) + 4;
        core::mem::swap(rep1, rep2);
        insert_hash(src, *ip, mls, hash_log, mask, hash_table);
        sequences.push(Sequence {
            literal_length: 0,
            offset: *rep1 as u32,
            match_length: rlen as u32,
        });
        *ip += rlen;
        *anchor = *ip;
    }
}

pub(crate) fn prefill_hash_table(
    combined: &[u8],
    prefix_len: usize,
    hash_log: u32,
    min_match: u32,
    hash_table: &mut MatchTable,
) {
    let mls = (min_match as usize).clamp(4, 8);
    let mask = (1usize << hash_log) - 1;
    let table = &mut hash_table.cleared(mask + 1)[..=mask];
    let end = prefix_len.min(combined.len().saturating_sub(7));
    let step = (prefix_len / table.len()).max(1);
    let mut i = 0;
    while i < end {
        table[hash_pos(combined, i, mls, hash_log) & mask] = i as u32;
        i += step;
    }
    for i in end.saturating_sub(64)..end {
        table[hash_pos(combined, i, mls, hash_log) & mask] = i as u32;
    }
}

pub(crate) fn zero_position_slots(
    window: &[u8],
    hash_log: u32,
    min_match: u32,
    hash_table: &mut [u32],
) -> usize {
    let mls = (min_match as usize).clamp(4, 8);
    let mask = (1usize << hash_log) - 1;
    let table = &mut hash_table[..=mask];
    let read = if mls >= 5 { 8 } else { 4 };
    let end = (window.len() + 1).saturating_sub(read);
    for p in 0..end {
        table[hash_pos(window, p, mls, hash_log) & mask] = 0;
    }
    end
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_fast_with_prefix_reuse(
    src: &[u8],
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    prefix: &[u8],
    dict_hash: &mut MatchTable,
    hash_table: &mut MatchTable,
    sequences: &mut Vec<Sequence>,
    combined: &mut Vec<u8>,
) {
    combined.clear();
    combined.reserve(prefix.len() + src.len());
    combined.extend_from_slice(prefix);
    combined.extend_from_slice(src);
    prefill_hash_table(
        combined,
        prefix.len(),
        params.hash_log,
        params.min_match,
        dict_hash,
    );
    hash_table.clear(1usize << params.hash_log);
    let dict = AttachedDict {
        table: dict_hash,
        hash_log: params.hash_log,
        prefix_len: prefix.len(),
    };
    compress_fast_block_attached(
        combined,
        combined.len(),
        params,
        rep_offsets,
        dict,
        hash_table,
        sequences,
    );
}

#[inline(always)]
fn hash_val(v: u64, mls: usize, hl: u32) -> usize {
    match mls {
        8.. => (v.wrapping_mul(PRIME64_1) >> (64 - hl)) as usize,
        7 => (((v << 8).wrapping_mul(PRIME7)) >> (64 - hl)) as usize,
        6 => (((v << 16).wrapping_mul(PRIME6)) >> (64 - hl)) as usize,
        5 => (((v << 24).wrapping_mul(PRIME64_1)) >> (64 - hl)) as usize,
        _ => ((first4(v).wrapping_mul(PRIME32_1)) >> (32 - hl)) as usize,
    }
}

#[inline(always)]
fn hash_pos(src: &[u8], pos: usize, mls: usize, hl: u32) -> usize {
    if mls >= 5 {
        hash_val(primitives::rd64(src, pos), mls, hl)
    } else {
        ((primitives::rd32(src, pos).wrapping_mul(PRIME32_1)) >> (32 - hl)) as usize
    }
}

#[inline]
fn insert_hash(
    src: &[u8],
    ip: usize,
    mls: usize,
    hl: u32,
    mask: usize,
    table: &mut [u32],
) {
    if ip + mls <= src.len() {
        table[hash_pos(src, ip, mls, hl) & mask] = ip as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_ahead_rep_at_offset_start_does_not_underflow_back_extension() {
        let src = b"abababababababab";
        let params = crate::strategy::level_params_for_size(1, src.len()).unwrap();
        let mut hash_table = vec![0u32; 1usize << params.hash_log];
        let mut sequences = Vec::new();

        compress_fast_block(
            src,
            0,
            src.len(),
            &params,
            &[2, 4, 8],
            &mut hash_table,
            &mut sequences,
        );

        assert_ne!(sequences.len(), 0);
    }

    /// Offsets found for `pattern, run of one byte, pattern` by the
    /// `hash_log` 14, MLS 4 specialization. The run hashes to one slot, so
    /// the first pattern's entries survive any distance.
    fn h14_mls4_offsets(distance: usize, window_log: u32) -> Vec<u32> {
        let mut x = 1u32;
        let pattern: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect();
        let mut src = pattern.clone();
        src.resize(distance, 0);
        src.extend_from_slice(&pattern);

        let mut params = crate::strategy::level_params(1).unwrap();
        params.hash_log = 14;
        params.min_match = 4;
        params.window_log = window_log;
        let mut hash_table = vec![0u32; 1usize << 14];
        let mut sequences = Vec::new();
        compress_fast_block(
            &src,
            0,
            src.len(),
            &params,
            &[1, 4, 8],
            &mut hash_table,
            &mut sequences,
        );
        sequences.iter().map(|s| s.offset).collect()
    }

    #[test]
    fn h14_mls4_honors_smaller_window() {
        const DISTANCE: usize = 400 << 10;
        let wide = h14_mls4_offsets(DISTANCE, 19);
        assert!(wide.contains(&(DISTANCE as u32)), "{wide:?}");
        let narrow = h14_mls4_offsets(DISTANCE, 18);
        assert!(narrow.iter().all(|&o| o <= 1 << 18), "{narrow:?}");
    }

    #[test]
    fn h14_mls4_honors_larger_window() {
        const DISTANCE: usize = 600 << 10;
        let offsets = h14_mls4_offsets(DISTANCE, 20);
        assert!(offsets.contains(&(DISTANCE as u32)), "{offsets:?}");
    }
}
