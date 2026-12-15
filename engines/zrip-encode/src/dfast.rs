#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::primitives::{self, first4};
use crate::strategy::LevelParams;
#[cfg(feature = "alloc")]
use crate::table::MatchTable;
use zrip_core::Sequence;
use zrip_core::hash::{PRIME32_1, PRIME64_1};
use zrip_core::hint::unlikely;

#[inline(always)]
fn second4(v: u64) -> u32 {
    if cfg!(target_endian = "little") {
        (v >> 8) as u32
    } else {
        (v >> 24) as u32
    }
}

enum Hit {
    Rep(usize),
    Long { m: usize, hl1: usize },
    Short { m: usize, v1: u64, hl1: usize, idxl1: usize },
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_dfast_block(
    src: &[u8],
    block_start: usize,
    block_end: usize,
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    hash_short: &mut [u32],
    hash_long: &mut [u32],
    sequences: &mut Vec<Sequence>,
) {
    crate::rebase::debug_assert_fits(block_end, params.window_log);
    sequences.clear();
    if block_end - block_start < 16 || src.len() < 16 {
        return;
    }
    let mls = short_mls(params.min_match);
    let hash_log = params.hash_log;
    let short_log = params.chain_log;
    let lmask = (1usize << hash_log) - 1;
    let smask = (1usize << short_log) - 1;
    let hash_long = &mut hash_long[..=lmask];
    let hash_short = &mut hash_short[..=smask];

    let ilimit = (block_end - 8).min(src.len() - 8);
    let max_distance = 1usize << params.window_log;
    let step_incr = 1usize << params.search_strength;

    primitives::assert_rep_valid(rep_offsets[0], rep_offsets[1]);
    let mut rep0 = rep_offsets[0] as usize;
    let mut rep1 = rep_offsets[1] as usize;
    let mut anchor = block_start;
    let mut ip = block_start + usize::from(block_start == 0);
    let low = block_end.saturating_sub(max_distance);

    'outer: loop {
        let mut step = 1usize;
        let mut next_step = ip + step_incr;
        let mut ip1 = ip + step;
        if ip1 > ilimit {
            break;
        }
        let mut v0 = primitives::rd64_upto(src, ip, ilimit);
        let mut hl0 = h8(v0, hash_log) & lmask;
        let mut idxl0 = hash_long[hl0] as usize;

        let hit = loop {
            let hs0 = short_hash(v0, mls, short_log) & smask;
            let idxs0 = hash_short[hs0] as usize;
            hash_long[hl0] = ip as u32;
            hash_short[hs0] = ip as u32;

            let rep_pos = (ip + 1).wrapping_sub(rep0);
            if (ip + 1 >= rep0) & (primitives::rd32(src, rep_pos.min(ilimit)) == second4(v0)) {
                break Hit::Rep(rep_pos);
            }

            let v1 = primitives::rd64_upto(src, ip1, ilimit);
            let hl1 = h8(v1, hash_log) & lmask;

            if (idxl0 >= low) & (primitives::rd64(src, idxl0.min(ilimit)) == v0) {
                break Hit::Long { m: idxl0, hl1 };
            }

            let idxl1 = hash_long[hl1] as usize;

            if (idxs0 >= low) & (primitives::rd32(src, idxs0.min(ilimit)) == first4(v0)) {
                break Hit::Short { m: idxs0, v1, hl1, idxl1 };
            }

            if unlikely(ip1 >= next_step) {
                step += 1;
                next_step += step_incr;
            }
            ip = ip1;
            ip1 += step;
            hl0 = hl1;
            idxl0 = idxl1;
            v0 = v1;
            if ip1 > ilimit {
                break 'outer;
            }
        };

        let curr = ip;
        let (mip, m, ml, hl1) = match hit {
            Hit::Rep(rep_pos) => {
                let ml = primitives::count_match(src, ip + 5, rep_pos + 4, block_end) + 4;
                ip += 1;
                sequences.push(Sequence {
                    literal_length: (ip - anchor) as u32,
                    offset: rep0 as u32,
                    match_length: ml as u32,
                });
                ip += ml;
                anchor = ip;
                after_match(
                    src, curr, &mut ip, &mut anchor, ilimit, block_end, &mut rep0, &mut rep1,
                    hash_short, hash_long, hash_log, short_log, lmask, smask, sequences, mls,
                );
                continue 'outer;
            }
            Hit::Long { m, hl1 } => (
                ip,
                m,
                primitives::count_match(src, ip + 8, m + 8, block_end) + 8,
                hl1,
            ),
            Hit::Short { m, v1, hl1, idxl1 } => {
                let ml = primitives::count_match(src, ip + 4, m + 4, block_end) + 4;
                if (idxl1 >= low) & (primitives::rd64(src, idxl1.min(ilimit)) == v1) {
                    let l1 = primitives::count_match(src, ip1 + 8, idxl1 + 8, block_end) + 8;
                    if l1 > ml { (ip1, idxl1, l1, hl1) } else { (ip, m, ml, hl1) }
                } else {
                    (ip, m, ml, hl1)
                }
            }
        };

        let back = crate::fast::count_back(src, mip, m, (mip - anchor).min(m - low));
        let match_start = mip - back;
        let offset = mip - m;
        rep1 = rep0;
        rep0 = offset;
        if step < 4 {
            hash_long[hl1] = ip1 as u32;
        }
        sequences.push(Sequence {
            literal_length: (match_start - anchor) as u32,
            offset: offset as u32,
            match_length: (ml + back) as u32,
        });
        ip = mip + ml;
        anchor = ip;
        after_match(
            src, curr, &mut ip, &mut anchor, ilimit, block_end, &mut rep0, &mut rep1,
            hash_short, hash_long, hash_log, short_log, lmask, smask, sequences, mls,
        );
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn after_match(
    src: &[u8],
    curr: usize,
    ip: &mut usize,
    anchor: &mut usize,
    ilimit: usize,
    block_end: usize,
    rep0: &mut usize,
    rep1: &mut usize,
    hash_short: &mut [u32],
    hash_long: &mut [u32],
    hash_log: u32,
    short_log: u32,
    lmask: usize,
    smask: usize,
    sequences: &mut Vec<Sequence>,
    mls: u32,
) {
    if *ip > ilimit {
        return;
    }
    let i = curr + 2;
    let vi = primitives::rd64_upto(src, i, ilimit);
    hash_long[h8(vi, hash_log) & lmask] = i as u32;
    hash_short[short_hash(vi, mls, short_log) & smask] = i as u32;
    hash_long[h8(primitives::rd64_upto(src, *ip - 2, ilimit), hash_log) & lmask] =
        (*ip - 2) as u32;
    hash_short[short_hash(primitives::rd64_upto(src, *ip - 1, ilimit), mls, short_log) & smask] =
        (*ip - 1) as u32;
    while *ip <= ilimit {
        let p = *ip;
        let r = *rep1;
        let v = primitives::rd64_upto(src, p, ilimit);
        if !((p >= r) & (primitives::rd32(src, p.wrapping_sub(r).min(ilimit)) == first4(v))) {
            break;
        }
        let rl = primitives::count_match(src, p + 4, p - r + 4, block_end) + 4;
        core::mem::swap(rep0, rep1);
        hash_short[short_hash(v, mls, short_log) & smask] = p as u32;
        hash_long[h8(v, hash_log) & lmask] = p as u32;
        sequences.push(Sequence {
            literal_length: 0,
            offset: r as u32,
            match_length: rl as u32,
        });
        *ip = p + rl;
        *anchor = *ip;
    }
}

pub(crate) fn prefill_hash_tables(
    combined: &[u8],
    prefix_len: usize,
    hash_log: u32,
    short_log: u32,
    min_match: u32,
    hash_short: &mut MatchTable,
    hash_long: &mut MatchTable,
) {
    let smask = (1usize << short_log) - 1;
    let lmask = (1usize << hash_log) - 1;
    let hash_short = &mut hash_short.cleared(smask + 1)[..=smask];
    let hash_long = &mut hash_long.cleared(lmask + 1)[..=lmask];
    if prefix_len < 8 {
        return;
    }
    let mls = short_mls(min_match);
    let step = (prefix_len / hash_short.len()).max(1);
    let mut i = 0;
    while i + 8 <= prefix_len {
        let v = primitives::rd64(combined, i);
        hash_short[short_hash(v, mls, short_log) & smask] = i as u32;
        hash_long[h8(v, hash_log) & lmask] = i as u32;
        i += step;
    }
    for i in prefix_len.saturating_sub(64)..prefix_len.saturating_sub(7) {
        let v = primitives::rd64(combined, i);
        hash_short[short_hash(v, mls, short_log) & smask] = i as u32;
        hash_long[h8(v, hash_log) & lmask] = i as u32;
    }
}

pub(crate) fn zero_short_slots(
    window: &[u8],
    short_log: u32,
    min_match: u32,
    hash_short: &mut [u32],
) -> usize {
    let mls = short_mls(min_match);
    let smask = (1usize << short_log) - 1;
    let hash_short = &mut hash_short[..=smask];
    let end = window.len().saturating_sub(7);
    for p in 0..end {
        hash_short[short_hash(primitives::rd64(window, p), mls, short_log) & smask] = 0;
    }
    end
}

pub(crate) fn zero_long_slots(window: &[u8], hash_log: u32, hash_long: &mut [u32]) -> usize {
    let lmask = (1usize << hash_log) - 1;
    let hash_long = &mut hash_long[..=lmask];
    let end = window.len().saturating_sub(7);
    for p in 0..end {
        hash_long[h8(primitives::rd64(window, p), hash_log) & lmask] = 0;
    }
    end
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_dfast_with_prefix_reuse(
    src: &[u8],
    params: &LevelParams,
    rep_offsets: &[u32; 3],
    prefix: &[u8],
    hash_short: &mut MatchTable,
    hash_long: &mut MatchTable,
    sequences: &mut Vec<Sequence>,
    combined: &mut Vec<u8>,
) {
    combined.clear();
    combined.reserve(prefix.len() + src.len());
    combined.extend_from_slice(prefix);
    combined.extend_from_slice(src);
    let plen = prefix.len();
    prefill_hash_tables(
        combined,
        plen,
        params.hash_log,
        params.chain_log,
        params.min_match,
        hash_short,
        hash_long,
    );
    compress_dfast_block(
        combined,
        plen,
        combined.len(),
        params,
        rep_offsets,
        hash_short,
        hash_long,
        sequences,
    );
}

#[inline(always)]
fn h4(val: u32, hash_log: u32) -> usize {
    (val.wrapping_mul(PRIME32_1) >> (32 - hash_log)) as usize
}

fn short_mls(min_match: u32) -> u32 {
    min_match.clamp(4, 5)
}

#[inline(always)]
fn short_hash(v: u64, mls: u32, short_log: u32) -> usize {
    if mls <= 4 {
        h4(first4(v), short_log)
    } else {
        ((v << (64 - 8 * mls)).wrapping_mul(PRIME64_1) >> (64 - short_log)) as usize
    }
}

#[inline(always)]
fn h8(val: u64, hash_log: u32) -> usize {
    (val.wrapping_mul(PRIME64_1) >> (64 - hash_log)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_ahead_rep_at_offset_start_does_not_underflow_back_extension() {
        let src = b"abababababababab";
        let params = crate::strategy::level_params_for_size(3, src.len()).unwrap();
        let mut hash_short = vec![0u32; 1usize << params.chain_log];
        let mut hash_long = vec![0u32; 1usize << params.hash_log];
        let mut sequences = Vec::new();

        compress_dfast_block(
            src,
            0,
            src.len(),
            &params,
            &[2, 4, 8],
            &mut hash_short,
            &mut hash_long,
            &mut sequences,
        );

        assert_ne!(sequences.len(), 0);
    }
}
