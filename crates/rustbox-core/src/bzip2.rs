// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` Bzip2 block compression, decompression, and CRC-32.

use alloc::vec;
use alloc::vec::Vec;

const BZ_RUNA: usize = 0;
const BZ_RUNB: usize = 1;
const BZ_N_GROUPS: usize = 6;
const BZ_G_SIZE: usize = 50;
const BZ_MAX_ALPHA_SIZE: usize = 258;
const BZ_MAX_CODE_LEN: usize = 20;

const BLOCK_HEADER_MAGIC: u64 = 0x3141_5926_5359;
const STREAM_END_MAGIC: u64 = 0x1772_4538_5090;

#[rustfmt::skip]
const BZ2_RAND_NUMS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491,
    741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436,
    278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869, 675, 611, 697,
    867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379,
    684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647,
    73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474,
    882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604,
    958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485,
    911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186,
    263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206,
    184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918,
    873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934,
    970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99,
    820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623,
    680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250,
    170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124,
    737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375,
    748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511, 655, 814, 334,
    249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
    946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502,
    894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151,
    457, 449, 797, 195, 791, 558, 945, 679, 297, 59, 87, 824, 713, 663, 412, 693,
    342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751,
    497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305,
    170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827,
    150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831,
    547, 261, 524, 462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758,
    745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644,
    986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
    780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265,
    203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

const fn build_bz2_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut bit = 0usize;
        while bit < 8 {
            if (c & 0x8000_0000) != 0 {
                c = (c << 1) ^ 0x04c1_1db7;
            } else {
                c <<= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const BZ2_CRC_TABLE: [u32; 256] = build_bz2_crc_table();

/// Update running bzip2 MSB-first CRC-32 state with one byte (initial state `0xffff_ffff`).
#[inline]
pub const fn bzip2_crc32_step(crc: u32, b: u8) -> u32 {
    (crc << 8) ^ BZ2_CRC_TABLE[((crc >> 24) as u8 ^ b) as usize]
}

/// Compute complete bzip2 block CRC-32 over uncompressed block bytes.
pub fn bzip2_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = bzip2_crc32_step(crc, b);
    }
    !crc
}

/// Combine a bzip2 stream CRC with the next decoded/encoded block CRC.
#[inline]
pub const fn bzip2_combine_crc(stream_crc: u32, block_crc: u32) -> u32 {
    stream_crc.rotate_left(1) ^ block_crc
}

/// Maximum post-RLE1 block size for compression level `level` clamped to `[1, 9]`.
#[inline]
pub const fn bzip2_block_limit(level: u8) -> usize {
    let lvl = if level < 1 {
        1
    } else if level > 9 {
        9
    } else {
        level as usize
    };
    lvl * 100_000 - 19
}

// ---------- MSB-First Bitstream Reader / Writer ----------

struct MsbReader<'a> {
    src: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u8,
}

impl<'a> MsbReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u8) -> Result<(), &'static str> {
        while self.bit_cnt < n {
            if self.byte_pos >= self.src.len() {
                return Err("unexpected end of bzip2 stream");
            }
            self.bit_buf = (self.bit_buf << 8) | (self.src[self.byte_pos] as u64);
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Result<u32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let shift = self.bit_cnt - n;
        let mask = if n == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n) - 1
        };
        let val = ((self.bit_buf >> shift) & mask) as u32;
        self.bit_cnt -= n;
        self.bit_buf &= if self.bit_cnt == 0 {
            0
        } else {
            (1u64 << self.bit_cnt) - 1
        };
        Ok(val)
    }

    fn read_u48(&mut self) -> Result<u64, &'static str> {
        let hi = self.read_bits(24)? as u64;
        let lo = self.read_bits(24)? as u64;
        Ok((hi << 24) | lo)
    }

    fn read_u32(&mut self) -> Result<u32, &'static str> {
        let hi = self.read_bits(16)?;
        let lo = self.read_bits(16)?;
        Ok((hi << 16) | lo)
    }

    fn align_byte(&mut self) {
        let discard = self.bit_cnt % 8;
        if discard != 0 {
            self.bit_cnt -= discard;
            self.bit_buf &= if self.bit_cnt == 0 {
                0
            } else {
                (1u64 << self.bit_cnt) - 1
            };
        }
        // Push unread full bytes back so outer concatenated-stream scanner sees exact byte offset.
        let full_bytes = (self.bit_cnt / 8) as usize;
        self.byte_pos -= full_bytes;
        self.bit_buf = 0;
        self.bit_cnt = 0;
    }

    fn remaining_pos(&self) -> usize {
        self.byte_pos
    }
}

struct MsbWriter {
    out: Vec<u8>,
    bit_buf: u64,
    bit_cnt: u8,
}

impl MsbWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, val: u32, n: u8) {
        if n == 0 {
            return;
        }
        let mask = if n == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n) - 1
        };
        self.bit_buf = (self.bit_buf << n) | (u64::from(val) & mask);
        self.bit_cnt += n;
        while self.bit_cnt >= 8 {
            let shift = self.bit_cnt - 8;
            self.out.push(((self.bit_buf >> shift) & 0xff) as u8);
            self.bit_cnt -= 8;
            self.bit_buf &= if self.bit_cnt == 0 {
                0
            } else {
                (1u64 << self.bit_cnt) - 1
            };
        }
    }

    fn write_u48(&mut self, val: u64) {
        self.write_bits((val >> 24) as u32, 24);
        self.write_bits((val & 0x00ff_ffff) as u32, 24);
    }

    fn write_u32(&mut self, val: u32) {
        self.write_bits(val >> 16, 16);
        self.write_bits(val & 0xffff, 16);
    }

    fn flush_zero(&mut self) {
        if self.bit_cnt > 0 {
            let pad = 8 - self.bit_cnt;
            self.write_bits(0, pad);
        }
    }
}

// ---------- Canonical Huffman Decoder Table ----------

struct BzHuffTable {
    min_len: usize,
    max_len: usize,
    limit: [i32; BZ_MAX_CODE_LEN + 2],
    base: [i32; BZ_MAX_CODE_LEN + 2],
    perm: [u16; BZ_MAX_ALPHA_SIZE],
}

impl BzHuffTable {
    fn from_lengths(lengths: &[u8], alpha_size: usize) -> Result<Self, &'static str> {
        let mut min_len = BZ_MAX_CODE_LEN;
        let mut max_len = 0usize;
        for &l in &lengths[..alpha_size] {
            let lu = l as usize;
            if lu == 0 || lu > BZ_MAX_CODE_LEN {
                return Err("invalid bzip2 Huffman code length");
            }
            if lu < min_len {
                min_len = lu;
            }
            if lu > max_len {
                max_len = lu;
            }
        }

        let mut perm = [0u16; BZ_MAX_ALPHA_SIZE];
        let mut pp = 0usize;
        for len in min_len..=max_len {
            for (sym, &l) in lengths[..alpha_size].iter().enumerate() {
                if l as usize == len {
                    perm[pp] = sym as u16;
                    pp += 1;
                }
            }
        }

        let mut base = [0i32; BZ_MAX_CODE_LEN + 2];
        let mut limit = [0i32; BZ_MAX_CODE_LEN + 2];
        for &l in &lengths[..alpha_size] {
            base[(l as usize) + 1] += 1;
        }
        for i in 1..=(BZ_MAX_CODE_LEN + 1) {
            base[i] += base[i - 1];
        }

        let mut vec_val = 0i32;
        for i in min_len..=max_len {
            vec_val += base[i + 1] - base[i];
            limit[i] = vec_val - 1;
            vec_val <<= 1;
        }
        for i in (min_len + 1)..=max_len {
            base[i] = ((limit[i - 1] + 1) << 1) - base[i];
        }

        Ok(Self {
            min_len,
            max_len,
            limit,
            base,
            perm,
        })
    }

    #[inline]
    fn decode(&self, r: &mut MsbReader<'_>) -> Result<usize, &'static str> {
        let mut zn = self.min_len;
        let mut zvec = r.read_bits(zn as u8)? as i32;
        while zvec > self.limit[zn] {
            zn += 1;
            if zn > self.max_len {
                return Err("invalid bzip2 Huffman symbol");
            }
            zvec = (zvec << 1) | (r.read_bits(1)? as i32);
        }
        let idx = zvec - self.base[zn];
        if idx < 0 || (idx as usize) >= BZ_MAX_ALPHA_SIZE {
            return Err("bzip2 Huffman index out of range");
        }
        Ok(self.perm[idx as usize] as usize)
    }
}

// ---------- Decompression ----------

fn decode_single_stream(
    src: &[u8],
    out: &mut Vec<u8>,
    budget: &mut crate::limits::ResourceBudget,
    max_out: usize,
) -> Result<usize, &'static str> {
    if src.len() < 4 || &src[..3] != b"BZh" || !(b'1'..=b'9').contains(&src[3]) {
        return Err("not a bzip2 stream");
    }
    let block_size_100k = (src[3] - b'0') as usize;
    let max_block = block_size_100k * 100_000;
    let mut r = MsbReader::new(&src[4..]);
    let mut calc_stream_crc = 0u32;
    let mut last_accounted_in = 0usize;

    loop {
        let magic = r.read_u48()?;
        if magic == STREAM_END_MAGIC {
            let stored_stream_crc = r.read_u32()?;
            if stored_stream_crc != calc_stream_crc {
                return Err("bzip2 stream CRC mismatch");
            }
            r.align_byte();
            return Ok(4 + r.remaining_pos());
        }
        if magic != BLOCK_HEADER_MAGIC {
            return Err("invalid bzip2 block header magic");
        }

        let stored_block_crc = r.read_u32()?;
        let randomized = r.read_bits(1)? != 0;
        let orig_ptr = r.read_bits(24)? as usize;

        // Decode 16x16 symbol presence bitmap
        let in_use_16 = r.read_bits(16)?;
        let mut in_use_syms = Vec::new();
        for i in 0..16u32 {
            if (in_use_16 & (1u32 << (15 - i))) != 0 {
                let row = r.read_bits(16)?;
                for j in 0..16u32 {
                    if (row & (1u32 << (15 - j))) != 0 {
                        in_use_syms.push((i * 16 + j) as u8);
                    }
                }
            }
        }
        if in_use_syms.is_empty() {
            return Err("empty bzip2 symbol map");
        }
        let alpha_size = in_use_syms.len() + 2;
        let eob_sym = in_use_syms.len() + 1;

        let n_groups = r.read_bits(3)? as usize;
        if !(2..=BZ_N_GROUPS).contains(&n_groups) {
            return Err("invalid bzip2 Huffman group count");
        }
        let n_selectors = r.read_bits(15)? as usize;
        if n_selectors == 0 {
            return Err("zero bzip2 selectors");
        }

        let mut pos_mtf: [u8; BZ_N_GROUPS] = [0, 1, 2, 3, 4, 5];
        let mut selectors = Vec::with_capacity(n_selectors.min(32768));
        for _ in 0..n_selectors {
            let mut j = 0usize;
            while r.read_bits(1)? != 0 {
                j += 1;
                if j >= n_groups {
                    return Err("bzip2 selector MTF out of range");
                }
            }
            let tmp = pos_mtf[j];
            for k in (1..=j).rev() {
                pos_mtf[k] = pos_mtf[k - 1];
            }
            pos_mtf[0] = tmp;
            selectors.push(tmp);
        }

        let mut tables = Vec::with_capacity(n_groups);
        let mut lengths = [0u8; BZ_MAX_ALPHA_SIZE];
        for _ in 0..n_groups {
            let mut curr = r.read_bits(5)? as i32;
            for len_slot in lengths.iter_mut().take(alpha_size) {
                if !(1..=20).contains(&curr) {
                    return Err("bzip2 Huffman length out of range");
                }
                while r.read_bits(1)? != 0 {
                    if r.read_bits(1)? != 0 {
                        curr -= 1;
                    } else {
                        curr += 1;
                    }
                    if !(1..=20).contains(&curr) {
                        return Err("bzip2 Huffman delta length out of range");
                    }
                }
                *len_slot = curr as u8;
            }
            tables.push(BzHuffTable::from_lengths(&lengths, alpha_size)?);
        }

        // Decode RLE2 + inverse MTF into BWT last column `L`
        let mut mtf = in_use_syms;
        let mut l_col = Vec::new();
        let mut group_no = 0usize;
        let mut group_pos = 0usize;
        let mut cur_table = selectors.first().copied().unwrap_or(0) as usize;

        let mut next_sym = |rd: &mut MsbReader<'_>| -> Result<usize, &'static str> {
            if group_pos == 0 {
                if group_no >= selectors.len() {
                    return Err("bzip2 selector exhausted");
                }
                cur_table = selectors[group_no] as usize;
                group_no += 1;
                group_pos = BZ_G_SIZE;
            }
            group_pos -= 1;
            tables[cur_table].decode(rd)
        };

        let mut pending_sym = next_sym(&mut r)?;
        while pending_sym != eob_sym {
            if pending_sym == BZ_RUNA || pending_sym == BZ_RUNB {
                let mut run_len = 0usize;
                let mut weight = 1usize;
                loop {
                    if pending_sym == BZ_RUNA {
                        run_len = run_len.saturating_add(weight);
                    } else if pending_sym == BZ_RUNB {
                        run_len = run_len.saturating_add(weight.saturating_mul(2));
                    } else {
                        break;
                    }
                    if l_col.len().saturating_add(run_len) > max_block {
                        return Err("bzip2 block exceeds declared block size");
                    }
                    weight <<= 1;
                    pending_sym = next_sym(&mut r)?;
                }
                l_col.resize(l_col.len() + run_len, mtf[0]);
            } else {
                let idx = pending_sym - 1;
                if idx >= mtf.len() {
                    return Err("bzip2 MTF index out of bounds");
                }
                let ch = mtf[idx];
                mtf.copy_within(0..idx, 1);
                mtf[0] = ch;
                if l_col.len() >= max_block {
                    return Err("bzip2 block exceeds declared block size");
                }
                l_col.push(ch);
                pending_sym = next_sym(&mut r)?;
            }
        }

        let n = l_col.len();
        if n > 0 && orig_ptr >= n {
            return Err("bzip2 orig_ptr out of bounds");
        }

        // Inverse BWT via cumulative frequency table + inverted LF mapping
        let mut counts = [0u32; 256];
        for &b in &l_col {
            counts[b as usize] += 1;
        }
        let mut cftab = [0u32; 256];
        let mut sum = 0u32;
        for i in 0..256 {
            cftab[i] = sum;
            sum += counts[i];
        }
        let mut inv = vec![0u32; n];
        for (i, &b) in l_col.iter().enumerate() {
            let pos = cftab[b as usize] as usize;
            cftab[b as usize] += 1;
            inv[pos] = i as u32;
        }

        // Walk inverse BWT + optional de-randomization + RLE1 decode + block CRC
        let mut block_crc = 0xffff_ffffu32;
        let mut t_pos = orig_ptr;
        let mut rle_prev: Option<u8> = None;
        let mut rle_run = 0usize;
        let mut rand_t_pos = 0usize;
        let mut rand_to_go = if randomized {
            (BZ2_RAND_NUMS[0] as usize).saturating_sub(2)
        } else {
            0
        };

        let mut block_out_accounted = out.len();
        let cur_in = 4 + r.remaining_pos();
        let in_delta = cur_in.saturating_sub(last_accounted_in) as u64;
        last_accounted_in = cur_in;
        if in_delta > 0 {
            budget
                .record_io_and_check_ratio(in_delta, 0)
                .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
        }

        let mut i = 0usize;
        while i < n {
            t_pos = inv[t_pos] as usize;
            let mut ch = l_col[t_pos];
            if randomized {
                if rand_to_go == 0 {
                    ch ^= 1;
                    rand_t_pos = (rand_t_pos + 1) & 511;
                    rand_to_go = (BZ2_RAND_NUMS[rand_t_pos] as usize).saturating_sub(1);
                } else {
                    rand_to_go -= 1;
                }
            }

            let (value, count) = if rle_run == 4 {
                let prev = rle_prev.unwrap_or(0);
                rle_run = 0;
                rle_prev = None;
                (prev, ch as usize)
            } else {
                if Some(ch) == rle_prev {
                    rle_run += 1;
                } else {
                    rle_prev = Some(ch);
                    rle_run = 1;
                }
                (ch, 1)
            };
            if count > max_out - out.len() {
                return Err("bzip2 output exceeds item size limit");
            }
            for _ in 0..count {
                out.push(value);
                block_crc = bzip2_crc32_step(block_crc, value);
            }
            if out.len() - block_out_accounted >= 16_384 {
                let delta = (out.len() - block_out_accounted) as u64;
                block_out_accounted = out.len();
                budget
                    .record_io_and_check_ratio(0, delta)
                    .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
            }
            i += 1;
        }
        if out.len() > block_out_accounted {
            let delta = (out.len() - block_out_accounted) as u64;
            budget
                .record_io_and_check_ratio(0, delta)
                .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
        }
        if rle_run == 4 {
            return Err("truncated bzip2 RLE1 run count");
        }

        let final_block_crc = !block_crc;
        if final_block_crc != stored_block_crc {
            return Err("bzip2 block CRC mismatch");
        }
        calc_stream_crc = bzip2_combine_crc(calc_stream_crc, final_block_crc);
    }
}

/// Decompress one or more concatenated bzip2 streams (`BZh1`..`BZh9`) under an
/// explicit manifest `ResourceBudget` (N78).
pub fn bzip2_decompress_with_budget(
    src: &[u8],
    budget: &mut crate::limits::ResourceBudget,
) -> Result<Vec<u8>, &'static str> {
    let max_out = usize::try_from(budget.max_item_bytes).unwrap_or(usize::MAX);
    bzip2_decompress_to_limit(src, budget, max_out)
}

/// Decode concatenated streams with one output ceiling and a shared expansion-ratio budget.
pub fn bzip2_decompress_to_limit(
    src: &[u8],
    budget: &mut crate::limits::ResourceBudget,
    max_out: usize,
) -> Result<Vec<u8>, &'static str> {
    if src.is_empty() {
        return Err("empty input");
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < src.len() {
        let consumed = decode_single_stream(&src[pos..], &mut out, budget, max_out)?;
        pos += consumed;
        if pos < src.len() && !src[pos..].starts_with(b"BZh") {
            return Err("trailing garbage after bzip2 stream");
        }
    }
    Ok(out)
}

/// Decompress one or more concatenated bzip2 streams (`BZh1`..`BZh9`).
pub fn bzip2_decompress(src: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut budget = crate::limits::ResourceBudget::archive_default();
    bzip2_decompress_with_budget(src, &mut budget)
}

// ---------- Compression ----------

fn rle1_encode_block(src: &[u8], start: usize, max_block: usize) -> (Vec<u8>, usize, u32) {
    let mut rle = Vec::with_capacity((src.len() - start).min(max_block));
    let mut crc = 0xffff_ffffu32;
    let mut pos = start;
    let mut cur = 0u8;
    let mut run = 0usize;

    while pos < src.len() && rle.len() + 10 <= max_block {
        let b = src[pos];
        crc = bzip2_crc32_step(crc, b);
        pos += 1;

        if run == 0 {
            cur = b;
            run = 1;
        } else if b == cur {
            if run < 259 {
                run += 1;
            } else {
                // Flush full 259-byte RLE1 run (4 + 255) and start new run with `b`.
                rle.extend_from_slice(&[cur, cur, cur, cur, 255]);
                cur = b;
                run = 1;
            }
        } else {
            flush_rle1_run(&mut rle, cur, run);
            cur = b;
            run = 1;
        }
    }
    flush_rle1_run(&mut rle, cur, run);
    (rle, pos, !crc)
}

#[inline]
fn flush_rle1_run(rle: &mut Vec<u8>, ch: u8, run: usize) {
    if run == 0 {
        return;
    }
    let prefix = run.min(4);
    for _ in 0..prefix {
        rle.push(ch);
    }
    if run >= 4 {
        rle.push((run - 4) as u8);
    }
}

/// Cyclic O(n log n) suffix array returning sorted rotation indices and `orig_ptr`.
fn cyclic_bwt(block: &[u8]) -> (Vec<u8>, usize) {
    let n = block.len();
    if n == 0 {
        return (Vec::new(), 0);
    }
    if n == 1 {
        return (vec![block[0]], 0);
    }

    let mut sa = vec![0u32; n];
    let mut rank = vec![0u32; n];
    let mut tmp_sa = vec![0u32; n];
    let mut tmp_rank = vec![0u32; n];

    // Initial counting sort on 1st byte.
    let mut cnt = vec![0u32; n.max(256)];
    for &b in block {
        cnt[b as usize] += 1;
    }
    for i in 1..256 {
        cnt[i] += cnt[i - 1];
    }
    for i in (0..n).rev() {
        let b = block[i] as usize;
        cnt[b] -= 1;
        sa[cnt[b] as usize] = i as u32;
    }
    rank[sa[0] as usize] = 0;
    let mut classes = 1usize;
    for i in 1..n {
        if block[sa[i] as usize] != block[sa[i - 1] as usize] {
            classes += 1;
        }
        rank[sa[i] as usize] = (classes - 1) as u32;
    }

    let mut k = 1usize;
    while k < n && classes < n {
        let k_mod = k % n;
        for i in 0..n {
            let s = sa[i] as usize;
            let shifted = if s >= k_mod { s - k_mod } else { s + n - k_mod };
            tmp_sa[i] = shifted as u32;
        }
        cnt[..classes].fill(0);
        for i in 0..n {
            cnt[rank[tmp_sa[i] as usize] as usize] += 1;
        }
        for i in 1..classes {
            cnt[i] += cnt[i - 1];
        }
        for i in (0..n).rev() {
            let s = tmp_sa[i] as usize;
            let c = rank[s] as usize;
            cnt[c] -= 1;
            sa[cnt[c] as usize] = s as u32;
        }

        tmp_rank[sa[0] as usize] = 0;
        classes = 1;
        for i in 1..n {
            let cur = sa[i] as usize;
            let prev = sa[i - 1] as usize;
            let cur2 = (cur + k_mod) % n;
            let prev2 = (prev + k_mod) % n;
            if rank[cur] != rank[prev] || rank[cur2] != rank[prev2] {
                classes += 1;
            }
            tmp_rank[cur] = (classes - 1) as u32;
        }
        core::mem::swap(&mut rank, &mut tmp_rank);
        k <<= 1;
    }

    let mut l_col = Vec::with_capacity(n);
    let mut orig_ptr = 0usize;
    for (row, &pos) in sa.iter().enumerate() {
        let p = pos as usize;
        if p == 0 {
            orig_ptr = row;
            l_col.push(block[n - 1]);
        } else {
            l_col.push(block[p - 1]);
        }
    }
    (l_col, orig_ptr)
}

fn build_huffman_lengths(freqs: &[u32], alpha_size: usize, max_bits: u8) -> Vec<u8> {
    if alpha_size == 0 {
        return Vec::new();
    }
    if alpha_size == 1 {
        return vec![1];
    }

    // Standard libbzip2 weight-doubling Huffman tree builder bounded to `max_bits`.
    let mut heap = [0usize; BZ_MAX_ALPHA_SIZE + 2];
    let mut weight = [0i32; BZ_MAX_ALPHA_SIZE * 2];
    let mut parent = [-1i32; BZ_MAX_ALPHA_SIZE * 2];
    let mut lengths = vec![0u8; alpha_size];

    let mut min_w_floor = 0i32;
    loop {
        let mut n_nodes = alpha_size;
        let mut n_heap = 0usize;
        for i in 0..alpha_size {
            parent[i + 1] = -1;
            let f = freqs[i].max(1) as i32;
            weight[i + 1] = f << 8;
        }
        if min_w_floor > 0 {
            for i in 0..alpha_size {
                let w = weight[i + 1] >> 8;
                let adjusted = 1 + w / min_w_floor;
                weight[i + 1] = adjusted << 8;
            }
        }

        for i in 1..=alpha_size {
            n_heap += 1;
            heap[n_heap] = i;
            let mut zz = n_heap;
            let tmp = heap[zz];
            while zz > 1 && weight[tmp] < weight[heap[zz >> 1]] {
                heap[zz] = heap[zz >> 1];
                zz >>= 1;
            }
            heap[zz] = tmp;
        }

        while n_heap > 1 {
            let n1 = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            heap_down(&mut heap, &weight, n_heap);

            let n2 = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            heap_down(&mut heap, &weight, n_heap);

            n_nodes += 1;
            parent[n1] = n_nodes as i32;
            parent[n2] = n_nodes as i32;
            parent[n_nodes] = -1;
            let w1 = weight[n1];
            let w2 = weight[n2];
            let d1 = w1 & 0xff;
            let d2 = w2 & 0xff;
            let sum_hi = (w1 & !0xff) + (w2 & !0xff);
            let depth = 1 + if d1 > d2 { d1 } else { d2 };
            weight[n_nodes] = sum_hi | depth;

            n_heap += 1;
            heap[n_heap] = n_nodes;
            let mut zz = n_heap;
            let tmp = heap[zz];
            while zz > 1 && weight[tmp] < weight[heap[zz >> 1]] {
                heap[zz] = heap[zz >> 1];
                zz >>= 1;
            }
            heap[zz] = tmp;
        }

        let mut too_long = false;
        for i in 1..=alpha_size {
            let mut j = 0u8;
            let mut k = i as i32;
            while parent[k as usize] >= 0 {
                k = parent[k as usize];
                j += 1;
            }
            lengths[i - 1] = j;
            if j > max_bits {
                too_long = true;
            }
        }
        if !too_long {
            return lengths;
        }
        min_w_floor = if min_w_floor == 0 { 2 } else { min_w_floor * 2 };
    }
}

#[inline]
fn heap_down(heap: &mut [usize], weight: &[i32], n_heap: usize) {
    if n_heap == 0 {
        return;
    }
    let mut zz = 1usize;
    let tmp = heap[zz];
    loop {
        let mut yy = zz << 1;
        if yy > n_heap {
            break;
        }
        if yy < n_heap && weight[heap[yy + 1]] < weight[heap[yy]] {
            yy += 1;
        }
        if weight[tmp] < weight[heap[yy]] {
            break;
        }
        heap[zz] = heap[yy];
        zz = yy;
    }
    heap[zz] = tmp;
}

fn assign_canonical_codes(lengths: &[u8], alpha_size: usize) -> Vec<u32> {
    let mut codes = vec![0u32; alpha_size];
    let mut min_len = BZ_MAX_CODE_LEN;
    let mut max_len = 0usize;
    for &l in &lengths[..alpha_size] {
        let lu = l as usize;
        if lu < min_len {
            min_len = lu;
        }
        if lu > max_len {
            max_len = lu;
        }
    }
    let mut code = 0u32;
    for len in min_len..=max_len {
        for (sym, &l) in lengths[..alpha_size].iter().enumerate() {
            if l as usize == len {
                codes[sym] = code;
                code += 1;
            }
        }
        code <<= 1;
    }
    codes
}

fn write_block(w: &mut MsbWriter, rle_block: &[u8], block_crc: u32) {
    let (l_col, orig_ptr) = cyclic_bwt(rle_block);

    // Presence map + initial MTF list
    let mut in_use = [false; 256];
    for &b in &l_col {
        in_use[b as usize] = true;
    }
    let mut in_use_syms = Vec::new();
    for (b, &used) in in_use.iter().enumerate() {
        if used {
            in_use_syms.push(b as u8);
        }
    }
    let n_in_use = in_use_syms.len();
    let alpha_size = n_in_use + 2;
    let eob_sym = n_in_use + 1;

    // MTF + RLE2 encode
    let mut mtf = in_use_syms;
    let mut syms: Vec<u16> = Vec::with_capacity(l_col.len() / 2 + 16);
    let mut zero_run = 0usize;

    let emit_zero_run = |zr: &mut usize, out: &mut Vec<u16>| {
        if *zr == 0 {
            return;
        }
        let mut n = *zr;
        while n > 0 {
            if (n & 1) == 1 {
                out.push(BZ_RUNA as u16);
                n -= 1;
            } else {
                out.push(BZ_RUNB as u16);
                n -= 2;
            }
            n >>= 1;
        }
        *zr = 0;
    };

    for &b in &l_col {
        if mtf[0] == b {
            zero_run += 1;
        } else {
            emit_zero_run(&mut zero_run, &mut syms);
            let idx = mtf.iter().position(|&x| x == b).unwrap_or(0);
            mtf.copy_within(0..idx, 1);
            mtf[0] = b;
            syms.push((idx + 1) as u16);
        }
    }
    emit_zero_run(&mut zero_run, &mut syms);
    syms.push(eob_sym as u16);

    // Pick 2..=6 Huffman groups split by cumulative frequency buckets + iterative refinement.
    let n_groups = if syms.len() < 200 {
        2
    } else if syms.len() < 600 {
        3
    } else if syms.len() < 1200 {
        4
    } else if syms.len() < 2400 {
        5
    } else {
        6
    };

    let mut total_freqs = [0u32; BZ_MAX_ALPHA_SIZE];
    for &s in &syms {
        total_freqs[s as usize] += 1;
    }

    // Seed initial lengths from cumulative symbol frequency bands (just like libbzip2).
    let mut group_lens = vec![vec![15u8; alpha_size]; n_groups];
    let mut rem_syms = syms.len();
    let mut gs = 0usize;
    for t in (0..n_groups).rev() {
        let target = rem_syms / (t + 1);
        let mut a_freq = 0usize;
        let mut ge = gs;
        while a_freq < target && ge < alpha_size {
            a_freq += total_freqs[ge] as usize;
            ge += 1;
        }
        if ge > gs + 1 && t != 0 && t != n_groups - 1 && (n_groups - t) % 2 == 1 {
            ge -= 1;
            a_freq -= total_freqs[ge] as usize;
        }
        for sym in 0..alpha_size {
            group_lens[t][sym] = if sym >= gs && sym < ge { 1 } else { 15 };
        }
        gs = ge;
        rem_syms = rem_syms.saturating_sub(a_freq);
    }

    let n_selectors = syms.len().div_ceil(BZ_G_SIZE);
    let mut selectors = vec![0u8; n_selectors];

    // 4 passes of EM optimization between selectors and per-group Huffman tables.
    for iter in 0..4 {
        let mut rfreq = vec![[0u32; BZ_MAX_ALPHA_SIZE]; n_groups];
        for (g_idx, chunk) in syms.chunks(BZ_G_SIZE).enumerate() {
            let mut best_t = 0usize;
            let mut best_cost = u32::MAX;
            for (t, lens) in group_lens.iter().enumerate() {
                let mut cost = 0u32;
                for &s in chunk {
                    cost += lens[s as usize] as u32;
                }
                if cost < best_cost {
                    best_cost = cost;
                    best_t = t;
                }
            }
            selectors[g_idx] = best_t as u8;
            for &s in chunk {
                rfreq[best_t][s as usize] += 1;
            }
        }
        if iter < 3 || iter == 3 {
            for t in 0..n_groups {
                group_lens[t] = build_huffman_lengths(&rfreq[t], alpha_size, 17);
            }
        }
    }

    // Final selector assignment against final tables so selectors match emitted tables exactly.
    for (g_idx, chunk) in syms.chunks(BZ_G_SIZE).enumerate() {
        let mut best_t = 0usize;
        let mut best_cost = u32::MAX;
        for (t, lens) in group_lens.iter().enumerate() {
            let mut cost = 0u32;
            for &s in chunk {
                cost += lens[s as usize] as u32;
            }
            if cost < best_cost {
                best_cost = cost;
                best_t = t;
            }
        }
        selectors[g_idx] = best_t as u8;
    }

    // Emit block header + bitmap + selectors + Huffman tables + encoded symbols.
    w.write_u48(BLOCK_HEADER_MAGIC);
    w.write_u32(block_crc);
    w.write_bits(0, 1); // randomized = false
    w.write_bits(orig_ptr as u32, 24);

    let mut in_use_16 = 0u32;
    let mut row_masks = [0u32; 16];
    for (i, row_mask) in row_masks.iter_mut().enumerate() {
        let mut mask = 0u32;
        for j in 0..16 {
            if in_use[i * 16 + j] {
                mask |= 1u32 << (15 - j);
            }
        }
        if mask != 0 {
            in_use_16 |= 1u32 << (15 - i);
            *row_mask = mask;
        }
    }
    w.write_bits(in_use_16, 16);
    for (i, &row_mask) in row_masks.iter().enumerate() {
        if (in_use_16 & (1u32 << (15 - i))) != 0 {
            w.write_bits(row_mask, 16);
        }
    }

    w.write_bits(n_groups as u32, 3);
    w.write_bits(n_selectors as u32, 15);

    let mut pos_mtf = [0u8, 1, 2, 3, 4, 5];
    for &sel in &selectors {
        let j = pos_mtf.iter().position(|&x| x == sel).unwrap_or(0);
        for k in (1..=j).rev() {
            pos_mtf[k] = pos_mtf[k - 1];
        }
        pos_mtf[0] = sel;
        for _ in 0..j {
            w.write_bits(1, 1);
        }
        w.write_bits(0, 1);
    }

    let mut group_codes = Vec::with_capacity(n_groups);
    for lens in &group_lens {
        let mut curr = lens[0] as i32;
        w.write_bits(curr as u32, 5);
        for &l in lens {
            let target = l as i32;
            while curr < target {
                w.write_bits(2, 2); // 10 -> +1
                curr += 1;
            }
            while curr > target {
                w.write_bits(3, 2); // 11 -> -1
                curr -= 1;
            }
            w.write_bits(0, 1);
        }
        group_codes.push(assign_canonical_codes(lens, alpha_size));
    }

    for (g_idx, chunk) in syms.chunks(BZ_G_SIZE).enumerate() {
        let t = selectors[g_idx] as usize;
        let lens = &group_lens[t];
        let codes = &group_codes[t];
        for &s in chunk {
            let su = s as usize;
            w.write_bits(codes[su], lens[su]);
        }
    }
}

/// Compress `src` into a standard `BZh<level>` stream (`level` clamped to `1..=9`).
pub fn bzip2_compress(src: &[u8], level: u8) -> Vec<u8> {
    let lvl = level.clamp(1, 9);
    let max_block = bzip2_block_limit(lvl);
    let mut w = MsbWriter::new();
    w.out.extend_from_slice(b"BZh");
    w.out.push(b'0' + lvl);

    let mut stream_crc = 0u32;
    let mut pos = 0usize;
    while pos < src.len() {
        let (rle_block, next_pos, block_crc) = rle1_encode_block(src, pos, max_block);
        write_block(&mut w, &rle_block, block_crc);
        stream_crc = bzip2_combine_crc(stream_crc, block_crc);
        pos = next_pos;
    }

    w.write_u48(STREAM_END_MAGIC);
    w.write_u32(stream_crc);
    w.flush_zero();
    w.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bzip2_roundtrips_edge_and_multiblock_cases() {
        let empty_bz = bzip2_compress(b"", 9);
        assert_eq!(empty_bz.len(), 14);
        assert_eq!(bzip2_decompress(&empty_bz).unwrap(), b"");

        let single = bzip2_compress(b"Z", 1);
        assert_eq!(bzip2_decompress(&single).unwrap(), b"Z");

        // Long identical byte run triggering RLE1 max repeat count (255 + rollover).
        let run = vec![b'A'; 1024];
        let run_bz = bzip2_compress(&run, 1);
        assert_eq!(bzip2_decompress(&run_bz).unwrap(), run);

        // Multi-block at level 1 (100KB limit) with mixed incompressible + repetitive bytes.
        let mut big = Vec::with_capacity(140_000);
        for i in 0..140_000usize {
            big.push(((i.wrapping_mul(131) ^ (i >> 5)) & 0xff) as u8);
        }
        let big_bz = bzip2_compress(&big, 1);
        assert_eq!(bzip2_decompress(&big_bz).unwrap(), big);

        // Concatenated two-stream decode
        let mut concat = bzip2_compress(b"hello ", 6);
        concat.extend_from_slice(&bzip2_compress(b"world!", 9));
        assert_eq!(bzip2_decompress(&concat).unwrap(), b"hello world!");

        // Corrupt bit flip must fail CRC verification
        let mut bad = big_bz;
        let mid = bad.len() / 2;
        bad[mid] ^= 0x40;
        assert!(bzip2_decompress(&bad).is_err());

        // Canonical upstream libbz2 stream for b"banana" (level 1, orig_ptr = 3)
        let libbz2_banana: [u8; 39] = [
            0x42, 0x5a, 0x68, 0x31, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xef, 0xb6, 0xec, 0x01,
            0x00, 0x00, 0x01, 0x81, 0x00, 0x30, 0x01, 0x20, 0x00, 0x30, 0xcc, 0x0c, 0x7a, 0x88,
            0x5e, 0x2e, 0xe4, 0x8a, 0x70, 0xa1, 0x21, 0xdf, 0x6d, 0xd8, 0x02,
        ];
        assert_eq!(bzip2_decompress(&libbz2_banana).unwrap(), b"banana");
    }
}
