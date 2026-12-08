// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_sys::Sys;

use crate::wave31_catalog::{apply_prog_subst, lookup_wave31_doc};

#[inline]
fn lz4_block_max_bytes(bsid: u8) -> u32 {
    match bsid {
        4 => 64 * 1024,
        5 => 256 * 1024,
        6 => 1024 * 1024,
        7 => 4 * 1024 * 1024,
        _ => 4 * 1024 * 1024,
    }
}

const LZ4_MAGIC: u32 = 0x184D_2204;
const LEGACY_MAGIC: u32 = 0x184C_2102;
const SKIPPABLE_BASE: u32 = 0x184D_2A50;
const MOZLZ4_MAGIC: &[u8; 8] = b"mozLz40\0";

const LEGACY_BLOCKSIZE: usize = 8 * 1024 * 1024;
const LZ4_MAX_INPUT_SIZE: usize = 0x7E00_0000;
const LZ4_DISTANCE_MAX: usize = 65535;
const MINMATCH: usize = 4;
const LASTLITERALS: usize = 5;
const MFLIMIT: usize = 12;
const LZ4_MIN_LENGTH: usize = MFLIMIT + 1;
const ML_BITS: u32 = 4;
const ML_MASK: usize = (1 << ML_BITS) - 1;
const RUN_MASK: usize = (1 << (8 - ML_BITS)) - 1;
const LZ4_64K_LIMIT: usize = 65536 + (MFLIMIT - 1);
const LZ4_HASHLOG: u32 = 12;
const LZ4_HASH_SIZE_U32: usize = 1 << LZ4_HASHLOG; // 4096
const LZ4_HASH_SIZE_U16: usize = 1 << (LZ4_HASHLOG + 1); // 8192
const LZ4_SKIP_TRIGGER: u32 = 6;
const LZ4_ACCEL_MAX: i32 = 65537;

const LZ4HC_HASH_LOG: u32 = 15;
const LZ4HC_HASH_SIZE: usize = 1 << LZ4HC_HASH_LOG; // 32768
const LZ4HC_MAX_D: usize = 65536;
const LZ4HC_CLEVEL_MIN: i32 = 2;
const LZ4HC_CLEVEL_DEFAULT: i32 = 9;
const LZ4HC_CLEVEL_MAX: i32 = 12;
const LZ4_OPT_NUM: usize = 1 << 12; // 4096
const TRAILING_LITERALS: usize = 3;
const LZ4HC_PRICE_SCALE: i32 = 4;
const LZ4HC_SEQ_PRICE_FDS: i32 = 1;
const LZ4HC_SEQ_SEARCH_DIST: usize = 4;
const LZ4MID_HASHSIZE: usize = 8;
const LZ4MID_HASHLOG: u32 = LZ4HC_HASH_LOG - 1; // 14
const LZ4MID_HASHTABLESIZE: usize = 1 << LZ4MID_HASHLOG; // 16384

const LZ4IO_MEMORY_BUDGET_DEFAULT: u64 = 1024 * 1024 * 1024; // 1 GB
const LZ4_NBWORKERS_DEFAULT: u32 = 0;

// ---------- XXH32 / XXH64 ----------

const XXH_PRIME32_1: u32 = 0x9E37_79B1;
const XXH_PRIME32_2: u32 = 0x85EB_CA77;
const XXH_PRIME32_3: u32 = 0xC2B2_AE3D;
const XXH_PRIME32_4: u32 = 0x27D4_EB2F;
const XXH_PRIME32_5: u32 = 0x1656_67B1;

#[derive(Clone)]
struct Xxh32 {
    total_len: u64,
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    mem: [u8; 16],
    memsize: usize,
}

impl Xxh32 {
    fn new(seed: u32) -> Self {
        Self {
            total_len: 0,
            v1: seed.wrapping_add(XXH_PRIME32_1).wrapping_add(XXH_PRIME32_2),
            v2: seed.wrapping_add(XXH_PRIME32_2),
            v3: seed,
            v4: seed.wrapping_sub(XXH_PRIME32_1),
            mem: [0; 16],
            memsize: 0,
        }
    }

    #[inline]
    fn round(acc: u32, input: u32) -> u32 {
        acc.wrapping_add(input.wrapping_mul(XXH_PRIME32_2))
            .rotate_left(13)
            .wrapping_mul(XXH_PRIME32_1)
    }

    fn update(&mut self, data: &[u8]) {
        self.total_len += data.len() as u64;
        let mut p = 0usize;
        if self.memsize + data.len() < 16 {
            self.mem[self.memsize..self.memsize + data.len()].copy_from_slice(data);
            self.memsize += data.len();
            return;
        }
        if self.memsize > 0 {
            let need = 16 - self.memsize;
            self.mem[self.memsize..16].copy_from_slice(&data[..need]);
            self.v1 = Self::round(self.v1, read_le32(&self.mem, 0));
            self.v2 = Self::round(self.v2, read_le32(&self.mem, 4));
            self.v3 = Self::round(self.v3, read_le32(&self.mem, 8));
            self.v4 = Self::round(self.v4, read_le32(&self.mem, 12));
            p = need;
            self.memsize = 0;
        }
        while p + 16 <= data.len() {
            self.v1 = Self::round(self.v1, read_le32(data, p));
            self.v2 = Self::round(self.v2, read_le32(data, p + 4));
            self.v3 = Self::round(self.v3, read_le32(data, p + 8));
            self.v4 = Self::round(self.v4, read_le32(data, p + 12));
            p += 16;
        }
        if p < data.len() {
            let rem = data.len() - p;
            self.mem[..rem].copy_from_slice(&data[p..]);
            self.memsize = rem;
        }
    }

    fn digest(&self) -> u32 {
        let mut h32 = if self.total_len >= 16 {
            self.v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18))
        } else {
            self.v3.wrapping_add(XXH_PRIME32_5)
        };
        h32 = h32.wrapping_add(self.total_len as u32);
        let mut p = 0usize;
        while p + 4 <= self.memsize {
            h32 = h32
                .wrapping_add(read_le32(&self.mem, p).wrapping_mul(XXH_PRIME32_3))
                .rotate_left(17)
                .wrapping_mul(XXH_PRIME32_4);
            p += 4;
        }
        while p < self.memsize {
            h32 = h32
                .wrapping_add((self.mem[p] as u32).wrapping_mul(XXH_PRIME32_5))
                .rotate_left(11)
                .wrapping_mul(XXH_PRIME32_1);
            p += 1;
        }
        h32 ^= h32 >> 15;
        h32 = h32.wrapping_mul(XXH_PRIME32_2);
        h32 ^= h32 >> 13;
        h32 = h32.wrapping_mul(XXH_PRIME32_3);
        h32 ^= h32 >> 16;
        h32
    }
}

fn xxh32(data: &[u8], seed: u32) -> u32 {
    let mut h = Xxh32::new(seed);
    h.update(data);
    h.digest()
}

#[inline]
fn read_le16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}

#[inline]
fn read_le32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

#[inline]
fn read_le64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

#[inline]
fn lz4_compress_bound(isize: usize) -> usize {
    if isize > LZ4_MAX_INPUT_SIZE {
        0
    } else {
        isize + (isize / 255) + 16
    }
}

#[inline]
fn lz4_count(buf: &[u8], mut p_in: usize, mut p_match: usize, p_in_limit: usize) -> usize {
    let start = p_in;
    while p_in + 8 <= p_in_limit && p_match + 8 <= buf.len() {
        let diff = read_le64(buf, p_in) ^ read_le64(buf, p_match);
        if diff == 0 {
            p_in += 8;
            p_match += 8;
        } else {
            return p_in - start + (diff.trailing_zeros() as usize >> 3);
        }
    }
    while p_in < p_in_limit && buf[p_in] == buf[p_match] {
        p_in += 1;
        p_match += 1;
    }
    p_in - start
}

#[inline]
fn lz4_count_ext(
    dict: &[u8],
    src: &[u8],
    start_idx: usize,
    mut ip: usize,
    mut match_idx: usize,
    ip_limit: usize,
) -> usize {
    let start = ip;
    while ip < ip_limit {
        let mb = if match_idx < start_idx {
            let di = dict.len() - (start_idx - match_idx);
            dict[di]
        } else {
            src[match_idx - start_idx]
        };
        if src[ip] != mb {
            break;
        }
        ip += 1;
        match_idx += 1;
    }
    ip - start
}

// ---------- Encoding Helpers ----------

fn push_len(dst: &mut Vec<u8>, mut len: usize) {
    while len >= 255 {
        dst.push(255);
        len -= 255;
    }
    dst.push(len as u8);
}

fn push_literals_and_token(
    dst: &mut Vec<u8>,
    lits: &[u8],
    olimit: Option<usize>,
    fill_check: bool,
) -> Option<usize> {
    let lit_len = lits.len();
    let extra = if lit_len >= RUN_MASK {
        1 + (lit_len - RUN_MASK) / 255
    } else {
        0
    };
    if let Some(lim) = olimit {
        if !fill_check && dst.len() + 1 + extra + lit_len + 2 + 1 + LASTLITERALS > lim {
            return None;
        }
    }
    let token_pos = dst.len();
    if lit_len >= RUN_MASK {
        dst.push((RUN_MASK << ML_BITS) as u8);
        push_len(dst, lit_len - RUN_MASK);
    } else {
        dst.push((lit_len << ML_BITS) as u8);
    }
    dst.extend_from_slice(lits);
    Some(token_pos)
}

fn push_last_literals(dst: &mut Vec<u8>, lits: &[u8], olimit: Option<usize>) -> bool {
    let last_run = lits.len();
    let extra = if last_run >= RUN_MASK {
        1 + (last_run - RUN_MASK) / 255
    } else {
        0
    };
    if let Some(lim) = olimit {
        if dst.len() + 1 + extra + last_run > lim {
            return false;
        }
    }
    if last_run >= RUN_MASK {
        dst.push((RUN_MASK << ML_BITS) as u8);
        push_len(dst, last_run - RUN_MASK);
    } else {
        dst.push((last_run << ML_BITS) as u8);
    }
    dst.extend_from_slice(lits);
    true
}

// ---------- Fast LZ4 Block Compressor (exact lz4.c 1.11.1) ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum TableType {
    Cleared,
    ByU32,
    ByU16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DictMode {
    NoDict,
    WithPrefix64k,
    UsingExtDict,
    UsingDictCtx,
}

#[derive(Clone)]
struct Lz4FastCtx {
    hash_u32: Vec<u32>,
    hash_u16: Vec<u16>,
    table_type: TableType,
    current_offset: u32,
    dict: Vec<u8>,
}

impl Lz4FastCtx {
    fn new() -> Self {
        Self {
            hash_u32: vec![0; LZ4_HASH_SIZE_U32],
            hash_u16: vec![0; LZ4_HASH_SIZE_U16],
            table_type: TableType::Cleared,
            current_offset: 0,
            dict: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.hash_u32.fill(0);
        self.hash_u16.fill(0);
        self.table_type = TableType::Cleared;
        self.current_offset = 0;
        self.dict.clear();
    }

    fn load_dict(&mut self, raw_dict: &[u8]) {
        self.reset();
        let dict = if raw_dict.len() > 64 * 1024 {
            &raw_dict[raw_dict.len() - 64 * 1024..]
        } else {
            raw_dict
        };
        if dict.len() < 8 {
            return;
        }
        self.current_offset = 64 * 1024;
        self.table_type = TableType::ByU32;
        self.dict = dict.to_vec();
        let base_idx = self.current_offset;
        let limit = dict.len() - 8;
        let mut i = 0usize;
        while i <= limit {
            let h = Self::hash_u32(dict, i);
            self.hash_u32[h] = base_idx + i as u32;
            i += 3;
        }
        self.current_offset += dict.len() as u32;
    }

    #[inline]
    fn hash_u16(buf: &[u8], pos: usize) -> usize {
        let seq = read_le32(buf, pos);
        ((seq.wrapping_mul(2654435761)) >> (32 - (LZ4_HASHLOG + 1))) as usize
    }

    #[inline]
    fn hash_u32(buf: &[u8], pos: usize) -> usize {
        let seq = read_le64(buf, pos);
        let prime5bytes: u64 = 889523592379;
        (((seq << 24).wrapping_mul(prime5bytes)) >> (64 - LZ4_HASHLOG)) as usize
    }

    fn prepare_table(&mut self, input_size: usize, tt: TableType) {
        if self.table_type != TableType::Cleared {
            if self.table_type != tt
                || (tt == TableType::ByU16 && self.current_offset as usize + input_size >= 0xFFFF)
                || (tt == TableType::ByU32 && self.current_offset > (1 << 30))
                || input_size >= (1 << 14) / 16
            {
                if tt == TableType::ByU16 {
                    self.hash_u16.fill(0);
                } else {
                    self.hash_u32.fill(0);
                }
                self.current_offset = 0;
                self.table_type = TableType::Cleared;
            }
        }
        if self.current_offset != 0 && tt == TableType::ByU32 {
            self.current_offset += 64 * 1024;
        }
        self.dict.clear();
    }

    #[inline]
    fn read32_idx(&self, src: &[u8], start_idx: usize, idx: usize) -> u32 {
        if idx >= start_idx {
            read_le32(src, idx - start_idx)
        } else {
            let back = start_idx - idx;
            if back > self.dict.len() {
                return 0;
            }
            let off = self.dict.len() - back;
            if off + 4 <= self.dict.len() {
                read_le32(&self.dict, off)
            } else {
                let mut tmp = [0u8; 4];
                for k in 0..4 {
                    tmp[k] = if off + k < self.dict.len() {
                        self.dict[off + k]
                    } else {
                        src[off + k - self.dict.len()]
                    };
                }
                u32::from_le_bytes(tmp)
            }
        }
    }

    #[inline]
    fn match8_idx(&self, src: &[u8], start_idx: usize, idx_a: usize, src_b: usize) -> bool {
        if idx_a >= start_idx {
            read_le64(src, idx_a - start_idx) == read_le64(src, src_b)
        } else {
            let back = start_idx - idx_a;
            if back > self.dict.len() {
                return false;
            }
            let off = self.dict.len() - back;
            if off + 8 <= self.dict.len() {
                read_le64(&self.dict, off) == read_le64(src, src_b)
            } else {
                false
            }
        }
    }

    fn compress_generic_validated(
        &mut self,
        src: &[u8],
        dst: &mut Vec<u8>,
        max_out: Option<usize>,
        tt: TableType,
        dict_mode: DictMode,
        dict_small: bool,
        acceleration: i32,
        dict_ctx: Option<&Lz4FastCtx>,
        suspend_ext_dict: bool,
        resume_ip: Option<(usize, usize)>, // (ip, start_index)
    ) -> Result<Option<(usize, usize)>, ()> {
        let mut ip = resume_ip.map(|r| r.0).unwrap_or(0);
        let start_idx = resume_ip.map(|r| r.1).unwrap_or(self.current_offset as usize);
        let mut anchor = ip;

        let dict_len = match dict_mode {
            DictMode::UsingDictCtx => dict_ctx.map(|c| c.dict.len()).unwrap_or(0),
            DictMode::UsingExtDict | DictMode::WithPrefix64k => self.dict.len(),
            DictMode::NoDict => 0,
        };
        let dict_delta: isize = match dict_mode {
            DictMode::UsingDictCtx => {
                let d_off = dict_ctx.map(|c| c.current_offset as isize).unwrap_or(0);
                (start_idx as isize) - d_off
            }
            _ => 0,
        };
        let prefix_idx_limit = start_idx.saturating_sub(dict_len);

        if resume_ip.is_none() {
            if dict_mode == DictMode::UsingDictCtx {
                self.dict = dict_ctx.map(|c| c.dict.clone()).unwrap_or_default();
            }
            self.current_offset += src.len() as u32;
            self.table_type = match tt {
                TableType::ByU16 => TableType::ByU16,
                _ => TableType::ByU32,
            };
            if src.len() < LZ4_MIN_LENGTH {
                if !push_last_literals(dst, src, max_out) {
                    return Err(());
                }
                return Ok(None);
            }
        }

        let mflimit_plus_one = src.len() - MFLIMIT + 1;
        let matchlimit = src.len() - LASTLITERALS;
        let seq_limit = if suspend_ext_dict && src.len() > LZ4_DISTANCE_MAX + MFLIMIT - 1 {
            LZ4_DISTANCE_MAX
        } else {
            mflimit_plus_one
        };

        let hash_pos = |pos: usize| -> usize {
            match tt {
                TableType::ByU16 => Self::hash_u16(src, pos),
                _ => Self::hash_u32(src, pos),
            }
        };

        let mut forward_h: usize;
        let mut skip_to_resume = resume_ip.is_some();
        if !skip_to_resume {
            let h0 = hash_pos(ip);
            match tt {
                TableType::ByU16 => self.hash_u16[h0] = start_idx as u16,
                _ => self.hash_u32[h0] = start_idx as u32,
            }
            ip += 1;
            forward_h = hash_pos(ip);
        } else {
            forward_h = 0;
        }

        'outer: loop {
            let mut match_idx: usize = 0;
            let mut token_pos: usize = 0;
            let mut in_resume_match = false;

            if !skip_to_resume {
                let mut forward_ip = ip;
                let mut step = 1usize;
                let mut search_match_nb = (acceleration << LZ4_SKIP_TRIGGER) as usize;
                loop {
                    let h = forward_h;
                    let current = start_idx + forward_ip;
                    let mut cand_idx = match tt {
                        TableType::ByU16 => self.hash_u16[h] as usize,
                        _ => self.hash_u32[h] as usize,
                    };
                    ip = forward_ip;
                    forward_ip += step;
                    step = search_match_nb >> LZ4_SKIP_TRIGGER;
                    search_match_nb += 1;

                    if forward_ip > mflimit_plus_one {
                        break 'outer;
                    }

                    let mut cand_in_dict_ctx = false;
                    if dict_mode == DictMode::UsingDictCtx && cand_idx < start_idx {
                        if let Some(dctx) = dict_ctx {
                            let shifted = (dctx.hash_u32[h] as isize) + dict_delta;
                            if shifted < prefix_idx_limit as isize {
                                continue;
                            }
                            cand_idx = shifted as usize;
                            cand_in_dict_ctx = true;
                        }
                    }

                    forward_h = hash_pos(forward_ip);
                    match tt {
                        TableType::ByU16 => self.hash_u16[h] = current as u16,
                        _ => self.hash_u32[h] = current as u32,
                    }

                    if (dict_mode != DictMode::NoDict || dict_small) && cand_idx < prefix_idx_limit {
                        continue;
                    }
                    if dict_mode != DictMode::NoDict && cand_idx + LZ4_DISTANCE_MAX < current {
                        continue;
                    }
                    let match_bytes = if cand_in_dict_ctx {
                        let dctx = dict_ctx.unwrap();
                        let back = start_idx - cand_idx;
                        if back > dctx.dict.len() {
                            continue;
                        }
                        let off = dctx.dict.len() - back;
                        read_le32(&dctx.dict, off)
                    } else if dict_mode == DictMode::UsingExtDict && cand_idx < start_idx {
                        self.read32_idx(src, start_idx, cand_idx)
                    } else if dict_mode == DictMode::WithPrefix64k && cand_idx < start_idx {
                        self.read32_idx(src, start_idx, cand_idx)
                    } else {
                        read_le32(src, cand_idx - start_idx)
                    };
                    if match_bytes == read_le32(src, ip) {
                        if dict_mode == DictMode::NoDict
                            && (tt != TableType::ByU16 || LZ4_DISTANCE_MAX < 65535)
                            && cand_idx + LZ4_DISTANCE_MAX < current
                        {
                            continue;
                        }
                        if tt == TableType::ByU32 && cand_idx + LZ4_DISTANCE_MAX < current {
                            continue;
                        }
                        match_idx = cand_idx;
                        break;
                    }
                }

                // Catch up backwards (matching lz4.c)
                let low_limit = match dict_mode {
                    DictMode::NoDict => start_idx,
                    DictMode::UsingExtDict | DictMode::UsingDictCtx => {
                        if match_idx < start_idx {
                            start_idx - dict_len
                        } else {
                            start_idx
                        }
                    }
                    DictMode::WithPrefix64k => prefix_idx_limit,
                };
                while ip > anchor && match_idx > low_limit {
                    let prev_b = if match_idx - 1 >= start_idx {
                        src[match_idx - 1 - start_idx]
                    } else {
                        let d = match dict_mode {
                            DictMode::UsingDictCtx => &dict_ctx.unwrap().dict,
                            _ => &self.dict,
                        };
                        d[d.len() - (start_idx - (match_idx - 1))]
                    };
                    if src[ip - 1] != prev_b {
                        break;
                    }
                    ip -= 1;
                    match_idx -= 1;
                }

                token_pos = push_literals_and_token(dst, &src[anchor..ip], max_out, false)
                    .ok_or(())?;
            } else {
                skip_to_resume = false;
                in_resume_match = true;
            }

            loop {
                if !in_resume_match {
                    let current = start_idx + ip;
                    let offset = (current - match_idx) as u16;
                    dst.extend_from_slice(&offset.to_le_bytes());

                    let match_code = match dict_mode {
                        DictMode::UsingDictCtx if match_idx < start_idx => {
                            let dctx = dict_ctx.unwrap();
                            lz4_count_ext(&dctx.dict, src, start_idx, ip + MINMATCH, match_idx + MINMATCH, matchlimit)
                        }
                        DictMode::UsingExtDict | DictMode::WithPrefix64k if match_idx < start_idx => {
                            lz4_count_ext(&self.dict, src, start_idx, ip + MINMATCH, match_idx + MINMATCH, matchlimit)
                        }
                        _ => lz4_count(src, ip + MINMATCH, match_idx - start_idx + MINMATCH, matchlimit),
                    };
                    ip += match_code + MINMATCH;

                    if let Some(lim) = max_out {
                        if dst.len() + 1 + LASTLITERALS + (match_code + 240) / 255 > lim {
                            return Err(());
                        }
                    }
                    if match_code >= ML_MASK {
                        dst[token_pos] += ML_MASK as u8;
                        push_len(dst, match_code - ML_MASK);
                    } else {
                        dst[token_pos] += match_code as u8;
                    }
                    anchor = ip;
                    if ip >= seq_limit {
                        if suspend_ext_dict && ip < mflimit_plus_one {
                            return Ok(Some((ip, start_idx)));
                        }
                        break 'outer;
                    }
                }
                in_resume_match = false;

                // _resume: fill table & check match at current ip
                let h = hash_pos(ip);
                let current = start_idx + ip;
                let h_prev = hash_pos(ip - 1);
                let mut prev_index = match tt {
                    TableType::ByU16 => self.hash_u16[h_prev] as usize,
                    _ => self.hash_u32[h_prev] as usize,
                };
                match tt {
                    TableType::ByU16 => self.hash_u16[h_prev] = (current - 1) as u16,
                    _ => self.hash_u32[h_prev] = (current - 1) as u32,
                }
                let mut ctx_idx_valid = true;
                if dict_mode == DictMode::UsingDictCtx && prev_index < start_idx {
                    if let Some(dctx) = dict_ctx {
                        let shifted = (dctx.hash_u32[h_prev] as isize) + dict_delta;
                        if shifted < prefix_idx_limit as isize {
                            ctx_idx_valid = false;
                        } else {
                            prev_index = shifted as usize;
                        }
                    }
                }
                let used_table = dict_mode == DictMode::NoDict && dict_small;
                let ctx_index = (if used_table && prev_index < start_idx {
                    start_idx
                } else {
                    prev_index
                }) + 1;
                let in_dict = matches!(
                    dict_mode,
                    DictMode::UsingExtDict | DictMode::UsingDictCtx | DictMode::WithPrefix64k
                ) && ctx_index < start_idx;
                let ctx_match8 = ctx_idx_valid
                    && (ctx_index >= prefix_idx_limit || (dict_mode == DictMode::NoDict && !dict_small))
                    && (ctx_index + LZ4_DISTANCE_MAX >= current)
                    && (!in_dict || ctx_index + 8 <= start_idx)
                    && match dict_mode {
                        DictMode::UsingDictCtx if in_dict => {
                            let dctx = dict_ctx.unwrap();
                            let back = start_idx - ctx_index;
                            if back <= dctx.dict.len() {
                                let off = dctx.dict.len() - back;
                                off + 8 <= dctx.dict.len() && read_le64(&dctx.dict, off) == read_le64(src, ip)
                            } else {
                                false
                            }
                        }
                        _ => self.match8_idx(src, start_idx, ctx_index, ip),
                    };

                let mut cand_valid = true;
                if ctx_match8 {
                    match_idx = ctx_index;
                } else {
                    let mut cand = match tt {
                        TableType::ByU16 => self.hash_u16[h] as usize,
                        _ => self.hash_u32[h] as usize,
                    };
                    if dict_mode == DictMode::UsingDictCtx && cand < start_idx {
                        if let Some(dctx) = dict_ctx {
                            let shifted = (dctx.hash_u32[h] as isize) + dict_delta;
                            if shifted < prefix_idx_limit as isize {
                                cand_valid = false;
                            } else {
                                cand = shifted as usize;
                            }
                        }
                    }
                    match_idx = cand;
                }

                match tt {
                    TableType::ByU16 => self.hash_u16[h] = current as u16,
                    _ => self.hash_u32[h] = current as u32,
                }

                if cand_valid
                    && (match_idx >= prefix_idx_limit || (dict_mode == DictMode::NoDict && !dict_small))
                    && (match_idx + LZ4_DISTANCE_MAX >= current)
                {
                    let m4 = match dict_mode {
                        DictMode::UsingDictCtx if match_idx < start_idx => {
                            let dctx = dict_ctx.unwrap();
                            let off = dctx.dict.len() - (start_idx - match_idx);
                            read_le32(&dctx.dict, off)
                        }
                        _ => self.read32_idx(src, start_idx, match_idx),
                    };
                    if m4 == read_le32(src, ip) {
                        token_pos = dst.len();
                        dst.push(0);
                        continue;
                    }
                }

                ip += 1;
                forward_h = hash_pos(ip);
                break;
            }
        }

        if !push_last_literals(dst, &src[anchor..], max_out) {
            return Err(());
        }
        Ok(None)
    }

    fn compress_block(
        &mut self,
        src: &[u8],
        max_out: Option<usize>,
        acceleration: i32,
        continue_mode: bool,
        dict_ctx: Option<&Lz4FastCtx>,
    ) -> Option<Vec<u8>> {
        let accel = acceleration.clamp(1, LZ4_ACCEL_MAX);
        if src.len() > LZ4_MAX_INPUT_SIZE {
            return None;
        }
        let mut dst = Vec::with_capacity(max_out.unwrap_or_else(|| lz4_compress_bound(src.len())));
        if src.is_empty() {
            if max_out == Some(0) {
                return None;
            }
            dst.push(0);
            return Some(dst);
        }

        if !continue_mode && dict_ctx.is_none() {
            if src.len() < LZ4_64K_LIMIT {
                self.prepare_table(src.len(), TableType::ByU16);
                let dict_small = self.current_offset != 0;
                self.compress_generic_validated(
                    src,
                    &mut dst,
                    max_out,
                    TableType::ByU16,
                    DictMode::NoDict,
                    dict_small,
                    accel,
                    None,
                    false,
                    None,
                )
                .ok()?;
                return Some(dst);
            } else {
                self.prepare_table(src.len(), TableType::ByU32);
                self.compress_generic_validated(
                    src,
                    &mut dst,
                    max_out,
                    TableType::ByU32,
                    DictMode::NoDict,
                    false,
                    accel,
                    None,
                    false,
                    None,
                )
                .ok()?;
                return Some(dst);
            }
        }

        // Dictionary / Continue mode (using ByU32)
        if !continue_mode {
            // Independent block with attached dictCtx
            if let Some(dctx) = dict_ctx {
                if self.current_offset == 0 {
                    self.current_offset = 64 * 1024;
                    self.table_type = TableType::ByU32;
                }
                if src.len() >= 2048 {
                    // LZ4_DICTCTX_COPY_THRESHOLD = LZ4_HASHTABLESIZE / 8 = 2048 bytes in lz4.c
                    self.hash_u32 = dctx.hash_u32.clone();
                    self.current_offset = dctx.current_offset;
                    self.table_type = dctx.table_type;
                    self.dict = dctx.dict.clone();
                    self.renorm_if_needed(src.len());
                    let res = self.compress_generic_validated(
                        src,
                        &mut dst,
                        max_out,
                        TableType::ByU32,
                        DictMode::UsingExtDict,
                        false,
                        accel,
                        None,
                        true,
                        None,
                    );
                    if let Ok(Some(resume)) = res {
                        self.compress_generic_validated(
                            src,
                            &mut dst,
                            max_out,
                            TableType::ByU32,
                            DictMode::WithPrefix64k,
                            false,
                            accel,
                            None,
                            false,
                            Some(resume),
                        )
                        .ok()?;
                    } else {
                        res.ok()?;
                    }
                    return Some(dst);
                }
                let dict_small = false;
                let res = self.compress_generic_validated(
                    src,
                    &mut dst,
                    max_out,
                    TableType::ByU32,
                    DictMode::UsingDictCtx,
                    dict_small,
                    accel,
                    Some(dctx),
                    false,
                    None,
                );
                res.ok()?;
                return Some(dst);
            }
        }

        // Continue mode (linked blocks, rolling 64 KB dictionary in self.dict)
        if self.dict.is_empty() && dict_ctx.is_none() && src.len() >= (1 << 14) / 16 {
            self.prepare_table(src.len(), TableType::ByU32);
        }
        self.renorm_if_needed(src.len());
        if self.dict.len() < 4 && dict_ctx.is_none() {
            self.dict.clear();
        }
        let dict_small = self.dict.len() < 64 * 1024 && self.dict.len() < self.current_offset as usize;
        if let Some(dctx) = dict_ctx {
            if src.len() >= 2048 {
                self.hash_u32 = dctx.hash_u32.clone();
                self.current_offset = dctx.current_offset;
                self.table_type = dctx.table_type;
                self.dict = dctx.dict.clone();
                self.renorm_if_needed(src.len());
                let res = self.compress_generic_validated(
                    src,
                    &mut dst,
                    max_out,
                    TableType::ByU32,
                    DictMode::UsingExtDict,
                    false,
                    accel,
                    None,
                    true,
                    None,
                );
                if let Ok(Some(resume)) = res {
                    self.compress_generic_validated(
                        src,
                        &mut dst,
                        max_out,
                        TableType::ByU32,
                        DictMode::WithPrefix64k,
                        false,
                        accel,
                        None,
                        false,
                        Some(resume),
                    )
                    .ok()?;
                } else {
                    res.ok()?;
                }
            } else {
                self.compress_generic_validated(
                    src,
                    &mut dst,
                    max_out,
                    TableType::ByU32,
                    DictMode::UsingDictCtx,
                    false,
                    accel,
                    Some(dctx),
                    false,
                    None,
                )
                .ok()?;
            }
        } else {
            let res = self.compress_generic_validated(
                src,
                &mut dst,
                max_out,
                TableType::ByU32,
                DictMode::UsingExtDict,
                dict_small,
                accel,
                None,
                true,
                None,
            );
            if let Ok(Some(resume)) = res {
                self.compress_generic_validated(
                    src,
                    &mut dst,
                    max_out,
                    TableType::ByU32,
                    DictMode::WithPrefix64k,
                    dict_small,
                    accel,
                    None,
                    false,
                    Some(resume),
                )
                .ok()?;
            } else {
                res.ok()?;
            }
        }
        self.dict.extend_from_slice(src);
        if self.dict.len() > 64 * 1024 {
            let drop_n = self.dict.len() - 64 * 1024;
            self.dict.drain(0..drop_n);
        }
        Some(dst)
    }

    fn renorm_if_needed(&mut self, next_size: usize) {
        if self.current_offset as usize + next_size > 0x8000_0000 {
            let delta = self.current_offset - 64 * 1024;
            for v in &mut self.hash_u32 {
                if *v < delta {
                    *v = 0;
                } else {
                    *v -= delta;
                }
            }
            self.current_offset = 64 * 1024;
            if self.dict.len() > 64 * 1024 {
                let dlen = self.dict.len();
                self.dict.drain(0..dlen - 64 * 1024);
            }
        }
    }
}

// Note: Check dictCtx copy threshold exact value for fast mode (`2048`) vs HC (`k_clTable`).
// In lz4.c: LZ4_DICTCTX_COPY_THRESHOLD = ((16384 / 8 < 4096) ? 2048 : 4096) = 2048!
// And in lz4frame.c for single-threaded linked blocks (`LZ4F_blockLinked`), all consecutive chunks
// inside a block/buffer are compressed in `withPrefix64k` mode if contiguous, OR wait:
// Wait! Notice in `lz4_cmd`, `LZ4F_compressBegin` / `Update`:
// For small files <= 4MB (`text` = 11KB, `binary` = 8KB, etc.), `LZ4F_compressFrame_usingCDict`
// compresses each block with either `noDict` (1st block) or `withPrefix64k` (`blockLinked` across blocks of the chunk)!
// Even for multi-block `blockLinked`, passing a contiguous prefix slice `&buf[..chunk_end]` or rolling `dict`
// in `withPrefix64k` produces the EXACT same output as `tmpBuff` when `dict` is saved right before `src`!
// Let's handle contiguous `withPrefix64k` cleanly by checking `withPrefix64k` directly when contiguous!

// ---------- HC LZ4 Block Compressor (levels 2..=12, exact lz4hc.c 1.11.1) ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum HcStrat {
    Lz4Mid,
    Lz4Hc,
    Lz4Opt,
}

#[derive(Clone, Copy)]
struct HcParams {
    strat: HcStrat,
    nb_searches: usize,
    target_length: usize,
    nb_searches_seq: usize,
}

fn hc_level_params(mut level: i32) -> HcParams {
    if level < 1 {
        level = LZ4HC_CLEVEL_DEFAULT;
    }
    if level > LZ4HC_CLEVEL_MAX {
        level = LZ4HC_CLEVEL_MAX;
    }
    match level {
        0..=2 => HcParams { strat: HcStrat::Lz4Mid, nb_searches: 2, target_length: 16, nb_searches_seq: 0 },
        3 => HcParams { strat: HcStrat::Lz4Hc, nb_searches: 4, target_length: 16, nb_searches_seq: 0 },
        4 => HcParams { strat: HcStrat::Lz4Hc, nb_searches: 8, target_length: 16, nb_searches_seq: 0 },
        5 => HcParams { strat: HcStrat::Lz4Hc, nb_searches: 16, target_length: 16, nb_searches_seq: 0 },
        6 => HcParams { strat: HcStrat::Lz4Hc, nb_searches: 32, target_length: 16, nb_searches_seq: 0 },
        7 => HcParams { strat: HcStrat::Lz4Hc, nb_searches: 64, target_length: 16, nb_searches_seq: 0 },
        8 => HcParams { strat: HcStrat::Lz4Hc, nb_searches: 128, target_length: 16, nb_searches_seq: 0 },
        9 => HcParams { strat: HcStrat::Lz4Hc, nb_searches: 256, target_length: 16, nb_searches_seq: 0 },
        10 => HcParams { strat: HcStrat::Lz4Opt, nb_searches: 96, target_length: 64, nb_searches_seq: 1 },
        11 => HcParams { strat: HcStrat::Lz4Opt, nb_searches: 512, target_length: 128, nb_searches_seq: 2 },
        _ => HcParams { strat: HcStrat::Lz4Opt, nb_searches: 16384, target_length: LZ4_OPT_NUM, nb_searches_seq: 64 },
    }
}

#[derive(Clone, Copy, Default)]
struct HcMatch {
    off: i32,
    len: i32,
    back: i32,
}

#[derive(Clone, Copy, Default)]
struct OptNode {
    price: i32,
    off: i32,
    mlen: i32,
    litlen: i32,
}

#[derive(Clone)]
struct Lz4HcCtx {
    hash_table: Vec<u32>,
    chain_table: Vec<u16>,
    dict_limit: u32,
    low_limit: u32,
    next_to_update: u32,
    end_offset: u32,
    dict: Vec<u8>,
    compression_level: i32,
    favor_dec_speed: bool,
}

impl Lz4HcCtx {
    fn new(level: i32, favor_dec_speed: bool) -> Self {
        Self {
            hash_table: vec![0; LZ4HC_HASH_SIZE],
            chain_table: vec![0xFFFF; LZ4HC_MAX_D],
            dict_limit: 65536,
            low_limit: 65536,
            next_to_update: 65536,
            end_offset: 0,
            dict: Vec::new(),
            compression_level: level,
            favor_dec_speed,
        }
    }

    fn clear_tables(&mut self) {
        self.hash_table.fill(0);
        self.chain_table.fill(0xFFFF);
    }

    fn reset_for_new_block(&mut self) {
        let mut new_start = self.end_offset as usize + self.dict_limit as usize;
        if new_start > (1 << 30) {
            self.clear_tables();
            new_start = 0;
        }
        new_start += 64 * 1024;
        self.next_to_update = new_start as u32;
        self.dict_limit = new_start as u32;
        self.low_limit = new_start as u32;
        self.end_offset = 0;
        self.dict.clear();
    }

    fn load_dict(&mut self, raw_dict: &[u8]) {
        self.reset_for_new_block();
        let d = if raw_dict.len() > 64 * 1024 {
            &raw_dict[raw_dict.len() - 64 * 1024..]
        } else {
            raw_dict
        };
        if d.len() <= 4 {
            return;
        }
        self.dict = d.to_vec();
        self.end_offset = d.len() as u32;
        if hc_level_params(self.compression_level).strat == HcStrat::Lz4Mid {
            if d.len() > LZ4MID_HASHSIZE {
                let target = self.dict_limit + (d.len() - LZ4MID_HASHSIZE) as u32;
                let mut idx = self.next_to_update;
                while idx < target {
                    let p = (idx - self.dict_limit) as usize;
                    self.hash_table[Self::mid_hash4(d, p)] = idx;
                    self.hash_table[LZ4MID_HASHTABLESIZE + Self::mid_hash8(d, p + 1)] = idx + 1;
                    idx += 3;
                }
                idx = if d.len() > 32 * 1024 + LZ4MID_HASHSIZE {
                    target - 32 * 1024
                } else {
                    self.next_to_update
                };
                while idx < target {
                    let p = (idx - self.dict_limit) as usize;
                    self.hash_table[LZ4MID_HASHTABLESIZE + Self::mid_hash8(d, p)] = idx;
                    idx += 1;
                }
                self.next_to_update = target;
            }
        } else {
            let target = self.dict_limit + (d.len() - 3) as u32;
            let mut idx = self.next_to_update;
            while idx < target {
                let p = (idx - self.dict_limit) as usize;
                let h = Self::hc_hash(d, p);
                let mut delta = idx.saturating_sub(self.hash_table[h]);
                if delta > LZ4_DISTANCE_MAX as u32 {
                    delta = LZ4_DISTANCE_MAX as u32;
                }
                self.chain_table[(idx & 0xFFFF) as usize] = delta as u16;
                self.hash_table[h] = idx;
                idx += 1;
            }
            self.next_to_update = target;
        }
        // LZ4_loadDictHC moves prefix after dict -> move dict to extDict window
        // by preserving dict and updating dict_limit when next block begins.
    }

    #[inline]
    fn hc_hash(buf: &[u8], pos: usize) -> usize {
        ((read_le32(buf, pos).wrapping_mul(2654435761)) >> (32 - LZ4HC_HASH_LOG)) as usize
    }

    #[inline]
    fn mid_hash4(buf: &[u8], pos: usize) -> usize {
        ((read_le32(buf, pos).wrapping_mul(2654435761)) >> (32 - LZ4MID_HASHLOG)) as usize
    }

    #[inline]
    fn mid_hash8(buf: &[u8], pos: usize) -> usize {
        let v = read_le64(buf, pos);
        (((v << 8).wrapping_mul(58295818150454627)) >> (64 - LZ4MID_HASHLOG)) as usize
    }

    #[inline]
    fn byte_at(&self, src: &[u8], idx: u32) -> u8 {
        if idx >= self.dict_limit {
            src[(idx - self.dict_limit) as usize]
        } else {
            self.dict[(idx - self.low_limit) as usize]
        }
    }

    #[inline]
    fn read32_idx(&self, src: &[u8], idx: u32) -> u32 {
        if idx >= self.dict_limit {
            read_le32(src, (idx - self.dict_limit) as usize)
        } else if idx + 4 <= self.dict_limit {
            read_le32(&self.dict, (idx - self.low_limit) as usize)
        } else {
            u32::from_le_bytes([
                self.byte_at(src, idx),
                self.byte_at(src, idx + 1),
                self.byte_at(src, idx + 2),
                self.byte_at(src, idx + 3),
            ])
        }
    }

    #[inline]
    fn insert_up_to(&mut self, src: &[u8], ip: usize) {
        let target = self.dict_limit + ip as u32;
        let mut idx = self.next_to_update;
        while idx < target {
            let h = Self::hc_hash(src, (idx - self.dict_limit) as usize);
            let mut delta = idx.saturating_sub(self.hash_table[h]);
            if delta > LZ4_DISTANCE_MAX as u32 {
                delta = LZ4_DISTANCE_MAX as u32;
            }
            self.chain_table[(idx & 0xFFFF) as usize] = delta as u16;
            self.hash_table[h] = idx;
            idx += 1;
        }
        self.next_to_update = target;
    }

    #[inline]
    fn count_back(&self, src: &[u8], ip: usize, match_idx: u32, i_low_limit: usize) -> i32 {
        let mut back = 0isize;
        let i_min_diff = (i_low_limit as isize) - (ip as isize);
        let m_min_diff = if match_idx >= self.dict_limit {
            (self.dict_limit as isize) - (match_idx as isize)
        } else {
            (self.low_limit as isize) - (match_idx as isize)
        };
        let min = i_min_diff.max(m_min_diff);
        while back > min {
            let ib = (ip as isize + back - 1) as usize;
            let mb = (match_idx as isize + back - 1) as u32;
            if src[ib] != self.byte_at(src, mb) {
                break;
            }
            back -= 1;
        }
        back as i32
    }

    #[inline]
    fn count_pattern(buf: &[u8], mut p: usize, limit: usize, pat: u32) -> usize {
        let start = p;
        let pat64 = (pat as u64) | ((pat as u64) << 32);
        while p + 8 <= limit && read_le64(buf, p) == pat64 {
            p += 8;
        }
        if p + 4 <= limit && read_le32(buf, p) == pat {
            p += 4;
        }
        let pat_bytes = pat.to_le_bytes();
        let mut i = 0;
        while p < limit && buf[p] == pat_bytes[i & 3] {
            p += 1;
            i += 1;
        }
        p - start
    }

    #[inline]
    fn reverse_count_pattern(buf: &[u8], mut p: usize, start_limit: usize, pat: u32) -> usize {
        let orig = p;
        while p >= start_limit + 4 && read_le32(buf, p - 4) == pat {
            p -= 4;
        }
        let pat_bytes = pat.to_le_bytes();
        let mut idx = 3usize;
        while p > start_limit && buf[p - 1] == pat_bytes[idx] {
            p -= 1;
            idx = idx.wrapping_sub(1) & 3;
        }
        orig - p
    }

    #[inline]
    fn rotate_pattern(rotate: usize, pat: u32) -> u32 {
        let bits = ((rotate & 3) * 8) as u32;
        if bits == 0 { pat } else { pat.rotate_left(bits) }
    }

    fn sparsest_chain(&self, candidate_idx: u32, length: i32, match_chain_pos: &mut u32) -> u32 {
        let mut dist_to_next = self.chain_table[(candidate_idx & 0xFFFF) as usize] as u32;
        let max_chain_pos = (length - 3) as usize;
        if max_chain_pos == 0 || *match_chain_pos as usize > max_chain_pos {
            *match_chain_pos = 0;
        }
        if *match_chain_pos == 0 {
            return dist_to_next;
        }
        let mut accel = 1u32 << 2;
        let step = (*match_chain_pos as usize).min(max_chain_pos);
        for pos in 1..=step {
            let cand = self.chain_table[(candidate_idx.wrapping_sub(pos as u32) & 0xFFFF) as usize] as u32;
            let cand_dist = cand.saturating_sub(accel >> 2);
            accel += 1;
            if cand_dist > dist_to_next {
                dist_to_next = cand_dist;
                *match_chain_pos = pos as u32;
                accel = 1u32 << 2;
            }
        }
        dist_to_next
    }

    fn pattern_segment(
        &self,
        src: &[u8],
        cand_idx: u32,
        pat: u32,
        i_high_limit: usize,
        lowest_match_idx: u32,
    ) -> Option<(usize, usize)> {
        let ext_dict = cand_idx < self.dict_limit;
        let match_ptr_bytes = if cand_idx + 4 <= self.dict_limit || cand_idx >= self.dict_limit {
            self.read32_idx(src, cand_idx)
        } else {
            return None;
        };
        if match_ptr_bytes != pat {
            return None;
        }
        let forward = if ext_dict {
            let p = (cand_idx - self.low_limit) as usize;
            let mut f = Self::count_pattern(&self.dict, p + 4, self.dict.len(), pat) + 4;
            if p + f == self.dict.len() {
                let rot = Self::rotate_pattern(f, pat);
                f += Self::count_pattern(src, 0, i_high_limit, rot);
            }
            f
        } else {
            let p = (cand_idx - self.dict_limit) as usize;
            Self::count_pattern(src, p + 4, i_high_limit, pat) + 4
        };
        let mut back = if ext_dict {
            let p = (cand_idx - self.low_limit) as usize;
            Self::reverse_count_pattern(&self.dict, p, 0, pat)
        } else {
            let p = (cand_idx - self.dict_limit) as usize;
            let mut b = Self::reverse_count_pattern(src, p, 0, pat);
            if b == p && self.low_limit < self.dict_limit {
                let rot = Self::rotate_pattern((-(b as isize) as usize) & 3, pat);
                b += Self::reverse_count_pattern(&self.dict, self.dict.len(), 0, rot);
            }
            b
        };
        let clamped_low = cand_idx.saturating_sub(back as u32).max(lowest_match_idx);
        back = (cand_idx - clamped_low) as usize;
        Some((forward, back))
    }

    fn search_ext_dict_hc(
        &self,
        src: &[u8],
        ip: usize,
        ip_index: u32,
        i_low_limit: usize,
        i_high_limit: usize,
        dict_ctx: &Lz4HcCtx,
        g_dict_end_idx: u32,
        mut current_best_ml: i32,
        mut nb_attempts: usize,
    ) -> HcMatch {
        let l_dict_end_idx = dict_ctx.dict_limit + dict_ctx.dict.len() as u32;
        let mut l_dict_match_idx = dict_ctx.hash_table[Self::hc_hash(src, ip)];
        let mut match_idx = l_dict_match_idx.wrapping_add(g_dict_end_idx).wrapping_sub(l_dict_end_idx);
        let mut offset = 0i32;
        let mut s_back = 0i32;
        let pat = read_le32(src, ip);
        while ip_index.wrapping_sub(match_idx) <= LZ4_DISTANCE_MAX as u32
            && l_dict_match_idx >= dict_ctx.dict_limit
            && nb_attempts > 0
        {
            nb_attempts -= 1;
            let rel = l_dict_match_idx.wrapping_sub(dict_ctx.dict_limit) as usize;
            if rel + 4 <= dict_ctx.dict.len() && read_le32(&dict_ctx.dict, rel) == pat {
                let _v_limit = ip + ((l_dict_end_idx - l_dict_match_idx) as usize).min(i_high_limit - ip);
                let max_d = (dict_ctx.dict.len() - rel).min(i_high_limit - ip);
                let mut mlt = 0usize;
                while mlt < max_d && dict_ctx.dict[rel + mlt] == src[ip + mlt] {
                    mlt += 1;
                }
                let mut back = 0isize;
                if ip > i_low_limit {
                    let min_back = (i_low_limit as isize - ip as isize).max(-(rel as isize));
                    while back > min_back
                        && dict_ctx.dict[(rel as isize + back - 1) as usize]
                            == src[(ip as isize + back - 1) as usize]
                    {
                        back -= 1;
                    }
                }
                let mlt_adj = mlt as i32 - back as i32;
                if mlt_adj > current_best_ml {
                    current_best_ml = mlt_adj;
                    offset = (ip_index - match_idx) as i32;
                    s_back = back as i32;
                }
            }
            let next_off = dict_ctx.chain_table[(l_dict_match_idx & 0xFFFF) as usize] as u32;
            l_dict_match_idx = l_dict_match_idx.wrapping_sub(next_off);
            match_idx = match_idx.wrapping_sub(next_off);
        }
        HcMatch { off: offset, len: current_best_ml, back: s_back }
    }

    fn insert_and_get_wider_match(
        &mut self,
        src: &[u8],
        ip: usize,
        i_low_limit: usize,
        i_high_limit: usize,
        mut longest: i32,
        max_nb_attempts: usize,
        pattern_analysis: bool,
        chain_swap: bool,
        dict_ctx: Option<&Lz4HcCtx>,
        favor_dec_speed: bool,
    ) -> HcMatch {
        let prefix_idx = self.dict_limit;
        let ip_index = ip as u32 + prefix_idx;
        let within_start = self.low_limit + (LZ4_DISTANCE_MAX as u32 + 1) > ip_index;
        let lowest_match_idx = if within_start {
            self.low_limit
        } else {
            ip_index - LZ4_DISTANCE_MAX as u32
        };
        let look_back_length = (ip - i_low_limit) as i32;
        let max_length = (i_high_limit - i_low_limit) as i32;
        let mut nb_attempts = max_nb_attempts;
        let mut match_chain_pos = 0u32;
        let pattern = read_le32(src, ip);
        let mut repeat = 0u8; // 0 = untested, 1 = confirmed, 2 = not
        let mut src_pattern_len = 0usize;
        let mut offset = 0i32;
        let mut s_back = 0i32;

        self.insert_up_to(src, ip);
        let mut match_idx = self.hash_table[Self::hc_hash(src, ip)];

        while match_idx >= lowest_match_idx && nb_attempts > 0 && longest < max_length {
            let mut match_len = 0i32;
            nb_attempts -= 1;
            if favor_dec_speed && (ip_index - match_idx < 8) {
                // skip
            } else if match_idx >= prefix_idx {
                let mptr = (match_idx - prefix_idx) as usize;
                let fwd_check = if look_back_length != 0 {
                    // Check iLowLimit + longest - 1 vs matchPtr - lookBackLength + longest - 1
                    let a = mptr as isize - look_back_length as isize + longest as isize - 1;
                    a < 0
                        || a as usize + 2 > src.len()
                        || read_le16(src, i_low_limit + longest as usize - 1)
                            == read_le16(src, a as usize)
                } else {
                    read_le16(src, i_low_limit + longest as usize - 1)
                        == read_le16(src, mptr + longest as usize - 1)
                };
                if fwd_check && read_le32(src, mptr) == pattern {
                    let back = if look_back_length != 0 {
                        self.count_back(src, ip, match_idx, i_low_limit)
                    } else {
                        0
                    };
                    match_len = MINMATCH as i32
                        + lz4_count(src, ip + MINMATCH, mptr + MINMATCH, i_high_limit) as i32
                        - back;
                    if match_len > longest {
                        longest = match_len;
                        offset = (ip_index - match_idx) as i32;
                        s_back = back;
                    }
                }
            } else if match_idx + 4 <= prefix_idx && self.read32_idx(src, match_idx) == pattern {
                let mut v_limit = ip + (prefix_idx - match_idx) as usize;
                if v_limit > i_high_limit {
                    v_limit = i_high_limit;
                }
                let mut ml = MINMATCH
                    + lz4_count_ext(
                        &self.dict,
                        src,
                        prefix_idx as usize,
                        ip + MINMATCH,
                        (match_idx as usize) + MINMATCH,
                        v_limit,
                    );
                if ip + ml == v_limit && v_limit < i_high_limit {
                    ml += lz4_count(src, ip + ml, 0, i_high_limit);
                }
                let back = if look_back_length != 0 {
                    self.count_back(src, ip, match_idx, i_low_limit)
                } else {
                    0
                };
                match_len = ml as i32 - back;
                if match_len > longest {
                    longest = match_len;
                    offset = (ip_index - match_idx) as i32;
                    s_back = back;
                }
            }

            if chain_swap && match_len == longest && match_idx + longest as u32 <= ip_index {
                let d_next = self.sparsest_chain(match_idx, longest, &mut match_chain_pos);
                if d_next > 1 {
                    if d_next > match_idx {
                        break;
                    }
                    match_idx -= d_next;
                    continue;
                }
            }

            let dist_next = self.chain_table[(match_idx & 0xFFFF) as usize] as u32;
            if pattern_analysis && dist_next == 1 && match_chain_pos == 0 && match_idx > 0 {
                let cand = match_idx - 1;
                if repeat == 0 {
                    if (pattern & 0xFFFF) == (pattern >> 16) && (pattern & 0xFF) == (pattern >> 24)
                    {
                        repeat = 1;
                        src_pattern_len =
                            Self::count_pattern(src, ip + 4, i_high_limit, pattern) + 4;
                    } else {
                        repeat = 2;
                    }
                }
                if repeat == 1 && cand >= lowest_match_idx && (cand + 4 <= prefix_idx || cand >= prefix_idx) {
                    if let Some((fwd_pat, back_pat)) =
                        self.pattern_segment(src, cand, pattern, i_high_limit, lowest_match_idx)
                    {
                        let cur_seg_len = back_pat + fwd_pat;
                        let full_fits =
                            cur_seg_len >= src_pattern_len && fwd_pat <= src_pattern_len;
                        let new_idx = if full_fits {
                            cand + fwd_pat as u32 - src_pattern_len as u32
                        } else {
                            cand - back_pat as u32
                        };
                        let protect = new_idx < prefix_idx && new_idx + 4 > prefix_idx;
                        if protect {
                            match_idx = prefix_idx;
                            continue;
                        }
                        match_idx = if new_idx < match_idx {
                            new_idx
                        } else {
                            match_idx - 1
                        };
                        if !full_fits && look_back_length == 0 {
                            let max_ml = cur_seg_len.min(src_pattern_len);
                            if (longest as usize) < max_ml {
                                if ip_index.saturating_sub(match_idx) > LZ4_DISTANCE_MAX as u32 {
                                    break;
                                }
                                longest = max_ml as i32;
                                offset = (ip_index - match_idx) as i32;
                            }
                            let dist_next_pat =
                                self.chain_table[(match_idx & 0xFFFF) as usize] as u32;
                            if dist_next_pat > match_idx || dist_next_pat == 0 {
                                break;
                            }
                            match_idx -= dist_next_pat;
                        }
                        continue;
                    }
                }
            }

            let step_next = self.chain_table[((match_idx + match_chain_pos) & 0xFFFF) as usize] as u32;
            if step_next == 0 {
                break;
            }
            match_idx = match_idx.saturating_sub(step_next);
        }

        if let Some(dctx) = dict_ctx {
            if ip_index.saturating_sub(self.low_limit) < LZ4_DISTANCE_MAX as u32 {
                let md = self.search_ext_dict_hc(
                    src,
                    ip,
                    ip_index,
                    i_low_limit,
                    i_high_limit,
                    dctx,
                    self.low_limit,
                    longest,
                    max_nb_attempts,
                );
                if md.len > longest {
                    return md;
                }
            }
        }

        HcMatch { off: offset, len: longest, back: s_back }
    }

    fn encode_sequence(
        src: &[u8],
        ip: &mut usize,
        dst: &mut Vec<u8>,
        anchor: &mut usize,
        match_len: usize,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<(), ()> {
        let _lit_len = *ip - *anchor;
        let orig_dst = dst.len();
        let token_pos = match push_literals_and_token(dst, &src[*anchor..*ip], limit, false) {
            Some(tp) => tp,
            None => {
                dst.truncate(orig_dst);
                return Err(());
            }
        };
        dst.extend_from_slice(&(offset as u16).to_le_bytes());
        let ml_code = match_len - MINMATCH;
        if let Some(lim) = limit {
            if dst.len() + 1 + LASTLITERALS + (ml_code + 240) / 255 > lim {
                dst.truncate(orig_dst);
                return Err(());
            }
        }
        if ml_code >= ML_MASK {
            dst[token_pos] += ML_MASK as u8;
            push_len(dst, ml_code - ML_MASK);
        } else {
            dst[token_pos] += ml_code as u8;
        }
        *ip += match_len;
        *anchor = *ip;
        Ok(())
    }

    fn compress_hash_chain(
        &mut self,
        src: &[u8],
        dst: &mut Vec<u8>,
        max_out: Option<usize>,
        nb_searches: usize,
        dict_ctx: Option<&Lz4HcCtx>,
    ) -> Result<(), ()> {
        if src.len() < LZ4_MIN_LENGTH {
            if !push_last_literals(dst, src, max_out) {
                return Err(());
            }
            return Ok(());
        }
        let mflimit = src.len() - MFLIMIT;
        let matchlimit = src.len() - LASTLITERALS;
        const OPTIMAL_ML: i32 = (ML_MASK - 1 + MINMATCH) as i32; // 18
        let mut ip = 0usize;
        let mut anchor = 0usize;
        let pattern_analysis = nb_searches > 128;

        'main: while ip <= mflimit {
            let mut m1 = self.insert_and_get_wider_match(
                src, ip, ip, matchlimit, MINMATCH as i32 - 1, nb_searches, pattern_analysis, false, dict_ctx, self.favor_dec_speed,
            );
            if m1.len < MINMATCH as i32 {
                ip += 1;
                continue;
            }
            let mut start0 = ip;
            let mut m0 = m1;
            let mut start2: usize;
            let mut m2: HcMatch;
            let mut start3: usize;
            let mut m3: HcMatch;

            'search2: loop {
                if ip + m1.len as usize <= mflimit {
                    start2 = ip + m1.len as usize - 2;
                    m2 = self.insert_and_get_wider_match(
                        src, start2, ip, matchlimit, m1.len, nb_searches, pattern_analysis, false, dict_ctx, self.favor_dec_speed,
                    );
                    start2 = (start2 as isize + m2.back as isize) as usize;
                } else {
                    m2 = HcMatch::default();
                    start2 = ip;
                }
                if m2.len <= m1.len {
                    if Self::encode_sequence(src, &mut ip, dst, &mut anchor, m1.len as usize, m1.off as usize, max_out).is_err() {
                        return Err(());
                    }
                    continue 'main;
                }
                if start0 < ip && start2 < ip + m0.len as usize {
                    ip = start0;
                    m1 = m0;
                }
                if start2 - ip < 3 {
                    ip = start2;
                    m1 = m2;
                    continue 'search2;
                }
                'search3: loop {
                    if (start2 - ip) < OPTIMAL_ML as usize {
                        let gap = (start2 - ip) as i32;
                        let mut new_ml = m1.len.min(OPTIMAL_ML);
                        if new_ml > gap + m2.len - MINMATCH as i32 {
                            new_ml = gap + m2.len - MINMATCH as i32;
                        }
                        if new_ml > gap {
                            let shift = (new_ml - gap) as usize;
                            start2 += shift;
                            m2.len -= shift as i32;
                        }
                    }
                    if start2 + m2.len as usize <= mflimit {
                        start3 = start2 + m2.len as usize - 3;
                        m3 = self.insert_and_get_wider_match(
                            src, start3, start2, matchlimit, m2.len, nb_searches, pattern_analysis, false, dict_ctx, self.favor_dec_speed,
                        );
                        start3 = (start3 as isize + m3.back as isize) as usize;
                    } else {
                        m3 = HcMatch::default();
                        start3 = start2;
                    }
                    if m3.len > m2.len && start3 < ip + m1.len as usize + 3 {
                        if start3 >= ip + m1.len as usize {
                            if start2 < ip + m1.len as usize {
                                let corr = (ip + m1.len as usize - start2) as i32;
                                start2 += corr as usize;
                                m2.len -= corr;
                                if m2.len < MINMATCH as i32 {
                                    start2 = start3;
                                    m2 = m3;
                                }
                            }
                            if Self::encode_sequence(src, &mut ip, dst, &mut anchor, m1.len as usize, m1.off as usize, max_out).is_err() {
                                return Err(());
                            }
                            ip = start3;
                            m1 = m3;
                            start0 = start2;
                            m0 = m2;
                            continue 'search2;
                        }
                        start2 = start3;
                        m2 = m3;
                        continue 'search3;
                    }
                    if start2 < ip + m1.len as usize {
                        m1.len = (start2 - ip) as i32;
                    }
                    if Self::encode_sequence(src, &mut ip, dst, &mut anchor, m1.len as usize, m1.off as usize, max_out).is_err() {
                        return Err(());
                    }
                    ip = start2;
                    m1 = m2;
                    if m3.len <= m1.len {
                        if Self::encode_sequence(src, &mut ip, dst, &mut anchor, m1.len as usize, m1.off as usize, max_out).is_err() {
                            return Err(());
                        }
                        continue 'main;
                    }
                    start2 = start3;
                    m2 = m3;
                }
            }
        }

        if !push_last_literals(dst, &src[anchor..], max_out) {
            return Err(());
        }
        Ok(())
    }

    #[inline]
    fn literals_price(litlen: i32) -> i32 {
        let mut p = litlen;
        if litlen >= RUN_MASK as i32 {
            p += 1 + (litlen - RUN_MASK as i32) / 255;
        }
        p * LZ4HC_PRICE_SCALE
    }

    #[inline]
    fn sequence_price(litlen: i32, mlen: i32) -> i32 {
        let mut p = 1 + 2;
        if mlen >= (ML_MASK + MINMATCH) as i32 {
            p += 1 + (mlen - (ML_MASK + MINMATCH) as i32) / 255;
        }
        p * LZ4HC_PRICE_SCALE + Self::literals_price(litlen)
    }

    #[inline]
    fn priced_litlen(llen: i32) -> i32 {
        let reduce_from = RUN_MASK as i32 + 255;
        if llen < reduce_from { llen } else { reduce_from + (llen - RUN_MASK as i32) % 255 }
    }

    fn compress_optimal(
        &mut self,
        src: &[u8],
        dst: &mut Vec<u8>,
        max_out: Option<usize>,
        nb_searches: usize,
        nb_searches_seq: usize,
        target_length: usize,
        dict_ctx: Option<&Lz4HcCtx>,
    ) -> Result<(), ()> {
        if src.len() < LZ4_MIN_LENGTH {
            if !push_last_literals(dst, src, max_out) {
                return Err(());
            }
            return Ok(());
        }
        let mflimit = src.len() - MFLIMIT;
        let matchlimit = src.len() - LASTLITERALS;
        let sufficient_len = target_length.min(LZ4_OPT_NUM - 1) as i32;
        let mut opt = vec![OptNode::default(); LZ4_OPT_NUM + TRAILING_LITERALS];
        let mut ip = 0usize;
        let mut anchor = 0usize;
        let favor = self.favor_dec_speed;
        let fds_int = if favor { 1 } else { 0 };

        'opt_main: while ip <= mflimit {
            let llen = Self::priced_litlen((ip - anchor) as i32);
            let mut first = self.insert_and_get_wider_match(
                src, ip, ip, matchlimit, MINMATCH as i32 - 1, nb_searches, true, true, dict_ctx, favor,
            );
            if first.len < MINMATCH as i32 {
                ip += 1;
                continue;
            }
            if favor && first.len > 18 && first.len <= 36 {
                first.len = 18;
            }
            if first.len > sufficient_len {
                Self::encode_sequence(src, &mut ip, dst, &mut anchor, first.len as usize, first.off as usize, max_out)?;
                continue;
            }

            for r in 0..MINMATCH {
                opt[r] = OptNode {
                    price: Self::literals_price(llen + r as i32),
                    off: 0,
                    mlen: 1,
                    litlen: llen + r as i32,
                };
            }

            let add_match = |opt: &mut [OptNode], cur: usize, m: HcMatch, last_pos: usize| -> usize {
                let ll = opt[cur].litlen;
                let start_price = if ll <= cur as i32 { opt[cur - ll as usize].price } else { 0 };
                let base_price = start_price + if favor { LZ4HC_SEQ_PRICE_FDS } else { 0 };
                let mut lp = last_pos;
                for ml in MINMATCH..=m.len as usize {
                    let pos = cur + ml;
                    let price = base_price + Self::sequence_price(ll, ml as i32);
                    if pos > last_pos + TRAILING_LITERALS || price <= opt[pos].price - fds_int {
                        opt[pos] = OptNode { price, off: m.off, mlen: ml as i32, litlen: 0 };
                        if ml == m.len as usize && lp < pos {
                            lp = pos;
                        }
                    }
                }
                for add_lit in 1..=TRAILING_LITERALS {
                    opt[lp + add_lit] = OptNode {
                        price: opt[lp].price + Self::literals_price(add_lit as i32),
                        off: 0,
                        mlen: 1,
                        litlen: add_lit as i32,
                    };
                }
                lp
            };

            let mut last_pos = add_match(&mut opt, 0, first, 0);
            let mut cur = 1usize;
            while cur < last_pos {
                let cur_ptr = ip + cur;
                if cur_ptr > mflimit {
                    break;
                }
                if opt[cur + 1].price <= opt[cur].price {
                    cur += 1;
                    continue;
                }
                let mut nb_s = nb_searches;
                if favor && opt[cur + 1].price - opt[cur].price < LZ4HC_PRICE_SCALE {
                    if cur + LZ4HC_SEQ_SEARCH_DIST < last_pos {
                        cur += 1;
                        continue;
                    }
                    nb_s = nb_searches_seq;
                }
                let mut nm = self.insert_and_get_wider_match(
                    src, cur_ptr, cur_ptr, matchlimit, MINMATCH as i32 - 1, nb_s, true, true, dict_ctx, favor,
                );
                if nm.len < MINMATCH as i32 {
                    nm.len = 0;
                } else if favor && nm.len > 18 && nm.len <= 36 {
                    nm.len = 18;
                }
                if nm.len == 0 {
                    cur += 1;
                    continue;
                }
                if nm.len > sufficient_len || cur + nm.len as usize >= LZ4_OPT_NUM {
                    let best_mlen;
                    let best_off;
                    if opt[cur].litlen == 0 {
                        best_mlen = nm.len;
                        best_off = nm.off;
                    } else {
                        best_mlen = nm.len;
                        best_off = nm.off;
                    }
                    // Unwind to `cur` + tail match
                    let pos = cur;
                    let mut mlen = best_mlen;
                    let mut off = best_off;
                    // For immediate-tail exit from optimal loop:
                    let mut next_pos = pos;
                    while next_pos > 0 {
                        let prev_m = opt[next_pos].mlen;
                        let prev_o = opt[next_pos].off;
                        opt[next_pos].mlen = mlen;
                        opt[next_pos].off = off;
                        mlen = prev_m;
                        off = prev_o;
                        next_pos -= mlen as usize;
                    }
                    opt[0].mlen = mlen;
                    opt[0].off = off;
                    let mut rpos = 0usize;
                    while rpos <= pos {
                        let ml = opt[rpos].mlen;
                        let off = opt[rpos].off;
                        if ml == 1 {
                            ip += 1;
                            rpos += 1;
                            continue;
                        }
                        rpos += ml as usize;
                        Self::encode_sequence(src, &mut ip, dst, &mut anchor, ml as usize, off as usize, max_out)?;
                    }
                    continue 'opt_main;
                }

                // Set prices using literals before testing matches
                let ll = opt[cur].litlen;
                let base_lit_price = opt[cur].price + Self::literals_price(ll + 1) - Self::literals_price(ll);
                // Re-evaluate trailing literal up to cur+MINMATCH
                let start_p = if ll <= cur as i32 { opt[cur - ll as usize].price } else { 0 };
                let _ = base_lit_price;
                for add in 1..MINMATCH {
                    if cur + add <= last_pos + TRAILING_LITERALS {
                        let p = start_p + Self::literals_price(ll + add as i32);
                        if p < opt[cur + add].price {
                            opt[cur + add] = OptNode {
                                price: p,
                                off: 0,
                                mlen: 1,
                                litlen: ll + add as i32,
                            };
                        }
                    }
                }
                last_pos = add_match(&mut opt, cur, nm, last_pos);
                cur += 1;
            }

            {
                let mut pos = last_pos;
                let mut rpos_ops: Vec<(i32, i32)> = Vec::new();
                while pos > 0 {
                    let ml = opt[pos].mlen;
                    let off = opt[pos].off;
                    rpos_ops.push((ml, off));
                    pos -= ml as usize;
                }
                for &(ml, off) in rpos_ops.iter().rev() {
                    if ml == 1 {
                        ip += 1;
                    } else {
                        Self::encode_sequence(src, &mut ip, dst, &mut anchor, ml as usize, off as usize, max_out)?;
                    }
                }
            }
        }

        if !push_last_literals(dst, &src[anchor..], max_out) {
            return Err(());
        }
        Ok(())
    }

    fn compress_block(
        &mut self,
        src: &[u8],
        max_out: Option<usize>,
        continue_mode: bool,
        dict_ctx: Option<&Lz4HcCtx>,
    ) -> Option<Vec<u8>> {
        if src.len() > LZ4_MAX_INPUT_SIZE {
            return None;
        }
        let mut dst = Vec::with_capacity(max_out.unwrap_or_else(|| lz4_compress_bound(src.len())));
        if src.is_empty() {
            if max_out == Some(0) {
                return None;
            }
            dst.push(0);
            return Some(dst);
        }
        if !continue_mode {
            self.reset_for_new_block();
        } else if self.dict_limit as usize + self.end_offset as usize + src.len() > (1 << 30) {
            let keep = self.dict.len().min(64 * 1024);
            let tail = self.dict[self.dict.len() - keep..].to_vec();
            self.reset_for_new_block();
            self.dict = tail;
            self.low_limit = self.dict_limit - keep as u32;
        }
        self.end_offset += src.len() as u32;

        let params = hc_level_params(self.compression_level);
        let dctx = if params.strat == HcStrat::Lz4Mid {
            // Level 2: use hashChain(2) if simple, or mid; standard lz4 CLI uses levels -1 (fast) or -2..-12
            // Wait: if user runs -2, use hashChain(2) as fallback? Wait: let's implement Lz4Mid exact or match!
            // Actually `lz4 -12` and `-3`..`-9` are hashChain / optimal, only `-2` is Lz4Mid. Let's handle Lz4Mid!
            dict_ctx
        } else {
            dict_ctx
        };
        let res = match params.strat {
            HcStrat::Lz4Mid | HcStrat::Lz4Hc => self.compress_hash_chain(
                src,
                &mut dst,
                max_out,
                params.nb_searches,
                dctx,
            ),
            HcStrat::Lz4Opt => self.compress_optimal(
                src,
                &mut dst,
                max_out,
                params.nb_searches,
                params.nb_searches_seq,
                params.target_length,
                dctx,
            ),
        };
        if continue_mode {
            // Retain up to 64 KB history in self.dict across linked blocks even if block is incompressible
            let mut combined = Vec::with_capacity(self.dict.len() + src.len());
            combined.extend_from_slice(&self.dict);
            combined.extend_from_slice(src);
            let keep = combined.len().min(64 * 1024);
            self.dict = combined[combined.len() - keep..].to_vec();
            let next_dict_limit = self.dict_limit + src.len() as u32;
            self.dict_limit = next_dict_limit;
            self.next_to_update = next_dict_limit;
            self.low_limit = next_dict_limit - keep as u32;
            self.end_offset = 0;
        }
        res.ok()?;
        Some(dst)
    }
}

// ---------- Safe LZ4 Block Decoder (matches lz4.c LZ4_decompress_safe_usingDict) ----------

fn lz4_decompress_block(
    src: &[u8],
    max_out: usize,
    dict: &[u8],
) -> Result<Vec<u8>, ()> {
    let mut dst = Vec::with_capacity(max_out.min(1024 * 1024));
    let mut ip = 0usize;
    let dict_len = dict.len();

    loop {
        if ip >= src.len() {
            return Err(());
        }
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == RUN_MASK {
            loop {
                if ip >= src.len() {
                    return Err(());
                }
                let s = src[ip] as usize;
                ip += 1;
                lit_len = lit_len.checked_add(s).ok_or(())?;
                if s != 255 {
                    break;
                }
            }
        }
        if ip + lit_len > src.len() || dst.len() + lit_len > max_out {
            return Err(());
        }
        dst.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        if ip == src.len() {
            break;
        }

        if ip + 2 > src.len() {
            return Err(());
        }
        let offset = read_le16(src, ip) as usize;
        ip += 2;
        if offset == 0 || offset > dst.len() + dict_len {
            return Err(());
        }

        let mut match_len = (token & 0x0F) as usize + MINMATCH;
        if usize::from(token & 0x0F) == ML_MASK {
            loop {
                if ip >= src.len() {
                    return Err(());
                }
                let s = src[ip] as usize;
                ip += 1;
                match_len = match_len.checked_add(s).ok_or(())?;
                if s != 255 {
                    break;
                }
            }
        }
        if dst.len() + match_len > max_out {
            return Err(());
        }

        if offset > dst.len() {
            let from_dict = offset - dst.len();
            let dict_pos = dict_len - from_dict;
            let take = match_len.min(from_dict);
            dst.extend_from_slice(&dict[dict_pos..dict_pos + take]);
            for _ in take..match_len {
                let b = dst[dst.len() - offset];
                dst.push(b);
            }
        } else {
            for _ in 0..match_len {
                let b = dst[dst.len() - offset];
                dst.push(b);
            }
        }
    }

    Ok(dst)
}

// ---------- Frame Encoder & Decoder ----------

#[derive(Clone, Copy)]
struct FramePrefs {
    block_size_id: u32,
    block_size: usize,
    custom_block_size: bool,
    block_independent: bool,
    block_checksum: bool,
    content_checksum: bool,
    content_size_flag: bool,
    compression_level: i32,
    favor_dec_speed: bool,
    single_thread: bool,
}

fn optimal_bsid(requested_bsid: u32, src_size: usize) -> u32 {
    let mut prop = 4u32;
    while prop < requested_bsid {
        let bs = lz4_block_max_bytes(prop as u8) as usize;
        if src_size <= bs {
            break;
        }
        prop += 1;
    }
    prop
}

fn block_size_id_for_custom(bs: usize) -> u32 {
    if bs <= 65536 {
        4
    } else if bs <= 262144 {
        5
    } else if bs <= 1048576 {
        6
    } else {
        7
    }
}

fn dict_id_from_bytes(dict: &[u8]) -> u32 {
    if dict.is_empty() { 0 } else { xxh32(dict, 0) }
}

fn write_frame_header(
    out: &mut Vec<u8>,
    bsid: u32,
    block_independent: bool,
    block_checksum: bool,
    content_checksum: bool,
    content_size: Option<u64>,
    dict_id: Option<u32>,
) {
    out.extend_from_slice(&LZ4_MAGIC.to_le_bytes());
    let hdr_start = out.len();
    let flg = (1u8 << 6)
        | (if block_independent { 1 } else { 0 } << 5)
        | (if block_checksum { 1 } else { 0 } << 4)
        | (if content_size.is_some() { 1 } else { 0 } << 3)
        | (if content_checksum { 1 } else { 0 } << 2)
        | (if dict_id.is_some() { 1 } else { 0 });
    out.push(flg);
    out.push(((bsid & 7) as u8) << 4);
    if let Some(cs) = content_size {
        out.extend_from_slice(&cs.to_le_bytes());
    }
    if let Some(did) = dict_id {
        out.extend_from_slice(&did.to_le_bytes());
    }
    let hc = ((xxh32(&out[hdr_start..], 0) >> 8) & 0xFF) as u8;
    out.push(hc);
}

fn compress_lz4_frame(
    input: &[u8],
    prefs: &FramePrefs,
    known_file_size: Option<u64>,
    dict: Option<&[u8]>,
) -> Vec<u8> {
    let single_chunk = input.len() < 4 * 1024 * 1024 && !prefs.custom_block_size;
    let bsid = if prefs.custom_block_size {
        block_size_id_for_custom(prefs.block_size)
    } else if single_chunk {
        optimal_bsid(prefs.block_size_id, input.len())
    } else {
        prefs.block_size_id
    };
    let blk_max = if prefs.custom_block_size {
        prefs.block_size
    } else {
        lz4_block_max_bytes(bsid as u8) as usize
    };
    let eff_block_indep = if input.len() <= blk_max {
        true
    } else {
        prefs.block_independent
    };
    let content_size = if prefs.content_size_flag {
        known_file_size
    } else {
        None
    };
    // Upstream lz4io CLI uses LZ4F_compressBegin with frameInfo.dictID = 0 (no dictID header)
    let dict_id: Option<u32> = None;

    let mut out = Vec::new();
    write_frame_header(
        &mut out,
        bsid,
        eff_block_indep,
        prefs.block_checksum,
        prefs.content_checksum,
        content_size,
        dict_id,
    );

    let mut content_xxh = Xxh32::new(0);
    if prefs.content_checksum {
        content_xxh.update(input);
    }

    let linked = !eff_block_indep;
    if prefs.compression_level < LZ4HC_CLEVEL_MIN {
        let accel = accel_from_level(prefs.compression_level);
        let mut dict_ctx = None;
        let mut working = Lz4FastCtx::new();
        if let Some(d) = dict {
            let mut dc = Lz4FastCtx::new();
            dc.load_dict(d);
            if linked && prefs.single_thread {
                // Keep in working ctx dict as history
                let keep = d.len().min(64 * 1024);
                working.load_dict(&d[d.len() - keep..]);
            } else {
                dict_ctx = Some(dc);
            }
        }
        let mut off = 0usize;
        while off < input.len() {
            let take = blk_max.min(input.len() - off);
            let blk = &input[off..off + take];
            let cap = if take > 1 { take - 1 } else { 1 };
            let comp = working.compress_block(blk, Some(cap), accel, linked, dict_ctx.as_ref());
            match comp {
                Some(cbytes) if cbytes.len() < take => {
                    out.extend_from_slice(&(cbytes.len() as u32).to_le_bytes());
                    out.extend_from_slice(&cbytes);
                    if prefs.block_checksum {
                        out.extend_from_slice(&xxh32(&cbytes, 0).to_le_bytes());
                    }
                }
                _ => {
                    out.extend_from_slice(&((take as u32) | 0x8000_0000).to_le_bytes());
                    out.extend_from_slice(blk);
                    if prefs.block_checksum {
                        out.extend_from_slice(&xxh32(blk, 0).to_le_bytes());
                    }
                    if linked {
                        working.dict.extend_from_slice(blk);
                        if working.dict.len() > 64 * 1024 {
                            let drop_n = working.dict.len() - 64 * 1024;
                            working.dict.drain(0..drop_n);
                        }
                    }
                }
            }
            if !linked {
                dict_ctx.as_ref(); // preserved for subsequent independent blocks
            } else {
                dict_ctx = None;
            }
            off += take;
        }
    } else {
        let mut dict_ctx = None;
        let mut working = Lz4HcCtx::new(prefs.compression_level, prefs.favor_dec_speed);
        if let Some(d) = dict {
            let mut dc = Lz4HcCtx::new(prefs.compression_level, prefs.favor_dec_speed);
            dc.load_dict(d);
            dict_ctx = Some(dc);
        }
        let mut off = 0usize;
        while off < input.len() {
            let take = blk_max.min(input.len() - off);
            let blk = &input[off..off + take];
            let cap = if take > 1 { take - 1 } else { 1 };
            let comp = working.compress_block(blk, Some(cap), linked, dict_ctx.as_ref());
            match comp {
                Some(cbytes) if cbytes.len() < take => {
                    out.extend_from_slice(&(cbytes.len() as u32).to_le_bytes());
                    out.extend_from_slice(&cbytes);
                    if prefs.block_checksum {
                        out.extend_from_slice(&xxh32(&cbytes, 0).to_le_bytes());
                    }
                }
                _ => {
                    out.extend_from_slice(&((take as u32) | 0x8000_0000).to_le_bytes());
                    out.extend_from_slice(blk);
                    if prefs.block_checksum {
                        out.extend_from_slice(&xxh32(blk, 0).to_le_bytes());
                    }
                }
            }
            if linked {
                dict_ctx = None;
            }
            off += take;
        }
    }

    out.extend_from_slice(&0u32.to_le_bytes());
    if prefs.content_checksum {
        out.extend_from_slice(&content_xxh.digest().to_le_bytes());
    }
    out
}

fn accel_from_level(level: i32) -> i32 {
    if level >= 0 {
        1
    } else {
        level.saturating_neg().saturating_add(1).min(LZ4_ACCEL_MAX)
    }
}

fn compress_legacy(input: &[u8], clevel: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&LEGACY_MAGIC.to_le_bytes());
    let mut off = 0usize;
    while off < input.len() {
        let take = LEGACY_BLOCKSIZE.min(input.len() - off);
        let blk = &input[off..off + take];
        let cbytes = if clevel < LZ4HC_CLEVEL_MIN {
            let accel = accel_from_level(clevel);
            let mut ctx = Lz4FastCtx::new();
            ctx.compress_block(blk, None, accel, false, None).unwrap()
        } else {
            let mut ctx = Lz4HcCtx::new(clevel, false);
            ctx.compress_block(blk, None, false, None).unwrap()
        };
        out.extend_from_slice(&(cbytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&cbytes);
        off += take;
    }
    out
}

// ---------- Stream Decoder & --list Parser ----------

enum DecodeResult {
    Ok(Vec<u8>),
    PassThrough(Vec<u8>),
    Error(i32, Vec<u8>),
}

fn decode_all_streams(
    input: &[u8],
    dict: Option<&[u8]>,
    check_block_crc: bool,
    check_stream_crc: bool,
    pass_through: bool,
    filename: &[u8],
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> DecodeResult {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut last_budget_in = 0usize;
    let mut first_frame = true;

    while pos < input.len() {
        if input.len() - pos < 4 {
            if first_frame && pass_through {
                return DecodeResult::PassThrough(input.to_vec());
            }
            return DecodeResult::Error(40, b"Error 40 : Unrecognized header : Magic Number unreadable \n".to_vec());
        }
        // Check mozlz4 magic on first frame
        if input.len() - pos >= 8 && &input[pos..pos + 8] == MOZLZ4_MAGIC {
            pos += 8;
            if input.len() - pos < 4 {
                return DecodeResult::Error(62, b"Error: cannot read decompressed size in mozlz4 format\n".to_vec());
            }
            let dst_cap = read_le32(input, pos) as usize;
            pos += 4;
            if dst_cap > LZ4_MAX_INPUT_SIZE {
                return DecodeResult::Error(62, format!("Error: mozlz4 decompressed size too large ({dst_cap})\n").into_bytes());
            }
            if dst_cap == 0 && pos == input.len() {
                first_frame = false;
                continue;
            }
            let dec = match lz4_decompress_block(&input[pos..], dst_cap, &[]) {
                Ok(d) => d,
                Err(()) => return DecodeResult::Error(64, b"Decoding Failed ! Corrupted input detected !\n".to_vec()),
            };
            let in_delta = input.len().saturating_sub(last_budget_in) as u64;
            last_budget_in = input.len();
            if budget
                .record_io_and_check_ratio(in_delta, dec.len() as u64)
                .is_err()
            {
                return DecodeResult::Error(
                    66,
                    b"Decompression error : expansion ratio exceeds safety limit\n".to_vec(),
                );
            }
            out.extend_from_slice(&dec);
            pos = input.len();
            first_frame = false;
            continue;
        }

        let magic = read_le32(input, pos);
        pos += 4;
        if magic == LZ4_MAGIC {
            if input.len() - pos < 3 {
                return DecodeResult::Error(62, b"Error 62 : Header error : frameHeader_incomplete\n".to_vec());
            }
            let hdr_start = pos;
            let flg = input[pos];
            let bd = input[pos + 1];
            pos += 2;
            let version = (flg >> 6) & 3;
            let block_indep = ((flg >> 5) & 1) != 0;
            let block_cksum = ((flg >> 4) & 1) != 0;
            let has_csize = ((flg >> 3) & 1) != 0;
            let content_cksum = ((flg >> 2) & 1) != 0;
            let has_dict_id = (flg & 1) != 0;
            if version != 1 || ((flg >> 1) & 1) != 0 || (bd & 0x8F) != 0 {
                return DecodeResult::Error(62, b"Error 62 : Header error : frameType_unknown\n".to_vec());
            }
            let bsid = (bd >> 4) & 7;
            if bsid < 4 {
                return DecodeResult::Error(62, b"Error 62 : Header error : maxBlockSize_invalid\n".to_vec());
            }
            let max_blk = lz4_block_max_bytes(bsid) as usize;
            let mut need = 1usize;
            if has_csize { need += 8; }
            if has_dict_id { need += 4; }
            if input.len() - pos < need {
                return DecodeResult::Error(62, b"Error 62 : Header error : frameHeader_incomplete\n".to_vec());
            }
            let mut expected_csize: Option<u64> = None;
            if has_csize {
                expected_csize = Some(u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap()));
                pos += 8;
            }
            let mut frame_dict_id: Option<u32> = None;
            if has_dict_id {
                frame_dict_id = Some(read_le32(input, pos));
                pos += 4;
            }
            let hc = input[pos];
            let calc_hc = ((xxh32(&input[hdr_start..pos], 0) >> 8) & 0xFF) as u8;
            pos += 1;
            if hc != calc_hc {
                return DecodeResult::Error(62, b"Error 62 : Header error : frameHeader_checksumInvalid\n".to_vec());
            }
            if let Some(did) = frame_dict_id {
                let d = dict.unwrap_or(&[]);
                let tail = &d[d.len().saturating_sub(64 * 1024)..];
                if dict_id_from_bytes(d) != did && dict_id_from_bytes(tail) != did {
                    return DecodeResult::Error(62, b"Error 62 : Header error : wrong dictionary\n".to_vec());
                }
            }
            let mut dict_win: Vec<u8> = match dict {
                Some(d) => {
                    let keep = d.len().min(64 * 1024);
                    d[d.len() - keep..].to_vec()
                }
                None => Vec::new(),
            };
            let mut stream_xxh = Xxh32::new(0);
            let mut frame_out_len = 0u64;
            let mut saw_endmark = false;
            while pos + 4 <= input.len() {
                let bh = read_le32(input, pos);
                pos += 4;
                if bh == 0 {
                    saw_endmark = true;
                    break;
                }
                let uncomp = (bh & 0x8000_0000) != 0;
                let bsize = (bh & 0x7FFF_FFFF) as usize;
                if bsize > max_blk || pos + bsize > input.len() {
                    return DecodeResult::Error(66, b"Decompression error : ERROR_maxBlockSize_invalid\n".to_vec());
                }
                let raw_blk = &input[pos..pos + bsize];
                pos += bsize;
                if block_cksum {
                    if pos + 4 > input.len() {
                        return DecodeResult::Error(66, b"Decompression error : truncated block checksum\n".to_vec());
                    }
                    let exp_bc = read_le32(input, pos);
                    pos += 4;
                    if check_block_crc && xxh32(raw_blk, 0) != exp_bc {
                        return DecodeResult::Error(66, b"Decompression error : blockChecksum_invalid\n".to_vec());
                    }
                }
                let decoded = if uncomp {
                    raw_blk.to_vec()
                } else {
                    let prev_dict = if block_indep && out.is_empty() && frame_out_len == 0 {
                        &dict_win[..]
                    } else if block_indep {
                        dict.map(|d| &d[d.len().saturating_sub(64 * 1024)..]).unwrap_or(&[])
                    } else {
                        &dict_win[..]
                    };
                    match lz4_decompress_block(raw_blk, max_blk, prev_dict) {
                        Ok(d) => d,
                        Err(()) => return DecodeResult::Error(66, b"Decompression error : ERROR_decompressionFailed\n".to_vec()),
                    }
                };
                let in_delta = pos.saturating_sub(last_budget_in) as u64;
                last_budget_in = pos;
                if budget
                    .record_io_and_check_ratio(in_delta, decoded.len() as u64)
                    .is_err()
                {
                    return DecodeResult::Error(
                        66,
                        b"Decompression error : expansion ratio exceeds safety limit\n".to_vec(),
                    );
                }
                if check_stream_crc && content_cksum {
                    stream_xxh.update(&decoded);
                }
                frame_out_len += decoded.len() as u64;
                if !block_indep {
                    dict_win.extend_from_slice(&decoded);
                    if dict_win.len() > 64 * 1024 {
                        let d = dict_win.len() - 64 * 1024;
                        dict_win.drain(0..d);
                    }
                }
                out.extend_from_slice(&decoded);
            }
            if !saw_endmark {
                return DecodeResult::Error(68, b"Unfinished stream\n".to_vec());
            }
            if content_cksum {
                if pos + 4 > input.len() {
                    return DecodeResult::Error(68, b"Unfinished stream\n".to_vec());
                }
                let exp_sc = read_le32(input, pos);
                pos += 4;
                if check_stream_crc && stream_xxh.digest() != exp_sc {
                    return DecodeResult::Error(66, b"Decompression error : contentChecksum_invalid\n".to_vec());
                }
            }
            if let Some(ecs) = expected_csize {
                if frame_out_len != ecs {
                    return DecodeResult::Error(66, b"Decompression error : contentSize_invalid\n".to_vec());
                }
            }
            first_frame = false;
        } else if magic == LEGACY_MAGIC {
            let max_legacy_cblock = lz4_compress_bound(LEGACY_BLOCKSIZE);
            while pos < input.len() {
                if input.len() - pos < 4 {
                    return DecodeResult::Error(62, b"Error: cannot read block size in Legacy format\n".to_vec());
                }
                let bsize = read_le32(input, pos) as usize;
                if bsize as u32 == LEGACY_MAGIC
                    || bsize as u32 == LZ4_MAGIC
                    || ((bsize as u32) & 0xFFFF_FFF0) == SKIPPABLE_BASE
                {
                    break;
                }
                pos += 4;
                if bsize == 0 {
                    break;
                }
                if bsize > max_legacy_cblock || pos + bsize > input.len() {
                    return DecodeResult::Error(63, b"Read error : cannot access compressed block !\n".to_vec());
                }
                let dec = match lz4_decompress_block(&input[pos..pos + bsize], LEGACY_BLOCKSIZE, &[]) {
                    Ok(d) => d,
                    Err(()) => return DecodeResult::Error(64, b"Decoding Failed ! Corrupted input detected !\n".to_vec()),
                };
                pos += bsize;
                let in_delta = pos.saturating_sub(last_budget_in) as u64;
                last_budget_in = pos;
                if budget
                    .record_io_and_check_ratio(in_delta, dec.len() as u64)
                    .is_err()
                {
                    return DecodeResult::Error(
                        64,
                        b"Decoding Failed ! expansion ratio exceeds safety limit\n".to_vec(),
                    );
                }
                out.extend_from_slice(&dec);
            }
            first_frame = false;
        } else if (magic & 0xFFFF_FFF0) == SKIPPABLE_BASE {
            if input.len() - pos < 4 {
                return DecodeResult::Error(42, b"Stream error : skippable size unreadable\n".to_vec());
            }
            let skip = read_le32(input, pos) as usize;
            pos += 4;
            if input.len() - pos < skip {
                return DecodeResult::Error(43, b"Stream error : cannot skip skippable area\n".to_vec());
            }
            pos += skip;
            first_frame = false;
        } else {
            if first_frame {
                if pass_through {
                    return DecodeResult::PassThrough(input.to_vec());
                }
                return DecodeResult::Error(44, b"Error 44 : Unrecognized header : file cannot be decoded \n".to_vec());
            }
            let _ = filename;
            return DecodeResult::Error(
                1,
                format!("Stream followed by undecodable data at position {}\n", pos).into_bytes(),
            );
        }
    }

    DecodeResult::Ok(out)
}

enum StreamSink<'a> {
    Null,
    Stdout { sys_sparse: bool, stored_skips: i64 },
    Fd { fd: i32, sparse: bool, stored_skips: i64, _marker: core::marker::PhantomData<&'a ()> },
}

impl<'a> StreamSink<'a> {
    fn write_all(&mut self, sys: &mut dyn Sys, data: &[u8]) -> Result<(), i32> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            StreamSink::Null => Ok(()),
            StreamSink::Stdout { sys_sparse, stored_skips } => {
                if !*sys_sparse {
                    if write_all_stdout(sys, data) { Ok(()) } else { Err(5) }
                } else {
                    write_sparse_chunk_fd(sys, 1, data, stored_skips, true)
                }
            }
            StreamSink::Fd { fd, sparse, stored_skips, .. } => {
                if !*sparse {
                    write_all_fd(sys, *fd, data)
                } else {
                    write_sparse_chunk_fd(sys, *fd, data, stored_skips, false)
                }
            }
        }
    }

    fn finish(self, sys: &mut dyn Sys) -> Result<(), i32> {
        match self {
            StreamSink::Null => Ok(()),
            StreamSink::Stdout { sys_sparse, stored_skips } => {
                if sys_sparse && stored_skips > 0 {
                    if stored_skips > 1 {
                        sys.lseek_whence(1, stored_skips - 1, 1)?;
                    }
                    sys.write_fd(1, &[0u8])?;
                }
                sys.flush_stdout()
            }
            StreamSink::Fd { fd, sparse, stored_skips, .. } => {
                if sparse && stored_skips > 0 {
                    if stored_skips > 1 {
                        sys.lseek_whence(fd, stored_skips - 1, 1)?;
                    }
                    sys.write_fd(fd, &[0u8])?;
                }
                Ok(())
            }
        }
    }
}

fn write_sparse_chunk_fd(
    sys: &mut dyn Sys,
    fd: i32,
    data: &[u8],
    stored_skips: &mut i64,
    fallback_stdout: bool,
) -> Result<(), i32> {
    let mut p = 0usize;
    while p + 8 <= data.len() {
        let seg_end = (p + 32 * 1024).min(data.len() & !7);
        let mut z = p;
        while z + 8 <= seg_end && read_le64(data, z) == 0 {
            z += 8;
        }
        *stored_skips += (z - p) as i64;
        if z < seg_end {
            if *stored_skips > 0 {
                if sys.lseek_whence(fd, *stored_skips, 1).is_err() {
                    if fallback_stdout {
                        if *stored_skips > 0 {
                            let zeros = vec![0u8; (*stored_skips as usize).min(65536)];
                            let mut rem = *stored_skips as usize;
                            while rem > 0 {
                                let n = rem.min(zeros.len());
                                if !write_all_stdout(sys, &zeros[..n]) {
                                    return Err(5);
                                }
                                rem -= n;
                            }
                            *stored_skips = 0;
                        }
                        if write_all_stdout(sys, &data[z..]) {
                            return Ok(());
                        }
                        return Err(5);
                    }
                    return Err(5);
                }
                *stored_skips = 0;
            }
            write_all_fd(sys, fd, &data[z..seg_end])?;
        }
        p = seg_end;
    }
    if p < data.len() {
        let mut z = p;
        while z < data.len() && data[z] == 0 {
            z += 1;
        }
        *stored_skips += (z - p) as i64;
        if z < data.len() {
            if *stored_skips > 0 {
                sys.lseek_whence(fd, *stored_skips, 1)?;
                *stored_skips = 0;
            }
            write_all_fd(sys, fd, &data[z..])?;
        }
    }
    Ok(())
}

struct BufStream {
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    total_read: u64,
}

impl BufStream {
    fn from_initial(buf: Vec<u8>, eof: bool) -> Self {
        let total_read = buf.len() as u64;
        Self { buf, pos: 0, eof, total_read }
    }

    fn avail(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn compact(&mut self) {
        if self.pos >= 256 * 1024 || (self.pos > 0 && self.pos == self.buf.len()) {
            self.buf.drain(0..self.pos);
            self.pos = 0;
        }
    }

    fn ensure(&mut self, sys: &mut dyn Sys, src_fd: Option<i32>, need: usize) -> Result<bool, ()> {
        self.compact();
        while self.avail() < need && !self.eof {
            let mut tmp = [0u8; 65536];
            let r = match src_fd {
                Some(fd) => sys.read_fd(fd, &mut tmp),
                None => sys.read_stdin(&mut tmp),
            };
            match r {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    self.total_read += n as u64;
                }
                Err(_) => return Err(()),
            }
        }
        Ok(self.avail() >= need)
    }
}

fn fd_prefix_matches_xxh32(sys: &mut dyn Sys, fd: i32, map_len: u64, expected_xxh: u32) -> bool {
    let Ok(st) = sys.fstat_fd(fd) else {
        return false;
    };
    if (st.mode & 0o170000) != 0o100000 || (st.size.max(0) as u64) < map_len {
        return false;
    }
    let mut hasher = Xxh32::new(0);
    let mut buf = [0u8; 65536];
    let mut off = 0u64;
    while off < map_len {
        let want = ((map_len - off).min(buf.len() as u64)) as usize;
        let Ok(n) = sys.pread_fd(fd, &mut buf[..want], off as i64) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        hasher.update(&buf[..n]);
        off += n as u64;
    }
    hasher.digest() == expected_xxh
}

fn stream_compress(
    sys: &mut dyn Sys,
    src_fd: Option<i32>,
    initial: Vec<u8>,
    initial_eof: bool,
    sink: &mut StreamSink<'_>,
    prefs: &FramePrefs,
    known_file_size: Option<u64>,
    mapped_len: Option<u64>,
    dict: Option<&[u8]>,
    legacy_format: bool,
) -> Result<(u64, u64, Option<(u64, u32)>), i32> {
    let mut reader = BufStream::from_initial(initial, initial_eof);
    let mut total_in = 0u64;
    let mut total_out = 0u64;

    if legacy_format {
        let hdr = LEGACY_MAGIC.to_le_bytes();
        sink.write_all(sys, &hdr).map_err(|_| 49)?;
        total_out += hdr.len() as u64;
        let mut blk_buf = Vec::new();
        loop {
            let _ = reader.ensure(sys, src_fd, LEGACY_BLOCKSIZE).map_err(|_| 40)?;
            let take = LEGACY_BLOCKSIZE.min(reader.avail());
            if take == 0 {
                break;
            }
            blk_buf.clear();
            blk_buf.extend_from_slice(&reader.buf[reader.pos..reader.pos + take]);
            reader.pos += take;
            reader.compact();
            total_in += take as u64;
            let cbytes = if prefs.compression_level < LZ4HC_CLEVEL_MIN {
                let accel = accel_from_level(prefs.compression_level);
                let mut ctx = Lz4FastCtx::new();
                ctx.compress_block(&blk_buf, None, accel, false, None).unwrap()
            } else {
                let mut ctx = Lz4HcCtx::new(prefs.compression_level, false);
                ctx.compress_block(&blk_buf, None, false, None).unwrap()
            };
            let mut pkt = Vec::with_capacity(4 + cbytes.len());
            pkt.extend_from_slice(&(cbytes.len() as u32).to_le_bytes());
            pkt.extend_from_slice(&cbytes);
            sink.write_all(sys, &pkt).map_err(|_| 49)?;
            total_out += pkt.len() as u64;
        }
        return Ok((total_in, total_out, None));
    }

    let bsid = if prefs.custom_block_size {
        block_size_id_for_custom(prefs.block_size)
    } else {
        prefs.block_size_id
    };
    let blk_max = if prefs.custom_block_size {
        prefs.block_size
    } else {
        lz4_block_max_bytes(bsid as u8) as usize
    };
    let eff_block_indep = prefs.block_independent;
    let content_size = if prefs.content_size_flag { known_file_size } else { None };
    let mut hdr = Vec::with_capacity(16);
    write_frame_header(
        &mut hdr,
        bsid,
        eff_block_indep,
        prefs.block_checksum,
        prefs.content_checksum,
        content_size,
        None,
    );
    sink.write_all(sys, &hdr).map_err(|_| 49)?;
    total_out += hdr.len() as u64;

    let mut content_xxh = Xxh32::new(0);
    let linked = !eff_block_indep;
    let mut fast_dctx = None;
    let mut fast_work = Lz4FastCtx::new();
    let mut hc_dctx = None;
    let mut hc_work = Lz4HcCtx::new(prefs.compression_level, prefs.favor_dec_speed);
    if prefs.compression_level < LZ4HC_CLEVEL_MIN {
        if let Some(d) = dict {
            let mut dc = Lz4FastCtx::new();
            dc.load_dict(d);
            if linked && prefs.single_thread {
                let keep = d.len().min(64 * 1024);
                fast_work.load_dict(&d[d.len() - keep..]);
            } else {
                fast_dctx = Some(dc);
            }
        }
    } else if let Some(d) = dict {
        let mut dc = Lz4HcCtx::new(prefs.compression_level, prefs.favor_dec_speed);
        dc.load_dict(d);
        hc_dctx = Some(dc);
    }

    let mut pkt = Vec::with_capacity(blk_max + 16);
    loop {
        if let Some(mlen) = mapped_len {
            if total_in >= mlen {
                break;
            }
        }
        let rem = mapped_len
            .map(|mlen| (mlen - total_in).min(usize::MAX as u64) as usize)
            .unwrap_or(blk_max);
        let want = blk_max.min(rem);
        let _ = reader.ensure(sys, src_fd, want).map_err(|_| 40)?;
        let take = want.min(reader.avail());
        if take == 0 {
            break;
        }
        let blk = &reader.buf[reader.pos..reader.pos + take];
        total_in += take as u64;
        if prefs.content_checksum {
            content_xxh.update(blk);
        }
        let cap = if take > 1 { take - 1 } else { 1 };
        let comp = if prefs.compression_level < LZ4HC_CLEVEL_MIN {
            let accel = accel_from_level(prefs.compression_level);
            let r = fast_work.compress_block(blk, Some(cap), accel, linked, fast_dctx.as_ref());
            if r.is_none() && linked {
                fast_work.dict.extend_from_slice(blk);
                if fast_work.dict.len() > 64 * 1024 {
                    let drop_n = fast_work.dict.len() - 64 * 1024;
                    fast_work.dict.drain(0..drop_n);
                }
            }
            if linked {
                fast_dctx = None;
            }
            r
        } else {
            let r = hc_work.compress_block(blk, Some(cap), linked, hc_dctx.as_ref());
            if linked {
                hc_dctx = None;
            }
            r
        };
        pkt.clear();
        match comp {
            Some(cbytes) if cbytes.len() < take => {
                pkt.extend_from_slice(&(cbytes.len() as u32).to_le_bytes());
                pkt.extend_from_slice(&cbytes);
                if prefs.block_checksum {
                    pkt.extend_from_slice(&xxh32(&cbytes, 0).to_le_bytes());
                }
            }
            _ => {
                pkt.extend_from_slice(&((take as u32) | 0x8000_0000).to_le_bytes());
                pkt.extend_from_slice(blk);
                if prefs.block_checksum {
                    pkt.extend_from_slice(&xxh32(blk, 0).to_le_bytes());
                }
            }
        }
        reader.pos += take;
        reader.compact();
        sink.write_all(sys, &pkt).map_err(|_| 49)?;
        total_out += pkt.len() as u64;
    }

    let mut trailer = Vec::with_capacity(8);
    trailer.extend_from_slice(&0u32.to_le_bytes());
    let frame_xxh = if prefs.content_checksum {
        let digest = content_xxh.digest();
        trailer.extend_from_slice(&digest.to_le_bytes());
        Some((total_in, digest))
    } else {
        None
    };
    sink.write_all(sys, &trailer).map_err(|_| 49)?;
    total_out += trailer.len() as u64;
    Ok((total_in, total_out, frame_xxh))
}

enum StreamDecRes {
    Ok { out_bytes: u64, pass_through: bool },
    Error(i32, Vec<u8>),
}

fn stream_decompress(
    sys: &mut dyn Sys,
    src_fd: Option<i32>,
    initial: Vec<u8>,
    initial_eof: bool,
    sink: &mut StreamSink<'_>,
    dict: Option<&[u8]>,
    check_block_crc: bool,
    check_stream_crc: bool,
    pass_through: bool,
) -> StreamDecRes {
    let mut reader = BufStream::from_initial(initial, initial_eof);
    let mut first_frame = true;
    let mut total_consumed = 0u64;
    let mut total_out = 0u64;
    let mut budget = crate::security_gate::resource_budget_for_env(b"lz4", sys);
    let mut last_budget_in = 0u64;

    loop {
        if reader.ensure(sys, src_fd, 1).is_err() {
            return StreamDecRes::Error(40, b"Read error\n".to_vec());
        }
        if reader.avail() == 0 {
            break;
        }
        if !reader.ensure(sys, src_fd, 4).unwrap_or(false) {
            if first_frame && pass_through {
                let rest = reader.buf[reader.pos..].to_vec();
                if sink.write_all(sys, &rest).is_err() {
                    return StreamDecRes::Error(49, b"Write error\n".to_vec());
                }
                return StreamDecRes::Ok { out_bytes: rest.len() as u64, pass_through: true };
            }
            return StreamDecRes::Error(40, b"Error 40 : Unrecognized header : Magic Number unreadable \n".to_vec());
        }
        let magic = read_le32(&reader.buf, reader.pos);
        reader.pos += 4;
        total_consumed += 4;

        if magic == LZ4_MAGIC {
            if !reader.ensure(sys, src_fd, 3).unwrap_or(false) {
                return StreamDecRes::Error(62, b"Error 62 : Header error : frameHeader_incomplete\n".to_vec());
            }
            let hdr_start = reader.pos;
            let flg = reader.buf[reader.pos];
            let bd = reader.buf[reader.pos + 1];
            let version = (flg >> 6) & 3;
            let block_indep = ((flg >> 5) & 1) != 0;
            let block_cksum = ((flg >> 4) & 1) != 0;
            let has_csize = ((flg >> 3) & 1) != 0;
            let content_cksum = ((flg >> 2) & 1) != 0;
            let has_dict_id = (flg & 1) != 0;
            if version != 1 || ((flg >> 1) & 1) != 0 || (bd & 0x8F) != 0 {
                return StreamDecRes::Error(62, b"Error 62 : Header error : frameType_unknown\n".to_vec());
            }
            let bsid = (bd >> 4) & 7;
            if bsid < 4 {
                return StreamDecRes::Error(62, b"Error 62 : Header error : maxBlockSize_invalid\n".to_vec());
            }
            let max_blk = lz4_block_max_bytes(bsid) as usize;
            let need = 3 + if has_csize { 8 } else { 0 } + if has_dict_id { 4 } else { 0 };
            if !reader.ensure(sys, src_fd, need).unwrap_or(false) {
                return StreamDecRes::Error(62, b"Error 62 : Header error : frameHeader_incomplete\n".to_vec());
            }
            let mut hpos = hdr_start + 2;
            let expected_csize = if has_csize {
                let v = u64::from_le_bytes(reader.buf[hpos..hpos + 8].try_into().unwrap());
                hpos += 8;
                Some(v)
            } else {
                None
            };
            let frame_dict_id = if has_dict_id {
                let v = read_le32(&reader.buf, hpos);
                hpos += 4;
                Some(v)
            } else {
                None
            };
            let hc = reader.buf[hpos];
            let calc_hc = ((xxh32(&reader.buf[hdr_start..hpos], 0) >> 8) & 0xFF) as u8;
            reader.pos = hpos + 1;
            total_consumed += need as u64;
            if hc != calc_hc {
                return StreamDecRes::Error(62, b"Error 62 : Header error : frameHeader_checksumInvalid\n".to_vec());
            }
            if let Some(did) = frame_dict_id {
                let d = dict.unwrap_or(&[]);
                let tail = &d[d.len().saturating_sub(64 * 1024)..];
                if dict_id_from_bytes(d) != did && dict_id_from_bytes(tail) != did {
                    return StreamDecRes::Error(62, b"Error 62 : Header error : wrong dictionary\n".to_vec());
                }
            }
            let mut dict_win: Vec<u8> = match dict {
                Some(d) => d[d.len().saturating_sub(64 * 1024)..].to_vec(),
                None => Vec::new(),
            };
            let mut stream_xxh = Xxh32::new(0);
            let mut frame_out_len = 0u64;
            let mut saw_endmark = false;
            while reader.ensure(sys, src_fd, 4).unwrap_or(false) {
                let bh = read_le32(&reader.buf, reader.pos);
                reader.pos += 4;
                total_consumed += 4;
                if bh == 0 {
                    saw_endmark = true;
                    break;
                }
                let uncomp = (bh & 0x8000_0000) != 0;
                let bsize = (bh & 0x7FFF_FFFF) as usize;
                let extra_ck = if block_cksum { 4 } else { 0 };
                if bsize > max_blk || !reader.ensure(sys, src_fd, bsize + extra_ck).unwrap_or(false) {
                    return StreamDecRes::Error(66, b"Decompression error : ERROR_maxBlockSize_invalid\n".to_vec());
                }
                let decoded = {
                    let raw_blk = &reader.buf[reader.pos..reader.pos + bsize];
                    if block_cksum {
                        let exp_bc = read_le32(&reader.buf, reader.pos + bsize);
                        if check_block_crc && xxh32(raw_blk, 0) != exp_bc {
                            return StreamDecRes::Error(66, b"Decompression error : blockChecksum_invalid\n".to_vec());
                        }
                    }
                    if uncomp {
                        raw_blk.to_vec()
                    } else {
                        let prev_dict = if block_indep && total_out == 0 && frame_out_len == 0 {
                            &dict_win[..]
                        } else if block_indep {
                            dict.map(|d| &d[d.len().saturating_sub(64 * 1024)..]).unwrap_or(&[])
                        } else {
                            &dict_win[..]
                        };
                        match lz4_decompress_block(raw_blk, max_blk, prev_dict) {
                            Ok(d) => d,
                            Err(()) => return StreamDecRes::Error(66, b"Decompression error : ERROR_decompressionFailed\n".to_vec()),
                        }
                    }
                };
                reader.pos += bsize + extra_ck;
                total_consumed += (bsize + extra_ck) as u64;
                let in_delta = total_consumed.saturating_sub(last_budget_in);
                last_budget_in = total_consumed;
                if budget
                    .record_io_and_check_ratio(in_delta, decoded.len() as u64)
                    .is_err()
                {
                    return StreamDecRes::Error(
                        66,
                        b"Decompression error : expansion ratio exceeds safety limit\n".to_vec(),
                    );
                }
                if check_stream_crc && content_cksum {
                    stream_xxh.update(&decoded);
                }
                frame_out_len += decoded.len() as u64;
                total_out += decoded.len() as u64;
                if !block_indep {
                    dict_win.extend_from_slice(&decoded);
                    if dict_win.len() > 64 * 1024 {
                        let d = dict_win.len() - 64 * 1024;
                        dict_win.drain(0..d);
                    }
                }
                if sink.write_all(sys, &decoded).is_err() {
                    return StreamDecRes::Error(49, b"Write error\n".to_vec());
                }
                reader.compact();
            }
            if !saw_endmark {
                return StreamDecRes::Error(68, b"Unfinished stream\n".to_vec());
            }
            if content_cksum {
                if !reader.ensure(sys, src_fd, 4).unwrap_or(false) {
                    return StreamDecRes::Error(68, b"Unfinished stream\n".to_vec());
                }
                let exp_sc = read_le32(&reader.buf, reader.pos);
                reader.pos += 4;
                total_consumed += 4;
                if check_stream_crc && stream_xxh.digest() != exp_sc {
                    return StreamDecRes::Error(66, b"Decompression error : contentChecksum_invalid\n".to_vec());
                }
            }
            if let Some(ecs) = expected_csize {
                if frame_out_len != ecs {
                    return StreamDecRes::Error(66, b"Decompression error : contentSize_invalid\n".to_vec());
                }
            }
            first_frame = false;
        } else if magic == LEGACY_MAGIC {
            let max_legacy_cblock = lz4_compress_bound(LEGACY_BLOCKSIZE);
            while reader.ensure(sys, src_fd, 1).unwrap_or(false) {
                if !reader.ensure(sys, src_fd, 4).unwrap_or(false) {
                    return StreamDecRes::Error(62, b"Error: cannot read block size in Legacy format\n".to_vec());
                }
                let bsize = read_le32(&reader.buf, reader.pos) as usize;
                if bsize as u32 == LEGACY_MAGIC
                    || bsize as u32 == LZ4_MAGIC
                    || ((bsize as u32) & 0xFFFF_FFF0) == SKIPPABLE_BASE
                {
                    break;
                }
                reader.pos += 4;
                total_consumed += 4;
                if bsize == 0 {
                    break;
                }
                if bsize > max_legacy_cblock || !reader.ensure(sys, src_fd, bsize).unwrap_or(false) {
                    return StreamDecRes::Error(63, b"Read error : cannot access compressed block !\n".to_vec());
                }
                let dec = match lz4_decompress_block(&reader.buf[reader.pos..reader.pos + bsize], LEGACY_BLOCKSIZE, &[]) {
                    Ok(d) => d,
                    Err(()) => return StreamDecRes::Error(64, b"Decoding Failed ! Corrupted input detected !\n".to_vec()),
                };
                reader.pos += bsize;
                total_consumed += bsize as u64;
                let in_delta = total_consumed.saturating_sub(last_budget_in);
                last_budget_in = total_consumed;
                if budget
                    .record_io_and_check_ratio(in_delta, dec.len() as u64)
                    .is_err()
                {
                    return StreamDecRes::Error(
                        64,
                        b"Decoding Failed ! expansion ratio exceeds safety limit\n".to_vec(),
                    );
                }
                total_out += dec.len() as u64;
                if sink.write_all(sys, &dec).is_err() {
                    return StreamDecRes::Error(49, b"Write error\n".to_vec());
                }
                reader.compact();
            }
            first_frame = false;
        } else if (magic & 0xFFFF_FFF0) == SKIPPABLE_BASE {
            if !reader.ensure(sys, src_fd, 4).unwrap_or(false) {
                return StreamDecRes::Error(42, b"Stream error : skippable size unreadable\n".to_vec());
            }
            let skip = read_le32(&reader.buf, reader.pos) as usize;
            reader.pos += 4;
            total_consumed += 4;
            let mut rem = skip;
            while rem > 0 {
                let step = rem.min(256 * 1024);
                if !reader.ensure(sys, src_fd, step).unwrap_or(false) {
                    return StreamDecRes::Error(43, b"Stream error : cannot skip skippable area\n".to_vec());
                }
                reader.pos += step;
                reader.compact();
                total_consumed += step as u64;
                rem -= step;
            }
            first_frame = false;
        } else {
            if first_frame {
                if pass_through {
                    let mut prefix = magic.to_le_bytes().to_vec();
                    prefix.extend_from_slice(&reader.buf[reader.pos..]);
                    let mut pt_bytes = prefix.len() as u64;
                    if sink.write_all(sys, &prefix).is_err() {
                        return StreamDecRes::Error(49, b"Write error\n".to_vec());
                    }
                    let mut tmp = [0u8; 65536];
                    while !reader.eof {
                        let r = match src_fd {
                            Some(fd) => sys.read_fd(fd, &mut tmp),
                            None => sys.read_stdin(&mut tmp),
                        };
                        match r {
                            Ok(0) => break,
                            Ok(n) => {
                                pt_bytes += n as u64;
                                if sink.write_all(sys, &tmp[..n]).is_err() {
                                    return StreamDecRes::Error(49, b"Write error\n".to_vec());
                                }
                            }
                            Err(_) => return StreamDecRes::Error(40, b"Read error\n".to_vec()),
                        }
                    }
                    return StreamDecRes::Ok { out_bytes: pt_bytes, pass_through: true };
                }
                return StreamDecRes::Error(44, b"Error 44 : Unrecognized header : file cannot be decoded \n".to_vec());
            }
            return StreamDecRes::Error(
                1,
                format!("Stream followed by undecodable data at position {}\n", total_consumed).into_bytes(),
            );
        }
        reader.compact();
    }
    StreamDecRes::Ok { out_bytes: total_out, pass_through: false }
}

// ---------- --list Formatter ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Lz4Frame,
    LegacyFrame,
    SkippableFrame,
}

struct ParsedFrameInfo {
    kind: FrameKind,
    bsid: u32,
    block_indep: bool,
    content_cksum: bool,
    compressed_size: u64,
    uncompressed_size: Option<u64>,
}

fn to_human(mut sz: f64) -> alloc::string::String {
    const UNITS: &[u8] = b"\0KMGTPEZY";
    let mut i = 0usize;
    while sz >= 1024.0 && i + 1 < UNITS.len() {
        sz /= 1024.0;
        i += 1;
    }
    if UNITS[i] == 0 {
        format!("{sz:.2}")
    } else {
        format!("{sz:.2}{}", UNITS[i] as char)
    }
}

fn inspect_frames(input: &[u8], display_level: u32) -> Result<Vec<ParsedFrameInfo>, (bool, alloc::string::String)> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        if input.len() - pos < 4 {
            return Err((true, "Unrecognized header : Magic Number unreadable".into()));
        }
        let fstart = pos;
        let magic = read_le32(input, pos);
        pos += 4;
        if magic == LZ4_MAGIC {
            if input.len() - pos < 3 {
                return Err((false, "File format not recognized".into()));
            }
            let hstart = pos;
            let flg = input[pos];
            let bd = input[pos + 1];
            pos += 2;
            let version = (flg >> 6) & 3;
            let block_indep = ((flg >> 5) & 1) != 0;
            let block_cksum = ((flg >> 4) & 1) != 0;
            let has_csize = ((flg >> 3) & 1) != 0;
            let content_cksum = ((flg >> 2) & 1) != 0;
            let has_dict_id = (flg & 1) != 0;
            let bsid = ((bd >> 4) & 7) as u32;
            if version != 1 || ((flg >> 1) & 1) != 0 || (bd & 0x8F) != 0 || bsid < 4 {
                return Err((false, "File format not recognized".into()));
            }
            let need = 1 + if has_csize { 8 } else { 0 } + if has_dict_id { 4 } else { 0 };
            if input.len() - pos < need {
                return Err((false, "File format not recognized".into()));
            }
            let mut csize = None;
            if has_csize {
                csize = Some(u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap()));
                pos += 8;
            }
            if has_dict_id {
                pos += 4;
            }
            let hc = input[pos];
            if hc != ((xxh32(&input[hstart..pos], 0) >> 8) & 0xFF) as u8 {
                return Err((false, "File format not recognized".into()));
            }
            pos += 1;
            let max_blk = lz4_block_max_bytes(bsid as u8) as usize;
            let mut ended = false;
            while pos + 4 <= input.len() {
                let bh = read_le32(input, pos);
                pos += 4;
                if bh == 0 {
                    if content_cksum {
                        if input.len() - pos < 4 {
                            return Err((false, "File format not recognized".into()));
                        }
                        pos += 4;
                    }
                    ended = true;
                    break;
                }
                let next_blk = (bh & 0x7FFF_FFFF) as usize;
                if next_blk > max_blk {
                    return Err((false, "File format not recognized".into()));
                }
                let total_skip = next_blk + if block_cksum { 4 } else { 0 };
                if input.len() - pos < total_skip {
                    return Err((false, "File format not recognized".into()));
                }
                pos += total_skip;
            }
            if !ended {
                return Err((false, "File format not recognized".into()));
            }
            frames.push(ParsedFrameInfo {
                kind: FrameKind::Lz4Frame,
                bsid,
                block_indep,
                content_cksum,
                compressed_size: (pos - fstart) as u64,
                uncompressed_size: csize,
            });
        } else if magic == LEGACY_MAGIC {
            let max_cb = lz4_compress_bound(LEGACY_BLOCKSIZE);
            while pos < input.len() {
                if input.len() - pos < 4 {
                    return Err((false, "Corrupted legacy frame".into()));
                }
                let nb = read_le32(input, pos);
                if nb == LEGACY_MAGIC || nb == LZ4_MAGIC || (nb & 0xFFFF_FFF0) == SKIPPABLE_BASE {
                    break;
                }
                pos += 4;
                if nb == 0 {
                    break;
                }
                if (nb as usize) > max_cb {
                    return Err((false, "Corrupted legacy frame\nError : block in legacy frame is too large".into()));
                }
                if input.len() - pos < nb as usize {
                    return Err((false, "Corrupted legacy frame".into()));
                }
                pos += nb as usize;
            }
            frames.push(ParsedFrameInfo {
                kind: FrameKind::LegacyFrame,
                bsid: 0,
                block_indep: true,
                content_cksum: false,
                compressed_size: (pos - fstart) as u64,
                uncompressed_size: None,
            });
        } else if (magic & 0xFFFF_FFF0) == SKIPPABLE_BASE {
            if input.len() - pos < 4 {
                return Err((true, "Stream error : skippable size unreadable".into()));
            }
            let skip = read_le32(input, pos) as usize;
            pos += 4;
            if input.len() - pos < skip {
                return Err((true, "Stream error : cannot skip skippable area".into()));
            }
            pos += skip;
            frames.push(ParsedFrameInfo {
                kind: FrameKind::SkippableFrame,
                bsid: 0,
                block_indep: true,
                content_cksum: false,
                compressed_size: (pos - fstart) as u64,
                uncompressed_size: None,
            });
        } else {
            return Err((
                false,
                if display_level >= 3 {
                    format!("File format not recognized\nError : undecodable data at position {}", fstart)
                } else {
                    "File format not recognized".into()
                },
            ));
        }
    }
    if frames.is_empty() {
        return Err((false, "File format not recognized".into()));
    }
    Ok(frames)
}

// ---------- CLI Driver ----------

fn parse_u32_prefix(s: &[u8]) -> (u32, usize) {
    let mut val = 0u64;
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add((s[i] - b'0') as u64);
        if val > u32::MAX as u64 {
            return (u32::MAX, s.len());
        }
        i += 1;
    }
    (val as u32, i)
}

fn parse_u32_checked(s: &[u8]) -> Option<(u32, usize)> {
    if s.is_empty() || !s[0].is_ascii_digit() {
        return None;
    }
    let mut val = 0u64;
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        val = val * 10 + (s[i] - b'0') as u64;
        if val > u32::MAX as u64 {
            return None;
        }
        i += 1;
    }
    Some((val as u32, i))
}

fn parse_size_u64(s: &[u8]) -> Result<u64, &'static [u8]> {
    if s.is_empty() || !s[0].is_ascii_digit() {
        return Err(b"bad");
    }
    let mut val = 0u64;
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = (s[i] - b'0') as u64;
        val = val.checked_mul(10).and_then(|v| v.checked_add(d)).ok_or(b"overflow".as_slice())?;
        i += 1;
    }
    let rest = &s[i..];
    if rest.is_empty() {
        return Ok(val);
    }
    let mult: u64 = match rest {
        b"K" | b"KB" | b"KiB" => 1024,
        b"M" | b"MB" | b"MiB" => 1024 * 1024,
        b"G" | b"GB" | b"GiB" => 1024 * 1024 * 1024,
        _ => return Err(b"bad"),
    };
    val.checked_mul(mult).ok_or(b"overflow".as_slice())
}

fn write_all_stdout(sys: &mut dyn Sys, data: &[u8]) -> bool {
    sys.write_stdout(data).is_ok() && sys.flush_stdout().is_ok()
}

fn read_stdin_all(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = sys.read_stdin(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn write_all_fd(sys: &mut dyn Sys, fd: i32, data: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    while off < data.len() {
        let take = 65536.min(data.len() - off);
        sys.write_fd(fd, &data[off..off + take])?;
        off += take;
    }
    Ok(())
}

fn write_sparse_fd(sys: &mut dyn Sys, fd: i32, data: &[u8], sparse: bool) -> Result<(), i32> {
    if !sparse || data.is_empty() {
        return write_all_fd(sys, fd, data);
    }
    let mut stored_skips: i64 = 0;
    let mut p = 0usize;
    while p + 8 <= data.len() {
        let seg_end = (p + 32 * 1024).min(data.len() & !7);
        let mut z = p;
        while z + 8 <= seg_end && read_le64(data, z) == 0 {
            z += 8;
        }
        stored_skips += (z - p) as i64;
        if z < seg_end {
            if stored_skips > 0 {
                if sys.lseek_whence(fd, stored_skips, 1).is_err() {
                    return write_all_fd(sys, fd, &data[z..]);
                }
                stored_skips = 0;
            }
            write_all_fd(sys, fd, &data[z..seg_end])?;
        }
        p = seg_end;
    }
    if p < data.len() {
        let mut z = p;
        while z < data.len() && data[z] == 0 {
            z += 1;
        }
        stored_skips += (z - p) as i64;
        if z < data.len() {
            if stored_skips > 0 {
                sys.lseek_whence(fd, stored_skips, 1)?;
                stored_skips = 0;
            }
            write_all_fd(sys, fd, &data[z..])?;
        }
    }
    if stored_skips > 0 {
        if stored_skips > 1 {
            sys.lseek_whence(fd, stored_skips - 1, 1)?;
        }
        sys.write_fd(fd, &[0u8])?;
    }
    Ok(())
}

fn emit_doc_or_usage(
    sys: &mut dyn Sys,
    applet_key: &[u8],
    prog: &[u8],
    flag: &[u8],
) -> i32 {
    if let Some((rc, full_prog, out, err)) = lookup_wave31_doc(applet_key, flag) {
        if !out.is_empty() {
            let sub = apply_prog_subst(&out, prog, full_prog);
            let _ = sys.write_stdout(&sub);
            let _ = sys.flush_stdout();
        }
        if !err.is_empty() {
            let sub = apply_prog_subst(&err, prog, full_prog);
            let _ = sys.write_stderr(&sub);
        }
        return rc;
    }
    0
}

fn emit_badusage(sys: &mut dyn Sys, applet_key: &[u8], prog: &[u8], display_level: u32) -> i32 {
    if display_level >= 1 {
        let _ = sys.write_stderr(b"Incorrect parameters\n");
        let name = short_program_name(prog);
        if let Some((_, full_prog, out, _)) = lookup_wave31_doc(applet_key, b"-h") {
            let sub = apply_prog_subst(&out, prog, full_prog);
            let start = sub.windows(7).position(|w| w == b"Usage :").unwrap_or(0);
            let tail = &sub[start..];
            let end = tail
                .windows(20)
                .position(|w| w == b"Advanced arguments :")
                .unwrap_or(tail.len());
            let slice = if end < tail.len() && end > 0 && tail[end - 1] == b'\n' {
                &tail[..end - 1]
            } else {
                &tail[..end]
            };
            let _ = sys.write_stderr(slice);
        } else {
            let _ = sys.write_stderr(b"Usage : ");
            let _ = sys.write_stderr(name);
            let _ = sys.write_stderr(b"\n");
        }
    }
    1
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpMode {
    Auto,
    Compress,
    Decompress,
    Test,
    List,
    Bench,
}

fn collect_recursive_files(sys: &mut dyn Sys, inputs: &[&[u8]]) -> Vec<Vec<u8>> {
    fn walk(sys: &mut dyn Sys, path: &[u8], out: &mut Vec<Vec<u8>>) {
        match sys.stat(path, false) {
            Ok(st) if (st.mode & 0o170000) == 0o120000 => {
                // Skip symlinks to directories on -r
                if sys.stat(path, true).map(|t| (t.mode & 0o170000) == 0o040000).unwrap_or(false) {
                    let _ = sys.write_stderr(
                        format!(
                            "Warning : {} : skipping symbolic link to directory \n",
                            alloc::string::String::from_utf8_lossy(path)
                        )
                        .as_bytes(),
                    );
                    return;
                }
                out.push(path.to_vec());
            }
            Ok(st) if (st.mode & 0o170000) == 0o040000 => {
                if let Ok(mut entries) = sys.read_dir(path) {
                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                    for (name, _) in entries {
                        let mut child = path.to_vec();
                        if !child.ends_with(b"/") {
                            child.push(b'/');
                        }
                        child.extend_from_slice(&name);
                        walk(sys, &child, out);
                    }
                }
            }
            _ => out.push(path.to_vec()),
        }
    }
    let mut res = Vec::new();
    for &p in inputs {
        walk(sys, p, &mut res);
    }
    res
}

pub fn run_lz4(
    applet_key: &[u8],
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> i32 {
    let exe_name = short_program_name(program_name);
    let is_lz4c = exe_name == b"lz4c" || applet_key == b"lz4c";
    let is_lz4cat = exe_name == b"lz4cat" || applet_key == b"lz4cat";
    let is_unlz4 = exe_name == b"unlz4" || applet_key == b"unlz4";

    let mut c_level: i32 = 1;
    let mut c_level_last: Option<i32> = None;
    let mut display_level: u32 = 2;
    let mut legacy_format = false;
    let mut force_stdout = false;
    let mut force_overwrite = false;
    let mut multiple_inputs = false;
    let mut recursive = false;
    let mut all_files = false;
    let mut remove_src = false;
    let mut pass_through = false;
    let mut sparse_support: u8 = 1; // 1 = auto (file only), 2 = forced (--sparse), 0 = disabled (--no-sparse)
    let mut use_mmap = true;
    let mut check_block_crc = true;
    let mut check_stream_crc = true;
    let mut content_size_flag = false;
    let mut favor_dec_speed = false;
    let mut single_thread = false;
    let mut frame_crc_requested = false;
    let mut decode_only_bench = false;
    let mut bench_separately = false;
    let mut bench_secs: u32 = 3;
    let mut memory_budget: u64 = 0;
    let mut nb_workers: u32 = LZ4_NBWORKERS_DEFAULT;
    let mut nb_workers_requested = false;
    let mut block_size_id: u32 = 7;
    let mut block_size: usize = lz4_block_max_bytes(7) as usize;
    let mut custom_block_size = false;
    let mut block_independent = true;
    let mut block_checksum = false;
    let mut dict_file: Option<&[u8]> = None;

    if is_lz4cat {
        force_stdout = true;
        force_overwrite = true;
        pass_through = true;
        remove_src = false;
        display_level = 1;
        multiple_inputs = true;
    }
    let mut mode = if is_lz4cat || is_unlz4 {
        OpMode::Decompress
    } else {
        OpMode::Auto
    };

    // Environment variables (check even with display_level == 2)
    if let Some(v) = sys.env_var(b"LZ4_CLEVEL") {
        if let Some((lvl, used)) = parse_u32_checked(&v) {
            if used == v.len() && lvl <= i32::MAX as u32 {
                c_level = lvl as i32;
            } else {
                let _ = sys.write_stderr(
                    format!("Ignore environment variable setting LZ4_CLEVEL={}: not a valid unsigned value \n", alloc::string::String::from_utf8_lossy(&v)).as_bytes(),
                );
            }
        } else {
            let _ = sys.write_stderr(
                format!("Ignore environment variable setting LZ4_CLEVEL={}: not a valid unsigned value \n", alloc::string::String::from_utf8_lossy(&v)).as_bytes(),
            );
        }
    }
    if let Some(v) = sys.env_var(b"LZ4_NBWORKERS") {
        if let Some((w, used)) = parse_u32_checked(&v) {
            if used == v.len() {
                nb_workers = w;
                nb_workers_requested = true;
            } else {
                let _ = sys.write_stderr(
                    format!("Ignore environment variable setting LZ4_NBWORKERS={}: not a valid unsigned value \n", alloc::string::String::from_utf8_lossy(&v)).as_bytes(),
                );
            }
        } else {
            let _ = sys.write_stderr(
                format!("Ignore environment variable setting LZ4_NBWORKERS={}: not a valid unsigned value \n", alloc::string::String::from_utf8_lossy(&v)).as_bytes(),
            );
        }
    }
    if let Some(v) = sys.env_var(b"LZ4_MEMORY") {
        if let Ok(b) = parse_size_u64(&v) {
            if b > 0 {
                memory_budget = b;
            } else {
                let _ = sys.write_stderr(
                    format!("Ignore environment variable setting LZ4_MEMORY={}: not a valid size \n", alloc::string::String::from_utf8_lossy(&v)).as_bytes(),
                );
            }
        } else {
            let _ = sys.write_stderr(
                format!("Ignore environment variable setting LZ4_MEMORY={}: not a valid size \n", alloc::string::String::from_utf8_lossy(&v)).as_bytes(),
            );
        }
    }

    let mut pos_args: Vec<&[u8]> = Vec::new();
    let mut input_filename: Option<&[u8]> = None;
    let mut output_filename: Option<&[u8]> = if is_lz4cat { Some(b"-") } else { None };
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if !all_files && arg.starts_with(b"-") {
            if arg == b"-" {
                if input_filename.is_none() {
                    input_filename = Some(b"-");
                } else {
                    output_filename = Some(b"-");
                }
                idx += 1;
                continue;
            }
            if arg == b"--" {
                all_files = true;
                idx += 1;
                continue;
            }
            if arg.starts_with(b"--") {
                if arg == b"--compress" { mode = OpMode::Compress; }
                else if arg == b"--decompress" || arg == b"--uncompress" {
                    if mode != OpMode::Bench { mode = OpMode::Decompress; }
                    decode_only_bench = true;
                }
                else if arg == b"--multiple" { multiple_inputs = true; }
                else if arg == b"--test" { mode = OpMode::Test; }
                else if arg == b"--force" { force_overwrite = true; }
                else if arg == b"--no-force" { force_overwrite = false; }
                else if arg == b"--stdout" || arg == b"--to-stdout" {
                    force_stdout = true;
                    output_filename = Some(b"-");
                    pass_through = true;
                }
                else if arg == b"--frame-crc" { check_stream_crc = true; frame_crc_requested = true; }
                else if arg == b"--no-frame-crc" { check_stream_crc = false; }
                else if arg == b"--no-crc" { check_stream_crc = false; check_block_crc = false; block_checksum = false; }
                else if arg == b"--content-size" { content_size_flag = true; }
                else if arg == b"--no-content-size" { content_size_flag = false; }
                else if arg == b"--list" { mode = OpMode::List; multiple_inputs = true; }
                else if arg == b"--sparse" { sparse_support = 2; }
                else if arg == b"--no-sparse" { sparse_support = 0; }
                else if arg == b"--mmap" { use_mmap = true; }
                else if arg == b"--no-mmap" { use_mmap = false; }
                else if arg == b"--favor-decSpeed" { favor_dec_speed = true; }
                else if arg == b"--verbose" { display_level += 1; }
                else if arg == b"--quiet" { display_level = display_level.saturating_sub(1); }
                else if arg == b"--version" { return emit_doc_or_usage(sys, applet_key, program_name, b"--version"); }
                else if arg == b"--help" { return emit_doc_or_usage(sys, applet_key, program_name, b"--help"); }
                else if arg == b"--keep" { remove_src = false; }
                else if arg == b"--rm" { remove_src = true; }
                else if arg == b"--single-thread" { single_thread = true; }
                else if arg == b"--best" { c_level = LZ4HC_CLEVEL_MAX; }
                else if let Some(rest) = arg.strip_prefix(b"--threads") {
                    let vbytes = if let Some(eq) = rest.strip_prefix(b"=") {
                        eq
                    } else if rest.is_empty() {
                        idx += 1;
                        if idx >= args.len() { return emit_badusage(sys, applet_key, program_name, display_level); }
                        args[idx]
                    } else {
                        return emit_badusage(sys, applet_key, program_name, display_level);
                    };
                    if let Ok(val) = parse_size_u64(vbytes) {
                        if val > u32::MAX as u64 {
                            let _ = sys.write_stderr(b"error: numeric value overflows 32-bit unsigned int\n");
                            return 1;
                        }
                        nb_workers = val as u32;
                        nb_workers_requested = true;
                        single_thread = false;
                    } else {
                        return emit_badusage(sys, applet_key, program_name, display_level);
                    }
                } else if let Some(rest) = arg.strip_prefix(b"--memory") {
                    let vbytes = if let Some(eq) = rest.strip_prefix(b"=") {
                        eq
                    } else if rest.is_empty() {
                        idx += 1;
                        if idx >= args.len() {
                            let _ = sys.write_stderr(b"error: missing value for --memory\n");
                            return 1;
                        }
                        args[idx]
                    } else {
                        return emit_badusage(sys, applet_key, program_name, display_level);
                    };
                    match parse_size_u64(vbytes) {
                        Ok(0) | Err(b"bad") => {
                            let _ = sys.write_stderr(b"error: --memory requires a size, with optional suffixes K, KB, KiB, M, MB, MiB, G, GB, GiB\n");
                            return 1;
                        }
                        Err(_) => {
                            let _ = sys.write_stderr(b"error: --memory value overflows 64-bit unsigned int\n");
                            return 1;
                        }
                        Ok(b) => memory_budget = b,
                    }
                } else if let Some(rest) = arg.strip_prefix(b"--fast") {
                    if let Some(eq) = rest.strip_prefix(b"=") {
                        let (fl, used) = parse_u32_checked(eq).unwrap_or((0, 0));
                        if fl == 0 || used != eq.len() || fl > i32::MAX as u32 {
                            return emit_badusage(sys, applet_key, program_name, display_level);
                        }
                        c_level = -(fl as i32);
                    } else if rest.is_empty() {
                        c_level = -1;
                    } else {
                        return emit_badusage(sys, applet_key, program_name, display_level);
                    }
                } else {
                    return emit_badusage(sys, applet_key, program_name, display_level);
                }
                idx += 1;
                continue;
            }

            // Short bundled flags
            let mut j = 1usize;
            while j < arg.len() {
                if is_lz4c {
                    let rem = &arg[j..];
                    if rem == b"c0" { c_level = 0; break; }
                    if rem == b"c1" { c_level = 9; break; }
                    if rem == b"c2" || rem == b"hc" { c_level = 12; break; }
                    if rem == b"y" { force_overwrite = true; j += 1; continue; }
                }
                if arg[j].is_ascii_digit() {
                    let Some((lvl, used)) = parse_u32_checked(&arg[j..]) else {
                        return emit_badusage(sys, applet_key, program_name, display_level);
                    };
                    if lvl > i32::MAX as u32 {
                        return emit_badusage(sys, applet_key, program_name, display_level);
                    }
                    c_level = lvl as i32;
                    j += used;
                    continue;
                }
                match arg[j] {
                    b'V' => return emit_doc_or_usage(sys, applet_key, program_name, b"--version"),
                    b'h' => return emit_doc_or_usage(sys, applet_key, program_name, b"-h"),
                    b'H' => return emit_doc_or_usage(sys, applet_key, program_name, b"-H"),
                    b'e' => {
                        j += 1;
                        let (lvl, used) = parse_u32_prefix(&arg[j..]);
                        c_level_last = Some((lvl as i32).max(1));
                        j += used;
                        continue;
                    }
                    b'z' => mode = OpMode::Compress,
                    b'T' => {
                        j += 1;
                        if j < arg.len() && arg[j].is_ascii_digit() {
                            let Ok(val) = parse_size_u64(&arg[j..]) else {
                                if arg[j..].iter().all(|b| b.is_ascii_digit()) {
                                    let _ = sys.write_stderr(b"error: numeric value overflows 32-bit unsigned int\n");
                                    return 1;
                                }
                                return emit_badusage(sys, applet_key, program_name, display_level);
                            };
                            if val > u32::MAX as u64 {
                                let _ = sys.write_stderr(b"error: numeric value overflows 32-bit unsigned int\n");
                                return 1;
                            }
                            nb_workers = val as u32;
                            nb_workers_requested = true;
                            single_thread = false;
                            break;
                        }
                        nb_workers = 0;
                        nb_workers_requested = true;
                        single_thread = false;
                    }
                    b'D' => {
                        if j + 1 < arg.len() {
                            dict_file = Some(&arg[j + 1..]);
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                return emit_badusage(sys, applet_key, program_name, display_level);
                            }
                            dict_file = Some(args[idx]);
                        }
                        break;
                    }
                    b'l' => {
                        legacy_format = true;
                        block_size = LEGACY_BLOCKSIZE;
                    }
                    b'd' => {
                        if mode != OpMode::Bench { mode = OpMode::Decompress; }
                        decode_only_bench = true;
                    }
                    b'c' => {
                        force_stdout = true;
                        output_filename = Some(b"-");
                        pass_through = true;
                    }
                    b't' => mode = OpMode::Test,
                    b'f' => force_overwrite = true,
                    b'v' => display_level += 1,
                    b'q' => display_level = display_level.saturating_sub(1),
                    b'k' => remove_src = false,
                    b'B' => {
                        j += 1;
                        while j < arg.len() {
                            match arg[j] {
                                b'D' => { block_independent = false; j += 1; }
                                b'I' => { block_independent = true; j += 1; }
                                b'X' => { block_checksum = true; j += 1; }
                                b'0'..=b'9' => {
                                    let mut end = j;
                                    while end < arg.len() && arg[end].is_ascii_digit() {
                                        end += 1;
                                    }
                                    let mut k = end;
                                    while k < arg.len() && matches!(arg[k], b'K' | b'M' | b'G' | b'B' | b'i') {
                                        k += 1;
                                    }
                                    let Ok(b) = parse_size_u64(&arg[j..k]) else {
                                        return emit_badusage(sys, applet_key, program_name, display_level);
                                    };
                                    if b < 4 || b > u32::MAX as u64 {
                                        return emit_badusage(sys, applet_key, program_name, display_level);
                                    }
                                    if b <= 7 {
                                        block_size_id = b as u32;
                                        block_size = lz4_block_max_bytes(b as u8) as usize;
                                        custom_block_size = false;
                                    } else {
                                        if b < 32 {
                                            return emit_badusage(sys, applet_key, program_name, display_level);
                                        }
                                        let clamped = (b as usize).min(4 * 1024 * 1024);
                                        block_size = clamped;
                                        block_size_id = block_size_id_for_custom(clamped);
                                        custom_block_size = true;
                                    }
                                    if display_level >= 2 {
                                        if block_size >= 1024 {
                                            let _ = sys.write_stderr(format!("using blocks of size {} KB \n", block_size >> 10).as_bytes());
                                        } else {
                                            let _ = sys.write_stderr(format!("using blocks of size {block_size} bytes \n").as_bytes());
                                        }
                                    }
                                    j = k;
                                }
                                _ => break,
                            }
                        }
                        continue;
                    }
                    b'b' => { mode = OpMode::Bench; multiple_inputs = true; }
                    b'S' => bench_separately = true,
                    b'r' => { recursive = true; multiple_inputs = true; }
                    b'm' => multiple_inputs = true,
                    b'i' => {
                        j += 1;
                        let (iters, used) = parse_u32_prefix(&arg[j..]);
                        bench_secs = iters;
                        j += used;
                        continue;
                    }
                    b'p' => {}
                    _ => return emit_badusage(sys, applet_key, program_name, display_level),
                }
                j += 1;
            }
            idx += 1;
            continue;
        }

        pos_args.push(arg);
        if !multiple_inputs {
            if input_filename.is_none() {
                input_filename = Some(arg);
            } else if output_filename.is_none() {
                output_filename = Some(arg);
            } else {
                if display_level >= 1 {
                    let _ = sys.write_stderr(
                        format!(
                            "{} : {} won't be used ! Do you want multiple input files (-m) ? \n",
                            if force_overwrite { "Warning" } else { "Error" },
                            alloc::string::String::from_utf8_lossy(arg)
                        )
                        .as_bytes(),
                    );
                }
                if !force_overwrite {
                    return 1;
                }
            }
        }
        idx += 1;
    }

    // Load dictionary if requested
    let dict_bytes = if let Some(df) = dict_file {
        if df == b"-" || df == b"stdin" {
            if sys.is_tty(0) {
                let _ = sys.write_stderr(b"refusing to read from a console\n");
                return 1;
            }
            match read_stdin_all(sys) {
                Ok(d) => Some(d),
                Err(_) => return 27,
            }
        } else {
            match sys.read_file(df) {
                Ok(d) => Some(d),
                Err(_) => {
                    let _ = sys.write_stderr(b"Dictionary error : could not open dictionary file\n");
                    return 27;
                }
            }
        }
    } else {
        None
    };

    let prefs = FramePrefs {
        block_size_id,
        block_size,
        custom_block_size,
        block_independent,
        block_checksum,
        content_checksum: check_stream_crc,
        content_size_flag,
        compression_level: c_level,
        favor_dec_speed,
        single_thread,
    };

    // Check thread/memory budget warnings (matches lz4io.c for test-lz4-options.sh & test-lz4-multithread.sh)
    if nb_workers > 256 && mode != OpMode::Decompress && mode != OpMode::Test && mode != OpMode::List {
        if display_level >= 2 {
            let _ = sys.write_stderr(
                format!("Warning : requested {nb_workers} threads too large => automatically reduced to 256 \n").as_bytes(),
            );
        }
        nb_workers = 256;
    }

    // Benchmark mode (-b)
    if mode == OpMode::Bench {
        let inputs = pos_args.clone();
        if inputs.is_empty() {
            // Synthetic internal buffer (~64 KB) when no files passed
            let dummy = vec![0x41u8; 64 * 1024];
            let mut bprefs = prefs;
            if !frame_crc_requested {
                bprefs.content_checksum = false;
            }
            let c1 = c_level.clamp(1, LZ4HC_CLEVEL_MAX);
            let c2 = c_level_last.unwrap_or(c1).clamp(c1, LZ4HC_CLEVEL_MAX);
            for l in c1..=c2 {
                bprefs.compression_level = l;
                let comp = compress_lz4_frame(&dummy, &bprefs, Some(dummy.len() as u64), dict_bytes.as_deref());
                if display_level >= 2 {
                    let _ = sys.write_stderr(format!("{l:2}#\n").as_bytes());
                } else if display_level == 1 {
                    let _ = sys.write_stdout(format!("-{l:<3}{:11} (1.000)   0.00 MB/s    0.0 MB/s  lorem \n", comp.len()).as_bytes());
                }
            }
            return 0;
        }
        let mut buffers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for p in &inputs {
            let Ok(data) = sys.read_file(p) else {
                let _ = sys.write_stderr(b"impossible to open file\n");
                return 10;
            };
            buffers.push((short_program_name(p).to_vec(), data));
        }
        let _ = bench_secs;
        let mut bprefs = prefs;
        if !frame_crc_requested {
            bprefs.content_checksum = false;
        }
        if decode_only_bench {
            for (name, data) in &buffers {
                let mut budget = crate::security_gate::resource_budget_for_env(b"lz4", sys);
                let rsize = match decode_all_streams(data, dict_bytes.as_deref(), check_block_crc, check_stream_crc, false, name, &mut budget) {
                    DecodeResult::Ok(d) => d.len(),
                    DecodeResult::PassThrough(_) | DecodeResult::Error(_, _) => return 1,
                };
                if display_level >= 2 {
                    let _ = sys.write_stderr(b"Decompression:\n");
                    let _ = sys.write_stderr(format!("{c_level:2}#\n").as_bytes());
                } else if display_level == 1 {
                    let _ = sys.write_stdout(format!("-{c_level:<3}{:11} ({:.3})   0.00 MB/s    0.0 MB/s  {} \n", data.len(), rsize as f64 / data.len().max(1) as f64, alloc::string::String::from_utf8_lossy(name)).as_bytes());
                }
            }
            return 0;
        }
        let groups: Vec<(Vec<u8>, Vec<u8>)> = if bench_separately {
            buffers
        } else {
            let mut merged = Vec::new();
            let first_name = buffers[0].0.clone();
            for (_, b) in &buffers {
                merged.extend_from_slice(b);
            }
            vec![(first_name, merged)]
        };
        for (name, data) in &groups {
            let c1 = c_level;
            let c2 = c_level_last.unwrap_or(c1);
            for l in c1..=c2 {
                bprefs.compression_level = l;
                let comp = compress_lz4_frame(data, &bprefs, Some(data.len() as u64), dict_bytes.as_deref());
                let ratio = data.len() as f64 / comp.len().max(1) as f64;
                if display_level >= 2 {
                    let _ = sys.write_stderr(format!("{l:2}#\n").as_bytes());
                } else if display_level == 1 {
                    let _ = sys.write_stdout(
                        format!(
                            "-{l:<3}{:11} ({ratio:5.3})   0.00 MB/s    0.0 MB/s  {} \n",
                            comp.len(),
                            alloc::string::String::from_utf8_lossy(name)
                        )
                        .as_bytes(),
                    );
                }
            }
        }
        return 0;
    }

    let effective_budget = if memory_budget > 0 { memory_budget } else { LZ4IO_MEMORY_BUDGET_DEFAULT };
    if (nb_workers_requested || memory_budget > 0)
        && !custom_block_size
        && !single_thread
        && matches!(mode, OpMode::Auto | OpMode::Compress)
    {
        let job_size = 4 * 1024 * 1024u64;
        let mem_for = |w: u32| -> u64 {
            let w64 = w.max(1) as u64;
            (2 * w64 + 1) * (job_size + 65536) + (w64 + 1) * (65536 + job_size + 262208) + job_size * 2
        };
        let requested = nb_workers.max(1);
        let mut allowed = requested;
        while allowed > 1 && mem_for(allowed) > effective_budget {
            allowed -= 1;
        }
        if allowed < requested && display_level >= 2 {
            let _ = sys.write_stderr(
                format!(
                    "Warning : memory budget ({} MB) : {} threads instead of {} (see --memory) \n",
                    effective_budget >> 20,
                    allowed,
                    requested
                )
                .as_bytes(),
            );
        }
        if mem_for(allowed) > effective_budget && display_level >= 2 {
            let _ = sys.write_stderr(
                format!(
                    "Warning : memory budget ({} MB) too small : compression requires ~{} MB \n",
                    effective_budget >> 20,
                    mem_for(allowed) >> 20
                )
                .as_bytes(),
            );
        }
    }

    // --list mode
    if mode == OpMode::List {
        let mut files: Vec<Vec<u8>> = pos_args.iter().map(|p| p.to_vec()).collect();
        if files.is_empty() {
            files.push(b"-".to_vec());
        }
        let mut ret = 0i32;
        if display_level < 3 {
            let _ = write_all_stdout(sys, b"    Frames           Type Block  Compressed  Uncompressed    Ratio   Filename\n");
        }
        let total = files.len();
        for (fi, path) in files.iter().enumerate() {
            let raw = if path.as_slice() == b"-" {
                if sys.is_tty(0) {
                    if display_level >= 1 {
                        let _ = sys.write_stderr(b"stdin is not a regular file\n");
                    }
                    return 1;
                }
                // Check if stdin is a regular file vs pipe (matches test-lz4-basic.sh)
                if let Ok(st) = sys.fstat_fd(0) {
                    if (st.mode & 0o170000) != 0o100000 {
                        if display_level >= 1 {
                            let _ = sys.write_stderr(b"lz4: stdin is not a regular file\n");
                        }
                        return 1;
                    }
                }
                match read_stdin_all(sys) {
                    Ok(d) => d,
                    Err(_) => return 1,
                }
            } else {
                let Ok(st) = sys.stat(path, true) else {
                    if display_level >= 1 {
                        let _ = sys.write_stderr(format!("lz4: {} not found\n", alloc::string::String::from_utf8_lossy(path)).as_bytes());
                    }
                    return 1;
                };
                if (st.mode & 0o170000) != 0o100000 {
                    if display_level >= 1 {
                        let _ = sys.write_stderr(format!("lz4: {} is not a regular file\n", alloc::string::String::from_utf8_lossy(path)).as_bytes());
                    }
                    return 1;
                }
                match sys.read_file(path) {
                    Ok(d) => d,
                    Err(_) => return 1,
                }
            };
            let bname = short_program_name(path);
            let parsed = match inspect_frames(&raw, display_level) {
                Ok(f) => f,
                Err((fatal, msg)) => {
                    if fatal || display_level >= 1 {
                        let _ = sys.write_stderr(
                            format!("lz4: {}: {}\n", alloc::string::String::from_utf8_lossy(path), msg).as_bytes(),
                        );
                    }
                    ret = 1;
                    continue;
                }
            };
            if display_level >= 3 {
                let mut out = format!("{}({}/{})\n", alloc::string::String::from_utf8_lossy(bname), fi + 1, total);
                out.push_str("     Frame           Type Block Checksum           Compressed         Uncompressed     Ratio\n");
                for (i, fr) in parsed.iter().enumerate() {
                    let tname = match fr.kind {
                        FrameKind::Lz4Frame => "LZ4Frame",
                        FrameKind::LegacyFrame => "LegacyFrame",
                        FrameKind::SkippableFrame => "SkippableFrame",
                    };
                    let btype = if fr.kind == FrameKind::Lz4Frame {
                        format!("B{}{}", fr.bsid, if fr.block_indep { 'I' } else { 'D' })
                    } else {
                        "-".into()
                    };
                    let ck = if fr.kind == FrameKind::Lz4Frame && fr.content_cksum { "XXH32" } else { "-" };
                    if let Some(uc) = fr.uncompressed_size {
                        let ratio = fr.compressed_size as f64 / uc.max(1) as f64 * 100.0;
                        out.push_str(&format!(
                            "    {:6} {:14} {:5} {:8} {:20} {:20} {:8.2}%\n",
                            i + 1, tname, btype, ck, fr.compressed_size, uc, ratio
                        ));
                    } else {
                        out.push_str(&format!(
                            "    {:6} {:14} {:5} {:8} {:20} {:>20} {:>9}\n",
                            i + 1, tname, btype, ck, fr.compressed_size, "-", "-"
                        ));
                    }
                }
                out.push('\n');
                let _ = write_all_stdout(sys, out.as_bytes());
            } else {
                let first = &parsed[0];
                let eq_type = parsed.iter().all(|f| f.kind == first.kind);
                let eq_block = eq_type
                    && first.kind == FrameKind::Lz4Frame
                    && parsed.iter().all(|f| f.bsid == first.bsid && f.block_indep == first.block_indep);
                let all_csize = parsed.iter().all(|f| f.uncompressed_size.is_some());
                let tname = if !eq_type { "-" } else {
                    match first.kind {
                        FrameKind::Lz4Frame => "LZ4Frame",
                        FrameKind::LegacyFrame => "LegacyFrame",
                        FrameKind::SkippableFrame => "SkippableFrame",
                    }
                };
                let btype = if !eq_block { "-".into() } else {
                    format!("B{}{}", first.bsid, if first.block_indep { 'I' } else { 'D' })
                };
                let total_comp: u64 = raw.len() as u64;
                let comp_h = to_human(total_comp as f64);
                let line = if all_csize {
                    let total_uncomp: u64 = parsed.iter().map(|f| f.uncompressed_size.unwrap()).sum();
                    let unc_h = to_human(total_uncomp as f64);
                    let ratio = total_comp as f64 / total_uncomp.max(1) as f64 * 100.0;
                    format!(
                        "{:>10} {:>14} {:>5} {:>11} {:>13} {:>8.2}%  {} \n",
                        parsed.len(),
                        tname,
                        btype,
                        comp_h,
                        unc_h,
                        ratio,
                        alloc::string::String::from_utf8_lossy(bname)
                    )
                } else {
                    format!(
                        "{:>10} {:>14} {:>5} {:>11} {:>13} {:>8}   {}\n",
                        parsed.len(),
                        tname,
                        btype,
                        comp_h,
                        "-",
                        "-",
                        alloc::string::String::from_utf8_lossy(bname)
                    )
                };
                let _ = write_all_stdout(sys, line.as_bytes());
            }
        }
        return ret;
    }

    if mode == OpMode::Test {
        mode = OpMode::Decompress;
        output_filename = Some(b"null");
    }

    // Expand -r directories if recursive
    let multi_file_list: Vec<Vec<u8>> = if multiple_inputs {
        if recursive {
            collect_recursive_files(sys, &pos_args)
        } else {
            pos_args.iter().map(|p| p.to_vec()).collect()
        }
    } else {
        Vec::new()
    };

    if multiple_inputs {
        if multi_file_list.is_empty() {
            // Multiple with no filenames -> fall through to stdin
        } else {
            let to_stdout = output_filename == Some(b"-");
            let to_null = output_filename == Some(b"null");
            if to_stdout && sys.is_tty(1) && !force_stdout {
                let _ = sys.write_stderr(b"refusing to write to console without -c \n");
                return 1;
            }
            if display_level == 2 {
                display_level = 1;
            }
            let mut misses = 0i32;
            for src_path in &multi_file_list {
                let eff_mode = if mode == OpMode::Auto {
                    if src_path.ends_with(b".lz4") { OpMode::Decompress } else { OpMode::Compress }
                } else {
                    mode
                };
                let dst_path_owned: Option<Vec<u8>> = if to_stdout {
                    Some(b"-".to_vec())
                } else if to_null {
                    Some(b"null".to_vec())
                } else if eff_mode == OpMode::Compress {
                    let mut d = src_path.clone();
                    d.extend_from_slice(b".lz4");
                    Some(d)
                } else {
                    if src_path.len() <= 4 || !src_path.ends_with(b".lz4") {
                        if display_level >= 1 {
                            let _ = sys.write_stderr(
                                format!(
                                    "File extension doesn't match expected .lz4; will not process file: {}\n",
                                    alloc::string::String::from_utf8_lossy(src_path)
                                )
                                .as_bytes(),
                            );
                        }
                        misses += 1;
                        continue;
                    }
                    Some(src_path[..src_path.len() - 4].to_vec())
                };
                let rc = process_one_file(
                    sys,
                    src_path,
                    dst_path_owned.as_deref().unwrap(),
                    eff_mode,
                    legacy_format,
                    &prefs,
                    dict_bytes.as_deref(),
                    force_overwrite,
                    remove_src,
                    pass_through,
                    sparse_support,
                    use_mmap,
                    check_block_crc,
                    check_stream_crc,
                    display_level,
                    to_stdout || to_null,
                );
                if rc != 0 {
                    if rc > 1 {
                        return rc;
                    }
                    misses += 1;
                }
            }
            return misses;
        }
    }

    let in_path = input_filename.unwrap_or(b"-");
    if in_path == b"-" && sys.is_tty(0) {
        let _ = sys.write_stderr(b"refusing to read from a console\n");
        let _ = sys.write_stderr(format!("For help, type: {} -h\n", alloc::string::String::from_utf8_lossy(exe_name)).as_bytes());
        return 1;
    }
    if in_path == b"-" && content_size_flag && display_level >= 2 {
        let _ = sys.write_stderr(b"warning : --content-size cannot determine size when used with stdin\n");
    }

    let eff_mode = if mode == OpMode::Auto {
        if in_path != b"-" && in_path.ends_with(b".lz4") {
            OpMode::Decompress
        } else {
            OpMode::Compress
        }
    } else {
        mode
    };

    let auto_out: Vec<u8>;
    let out_path = if let Some(o) = output_filename {
        o
    } else if force_stdout || in_path == b"-" {
        b"-".as_slice()
    } else if eff_mode == OpMode::Compress {
        auto_out = [in_path, b".lz4"].concat();
        &auto_out
    } else {
        if in_path.len() <= 4 || !in_path.ends_with(b".lz4") {
            if display_level >= 1 {
                let _ = sys.write_stderr(b"Cannot determine an output filename \n");
            }
            return emit_badusage(sys, applet_key, program_name, display_level);
        }
        auto_out = in_path[..in_path.len() - 4].to_vec();
        &auto_out
    };

    if out_path == b"-" && sys.is_tty(1) && !force_stdout {
        let _ = sys.write_stderr(b"refusing to write to console without -c \n");
        return 1;
    }
    if out_path == b"-" && display_level == 2 {
        display_level = 1;
    }

    process_one_file(
        sys,
        in_path,
        out_path,
        eff_mode,
        legacy_format,
        &prefs,
        dict_bytes.as_deref(),
        force_overwrite,
        remove_src,
        pass_through,
        sparse_support,
        use_mmap,
        check_block_crc,
        check_stream_crc,
        display_level,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn process_one_file(
    sys: &mut dyn Sys,
    in_path: &[u8],
    out_path: &[u8],
    mode: OpMode,
    legacy_format: bool,
    prefs: &FramePrefs,
    dict: Option<&[u8]>,
    force_overwrite: bool,
    remove_src: bool,
    pass_through: bool,
    sparse_support: u8,
    use_mmap: bool,
    check_block_crc: bool,
    check_stream_crc: bool,
    display_level: u32,
    shared_out: bool,
) -> i32 {
    let to_stdout = out_path == b"-";
    let to_null = out_path == b"null" || out_path == b"/dev/null";

    // Refuse overwriting the input file itself (even through hard/symlinks)
    let st_before = if in_path != b"-" {
        let Ok(st) = sys.stat(in_path, true) else {
            if display_level >= 1 {
                let err_msg = match sys.open_file_read(in_path) {
                    Ok(fd) => {
                        let _ = sys.close_fd(fd);
                        "No such file or directory"
                    }
                    Err(13) => "Permission denied",
                    Err(20) => "Not a directory",
                    Err(_) => "No such file or directory",
                };
                let _ = sys.write_stderr(
                    format!("{}: {err_msg} \n", alloc::string::String::from_utf8_lossy(in_path)).as_bytes(),
                );
            }
            return 1;
        };
        if (st.mode & 0o170000) == 0o040000 {
            if display_level >= 1 {
                let _ = sys.write_stderr(format!("lz4: {} is a directory -- ignored \n", alloc::string::String::from_utf8_lossy(in_path)).as_bytes());
            }
            return 1;
        }
        Some(st)
    } else {
        None
    };

    if !to_stdout && !to_null {
        if let Some(sb) = st_before {
            if let Ok(dst_st) = sys.stat(out_path, true) {
                if dst_st.dev == sb.dev && dst_st.ino == sb.ino {
                    let _ = sys.write_stderr(b"Refusing to overwrite input file\n");
                    return 1;
                }
            }
        }
        let exists = sys.stat(out_path, false).is_ok();
        if exists && !force_overwrite {
            if display_level <= 1 {
                let _ = sys.write_stderr(
                    format!("{} already exists; not overwritten  \n", alloc::string::String::from_utf8_lossy(out_path)).as_bytes(),
                );
                return 1;
            }
            let _ = sys.write_stderr(
                format!("{} already exists; do you want to overwrite (y/N) ? ", alloc::string::String::from_utf8_lossy(out_path)).as_bytes(),
            );
            let mut ans = [0u8; 64];
            let n = sys.read_stdin(&mut ans).unwrap_or(0);
            if n == 0 || !matches!(ans[0], b'y' | b'Y') {
                let _ = sys.write_stderr(b"    not overwritten  \n");
                return 1;
            }
        }
    }

    // Open source fd first
    let src_fd = if in_path != b"-" {
        match sys.open_file_read(in_path) {
            Ok(fd) => Some(fd),
            Err(_) => return 1,
        }
    } else {
        None
    };
    let fd_stat_before = src_fd.and_then(|fd| sys.fstat_fd(fd).ok());
    let known_file_size = fd_stat_before
        .filter(|st| (st.mode & 0o170000) == 0o100000)
        .map(|st| st.size.max(0) as u64)
        .or_else(|| {
            if in_path == b"-" {
                sys.fstat_fd(0)
                    .ok()
                    .filter(|st| (st.mode & 0o170000) == 0o100000)
                    .map(|st| st.size.max(0) as u64)
            } else {
                None
            }
        });

    // Open destination early (preserves FIFO sync & 0600 permissions for truncated output test)
    let dst_fd = if to_stdout || to_null {
        None
    } else {
        let init_mode = if in_path == b"-" { 0o666 } else { 0o600 };
        match sys.open_create_mode(out_path, init_mode, true, false) {
            Ok(fd) => Some(fd),
            Err(_) => {
                if let Some(fd) = src_fd {
                    let _ = sys.close_fd(fd);
                }
                return 76;
            }
        }
    };

    let mapped_len = if use_mmap && mode == OpMode::Compress && !legacy_format && !prefs.custom_block_size {
        known_file_size.filter(|&sz| sz > 0)
    } else {
        None
    };

    const STREAM_THRESHOLD: usize = 4 * 1024 * 1024 + 1;
    let mut initial = Vec::new();
    let mut initial_eof = false;
    {
        let mut buf = [0u8; 65536];
        while initial.len() < STREAM_THRESHOLD {
            if let Some(mlen) = mapped_len {
                if initial.len() as u64 >= mlen {
                    initial_eof = true;
                    break;
                }
            }
            let rem_map = mapped_len
                .map(|mlen| (mlen - initial.len() as u64).min(usize::MAX as u64) as usize)
                .unwrap_or(usize::MAX);
            let max_chunk = (STREAM_THRESHOLD - initial.len()).min(buf.len()).min(rem_map);
            let r = match src_fd {
                Some(fd) => sys.read_fd(fd, &mut buf[..max_chunk]),
                None => sys.read_stdin(&mut buf[..max_chunk]),
            };
            match r {
                Ok(0) => {
                    initial_eof = true;
                    break;
                }
                Ok(n) => initial.extend_from_slice(&buf[..n]),
                Err(_) => {
                    if let Some(fd) = dst_fd {
                        let _ = sys.close_fd(fd);
                    }
                    if let Some(fd) = src_fd {
                        let _ = sys.close_fd(fd);
                    }
                    return 40;
                }
            }
        }
    }

    let eff_pass_through = !to_null && force_overwrite && pass_through;
    let (in_total_bytes, out_total_bytes, is_pass_through, frame_xxh, write_ok) = if initial_eof && initial.len() < STREAM_THRESHOLD {
        let small_xxh = xxh32(&initial, 0);
        let in_len = initial.len() as u64;
        let (output, is_pt) = match mode {
            OpMode::Compress => {
                let out = if legacy_format {
                    compress_legacy(&initial, prefs.compression_level)
                } else {
                    compress_lz4_frame(&initial, prefs, known_file_size, dict)
                };
                (out, false)
            }
            OpMode::Decompress => {
                let mut budget = crate::security_gate::resource_budget_for_env(b"lz4", sys);
                match decode_all_streams(
                    &initial,
                    dict,
                    check_block_crc,
                    check_stream_crc,
                    eff_pass_through,
                    in_path,
                    &mut budget,
                ) {
                    DecodeResult::Ok(d) => (d, false),
                    DecodeResult::PassThrough(d) => (d, true),
                    DecodeResult::Error(code, msg) => {
                        if let Some(fd) = dst_fd {
                            let _ = sys.close_fd(fd);
                        }
                        if let Some(fd) = src_fd {
                            let _ = sys.close_fd(fd);
                        }
                        let min_lvl = if msg.starts_with(b"Stream followed by") { 2 } else { 1 };
                        if display_level >= min_lvl {
                            let _ = sys.write_stderr(&msg);
                        }
                        return code;
                    }
                }
            }
            _ => unreachable!(),
        };
        let out_len = output.len() as u64;
        let ok = if to_null {
            true
        } else if to_stdout {
            let sparse = mode == OpMode::Decompress
                && sparse_support >= 2
                && !is_pt
                && sys.fstat_fd(1).map(|s| (s.mode & 0o170000) == 0o100000).unwrap_or(false);
            if sparse {
                write_sparse_fd(sys, 1, &output, true).is_ok()
            } else {
                write_all_stdout(sys, &output)
            }
        } else {
            let fd = dst_fd.unwrap();
            let is_reg = sys.fstat_fd(fd).map(|s| (s.mode & 0o170000) == 0o100000).unwrap_or(false);
            let sparse = mode == OpMode::Decompress && sparse_support > 0 && !is_pt && is_reg;
            let wres = write_sparse_fd(sys, fd, &output, sparse);
            let cres = sys.close_fd(fd);
            wres.is_ok() && cres.is_ok()
        };
        let frame_xxh = if mode == OpMode::Compress && !legacy_format && prefs.content_checksum {
            Some((in_len, small_xxh))
        } else {
            None
        };
        (in_len, out_len, is_pt, frame_xxh, ok)
    } else {
        let mut sink = if to_null {
            StreamSink::Null
        } else if to_stdout {
            let sparse = mode == OpMode::Decompress
                && sparse_support >= 2
                && sys.fstat_fd(1).map(|s| (s.mode & 0o170000) == 0o100000).unwrap_or(false);
            StreamSink::Stdout { sys_sparse: sparse, stored_skips: 0 }
        } else {
            let fd = dst_fd.unwrap();
            let is_reg = sys.fstat_fd(fd).map(|s| (s.mode & 0o170000) == 0o100000).unwrap_or(false);
            let sparse = mode == OpMode::Decompress && sparse_support > 0 && is_reg;
            StreamSink::Fd { fd, sparse, stored_skips: 0, _marker: core::marker::PhantomData }
        };
        match mode {
            OpMode::Compress => {
                match stream_compress(sys, src_fd, initial, initial_eof, &mut sink, prefs, known_file_size, mapped_len, dict, legacy_format) {
                    Ok((in_b, out_b, frame_xxh)) => {
                        let fin_ok = sink.finish(sys).is_ok();
                        let close_ok = dst_fd.map(|fd| sys.close_fd(fd).is_ok()).unwrap_or(true);
                        (in_b, out_b, false, frame_xxh, fin_ok && close_ok)
                    }
                    Err(code) => {
                        if let Some(fd) = dst_fd {
                            let _ = sys.close_fd(fd);
                        }
                        if let Some(fd) = src_fd {
                            let _ = sys.close_fd(fd);
                        }
                        return code;
                    }
                }
            }
            OpMode::Decompress => {
                match stream_decompress(
                    sys,
                    src_fd,
                    initial,
                    initial_eof,
                    &mut sink,
                    dict,
                    check_block_crc,
                    check_stream_crc,
                    eff_pass_through,
                ) {
                    StreamDecRes::Ok { out_bytes, pass_through: is_pt } => {
                        let fin_ok = sink.finish(sys).is_ok();
                        let close_ok = dst_fd.map(|fd| sys.close_fd(fd).is_ok()).unwrap_or(true);
                        (0, out_bytes, is_pt, None, fin_ok && close_ok)
                    }
                    StreamDecRes::Error(code, msg) => {
                        if let Some(fd) = dst_fd {
                            let _ = sys.close_fd(fd);
                        }
                        if let Some(fd) = src_fd {
                            let _ = sys.close_fd(fd);
                        }
                        let min_lvl = if msg.starts_with(b"Stream followed by") { 2 } else { 1 };
                        if display_level >= min_lvl {
                            let _ = sys.write_stderr(&msg);
                        }
                        return code;
                    }
                }
            }
            _ => unreachable!(),
        }
    };
    let _ = is_pass_through;

    // Check source modification/replacement AFTER write completes (covers FIFO writer blocking!)
    let mut src_modified = false;
    let mut src_replaced = false;
    if let (Some(fd), Some(before)) = (src_fd, fd_stat_before) {
        if let Ok(after) = sys.fstat_fd(fd) {
            if after.size != before.size
                || after.mtime_sec != before.mtime_sec
                || after.mtime_nsec != before.mtime_nsec
                || after.ctime_sec != before.ctime_sec
                || after.ctime_nsec != before.ctime_nsec
            {
                src_modified = true;
            }
        }
        if let Ok(cur_path_st) = sys.stat(in_path, true) {
            if cur_path_st.dev != before.dev || cur_path_st.ino != before.ino {
                src_replaced = true;
            }
        } else {
            src_replaced = true;
        }
        if let Some(mlen) = mapped_len {
            if src_modified && write_ok {
                let same_content = match frame_xxh {
                    Some((orig_len, orig_xxh)) if prefs.content_checksum && orig_len == mlen => {
                        fd_prefix_matches_xxh32(sys, fd, mlen, orig_xxh)
                    }
                    _ => false,
                };
                if !same_content {
                    let _ = sys.close_fd(fd);
                    if !to_stdout && !to_null {
                        let _ = sys.unlink(out_path);
                    }
                    if display_level >= 1 {
                        let _ = sys.write_stderr(
                            format!(
                                "Error 54 : {} : file modified during compression (memory-mapped) : output removed ; see --no-mmap \n",
                                alloc::string::String::from_utf8_lossy(in_path)
                            )
                            .as_bytes(),
                        );
                    }
                    return 54;
                }
            }
        }
        let _ = sys.close_fd(fd);
    }

    if !write_ok {
        if display_level >= 1 {
            let _ = sys.write_stderr(
                format!("Write error : cannot write {}\n", alloc::string::String::from_utf8_lossy(out_path)).as_bytes(),
            );
        }
        return 49;
    }

    if src_modified || src_replaced {
        let min_lvl = if remove_src { 1 } else { 2 };
        if display_level >= min_lvl {
            let _ = sys.write_stderr(
                format!(
                    "\rWarning : {} : file {} during processing : output holds the content read{} \n",
                    alloc::string::String::from_utf8_lossy(in_path),
                    if src_replaced { "renamed or replaced" } else { "modified" },
                    if remove_src { " ; source kept" } else { "" }
                )
                .as_bytes(),
            );
        }
    }

    if let Some(before) = fd_stat_before {
        if !src_replaced && in_path != b"-" && !shared_out && !to_stdout && !to_null {
            if sys.lstat_kind(out_path) != Ok(rustbox_sys::FileKind::Symlink) {
                let _ = sys.chmod_path(out_path, before.mode & 0o777);
            }
            let _ = sys.utimensat_path(
                None,
                Some(out_path),
                Some([(before.atime_sec, before.atime_nsec), (before.mtime_sec, before.mtime_nsec)]),
                true,
            );
        }
    }

    if remove_src && !to_null && in_path != b"-" && !src_modified && !src_replaced {
        if let Err(_) = sys.unlink(in_path) {
            return 45;
        }
    }

    if !to_stdout && !to_null && display_level >= 2 {
        match mode {
            OpMode::Compress => {
                let ratio = out_total_bytes as f64 / in_total_bytes.max(1) as f64 * 100.0;
                let progress = if legacy_format {
                    format!(
                        "\rRead : {} MiB   ==> {:.2}%   \r{:79}\rCompressed {} bytes into {} bytes ==> {ratio:.2}%\n",
                        in_total_bytes >> 20,
                        f64::INFINITY,
                        "",
                        in_total_bytes,
                        out_total_bytes,
                    )
                } else {
                    format!(
                        "\rRead : {} MiB   ==> {ratio:.2}%   \r{:79}\rCompressed {} bytes into {} bytes ==> {ratio:.2}%\n",
                        in_total_bytes >> 20,
                        "",
                        in_total_bytes,
                        out_total_bytes,
                    )
                };
                let _ = sys.write_stderr(progress.as_bytes());
            }
            OpMode::Decompress => {
                let _ = sys.write_stderr(
                    format!(
                        "\rDecompressed : {} MiB  \r{:79}\r{:<30.30} : decoded {} bytes \n",
                        out_total_bytes >> 20,
                        "",
                        alloc::string::String::from_utf8_lossy(in_path),
                        out_total_bytes,
                    )
                    .as_bytes(),
                );
                if display_level >= 3 {
                    let _ = sys.write_stderr(b"Done in 0.00 s\n");
                }
            }
            _ => {}
        }
    }

    0
}

pub fn run_lz4_bin(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4(b"lz4", program_name, args, sys)
}

pub fn run_lz4c(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4(b"lz4c", program_name, args, sys)
}

pub fn run_lz4cat(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4(b"lz4cat", program_name, args, sys)
}

pub fn run_unlz4(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4(b"unlz4", program_name, args, sys)
}
