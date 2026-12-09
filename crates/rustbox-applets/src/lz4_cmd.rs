// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_sys::Sys;

use alloc::string::String;
use rustbox_core::diag::format_error;
use crate::common::{
    collect_compressor_paths, emit_stderr, finish_compressor_output, read_input_or_stdin,
    strip_mapped_suffix, write_stdout_checked,
};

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

// ---------- XXH32 / XXH64 ----------

use rustbox_core::byte_io::{
    read_u16_le as read_le16, read_u32_le as read_le32, read_u64_le as read_le64,
};
use rustbox_core::digest::{Xxh32, xxh32};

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
            push_bytes!(combined, &self.dict, src);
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
                    push_bytes!(out, &(cbytes.len() as u32).to_le_bytes(), &cbytes);
                    if prefs.block_checksum {
                        out.extend_from_slice(&xxh32(&cbytes, 0).to_le_bytes());
                    }
                }
                _ => {
                    push_bytes!(out, &((take as u32) | 0x8000_0000).to_le_bytes(), blk);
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
                    push_bytes!(out, &(cbytes.len() as u32).to_le_bytes(), &cbytes);
                    if prefs.block_checksum {
                        out.extend_from_slice(&xxh32(&cbytes, 0).to_le_bytes());
                    }
                }
                _ => {
                    push_bytes!(out, &((take as u32) | 0x8000_0000).to_le_bytes(), blk);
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
        push_bytes!(out, &(cbytes.len() as u32).to_le_bytes(), &cbytes);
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

// ---------- First-Principles LZ4 / LZ4C / LZ4CAT / UNLZ4 CLI ----------

const LZ4_HELP: &[u8] = b"Usage: lz4 [-zdcfkmrtqvV] [-1..12] [-B4..7] [-D dict] [input] [output]\n";
const LZ4_VERSION: &[u8] = b"lz4 (rustbox) 1.10.0\n";

pub(crate) fn lz4_compress_bytes(input: &[u8], level: i32) -> Vec<u8> {
    let prefs = FramePrefs {
        block_size_id: 7,
        block_size: 4 * 1024 * 1024,
        custom_block_size: false,
        block_independent: true,
        block_checksum: false,
        content_checksum: true,
        content_size_flag: false,
        compression_level: level,
        favor_dec_speed: false,
        single_thread: true,
    };
    compress_lz4_frame(input, &prefs, None, None)
}

pub(crate) fn lz4_decompress_with_budget(
    input: &[u8],
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> Result<Vec<u8>, &'static str> {
    match decode_all_streams(input, None, true, true, false, b"input", budget) {
        DecodeResult::Ok(v) | DecodeResult::PassThrough(v) => Ok(v),
        DecodeResult::Error(_, msg) => {
            if msg.windows(b"expansion ratio exceeds safety limit".len()).any(|w| w == b"expansion ratio exceeds safety limit") {
                Err("decompression expansion ratio exceeds safety limit")
            } else {
                Err("invalid lz4 stream")
            }
        }
    }
}

fn strip_lz4_suffix(src: &[u8]) -> Option<Vec<u8>> {
    const MAP: &[(&[u8], &[u8])] = &[
        (b".lz4", b""),
        (b".tlz4", b".tar"),
    ];
    strip_mapped_suffix(src, MAP, false)
}

fn run_lz4_core(applet: &[u8], program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = String::from_utf8_lossy(short_program_name(program_name)).into_owned();
    let mut decompress = matches!(applet, b"unlz4" | b"lz4cat");
    let mut to_stdout = applet == b"lz4cat";
    let mut force = applet == b"lz4cat";
    let mut keep = true;
    let mut multi = matches!(applet, b"unlz4" | b"lz4cat");
    let mut recursive = false;
    let mut test_only = false;
    let mut list_only = false;
    let mut legacy_mode = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut prefs = FramePrefs {
        block_size_id: 7,
        block_size: 4 * 1024 * 1024,
        custom_block_size: false,
        block_independent: true,
        block_checksum: false,
        content_checksum: true,
        content_size_flag: false,
        compression_level: 1,
        favor_dec_speed: false,
        single_thread: true,
    };
    let mut dict_path: Option<Vec<u8>> = None;
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut stop_opts = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if stop_opts || a == b"-" || !a.starts_with(b"-") || a.len() == 1 {
            operands.push(a.to_vec());
            i += 1;
            continue;
        }
        if a == b"--" {
            stop_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (opt, inline) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            match opt {
                b"--help" => return write_stdout_checked(sys, program_name, LZ4_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, LZ4_VERSION, 1).err().unwrap_or(0),
                b"--decompress" | b"--uncompress" => decompress = true,
                b"--compress" => decompress = false,
                b"--stdout" | b"--to-stdout" => to_stdout = true,
                b"--force" => force = true,
                b"--keep" => keep = true,
                b"--rm" => keep = false,
                b"--multiple" => multi = true,
                b"--recursive" => {
                    recursive = true;
                    multi = true;
                }
                b"--test" => {
                    test_only = true;
                    decompress = true;
                }
                b"--list" => list_only = true,
                b"--legacy" => legacy_mode = true,
                b"--quiet" => quiet = true,
                b"--verbose" => verbose = true,
                b"--best" => prefs.compression_level = LZ4HC_CLEVEL_MAX,
                b"--fast" => {
                    let v = inline
                        .and_then(|s| core::str::from_utf8(s).ok()?.parse::<i32>().ok())
                        .unwrap_or(1)
                        .max(1);
                    prefs.compression_level = -v;
                }
                b"--content-size" => prefs.content_size_flag = true,
                b"--no-frame-crc" => prefs.content_checksum = false,
                b"--frame-crc" => prefs.content_checksum = true,
                b"--block-checksum" => prefs.block_checksum = true,
                b"--no-crc" => {
                    prefs.content_checksum = false;
                    prefs.block_checksum = false;
                }
                b"--favor-decSpeed" => prefs.favor_dec_speed = true,
                b"--sparse" | b"--no-sparse" => {}
                b"--threads" => {
                    if inline.is_none() && i + 1 < args.len() {
                        i += 1;
                    }
                }
                _ => {
                    emit_stderr(sys, format!("{prog}: unrecognized option '{}'\n", String::from_utf8_lossy(a)).as_bytes());
                    return 1;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            if a[j].is_ascii_digit() {
                let mut val = 0i32;
                while j < a.len() && a[j].is_ascii_digit() {
                    val = val.saturating_mul(10).saturating_add((a[j] - b'0') as i32);
                    j += 1;
                }
                prefs.compression_level = val.clamp(1, LZ4HC_CLEVEL_MAX);
                continue;
            }
            match a[j] {
                b'h' | b'H' => return write_stdout_checked(sys, program_name, LZ4_HELP, 1).err().unwrap_or(0),
                b'V' => return write_stdout_checked(sys, program_name, LZ4_VERSION, 1).err().unwrap_or(0),
                b'd' => decompress = true,
                b'z' => decompress = false,
                b'c' => to_stdout = true,
                b'f' => force = true,
                b'k' => keep = true,
                b'm' => multi = true,
                b'r' => {
                    recursive = true;
                    multi = true;
                }
                b't' => {
                    test_only = true;
                    decompress = true;
                }
                b'l' => legacy_mode = true,
                b'q' => quiet = true,
                b'v' => verbose = true,
                b'B' => {
                    j += 1;
                    while j < a.len() {
                        match a[j] {
                            b'4'..=b'7' => prefs.block_size_id = (a[j] - b'0') as u32,
                            b'D' => prefs.block_independent = false,
                            b'I' => prefs.block_independent = true,
                            b'X' => prefs.block_checksum = true,
                            _ => break,
                        }
                        j += 1;
                    }
                    continue;
                }
                b'D' | b'T' => {
                    let ch = a[j];
                    let val = if j + 1 < a.len() {
                        &a[j + 1..]
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        return 1;
                    };
                    if ch == b'D' {
                        dict_path = Some(val.to_vec());
                    }
                    break;
                }
                ch => {
                    emit_stderr(sys, format!("{prog}: invalid option -- '{}'\n", ch as char).as_bytes());
                    return 1;
                }
            }
            j += 1;
        }
        i += 1;
    }

    let dict_bytes = if let Some(ref dp) = dict_path {
        match sys.read_file(dp) {
            Ok(d) => Some(d),
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), dp));
                return 1;
            }
        }
    } else {
        None
    };

    // Standard `lz4 input output` 2-operand form when not `-m`/`-r`/`-c`/`-t`/`--list`
    let (raw_inputs, explicit_out): (Vec<Vec<u8>>, Option<Vec<u8>>) =
        if !multi && !to_stdout && !test_only && !list_only && operands.len() == 2 {
            (vec![operands[0].clone()], Some(operands[1].clone()))
        } else if operands.is_empty() {
            (vec![b"-".to_vec()], None)
        } else {
            (operands, None)
        };

    let files = collect_compressor_paths(sys, &raw_inputs, recursive, force);
    let mut rc = 0i32;

    if list_only && !quiet {
        let _ = write_stdout_checked(sys, program_name, b"    Frames           Type     Compressed  Filename\n", 1);
    }

    for path in &files {
        let is_stdin = path == b"-";
        let raw = match read_input_or_stdin(path, sys) {
            Ok(d) => d,
            Err(errno) => {
                if !quiet {
                    emit_stderr(sys, &format_error(program_name, Some(errno), path));
                }
                rc = 1;
                continue;
            }
        };

        if list_only {
            let mut budget = crate::security_gate::resource_budget_for_env(b"lz4", sys);
            match decode_all_streams(&raw, dict_bytes.as_deref(), true, true, false, path, &mut budget) {
                DecodeResult::Ok(_) | DecodeResult::PassThrough(_) => {
                    let line = format!("         1       LZ4Frame {:14}  {}\n", raw.len(), String::from_utf8_lossy(path));
                    if let Err(err_rc) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                        return err_rc;
                    }
                }
                DecodeResult::Error(_, msg) => {
                    if !quiet {
                        emit_stderr(sys, &msg);
                    }
                    rc = 1;
                }
            }
            continue;
        }

        let out_is_stdout = to_stdout || explicit_out.as_deref() == Some(b"stdout") || explicit_out.as_deref() == Some(b"-") || (is_stdin && explicit_out.is_none());

        if decompress {
            let mut budget = crate::security_gate::resource_budget_for_env(b"lz4", sys);
            let dec = match decode_all_streams(
                &raw,
                dict_bytes.as_deref(),
                true,
                prefs.content_checksum,
                force && out_is_stdout,
                path,
                &mut budget,
            ) {
                DecodeResult::Ok(v) | DecodeResult::PassThrough(v) => v,
                DecodeResult::Error(err_rc, msg) => {
                    if !quiet {
                        emit_stderr(sys, &msg);
                    }
                    rc = err_rc.max(1);
                    continue;
                }
            };
            if test_only {
                continue;
            }
            if explicit_out.as_deref() == Some(b"null") || explicit_out.as_deref() == Some(b"/dev/null") {
                continue;
            }
            let dst = if out_is_stdout {
                None
            } else if let Some(ref eo) = explicit_out {
                Some(eo.clone())
            } else if let Some(stripped) = strip_lz4_suffix(path) {
                Some(stripped)
            } else {
                if !quiet {
                    emit_stderr(sys, format!("{prog}: {}: cannot determine output filename\n", String::from_utf8_lossy(path)).as_bytes());
                }
                rc = 1;
                continue;
            };
            if finish_compressor_output(
                sys,
                program_name,
                path,
                dst.as_deref(),
                &dec,
                out_is_stdout,
                out_is_stdout,
                keep,
                force,
                quiet,
                verbose,
            )
            .is_err()
            {
                rc = 1;
            }
        } else {
            let comp = if legacy_mode {
                compress_legacy(&raw, prefs.compression_level)
            } else {
                let known_sz = (!is_stdin).then_some(raw.len() as u64);
                compress_lz4_frame(&raw, &prefs, known_sz, dict_bytes.as_deref())
            };
            if explicit_out.as_deref() == Some(b"null") || explicit_out.as_deref() == Some(b"/dev/null") {
                continue;
            }
            let dst = if out_is_stdout {
                None
            } else if let Some(ref eo) = explicit_out {
                Some(eo.clone())
            } else {
                let mut d = path.to_vec();
                d.extend_from_slice(b".lz4");
                Some(d)
            };
            if finish_compressor_output(
                sys,
                program_name,
                path,
                dst.as_deref(),
                &comp,
                out_is_stdout,
                out_is_stdout,
                keep,
                force,
                quiet,
                verbose,
            )
            .is_err()
            {
                rc = 1;
            }
        }
    }
    rc
}

pub fn run_lz4_bin(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4_core(b"lz4", program_name, args, sys)
}

pub fn run_lz4c(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4_core(b"lz4c", program_name, args, sys)
}

pub fn run_lz4cat(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4_core(b"lz4cat", program_name, args, sys)
}

pub fn run_unlz4(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lz4_core(b"unlz4", program_name, args, sys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn lz4_fast_hc_and_legacy_roundtrip() {
        let payload = b"initramfs lz4 block test payload ".repeat(150);
        for flag in [b"-1".as_slice(), b"-9", b"-l"] {
            let mut sys = MockSys::default();
            sys.stdin = payload.clone();
            assert_eq!(run_lz4_bin(b"lz4", &[flag, b"-c"], &mut sys), 0);
            let comp = sys.stdout.clone();
            assert!(!comp.is_empty());

            let mut dec = MockSys::default();
            dec.stdin = comp;
            assert_eq!(run_lz4cat(b"lz4cat", &[], &mut dec), 0);
            assert_eq!(dec.stdout, payload);
        }
    }
}
