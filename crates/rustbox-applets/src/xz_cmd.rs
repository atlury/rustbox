// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rustbox_sys::Sys;

use rustbox_core::digest::sha256;
use crate::wave31_catalog::{apply_prog_subst, lookup_wave31_doc, OverlaySys};

const XZ_HEADER_MAGIC: &[u8; 6] = b"\xFD7zXZ\x00";
const XZ_FOOTER_MAGIC: &[u8; 2] = b"YZ";

const FILTER_LZMA2: u64 = 0x21;
const FILTER_DELTA: u64 = 0x03;
const FILTER_X86: u64 = 0x04;
const FILTER_POWERPC: u64 = 0x05;
const FILTER_IA64: u64 = 0x06;
const FILTER_ARM: u64 = 0x07;
const FILTER_ARMTHUMB: u64 = 0x08;
const FILTER_SPARC: u64 = 0x09;
const FILTER_ARM64: u64 = 0x0A;
const FILTER_RISCV: u64 = 0x0B;

const XZ_VLI_MAX: u64 = (1u64 << 63) - 1;
const XZ_UNPADDED_MIN: u64 = 5;
const XZ_UNPADDED_MAX: u64 = XZ_VLI_MAX & !3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckType {
    None,
    Crc32,
    Crc64,
    Sha256,
    Unsupported(u8),
}

impl CheckType {
    fn from_id(id: u8) -> Result<Self, &'static str> {
        match id {
            0 => Ok(Self::None),
            1 => Ok(Self::Crc32),
            4 => Ok(Self::Crc64),
            10 => Ok(Self::Sha256),
            2 | 3 | 5..=9 | 11..=15 => Ok(Self::Unsupported(id)),
            _ => Err("Unsupported check type"),
        }
    }

    fn id(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Crc32 => 1,
            Self::Crc64 => 4,
            Self::Sha256 => 10,
            Self::Unsupported(id) => id,
        }
    }

    fn is_supported(self) -> bool {
        !matches!(self, Self::Unsupported(_))
    }

    fn size(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32 | Self::Unsupported(2 | 3) => 4,
            Self::Crc64 | Self::Unsupported(5 | 6) => 8,
            Self::Unsupported(7..=9) => 16,
            Self::Sha256 | Self::Unsupported(11 | 12) => 32,
            Self::Unsupported(13..=15) => 64,
            Self::Unsupported(_) => 0,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Crc32 => "CRC32",
            Self::Crc64 => "CRC64",
            Self::Sha256 => "SHA-256",
            Self::Unsupported(_) => "Unknown",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FormatMode {
    Auto,
    Xz,
    Lzma,
    Lzip,
    Raw,
}

// ---- CRC32 / CRC64 / SHA-256 ----

fn crc32_table_entry(idx: u8) -> u32 {
    let mut c = idx as u32;
    for _ in 0..8 {
        c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
    }
    c
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = crc32_table_entry(((c ^ (b as u32)) & 0xFF) as u8) ^ (c >> 8);
    }
    !c
}

fn crc64(data: &[u8]) -> u64 {
    const POLY: u64 = 0xC96C_5795_D787_0F42;
    let mut c = 0xFFFF_FFFF_FFFF_FFFFu64;
    for &b in data {
        c ^= b as u64;
        for _ in 0..8 {
            c = if (c & 1) != 0 { (c >> 1) ^ POLY } else { c >> 1 };
        }
    }
    !c
}

fn compute_check(ck: CheckType, data: &[u8]) -> Vec<u8> {
    match ck {
        CheckType::None | CheckType::Unsupported(_) => Vec::new(),
        CheckType::Crc32 => crc32(data).to_le_bytes().to_vec(),
        CheckType::Crc64 => crc64(data).to_le_bytes().to_vec(),
        CheckType::Sha256 => sha256(data).to_vec(),
    }
}

// ---- VLI helpers ----

fn encode_vli(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_vli(src: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut res = 0u64;
    for shift in (0..63).step_by(7) {
        if *pos >= src.len() {
            return Err("truncated vli");
        }
        let b = src[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            if shift > 0 && b == 0 {
                return Err("non-minimal vli");
            }
            return Ok(res);
        }
    }
    Err("vli overflow")
}

// ---- Range Coder & Probabilities ----

const RC_BIT_MODEL_TOTAL_BITS: u32 = 11;
const RC_BIT_MODEL_TOTAL: u16 = 1 << RC_BIT_MODEL_TOTAL_BITS; // 2048
const RC_PROB_INIT: u16 = RC_BIT_MODEL_TOTAL / 2; // 1024
const RC_MOVE_BITS: u32 = 5;
const RC_TOP_VALUE: u32 = 1 << 24;
const RC_SHIFT_BITS: u32 = 8;
const RC_MOVE_REDUCING_BITS: u32 = 4;
const RC_BIT_PRICE_SHIFT_BITS: u32 = 4;
const RC_INFINITY_PRICE: u32 = 1 << 30;

const RC_PRICES: [u8; 128] = [
    128, 103, 91, 84, 78, 73, 69, 66, 63, 61, 58, 56, 54, 52, 51, 49,
    48, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 34, 33,
    32, 31, 31, 30, 29, 29, 28, 28, 27, 26, 26, 25, 25, 24, 24, 23,
    23, 22, 22, 22, 21, 21, 20, 20, 19, 19, 19, 18, 18, 17, 17, 17,
    16, 16, 16, 15, 15, 15, 14, 14, 14, 13, 13, 13, 12, 12, 12, 11,
    11, 11, 11, 10, 10, 10, 10, 9, 9, 9, 9, 8, 8, 8, 8, 7,
    7, 7, 7, 6, 6, 6, 6, 5, 5, 5, 5, 5, 4, 4, 4, 4,
    3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
];

#[inline]
fn rc_bit_price(prob: u16, bit: u32) -> u32 {
    let mask = if bit == 0 { 0u32 } else { (RC_BIT_MODEL_TOTAL as u32) - 1 };
    RC_PRICES[(((prob as u32) ^ mask) >> RC_MOVE_REDUCING_BITS) as usize] as u32
}

#[inline]
fn rc_bit_0_price(prob: u16) -> u32 {
    RC_PRICES[(prob >> RC_MOVE_REDUCING_BITS) as usize] as u32
}

#[inline]
fn rc_bit_1_price(prob: u16) -> u32 {
    RC_PRICES[((prob ^ (RC_BIT_MODEL_TOTAL - 1)) >> RC_MOVE_REDUCING_BITS) as usize] as u32
}

fn rc_bittree_price(probs: &[u16], bit_levels: u32, mut symbol: u32) -> u32 {
    let mut price = 0u32;
    symbol += 1u32 << bit_levels;
    loop {
        let bit = symbol & 1;
        symbol >>= 1;
        price += rc_bit_price(probs[symbol as usize], bit);
        if symbol == 1 {
            break;
        }
    }
    price
}

fn rc_bittree_reverse_price(probs: &[u16], mut bit_levels: u32, mut symbol: u32) -> u32 {
    let mut price = 0u32;
    let mut model_index = 1usize;
    loop {
        let bit = symbol & 1;
        symbol >>= 1;
        price += rc_bit_price(probs[model_index], bit);
        model_index = (model_index << 1) + (bit as usize);
        bit_levels -= 1;
        if bit_levels == 0 {
            break;
        }
    }
    price
}

#[derive(Clone, Copy)]
enum RcSym {
    Bit0(usize),
    Bit1(usize),
    Direct0,
    Direct1,
    Flush,
}

// Indices inside flat probability array inside LzmaEncoder so everything is 100% safe & index-based
struct RangeEncoder {
    low: u64,
    cache_size: u64,
    range: u32,
    cache: u8,
    pending: Vec<RcSym>,
    out: Vec<u8>,
}

impl RangeEncoder {
    fn new() -> Self {
        Self {
            low: 0,
            cache_size: 1,
            range: u32::MAX,
            cache: 0,
            pending: Vec::with_capacity(64),
            out: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.low = 0;
        self.cache_size = 1;
        self.range = u32::MAX;
        self.cache = 0;
        self.pending.clear();
        self.out.clear();
    }

    #[inline]
    fn push_bit(&mut self, prob_idx: usize, bit: u32) {
        if bit == 0 {
            self.pending.push(RcSym::Bit0(prob_idx));
        } else {
            self.pending.push(RcSym::Bit1(prob_idx));
        }
    }

    #[inline]
    fn push_bittree(&mut self, base: usize, mut bit_count: u32, symbol: u32) {
        let mut model_index = 1usize;
        while bit_count != 0 {
            bit_count -= 1;
            let bit = (symbol >> bit_count) & 1;
            self.push_bit(base + model_index, bit);
            model_index = (model_index << 1) + (bit as usize);
        }
    }

    #[inline]
    fn push_bittree_reverse(&mut self, base: usize, mut bit_count: u32, mut symbol: u32) {
        let mut model_index = 1usize;
        while bit_count != 0 {
            let bit = symbol & 1;
            symbol >>= 1;
            self.push_bit(base + model_index, bit);
            model_index = (model_index << 1) + (bit as usize);
            bit_count -= 1;
        }
    }

    #[inline]
    fn push_direct(&mut self, value: u32, mut bit_count: u32) {
        while bit_count != 0 {
            bit_count -= 1;
            if ((value >> bit_count) & 1) == 0 {
                self.pending.push(RcSym::Direct0);
            } else {
                self.pending.push(RcSym::Direct1);
            }
        }
    }

    fn push_flush(&mut self) {
        for _ in 0..5 {
            self.pending.push(RcSym::Flush);
        }
    }

    #[inline]
    fn shift_low(&mut self) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add((self.low >> 32) as u8));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low >> 24) & 0xFF) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << RC_SHIFT_BITS;
    }

    fn encode(&mut self, probs: &mut [u16]) {
        for i in 0..self.pending.len() {
            if self.range < RC_TOP_VALUE {
                self.shift_low();
                self.range <<= RC_SHIFT_BITS;
            }
            match self.pending[i] {
                RcSym::Bit0(idx) => {
                    let p = probs[idx];
                    self.range = (self.range >> RC_BIT_MODEL_TOTAL_BITS) * (p as u32);
                    probs[idx] = p + ((RC_BIT_MODEL_TOTAL - p) >> RC_MOVE_BITS);
                }
                RcSym::Bit1(idx) => {
                    let p = probs[idx];
                    let bound = (p as u32) * (self.range >> RC_BIT_MODEL_TOTAL_BITS);
                    self.low += bound as u64;
                    self.range -= bound;
                    probs[idx] = p - (p >> RC_MOVE_BITS);
                }
                RcSym::Direct0 => {
                    self.range >>= 1;
                }
                RcSym::Direct1 => {
                    self.range >>= 1;
                    self.low += self.range as u64;
                }
                RcSym::Flush => {
                    self.range = u32::MAX;
                    self.shift_low();
                }
            }
        }
        self.pending.clear();
    }

    fn pending_out_bytes(&self) -> usize {
        self.out.len() + self.cache_size as usize + 4
    }
}

// ---- LZMA Constants & Options ----

const STATES: usize = 12;
const POS_STATES_MAX: usize = 16;
const MATCH_LEN_MIN: usize = 2;
const LEN_LOW_BITS: u32 = 3;
const LEN_LOW_SYMBOLS: usize = 1 << LEN_LOW_BITS; // 8
const LEN_MID_BITS: u32 = 3;
const LEN_MID_SYMBOLS: usize = 1 << LEN_MID_BITS; // 8
const LEN_HIGH_BITS: u32 = 8;
const LEN_HIGH_SYMBOLS: usize = 1 << LEN_HIGH_BITS; // 256
const LEN_SYMBOLS: usize = LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS + LEN_HIGH_SYMBOLS; // 272
const MATCH_LEN_MAX: usize = MATCH_LEN_MIN + LEN_SYMBOLS - 1; // 273

const DIST_STATES: usize = 4;
const DIST_SLOT_BITS: u32 = 6;
const DIST_SLOTS: usize = 1 << DIST_SLOT_BITS; // 64
const DIST_MODEL_START: u32 = 4;
const DIST_MODEL_END: u32 = 14;
const FULL_DISTANCES: usize = 1 << (DIST_MODEL_END / 2); // 128
const ALIGN_BITS: u32 = 4;
const ALIGN_SIZE: usize = 1 << ALIGN_BITS; // 16
const ALIGN_MASK: u32 = ALIGN_SIZE as u32 - 1;
const REPS: usize = 4;
const OPTS: usize = 4096;
const LITERAL_CODER_SIZE: usize = 0x300;
const LITERAL_CODERS_MAX: usize = 1 << 4;

const HASH_2_SIZE: usize = 1 << 10;
const HASH_3_SIZE: usize = 1 << 16;

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum MatchFinderKind {
    Hc3,
    Hc4,
    Bt2,
    Bt3,
    Bt4,
}

#[derive(Clone, Copy)]
struct LzmaOptions {
    dict_size: u32,
    lc: u32,
    lp: u32,
    pb: u32,
    fast_mode: bool,
    mf: MatchFinderKind,
    nice_len: u32,
    depth: u32,
}

fn lzma_preset(preset: u32, extreme: bool) -> LzmaOptions {
    let level = preset.min(9) as usize;
    const DICT_POW2: [u8; 10] = [18, 20, 21, 22, 22, 23, 23, 24, 25, 26];
    let dict_size = 1u32 << DICT_POW2[level];
    let (mut fast_mode, mut mf, mut nice_len, mut depth) = if level <= 3 {
        const DEPTHS: [u32; 4] = [4, 8, 24, 48];
        (
            true,
            if level == 0 { MatchFinderKind::Hc3 } else { MatchFinderKind::Hc4 },
            if level <= 1 { 128 } else { 273 },
            DEPTHS[level],
        )
    } else {
        (
            false,
            MatchFinderKind::Bt4,
            if level == 4 { 16 } else if level == 5 { 32 } else { 64 },
            0,
        )
    };
    if extreme {
        fast_mode = false;
        mf = MatchFinderKind::Bt4;
        if level == 3 || level == 5 {
            nice_len = 192;
            depth = 0;
        } else {
            nice_len = 273;
            depth = 512;
        }
    }
    LzmaOptions {
        dict_size,
        lc: 3,
        lp: 0,
        pb: 2,
        fast_mode,
        mf,
        nice_len,
        depth,
    }
}

#[inline]
fn get_dist_state(len: u32) -> usize {
    let len = len.saturating_sub(MATCH_LEN_MIN as u32);
    if len < DIST_STATES as u32 { len as usize } else { DIST_STATES - 1 }
}

#[inline]
fn get_dist_slot(dist: u32) -> u32 {
    if dist < 4 {
        dist
    } else {
        let hb = 31 - dist.leading_zeros();
        (hb << 1) + ((dist >> (hb - 1)) & 1)
    }
}

#[inline]
fn state_update_literal(s: usize) -> usize {
    if s < 4 { 0 } else if s < 10 { s - 3 } else { s - 6 }
}
#[inline]
fn state_update_match(s: usize) -> usize {
    if s < 7 { 7 } else { 10 }
}
#[inline]
fn state_update_long_rep(s: usize) -> usize {
    if s < 7 { 8 } else { 11 }
}
#[inline]
fn state_update_short_rep(s: usize) -> usize {
    if s < 7 { 9 } else { 11 }
}

// Match finder implementing exact liblzma lz_encoder_mf semantics
struct MatchFinder {
    kind: MatchFinderKind,
    nice_len: usize,
    match_len_max: usize,
    depth: u32,
    hash_mask: u32,
    cyclic_size: u32,
    cyclic_pos: u32,
    offset: u32,
    read_pos: usize,
    read_ahead: usize,
    pending: usize,
    hash: Vec<u32>,
    son: Vec<u32>,
    crc_tab: [u32; 256],
}

impl MatchFinder {
    fn new(opt: LzmaOptions, buf_len: usize) -> Self {
        let eff_dict = if buf_len > 0 {
            let cap = (buf_len as u32).max(4096);
            let p2 = if cap.is_power_of_two() {
                cap
            } else {
                cap.checked_next_power_of_two().unwrap_or(cap)
            };
            opt.dict_size.min(p2)
        } else {
            opt.dict_size
        };
        let is_bt = matches!(opt.mf, MatchFinderKind::Bt2 | MatchFinderKind::Bt3 | MatchFinderKind::Bt4);
        let hash_bytes = match opt.mf {
            MatchFinderKind::Bt2 => 2,
            MatchFinderKind::Hc3 | MatchFinderKind::Bt3 => 3,
            MatchFinderKind::Hc4 | MatchFinderKind::Bt4 => 4,
        };
        let hs = if hash_bytes == 2 {
            0xFFFFu32
        } else {
            let mut h = eff_dict.saturating_sub(1);
            h |= h >> 1;
            h |= h >> 2;
            h |= h >> 4;
            h |= h >> 8;
            h >>= 1;
            h |= 0xFFFF;
            if h > (1 << 24) {
                if hash_bytes == 3 { (1 << 24) - 1 } else { h >> 1 }
            } else {
                h
            }
        };
        let mut hcount = hs as usize + 1;
        if hash_bytes > 2 {
            hcount += HASH_2_SIZE;
        }
        if hash_bytes > 3 {
            hcount += HASH_3_SIZE;
        }
        let cyclic_size = eff_dict + 1;
        let sons_count = (cyclic_size as usize) * if is_bt { 2 } else { 1 };
        let depth = if opt.depth != 0 {
            opt.depth
        } else if is_bt {
            16 + opt.nice_len / 2
        } else {
            4 + opt.nice_len / 4
        };
        let mut crc_tab = [0u32; 256];
        for i in 0..256 {
            crc_tab[i] = crc32_table_entry(i as u8);
        }
        Self {
            kind: opt.mf,
            nice_len: opt.nice_len as usize,
            match_len_max: MATCH_LEN_MAX,
            depth,
            hash_mask: hs,
            cyclic_size,
            cyclic_pos: 0,
            offset: cyclic_size,
            read_pos: 0,
            read_ahead: 0,
            pending: 0,
            hash: vec![0u32; hcount],
            son: vec![0u32; sons_count],
            crc_tab,
        }
    }

    #[inline]
    fn move_pos(&mut self) {
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.cyclic_size {
            self.cyclic_pos = 0;
        }
        self.read_pos += 1;
    }

    #[inline]
    fn memcmplen(buf: &[u8], p1: usize, p2: usize, start_len: usize, limit: usize) -> usize {
        let mut len = start_len;
        while len < limit && buf[p1 + len] == buf[p2 + len] {
            len += 1;
        }
        len
    }

    fn bt_find_inner(
        &mut self,
        buf: &[u8],
        len_limit: usize,
        pos: u32,
        cur: usize,
        mut cur_match: u32,
        matches: &mut Vec<(u32, u32)>,
        mut len_best: usize,
    ) {
        let mut ptr0 = ((self.cyclic_pos as usize) << 1) + 1;
        let mut ptr1 = (self.cyclic_pos as usize) << 1;
        let mut len0 = 0usize;
        let mut len1 = 0usize;
        let mut depth = self.depth;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            if depth == 0 || delta >= self.cyclic_size {
                self.son[ptr0] = 0;
                self.son[ptr1] = 0;
                return;
            }
            depth -= 1;
            let pair_idx = if delta > self.cyclic_pos {
                self.cyclic_pos + self.cyclic_size - delta
            } else {
                self.cyclic_pos - delta
            } as usize
                * 2;
            let pb = cur - (delta as usize);
            let mut len = len0.min(len1);
            if buf[pb + len] == buf[cur + len] {
                len = Self::memcmplen(buf, pb, cur, len + 1, len_limit);
                if len_best < len {
                    len_best = len;
                    matches.push((len as u32, delta - 1));
                    if len == len_limit {
                        self.son[ptr1] = self.son[pair_idx];
                        self.son[ptr0] = self.son[pair_idx + 1];
                        return;
                    }
                }
            }
            if buf[pb + len] < buf[cur + len] {
                self.son[ptr1] = cur_match;
                ptr1 = pair_idx + 1;
                cur_match = self.son[ptr1];
                len1 = len;
            } else {
                self.son[ptr0] = cur_match;
                ptr0 = pair_idx;
                cur_match = self.son[ptr0];
                len0 = len;
            }
        }
    }

    fn bt_skip_inner(&mut self, buf: &[u8], len_limit: usize, pos: u32, cur: usize, mut cur_match: u32) {
        let mut ptr0 = ((self.cyclic_pos as usize) << 1) + 1;
        let mut ptr1 = (self.cyclic_pos as usize) << 1;
        let mut len0 = 0usize;
        let mut len1 = 0usize;
        let mut depth = self.depth;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            if depth == 0 || delta >= self.cyclic_size {
                self.son[ptr0] = 0;
                self.son[ptr1] = 0;
                return;
            }
            depth -= 1;
            let pair_idx = if delta > self.cyclic_pos {
                self.cyclic_pos + self.cyclic_size - delta
            } else {
                self.cyclic_pos - delta
            } as usize
                * 2;
            let pb = cur - (delta as usize);
            let mut len = len0.min(len1);
            if buf[pb + len] == buf[cur + len] {
                len = Self::memcmplen(buf, pb, cur, len + 1, len_limit);
                if len == len_limit {
                    self.son[ptr1] = self.son[pair_idx];
                    self.son[ptr0] = self.son[pair_idx + 1];
                    return;
                }
            }
            if buf[pb + len] < buf[cur + len] {
                self.son[ptr1] = cur_match;
                ptr1 = pair_idx + 1;
                cur_match = self.son[ptr1];
                len1 = len;
            } else {
                self.son[ptr0] = cur_match;
                ptr0 = pair_idx;
                cur_match = self.son[ptr0];
                len0 = len;
            }
        }
    }

    fn hc_find_inner(
        &mut self,
        buf: &[u8],
        len_limit: usize,
        pos: u32,
        cur: usize,
        mut cur_match: u32,
        matches: &mut Vec<(u32, u32)>,
        mut len_best: usize,
    ) {
        self.son[self.cyclic_pos as usize] = cur_match;
        let mut depth = self.depth;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            if depth == 0 || delta >= self.cyclic_size {
                return;
            }
            depth -= 1;
            let pb = cur - (delta as usize);
            let next_idx = if delta > self.cyclic_pos {
                self.cyclic_pos + self.cyclic_size - delta
            } else {
                self.cyclic_pos - delta
            } as usize;
            cur_match = self.son[next_idx];
            if buf[pb + len_best] == buf[cur + len_best] && buf[pb] == buf[cur] {
                let len = Self::memcmplen(buf, pb, cur, 1, len_limit);
                if len_best < len {
                    len_best = len;
                    matches.push((len as u32, delta - 1));
                    if len == len_limit {
                        return;
                    }
                }
            }
        }
    }

    fn find(&mut self, buf: &[u8], matches: &mut Vec<(u32, u32)>) -> u32 {
        matches.clear();
        let avail = buf.len() - self.read_pos;
        let len_min = match self.kind {
            MatchFinderKind::Bt2 => 2,
            MatchFinderKind::Hc3 | MatchFinderKind::Bt3 => 3,
            MatchFinderKind::Hc4 | MatchFinderKind::Bt4 => 4,
        };
        let len_limit = if self.nice_len <= avail {
            self.nice_len
        } else if avail < len_min {
            self.read_pos += 1;
            self.pending += 1;
            self.read_ahead += 1;
            return 0;
        } else {
            avail
        };
        let cur = self.read_pos;
        let pos = (self.read_pos as u32).wrapping_add(self.offset);
        let is_bt = matches!(self.kind, MatchFinderKind::Bt2 | MatchFinderKind::Bt3 | MatchFinderKind::Bt4);

        match len_min {
            2 => {
                let h = (buf[cur] as usize) | ((buf[cur + 1] as usize) << 8);
                let cur_match = self.hash[h];
                self.hash[h] = pos;
                self.bt_find_inner(buf, len_limit, pos, cur, cur_match, matches, 1);
            }
            3 => {
                let temp = self.crc_tab[buf[cur] as usize] ^ (buf[cur + 1] as u32);
                let h2 = (temp & 0x3FF) as usize;
                let h3 = ((temp ^ ((buf[cur + 2] as u32) << 8)) & self.hash_mask) as usize;
                let delta2 = pos.wrapping_sub(self.hash[h2]);
                let cur_match = self.hash[HASH_2_SIZE + h3];
                self.hash[h2] = pos;
                self.hash[HASH_2_SIZE + h3] = pos;
                let mut len_best = 2usize;
                if delta2 < self.cyclic_size && buf[cur - delta2 as usize] == buf[cur] {
                    len_best = Self::memcmplen(buf, cur, cur - delta2 as usize, 2, len_limit);
                    matches.push((len_best as u32, delta2 - 1));
                    if len_best == len_limit {
                        if is_bt {
                            self.bt_skip_inner(buf, len_limit, pos, cur, cur_match);
                        } else {
                            self.son[self.cyclic_pos as usize] = cur_match;
                        }
                    } else if is_bt {
                        self.bt_find_inner(buf, len_limit, pos, cur, cur_match, matches, len_best);
                    } else {
                        self.hc_find_inner(buf, len_limit, pos, cur, cur_match, matches, len_best);
                    }
                } else if is_bt {
                    self.bt_find_inner(buf, len_limit, pos, cur, cur_match, matches, len_best);
                } else {
                    self.hc_find_inner(buf, len_limit, pos, cur, cur_match, matches, len_best);
                }
            }
            _ => {
                let temp = self.crc_tab[buf[cur] as usize] ^ (buf[cur + 1] as u32);
                let h2 = (temp & 0x3FF) as usize;
                let h3 = ((temp ^ ((buf[cur + 2] as u32) << 8)) & 0xFFFF) as usize;
                let h4 = ((temp ^ ((buf[cur + 2] as u32) << 8) ^ (self.crc_tab[buf[cur + 3] as usize] << 5))
                    & self.hash_mask) as usize;
                let mut delta2 = pos.wrapping_sub(self.hash[h2]);
                let delta3 = pos.wrapping_sub(self.hash[HASH_2_SIZE + h3]);
                let cur_match = self.hash[HASH_2_SIZE + HASH_3_SIZE + h4];
                self.hash[h2] = pos;
                self.hash[HASH_2_SIZE + h3] = pos;
                self.hash[HASH_2_SIZE + HASH_3_SIZE + h4] = pos;
                let mut len_best = 1usize;
                if delta2 < self.cyclic_size && buf[cur - delta2 as usize] == buf[cur] {
                    len_best = 2;
                    matches.push((2, delta2 - 1));
                }
                if delta2 != delta3 && delta3 < self.cyclic_size && buf[cur - delta3 as usize] == buf[cur] {
                    len_best = 3;
                    matches.push((3, delta3 - 1));
                    delta2 = delta3;
                }
                if !matches.is_empty() {
                    len_best = Self::memcmplen(buf, cur, cur - delta2 as usize, len_best, len_limit);
                    matches.last_mut().unwrap().0 = len_best as u32;
                }
                if len_best == len_limit && !matches.is_empty() {
                    if is_bt {
                        self.bt_skip_inner(buf, len_limit, pos, cur, cur_match);
                    } else {
                        self.son[self.cyclic_pos as usize] = cur_match;
                    }
                } else {
                    if len_best < 3 {
                        len_best = 3;
                    }
                    if is_bt {
                        self.bt_find_inner(buf, len_limit, pos, cur, cur_match, matches, len_best);
                    } else {
                        self.hc_find_inner(buf, len_limit, pos, cur, cur_match, matches, len_best);
                    }
                }
            }
        }

        self.move_pos();
        let mut len_best = matches.last().map_or(0u32, |m| m.0);
        if (len_best as usize) == self.nice_len {
            let limit = (buf.len() - self.read_pos + 1).min(self.match_len_max);
            let p1 = self.read_pos - 1;
            let p2 = p1 - (matches.last().unwrap().1 as usize) - 1;
            len_best = Self::memcmplen(buf, p1, p2, len_best as usize, limit) as u32;
        }
        self.read_ahead += 1;
        len_best
    }

    fn skip(&mut self, buf: &[u8], mut amount: u32) {
        if amount == 0 {
            return;
        }
        self.read_ahead += amount as usize;
        let len_min = match self.kind {
            MatchFinderKind::Bt2 => 2,
            MatchFinderKind::Hc3 | MatchFinderKind::Bt3 => 3,
            MatchFinderKind::Hc4 | MatchFinderKind::Bt4 => 4,
        };
        let is_bt = matches!(self.kind, MatchFinderKind::Bt2 | MatchFinderKind::Bt3 | MatchFinderKind::Bt4);
        while amount != 0 {
            amount -= 1;
            let avail = buf.len() - self.read_pos;
            if avail < len_min {
                self.read_pos += 1;
                self.pending += 1;
                continue;
            }
            let len_limit = avail.min(self.nice_len);
            let cur = self.read_pos;
            let pos = (self.read_pos as u32).wrapping_add(self.offset);
            match len_min {
                2 => {
                    let h = (buf[cur] as usize) | ((buf[cur + 1] as usize) << 8);
                    let cm = self.hash[h];
                    self.hash[h] = pos;
                    self.bt_skip_inner(buf, len_limit, pos, cur, cm);
                }
                3 => {
                    let temp = self.crc_tab[buf[cur] as usize] ^ (buf[cur + 1] as u32);
                    let h2 = (temp & 0x3FF) as usize;
                    let h3 = ((temp ^ ((buf[cur + 2] as u32) << 8)) & self.hash_mask) as usize;
                    let cm = self.hash[HASH_2_SIZE + h3];
                    self.hash[h2] = pos;
                    self.hash[HASH_2_SIZE + h3] = pos;
                    if is_bt {
                        self.bt_skip_inner(buf, len_limit, pos, cur, cm);
                    } else {
                        self.son[self.cyclic_pos as usize] = cm;
                    }
                }
                _ => {
                    let temp = self.crc_tab[buf[cur] as usize] ^ (buf[cur + 1] as u32);
                    let h2 = (temp & 0x3FF) as usize;
                    let h3 = ((temp ^ ((buf[cur + 2] as u32) << 8)) & 0xFFFF) as usize;
                    let h4 = ((temp ^ ((buf[cur + 2] as u32) << 8) ^ (self.crc_tab[buf[cur + 3] as usize] << 5))
                        & self.hash_mask) as usize;
                    let cm = self.hash[HASH_2_SIZE + HASH_3_SIZE + h4];
                    self.hash[h2] = pos;
                    self.hash[HASH_2_SIZE + h3] = pos;
                    self.hash[HASH_2_SIZE + HASH_3_SIZE + h4] = pos;
                    if is_bt {
                        self.bt_skip_inner(buf, len_limit, pos, cur, cm);
                    } else {
                        self.son[self.cyclic_pos as usize] = cm;
                    }
                }
            }
            self.move_pos();
        }
    }
}

#[derive(Clone, Copy)]
struct Optimal {
    state: usize,
    prev_1_is_literal: bool,
    prev_2: bool,
    pos_prev_2: u32,
    back_prev_2: u32,
    price: u32,
    pos_prev: u32,
    back_prev: u32,
    backs: [u32; REPS],
}

impl Default for Optimal {
    fn default() -> Self {
        Self {
            state: 0,
            prev_1_is_literal: false,
            prev_2: false,
            pos_prev_2: 0,
            back_prev_2: 0,
            price: RC_INFINITY_PRICE,
            pos_prev: 0,
            back_prev: 0,
            backs: [0; REPS],
        }
    }
}

struct LenEncoder {
    choice: usize,
    choice2: usize,
    low: [usize; POS_STATES_MAX],
    mid: [usize; POS_STATES_MAX],
    high: usize,
    table_size: usize,
    prices: [[u32; LEN_SYMBOLS]; POS_STATES_MAX],
    counters: [u32; POS_STATES_MAX],
}

impl LenEncoder {
    fn update_prices(&mut self, probs: &[u16], pos_state: usize) {
        let a = rc_bit_0_price(probs[self.choice]);
        let b = rc_bit_1_price(probs[self.choice]);
        let c = b + rc_bit_0_price(probs[self.choice2]);
        let d = b + rc_bit_1_price(probs[self.choice2]);
        let mut i = 0usize;
        while i < self.table_size && i < LEN_LOW_SYMBOLS {
            self.prices[pos_state][i] = a + rc_bittree_price(&probs[self.low[pos_state]..], LEN_LOW_BITS, i as u32);
            i += 1;
        }
        while i < self.table_size && i < LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS {
            self.prices[pos_state][i] =
                c + rc_bittree_price(&probs[self.mid[pos_state]..], LEN_MID_BITS, (i - LEN_LOW_SYMBOLS) as u32);
            i += 1;
        }
        while i < self.table_size {
            self.prices[pos_state][i] =
                d + rc_bittree_price(&probs[self.high..], LEN_HIGH_BITS, (i - LEN_LOW_SYMBOLS - LEN_MID_SYMBOLS) as u32);
            i += 1;
        }
    }
}

// Flat-table LZMA encoder using integer offsets into `probs`
struct LzmaEncoder {
    probs: Vec<u16>,
    // offsets into probs:
    off_literal: usize,
    off_is_match: [[usize; POS_STATES_MAX]; STATES],
    off_is_rep: usize,
    off_is_rep0: usize,
    off_is_rep1: usize,
    off_is_rep2: usize,
    off_is_rep0_long: [[usize; POS_STATES_MAX]; STATES],
    off_dist_slot: [usize; DIST_STATES],
    off_dist_special: usize,
    off_dist_align: usize,
    match_len: LenEncoder,
    rep_len: LenEncoder,

    opt: LzmaOptions,
    pos_mask: u32,
    lit_context_bits: u32,
    lit_mask: u32,
    state: usize,
    reps: [u32; REPS],
    dist_table_size: u32,
    dist_slot_prices: [[u32; DIST_SLOTS]; DIST_STATES],
    dist_prices: [[u32; FULL_DISTANCES]; DIST_STATES],
    align_prices: [u32; ALIGN_SIZE],
    match_price_count: u32,
    align_price_count: u32,
    opts: Vec<Optimal>,
    opts_end_index: usize,
    opts_current_index: usize,
    matches: Vec<(u32, u32)>,
    longest_match_length: u32,
    rc: RangeEncoder,
    is_initialized: bool,
    uncomp_size: u64,
}

impl LzmaEncoder {
    fn alloc_prob(probs: &mut Vec<u16>, len: usize) -> usize {
        let base = probs.len();
        probs.resize(base + len, RC_PROB_INIT);
        base
    }

    fn alloc_len_encoder(probs: &mut Vec<u16>, table_size: usize) -> LenEncoder {
        let choice = Self::alloc_prob(probs, 1);
        let choice2 = Self::alloc_prob(probs, 1);
        let mut low = [0usize; POS_STATES_MAX];
        let mut mid = [0usize; POS_STATES_MAX];
        for p in 0..POS_STATES_MAX {
            low[p] = Self::alloc_prob(probs, 1 << LEN_LOW_BITS);
            mid[p] = Self::alloc_prob(probs, 1 << LEN_MID_BITS);
        }
        let high = Self::alloc_prob(probs, 1 << LEN_HIGH_BITS);
        LenEncoder {
            choice,
            choice2,
            low,
            mid,
            high,
            table_size,
            prices: [[0; LEN_SYMBOLS]; POS_STATES_MAX],
            counters: [0; POS_STATES_MAX],
        }
    }

    fn new(opt: LzmaOptions) -> Self {
        let mut probs = Vec::with_capacity(4096);
        let off_literal = Self::alloc_prob(&mut probs, LITERAL_CODER_SIZE * LITERAL_CODERS_MAX);
        let mut off_is_match = [[0usize; POS_STATES_MAX]; STATES];
        let mut off_is_rep0_long = [[0usize; POS_STATES_MAX]; STATES];
        for i in 0..STATES {
            for j in 0..POS_STATES_MAX {
                off_is_match[i][j] = Self::alloc_prob(&mut probs, 1);
                off_is_rep0_long[i][j] = Self::alloc_prob(&mut probs, 1);
            }
        }
        let off_is_rep = Self::alloc_prob(&mut probs, STATES);
        let off_is_rep0 = Self::alloc_prob(&mut probs, STATES);
        let off_is_rep1 = Self::alloc_prob(&mut probs, STATES);
        let off_is_rep2 = Self::alloc_prob(&mut probs, STATES);
        let mut off_dist_slot = [0usize; DIST_STATES];
        for i in 0..DIST_STATES {
            off_dist_slot[i] = Self::alloc_prob(&mut probs, DIST_SLOTS);
        }
        let _ = Self::alloc_prob(&mut probs, 1);
        let off_dist_special = Self::alloc_prob(&mut probs, FULL_DISTANCES - (DIST_MODEL_END as usize));
        let off_dist_align = Self::alloc_prob(&mut probs, ALIGN_SIZE);

        let hash_bytes = match opt.mf {
            MatchFinderKind::Bt2 => 2,
            MatchFinderKind::Hc3 | MatchFinderKind::Bt3 => 3,
            MatchFinderKind::Hc4 | MatchFinderKind::Bt4 => 4,
        };
        let nice_len = opt.nice_len.max(hash_bytes) as usize;
        let len_ts = nice_len + 1 - MATCH_LEN_MIN;
        let match_len = Self::alloc_len_encoder(&mut probs, len_ts);
        let rep_len = Self::alloc_len_encoder(&mut probs, len_ts);

        let mut log_size = 0u32;
        while (1u32 << log_size) < opt.dict_size {
            log_size += 1;
        }
        let dist_table_size = log_size * 2;

        let mut enc = Self {
            probs,
            off_literal,
            off_is_match,
            off_is_rep,
            off_is_rep0,
            off_is_rep1,
            off_is_rep2,
            off_is_rep0_long,
            off_dist_slot,
            off_dist_special,
            off_dist_align,
            match_len,
            rep_len,
            opt,
            pos_mask: (1u32 << opt.pb) - 1,
            lit_context_bits: opt.lc,
            lit_mask: (1u32 << opt.lp) - 1,
            state: 0,
            reps: [0; REPS],
            dist_table_size,
            dist_slot_prices: [[0; DIST_SLOTS]; DIST_STATES],
            dist_prices: [[0; FULL_DISTANCES]; DIST_STATES],
            align_prices: [0; ALIGN_SIZE],
            match_price_count: u32::MAX / 2,
            align_price_count: u32::MAX / 2,
            opts: vec![Optimal::default(); OPTS],
            opts_end_index: 0,
            opts_current_index: 0,
            matches: Vec::with_capacity(MATCH_LEN_MAX),
            longest_match_length: 0,
            rc: RangeEncoder::new(),
            is_initialized: false,
            uncomp_size: 0,
        };
        enc.reset_probs_and_tables();
        enc
    }

    fn reset_probs_and_tables(&mut self) {
        self.probs.fill(RC_PROB_INIT);
        self.rc.reset();
        self.state = 0;
        self.reps = [0; REPS];
        self.match_price_count = u32::MAX / 2;
        self.align_price_count = u32::MAX / 2;
        self.opts_end_index = 0;
        self.opts_current_index = 0;
        let num_pos = 1usize << self.opt.pb;
        if !self.opt.fast_mode {
            for ps in 0..num_pos {
                self.match_len.update_prices(&self.probs, ps);
                self.match_len.counters[ps] = self.match_len.table_size as u32;
                self.rep_len.update_prices(&self.probs, ps);
                self.rep_len.counters[ps] = self.rep_len.table_size as u32;
            }
        }
    }

    #[inline]
    fn literal_subcoder(&self, pos: u32, prev_byte: u8) -> usize {
        let idx = (((pos & self.lit_mask) << self.lit_context_bits) as usize)
            + ((prev_byte as usize) >> (8 - self.lit_context_bits));
        self.off_literal + idx * LITERAL_CODER_SIZE
    }

    fn get_literal_price(&self, pos: u32, prev_byte: u8, match_mode: bool, mut match_byte: u32, mut symbol: u32) -> u32 {
        let sub = self.literal_subcoder(pos, prev_byte);
        if !match_mode {
            rc_bittree_price(&self.probs[sub..], 8, symbol)
        } else {
            let mut price = 0u32;
            let mut offset = 0x100u32;
            symbol += 0x100;
            loop {
                match_byte <<= 1;
                let match_bit = match_byte & offset;
                let idx = (offset + match_bit + (symbol >> 8)) as usize;
                let bit = (symbol >> 7) & 1;
                price += rc_bit_price(self.probs[sub + idx], bit);
                symbol <<= 1;
                offset &= !(match_byte ^ symbol);
                if symbol >= (1 << 16) {
                    break;
                }
            }
            price
        }
    }

    fn get_short_rep_price(&self, state: usize, pos_state: usize) -> u32 {
        rc_bit_0_price(self.probs[self.off_is_rep0 + state])
            + rc_bit_0_price(self.probs[self.off_is_rep0_long[state][pos_state]])
    }

    fn get_pure_rep_price(&self, rep_index: usize, state: usize, pos_state: usize) -> u32 {
        if rep_index == 0 {
            rc_bit_0_price(self.probs[self.off_is_rep0 + state])
                + rc_bit_1_price(self.probs[self.off_is_rep0_long[state][pos_state]])
        } else {
            let mut price = rc_bit_1_price(self.probs[self.off_is_rep0 + state]);
            if rep_index == 1 {
                price += rc_bit_0_price(self.probs[self.off_is_rep1 + state]);
            } else {
                price += rc_bit_1_price(self.probs[self.off_is_rep1 + state]);
                price += rc_bit_price(self.probs[self.off_is_rep2 + state], (rep_index - 2) as u32);
            }
            price
        }
    }

    fn get_rep_price(&self, rep_index: usize, len: u32, state: usize, pos_state: usize) -> u32 {
        self.rep_len.prices[pos_state][(len as usize) - MATCH_LEN_MIN]
            + self.get_pure_rep_price(rep_index, state, pos_state)
    }

    fn get_dist_len_price(&self, dist: u32, len: u32, pos_state: usize) -> u32 {
        let dist_state = get_dist_state(len);
        let p = if dist < FULL_DISTANCES as u32 {
            self.dist_prices[dist_state][dist as usize]
        } else {
            self.dist_slot_prices[dist_state][get_dist_slot(dist) as usize]
                + self.align_prices[(dist & ALIGN_MASK) as usize]
        };
        p + self.match_len.prices[pos_state][(len as usize) - MATCH_LEN_MIN]
    }

    fn fill_dist_prices(&mut self) {
        for ds in 0..DIST_STATES {
            for slot in 0..(self.dist_table_size as usize) {
                self.dist_slot_prices[ds][slot] =
                    rc_bittree_price(&self.probs[self.off_dist_slot[ds]..], DIST_SLOT_BITS, slot as u32);
            }
            for slot in (DIST_MODEL_END as usize)..(self.dist_table_size as usize) {
                self.dist_slot_prices[ds][slot] += (((slot >> 1) - 1) as u32 - ALIGN_BITS) << RC_BIT_PRICE_SHIFT_BITS;
            }
            for i in 0..(DIST_MODEL_START as usize) {
                self.dist_prices[ds][i] = self.dist_slot_prices[ds][i];
            }
        }
        for i in (DIST_MODEL_START as usize)..FULL_DISTANCES {
            let slot = get_dist_slot(i as u32);
            let footer_bits = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer_bits;
            let sp_off = self.off_dist_special + (base as usize) - (slot as usize) - 1;
            let p = rc_bittree_reverse_price(&self.probs[sp_off..], footer_bits, (i as u32) - base);
            for ds in 0..DIST_STATES {
                self.dist_prices[ds][i] = p + self.dist_slot_prices[ds][slot as usize];
            }
        }
        self.match_price_count = 0;
    }

    fn fill_align_prices(&mut self) {
        for i in 0..ALIGN_SIZE {
            self.align_prices[i] =
                rc_bittree_reverse_price(&self.probs[self.off_dist_align..], ALIGN_BITS, i as u32);
        }
        self.align_price_count = 0;
    }

    fn encode_len(&mut self, is_match_len: bool, pos_state: usize, mut len: u32) {
        len -= MATCH_LEN_MIN as u32;
        let (choice, choice2, low, mid, high) = if is_match_len {
            (
                self.match_len.choice,
                self.match_len.choice2,
                self.match_len.low[pos_state],
                self.match_len.mid[pos_state],
                self.match_len.high,
            )
        } else {
            (
                self.rep_len.choice,
                self.rep_len.choice2,
                self.rep_len.low[pos_state],
                self.rep_len.mid[pos_state],
                self.rep_len.high,
            )
        };
        if len < LEN_LOW_SYMBOLS as u32 {
            self.rc.push_bit(choice, 0);
            self.rc.push_bittree(low, LEN_LOW_BITS, len);
        } else {
            self.rc.push_bit(choice, 1);
            len -= LEN_LOW_SYMBOLS as u32;
            if len < LEN_MID_SYMBOLS as u32 {
                self.rc.push_bit(choice2, 0);
                self.rc.push_bittree(mid, LEN_MID_BITS, len);
            } else {
                self.rc.push_bit(choice2, 1);
                len -= LEN_MID_SYMBOLS as u32;
                self.rc.push_bittree(high, LEN_HIGH_BITS, len);
            }
        }
        if !self.opt.fast_mode {
            if is_match_len {
                self.match_len.counters[pos_state] -= 1;
                if self.match_len.counters[pos_state] == 0 {
                    self.match_len.update_prices(&self.probs, pos_state);
                    self.match_len.counters[pos_state] = self.match_len.table_size as u32;
                }
            } else {
                self.rep_len.counters[pos_state] -= 1;
                if self.rep_len.counters[pos_state] == 0 {
                    self.rep_len.update_prices(&self.probs, pos_state);
                    self.rep_len.counters[pos_state] = self.rep_len.table_size as u32;
                }
            }
        }
    }

    fn encode_symbol(&mut self, buf: &[u8], mf: &mut MatchFinder, back: u32, len: u32, position: u32) {
        let pos_state = (position & self.pos_mask) as usize;
        if back == u32::MAX {
            self.rc.push_bit(self.off_is_match[self.state][pos_state], 0);
            let prev_byte = if mf.read_pos > mf.read_ahead {
                buf[mf.read_pos - mf.read_ahead - 1]
            } else {
                0
            };
            let cur_pos = mf.read_pos - mf.read_ahead;
            let symbol = buf[cur_pos] as u32;
            let sub = self.literal_subcoder(position, prev_byte);
            if self.state < 7 {
                self.rc.push_bittree(sub, 8, symbol);
            } else {
                let mut match_byte = buf[cur_pos - (self.reps[0] as usize) - 1] as u32;
                let mut offset = 0x100u32;
                let mut sym = symbol + 0x100;
                loop {
                    match_byte <<= 1;
                    let match_bit = match_byte & offset;
                    let idx = (offset + match_bit + (sym >> 8)) as usize;
                    let bit = (sym >> 7) & 1;
                    self.rc.push_bit(sub + idx, bit);
                    sym <<= 1;
                    offset &= !(match_byte ^ sym);
                    if sym >= (1 << 16) {
                        break;
                    }
                }
            }
            self.state = state_update_literal(self.state);
        } else {
            self.rc.push_bit(self.off_is_match[self.state][pos_state], 1);
            if back < REPS as u32 {
                let rep = back as usize;
                self.rc.push_bit(self.off_is_rep + self.state, 1);
                if rep == 0 {
                    self.rc.push_bit(self.off_is_rep0 + self.state, 0);
                    self.rc.push_bit(self.off_is_rep0_long[self.state][pos_state], u32::from(len != 1));
                } else {
                    let distance = self.reps[rep];
                    self.rc.push_bit(self.off_is_rep0 + self.state, 1);
                    if rep == 1 {
                        self.rc.push_bit(self.off_is_rep1 + self.state, 0);
                    } else {
                        self.rc.push_bit(self.off_is_rep1 + self.state, 1);
                        self.rc.push_bit(self.off_is_rep2 + self.state, (rep - 2) as u32);
                        if rep == 3 {
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = distance;
                }
                if len == 1 {
                    self.state = state_update_short_rep(self.state);
                } else {
                    self.encode_len(false, pos_state, len);
                    self.state = state_update_long_rep(self.state);
                }
            } else {
                self.rc.push_bit(self.off_is_rep + self.state, 0);
                let dist = back - REPS as u32;
                self.state = state_update_match(self.state);
                self.encode_len(true, pos_state, len);
                let dist_slot = get_dist_slot(dist);
                let dist_state = get_dist_state(len);
                self.rc.push_bittree(self.off_dist_slot[dist_state], DIST_SLOT_BITS, dist_slot);
                if dist_slot >= DIST_MODEL_START {
                    let footer_bits = (dist_slot >> 1) - 1;
                    let base = (2 | (dist_slot & 1)) << footer_bits;
                    let dist_reduced = dist - base;
                    if dist_slot < DIST_MODEL_END {
                        let sp_off = self.off_dist_special + (base as usize) - (dist_slot as usize) - 1;
                        self.rc.push_bittree_reverse(sp_off, footer_bits, dist_reduced);
                    } else {
                        self.rc.push_direct(dist_reduced >> ALIGN_BITS, footer_bits - ALIGN_BITS);
                        self.rc.push_bittree_reverse(self.off_dist_align, ALIGN_BITS, dist_reduced & ALIGN_MASK);
                        self.align_price_count += 1;
                    }
                }
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                self.reps[0] = dist;
                self.match_price_count += 1;
            }
        }
        mf.read_ahead -= len as usize;
    }

    fn backward(&mut self, mut cur: usize) -> (u32, u32) {
        self.opts_end_index = cur;
        let mut pos_mem = self.opts[cur].pos_prev;
        let mut back_mem = self.opts[cur].back_prev;
        loop {
            if self.opts[cur].prev_1_is_literal {
                let pm = pos_mem as usize;
                self.opts[pm].back_prev = u32::MAX;
                self.opts[pm].prev_1_is_literal = false;
                self.opts[pm].pos_prev = pos_mem - 1;
                if self.opts[cur].prev_2 {
                    self.opts[pm - 1].prev_1_is_literal = false;
                    self.opts[pm - 1].pos_prev = self.opts[cur].pos_prev_2;
                    self.opts[pm - 1].back_prev = self.opts[cur].back_prev_2;
                }
            }
            let pos_prev = pos_mem as usize;
            let back_cur = back_mem;
            back_mem = self.opts[pos_prev].back_prev;
            pos_mem = self.opts[pos_prev].pos_prev;
            self.opts[pos_prev].back_prev = back_cur;
            self.opts[pos_prev].pos_prev = cur as u32;
            cur = pos_prev;
            if cur == 0 {
                break;
            }
        }
        let res_len = self.opts[0].pos_prev;
        let res_back = self.opts[0].back_prev;
        self.opts_current_index = res_len as usize;
        (res_back, res_len)
    }

    fn optimum_fast(&mut self, buf: &[u8], mf: &mut MatchFinder) -> (u32, u32) {
        let len_main = if mf.read_ahead == 0 {
            let mut m = core::mem::take(&mut self.matches);
            let l = mf.find(buf, &mut m);
            self.matches = m;
            l
        } else {
            self.longest_match_length
        };
        let avail = (buf.len() - mf.read_pos + 1).min(MATCH_LEN_MAX);
        if avail < 2 {
            return (u32::MAX, 1);
        }
        let cur = mf.read_pos - 1;
        let mut rep_max_idx = 0usize;
        let mut rep_max_len = 0u32;
        for i in 0..REPS {
            let back = cur - (self.reps[i] as usize) - 1;
            if buf[cur] == buf[back] && buf[cur + 1] == buf[back + 1] {
                let l = MatchFinder::memcmplen(buf, cur, back, 2, avail) as u32;
                if l >= mf.nice_len as u32 {
                    mf.skip(buf, l - 1);
                    return (i as u32, l);
                }
                if l > rep_max_len {
                    rep_max_idx = i;
                    rep_max_len = l;
                }
            }
        }
        if len_main >= mf.nice_len as u32 {
            let back = self.matches.last().unwrap().1 + REPS as u32;
            mf.skip(buf, len_main - 1);
            return (back, len_main);
        }
        let back_main = self.matches.last().map_or(0, |m| m.1);
        let current_byte = buf[cur];
        let match_byte = buf[cur - (self.reps[0] as usize) - 1];
        if len_main < 2 && current_byte != match_byte && rep_max_len < 2 {
            return (u32::MAX, 1);
        }
        let next_pos = cur + 1;
        let mut m2 = Vec::new();
        self.longest_match_length = mf.find(buf, &mut m2);
        let len_main_next = self.longest_match_length;
        let back_main_next = m2.last().map_or(0, |m| m.1);
        self.matches = m2;

        if len_main_next >= 2 {
            let cond = (len_main_next >= len_main && ((back_main_next >> 7) > back_main))
                || (len_main_next == len_main + 1 && !((back_main >> 7) > back_main_next))
                || (len_main_next > len_main + 1)
                || (len_main_next + 1 >= len_main && len_main >= 3 && ((back_main >> 7) > back_main_next));
            if cond {
                return (u32::MAX, 1);
            }
        }
        if rep_max_len >= 2 {
            let avail_next = (buf.len() - next_pos).min(MATCH_LEN_MAX);
            for i in 0..REPS {
                let back = next_pos - (self.reps[i] as usize) - 1;
                if avail_next >= 2 && buf[next_pos] == buf[back] && buf[next_pos + 1] == buf[back + 1] {
                    let l2 = MatchFinder::memcmplen(buf, next_pos, back, 2, avail_next) as u32;
                    if l2 >= rep_max_len || (rep_max_len >= 4 && l2 + 1 >= rep_max_len) {
                        return (u32::MAX, 1);
                    }
                }
            }
        }
        if len_main >= 2 && !(len_main_next >= 2 && ((back_main_next >> 7) > back_main)) {
            mf.skip(buf, len_main - 2);
            return (back_main + REPS as u32, len_main);
        }
        if rep_max_len >= 2 {
            mf.skip(buf, rep_max_len - 2);
            return (rep_max_idx as u32, rep_max_len);
        }
        (u32::MAX, 1)
    }

    fn optimum_normal(&mut self, buf: &[u8], mf: &mut MatchFinder, position: u32) -> (u32, u32) {
        if self.opts_end_index != self.opts_current_index {
            let cur = self.opts_current_index;
            let len_res = self.opts[cur].pos_prev - cur as u32;
            let back_res = self.opts[cur].back_prev;
            self.opts_current_index = self.opts[cur].pos_prev as usize;
            return (back_res, len_res);
        }
        if mf.read_ahead == 0 {
            if self.match_price_count >= 128 {
                self.fill_dist_prices();
            }
            if self.align_price_count >= ALIGN_SIZE as u32 {
                self.fill_align_prices();
            }
        }

        // helper1
        let nice_len = mf.nice_len as u32;
        let len_main = if mf.read_ahead == 0 {
            let mut m = core::mem::take(&mut self.matches);
            let l = mf.find(buf, &mut m);
            self.matches = m;
            l
        } else {
            self.longest_match_length
        };
        let buf_avail = (buf.len() - mf.read_pos + 1).min(MATCH_LEN_MAX) as u32;
        if buf_avail < 2 {
            return (u32::MAX, 1);
        }
        let cur_idx = mf.read_pos - 1;
        let mut rep_lens = [0u32; REPS];
        let mut rep_max_idx = 0usize;
        for i in 0..REPS {
            let back = cur_idx - (self.reps[i] as usize) - 1;
            if buf[cur_idx] == buf[back] && buf[cur_idx + 1] == buf[back + 1] {
                rep_lens[i] = MatchFinder::memcmplen(buf, cur_idx, back, 2, buf_avail as usize) as u32;
                if rep_lens[i] > rep_lens[rep_max_idx] {
                    rep_max_idx = i;
                }
            }
        }
        if rep_lens[rep_max_idx] >= nice_len {
            let lr = rep_lens[rep_max_idx];
            mf.skip(buf, lr - 1);
            return (rep_max_idx as u32, lr);
        }
        if len_main >= nice_len {
            let br = self.matches.last().unwrap().1 + REPS as u32;
            mf.skip(buf, len_main - 1);
            return (br, len_main);
        }
        let current_byte = buf[cur_idx];
        let match_byte = buf[cur_idx - (self.reps[0] as usize) - 1];
        if len_main < 2 && current_byte != match_byte && rep_lens[rep_max_idx] < 2 {
            return (u32::MAX, 1);
        }

        self.opts[0].state = self.state;
        let pos_state = (position & self.pos_mask) as usize;
        let prev_b = if cur_idx > 0 { buf[cur_idx - 1] } else { 0 };
        self.opts[1].price = rc_bit_0_price(self.probs[self.off_is_match[self.state][pos_state]])
            + self.get_literal_price(position, prev_b, self.state >= 7, match_byte as u32, current_byte as u32);
        self.opts[1].back_prev = u32::MAX;
        self.opts[1].prev_1_is_literal = false;

        let match_price = rc_bit_1_price(self.probs[self.off_is_match[self.state][pos_state]]);
        let rep_match_price = match_price + rc_bit_1_price(self.probs[self.off_is_rep + self.state]);
        if match_byte == current_byte {
            let short_p = rep_match_price + self.get_short_rep_price(self.state, pos_state);
            if short_p < self.opts[1].price {
                self.opts[1].price = short_p;
                self.opts[1].back_prev = 0;
                self.opts[1].prev_1_is_literal = false;
            }
        }
        let mut len_end = len_main.max(rep_lens[rep_max_idx]) as usize;
        if len_end < 2 {
            return (self.opts[1].back_prev, 1);
        }
        self.opts[1].pos_prev = 0;
        self.opts[0].backs = self.reps;
        for l in 2..=len_end {
            self.opts[l].price = RC_INFINITY_PRICE;
        }
        for i in 0..REPS {
            let mut rl = rep_lens[i];
            if rl < 2 {
                continue;
            }
            let p = rep_match_price + self.get_pure_rep_price(i, self.state, pos_state);
            while rl >= 2 {
                let cal = p + self.rep_len.prices[pos_state][(rl as usize) - MATCH_LEN_MIN];
                if cal < self.opts[rl as usize].price {
                    self.opts[rl as usize].price = cal;
                    self.opts[rl as usize].pos_prev = 0;
                    self.opts[rl as usize].back_prev = i as u32;
                    self.opts[rl as usize].prev_1_is_literal = false;
                }
                rl -= 1;
            }
        }
        let normal_match_price = match_price + rc_bit_0_price(self.probs[self.off_is_rep + self.state]);
        let mut len = if rep_lens[0] >= 2 { rep_lens[0] + 1 } else { 2 };
        if len <= len_main {
            let mut i = 0usize;
            while len > self.matches[i].0 {
                i += 1;
            }
            loop {
                let dist = self.matches[i].1;
                let cal = normal_match_price + self.get_dist_len_price(dist, len, pos_state);
                if cal < self.opts[len as usize].price {
                    self.opts[len as usize].price = cal;
                    self.opts[len as usize].pos_prev = 0;
                    self.opts[len as usize].back_prev = dist + REPS as u32;
                    self.opts[len as usize].prev_1_is_literal = false;
                }
                if len == self.matches[i].0 {
                    i += 1;
                    if i == self.matches.len() {
                        break;
                    }
                }
                len += 1;
            }
        }

        let mut reps = self.reps;
        let mut cur = 1usize;
        while cur < len_end {
            let mut m = core::mem::take(&mut self.matches);
            self.longest_match_length = mf.find(buf, &mut m);
            self.matches = m;
            if self.longest_match_length >= nice_len {
                break;
            }
            let new_len_full = self.longest_match_length;
            let buf_cur = mf.read_pos - 1;
            let avail_full = (buf.len() - buf_cur).min(OPTS - 1 - cur) as u32;
            let mut pos_prev = self.opts[cur].pos_prev as usize;
            let mut state;
            if self.opts[cur].prev_1_is_literal {
                pos_prev -= 1;
                if self.opts[cur].prev_2 {
                    state = self.opts[self.opts[cur].pos_prev_2 as usize].state;
                    state = if self.opts[cur].back_prev_2 < REPS as u32 {
                        state_update_long_rep(state)
                    } else {
                        state_update_match(state)
                    };
                } else {
                    state = self.opts[pos_prev].state;
                }
                state = state_update_literal(state);
            } else {
                state = self.opts[pos_prev].state;
            }
            if pos_prev == cur - 1 {
                state = if self.opts[cur].back_prev == 0 {
                    state_update_short_rep(state)
                } else {
                    state_update_literal(state)
                };
            } else {
                let pos = if self.opts[cur].prev_1_is_literal && self.opts[cur].prev_2 {
                    pos_prev = self.opts[cur].pos_prev_2 as usize;
                    state = state_update_long_rep(state);
                    self.opts[cur].back_prev_2
                } else {
                    let b = self.opts[cur].back_prev;
                    state = if b < REPS as u32 {
                        state_update_long_rep(state)
                    } else {
                        state_update_match(state)
                    };
                    b
                };
                if pos < REPS as u32 {
                    let pu = pos as usize;
                    reps[0] = self.opts[pos_prev].backs[pu];
                    let mut idx = 1usize;
                    while idx <= pu {
                        reps[idx] = self.opts[pos_prev].backs[idx - 1];
                        idx += 1;
                    }
                    while idx < REPS {
                        reps[idx] = self.opts[pos_prev].backs[idx];
                        idx += 1;
                    }
                } else {
                    reps[0] = pos - REPS as u32;
                    for idx in 1..REPS {
                        reps[idx] = self.opts[pos_prev].backs[idx - 1];
                    }
                }
            }
            self.opts[cur].state = state;
            self.opts[cur].backs = reps;

            let cur_price = self.opts[cur].price;
            let cb = buf[buf_cur];
            let mb = buf[buf_cur - (reps[0] as usize) - 1];
            let ps = ((position + cur as u32) & self.pos_mask) as usize;
            let cur_and_1 = cur_price
                + rc_bit_0_price(self.probs[self.off_is_match[state][ps]])
                + self.get_literal_price(position + cur as u32, buf[buf_cur - 1], state >= 7, mb as u32, cb as u32);
            let mut next_is_lit = false;
            if cur_and_1 < self.opts[cur + 1].price {
                self.opts[cur + 1].price = cur_and_1;
                self.opts[cur + 1].pos_prev = cur as u32;
                self.opts[cur + 1].back_prev = u32::MAX;
                self.opts[cur + 1].prev_1_is_literal = false;
                next_is_lit = true;
            }
            let mp = cur_price + rc_bit_1_price(self.probs[self.off_is_match[state][ps]]);
            let rmp = mp + rc_bit_1_price(self.probs[self.off_is_rep + state]);
            if mb == cb && !(self.opts[cur + 1].pos_prev < cur as u32 && self.opts[cur + 1].back_prev == 0) {
                let sp = rmp + self.get_short_rep_price(state, ps);
                if sp <= self.opts[cur + 1].price {
                    self.opts[cur + 1].price = sp;
                    self.opts[cur + 1].pos_prev = cur as u32;
                    self.opts[cur + 1].back_prev = 0;
                    self.opts[cur + 1].prev_1_is_literal = false;
                    next_is_lit = true;
                }
            }
            if avail_full >= 2 {
                let bavail = avail_full.min(nice_len);
                if !next_is_lit && mb != cb {
                    let bback = buf_cur - (reps[0] as usize) - 1;
                    let lim = avail_full.min(nice_len + 1) as usize;
                    let lt = MatchFinder::memcmplen(buf, buf_cur, bback, 1, lim) - 1;
                    if lt >= 2 {
                        let s2 = state_update_literal(state);
                        let psn = ((position + cur as u32 + 1) & self.pos_mask) as usize;
                        let nrmp = cur_and_1
                            + rc_bit_1_price(self.probs[self.off_is_match[s2][psn]])
                            + rc_bit_1_price(self.probs[self.off_is_rep + s2]);
                        let off = cur + 1 + lt;
                        while len_end < off {
                            len_end += 1;
                            self.opts[len_end].price = RC_INFINITY_PRICE;
                        }
                        let cal = nrmp + self.get_rep_price(0, lt as u32, s2, psn);
                        if cal < self.opts[off].price {
                            self.opts[off].price = cal;
                            self.opts[off].pos_prev = (cur + 1) as u32;
                            self.opts[off].back_prev = 0;
                            self.opts[off].prev_1_is_literal = true;
                            self.opts[off].prev_2 = false;
                        }
                    }
                }
                let mut start_len = 2u32;
                for ri in 0..REPS {
                    let bback = buf_cur - (reps[ri] as usize) - 1;
                    if buf[buf_cur] != buf[bback] || buf[buf_cur + 1] != buf[bback + 1] {
                        continue;
                    }
                    let mut lt = MatchFinder::memcmplen(buf, buf_cur, bback, 2, bavail as usize) as u32;
                    while len_end < cur + (lt as usize) {
                        len_end += 1;
                        self.opts[len_end].price = RC_INFINITY_PRICE;
                    }
                    let lt_temp = lt;
                    let pr = rmp + self.get_pure_rep_price(ri, state, ps);
                    while lt >= 2 {
                        let cal = pr + self.rep_len.prices[ps][(lt as usize) - MATCH_LEN_MIN];
                        if cal < self.opts[cur + lt as usize].price {
                            self.opts[cur + lt as usize].price = cal;
                            self.opts[cur + lt as usize].pos_prev = cur as u32;
                            self.opts[cur + lt as usize].back_prev = ri as u32;
                            self.opts[cur + lt as usize].prev_1_is_literal = false;
                        }
                        lt -= 1;
                    }
                    lt = lt_temp;
                    if ri == 0 {
                        start_len = lt + 1;
                    }
                    let mut lt2 = lt + 1;
                    let lim = avail_full.min(lt2 + nice_len);
                    if lt2 < lim {
                        lt2 = MatchFinder::memcmplen(buf, buf_cur, bback, lt2 as usize, lim as usize) as u32;
                    }
                    lt2 -= lt + 1;
                    if lt2 >= 2 {
                        let mut s2 = state_update_long_rep(state);
                        let mut psn = ((position + cur as u32 + lt) & self.pos_mask) as usize;
                        let call = pr
                            + self.rep_len.prices[ps][(lt as usize) - MATCH_LEN_MIN]
                            + rc_bit_0_price(self.probs[self.off_is_match[s2][psn]])
                            + self.get_literal_price(
                                position + cur as u32 + lt,
                                buf[buf_cur + lt as usize - 1],
                                true,
                                buf[bback + lt as usize] as u32,
                                buf[buf_cur + lt as usize] as u32,
                            );
                        s2 = state_update_literal(s2);
                        psn = ((position + cur as u32 + lt + 1) & self.pos_mask) as usize;
                        let nrmp = call
                            + rc_bit_1_price(self.probs[self.off_is_match[s2][psn]])
                            + rc_bit_1_price(self.probs[self.off_is_rep + s2]);
                        let off = cur + (lt as usize) + 1 + (lt2 as usize);
                        while len_end < off {
                            len_end += 1;
                            self.opts[len_end].price = RC_INFINITY_PRICE;
                        }
                        let cal = nrmp + self.get_rep_price(0, lt2, s2, psn);
                        if cal < self.opts[off].price {
                            self.opts[off].price = cal;
                            self.opts[off].pos_prev = (cur as u32) + lt + 1;
                            self.opts[off].back_prev = 0;
                            self.opts[off].prev_1_is_literal = true;
                            self.opts[off].prev_2 = true;
                            self.opts[off].pos_prev_2 = cur as u32;
                            self.opts[off].back_prev_2 = ri as u32;
                        }
                    }
                }
                let mut nl = new_len_full;
                if nl > bavail {
                    nl = bavail;
                    let mut mc = 0usize;
                    while nl > self.matches[mc].0 {
                        mc += 1;
                    }
                    self.matches.truncate(mc + 1);
                    self.matches[mc].0 = nl;
                }
                if nl >= start_len {
                    let nmp = mp + rc_bit_0_price(self.probs[self.off_is_rep + state]);
                    while len_end < cur + nl as usize {
                        len_end += 1;
                        self.opts[len_end].price = RC_INFINITY_PRICE;
                    }
                    let mut i = 0usize;
                    while start_len > self.matches[i].0 {
                        i += 1;
                    }
                    let mut ltest = start_len;
                    loop {
                        let cback = self.matches[i].1;
                        let cal = nmp + self.get_dist_len_price(cback, ltest, ps);
                        if cal < self.opts[cur + ltest as usize].price {
                            self.opts[cur + ltest as usize].price = cal;
                            self.opts[cur + ltest as usize].pos_prev = cur as u32;
                            self.opts[cur + ltest as usize].back_prev = cback + REPS as u32;
                            self.opts[cur + ltest as usize].prev_1_is_literal = false;
                        }
                        if ltest == self.matches[i].0 {
                            let bback = buf_cur - (cback as usize) - 1;
                            let mut lt2 = ltest + 1;
                            let lim = avail_full.min(lt2 + nice_len);
                            if lt2 < lim {
                                lt2 = MatchFinder::memcmplen(buf, buf_cur, bback, lt2 as usize, lim as usize) as u32;
                            }
                            lt2 -= ltest + 1;
                            if lt2 >= 2 {
                                let mut s2 = state_update_match(state);
                                let mut psn = ((position + cur as u32 + ltest) & self.pos_mask) as usize;
                                let call = cal
                                    + rc_bit_0_price(self.probs[self.off_is_match[s2][psn]])
                                    + self.get_literal_price(
                                        position + cur as u32 + ltest,
                                        buf[buf_cur + ltest as usize - 1],
                                        true,
                                        buf[bback + ltest as usize] as u32,
                                        buf[buf_cur + ltest as usize] as u32,
                                    );
                                s2 = state_update_literal(s2);
                                psn = (psn + 1) & (self.pos_mask as usize);
                                let nrmp = call
                                    + rc_bit_1_price(self.probs[self.off_is_match[s2][psn]])
                                    + rc_bit_1_price(self.probs[self.off_is_rep + s2]);
                                let off = cur + (ltest as usize) + 1 + (lt2 as usize);
                                while len_end < off {
                                    len_end += 1;
                                    self.opts[len_end].price = RC_INFINITY_PRICE;
                                }
                                let cal2 = nrmp + self.get_rep_price(0, lt2, s2, psn);
                                if cal2 < self.opts[off].price {
                                    self.opts[off].price = cal2;
                                    self.opts[off].pos_prev = (cur as u32) + ltest + 1;
                                    self.opts[off].back_prev = 0;
                                    self.opts[off].prev_1_is_literal = true;
                                    self.opts[off].prev_2 = true;
                                    self.opts[off].pos_prev_2 = cur as u32;
                                    self.opts[off].back_prev_2 = cback + REPS as u32;
                                }
                            }
                            i += 1;
                            if i == self.matches.len() {
                                break;
                            }
                        }
                        ltest += 1;
                    }
                }
            }
            cur += 1;
        }
        self.backward(cur)
    }

    fn encode_stream(&mut self, buf: &[u8], mf: &mut MatchFinder, use_eopm: bool, limit: usize) -> Vec<u8> {
        if !self.is_initialized {
            if mf.read_pos < buf.len() {
                mf.skip(buf, 1);
                mf.read_ahead = 0;
                self.rc.push_bit(self.off_is_match[0][0], 0);
                self.rc.push_bittree(self.off_literal, 8, buf[0] as u32);
                self.rc.encode(&mut self.probs);
                self.uncomp_size += 1;
            }
            self.is_initialized = true;
        }
        while mf.read_pos < buf.len() || mf.read_ahead > 0 {
            if limit != usize::MAX
                && ((mf.read_pos - mf.read_ahead >= limit)
                    || self.rc.pending_out_bytes() >= (1 << 16) - (OPTS + 1))
            {
                break;
            }
            let pos32 = self.uncomp_size as u32;
            let (back, len) = if self.opt.fast_mode {
                self.optimum_fast(buf, mf)
            } else {
                self.optimum_normal(buf, mf, pos32)
            };
            self.encode_symbol(buf, mf, back, len, pos32);
            self.uncomp_size += len as u64;
            self.rc.encode(&mut self.probs);
        }
        if use_eopm && mf.read_pos >= buf.len() && mf.read_ahead == 0 {
            let ps = (self.uncomp_size as u32 & self.pos_mask) as usize;
            self.rc.push_bit(self.off_is_match[self.state][ps], 1);
            self.rc.push_bit(self.off_is_rep + self.state, 0);
            self.state = state_update_match(self.state);
            self.encode_len(true, ps, MATCH_LEN_MIN as u32);
            let dist_state = get_dist_state(MATCH_LEN_MIN as u32);
            self.rc.push_bittree(self.off_dist_slot[dist_state], DIST_SLOT_BITS, 63);
            self.rc.push_direct(0x03FF_FFFF, 30 - ALIGN_BITS);
            self.rc.push_bittree_reverse(self.off_dist_align, ALIGN_BITS, 0xF);
        }
        self.rc.push_flush();
        self.rc.encode(&mut self.probs);
        core::mem::take(&mut self.rc.out)
    }
}

fn lzma2_dict_prop(dict_size: u32) -> u8 {
    if dict_size == u32::MAX {
        return 40;
    }
    for bits in 0..40u8 {
        let base = (2 | (bits as u32 & 1)) << ((bits as u32 / 2) + 11);
        if base >= dict_size {
            return bits;
        }
    }
    40
}

fn encode_lzma2_payload(input: &[u8], opt: LzmaOptions) -> Vec<u8> {
    if input.is_empty() {
        return vec![0x00];
    }
    let mut mf = MatchFinder::new(opt, input.len());
    let mut enc = LzmaEncoder::new(opt);
    let mut out = Vec::with_capacity(input.len() / 2 + 16);
    let mut need_props = true;
    let mut need_state_reset = false;
    let mut need_dict_reset = true;

    const LZMA2_UNCOMPRESSED_MAX: usize = 1 << 21; // 2 MiB
    while mf.read_pos < input.len() || mf.read_ahead > 0 {
        let start_pos = mf.read_pos - mf.read_ahead;
        if need_state_reset {
            enc.reset_probs_and_tables();
            if start_pos == 0 {
                enc.is_initialized = false;
            }
        }
        let limit = start_pos + LZMA2_UNCOMPRESSED_MAX - MATCH_LEN_MAX;
        let cchunk = enc.encode_stream(input, &mut mf, false, limit);
        let unc_sz = (mf.read_pos - mf.read_ahead) - start_pos;
        if cchunk.len() >= unc_sz {
            mf.read_ahead = 0;
            let u = (unc_sz + (mf.read_pos - start_pos) - unc_sz) as u32;
            let _ = u;
            // Rewind to full unc_sz including any read_ahead consumed
            let total_unc = mf.read_pos - start_pos;
            let mut rem = total_unc;
            let mut cur_s = start_pos;
            while rem > 0 {
                let piece = rem.min(1 << 16);
                let ctrl = if need_dict_reset { 0x01 } else { 0x02 };
                need_dict_reset = false;
                let um1 = (piece - 1) as u16;
                out.push(ctrl);
                out.extend_from_slice(&um1.to_be_bytes());
                out.extend_from_slice(&input[cur_s..cur_s + piece]);
                cur_s += piece;
                rem -= piece;
            }
            need_state_reset = true;
        } else {
            let mut ctrl = 0x80u8;
            if need_props {
                ctrl |= if need_dict_reset { 0x60 } else { 0x40 };
            } else if need_state_reset {
                ctrl |= 0x20;
            }
            let um1 = (unc_sz - 1) as u32;
            let cm1 = (cchunk.len() - 1) as u16;
            out.push(ctrl | ((um1 >> 16) as u8));
            out.push(((um1 >> 8) & 0xFF) as u8);
            out.push((um1 & 0xFF) as u8);
            out.extend_from_slice(&cm1.to_be_bytes());
            if need_props {
                let lclppb = ((opt.pb * 5 + opt.lp) * 9 + opt.lc) as u8;
                out.push(lclppb);
            }
            out.extend_from_slice(&cchunk);
            need_props = false;
            need_state_reset = false;
            need_dict_reset = false;
        }
    }
    out.push(0x00);
    out
}

fn vli_size(mut v: u64) -> usize {
    let mut n = 1usize;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

pub(crate) fn xz_compress_bytes(input: &[u8], preset: u32) -> Result<Vec<u8>, &'static str> {
    encode_xz_stream(input, lzma_preset(preset, false), CheckType::Crc64, &[], false)
}

#[derive(Clone, Copy)]
enum PreFilter {
    Delta(u8),
    Bcj(u64, u32),
}

fn encode_xz_stream(
    input: &[u8],
    opt: LzmaOptions,
    check: CheckType,
    prefilters: &[PreFilter],
    with_block_sizes: bool,
) -> Result<Vec<u8>, &'static str> {
    let mut filtered = input.to_vec();
    for &pf in prefilters {
        filtered = apply_filter_encode(&filtered, pf);
    }
    let unc_len = input.len() as u64;
    let payload = if input.is_empty() && prefilters.is_empty() {
        // Upstream xz optimizes 0-byte input on xz as empty Index (0 blocks)
        Vec::new()
    } else {
        encode_lzma2_payload(&filtered, opt)
    };

    let mut out = Vec::with_capacity(payload.len() + 128);
    // Stream Header (12 bytes)
    let flags = [0u8, check.id()];
    out.extend_from_slice(XZ_HEADER_MAGIC);
    out.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&flags).to_le_bytes());

    let mut block_rec: Option<(u64, u64)> = None;
    if !payload.is_empty() {
        // Block Header
        let n_filters = prefilters.len() + 1;
        let mut filter_bytes = Vec::new();
        for &pf in prefilters {
            match pf {
                PreFilter::Delta(dist) => {
                    encode_vli(FILTER_DELTA, &mut filter_bytes);
                    encode_vli(1, &mut filter_bytes);
                    filter_bytes.push(dist.wrapping_sub(1));
                }
                PreFilter::Bcj(id, start_off) => {
                    encode_vli(id, &mut filter_bytes);
                    if start_off == 0 {
                        encode_vli(0, &mut filter_bytes);
                    } else {
                        encode_vli(4, &mut filter_bytes);
                        filter_bytes.extend_from_slice(&start_off.to_le_bytes());
                    }
                }
            }
        }
        encode_vli(FILTER_LZMA2, &mut filter_bytes);
        encode_vli(1, &mut filter_bytes);
        filter_bytes.push(lzma2_dict_prop(opt.dict_size));

        let mut bh = Vec::new();
        bh.push(0); // placeholder for encoded_size
        if with_block_sizes {
            let block_size = ((opt.dict_size as u64) * 3).max(1 << 20);
            let outbuf_alloc = block_size + (block_size >> 12) + 128;
            let reserved_total = (2
                + vli_size(outbuf_alloc)
                + vli_size(block_size)
                + filter_bytes.len()
                + 4
                + 3)
                & !3;
            bh.push(((n_filters - 1) as u8) | 0xC0);
            encode_vli(payload.len() as u64, &mut bh);
            encode_vli(unc_len, &mut bh);
            bh.extend_from_slice(&filter_bytes);
            while (bh.len() + 4) < reserved_total || (bh.len() + 4) % 4 != 0 {
                bh.push(0);
            }
        } else {
            bh.push((n_filters - 1) as u8);
            bh.extend_from_slice(&filter_bytes);
            while (bh.len() + 4) % 4 != 0 {
                bh.push(0);
            }
        }
        let bh_total = bh.len() + 4;
        bh[0] = ((bh_total / 4) - 1) as u8;
        let bh_crc = crc32(&bh);
        out.extend_from_slice(&bh);
        out.extend_from_slice(&bh_crc.to_le_bytes());
        out.extend_from_slice(&payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let ck_bytes = compute_check(check, input);
        out.extend_from_slice(&ck_bytes);
        let unpadded = (bh_total + payload.len() + check.size()) as u64;
        block_rec = Some((unpadded, unc_len));
    }

    // Index
    let mut idx = Vec::new();
    idx.push(0x00);
    if let Some((unp, unc)) = block_rec {
        encode_vli(1, &mut idx);
        encode_vli(unp, &mut idx);
        encode_vli(unc, &mut idx);
    } else {
        encode_vli(0, &mut idx);
    }
    while idx.len() % 4 != 0 {
        idx.push(0);
    }
    let idx_crc = crc32(&idx);
    let idx_total = idx.len() + 4;
    out.extend_from_slice(&idx);
    out.extend_from_slice(&idx_crc.to_le_bytes());

    // Stream Footer (12 bytes)
    let bwd = ((idx_total / 4) - 1) as u32;
    let mut f_body = Vec::with_capacity(6);
    f_body.extend_from_slice(&bwd.to_le_bytes());
    f_body.extend_from_slice(&flags);
    let f_crc = crc32(&f_body);
    out.extend_from_slice(&f_crc.to_le_bytes());
    out.extend_from_slice(&f_body);
    out.extend_from_slice(XZ_FOOTER_MAGIC);
    Ok(out)
}

fn encode_lzma_alone(input: &[u8], opt: LzmaOptions, unknown_size: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 32);
    let prop = ((opt.pb * 5 + opt.lp) * 9 + opt.lc) as u8;
    out.push(prop);
    out.extend_from_slice(&opt.dict_size.to_le_bytes());
    let sz = if unknown_size { u64::MAX } else { input.len() as u64 };
    out.extend_from_slice(&sz.to_le_bytes());
    let mut mf = MatchFinder::new(opt, input.len());
    let mut enc = LzmaEncoder::new(opt);
    let body = enc.encode_stream(input, &mut mf, true, usize::MAX);
    out.extend_from_slice(&body);
    out
}

// ---- Filters (BCJ & Delta) ----

fn apply_filter_encode(data: &[u8], pf: PreFilter) -> Vec<u8> {
    let mut out = data.to_vec();
    match pf {
        PreFilter::Delta(dist) => {
            let d = dist.max(1) as usize;
            let mut prev = [0u8; 256];
            for (i, b) in out.iter_mut().enumerate() {
                let p = prev[i % d];
                prev[i % d] = *b;
                *b = b.wrapping_sub(p);
            }
        }
        PreFilter::Bcj(id, start_off) => {
            bcj_transform(id, start_off, true, &mut out);
        }
    }
    out
}

fn apply_filter_decode(data: &[u8], pf: PreFilter) -> Vec<u8> {
    let mut out = data.to_vec();
    match pf {
        PreFilter::Delta(dist) => {
            let d = dist.max(1) as usize;
            let mut prev = [0u8; 256];
            for (i, b) in out.iter_mut().enumerate() {
                let v = b.wrapping_add(prev[i % d]);
                prev[i % d] = v;
                *b = v;
            }
        }
        PreFilter::Bcj(id, start_off) => {
            bcj_transform(id, start_off, false, &mut out);
        }
    }
    out
}

fn bcj_transform(id: u64, start_off: u32, is_enc: bool, buf: &mut [u8]) {
    let n = buf.len();
    match id {
        FILTER_X86 => {
            if n < 5 {
                return;
            }
            let mut prev_mask = 0u32;
            let mut prev_pos = usize::MAX;
            let mut i = 0usize;
            while i + 5 <= n {
                if (buf[i] & 0xFE) != 0xE8 {
                    i += 1;
                    continue;
                }
                let offset = if prev_pos == usize::MAX { 5 } else { i - prev_pos };
                prev_pos = i;
                if offset > 5 {
                    prev_mask = 0;
                } else {
                    for _ in 0..offset {
                        prev_mask &= 0x77;
                        prev_mask <<= 1;
                    }
                }
                let mut src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
                let b = buf[i + 4];
                if (b == 0x00 || b == 0xFF) && !matches!((prev_mask >> 1) & 7, 3 | 5 | 6 | 7) {
                    let pos = start_off.wrapping_add((i + 5) as u32);
                    loop {
                        let dest = if is_enc { src.wrapping_add(pos) } else { src.wrapping_sub(pos) };
                        if prev_mask == 0 {
                            src = dest;
                            break;
                        }
                        let j = (prev_mask >> 1) & 7;
                        let bit_byte = (dest >> (24 - j * 8)) as u8;
                        if bit_byte != 0x00 && bit_byte != 0xFF {
                            src = dest;
                            break;
                        }
                        src = dest ^ (((1u32) << (32 - j * 8)).wrapping_sub(1));
                    }
                    let le = src.to_le_bytes();
                    buf[i + 1] = le[0];
                    buf[i + 2] = le[1];
                    buf[i + 3] = le[2];
                    buf[i + 4] = if (src & 0x0100_0000) != 0 { 0xFF } else { 0x00 };
                    i += 5;
                } else {
                    prev_mask |= 1;
                    i += 1;
                }
            }
        }
        FILTER_ARM => {
            let mut i = 0usize;
            while i + 4 <= n {
                if buf[i + 3] == 0xEB {
                    let mut src = ((buf[i + 2] as u32) << 16) | ((buf[i + 1] as u32) << 8) | (buf[i] as u32);
                    src <<= 2;
                    let pc = start_off.wrapping_add(i as u32).wrapping_add(8);
                    let mut dest = if is_enc { src.wrapping_add(pc) } else { src.wrapping_sub(pc) };
                    dest >>= 2;
                    buf[i] = dest as u8;
                    buf[i + 1] = (dest >> 8) as u8;
                    buf[i + 2] = (dest >> 16) as u8;
                }
                i += 4;
            }
        }
        FILTER_ARM64 => {
            let aligned_off = start_off & !3;
            let mut i = 0usize;
            while i + 4 <= n {
                let mut instr = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
                let pc = aligned_off.wrapping_add(i as u32);
                if (instr >> 26) == 0x25 {
                    let src = instr & 0x03FF_FFFF;
                    let pc_word = pc >> 2;
                    let dest = if is_enc { src.wrapping_add(pc_word) } else { src.wrapping_sub(pc_word) };
                    instr = 0x9400_0000 | (dest & 0x03FF_FFFF);
                    buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
                } else if (instr & 0x9F00_0000) == 0x9000_0000 {
                    let addr = ((instr >> 29) & 3) | ((instr >> 3) & 0x001F_FFFC);
                    if addr.wrapping_add(0x0002_0000) & 0x001C_0000 == 0 {
                        let pc_page = pc >> 12;
                        let dest = if is_enc { addr.wrapping_add(pc_page) } else { addr.wrapping_sub(pc_page) };
                        instr &= 0x9000_001F;
                        instr |= (dest & 3) << 29;
                        instr |= (dest & 0x0003_FFFC) << 3;
                        if (dest & 0x0002_0000) != 0 {
                            instr |= 0x00E0_0000;
                        }
                        buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
                    }
                }
                i += 4;
            }
        }
        FILTER_POWERPC => {
            let mut i = 0usize;
            while i + 4 <= n {
                if (buf[i] >> 2) == 0x12 && (buf[i + 3] & 3) == 1 {
                    let src = ((buf[i] as u32 & 3) << 24)
                        | ((buf[i + 1] as u32) << 16)
                        | ((buf[i + 2] as u32) << 8)
                        | (buf[i + 3] as u32 & !3);
                    let pc = start_off.wrapping_add(i as u32);
                    let dest = if is_enc { src.wrapping_add(pc) } else { src.wrapping_sub(pc) };
                    buf[i] = 0x48 | (((dest >> 24) & 3) as u8);
                    buf[i + 1] = (dest >> 16) as u8;
                    buf[i + 2] = (dest >> 8) as u8;
                    buf[i + 3] = ((dest & !3) as u8) | (buf[i + 3] & 3);
                }
                i += 4;
            }
        }
        FILTER_SPARC => {
            let mut i = 0usize;
            while i + 4 <= n {
                if (buf[i] == 0x40 && (buf[i + 1] & 0xC0) == 0)
                    || (buf[i] == 0x7F && (buf[i + 1] & 0xC0) == 0xC0)
                {
                    let mut src = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
                    src <<= 2;
                    let pc = start_off.wrapping_add(i as u32);
                    let mut dest = if is_enc { src.wrapping_add(pc) } else { src.wrapping_sub(pc) };
                    dest >>= 2;
                    dest = ((0u32.wrapping_sub((dest >> 22) & 1)) << 22 & 0x3FFF_FFFF) | (dest & 0x003F_FFFF) | 0x4000_0000;
                    buf[i..i + 4].copy_from_slice(&dest.to_be_bytes());
                }
                i += 4;
            }
        }
        _ => {}
    }
}

// ---- Range Decoder & LZMA1/LZMA2 Decoder ----

struct RangeDecoder<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
    truncated: bool,
}

impl<'a> RangeDecoder<'a> {
    fn new(src: &'a [u8]) -> Result<Self, &'static str> {
        if src.len() < 5 || src[0] != 0 {
            return Err("corrupted LZMA range stream header");
        }
        let code = u32::from_be_bytes([src[1], src[2], src[3], src[4]]);
        Ok(Self {
            src,
            pos: 5,
            range: u32::MAX,
            code,
            truncated: false,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < RC_TOP_VALUE {
            self.range <<= 8;
            if self.pos < self.src.len() {
                self.code = (self.code << 8) | (self.src[self.pos] as u32);
                self.pos += 1;
            } else {
                self.truncated = true;
            }
        }
    }

    #[inline]
    fn is_finished(&self) -> bool {
        !self.truncated && self.code == 0
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> u32 {
        self.normalize();
        let bound = (self.range >> RC_BIT_MODEL_TOTAL_BITS) * (*prob as u32);
        if self.code < bound {
            self.range = bound;
            *prob += (RC_BIT_MODEL_TOTAL - *prob) >> RC_MOVE_BITS;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> RC_MOVE_BITS;
            1
        }
    }

    fn decode_bittree(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1usize;
        for _ in 0..bits {
            m = (m << 1) + (self.decode_bit(&mut probs[m]) as usize);
        }
        (m as u32) - (1u32 << bits)
    }

    fn decode_bittree_reverse(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1usize;
        let mut sym = 0u32;
        for i in 0..bits {
            let bit = self.decode_bit(&mut probs[m]);
            m = (m << 1) + (bit as usize);
            sym |= bit << i;
        }
        sym
    }

    fn decode_direct(&mut self, bits: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..bits {
            self.normalize();
            self.range >>= 1;
            v <<= 1;
            if self.code >= self.range {
                self.code -= self.range;
                v |= 1;
            }
        }
        v
    }
}

#[allow(dead_code)]
struct LzmaDecoderState {
    lc: u32,
    lp: u32,
    pb: u32,
    dict_size: usize,
    dict_start: usize,
    probs_lit: Vec<u16>,
    is_match: [[u16; POS_STATES_MAX]; STATES],
    is_rep: [u16; STATES],
    is_rep0: [u16; STATES],
    is_rep1: [u16; STATES],
    is_rep2: [u16; STATES],
    is_rep0_long: [[u16; POS_STATES_MAX]; STATES],
    dist_slot: [[u16; DIST_SLOTS]; DIST_STATES],
    dist_special: [u16; 1 + FULL_DISTANCES - (DIST_MODEL_END as usize)],
    dist_align: [u16; ALIGN_SIZE],
    match_len_choice: [u16; 2],
    match_len_low: [[u16; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
    match_len_mid: [[u16; LEN_MID_SYMBOLS]; POS_STATES_MAX],
    match_len_high: [u16; LEN_HIGH_SYMBOLS],
    rep_len_choice: [u16; 2],
    rep_len_low: [[u16; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
    rep_len_mid: [[u16; LEN_MID_SYMBOLS]; POS_STATES_MAX],
    rep_len_high: [u16; LEN_HIGH_SYMBOLS],
    state: usize,
    reps: [u32; REPS],
}

impl LzmaDecoderState {
    fn new(lc: u32, lp: u32, pb: u32, dict_size: usize) -> Result<Self, &'static str> {
        if lc + lp > 4 || pb > 4 {
            return Err("invalid LZMA properties");
        }
        let lit_size = LITERAL_CODER_SIZE << (lc + lp);
        Ok(Self {
            lc,
            lp,
            pb,
            dict_size: dict_size.max(4096),
            dict_start: 0,
            probs_lit: vec![RC_PROB_INIT; lit_size],
            is_match: [[RC_PROB_INIT; POS_STATES_MAX]; STATES],
            is_rep: [RC_PROB_INIT; STATES],
            is_rep0: [RC_PROB_INIT; STATES],
            is_rep1: [RC_PROB_INIT; STATES],
            is_rep2: [RC_PROB_INIT; STATES],
            is_rep0_long: [[RC_PROB_INIT; POS_STATES_MAX]; STATES],
            dist_slot: [[RC_PROB_INIT; DIST_SLOTS]; DIST_STATES],
            dist_special: [RC_PROB_INIT; 1 + FULL_DISTANCES - (DIST_MODEL_END as usize)],
            dist_align: [RC_PROB_INIT; ALIGN_SIZE],
            match_len_choice: [RC_PROB_INIT; 2],
            match_len_low: [[RC_PROB_INIT; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
            match_len_mid: [[RC_PROB_INIT; LEN_MID_SYMBOLS]; POS_STATES_MAX],
            match_len_high: [RC_PROB_INIT; LEN_HIGH_SYMBOLS],
            rep_len_choice: [RC_PROB_INIT; 2],
            rep_len_low: [[RC_PROB_INIT; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
            rep_len_mid: [[RC_PROB_INIT; LEN_MID_SYMBOLS]; POS_STATES_MAX],
            rep_len_high: [RC_PROB_INIT; LEN_HIGH_SYMBOLS],
            state: 0,
            reps: [0; REPS],
        })
    }

    fn reset_state(&mut self, lc: u32, lp: u32, pb: u32) -> Result<(), &'static str> {
        if lc + lp > 4 || pb > 4 {
            return Err("invalid LZMA properties");
        }
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.probs_lit.resize(LITERAL_CODER_SIZE << (lc + lp), RC_PROB_INIT);
        self.probs_lit.fill(RC_PROB_INIT);
        self.is_match = [[RC_PROB_INIT; POS_STATES_MAX]; STATES];
        self.is_rep = [RC_PROB_INIT; STATES];
        self.is_rep0 = [RC_PROB_INIT; STATES];
        self.is_rep1 = [RC_PROB_INIT; STATES];
        self.is_rep2 = [RC_PROB_INIT; STATES];
        self.is_rep0_long = [[RC_PROB_INIT; POS_STATES_MAX]; STATES];
        self.dist_slot = [[RC_PROB_INIT; DIST_SLOTS]; DIST_STATES];
        self.dist_special = [RC_PROB_INIT; 1 + FULL_DISTANCES - (DIST_MODEL_END as usize)];
        self.dist_align = [RC_PROB_INIT; ALIGN_SIZE];
        self.match_len_choice = [RC_PROB_INIT; 2];
        self.match_len_low = [[RC_PROB_INIT; LEN_LOW_SYMBOLS]; POS_STATES_MAX];
        self.match_len_mid = [[RC_PROB_INIT; LEN_MID_SYMBOLS]; POS_STATES_MAX];
        self.match_len_high = [RC_PROB_INIT; LEN_HIGH_SYMBOLS];
        self.rep_len_choice = [RC_PROB_INIT; 2];
        self.rep_len_low = [[RC_PROB_INIT; LEN_LOW_SYMBOLS]; POS_STATES_MAX];
        self.rep_len_mid = [[RC_PROB_INIT; LEN_MID_SYMBOLS]; POS_STATES_MAX];
        self.rep_len_high = [RC_PROB_INIT; LEN_HIGH_SYMBOLS];
        self.state = 0;
        self.reps = [0; REPS];
        Ok(())
    }

    fn reset_dict(&mut self, dict_start: usize) {
        self.dict_start = dict_start;
    }

    fn decode_len(rd: &mut RangeDecoder<'_>, choice: &mut [u16; 2], low: &mut [u16; LEN_LOW_SYMBOLS], mid: &mut [u16; LEN_MID_SYMBOLS], high: &mut [u16; LEN_HIGH_SYMBOLS]) -> usize {
        if rd.decode_bit(&mut choice[0]) == 0 {
            MATCH_LEN_MIN + rd.decode_bittree(low, LEN_LOW_BITS) as usize
        } else if rd.decode_bit(&mut choice[1]) == 0 {
            MATCH_LEN_MIN + LEN_LOW_SYMBOLS + rd.decode_bittree(mid, LEN_MID_BITS) as usize
        } else {
            MATCH_LEN_MIN + LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS + rd.decode_bittree(high, LEN_HIGH_BITS) as usize
        }
    }

    fn decode_chunk(
        &mut self,
        src: &[u8],
        expected_unc: Option<usize>,
        allow_eopm: bool,
        out: &mut Vec<u8>,
    ) -> Result<usize, &'static str> {
        let mut rd = RangeDecoder::new(src)?;
        let pos_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        let start_out = out.len();
        let target_unc = expected_unc.map(|e| start_out + e);
        let mut eopm_only = false;

        loop {
            if rd.truncated {
                return Err("truncated LZMA stream");
            }
            if let Some(t) = target_unc {
                if !eopm_only && out.len() >= t {
                    rd.normalize();
                    if rd.truncated {
                        return Err("truncated LZMA stream");
                    }
                    if rd.is_finished() {
                        return Ok(rd.pos);
                    }
                    if !allow_eopm {
                        return Err("LZMA stream did not finish cleanly");
                    }
                    eopm_only = true;
                }
            }
            let dict_pos = out.len().saturating_sub(self.dict_start);
            let avail = dict_pos.min(self.dict_size);
            let ps = dict_pos & pos_mask;
            if rd.decode_bit(&mut self.is_match[self.state][ps]) == 0 {
                if eopm_only {
                    return Err("unexpected literal after uncompressed size");
                }
                let prev_byte = if dict_pos == 0 { 0 } else { out[out.len() - 1] as usize };
                let sub_idx = (((dict_pos & lp_mask) << self.lc) + (prev_byte >> (8 - self.lc))) * LITERAL_CODER_SIZE;
                let probs = &mut self.probs_lit[sub_idx..sub_idx + LITERAL_CODER_SIZE];
                let mut sym = 1usize;
                if self.state >= 7 {
                    let back = self.reps[0] as usize + 1;
                    if back > avail {
                        return Err("invalid literal match_byte offset");
                    }
                    let mut mb = out[out.len() - back] as usize;
                    loop {
                        mb <<= 1;
                        let mb_bit = (mb >> 8) & 1;
                        let bit = rd.decode_bit(&mut probs[0x100 + (mb_bit << 8) + sym]) as usize;
                        sym = (sym << 1) | bit;
                        if mb_bit != bit {
                            break;
                        }
                        if sym >= 0x100 {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    let bit = rd.decode_bit(&mut probs[sym]) as usize;
                    sym = (sym << 1) | bit;
                }
                if rd.truncated {
                    return Err("truncated LZMA stream");
                }
                out.push((sym & 0xFF) as u8);
                self.state = state_update_literal(self.state);
            } else if rd.decode_bit(&mut self.is_rep[self.state]) == 1 {
                if eopm_only {
                    return Err("unexpected rep after uncompressed size");
                }
                if avail == 0 {
                    return Err("rep match with empty dictionary");
                }
                if rd.decode_bit(&mut self.is_rep0[self.state]) == 0 {
                    if rd.decode_bit(&mut self.is_rep0_long[self.state][ps]) == 0 {
                        if rd.truncated {
                            return Err("truncated LZMA stream");
                        }
                        self.state = state_update_short_rep(self.state);
                        let back = self.reps[0] as usize + 1;
                        if back > avail {
                            return Err("rep0 offset out of bounds");
                        }
                        out.push(out[out.len() - back]);
                        continue;
                    }
                } else {
                    let dist = if rd.decode_bit(&mut self.is_rep1[self.state]) == 0 {
                        self.reps[1]
                    } else if rd.decode_bit(&mut self.is_rep2[self.state]) == 0 {
                        let d = self.reps[2];
                        self.reps[2] = self.reps[1];
                        d
                    } else {
                        let d = self.reps[3];
                        self.reps[3] = self.reps[2];
                        self.reps[2] = self.reps[1];
                        d
                    };
                    self.reps[1] = self.reps[0];
                    self.reps[0] = dist;
                }
                let len = Self::decode_len(
                    &mut rd,
                    &mut self.rep_len_choice,
                    &mut self.rep_len_low[ps],
                    &mut self.rep_len_mid[ps],
                    &mut self.rep_len_high,
                );
                if rd.truncated {
                    return Err("truncated LZMA stream");
                }
                self.state = state_update_long_rep(self.state);
                let back = self.reps[0] as usize + 1;
                if back > avail {
                    return Err("LZMA distance exceeds output history");
                }
                if let Some(t) = target_unc {
                    if out.len() + len > t {
                        return Err("LZMA match exceeds uncompressed size");
                    }
                }
                for _ in 0..len {
                    let b = out[out.len() - back];
                    out.push(b);
                }
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                let len = Self::decode_len(
                    &mut rd,
                    &mut self.match_len_choice,
                    &mut self.match_len_low[ps],
                    &mut self.match_len_mid[ps],
                    &mut self.match_len_high,
                );
                self.state = state_update_match(self.state);
                let ds = get_dist_state(len as u32);
                let slot = rd.decode_bittree(&mut self.dist_slot[ds], DIST_SLOT_BITS);
                let dist = if slot < DIST_MODEL_START {
                    slot
                } else {
                    let footer_bits = (slot >> 1) - 1;
                    let base = (2 | (slot & 1)) << footer_bits;
                    if slot < DIST_MODEL_END {
                        let sp_off = (base - slot) as usize;
                        base + rd.decode_bittree_reverse(&mut self.dist_special[sp_off..], footer_bits)
                    } else {
                        let direct = rd.decode_direct(footer_bits - ALIGN_BITS) << ALIGN_BITS;
                        let align = rd.decode_bittree_reverse(&mut self.dist_align, ALIGN_BITS);
                        base + direct + align
                    }
                };
                if rd.truncated {
                    return Err("truncated LZMA stream");
                }
                if dist == u32::MAX {
                    if !allow_eopm || (target_unc.is_some() && !eopm_only) {
                        return Err("unexpected end of payload marker");
                    }
                    rd.normalize();
                    if !rd.is_finished() {
                        return Err("corrupted LZMA stream at EOPM");
                    }
                    return Ok(rd.pos);
                }
                if eopm_only {
                    return Err("unexpected match after uncompressed size");
                }
                self.reps[0] = dist;
                let back = self.reps[0] as usize + 1;
                if back > avail {
                    return Err("LZMA distance exceeds output history");
                }
                if let Some(t) = target_unc {
                    if out.len() + len > t {
                        return Err("LZMA match exceeds uncompressed size");
                    }
                }
                for _ in 0..len {
                    let b = out[out.len() - back];
                    out.push(b);
                }
            }
        }
    }
}

#[allow(dead_code)]
fn decode_lzma2(src: &[u8], dict_prop: u8) -> Result<Vec<u8>, &'static str> {
    let mut pos = 0usize;
    decode_lzma2_with_len(src, dict_prop, &mut pos)
}

fn parse_lzma_alone_header(src: &[u8]) -> Result<(u32, u32, u32, u32, Option<u64>), &'static str> {
    if src.len() < 13 {
        return Err("File is too small to be a .lzma file");
    }
    let prop = src[0] as u32;
    if prop >= 225 {
        return Err("Not a .lzma file");
    }
    let lc = prop % 9;
    let rem = prop / 9;
    let lp = rem % 5;
    let pb = rem / 5;
    let dict_size = u32::from_le_bytes([src[1], src[2], src[3], src[4]]);
    let raw_sz = u64::from_le_bytes([
        src[5], src[6], src[7], src[8], src[9], src[10], src[11], src[12],
    ]);
    let unc = if raw_sz == u64::MAX { None } else { Some(raw_sz) };
    Ok((lc, lp, pb, dict_size, unc))
}

fn is_auto_lzma_header(src: &[u8]) -> bool {
    let Ok((_, _, _, dict_size, unc)) = parse_lzma_alone_header(src) else {
        return false;
    };
    if dict_size != u32::MAX {
        if dict_size == 0 {
            return false;
        }
        let mut d = dict_size - 1;
        d |= d >> 2;
        d |= d >> 3;
        d |= d >> 4;
        d |= d >> 8;
        d |= d >> 16;
        d = d.wrapping_add(1);
        if d != dict_size {
            return false;
        }
    }
    if let Some(u) = unc {
        if u > (1u64 << 38) {
            return false;
        }
    }
    true
}

fn decode_lzma_alone(src: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (lc, lp, pb, dict_size, unc) = parse_lzma_alone_header(src)?;
    let mut dec = LzmaDecoderState::new(lc, lp, pb, dict_size as usize)?;
    let mut out = Vec::new();
    let expected = match unc {
        Some(u) => Some(usize::try_from(u).map_err(|_| "uncompressed size overflow")?),
        None => None,
    };
    dec.decode_chunk(&src[13..], expected, true, &mut out)?;
    Ok(out)
}

fn decode_lzip_with_ignore(src: &[u8], ignore_check: bool) -> Result<Vec<u8>, &'static str> {
    if src.len() < 18 || &src[0..4] != b"LZIP" {
        return Err("Not an lzip file");
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < src.len() {
        if pos > 0 && !src[pos..].starts_with(b"LZIP") {
            break;
        }
        if pos + 6 > src.len() || &src[pos..pos + 4] != b"LZIP" {
            return Err("corrupted lzip stream");
        }
        let ver = src[pos + 4];
        if ver > 1 {
            return Err("Unsupported lzip format version");
        }
        let footer_size = if ver == 0 { 12usize } else { 20usize };
        let ds_byte = src[pos + 5];
        let b2log = (ds_byte & 0x1F) as u32;
        let fracnum = (ds_byte >> 5) as u32;
        if b2log < 12 || b2log > 29 || (b2log == 12 && fracnum > 0) {
            return Err("invalid lzip dictionary size");
        }
        let dict_sz = (1usize << b2log) - ((fracnum as usize) << (b2log - 4));
        let mut dec = LzmaDecoderState::new(3, 0, 2, dict_sz)?;
        let member_out_start = out.len();
        let used = dec.decode_chunk(&src[pos + 6..], None, true, &mut out)?;
        let tr = pos + 6 + used;
        if tr + footer_size > src.len() {
            return Err("truncated lzip trailer");
        }
        let exp_crc = u32::from_le_bytes([src[tr], src[tr + 1], src[tr + 2], src[tr + 3]]);
        let exp_data_sz = u64::from_le_bytes([
            src[tr + 4], src[tr + 5], src[tr + 6], src[tr + 7],
            src[tr + 8], src[tr + 9], src[tr + 10], src[tr + 11],
        ]);
        if !ignore_check && crc32(&out[member_out_start..]) != exp_crc {
            return Err("lzip CRC32 mismatch");
        }
        if (out.len() - member_out_start) as u64 != exp_data_sz {
            return Err("lzip data size mismatch");
        }
        if ver > 0 {
            let exp_mem_sz = u64::from_le_bytes([
                src[tr + 12], src[tr + 13], src[tr + 14], src[tr + 15],
                src[tr + 16], src[tr + 17], src[tr + 18], src[tr + 19],
            ]);
            if (6 + used + footer_size) as u64 != exp_mem_sz {
                return Err("lzip member size mismatch");
            }
        }
        pos = tr + footer_size;
    }
    Ok(out)
}

fn decode_lzip(src: &[u8]) -> Result<Vec<u8>, &'static str> {
    decode_lzip_with_ignore(src, false)
}

// ---- `.xz` Multi-Stream Container Parser / Decoder ----

struct XzBlockInfo {
    comp_offset: u64,
    uncomp_offset: u64,
    total_size: u64,
    uncomp_size: u64,
    check: CheckType,
}

struct XzStreamInfo {
    comp_offset: u64,
    uncomp_offset: u64,
    comp_size: u64,
    uncomp_size: u64,
    check: CheckType,
    padding: u64,
    blocks: Vec<XzBlockInfo>,
}

fn validate_nonlast_filter(fid: u64, props: &[u8]) -> Result<(), &'static str> {
    match fid {
        FILTER_DELTA => {
            if props.len() != 1 {
                return Err("Invalid Delta filter properties");
            }
            Ok(())
        }
        FILTER_X86
        | FILTER_POWERPC
        | FILTER_IA64
        | FILTER_ARM
        | FILTER_ARMTHUMB
        | FILTER_SPARC
        | FILTER_ARM64
        | FILTER_RISCV => {
            if !props.is_empty() && props.len() != 4 {
                return Err("Invalid BCJ filter properties");
            }
            Ok(())
        }
        _ => Err("Unsupported filter in xz block"),
    }
}

fn decode_xz_container(
    src: &[u8],
    ignore_check: bool,
    collect_info: Option<&mut Vec<XzStreamInfo>>,
    dst: Option<&mut Vec<u8>>,
) -> Result<bool, &'static str> {
    let mut budget = rustbox_core::limits::ResourceBudget::archive_default();
    decode_xz_container_with_budget(src, ignore_check, collect_info, dst, &mut budget)
}

fn decode_xz_container_with_budget(
    src: &[u8],
    ignore_check: bool,
    mut collect_info: Option<&mut Vec<XzStreamInfo>>,
    mut dst: Option<&mut Vec<u8>>,
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> Result<bool, &'static str> {
    if src.len() < 24 {
        return Err("File is too small to be an xz file");
    }
    let mut pos = 0usize;
    let mut total_uncomp = 0u64;
    let mut saw_unsupported_check = false;

    while pos < src.len() {
        let stream_start = pos;
        let stream_unc_start = total_uncomp;
        if pos + 12 > src.len() || &src[pos..pos + 6] != XZ_HEADER_MAGIC {
            return Err("File format not recognized");
        }
        let flags = [src[pos + 6], src[pos + 7]];
        if flags[0] != 0 {
            return Err("Unsupported stream header flags");
        }
        let check = CheckType::from_id(flags[1])?;
        if !check.is_supported() {
            saw_unsupported_check = true;
        }
        let hdr_crc = u32::from_le_bytes([src[pos + 8], src[pos + 9], src[pos + 10], src[pos + 11]]);
        if hdr_crc != crc32(&flags) {
            return Err("Stream header CRC mismatch");
        }
        pos += 12;

        let mut blocks_info = Vec::new();
        let mut records: Vec<(u64, u64)> = Vec::new();

        loop {
            if pos >= src.len() {
                return Err("Unexpected end of xz stream");
            }
            if src[pos] == 0x00 {
                // Index starts here
                break;
            }
            let blk_start = pos;
            let enc_sz = src[pos] as usize;
            let hdr_len = (enc_sz + 1) * 4;
            if pos + hdr_len > src.len() {
                return Err("Truncated block header");
            }
            let bh_slice = &src[pos..pos + hdr_len];
            let exp_crc = u32::from_le_bytes([
                bh_slice[hdr_len - 4],
                bh_slice[hdr_len - 3],
                bh_slice[hdr_len - 2],
                bh_slice[hdr_len - 1],
            ]);
            if exp_crc != crc32(&bh_slice[..hdr_len - 4]) {
                return Err("Block header CRC mismatch");
            }
            let bflags = bh_slice[1];
            if (bflags & 0x3C) != 0 {
                return Err("Unsupported block header flags");
            }
            let n_filters = ((bflags & 3) + 1) as usize;
            let has_comp = (bflags & 0x40) != 0;
            let has_unc = (bflags & 0x80) != 0;
            let mut bp = 2usize;
            let exp_comp_size = if has_comp {
                let c = decode_vli(&bh_slice[..hdr_len - 4], &mut bp)?;
                if c == 0 {
                    return Err("Block compressed size cannot be zero");
                }
                let unpadded = c
                    .checked_add(hdr_len as u64 + check.size() as u64)
                    .ok_or("Block compressed size overflow")?;
                if unpadded > XZ_UNPADDED_MAX {
                    return Err("Block compressed size exceeds maximum");
                }
                Some(c)
            } else {
                None
            };
            let exp_unc_size = if has_unc {
                Some(decode_vli(&bh_slice[..hdr_len - 4], &mut bp)?)
            } else {
                None
            };
            let mut filters = Vec::with_capacity(n_filters);
            for _ in 0..n_filters {
                let fid = decode_vli(&bh_slice[..hdr_len - 4], &mut bp)?;
                if fid >= 0x4000_0000_0000_0000 {
                    return Err("Reserved filter ID");
                }
                let plen = decode_vli(&bh_slice[..hdr_len - 4], &mut bp)? as usize;
                if bp + plen > hdr_len - 4 {
                    return Err("Filter props exceed block header");
                }
                let props = &bh_slice[bp..bp + plen];
                bp += plen;
                filters.push((fid, props.to_vec()));
            }
            while bp < hdr_len - 4 {
                if bh_slice[bp] != 0x00 {
                    return Err("Unsupported block header padding");
                }
                bp += 1;
            }
            pos += hdr_len;

            // Last filter must be LZMA2; all prior filters must be supported non-LZMA2 filters
            let (last_id, last_props) = filters.pop().ok_or("Empty filter chain")?;
            if last_id != FILTER_LZMA2 || last_props.len() != 1 {
                return Err("Unsupported last filter in xz block");
            }
            for (fid, props) in &filters {
                validate_nonlast_filter(*fid, props)?;
            }
            let dict_prop = last_props[0];

            // Decode LZMA2 tracking exact bytes consumed
            let payload_start = pos;
            let comp_end = match exp_comp_size {
                Some(c) => {
                    let c_usize = usize::try_from(c).map_err(|_| "Block compressed size overflow")?;
                    let end = payload_start.checked_add(c_usize).ok_or("Block compressed size overflow")?;
                    if end > src.len() {
                        return Err("Truncated block compressed data");
                    }
                    end
                }
                None => src.len(),
            };
            let decoded_raw =
                decode_lzma2_with_budget(&src[pos..comp_end], dict_prop, &mut pos, budget)?;
            let comp_len = pos - payload_start;
            if let Some(c) = exp_comp_size {
                if comp_len as u64 != c {
                    return Err("Block compressed size mismatch");
                }
            }
            while (pos - payload_start) % 4 != 0 {
                if pos >= src.len() || src[pos] != 0 {
                    return Err("Invalid block padding");
                }
                pos += 1;
            }
            if pos + check.size() > src.len() {
                return Err("Truncated block check");
            }
            let mut plain = decoded_raw;
            for (fid, props) in filters.into_iter().rev() {
                match fid {
                    FILTER_DELTA => {
                        let d = props.first().copied().unwrap_or(0).wrapping_add(1);
                        plain = apply_filter_decode(&plain, PreFilter::Delta(d));
                    }
                    id => {
                        let start_off = if props.len() == 4 {
                            u32::from_le_bytes([props[0], props[1], props[2], props[3]])
                        } else {
                            0
                        };
                        plain = apply_filter_decode(&plain, PreFilter::Bcj(id, start_off));
                    }
                }
            }
            if let Some(u) = exp_unc_size {
                if plain.len() as u64 != u {
                    return Err("Block uncompressed size mismatch");
                }
            }
            if !ignore_check && check.is_supported() && check != CheckType::None {
                let expected = compute_check(check, &plain);
                if &src[pos..pos + check.size()] != expected.as_slice() {
                    return Err("Compressed data check failed");
                }
            }
            pos += check.size();

            let unpadded = (hdr_len + comp_len + check.size()) as u64;
            let unc_sz = plain.len() as u64;
            records.push((unpadded, unc_sz));
            blocks_info.push(XzBlockInfo {
                comp_offset: blk_start as u64,
                uncomp_offset: total_uncomp,
                total_size: (pos - blk_start) as u64,
                uncomp_size: unc_sz,
                check,
            });
            total_uncomp = total_uncomp
                .checked_add(unc_sz)
                .filter(|&v| v <= XZ_VLI_MAX)
                .ok_or("Uncompressed size overflow")?;
            if let Some(ref mut d) = dst {
                d.extend_from_slice(&plain);
            }
        }

        // Parse & verify Index
        let idx_start = pos;
        let mut ip = pos + 1;
        let n_rec = decode_vli(src, &mut ip)? as usize;
        if n_rec != records.len() {
            return Err("Index record count mismatch");
        }
        for &(exp_u, exp_unc) in &records {
            let u = decode_vli(src, &mut ip)?;
            let unc = decode_vli(src, &mut ip)?;
            if u < XZ_UNPADDED_MIN || u > XZ_UNPADDED_MAX || u != exp_u || unc != exp_unc {
                return Err("Index record size mismatch");
            }
        }
        while (ip - idx_start) % 4 != 0 {
            if ip >= src.len() || src[ip] != 0 {
                return Err("Invalid index padding");
            }
            ip += 1;
        }
        if ip + 4 > src.len() {
            return Err("Truncated index CRC");
        }
        let idx_crc = u32::from_le_bytes([src[ip], src[ip + 1], src[ip + 2], src[ip + 3]]);
        if idx_crc != crc32(&src[idx_start..ip]) {
            return Err("Index CRC mismatch");
        }
        pos = ip + 4;
        let idx_total_size = (pos - idx_start) as u64;

        // Parse & verify Stream Footer
        if pos + 12 > src.len() || &src[pos + 10..pos + 12] != XZ_FOOTER_MAGIC {
            return Err("Missing or invalid stream footer");
        }
        let fcrc = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
        if fcrc != crc32(&src[pos + 4..pos + 10]) {
            return Err("Stream footer CRC mismatch");
        }
        let bwd_size = u32::from_le_bytes([src[pos + 4], src[pos + 5], src[pos + 6], src[pos + 7]]) as u64;
        if (bwd_size + 1) * 4 != idx_total_size {
            return Err("Stream footer backward size mismatch");
        }
        if src[pos + 8] != flags[0] || src[pos + 9] != flags[1] {
            return Err("Stream footer flags mismatch");
        }
        pos += 12;

        let mut pad = 0u64;
        while pos + 4 <= src.len() && src[pos..pos + 4] == [0, 0, 0, 0] {
            pos += 4;
            pad += 4;
        }
        if let Some(ref mut list) = collect_info {
            list.push(XzStreamInfo {
                comp_offset: stream_start as u64,
                uncomp_offset: stream_unc_start,
                comp_size: (pos - stream_start) as u64 - pad,
                uncomp_size: total_uncomp - stream_unc_start,
                check,
                padding: pad,
                blocks: blocks_info,
            });
        }
    }
    Ok(saw_unsupported_check)
}

fn parse_xz_index_info(src: &[u8]) -> Result<(Vec<XzStreamInfo>, bool), &'static str> {
    if src.len() < 24 {
        return Err("File is too small to be an xz file");
    }
    let mut end = src.len();
    let mut saw_unsupported_check = false;
    let mut file_uncomp_total = 0u64;
    let mut streams_rev: Vec<XzStreamInfo> = Vec::new();

    while end > 0 {
        let mut pad = 0u64;
        while end >= 4 && src[end - 4..end] == [0, 0, 0, 0] {
            end -= 4;
            pad += 4;
        }
        if end == 0 {
            return Err("File format not recognized");
        }
        if end < 24 {
            return Err("Missing or invalid stream footer");
        }
        let f_off = end - 12;
        if &src[f_off + 10..end] != XZ_FOOTER_MAGIC {
            return Err("Missing or invalid stream footer");
        }
        let fcrc = u32::from_le_bytes([src[f_off], src[f_off + 1], src[f_off + 2], src[f_off + 3]]);
        if fcrc != crc32(&src[f_off + 4..f_off + 10]) {
            return Err("Stream footer CRC mismatch");
        }
        let f_flags = [src[f_off + 8], src[f_off + 9]];
        if f_flags[0] != 0 {
            return Err("Unsupported stream flags");
        }
        let check = CheckType::from_id(f_flags[1])?;
        if !check.is_supported() {
            saw_unsupported_check = true;
        }
        let bwd = u32::from_le_bytes([src[f_off + 4], src[f_off + 5], src[f_off + 6], src[f_off + 7]]) as u64;
        let idx_size = (bwd + 1) * 4;
        if idx_size < 8 || idx_size > (f_off as u64).saturating_sub(12) {
            return Err("Invalid stream backward size");
        }
        let idx_start = f_off - (idx_size as usize);
        if src[idx_start] != 0x00 {
            return Err("Invalid index indicator");
        }
        let idx_crc = u32::from_le_bytes([
            src[f_off - 4],
            src[f_off - 3],
            src[f_off - 2],
            src[f_off - 1],
        ]);
        if idx_crc != crc32(&src[idx_start..f_off - 4]) {
            return Err("Index CRC mismatch");
        }
        let idx_body = &src[..f_off - 4];
        let mut ip = idx_start + 1;
        let n_rec_u64 = decode_vli(idx_body, &mut ip)?;
        let n_rec = usize::try_from(n_rec_u64).map_err(|_| "Index record count overflow")?;
        if n_rec > (f_off - 4 - ip) / 2 {
            return Err("Truncated index records");
        }
        let mut blocks = Vec::with_capacity(n_rec);
        let mut blocks_comp_total = 0u64;
        let mut stream_uncomp = 0u64;
        for _ in 0..n_rec {
            let unpadded = decode_vli(idx_body, &mut ip)?;
            let uncomp = decode_vli(idx_body, &mut ip)?;
            if unpadded < XZ_UNPADDED_MIN || unpadded > XZ_UNPADDED_MAX || uncomp > XZ_VLI_MAX {
                return Err("Invalid index record");
            }
            stream_uncomp = stream_uncomp
                .checked_add(uncomp)
                .filter(|&v| v <= XZ_VLI_MAX)
                .ok_or("Index uncompressed size overflow")?;
            file_uncomp_total = file_uncomp_total
                .checked_add(uncomp)
                .filter(|&v| v <= XZ_VLI_MAX)
                .ok_or("Index uncompressed size overflow")?;
            let total_blk = (unpadded + 3) & !3;
            blocks_comp_total = blocks_comp_total
                .checked_add(total_blk)
                .filter(|&v| v <= XZ_UNPADDED_MAX)
                .ok_or("Index compressed size overflow")?;
            blocks.push(XzBlockInfo {
                comp_offset: 0,
                uncomp_offset: 0,
                total_size: total_blk,
                uncomp_size: uncomp,
                check,
            });
        }
        while ip < f_off - 4 {
            if src[ip] != 0x00 {
                return Err("Invalid index padding");
            }
            ip += 1;
        }
        if idx_start < 12 || blocks_comp_total > (idx_start - 12) as u64 {
            return Err("Index blocks exceed stream size");
        }
        let stream_start = idx_start - 12 - (blocks_comp_total as usize);
        if &src[stream_start..stream_start + 6] != XZ_HEADER_MAGIC {
            return Err("File format not recognized");
        }
        if src[stream_start + 6..stream_start + 8] != f_flags {
            return Err("Stream header/footer flags mismatch");
        }
        let hcrc = u32::from_le_bytes([
            src[stream_start + 8],
            src[stream_start + 9],
            src[stream_start + 10],
            src[stream_start + 11],
        ]);
        if hcrc != crc32(&f_flags) {
            return Err("Stream header CRC mismatch");
        }

        streams_rev.push(XzStreamInfo {
            comp_offset: stream_start as u64,
            uncomp_offset: 0,
            comp_size: (end - stream_start) as u64 - pad,
            uncomp_size: stream_uncomp,
            check,
            padding: pad,
            blocks,
        });
        end = stream_start;
    }

    streams_rev.reverse();
    let mut running_unc = 0u64;
    for st in &mut streams_rev {
        st.uncomp_offset = running_unc;
        let mut blk_comp = st.comp_offset + 12;
        let mut blk_unc = running_unc;
        for bl in &mut st.blocks {
            bl.comp_offset = blk_comp;
            bl.uncomp_offset = blk_unc;
            blk_comp += bl.total_size;
            blk_unc += bl.uncomp_size;
        }
        running_unc += st.uncomp_size;
    }
    Ok((streams_rev, saw_unsupported_check))
}

fn decode_lzma2_with_len(src: &[u8], dict_prop: u8, global_pos: &mut usize) -> Result<Vec<u8>, &'static str> {
    let mut budget = rustbox_core::limits::ResourceBudget::archive_default();
    decode_lzma2_with_budget(src, dict_prop, global_pos, &mut budget)
}

fn decode_lzma2_with_budget(
    src: &[u8],
    dict_prop: u8,
    global_pos: &mut usize,
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> Result<Vec<u8>, &'static str> {
    let dict_size = if dict_prop > 40 {
        return Err("invalid LZMA2 dictionary size property");
    } else if dict_prop == 40 {
        u32::MAX as usize
    } else {
        ((2 | ((dict_prop as usize) & 1)) << ((dict_prop as usize / 2) + 11)).min(128 * 1024 * 1024)
    };
    let mut dec = LzmaDecoderState::new(3, 0, 2, dict_size)?;
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut last_budget_in = 0usize;
    let mut need_dict_reset = true;
    let mut need_props = true;
    while pos < src.len() {
        let ctrl = src[pos];
        pos += 1;
        if ctrl == 0x00 {
            *global_pos += pos;
            return Ok(out);
        }
        if ctrl >= 0x80 {
            let mode = (ctrl >> 5) & 3;
            let reset_dict = mode == 3;
            let reset_state = mode >= 1;
            let has_props = mode >= 2;
            if (need_dict_reset && !reset_dict) || (need_props && !has_props) {
                return Err("LZMA2 chunk missing reset/props");
            }
            if pos + 4 > src.len() {
                return Err("truncated LZMA2 chunk header");
            }
            let unc_sz = ((((ctrl & 0x1F) as usize) << 16)
                | ((src[pos] as usize) << 8)
                | (src[pos + 1] as usize))
                + 1;
            let comp_sz = (((src[pos + 2] as usize) << 8) | (src[pos + 3] as usize)) + 1;
            pos += 4;
            if has_props {
                if pos >= src.len() {
                    return Err("truncated LZMA2 props byte");
                }
                let prop = src[pos] as u32;
                pos += 1;
                if prop >= 225 {
                    return Err("invalid LZMA2 properties");
                }
                let lc = prop % 9;
                let rem = prop / 9;
                let lp = rem % 5;
                let pb = rem / 5;
                dec.reset_state(lc, lp, pb)?;
                need_props = false;
            } else if reset_state {
                dec.reset_state(dec.lc, dec.lp, dec.pb)?;
            }
            if reset_dict {
                dec.reset_dict(out.len());
                need_dict_reset = false;
            }
            if pos + comp_sz > src.len() {
                return Err("truncated LZMA2 compressed payload");
            }
            let next_in = pos + comp_sz;
            let in_delta = next_in.saturating_sub(last_budget_in) as u64;
            last_budget_in = next_in;
            budget
                .record_io_and_check_ratio(in_delta, unc_sz as u64)
                .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
            let before_out = out.len();
            let used = dec.decode_chunk(&src[pos..pos + comp_sz], Some(unc_sz), false, &mut out)?;
            if used != comp_sz || out.len() != before_out + unc_sz {
                return Err("LZMA2 chunk size mismatch");
            }
            pos += comp_sz;
        } else if ctrl <= 0x02 {
            let reset_dict = ctrl == 0x01;
            if !reset_dict && need_dict_reset {
                return Err("uncompressed chunk before dict reset");
            }
            if pos + 2 > src.len() {
                return Err("truncated uncompressed LZMA2 header");
            }
            let unc_sz = (((src[pos] as usize) << 8) | (src[pos + 1] as usize)) + 1;
            pos += 2;
            if pos + unc_sz > src.len() {
                return Err("truncated uncompressed LZMA2 payload");
            }
            let next_in = pos + unc_sz;
            let in_delta = next_in.saturating_sub(last_budget_in) as u64;
            last_budget_in = next_in;
            budget
                .record_io_and_check_ratio(in_delta, unc_sz as u64)
                .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
            if reset_dict {
                dec.reset_dict(out.len());
                need_dict_reset = false;
                need_props = true;
            }
            out.extend_from_slice(&src[pos..pos + unc_sz]);
            pos += unc_sz;
        } else {
            return Err("invalid LZMA2 control byte");
        }
    }
    Err("missing LZMA2 end marker")
}

pub(crate) fn xz_decompress_bytes(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    if input.starts_with(XZ_HEADER_MAGIC) {
        let mut out = Vec::new();
        decode_xz_container(input, false, None, Some(&mut out))?;
        Ok(out)
    } else if input.starts_with(b"LZIP") {
        decode_lzip(input)
    } else {
        decode_lzma_alone(input)
    }
}

// ---- `--list` Size Formatting ----

fn xz_si_size(val: u64) -> alloc::string::String {
    const SUFFIX: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "EiB"];
    if val < 10000 {
        return alloc::format!("{} B", val);
    }
    let mut u = 1usize;
    let mut denom = 1024.0f64;
    while u + 1 < SUFFIX.len() && (val as f64) / denom >= 9999.9 {
        denom *= 1024.0;
        u += 1;
    }
    let f = (val as f64) / denom;
    let scaled = ((f * 10.0) + 0.5) as u64;
    alloc::format!("{}.{} {}", scaled / 10, scaled % 10, SUFFIX[u])
}

fn format_ratio(comp: u64, unc: u64) -> alloc::string::String {
    if unc == 0 {
        alloc::string::String::from("---")
    } else {
        let r = (comp as f64) / (unc as f64);
        if r > 9.999 {
            alloc::string::String::from("--- ")
        } else {
            let scaled = ((r * 1000.0) + 0.5) as u64;
            alloc::format!("{}.{:03}", scaled / 1000, scaled % 1000)
        }
    }
}

// ---- Sys IO Helpers ----

fn read_all_stdin(sys: &mut dyn Sys) -> Result<Vec<u8>, &'static str> {
    let mut data = Vec::new();
    let mut buf = [0u8; 32768];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(_) => return Err("read error"),
        }
    }
    Ok(data)
}

fn write_all_stdout(sys: &mut dyn Sys, data: &[u8]) -> Result<(), &'static str> {
    sys.write_stdout(data).map_err(|_| "write error")
}

fn write_all_stderr(sys: &mut dyn Sys, data: &[u8]) {
    let _ = sys.write_stderr(data);
}

static XZ_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn write_xz_output_atomic(
    sys: &mut dyn Sys,
    dest: &[u8],
    data: &[u8],
    mode: u32,
    force: bool,
) -> Result<(), &'static str> {
    if !force && sys.stat(dest, false).is_ok() {
        return Err("destination file exists");
    }
    let slash_pos = dest.iter().rposition(|&b| b == b'/');
    let dir_prefix = slash_pos.map_or(&b""[..], |idx| &dest[..=idx]);
    let pid = sys.getpid();
    let mut opened: Option<(Vec<u8>, i32)> = None;
    for _ in 0..64 {
        let seq = XZ_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = alloc::format!(".xz.tmp.{}.{}", pid, seq);
        let mut tmp = Vec::with_capacity(dir_prefix.len() + suffix.len());
        tmp.extend_from_slice(dir_prefix);
        tmp.extend_from_slice(suffix.as_bytes());
        match sys.open_create_mode(&tmp, 0o600, true, true) {
            Ok(fd) => {
                opened = Some((tmp, fd));
                break;
            }
            Err(17) => continue,
            Err(_) => return Err("cannot create temporary output"),
        }
    }
    let (tmp_path, fd) = opened.ok_or("cannot create temporary output")?;

    let mut off = 0usize;
    while off < data.len() {
        match sys.write_fd_partial(fd, &data[off..]) {
            Ok(0) | Err(_) => {
                let _ = sys.close_fd(fd);
                let _ = sys.unlink(&tmp_path);
                return Err("write error");
            }
            Ok(n) => off += n,
        }
    }

    let mut need_path_chmod = false;
    if let Err(e) = sys.fchmod_fd(fd, mode & 0o0777) {
        if e == 38 {
            need_path_chmod = true;
        } else {
            let _ = sys.close_fd(fd);
            let _ = sys.unlink(&tmp_path);
            return Err("cannot set permissions");
        }
    }

    if sys.close_fd(fd).is_err() {
        let _ = sys.unlink(&tmp_path);
        return Err("close error");
    }

    if need_path_chmod {
        let _ = sys.chmod_path(&tmp_path, mode & 0o0777);
    }

    if let Err(e) = sys.rename_noreplace(&tmp_path, dest, !force) {
        if e == 22 || e == 38 {
            if !force && sys.stat(dest, false).is_ok() {
                let _ = sys.unlink(&tmp_path);
                return Err("destination file exists");
            }
            if sys.rename_noreplace(&tmp_path, dest, false).is_ok() {
                return Ok(());
            }
        }
        let _ = sys.unlink(&tmp_path);
        return Err("cannot rename temporary output");
    }
    Ok(())
}

fn emit_doc(prog: &[u8], applet: &[u8], flag: &[u8], sys: &mut dyn Sys) -> Option<i32> {
    if let Some((rc, full_prog, out, err)) = lookup_wave31_doc(applet, flag) {
        let out_p = apply_prog_subst(&out, prog, full_prog);
        let err_p = apply_prog_subst(&err, prog, full_prog);
        let _ = sys.write_stdout(&out_p);
        let _ = sys.write_stderr(&err_p);
        return Some(rc);
    }
    None
}

// ---- `xz` / `unxz` / `xzcat` / `lzma` / `unlzma` / `lzcat` ----

fn validate_suffix(s: &[u8], sys: &mut dyn Sys) -> Result<Vec<u8>, ()> {
    if s.is_empty() || s.contains(&b'/') {
        write_all_stderr(sys, b"xz: Invalid filename suffix\n");
        return Err(());
    }
    Ok(s.to_vec())
}

fn strip_file_suffix<'a>(name: &'a [u8], suf: &[u8]) -> Option<&'a [u8]> {
    if name.len() > suf.len() && name[name.len() - suf.len() - 1] != b'/' && name.ends_with(suf) {
        Some(&name[..name.len() - suf.len()])
    } else {
        None
    }
}

fn parse_size_arg(s: &[u8]) -> Option<u32> {
    let (digits, mult) = if let Some(d) = s.strip_suffix(b"KiB") {
        (d, 1024u64)
    } else if let Some(d) = s.strip_suffix(b"MiB") {
        (d, 1024u64 * 1024)
    } else if let Some(d) = s.strip_suffix(b"GiB") {
        (d, 1024u64 * 1024 * 1024)
    } else if let Some(d) = s.strip_suffix(b"k").or_else(|| s.strip_suffix(b"K")) {
        (d, 1024u64)
    } else if let Some(d) = s.strip_suffix(b"m").or_else(|| s.strip_suffix(b"M")) {
        (d, 1024u64 * 1024)
    } else {
        (s, 1u64)
    };
    let val = core::str::from_utf8(digits).ok()?.parse::<u64>().ok()?;
    u32::try_from(val.checked_mul(mult)?).ok()
}

struct LzmaFilterOverrides {
    lc: Option<u32>,
    lp: Option<u32>,
    pb: Option<u32>,
    dict_size: Option<u32>,
}

fn parse_lzma_filter_spec(
    spec: &[u8],
    preset: &mut u32,
    extreme: &mut bool,
    ovr: &mut LzmaFilterOverrides,
) {
    if spec.is_empty() {
        return;
    }
    for part in spec.split(|&b| b == b',') {
        if let Some(val) = part.strip_prefix(b"preset=") {
            if let Some(rest) = val.strip_suffix(b"e") {
                if let Some(n) = core::str::from_utf8(rest).ok().and_then(|s| s.parse::<u32>().ok()) {
                    *preset = n.min(9);
                    *extreme = true;
                }
            } else if let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<u32>().ok()) {
                *preset = n.min(9);
                *extreme = false;
            }
        } else if let Some(val) = part.strip_prefix(b"lc=") {
            ovr.lc = core::str::from_utf8(val).ok().and_then(|s| s.parse::<u32>().ok());
        } else if let Some(val) = part.strip_prefix(b"lp=") {
            ovr.lp = core::str::from_utf8(val).ok().and_then(|s| s.parse::<u32>().ok());
        } else if let Some(val) = part.strip_prefix(b"pb=") {
            ovr.pb = core::str::from_utf8(val).ok().and_then(|s| s.parse::<u32>().ok());
        } else if let Some(val) = part.strip_prefix(b"dict=") {
            ovr.dict_size = parse_size_arg(val);
        }
    }
}

fn read_files_list(
    path: Option<&[u8]>,
    sep: u8,
    inputs: &mut Vec<Vec<u8>>,
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    let data = match path {
        Some(p) if !p.is_empty() && p != b"-" => match sys.read_file(p) {
            Ok(d) => d,
            Err(_) => {
                let mut msg = b"xz: ".to_vec();
                msg.extend_from_slice(p);
                msg.extend_from_slice(b": No such file or directory\n");
                write_all_stderr(sys, &msg);
                return Err(());
            }
        },
        _ => read_all_stdin(sys).map_err(|_| ())?,
    };
    for line in data.split(|&b| b == sep) {
        if !line.is_empty() {
            inputs.push(line.to_vec());
        }
    }
    Ok(())
}

fn run_xz_cli(applet: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let is_lzma_name = matches!(applet, b"lzma" | b"unlzma" | b"lzcat");
    let mut decompress = matches!(applet, b"unxz" | b"xzcat" | b"unlzma" | b"lzcat");
    let mut explicit_stdout = matches!(applet, b"xzcat" | b"lzcat");
    let mut test_only = false;
    let mut list_only = false;
    let mut keep = false;
    let mut force = false;
    let mut quiet = 0u32;
    let mut no_warn = false;
    let mut verbose = 0u32;
    let mut ignore_check = false;
    let mut format = if is_lzma_name {
        FormatMode::Lzma
    } else {
        FormatMode::Auto
    };
    let mut check = CheckType::Crc64;
    let mut preset = 6u32;
    let mut extreme = false;
    let mut single_thread = false;
    let mut custom_suffix: Option<Vec<u8>> = None;
    let mut prefilters: Vec<PreFilter> = Vec::new();
    let mut raw_use_lzma1 = false;
    let mut lzma_ovr = LzmaFilterOverrides {
        lc: None,
        lp: None,
        pb: None,
        dict_size: None,
    };
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    let mut used_files_opt = false;
    let mut after_dd = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !after_dd && a == b"--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd && (a == b"--help" || a == b"-H" || a == b"-h") {
            let key = if a == b"-h" { &b"-h"[..] } else { &b"--help"[..] };
            if let Some(rc) = emit_doc(prog, applet, key, sys) {
                return rc;
            }
        }
        if !after_dd && (a == b"--version" || a == b"-V") {
            let key = if a == b"-V" { &b"-V"[..] } else { &b"--version"[..] };
            if let Some(rc) = emit_doc(prog, applet, key, sys) {
                return rc;
            }
        }
        if !after_dd && a.starts_with(b"--") {
            if a == b"--compress" {
                decompress = false;
            } else if a == b"--decompress" || a == b"--uncompress" {
                decompress = true;
            } else if a == b"--test" {
                test_only = true;
                decompress = true;
            } else if a == b"--list" {
                list_only = true;
            } else if a == b"--keep" {
                keep = true;
            } else if a == b"--force" {
                force = true;
            } else if a == b"--stdout" || a == b"--to-stdout" {
                explicit_stdout = true;
            } else if a == b"--quiet" {
                quiet += 1;
            } else if a == b"--no-warn" {
                no_warn = true;
            } else if a == b"--verbose" {
                verbose += 1;
            } else if a == b"--extreme" {
                extreme = true;
            } else if a == b"--ignore-check" {
                ignore_check = true;
            } else if let Some(rest) = a.strip_prefix(b"--format=") {
                format = match rest {
                    b"auto" => FormatMode::Auto,
                    b"xz" => FormatMode::Xz,
                    b"lzma" | b"alone" => FormatMode::Lzma,
                    b"lzip" => FormatMode::Lzip,
                    b"raw" => FormatMode::Raw,
                    _ => {
                        write_all_stderr(sys, b"xz: unsupported format\n");
                        return 1;
                    }
                };
            } else if a == b"--format" && i + 1 < args.len() {
                i += 1;
                format = match args[i] {
                    b"auto" => FormatMode::Auto,
                    b"xz" => FormatMode::Xz,
                    b"lzma" | b"alone" => FormatMode::Lzma,
                    b"lzip" => FormatMode::Lzip,
                    b"raw" => FormatMode::Raw,
                    _ => return 1,
                };
            } else if let Some(rest) = a.strip_prefix(b"--check=") {
                check = match rest {
                    b"none" => CheckType::None,
                    b"crc32" => CheckType::Crc32,
                    b"crc64" => CheckType::Crc64,
                    b"sha256" => CheckType::Sha256,
                    _ => return 1,
                };
            } else if a == b"--check" && i + 1 < args.len() {
                i += 1;
                check = match args[i] {
                    b"none" => CheckType::None,
                    b"crc32" => CheckType::Crc32,
                    b"crc64" => CheckType::Crc64,
                    b"sha256" => CheckType::Sha256,
                    _ => return 1,
                };
            } else if let Some(rest) = a.strip_prefix(b"--suffix=") {
                let Ok(s) = validate_suffix(rest, sys) else {
                    return 1;
                };
                custom_suffix = Some(s);
            } else if a == b"--suffix" && i + 1 < args.len() {
                i += 1;
                let Ok(s) = validate_suffix(args[i], sys) else {
                    return 1;
                };
                custom_suffix = Some(s);
            } else if let Some(rest) = a.strip_prefix(b"--threads=") {
                single_thread = rest == b"1";
            } else if a == b"--threads" && i + 1 < args.len() {
                i += 1;
                single_thread = args[i] == b"1";
            } else if a == b"--lzma1" {
                raw_use_lzma1 = true;
            } else if let Some(rest) = a.strip_prefix(b"--lzma1=") {
                raw_use_lzma1 = true;
                parse_lzma_filter_spec(rest, &mut preset, &mut extreme, &mut lzma_ovr);
            } else if a == b"--lzma2" {
                raw_use_lzma1 = false;
            } else if let Some(rest) = a.strip_prefix(b"--lzma2=") {
                raw_use_lzma1 = false;
                parse_lzma_filter_spec(rest, &mut preset, &mut extreme, &mut lzma_ovr);
            } else if a == b"--x86" {
                prefilters.push(PreFilter::Bcj(FILTER_X86, 0));
            } else if a == b"--powerpc" {
                prefilters.push(PreFilter::Bcj(FILTER_POWERPC, 0));
            } else if a == b"--ia64" {
                prefilters.push(PreFilter::Bcj(FILTER_IA64, 0));
            } else if a == b"--arm" {
                prefilters.push(PreFilter::Bcj(FILTER_ARM, 0));
            } else if a == b"--armthumb" {
                prefilters.push(PreFilter::Bcj(FILTER_ARMTHUMB, 0));
            } else if a == b"--arm64" {
                prefilters.push(PreFilter::Bcj(FILTER_ARM64, 0));
            } else if a == b"--sparc" {
                prefilters.push(PreFilter::Bcj(FILTER_SPARC, 0));
            } else if a == b"--riscv" {
                prefilters.push(PreFilter::Bcj(FILTER_RISCV, 0));
            } else if a == b"--delta" {
                prefilters.push(PreFilter::Delta(1));
            } else if let Some(rest) = a.strip_prefix(b"--delta=dist=") {
                let d = core::str::from_utf8(rest).unwrap_or("1").parse::<u8>().unwrap_or(1);
                prefilters.push(PreFilter::Delta(d));
            } else if let Some(rest) = a.strip_prefix(b"--files=") {
                used_files_opt = true;
                if read_files_list(Some(rest), b'\n', &mut inputs, sys).is_err() {
                    return 1;
                }
            } else if let Some(rest) = a.strip_prefix(b"--files0=") {
                used_files_opt = true;
                if read_files_list(Some(rest), b'\0', &mut inputs, sys).is_err() {
                    return 1;
                }
            } else if a == b"--files" {
                used_files_opt = true;
                if read_files_list(None, b'\n', &mut inputs, sys).is_err() {
                    return 1;
                }
            } else if a == b"--files0" {
                used_files_opt = true;
                if read_files_list(None, b'\0', &mut inputs, sys).is_err() {
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !after_dd && a.starts_with(b"-") && a.len() > 1 {
            let mut k = 1usize;
            while k < a.len() {
                match a[k] {
                    b'z' => decompress = false,
                    b'd' => decompress = true,
                    b't' => {
                        test_only = true;
                        decompress = true;
                    }
                    b'l' => list_only = true,
                    b'k' => keep = true,
                    b'f' => force = true,
                    b'c' => explicit_stdout = true,
                    b'q' => quiet += 1,
                    b'Q' => no_warn = true,
                    b'v' => verbose += 1,
                    b'e' => extreme = true,
                    b'0'..=b'9' => preset = (a[k] - b'0') as u32,
                    b'F' => {
                        let rest = if k + 1 < a.len() {
                            &a[k + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            return 1;
                        };
                        format = match rest {
                            b"auto" => FormatMode::Auto,
                            b"xz" => FormatMode::Xz,
                            b"lzma" | b"alone" => FormatMode::Lzma,
                            b"lzip" => FormatMode::Lzip,
                            b"raw" => FormatMode::Raw,
                            _ => return 1,
                        };
                        break;
                    }
                    b'C' => {
                        let rest = if k + 1 < a.len() {
                            &a[k + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            return 1;
                        };
                        check = match rest {
                            b"none" => CheckType::None,
                            b"crc32" => CheckType::Crc32,
                            b"crc64" => CheckType::Crc64,
                            b"sha256" => CheckType::Sha256,
                            _ => return 1,
                        };
                        break;
                    }
                    b'S' => {
                        let rest = if k + 1 < a.len() {
                            &a[k + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            return 1;
                        };
                        let Ok(s) = validate_suffix(rest, sys) else {
                            return 1;
                        };
                        custom_suffix = Some(s);
                        break;
                    }
                    b'T' => {
                        let rest = if k + 1 < a.len() {
                            &a[k + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            b""
                        };
                        single_thread = rest == b"1";
                        break;
                    }
                    b'M' => {
                        if k + 1 == a.len() && i + 1 < args.len() {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
                k += 1;
            }
            i += 1;
            continue;
        }
        inputs.push(a.to_vec());
        i += 1;
    }

    if format == FormatMode::Raw
        && custom_suffix.is_none()
        && !explicit_stdout
        && !test_only
        && !list_only
        && (used_files_opt || inputs.iter().any(|p| p.as_slice() != b"-"))
    {
        write_all_stderr(
            sys,
            b"xz: With --format=raw, --suffix=.SUF is required unless writing to stdout\n",
        );
        return 1;
    }

    if list_only {
        if inputs.is_empty() {
            write_all_stderr(sys, b"xz: --list does not support reading from standard input\n");
            return 1;
        }
        let mut out = Vec::new();
        if verbose == 0 {
            out.extend_from_slice(b"Strms  Blocks   Compressed Uncompressed  Ratio  Check   Filename\n");
        }
        let mut tot_streams = 0u64;
        let mut tot_blocks = 0u64;
        let mut tot_comp = 0u64;
        let mut tot_uncomp = 0u64;
        let mut tot_pad = 0u64;
        let mut saw_unsup = false;

        for (idx, p) in inputs.iter().enumerate() {
            let Ok(data) = sys.read_file(p) else {
                write_all_stderr(sys, b"xz: cannot open file\n");
                return 1;
            };
            let (streams, file_unsup) = match parse_xz_index_info(&data) {
                Ok(r) => r,
                Err(e) => {
                    if quiet < 2 {
                        let msg = alloc::format!("xz: {}: {}\n", core::str::from_utf8(p).unwrap_or("?"), e);
                        write_all_stderr(sys, msg.as_bytes());
                    }
                    return 1;
                }
            };
            if file_unsup {
                saw_unsup = true;
            }
            let strm_cnt = streams.len();
            let blk_cnt: usize = streams.iter().map(|s| s.blocks.len()).sum();
            let comp_tot = data.len() as u64;
            let mut unc_tot = 0u64;
            for s in &streams {
                unc_tot = match unc_tot.checked_add(s.uncomp_size) {
                    Some(v) => v,
                    None => {
                        write_all_stderr(sys, b"xz: Uncompressed size overflow\n");
                        return 1;
                    }
                };
            }
            let pad_tot: u64 = streams.iter().map(|s| s.padding).sum();

            let Some(ns) = tot_streams.checked_add(strm_cnt as u64) else {
                write_all_stderr(sys, b"xz: Total stream count overflow\n");
                return 1;
            };
            let Some(nb) = tot_blocks.checked_add(blk_cnt as u64) else {
                write_all_stderr(sys, b"xz: Total block count overflow\n");
                return 1;
            };
            let Some(nc) = tot_comp.checked_add(comp_tot) else {
                write_all_stderr(sys, b"xz: Error: The total compressed or uncompressed size of the files is too large\n");
                return 1;
            };
            let Some(nu) = tot_uncomp.checked_add(unc_tot) else {
                write_all_stderr(sys, b"xz: Error: The total compressed or uncompressed size of the files is too large\n");
                return 1;
            };
            let Some(np) = tot_pad.checked_add(pad_tot) else {
                write_all_stderr(sys, b"xz: Error: The total compressed or uncompressed size of the files is too large\n");
                return 1;
            };
            tot_streams = ns;
            tot_blocks = nb;
            tot_comp = nc;
            tot_uncomp = nu;
            tot_pad = np;

            let ratio_s = format_ratio(comp_tot, unc_tot);
            let chk_s = streams.first().map_or("None", |s| s.check.name());

            if verbose == 0 {
                let cs = xz_si_size(comp_tot);
                let us = xz_si_size(unc_tot);
                let line = alloc::format!(
                    "{:>5} {:>7} {:>12} {:>12}  {:>5}  {:<7} {}\n",
                    strm_cnt,
                    blk_cnt,
                    cs,
                    us,
                    ratio_s,
                    chk_s,
                    core::str::from_utf8(p).unwrap_or("?")
                );
                out.extend_from_slice(line.as_bytes());
            } else {
                out.extend_from_slice(
                    alloc::format!(
                        "{} ({}/{})\n",
                        core::str::from_utf8(p).unwrap_or("?"),
                        idx + 1,
                        inputs.len()
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(alloc::format!("  Streams:           {}\n", strm_cnt).as_bytes());
                out.extend_from_slice(alloc::format!("  Blocks:            {}\n", blk_cnt).as_bytes());
                out.extend_from_slice(alloc::format!("  Compressed size:   {}\n", xz_si_size(comp_tot)).as_bytes());
                out.extend_from_slice(alloc::format!("  Uncompressed size: {}\n", xz_si_size(unc_tot)).as_bytes());
                out.extend_from_slice(alloc::format!("  Ratio:             {}\n", ratio_s).as_bytes());
                out.extend_from_slice(alloc::format!("  Check:             {}\n", chk_s).as_bytes());
                out.extend_from_slice(alloc::format!("  Stream Padding:    {}\n", xz_si_size(pad_tot)).as_bytes());
                out.extend_from_slice(b"  Streams:\n");
                out.extend_from_slice(
                    b"    Stream    Blocks      CompOffset    UncompOffset        CompSize      UncompSize  Ratio  Check      Padding\n",
                );
                for (si, st) in streams.iter().enumerate() {
                    let sr = format_ratio(st.comp_size, st.uncomp_size);
                    out.extend_from_slice(
                        alloc::format!(
                            "    {:>6} {:>9} {:>15} {:>15} {:>15} {:>15}  {:>5}  {:<10} {:>7}\n",
                            si + 1,
                            st.blocks.len(),
                            st.comp_offset,
                            st.uncomp_offset,
                            st.comp_size,
                            st.uncomp_size,
                            sr,
                            st.check.name(),
                            st.padding
                        )
                        .as_bytes(),
                    );
                }
                if blk_cnt > 0 {
                    out.extend_from_slice(b"  Blocks:\n");
                    out.extend_from_slice(
                        b"    Stream     Block      CompOffset    UncompOffset       TotalSize      UncompSize  Ratio  Check\n",
                    );
                    for (si, st) in streams.iter().enumerate() {
                        for (bi, bl) in st.blocks.iter().enumerate() {
                            let br = format_ratio(bl.total_size, bl.uncomp_size);
                            out.extend_from_slice(
                                alloc::format!(
                                    "    {:>6} {:>9} {:>15} {:>15} {:>15} {:>15}  {:>5}  {}\n",
                                    si + 1,
                                    bi + 1,
                                    bl.comp_offset,
                                    bl.uncomp_offset,
                                    bl.total_size,
                                    bl.uncomp_size,
                                    br,
                                    bl.check.name(),
                                )
                                .as_bytes(),
                            );
                        }
                    }
                }
            }
        }
        let _ = tot_pad;
        if inputs.len() > 1 && verbose == 0 {
            out.extend_from_slice(b"-------------------------------------------------------------------------------\n");
            let tot_line = alloc::format!(
                "{:>5} {:>7} {:>12} {:>12}  {:>5}  {:<7} {} files\n",
                tot_streams,
                tot_blocks,
                xz_si_size(tot_comp),
                xz_si_size(tot_uncomp),
                format_ratio(tot_comp, tot_uncomp),
                "---",
                inputs.len()
            );
            out.extend_from_slice(tot_line.as_bytes());
        }
        let _ = write_all_stdout(sys, &out);
        return if saw_unsup && !ignore_check && !no_warn { 2 } else { 0 };
    }

    if inputs.is_empty() {
        inputs.push(b"-".to_vec());
    }

    let mut opt = lzma_preset(preset, extreme);
    if let Some(lc) = lzma_ovr.lc {
        opt.lc = lc;
    }
    if let Some(lp) = lzma_ovr.lp {
        opt.lp = lp;
    }
    if let Some(pb) = lzma_ovr.pb {
        opt.pb = pb;
    }
    if let Some(ds) = lzma_ovr.dict_size {
        opt.dict_size = ds.max(4096);
    }
    let mut exit_code = 0i32;

    for inp in &inputs {
        let is_stdin = inp.as_slice() == b"-";
        let (in_data, src_mode) = if is_stdin {
            match read_all_stdin(sys) {
                Ok(b) => (b, 0o600u32),
                Err(_) => {
                    exit_code = 1;
                    continue;
                }
            }
        } else {
            let st_mode = sys.stat(inp, true).map(|st| st.mode & 0o0777).unwrap_or(0o600);
            match sys.read_file(inp) {
                Ok(b) => (b, st_mode),
                Err(_) => {
                    if quiet < 2 {
                        let mut msg = b"xz: ".to_vec();
                        msg.extend_from_slice(inp);
                        msg.extend_from_slice(b": No such file or directory\n");
                        write_all_stderr(sys, &msg);
                    }
                    exit_code = 1;
                    continue;
                }
            }
        };

        let mut saw_unsup_check = false;
        let out_data = if decompress {
            let mut budget = crate::security_gate::resource_budget_for_env(b"xz", sys);
            let dec_res: Result<Vec<u8>, &'static str> = match format {
                FormatMode::Xz => {
                    let mut out = Vec::new();
                    decode_xz_container_with_budget(
                        &in_data,
                        ignore_check,
                        None,
                        Some(&mut out),
                        &mut budget,
                    )
                    .map(|u| {
                        saw_unsup_check = u;
                        out
                    })
                }
                FormatMode::Lzma => decode_lzma_alone(&in_data).and_then(|d| {
                    budget
                        .record_io_and_check_ratio(in_data.len() as u64, d.len() as u64)
                        .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                    Ok(d)
                }),
                FormatMode::Lzip => decode_lzip_with_ignore(&in_data, ignore_check).and_then(|d| {
                    budget
                        .record_io_and_check_ratio(in_data.len() as u64, d.len() as u64)
                        .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                    Ok(d)
                }),
                FormatMode::Raw => decode_raw_stream(&in_data, &opt, raw_use_lzma1, &prefilters)
                    .and_then(|d| {
                        budget
                            .record_io_and_check_ratio(in_data.len() as u64, d.len() as u64)
                            .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                        Ok(d)
                    }),
                FormatMode::Auto => {
                    if in_data.starts_with(XZ_HEADER_MAGIC) {
                        let mut out = Vec::new();
                        decode_xz_container_with_budget(
                            &in_data,
                            ignore_check,
                            None,
                            Some(&mut out),
                            &mut budget,
                        )
                        .map(|u| {
                            saw_unsup_check = u;
                            out
                        })
                    } else if in_data.starts_with(b"LZIP") {
                        decode_lzip_with_ignore(&in_data, ignore_check).and_then(|d| {
                            budget
                                .record_io_and_check_ratio(in_data.len() as u64, d.len() as u64)
                                .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                            Ok(d)
                        })
                    } else if in_data.len() >= 13 && is_auto_lzma_header(&in_data) {
                        decode_lzma_alone(&in_data).and_then(|d| {
                            budget
                                .record_io_and_check_ratio(in_data.len() as u64, d.len() as u64)
                                .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                            Ok(d)
                        })
                    } else if !test_only && explicit_stdout && force {
                        Ok(in_data.clone())
                    } else {
                        Err("File format not recognized")
                    }
                }
            };
            match dec_res {
                Ok(d) => {
                    if saw_unsup_check && !ignore_check && !no_warn {
                        if quiet == 0 {
                            let msg = alloc::format!(
                                "xz: {}: Unsupported type of integrity check; not verifying file integrity\n",
                                core::str::from_utf8(inp).unwrap_or("(stdin)")
                            );
                            write_all_stderr(sys, msg.as_bytes());
                        }
                        if exit_code == 0 {
                            exit_code = 2;
                        }
                    }
                    d
                }
                Err(e) => {
                    if quiet < 2 {
                        let msg = alloc::format!("xz: {}: {}\n", core::str::from_utf8(inp).unwrap_or("(stdin)"), e);
                        write_all_stderr(sys, msg.as_bytes());
                    }
                    exit_code = 1;
                    continue;
                }
            }
        } else {
            let eff_fmt = match format {
                FormatMode::Auto => {
                    if is_lzma_name {
                        FormatMode::Lzma
                    } else {
                        FormatMode::Xz
                    }
                }
                f => f,
            };
            match eff_fmt {
                FormatMode::Xz => match encode_xz_stream(&in_data, opt, check, &prefilters, !single_thread) {
                    Ok(d) => d,
                    Err(e) => {
                        if quiet < 2 {
                            write_all_stderr(sys, alloc::format!("xz: {}\n", e).as_bytes());
                        }
                        exit_code = 1;
                        continue;
                    }
                },
                FormatMode::Lzma => {
                    encode_lzma_alone(&in_data, opt, is_stdin || explicit_stdout)
                }
                FormatMode::Raw => encode_raw_stream(&in_data, &opt, raw_use_lzma1, &prefilters),
                _ => {
                    write_all_stderr(sys, b"xz: format not supported for compression\n");
                    return 1;
                }
            }
        };

        if test_only {
            continue;
        }
        if explicit_stdout || is_stdin {
            if write_all_stdout(sys, &out_data).is_err() {
                exit_code = 1;
                continue;
            }
        } else {
            let eff_fmt = match format {
                FormatMode::Auto => {
                    if is_lzma_name {
                        FormatMode::Lzma
                    } else {
                        FormatMode::Xz
                    }
                }
                f => f,
            };
            let dest = if decompress {
                let mut found: Option<Vec<u8>> = None;
                if format != FormatMode::Raw {
                    if let Some(s) = strip_file_suffix(inp, b".xz") {
                        found = Some(s.to_vec());
                    } else if let Some(s) = strip_file_suffix(inp, b".txz") {
                        let mut v = s.to_vec();
                        v.extend_from_slice(b".tar");
                        found = Some(v);
                    } else if let Some(s) = strip_file_suffix(inp, b".lzma") {
                        found = Some(s.to_vec());
                    } else if let Some(s) = strip_file_suffix(inp, b".tlz") {
                        let mut v = s.to_vec();
                        v.extend_from_slice(b".tar");
                        found = Some(v);
                    } else if let Some(s) = strip_file_suffix(inp, b".lz") {
                        found = Some(s.to_vec());
                    }
                }
                if found.is_none() {
                    if let Some(ref suf) = custom_suffix {
                        if let Some(s) = strip_file_suffix(inp, suf) {
                            found = Some(s.to_vec());
                        }
                    }
                }
                match found {
                    Some(v) => v,
                    None => {
                        if !no_warn {
                            if quiet == 0 {
                                write_all_stderr(sys, b"xz: Filename has an unknown suffix, skipping\n");
                            }
                            if exit_code == 0 {
                                exit_code = 2;
                            }
                        }
                        continue;
                    }
                }
            } else {
                let already_has = match eff_fmt {
                    FormatMode::Xz => {
                        strip_file_suffix(inp, b".xz").is_some()
                            || strip_file_suffix(inp, b".txz").is_some()
                    }
                    FormatMode::Lzma => {
                        strip_file_suffix(inp, b".lzma").is_some()
                            || strip_file_suffix(inp, b".tlz").is_some()
                    }
                    _ => false,
                } || custom_suffix
                    .as_deref()
                    .is_some_and(|s| strip_file_suffix(inp, s).is_some());
                if already_has {
                    if !no_warn {
                        if quiet == 0 {
                            write_all_stderr(sys, b"xz: File already has compressed suffix, skipping\n");
                        }
                        if exit_code == 0 {
                            exit_code = 2;
                        }
                    }
                    continue;
                }
                let default_suffix = if eff_fmt == FormatMode::Lzma {
                    &b".lzma"[..]
                } else {
                    &b".xz"[..]
                };
                let suffix = custom_suffix.as_deref().unwrap_or(default_suffix);
                let mut v = inp.clone();
                v.extend_from_slice(suffix);
                v
            };
            if let Err(err_msg) = write_xz_output_atomic(sys, &dest, &out_data, src_mode, force) {
                let mut msg = b"xz: ".to_vec();
                msg.extend_from_slice(&dest);
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(err_msg.as_bytes());
                msg.push(b'\n');
                write_all_stderr(sys, &msg);
                exit_code = 1;
                continue;
            }
            if !keep {
                let _ = sys.unlink(inp);
            }
        }
    }
    exit_code
}

fn encode_raw_stream(
    input: &[u8],
    opt: &LzmaOptions,
    use_lzma1: bool,
    prefilters: &[PreFilter],
) -> Vec<u8> {
    let mut filtered = input.to_vec();
    for &pf in prefilters {
        filtered = apply_filter_encode(&filtered, pf);
    }
    if use_lzma1 {
        let o = LzmaOptions {
            dict_size: opt.dict_size,
            lc: opt.lc,
            lp: opt.lp,
            pb: opt.pb,
            fast_mode: opt.fast_mode,
            mf: opt.mf,
            nice_len: opt.nice_len,
            depth: opt.depth,
        };
        let mut mf = MatchFinder::new(o, filtered.len());
        let mut enc = LzmaEncoder::new(o);
        enc.encode_stream(&filtered, &mut mf, true, usize::MAX)
    } else {
        let o = LzmaOptions {
            dict_size: opt.dict_size,
            lc: opt.lc,
            lp: opt.lp,
            pb: opt.pb,
            fast_mode: opt.fast_mode,
            mf: opt.mf,
            nice_len: opt.nice_len,
            depth: opt.depth,
        };
        encode_lzma2_payload(&filtered, o)
    }
}

fn decode_raw_stream(
    input: &[u8],
    opt: &LzmaOptions,
    use_lzma1: bool,
    prefilters: &[PreFilter],
) -> Result<Vec<u8>, &'static str> {
    let mut plain = if use_lzma1 {
        let mut dec = LzmaDecoderState::new(opt.lc, opt.lp, opt.pb, opt.dict_size as usize)?;
        let mut out = Vec::new();
        let used = dec.decode_chunk(input, None, true, &mut out)?;
        if used != input.len() {
            return Err("Trailing data after raw LZMA1 stream");
        }
        out
    } else {
        let mut pos = 0usize;
        let out = decode_lzma2_with_len(input, lzma2_dict_prop(opt.dict_size), &mut pos)?;
        if pos != input.len() {
            return Err("Trailing data after raw LZMA2 stream");
        }
        out
    };
    for &pf in prefilters.iter().rev() {
        plain = apply_filter_decode(&plain, pf);
    }
    Ok(plain)
}

// ---- `xzdec` / `lzmadec` / `lzmainfo` ----

fn run_dec_tool(is_lzma: bool, applet: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut files: Vec<Vec<u8>> = Vec::new();
    let mut quiet = 0u32;
    let mut after_dd = false;
    for &a in args {
        if !after_dd && a == b"--" {
            after_dd = true;
            continue;
        }
        if !after_dd && (a == b"--help" || a == b"-h") {
            if let Some(rc) = emit_doc(prog, applet, if a == b"-h" { b"-h" } else { b"--help" }, sys) {
                return rc;
            }
        }
        if !after_dd && (a == b"--version" || a == b"-V") {
            if let Some(rc) = emit_doc(prog, applet, if a == b"-V" { b"-V" } else { b"--version" }, sys) {
                return rc;
            }
        }
        if !after_dd && a.starts_with(b"-") && a.len() > 1 {
            if a == b"--quiet" {
                quiet += 1;
            } else if !a.starts_with(b"--") {
                for &b in &a[1..] {
                    if b == b'q' {
                        quiet += 1;
                    }
                }
            }
            continue;
        }
        files.push(a.to_vec());
    }
    if files.is_empty() {
        files.push(b"-".to_vec());
    }
    let mut rc = 0;
    for f in &files {
        let data = if f.as_slice() == b"-" {
            match read_all_stdin(sys) {
                Ok(d) => d,
                Err(_) => return 1,
            }
        } else {
            match sys.read_file(f) {
                Ok(d) => d,
                Err(_) => {
                    if quiet < 2 {
                        write_all_stderr(sys, b"cannot open input\n");
                    }
                    rc = 1;
                    continue;
                }
            }
        };
        let mut budget = crate::security_gate::resource_budget_for_env(b"xz", sys);
        let dec = if is_lzma {
            decode_lzma_alone(&data).and_then(|d| {
                budget
                    .record_io_and_check_ratio(data.len() as u64, d.len() as u64)
                    .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                Ok(d)
            })
        } else {
            let mut out = Vec::new();
            decode_xz_container_with_budget(&data, false, None, Some(&mut out), &mut budget)
                .map(|_| out)
        };
        match dec {
            Ok(out) => {
                if write_all_stdout(sys, &out).is_err() {
                    return 1;
                }
            }
            Err(e) => {
                if quiet < 2 {
                    write_all_stderr(sys, alloc::format!("{}: {}\n", core::str::from_utf8(applet).unwrap_or("xzdec"), e).as_bytes());
                }
                rc = 1;
            }
        }
    }
    rc
}

pub fn run_lzmainfo(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut files: Vec<Vec<u8>> = Vec::new();
    let mut after_dd = false;
    for &a in args {
        if !after_dd && a == b"--" {
            after_dd = true;
            continue;
        }
        if !after_dd && a == b"--help" {
            if let Some(rc) = emit_doc(prog, b"lzmainfo", b"--help", sys) {
                return rc;
            }
        }
        if !after_dd && a == b"--version" {
            if let Some(rc) = emit_doc(prog, b"lzmainfo", b"--version", sys) {
                return rc;
            }
        }
        if !after_dd && a.starts_with(b"-") && a.len() > 1 {
            if let Some(rc) = emit_doc(prog, b"lzmainfo", a, sys) {
                return rc;
            }
            return 1;
        }
        files.push(a.to_vec());
    }
    if files.is_empty() {
        files.push(b"-".to_vec());
    }
    let mut rc = 0;
    for f in &files {
        let is_stdin = f.as_slice() == b"-";
        let data = if is_stdin {
            match read_all_stdin(sys) {
                Ok(d) => d,
                Err(_) => return 1,
            }
        } else {
            match sys.read_file(f) {
                Ok(d) => d,
                Err(_) => {
                    rc = 1;
                    continue;
                }
            }
        };
        match parse_lzma_alone_header(&data) {
            Ok((lc, lp, pb, dict_sz, unc)) => {
                let mut out = Vec::new();
                if !is_stdin {
                    out.push(b'\n');
                    out.extend_from_slice(f);
                    out.push(b'\n');
                }
                out.extend_from_slice(b"Uncompressed size:             ");
                if let Some(u) = unc {
                    let mb = (u / 1024 + 512) / 1024;
                    out.extend_from_slice(alloc::format!("{} MB ({} bytes)", mb, u).as_bytes());
                } else {
                    out.extend_from_slice(b"Unknown");
                }
                let dict_mb = (dict_sz / 1024 + 512) / 1024;
                let log2 = if dict_sz > 1 { 31 - dict_sz.leading_zeros() } else { 0 };
                out.extend_from_slice(
                    alloc::format!(
                        "\nDictionary size:               {} MB (2^{} bytes)\nLiteral context bits (lc):     {}\nLiteral pos bits (lp):         {}\nNumber of pos bits (pb):       {}\n\n",
                        dict_mb, log2, lc, lp, pb
                    )
                    .as_bytes(),
                );
                let _ = write_all_stdout(sys, &out);
            }
            Err(e) => {
                write_all_stderr(sys, alloc::format!("lzmainfo: {}: {}\n", core::str::from_utf8(f).unwrap_or("(stdin)"), e).as_bytes());
                rc = 1;
            }
        }
    }
    rc
}

// ---- Multi-format Script Helpers (`xzdiff`, `xzgrep`, `xzless`, `xzmore`) ----

fn decompress_any_suffix(raw: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    if raw.starts_with(XZ_HEADER_MAGIC) || raw.starts_with(b"LZIP") {
        xz_decompress_bytes(&raw)
    } else if raw.starts_with(b"\x1f\x8b") {
        crate::gzip_cmd::gzip_decompress_bytes(&raw).map_err(|_| "gzip decompression failed")
    } else if raw.starts_with(b"\x28\xb5\x2f\xfd") {
        crate::zstd_cmd::zstd_decompress_bytes(&raw).map_err(|_| "zstd decompression failed")
    } else if raw.len() >= 13 && parse_lzma_alone_header(&raw).is_ok() {
        decode_lzma_alone(&raw)
    } else {
        Ok(raw)
    }
}

fn is_compressed_name(p: &[u8]) -> bool {
    const SUFS: [&[u8]; 14] = [
        b".xz", b".lzma", b".lz", b".txz", b".tlz", b".gz", b".tgz", b".zst", b".tzst", b".lz4",
        b".bz2", b".tbz", b".tbz2", b"-",
    ];
    SUFS.iter().any(|s| if *s == b"-" { p == b"-" } else { p.ends_with(s) })
}

fn strip_compressed_suffix(p: &[u8]) -> Vec<u8> {
    for suf in [b".xz".as_slice(), b".lzma", b".lz", b".gz", b".zst", b".lz4", b".bz2"] {
        if let Some(base) = p.strip_suffix(suf) {
            return base.to_vec();
        }
    }
    for (suf, rep) in [(b".txz".as_slice(), b".tar".as_slice()), (b".tlz", b".tar"), (b".tgz", b".tar"), (b".tzst", b".tar")] {
        if let Some(base) = p.strip_suffix(suf) {
            let mut out = base.to_vec();
            out.extend_from_slice(rep);
            return out;
        }
    }
    p.to_vec()
}

fn run_xz_diff_cmp(is_cmp: bool, applet: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut opts: Vec<&[u8]> = Vec::new();
    let mut files: Vec<&[u8]> = Vec::new();
    let mut after_dd = false;
    for &a in args {
        if !after_dd && a == b"--" {
            after_dd = true;
            continue;
        }
        // Only call catalog on --help* / --version* for shell scripts (NOT -h/-V)!
        if !after_dd && a.starts_with(b"--h") {
            if let Some(rc) = emit_doc(prog, applet, b"--help", sys) {
                return rc;
            }
        }
        if !after_dd && a.starts_with(b"--v") {
            if let Some(rc) = emit_doc(prog, applet, b"--version", sys) {
                return rc;
            }
        }
        if !after_dd && a.starts_with(b"-") && a.len() > 1 {
            opts.push(a);
        } else {
            files.push(a);
        }
    }
    if files.is_empty() || files.len() > 2 {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": Invalid number of operands; try '");
        msg.extend_from_slice(applet);
        msg.extend_from_slice(b" --help' for help\n");
        write_all_stderr(sys, &msg);
        return 2;
    }

    for &f in &files {
        if f != b"-" && sys.stat(f, true).is_err() {
            return 2;
        }
    }

    let mut stdin_override: Option<Vec<u8>> = None;
    let mut vfiles: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let (f1, f2): (Vec<u8>, Vec<u8>) = if files.len() == 1 {
        let p1 = files[0];
        if p1 == b"-" || !is_compressed_name(p1) {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(p1);
            msg.extend_from_slice(b": Unknown compressed file name suffix\n");
            write_all_stderr(sys, &msg);
            return 2;
        }
        let p2 = strip_compressed_suffix(p1);
        let Ok(raw1) = sys.read_file(p1) else {
            return 2;
        };
        let Ok(dec1) = decompress_any_suffix(raw1) else {
            return 2;
        };
        stdin_override = Some(dec1);
        (b"-".to_vec(), p2)
    } else {
        let p1 = files[0];
        let p2 = files[1];
        if is_compressed_name(p1) && is_compressed_name(p2) {
            let Ok(r1) = (if p1 == b"-" { read_all_stdin(sys) } else { sys.read_file(p1).map_err(|_| "") }) else {
                return 2;
            };
            let Ok(r2) = (if p2 == b"-" { read_all_stdin(sys) } else { sys.read_file(p2).map_err(|_| "") }) else {
                return 2;
            };
            let (Ok(d1), Ok(d2)) = (decompress_any_suffix(r1), decompress_any_suffix(r2)) else {
                return 2;
            };
            vfiles.push((b"/dev/fd/5".to_vec(), d1));
            stdin_override = Some(d2);
            (b"/dev/fd/5".to_vec(), b"-".to_vec())
        } else if is_compressed_name(p1) {
            let Ok(r1) = (if p1 == b"-" { read_all_stdin(sys) } else { sys.read_file(p1).map_err(|_| "") }) else {
                return 2;
            };
            let Ok(d1) = decompress_any_suffix(r1) else {
                return 2;
            };
            stdin_override = Some(d1);
            (b"-".to_vec(), p2.to_vec())
        } else if is_compressed_name(p2) {
            let Ok(r2) = (if p2 == b"-" { read_all_stdin(sys) } else { sys.read_file(p2).map_err(|_| "") }) else {
                return 2;
            };
            let Ok(d2) = decompress_any_suffix(r2) else {
                return 2;
            };
            stdin_override = Some(d2);
            (p1.to_vec(), b"-".to_vec())
        } else {
            (p1.to_vec(), p2.to_vec())
        }
    };

    let mut d_args: Vec<&[u8]> = opts;
    d_args.push(b"--");
    d_args.push(&f1);
    d_args.push(&f2);
    let mut ov = OverlaySys::new(sys, stdin_override, vfiles);
    if is_cmp {
        crate::diffutils::run_cmp(b"cmp", &d_args, &mut ov)
    } else {
        crate::diffutils::run_diff(b"diff", &d_args, &mut ov)
    }
}

fn run_xz_grep_mode(mode: u8, applet: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut grep_opts: Vec<&[u8]> = Vec::new();
    match mode {
        1 => grep_opts.push(b"-E"),
        2 => grep_opts.push(b"-F"),
        _ => {}
    }
    let mut files: Vec<&[u8]> = Vec::new();
    let mut has_pat = false;
    let mut with_filename = false;
    let mut no_filename = false;
    let mut files_with_matches = false;
    let mut files_without_matches = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            i += 1;
            break;
        }
        if a == b"--help" || a.starts_with(b"--h") {
            if let Some(rc) = emit_doc(prog, applet, b"--help", sys) {
                return rc;
            }
        }
        if a == b"--version" || a == b"-V" || a.starts_with(b"--v") {
            if let Some(rc) = emit_doc(prog, applet, b"--version", sys) {
                return rc;
            }
        }
        if a == b"-H" || a.starts_with(b"--with-f") {
            with_filename = true;
            i += 1;
            continue;
        }
        if a == b"-h" || a.starts_with(b"--no-f") {
            no_filename = true;
        }
        if a == b"-l" || a.starts_with(b"--files-with-") {
            files_with_matches = true;
            i += 1;
            continue;
        }
        if a == b"-L" || a.starts_with(b"--files-witho") {
            files_without_matches = true;
            i += 1;
            continue;
        }
        if a == b"-e" || a.starts_with(b"--reg") || a == b"-f" || a == b"--file" {
            has_pat = true;
            grep_opts.push(a);
            if i + 1 < args.len() {
                i += 1;
                grep_opts.push(args[i]);
            }
            i += 1;
            continue;
        }
        if a.starts_with(b"--file=") || a.starts_with(b"--reg") {
            has_pat = true;
            grep_opts.push(a);
            i += 1;
            continue;
        }
        if a.starts_with(b"-") && a.len() > 1 {
            if a.starts_with(b"-e") || a.starts_with(b"-f") {
                has_pat = true;
            }
            grep_opts.push(a);
            if matches!(a, b"-A" | b"-B" | b"-C" | b"-m") && i + 1 < args.len() {
                i += 1;
                grep_opts.push(args[i]);
            }
            i += 1;
            continue;
        }
        files.push(a);
        i += 1;
    }
    while i < args.len() {
        files.push(args[i]);
        i += 1;
    }
    if !has_pat {
        if files.is_empty() {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": Missing pattern; try '");
            msg.extend_from_slice(applet);
            msg.extend_from_slice(b" --help' for help\n");
            write_all_stderr(sys, &msg);
            return 2;
        }
        grep_opts.push(b"-e");
        grep_opts.push(files.remove(0));
    }
    if files.is_empty() {
        files.push(b"-");
    }

    let mut res = 1i32;
    let multi = files.len() > 1;
    for &f in &files {
        let (dec, xz_status) = if f == b"-" {
            let raw = read_all_stdin(sys).unwrap_or_default();
            match decompress_any_suffix(raw) {
                Ok(d) => (d, 0),
                Err(_) => (Vec::new(), 1),
            }
        } else if let Ok(raw) = sys.read_file(f) {
            match decompress_any_suffix(raw) {
                Ok(d) => (d, 0),
                Err(_) => (Vec::new(), 1),
            }
        } else {
            let mut msg = b"xz: ".to_vec();
            msg.extend_from_slice(f);
            msg.extend_from_slice(b": No such file or directory\n");
            write_all_stderr(sys, &msg);
            (Vec::new(), 2)
        };

        let mut lbl = b"--label=".to_vec();
        lbl.extend_from_slice(f);
        let mut r = if files_with_matches {
            let mut args_q = grep_opts.clone();
            args_q.push(b"-q");
            let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
            let st = crate::grep::run_grep(b"grep", &args_q, &mut ov);
            if st == 0 {
                let mut line = f.to_vec();
                line.push(b'\n');
                if write_all_stdout(sys, &line).is_err() {
                    2
                } else {
                    0
                }
            } else {
                st
            }
        } else if files_without_matches {
            let mut args_q = grep_opts.clone();
            args_q.push(b"-q");
            let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
            let mut st = crate::grep::run_grep(b"grep", &args_q, &mut ov);
            if st == 1 {
                let mut line = f.to_vec();
                line.push(b'\n');
                if write_all_stdout(sys, &line).is_err() {
                    st = 2;
                }
            }
            st
        } else if !with_filename && (!multi || no_filename) {
            let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
            crate::grep::run_grep(b"grep", &grep_opts, &mut ov)
        } else if f == b"-" {
            let mut args_h = grep_opts.clone();
            args_h.push(b"-H");
            let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
            crate::grep::run_grep(b"grep", &args_h, &mut ov)
        } else {
            let mut args_h = grep_opts.clone();
            args_h.push(b"-H");
            args_h.push(&lbl);
            let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
            crate::grep::run_grep(b"grep", &args_h, &mut ov)
        };

        if xz_status > 0 && r < 2 {
            r = 2;
        }
        if r >= 2 {
            if res < r {
                res = r;
            }
        } else if r == 0 && res == 1 {
            res = 0;
        }
    }
    res
}

fn run_xz_pager(is_less: bool, applet: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(&first) = args.first() {
        if first == b"--help" {
            if let Some(rc) = emit_doc(prog, applet, b"--help", sys) {
                return rc;
            }
        }
        if first == b"--version" {
            if let Some(rc) = emit_doc(prog, applet, b"--version", sys) {
                return rc;
            }
        }
    }

    let mut opts: Vec<&[u8]> = Vec::new();
    let mut files: Vec<&[u8]> = Vec::new();
    let mut after_dd = false;
    for &a in args {
        if !after_dd && a == b"--" {
            after_dd = true;
            continue;
        }
        if !after_dd && a.starts_with(b"-") && a.len() > 1 {
            if is_less {
                opts.push(a);
            }
        } else {
            files.push(a);
        }
    }

    if files.is_empty() {
        let raw = read_all_stdin(sys).unwrap_or_default();
        let dec = decompress_any_suffix(raw).unwrap_or_default();
        if !is_less && sys.env_var(b"PAGER").as_deref() == Some(b"cat") {
            return if write_all_stdout(sys, &dec).is_ok() { 0 } else { 1 };
        }
        let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
        return if is_less {
            crate::less::run_less(b"less", &opts, &mut ov)
        } else {
            crate::more::run(b"more", &opts, &mut ov)
        };
    }

    if is_less {
        let mut vfiles = Vec::new();
        for &f in &files {
            if let Ok(raw) = sys.read_file(f) {
                let dec = decompress_any_suffix(raw.clone()).unwrap_or(raw);
                vfiles.push((f.to_vec(), dec));
            }
        }
        let mut full = opts;
        full.extend_from_slice(&files);
        let mut ov = OverlaySys::new(sys, None, vfiles);
        crate::less::run_less(b"less", &full, &mut ov)
    } else {
        // xzmore/lzmore prints "------> FILE <------\n" + pipes decompressed bytes to PAGER/more
        let pager_is_cat = sys.env_var(b"PAGER").as_deref() == Some(b"cat");
        let mut rc = 0;
        for &f in &files {
            let Ok(raw) = sys.read_file(f) else {
                continue;
            };
            let mut banner = b"------> ".to_vec();
            banner.extend_from_slice(f);
            banner.extend_from_slice(b" <------\n");
            let _ = write_all_stdout(sys, &banner);
            let dec = decompress_any_suffix(raw.clone()).unwrap_or(raw);
            if pager_is_cat {
                if write_all_stdout(sys, &dec).is_err() {
                    rc = 1;
                }
            } else {
                let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
                rc = crate::more::run(b"more", &[], &mut ov);
            }
        }
        rc
    }
}

// ---- 23 Public Applet Entrypoints ----

pub fn run_xz(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_cli(b"xz", p, a, s)
}
pub fn run_unxz(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_cli(b"unxz", p, a, s)
}
pub fn run_xzcat(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_cli(b"xzcat", p, a, s)
}
pub fn run_lzma(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_cli(b"lzma", p, a, s)
}
pub fn run_unlzma(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_cli(b"unlzma", p, a, s)
}
pub fn run_lzcat(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_cli(b"lzcat", p, a, s)
}
pub fn run_xzdec(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_dec_tool(false, b"xzdec", p, a, s)
}
pub fn run_lzmadec(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_dec_tool(true, b"lzmadec", p, a, s)
}
pub fn run_xzdiff(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_diff_cmp(false, b"xzdiff", p, a, s)
}
pub fn run_xzcmp(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_diff_cmp(true, b"xzcmp", p, a, s)
}
pub fn run_lzdiff(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_diff_cmp(false, b"lzdiff", p, a, s)
}
pub fn run_lzcmp(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_diff_cmp(true, b"lzcmp", p, a, s)
}
pub fn run_xzgrep(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_grep_mode(0, b"xzgrep", p, a, s)
}
pub fn run_xzegrep(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_grep_mode(1, b"xzegrep", p, a, s)
}
pub fn run_xzfgrep(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_grep_mode(2, b"xzfgrep", p, a, s)
}
pub fn run_lzgrep(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_grep_mode(0, b"lzgrep", p, a, s)
}
pub fn run_lzegrep(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_grep_mode(1, b"lzegrep", p, a, s)
}
pub fn run_lzfgrep(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_grep_mode(2, b"lzfgrep", p, a, s)
}
pub fn run_xzless(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_pager(true, b"xzless", p, a, s)
}
pub fn run_lzless(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_pager(true, b"lzless", p, a, s)
}
pub fn run_xzmore(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_pager(false, b"xzmore", p, a, s)
}
pub fn run_lzmore(p: &[u8], a: &[&[u8]], s: &mut dyn Sys) -> i32 {
    run_xz_pager(false, b"lzmore", p, a, s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn build_empty_xz_stream(flags: [u8; 2], idx_records: &[(u64, u64)], pad_bytes: usize, bad_bwd: Option<u32>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(XZ_HEADER_MAGIC);
        out.extend_from_slice(&flags);
        out.extend_from_slice(&crc32(&flags).to_le_bytes());

        for &(u, _) in idx_records {
            let total = ((u + 3) & !3) as usize;
            out.resize(out.len() + total, 0);
        }

        let mut idx = Vec::new();
        idx.push(0x00);
        encode_vli(idx_records.len() as u64, &mut idx);
        for &(u, unc) in idx_records {
            encode_vli(u, &mut idx);
            encode_vli(unc, &mut idx);
        }
        while idx.len() % 4 != 0 {
            idx.push(0);
        }
        let idx_crc = crc32(&idx);
        let idx_total = idx.len() + 4;
        out.extend_from_slice(&idx);
        out.extend_from_slice(&idx_crc.to_le_bytes());

        let bwd = bad_bwd.unwrap_or(((idx_total / 4) - 1) as u32);
        let mut f_body = Vec::new();
        f_body.extend_from_slice(&bwd.to_le_bytes());
        f_body.extend_from_slice(&flags);
        out.extend_from_slice(&crc32(&f_body).to_le_bytes());
        out.extend_from_slice(&f_body);
        out.extend_from_slice(XZ_FOOTER_MAGIC);
        out.resize(out.len() + pad_bytes, 0);
        out
    }

    #[test]
    fn test_arm64_bcj_roundtrip_and_negative_adrp() {
        // Test BL + positive ADRP + negative ADRP (where bits 18..20 wrap around)
        let bl: u32 = 0x9400_0010;
        let adrp_pos: u32 = 0x9000_0020; // imm = +4 pages
        let adrp_neg: u32 = 0xF0FF_FFE1; // negative imm = -4 pages (immhi=0x7FFFF, immlo=3)
        let mut orig = Vec::new();
        orig.extend_from_slice(&bl.to_le_bytes());
        orig.extend_from_slice(&adrp_pos.to_le_bytes());
        orig.extend_from_slice(&adrp_neg.to_le_bytes());

        for &start_off in &[0x1000u32, 4294963200u32] {
            let mut buf = orig.clone();
            bcj_transform(FILTER_ARM64, start_off, true, &mut buf);
            assert_ne!(buf[8..12], orig[8..12], "negative ADRP must be transformed");
            bcj_transform(FILTER_ARM64, start_off, false, &mut buf);
            assert_eq!(buf, orig, "ARM64 BCJ roundtrip failed for start_off={}", start_off);
        }
    }

    #[test]
    fn test_xz_unsupported_check_flag_q_and_no_warn() {
        let mut stream = encode_xz_stream(b"hello", lzma_preset(0, false), CheckType::Crc32, &[], true).unwrap();
        // Patch check ID from 1 (Crc32, 4 bytes) to 2 (Unsupported(2), 4 bytes) in header & footer
        stream[7] = 2;
        let hcrc = crc32(&stream[6..8]).to_le_bytes();
        stream[8..12].copy_from_slice(&hcrc);
        let flen = stream.len();
        stream[flen - 3] = 2;
        let fcrc = crc32(&stream[flen - 8..flen - 2]).to_le_bytes();
        stream[flen - 12..flen - 8].copy_from_slice(&fcrc);

        let mut sys = MockSys::default();
        sys.files.insert(b"u.xz".to_vec(), stream.clone());
        assert_eq!(run_xz(b"xz", &[b"-dc", b"u.xz"], &mut sys), 2);
        assert_eq!(sys.stdout, b"hello");

        let mut sys_q = MockSys::default();
        sys_q.files.insert(b"u.xz".to_vec(), stream.clone());
        assert_eq!(run_xz(b"xz", &[b"-dcqQ", b"u.xz"], &mut sys_q), 0);
        assert_eq!(sys_q.stdout, b"hello");
        assert!(sys_q.stderr.is_empty());

        let mut sys_dec = MockSys::default();
        sys_dec.files.insert(b"u.xz".to_vec(), stream);
        assert_eq!(run_xzdec(b"xzdec", &[b"-qQ", b"u.xz"], &mut sys_dec), 0);
        assert_eq!(sys_dec.stdout, b"hello");
    }

    #[test]
    fn test_xz_bad_containers_rejected() {
        // Bad backward size
        let bad_bwd = build_empty_xz_stream([0, 1], &[], 0, Some(99));
        assert!(decode_xz_container(&bad_bwd, false, None, None).is_err());

        // 5-byte padding (not multiple of 4)
        let bad_pad = build_empty_xz_stream([0, 1], &[], 5, None);
        assert!(decode_xz_container(&bad_pad, false, None, None).is_err());

        // Concatenated with 5-byte padding between streams
        let mut bad_catpad = build_empty_xz_stream([0, 1], &[], 5, None);
        bad_catpad.extend_from_slice(&build_empty_xz_stream([0, 1], &[], 0, None));
        assert!(decode_xz_container(&bad_catpad, false, None, None).is_err());

        // Good stream with 4-byte padding
        let good_pad = build_empty_xz_stream([0, 1], &[], 4, None);
        assert!(decode_xz_container(&good_pad, false, None, None).is_ok());

        // Block header with non-zero padding byte
        let mut s = encode_xz_stream(b"abc", lzma_preset(0, false), CheckType::None, &[], false).unwrap();
        let enc_sz = s[12] as usize;
        let hdr_len = (enc_sz + 1) * 4;
        // Corrupt last padding byte before block header CRC (at 12 + hdr_len - 5)
        s[12 + hdr_len - 5] = 0x01;
        let bh_crc = crc32(&s[12..12 + hdr_len - 4]).to_le_bytes();
        s[12 + hdr_len - 4..12 + hdr_len].copy_from_slice(&bh_crc);
        assert!(decode_xz_container(&s, false, None, None).is_err());
    }

    #[test]
    fn test_xz_list_index_overflow_and_totals() {
        // Single-file uncompressed sum overflow (> 2^63 - 1): 2^62 + 2^62 = 2^63 > XZ_VLI_MAX
        let half = 1u64 << 62;
        let bad_single = build_empty_xz_stream([0, 0], &[(10, half), (10, half)], 0, None);
        let mut sys1 = MockSys::default();
        sys1.files.insert(b"ovf.xz".to_vec(), bad_single);
        assert_eq!(run_xz(b"xz", &[b"-l", b"ovf.xz"], &mut sys1), 1);

        // Huge uncompressed size (u64::MAX / 3 + 1): ok twice, fails thrice
        let huge_unc = u64::MAX / 3 + 1;
        let huge_xz = build_empty_xz_stream([0, 0], &[(10, huge_unc)], 0, None);
        let mut sys2 = MockSys::default();
        sys2.files.insert(b"huge.xz".to_vec(), huge_xz);
        assert_eq!(run_xz(b"xz", &[b"-l", b"huge.xz", b"huge.xz"], &mut sys2), 0);
        assert_eq!(run_xz(b"xz", &[b"-l", b"huge.xz", b"huge.xz", b"huge.xz"], &mut sys2), 1);
    }

    #[test]
    fn test_lzma1_and_lzip_edge_cases() {
        // LZMA1 known and unknown size roundtrip
        let data = b"The quick brown fox jumps over the lazy dog";
        let opt = lzma_preset(0, false);
        let known = encode_lzma_alone(data, opt, false);
        assert_eq!(decode_lzma_alone(&known).unwrap(), data);
        let unknown = encode_lzma_alone(data, opt, true);
        assert_eq!(decode_lzma_alone(&unknown).unwrap(), data);

        // Corrupt uncompressed size to be too big (expects more bytes before EOPM) -> error
        let mut too_big = unknown.clone();
        too_big[5..13].copy_from_slice(&((data.len() as u64) + 5).to_le_bytes());
        assert!(decode_lzma_alone(&too_big).is_err());

        // Corrupt uncompressed size to be too small -> error
        let mut too_small = known.clone();
        too_small[5..13].copy_from_slice(&5u64.to_le_bytes());
        assert!(decode_lzma_alone(&too_small).is_err());

        // Minimal valid lzip v0 & v1 member (compressing empty data via raw LZMA1 with EOPM)
        let mut mf = MatchFinder::new(LzmaOptions { lc: 3, lp: 0, pb: 2, dict_size: 4096, ..opt }, 0);
        let mut enc = LzmaEncoder::new(LzmaOptions { lc: 3, lp: 0, pb: 2, dict_size: 4096, ..opt });
        let body = enc.encode_stream(b"", &mut mf, true, usize::MAX);
        // ds_byte for 4096 (2^12, frac=0) = 12
        let mut v0 = Vec::new();
        v0.extend_from_slice(b"LZIP\x00\x0c");
        v0.extend_from_slice(&body);
        v0.extend_from_slice(&crc32(b"").to_le_bytes());
        v0.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_lzip(&v0).unwrap(), b"");

        // Trailing non-LZIP bytes (including "LZI") succeed; trailing "LZIP" fails
        let mut v0_trail = v0.clone();
        v0_trail.extend_from_slice(b"LZItrailing");
        assert_eq!(decode_lzip(&v0_trail).unwrap(), b"");
        let mut v0_bad_trail = v0;
        v0_bad_trail.extend_from_slice(b"LZIP");
        assert!(decode_lzip(&v0_bad_trail).is_err());
    }

    #[test]
    fn test_suffix_raw_and_files_and_auto_passthru() {
        let mut sys = MockSys::default();
        sys.files.insert(b"suffix_temp".to_vec(), b"foobar\n".to_vec());

        // 1. Raw compress with --suffix=.foo succeeds
        assert_eq!(
            run_xz(b"xz", &[b"-zfk", b"--suffix=.foo", b"-Fraw", b"--lzma1=preset=0", b"suffix_temp"], &mut sys),
            0
        );
        assert!(sys.files.contains_key(b"suffix_temp.foo".as_slice()));

        // 2. Raw compress without --suffix fails
        assert_eq!(
            run_xz(b"xz", &[b"-zfk", b"-Fraw", b"--lzma1=preset=0", b"suffix_temp"], &mut sys),
            1
        );

        // 3. Raw decompress without --suffix fails
        assert_eq!(
            run_xz(b"xz", &[b"-df", b"-Fraw", b"--lzma1=preset=0", b"suffix_temp.foo"], &mut sys),
            1
        );

        // 4. Raw decompress with --suffix=.foo succeeds and unlinks .foo
        assert_eq!(
            run_xz(b"xz", &[b"-df", b"--suffix=.foo", b"-Fraw", b"--lzma1=preset=0", b"suffix_temp.foo"], &mut sys),
            0
        );
        assert!(sys.unlinks.contains(&b"suffix_temp.foo".to_vec()));
        assert_eq!(sys.files.get(b"suffix_temp".as_slice()).unwrap(), b"foobar\n");

        // 5. .xz compress & decompress with --suffix=.foo
        sys.unlinks.clear();
        assert_eq!(
            run_xz(b"xz", &[b"-zfk", b"--suffix=.foo", b"--lzma2=preset=0", b"suffix_temp"], &mut sys),
            0
        );
        assert!(sys.files.contains_key(b"suffix_temp.foo".as_slice()));
        assert_eq!(
            run_xz(b"xz", &[b"-df", b"--suffix=.foo", b"suffix_temp.foo"], &mut sys),
            0
        );
        assert!(sys.unlinks.contains(&b"suffix_temp.foo".to_vec()));
        assert_eq!(sys.files.get(b"suffix_temp".as_slice()).unwrap(), b"foobar\n");

        // 6. Implicit stdin->stdout in raw mode succeeds
        let mut sys_in = MockSys::default();
        sys_in.stdin = b"foo\n".to_vec();
        assert_eq!(run_xz(b"xz", &[b"-Fraw", b"--lzma1=preset=0"], &mut sys_in), 0);
        assert!(!sys_in.stdout.is_empty());

        // 7. --files and --files0 in raw mode without suffix fail, with suffix succeed
        sys.files.insert(b"list_nl".to_vec(), b"suffix_temp\n".to_vec());
        sys.files.insert(b"list_z".to_vec(), b"suffix_temp\0".to_vec());
        assert_eq!(
            run_xz(b"xz", &[b"-Fraw", b"--lzma1=preset=0", b"--files=list_nl"], &mut sys),
            1
        );
        assert_eq!(
            run_xz(b"xz", &[b"-Fraw", b"--lzma1=preset=0", b"--files0=list_z"], &mut sys),
            1
        );
        assert_eq!(
            run_xz(b"xz", &[b"-zfk", b"-Fraw", b"--lzma1=preset=0", b"--suffix=.foo", b"--files=list_nl"], &mut sys),
            0
        );
        assert!(sys.files.contains_key(b"suffix_temp.foo".as_slice()));
        sys.files.remove(b"suffix_temp.foo".as_slice());
        assert_eq!(
            run_xz(b"xz", &[b"-zfk", b"-Fraw", b"--lzma1=preset=0", b"--suffix=.foo", b"--files0=list_z"], &mut sys),
            0
        );
        assert!(sys.files.contains_key(b"suffix_temp.foo".as_slice()));

        // 8. Unknown file type with -df fails, with -dfc passes through to stdout
        let mut sys_df = MockSys::default();
        sys_df.stdin = b"foo\n".to_vec();
        assert_eq!(run_xz(b"xz", &[b"-df"], &mut sys_df), 1);

        let mut sys_dfc = MockSys::default();
        sys_dfc.stdin = b"foo\n".to_vec();
        assert_eq!(run_xz(b"xz", &[b"-dfc"], &mut sys_dfc), 0);
        assert_eq!(sys_dfc.stdout, b"foo\n");

        // 9. Invalid suffixes rejected
        assert_eq!(run_xz(b"xz", &[b"--suffix="], &mut sys), 1);
        assert_eq!(run_xz(b"xz", &[b"--suffix=a/b"], &mut sys), 1);
    }

    #[test]
    fn test_xz_atomic_overwrite_truncates_and_preserves_private_mode() {
        let mut sys = MockSys::default();
        sys.files.insert(b"secret".to_vec(), b"abc".to_vec());
        sys.stats.insert(
            b"secret".to_vec(),
            rustbox_sys::FileStat {
                mode: 0o100600,
                size: 3,
                nlink: 1,
                ..rustbox_sys::FileStat::default()
            },
        );
        assert_eq!(run_xz(b"xz", &[b"-zk", b"secret"], &mut sys), 0);
        // Existing longer target must be replaced with exact 3 bytes when using -df (F14)
        sys.files.insert(b"secret".to_vec(), b"01234567890123456789".to_vec());
        assert_eq!(run_xz(b"xz", &[b"-df", b"secret.xz"], &mut sys), 0);
        assert_eq!(sys.files.get(b"secret".as_slice()).unwrap(), b"abc");
        let st = sys.stat(b"secret", false).unwrap();
        assert_eq!(st.mode & 0o777, 0o600);
    }
}
