use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::bits::reverse_bits;
use crate::error::Error;
use crate::huffman::{canonical_codes_from_lengths, length_limited_huffman};
use crate::traits::{Flush, Progress, RawEncoder, RawProgress, Status};

use super::lz77::{MatchFinder, NIL};
use super::tables::{
    CODE_LENGTH_ORDER, DIST_BASE, DIST_EXTRA, END_OF_BLOCK, FIXED_DIST_LENGTHS, FIXED_LIT_LENGTHS,
    LENGTH_BASE, LENGTH_EXTRA, MAX_MATCH, MIN_MATCH, WINDOW_SIZE,
};

const BLOCK_SIZE: usize = 16 * 1024;

const WINDOW_MAX: usize = 2 * WINDOW_SIZE;

const DEFAULT_MEM_LEVEL: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Strategy {
    #[default]
    Default,
    Filtered,
    HuffmanOnly,
    Rle,
    Fixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncoderConfig {
    pub level: u8,
    pub max_distance: usize,
    pub strategy: Strategy,
    pub mem_level: u8,
}

impl Default for EncoderConfig {
    fn default() -> Self {
        Self {
            level: 6,
            max_distance: WINDOW_SIZE,
            strategy: Strategy::Default,
            mem_level: DEFAULT_MEM_LEVEL,
        }
    }
}

impl EncoderConfig {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_level(mut self, level: u8) -> Self {
        self.level = level;
        self
    }

    #[must_use]
    pub fn with_max_distance(mut self, max_distance: usize) -> Self {
        self.max_distance = max_distance;
        self
    }

    #[must_use]
    pub fn with_window_bits(mut self, bits: u8) -> Self {
        self.max_distance = 1usize << bits.clamp(9, 15);
        self
    }

    #[must_use]
    pub fn with_strategy(mut self, strategy: Strategy) -> Self {
        self.strategy = strategy;
        self
    }

    #[must_use]
    pub fn with_mem_level(mut self, mem_level: u8) -> Self {
        self.mem_level = mem_level;
        self
    }

    #[cfg_attr(not(feature = "zlib"), allow(dead_code))]
    pub(crate) fn window_bits(&self) -> u8 {
        let d = self.max_distance.clamp(1, WINDOW_SIZE);
        let mut bits = 9u8;
        while (1usize << bits) < d {
            bits += 1;
        }
        bits
    }
}

#[derive(Debug, Clone, Copy)]
struct LevelParams {
    max_chain: usize,
    nice_match: usize,
    good_match: usize,
    use_lazy: bool,
    max_lazy: usize,
}

impl LevelParams {
    fn from_level(level: u8) -> Self {
        let level = level.clamp(1, 9);
        let (max_chain, nice_match, good_match, use_lazy, max_lazy) = match level {
            1 => (4, 8, 4, false, MAX_MATCH),
            2 => (8, 16, 5, false, MAX_MATCH),
            3 => (32, 32, 6, false, MAX_MATCH),
            4 => (16, 16, 4, true, MAX_MATCH),
            5 => (32, 32, 8, true, MAX_MATCH),
            6 => (128, 128, 8, true, 32),
            7 => (256, 128, 8, true, 32),
            8 => (1024, 258, 32, true, MAX_MATCH),
            _ => (4096, 258, 32, true, MAX_MATCH),
        };
        Self {
            max_chain,
            nice_match,
            good_match,
            use_lazy,
            max_lazy,
        }
    }
}

const FIXED_LIT_REV: [u32; 288] = compute_canonical_reversed::<288>(&FIXED_LIT_LENGTHS);
const FIXED_DIST_REV: [u32; 32] = compute_canonical_reversed::<32>(&FIXED_DIST_LENGTHS);

const fn compute_canonical_reversed<const N: usize>(lengths: &[u8; N]) -> [u32; N] {
    let mut count = [0u32; 16];
    let mut i = 0;
    while i < N {
        let l = lengths[i] as usize;
        if l > 0 {
            count[l] += 1;
        }
        i += 1;
    }
    let mut next_code = [0u32; 16];
    let mut code: u32 = 0;
    let mut bits = 1;
    while bits <= 15 {
        code = (code + count[bits - 1]) << 1;
        next_code[bits] = code;
        bits += 1;
    }
    let mut out = [0u32; N];
    let mut i = 0;
    while i < N {
        let len = lengths[i] as u32;
        if len > 0 {
            let c = next_code[len as usize];
            let mut v = c;
            let mut rev: u32 = 0;
            let mut j = 0;
            while j < len {
                rev = (rev << 1) | (v & 1);
                v >>= 1;
                j += 1;
            }
            out[i] = rev;
            next_code[len as usize] = c + 1;
        }
        i += 1;
    }
    out
}

const LENGTH_CODE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut len = MIN_MATCH;
    while len <= MAX_MATCH {
        let mut c = 0usize;
        while c < 28 && (LENGTH_BASE[c + 1] as usize) <= len {
            c += 1;
        }
        t[len - MIN_MATCH] = c as u8;
        len += 1;
    }
    t
};

const DIST_CODE: [u8; 512] = {
    let mut t = [0u8; 512];
    let mut i = 0usize;
    while i < 512 {
        let d = if i < 256 { i + 1 } else { ((i - 256) << 7) + 1 };
        let mut c = 0usize;
        while c < 29 && (DIST_BASE[c + 1] as usize) <= d {
            c += 1;
        }
        t[i] = c as u8;
        i += 1;
    }
    t
};

#[inline(always)]
fn dist_code(distance: usize) -> usize {
    let d = distance - 1;
    let i = if d < 256 { d } else { 256 + (d >> 7) };
    DIST_CODE[i & 511] as usize
}

#[inline(always)]
fn sym_literal(byte: u8) -> u32 {
    u32::from(byte)
}

#[inline(always)]
fn sym_match(length: usize, distance: usize) -> u32 {
    ((distance as u32) << 8) | (length - MIN_MATCH) as u32
}

#[inline(always)]
fn sym_unpack(s: u32) -> (usize, usize) {
    ((s & 0xFF) as usize, (s >> 8) as usize)
}

struct SymSink<'a> {
    syms: &'a mut Vec<u32>,
    lit_freq: &'a mut [u32; 286],
    dist_freq: &'a mut [u32; 30],
}

impl SymSink<'_> {
    #[inline(always)]
    fn literal(&mut self, byte: u8) {
        self.syms.push(sym_literal(byte));
        self.lit_freq[byte as usize] += 1;
    }

    #[inline(always)]
    fn matched(&mut self, length: usize, distance: usize) {
        self.syms.push(sym_match(length, distance));
        self.lit_freq[257 + LENGTH_CODE[(length - MIN_MATCH) & 0xFF] as usize] += 1;
        self.dist_freq[dist_code(distance)] += 1;
    }
}

#[derive(Debug, Clone, Default)]
struct BitWriter {
    acc: u64,
    nbits: u32,
}

impl BitWriter {
    const fn new() -> Self {
        Self { acc: 0, nbits: 0 }
    }

    #[inline(always)]
    fn put(&mut self, bits: u32, n: u32, out: &mut Vec<u8>) {
        debug_assert!(n <= 32 && self.nbits < 32);
        debug_assert!(n == 32 || bits >> n == 0);
        self.acc |= u64::from(bits) << self.nbits;
        self.nbits += n;
        if self.nbits >= 32 {
            out.extend_from_slice(&(self.acc as u32).to_le_bytes());
            self.acc >>= 32;
            self.nbits -= 32;
        }
    }

    #[inline]
    fn flush_bytes(&mut self, out: &mut Vec<u8>) {
        while self.nbits >= 8 {
            out.push(self.acc as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    fn write(&mut self, value: u32, n: u32, out: &mut Vec<u8>) {
        let masked = if n >= 32 {
            value
        } else {
            value & ((1u32 << n) - 1)
        };
        self.put(masked, n, out);
        self.flush_bytes(out);
    }

    fn align(&mut self, out: &mut Vec<u8>) {
        self.flush_bytes(out);
        if self.nbits > 0 {
            out.push(self.acc as u8);
        }
        self.acc = 0;
        self.nbits = 0;
    }

    const fn pending_bits(&self) -> u32 {
        self.nbits
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlushKind {
    Sync,
    Full,
    Partial,
    Block,
}

pub(crate) fn flush_result(p: RawProgress) -> (Progress, Status) {
    let status = if p.done {
        Status::InputEmpty
    } else {
        Status::OutputFull
    };
    (
        Progress {
            consumed: 0,
            written: p.written,
        },
        status,
    )
}

#[derive(Clone, Copy)]
struct ClSymbol {
    sym: u8,          // 0..=18
    extra_value: u16, // 0..=127
    extra_bits: u8,   // 0, 2, 3, or 7
}

fn rle_encode_lengths_into(lengths: &[u8], out: &mut Vec<ClSymbol>) {
    out.clear();
    let mut i = 0usize;
    while i < lengths.len() {
        let cur = lengths[i];
        let mut run = 1usize;
        while i + run < lengths.len() && lengths[i + run] == cur {
            run += 1;
        }

        if cur == 0 {
            let mut left = run;
            while left > 0 {
                if left >= 11 {
                    let n = left.min(138);
                    out.push(ClSymbol {
                        sym: 18,
                        extra_value: (n - 11) as u16,
                        extra_bits: 7,
                    });
                    left -= n;
                } else if left >= 3 {
                    out.push(ClSymbol {
                        sym: 17,
                        extra_value: (left - 3) as u16,
                        extra_bits: 3,
                    });
                    left = 0;
                } else {
                    out.push(ClSymbol {
                        sym: 0,
                        extra_value: 0,
                        extra_bits: 0,
                    });
                    left -= 1;
                }
            }
        } else {
            out.push(ClSymbol {
                sym: cur,
                extra_value: 0,
                extra_bits: 0,
            });
            let mut left = run - 1;
            while left >= 3 {
                let n = left.min(6);
                out.push(ClSymbol {
                    sym: 16,
                    extra_value: (n - 3) as u16,
                    extra_bits: 2,
                });
                left -= n;
            }
            while left > 0 {
                out.push(ClSymbol {
                    sym: cur,
                    extra_value: 0,
                    extra_bits: 0,
                });
                left -= 1;
            }
        }

        i += run;
    }
}

#[inline]
fn huffman_cost_from_histogram(
    lit_freq: &[u32; 286],
    dist_freq: &[u32; 30],
    lit_lengths: &[u8],
    dist_lengths: &[u8],
) -> u64 {
    let mut bits: u64 = 0;
    for i in 0..286 {
        bits += lit_freq[i] as u64 * lit_lengths[i] as u64;
    }
    for i in 0..30 {
        bits += dist_freq[i] as u64 * dist_lengths[i] as u64;
    }
    bits
}

fn extra_bits_total(lit_freq: &[u32; 286], dist_freq: &[u32; 30]) -> u64 {
    let mut bits = 0u64;
    for c in 0..29 {
        bits += lit_freq[257 + c] as u64 * LENGTH_EXTRA[c] as u64;
    }
    for c in 0..30 {
        bits += dist_freq[c] as u64 * DIST_EXTRA[c] as u64;
    }
    bits
}

#[allow(dead_code)]
fn payload_cost_bits(symbols: &[u32], lit_lengths: &[u8], dist_lengths: &[u8]) -> u64 {
    let mut bits: u64 = 0;
    for &s in symbols {
        if s < 256 {
            bits += lit_lengths[s as usize] as u64;
        } else {
            let (l, d) = sym_unpack(s);
            let lc = LENGTH_CODE[l] as usize;
            bits += lit_lengths[257 + lc] as u64 + LENGTH_EXTRA[lc] as u64;
            let dc = dist_code(d);
            bits += dist_lengths[dc] as u64 + DIST_EXTRA[dc] as u64;
        }
    }
    bits += lit_lengths[END_OF_BLOCK as usize] as u64;
    bits
}

#[allow(clippy::too_many_arguments)]
fn emit_symbols(
    syms: &[u32],
    lit_rev: &[u32],
    lit_len: &[u8],
    dist_rev: &[u32],
    dist_len: &[u8],
    payload_bits: u64,
    bw: &mut BitWriter,
    out: &mut Vec<u8>,
) {
    let mut lit_tbl = [0u64; 256];
    for (i, e) in lit_tbl.iter_mut().enumerate() {
        *e = u64::from(lit_rev[i]) | (u64::from(lit_len[i]) << 32);
    }
    let mut len_tbl = [0u64; 256];
    for (l, e) in len_tbl.iter_mut().enumerate() {
        let c = LENGTH_CODE[l] as usize;
        let cl = u32::from(lit_len[257 + c]);
        let extra = (l + MIN_MATCH) as u32 - u32::from(LENGTH_BASE[c]);
        let bits = lit_rev[257 + c] | (extra << cl);
        *e = u64::from(bits) | (u64::from(cl + u32::from(LENGTH_EXTRA[c])) << 32);
    }
    let mut dist_tbl = [(0u64, 0u32, 0u32); 32];
    for (c, e) in dist_tbl.iter_mut().take(30).enumerate() {
        *e = (
            u64::from(dist_rev[c]),
            u32::from(dist_len[c]),
            u32::from(dist_len[c]) + u32::from(DIST_EXTRA[c]),
        );
    }

    let start = out.len();
    out.resize(start + (payload_bits / 8) as usize + 16, 0);
    let buf = &mut out[start..];
    let mut pos = 0usize;
    let mut acc = bw.acc;
    let mut nbits = bw.nbits;
    {
        let mut put = |bits: u64, n: u32| {
            acc |= bits << nbits;
            nbits += n;
            buf[pos..pos + 8].copy_from_slice(&acc.to_le_bytes());
            let whole = nbits >> 3;
            pos += whole as usize;
            acc >>= whole << 3;
            nbits &= 7;
        };

        for &s in syms {
            if s < 256 {
                let e = lit_tbl[s as usize];
                put(e & 0xFFFF_FFFF, (e >> 32) as u32);
            } else {
                let (l, d) = sym_unpack(s);
                let e = len_tbl[l];
                let ln = (e >> 32) as u32;
                let dc = dist_code(d);
                let (code, cl, dn) = dist_tbl[dc];
                let extra = (d as u64 - u64::from(DIST_BASE[dc])) << cl;
                put((e & 0xFFFF_FFFF) | ((code | extra) << ln), ln + dn);
            }
        }
        let eob = END_OF_BLOCK as usize;
        put(u64::from(lit_rev[eob]), u32::from(lit_len[eob]));
    }
    out.truncate(start + pos);
    bw.acc = acc;
    bw.nbits = nbits;
}

fn huffman_lengths(freqs: &[u32], max_len: u8, out: &mut [u8]) {
    debug_assert_eq!(freqs.len(), out.len());
    debug_assert!(freqs.len() <= 512);
    out.fill(0);
    let mut keys = [0u64; 512];
    let mut n = 0usize;
    for (i, &f) in freqs.iter().enumerate() {
        if f > 0 {
            keys[n] = (u64::from(f) << 9) | i as u64;
            n += 1;
        }
    }
    match n {
        0 => return,
        1 => {
            out[(keys[0] & 511) as usize] = 1;
            return;
        }
        _ => {}
    }
    let keys = &mut keys[..n];
    keys.sort_unstable();

    let mut a = [0u64; 512];
    let a = &mut a[..n];
    for (w, &k) in a.iter_mut().zip(keys.iter()) {
        *w = k >> 9;
    }
    a[0] += a[1];
    let (mut root, mut leaf) = (0usize, 2usize);
    for next in 1..n - 1 {
        if leaf >= n || a[root] < a[leaf] {
            a[next] = a[root];
            a[root] = next as u64;
            root += 1;
        } else {
            a[next] = a[leaf];
            leaf += 1;
        }
        if leaf >= n || (root < next && a[root] < a[leaf]) {
            a[next] += a[root];
            a[root] = next as u64;
            root += 1;
        } else {
            a[next] += a[leaf];
            leaf += 1;
        }
    }
    a[n - 2] = 0;
    for next in (0..n - 2).rev() {
        a[next] = a[a[next] as usize] + 1;
    }
    let (mut avail, mut used, mut depth) = (1i64, 0i64, 0u64);
    let mut root = n as isize - 2;
    let mut next = n as isize - 1;
    while avail > 0 {
        while root >= 0 && a[root as usize] == depth {
            used += 1;
            root -= 1;
        }
        while avail > used {
            a[next as usize] = depth;
            next -= 1;
            avail -= 1;
        }
        avail = 2 * used;
        depth += 1;
        used = 0;
    }

    if a[0] > u64::from(max_len) {
        out.copy_from_slice(&length_limited_huffman(freqs, max_len));
        return;
    }
    for (&k, &len) in keys.iter().zip(a.iter()) {
        out[(k & 511) as usize] = len as u8;
    }
}

enum EncState {
    Accepting,
    Emitting,
    Done,
}

pub struct Encoder {
    window: Vec<u8>,
    cursor: usize,
    window_start_abs: u64,
    match_finder: Box<MatchFinder>,
    block_symbols: Vec<u32>,
    block_start: usize,
    bit_writer: BitWriter,
    out_buffer: Vec<u8>,
    out_pos: usize,
    state: EncState,
    final_emitted: bool,
    mid_flush: bool,
    params: LevelParams,
    level: u8,
    strategy: Strategy,
    block_size: usize,
    history_floor: u64,
    dictionary: Vec<u8>,

    lit_freq: [u32; 286],
    dist_freq: [u32; 30],
    lit_lengths: [u8; 286],
    dist_lengths: [u8; 30],
    cl_lengths: [u8; 19],
    cl_freq: [u32; 19],
    rle_buf: Vec<ClSymbol>,
    combined_lengths: Vec<u8>,
    hlit_count: usize,
    hdist_count: usize,
    hclen_count: usize,
}

impl Encoder {
    pub fn new() -> Self {
        Self::with_config(EncoderConfig::default())
    }

    pub fn with_config(config: EncoderConfig) -> Self {
        let mem_level = config.mem_level.clamp(1, 9);
        let level = config.level.min(9);
        Self {
            window: Vec::with_capacity(WINDOW_MAX),
            cursor: 0,
            window_start_abs: 0,
            match_finder: Box::new(MatchFinder::with_hash_bits(
                config.max_distance,
                mem_level as u32 + 7,
            )),
            block_symbols: Vec::new(),
            block_start: 0,
            bit_writer: BitWriter::new(),
            out_buffer: Vec::new(),
            out_pos: 0,
            state: EncState::Accepting,
            final_emitted: false,
            mid_flush: false,
            params: LevelParams::from_level(level),
            level,
            strategy: config.strategy,
            block_size: 1 << (mem_level as usize + 6),
            history_floor: 0,
            dictionary: Vec::new(),
            lit_freq: [0u32; 286],
            dist_freq: [0u32; 30],
            lit_lengths: [0u8; 286],
            dist_lengths: [0u8; 30],
            cl_lengths: [0u8; 19],
            cl_freq: [0u32; 19],
            rle_buf: Vec::new(),
            combined_lengths: Vec::new(),
            hlit_count: 0,
            hdist_count: 0,
            hclen_count: 0,
        }
    }

    #[must_use]
    pub fn with_dictionary(mut self, dictionary: &[u8]) -> Self {
        let keep = dictionary.len().min(WINDOW_SIZE);
        self.dictionary.clear();
        self.dictionary
            .extend_from_slice(&dictionary[dictionary.len() - keep..]);
        self.raw_reset();
        self
    }

    pub fn set_params(&mut self, level: u8, strategy: Strategy) {
        self.level = level.min(9);
        self.params = LevelParams::from_level(self.level);
        self.strategy = strategy;
    }

    pub fn flush_partial(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error> {
        self.raw_flush_kind(output, FlushKind::Partial)
            .map(flush_result)
    }

    pub fn flush_block(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error> {
        self.raw_flush_kind(output, FlushKind::Block)
            .map(flush_result)
    }

    #[cfg_attr(not(any(feature = "zlib", feature = "gzip")), allow(dead_code))]
    pub(crate) fn level_and_strategy(&self) -> (u8, Strategy) {
        (self.level, self.strategy)
    }

    fn prime_dictionary(&mut self) {
        if self.dictionary.is_empty() {
            return;
        }
        self.window.extend_from_slice(&self.dictionary);
        let n = self.window.len();
        self.match_finder.insert_range(&self.window, 0, n, 0);
        self.cursor = n;
    }

    fn drain(&mut self, output: &mut [u8], written: &mut usize) -> bool {
        let avail = &self.out_buffer[self.out_pos..];
        let n = avail.len().min(output.len() - *written);
        output[*written..*written + n].copy_from_slice(&avail[..n]);
        self.out_pos += n;
        *written += n;
        self.out_pos >= self.out_buffer.len()
    }

    fn maybe_slide(&mut self) {
        if self.cursor > WINDOW_SIZE + BLOCK_SIZE.saturating_sub(self.block_size) {
            let drop = self.cursor - WINDOW_SIZE;
            self.window.drain(..drop);
            self.cursor -= drop;
            self.window_start_abs += drop as u64;
        }
    }

    fn lz77_pass(&mut self, end: usize) {
        let p = self.params;
        let min_len = if self.strategy == Strategy::Filtered {
            6
        } else {
            MIN_MATCH
        };
        let abs_base = self.window_start_abs;
        let window = &self.window[..];
        let wlen = window.len();
        let mf = &mut *self.match_finder;
        let mut sink = SymSink {
            syms: &mut self.block_symbols,
            lit_freq: &mut self.lit_freq,
            dist_freq: &mut self.dist_freq,
        };
        let mut pos = self.cursor;

        let mut prev_len = 0usize;
        let mut prev_dist = 0usize;

        while pos < end {
            let abs = (abs_base + pos as u64) as u32;
            let cand = if pos + MIN_MATCH <= wlen {
                mf.insert(window, pos, abs)
            } else {
                NIL
            };

            let mut cur_len = 0usize;
            let mut cur_dist = 0usize;
            if mf.in_reach(abs, cand) && pos + MIN_MATCH <= end && prev_len < p.max_lazy {
                let (floor, chain) = if prev_len > 0 {
                    let c = if prev_len >= p.good_match {
                        p.max_chain / 4
                    } else {
                        p.max_chain
                    };
                    (prev_len, c)
                } else {
                    (min_len - 1, p.max_chain)
                };
                (cur_len, cur_dist) =
                    mf.longest_match(window, pos, abs, cand, floor, chain.max(1), p.nice_match);
            }

            if prev_len > 0 {
                if cur_len > prev_len {
                    sink.literal(window[pos - 1]);
                    prev_len = cur_len;
                    prev_dist = cur_dist;
                    pos += 1;
                } else {
                    sink.matched(prev_len, prev_dist);
                    let match_end = pos - 1 + prev_len;
                    mf.insert_range(window, pos + 1, match_end, abs_base);
                    pos = match_end;
                    prev_len = 0;
                }
            } else if cur_len > 0 {
                if p.use_lazy && cur_len < p.max_lazy {
                    prev_len = cur_len;
                    prev_dist = cur_dist;
                    pos += 1;
                } else {
                    sink.matched(cur_len, cur_dist);
                    let match_end = pos + cur_len;
                    mf.insert_range(window, pos + 1, match_end, abs_base);
                    pos = match_end;
                }
            } else {
                sink.literal(window[pos]);
                pos += 1;
            }
        }

        if prev_len > 0 {
            sink.matched(prev_len, prev_dist);
            let match_end = pos - 1 + prev_len;
            mf.insert_range(window, pos, match_end, abs_base);
            pos = match_end;
        }

        self.cursor = pos;
    }

    fn literal_pass(&mut self, end: usize) {
        let bytes = &self.window[self.cursor..end];
        self.block_symbols
            .extend(bytes.iter().map(|&b| sym_literal(b)));
        for &b in bytes {
            self.lit_freq[b as usize] += 1;
        }
        self.cursor = end;
    }

    fn rle_pass(&mut self, end: usize) {
        let floor_rel = self.history_floor.saturating_sub(self.window_start_abs) as usize;
        let window = &self.window[..];
        let mut sink = SymSink {
            syms: &mut self.block_symbols,
            lit_freq: &mut self.lit_freq,
            dist_freq: &mut self.dist_freq,
        };
        let mut pos = self.cursor;
        while pos < end {
            if pos > floor_rel {
                let prev = window[pos - 1];
                let max = MAX_MATCH.min(window.len() - pos);
                let len = window[pos..pos + max]
                    .iter()
                    .position(|&b| b != prev)
                    .unwrap_or(max);
                if len >= MIN_MATCH {
                    sink.matched(len, 1);
                    pos += len;
                    continue;
                }
            }
            sink.literal(window[pos]);
            pos += 1;
        }
        self.cursor = pos;
    }

    fn emit_stored_range(&mut self, end: usize, bfinal: bool) {
        let mut start = self.cursor;
        loop {
            let n = (end - start).min(u16::MAX as usize);
            let last = start + n == end;
            let bw = &mut self.bit_writer;
            let out = &mut self.out_buffer;
            bw.write(u32::from(bfinal && last), 1, out);
            bw.write(0, 2, out); // BTYPE = 00
            bw.align(out);
            let len = n as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(&self.window[start..start + n]);
            start += n;
            if last {
                break;
            }
        }
        self.cursor = end;
    }

    fn build_dynamic(&mut self, extra_bits_total: u64) -> (u64, u64) {
        huffman_lengths(&self.lit_freq, 15, &mut self.lit_lengths);
        huffman_lengths(&self.dist_freq, 15, &mut self.dist_lengths);

        let mut hlit_count = 286usize;
        while hlit_count > 257 && self.lit_lengths[hlit_count - 1] == 0 {
            hlit_count -= 1;
        }
        let mut hdist_count = 30usize;
        while hdist_count > 1 && self.dist_lengths[hdist_count - 1] == 0 {
            hdist_count -= 1;
        }
        self.hlit_count = hlit_count;
        self.hdist_count = hdist_count;

        self.combined_lengths.clear();
        self.combined_lengths
            .extend_from_slice(&self.lit_lengths[..hlit_count]);
        self.combined_lengths
            .extend_from_slice(&self.dist_lengths[..hdist_count]);
        rle_encode_lengths_into(&self.combined_lengths, &mut self.rle_buf);

        self.cl_freq = [0u32; 19];
        for s in &self.rle_buf {
            self.cl_freq[s.sym as usize] += 1;
        }
        huffman_lengths(&self.cl_freq, 7, &mut self.cl_lengths);

        let mut hclen_count = 19usize;
        while hclen_count > 4 && self.cl_lengths[CODE_LENGTH_ORDER[hclen_count - 1]] == 0 {
            hclen_count -= 1;
        }
        self.hclen_count = hclen_count;

        let mut header_bits: u64 = 3 + 5 + 5 + 4 + 3 * hclen_count as u64;
        for s in &self.rle_buf {
            header_bits += self.cl_lengths[s.sym as usize] as u64 + s.extra_bits as u64;
        }

        let payload_bits = huffman_cost_from_histogram(
            &self.lit_freq,
            &self.dist_freq,
            &self.lit_lengths,
            &self.dist_lengths,
        ) + extra_bits_total;

        debug_assert_eq!(
            payload_bits,
            payload_cost_bits(&self.block_symbols, &self.lit_lengths, &self.dist_lengths),
        );

        (header_bits, payload_bits)
    }

    fn fixed_cost_bits(&self, extra_bits_total: u64) -> u64 {
        let payload_bits = huffman_cost_from_histogram(
            &self.lit_freq,
            &self.dist_freq,
            &FIXED_LIT_LENGTHS[..286],
            &FIXED_DIST_LENGTHS[..30],
        ) + extra_bits_total;

        debug_assert_eq!(
            payload_bits,
            payload_cost_bits(
                &self.block_symbols,
                &FIXED_LIT_LENGTHS[..286],
                &FIXED_DIST_LENGTHS[..30],
            ),
        );

        3 + payload_bits
    }

    fn stored_cost_bits(&self) -> u64 {
        let pending = self.bit_writer.pending_bits() as u64;
        let after_header = (pending + 3) & 7;
        let pad = (8 - after_header) & 7;
        3 + pad + 32 + ((self.cursor - self.block_start) as u64) * 8
    }

    fn emit_fixed_block(&mut self, bfinal: bool, payload_bits: u64) {
        let bw = &mut self.bit_writer;
        let out = &mut self.out_buffer;

        bw.write(if bfinal { 1 } else { 0 }, 1, out);
        bw.write(1, 2, out); // BTYPE = 01 (fixed Huffman)

        emit_symbols(
            &self.block_symbols,
            &FIXED_LIT_REV,
            &FIXED_LIT_LENGTHS,
            &FIXED_DIST_REV,
            &FIXED_DIST_LENGTHS,
            payload_bits,
            bw,
            out,
        );

        if bfinal {
            bw.align(out);
        }
    }

    fn emit_sync_marker(&mut self) {
        let bw = &mut self.bit_writer;
        let out = &mut self.out_buffer;
        bw.write(0, 1, out);
        bw.write(0, 2, out);
        bw.align(out);
        out.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
    }

    fn emit_stored_block(&mut self, bfinal: bool) {
        let bw = &mut self.bit_writer;
        let out = &mut self.out_buffer;

        bw.write(if bfinal { 1 } else { 0 }, 1, out);
        bw.write(0, 2, out); // BTYPE = 00
        bw.align(out); // pad to byte boundary

        let bytes = &self.window[self.block_start..self.cursor];
        let len = bytes.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(bytes);
    }

    fn emit_dynamic_block(&mut self, bfinal: bool, payload_bits: u64) {
        let hlit_count = self.hlit_count;
        let hdist_count = self.hdist_count;
        let hclen_count = self.hclen_count;
        let hlit = (hlit_count - 257) as u8;
        let hdist = (hdist_count - 1) as u8;
        let hclen = (hclen_count - 4) as u8;

        let lit_codes = canonical_codes_from_lengths(&self.lit_lengths);
        let dist_codes = canonical_codes_from_lengths(&self.dist_lengths);
        let cl_codes = canonical_codes_from_lengths(&self.cl_lengths);

        let mut lit_rev = [0u32; 286];
        for i in 0..hlit_count {
            let l = self.lit_lengths[i] as u32;
            if l > 0 {
                lit_rev[i] = reverse_bits(lit_codes[i] as u32, l);
            }
        }
        let mut dist_rev = [0u32; 30];
        for i in 0..hdist_count {
            let l = self.dist_lengths[i] as u32;
            if l > 0 {
                dist_rev[i] = reverse_bits(dist_codes[i] as u32, l);
            }
        }
        let mut cl_rev = [0u32; 19];
        for i in 0..19 {
            let l = self.cl_lengths[i] as u32;
            if l > 0 {
                cl_rev[i] = reverse_bits(cl_codes[i] as u32, l);
            }
        }

        let bw = &mut self.bit_writer;
        let out = &mut self.out_buffer;

        bw.write(if bfinal { 1 } else { 0 }, 1, out);
        bw.write(2, 2, out); // BTYPE = 10 (dynamic Huffman)

        bw.write(hlit as u32, 5, out);
        bw.write(hdist as u32, 5, out);
        bw.write(hclen as u32, 4, out);

        for &idx in CODE_LENGTH_ORDER.iter().take(hclen_count) {
            let len = self.cl_lengths[idx];
            bw.write(len as u32, 3, out);
        }

        for s in &self.rle_buf {
            let si = s.sym as usize;
            bw.write(cl_rev[si], self.cl_lengths[si] as u32, out);
            if s.extra_bits > 0 {
                bw.write(s.extra_value as u32, s.extra_bits as u32, out);
            }
        }

        emit_symbols(
            &self.block_symbols,
            &lit_rev,
            &self.lit_lengths,
            &dist_rev,
            &self.dist_lengths,
            payload_bits,
            bw,
            out,
        );

        if bfinal {
            bw.align(out);
        }
    }

    fn compress_and_emit_block(&mut self, end_rel: usize, bfinal: bool) {
        if self.level == 0 {
            self.emit_stored_range(end_rel, bfinal);
            self.maybe_slide();
            return;
        }

        self.block_symbols.clear();
        self.block_symbols
            .reserve(end_rel.saturating_sub(self.cursor) + 1);
        self.block_start = self.cursor;
        self.lit_freq = [0u32; 286];
        self.dist_freq = [0u32; 30];

        match self.strategy {
            Strategy::HuffmanOnly => self.literal_pass(end_rel),
            Strategy::Rle => self.rle_pass(end_rel),
            _ => self.lz77_pass(end_rel),
        }
        self.lit_freq[END_OF_BLOCK as usize] += 1;

        let extra_bits_total = extra_bits_total(&self.lit_freq, &self.dist_freq);

        if self.strategy == Strategy::Fixed {
            let fixed_total = self.fixed_cost_bits(extra_bits_total);
            self.emit_fixed_block(bfinal, fixed_total);
            self.maybe_slide();
            return;
        }

        let (dyn_header_bits, dyn_payload_bits) = self.build_dynamic(extra_bits_total);
        let dynamic_total = dyn_header_bits + dyn_payload_bits;

        let fixed_total = self.fixed_cost_bits(extra_bits_total);

        let stored_total = if self.cursor - self.block_start <= u16::MAX as usize {
            self.stored_cost_bits()
        } else {
            u64::MAX
        };

        if stored_total <= dynamic_total && stored_total <= fixed_total {
            self.emit_stored_block(bfinal);
        } else if fixed_total <= dynamic_total {
            self.emit_fixed_block(bfinal, fixed_total);
        } else {
            self.out_buffer.reserve((dynamic_total / 8) as usize + 16);
            self.emit_dynamic_block(bfinal, dyn_payload_bits);
        }

        self.maybe_slide();
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RawEncoder for Encoder {
    fn raw_encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        if matches!(self.state, EncState::Done) || self.final_emitted {
            return Err(Error::Corrupt);
        }
        let mut consumed = 0usize;
        let mut written = 0usize;

        loop {
            if matches!(self.state, EncState::Emitting) {
                if self.drain(output, &mut written) {
                    self.out_buffer.clear();
                    self.out_pos = 0;
                    self.state = EncState::Accepting;
                } else {
                    break; // caller's output is full
                }
            }

            if matches!(self.state, EncState::Accepting) {
                let space = WINDOW_MAX.saturating_sub(self.window.len());
                let to_copy = (input.len() - consumed).min(space);
                self.window
                    .extend_from_slice(&input[consumed..consumed + to_copy]);
                consumed += to_copy;
                if to_copy > 0 {
                    self.mid_flush = false;
                }

                let lookahead = self.window.len() - self.cursor;
                if lookahead >= self.block_size {
                    let end_rel = self.cursor + self.block_size;
                    self.compress_and_emit_block(end_rel, false);
                    self.state = EncState::Emitting;
                } else if to_copy == 0 {
                    break;
                }
            }
        }

        Ok(RawProgress {
            consumed,
            written,
            done: false,
        })
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        let mut written = 0usize;
        if matches!(self.state, EncState::Done) {
            return Ok(RawProgress {
                consumed: 0,
                written: 0,
                done: true,
            });
        }

        loop {
            if matches!(self.state, EncState::Emitting) {
                if self.drain(output, &mut written) {
                    self.out_buffer.clear();
                    self.out_pos = 0;
                    if self.final_emitted {
                        self.state = EncState::Done;
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: true,
                        });
                    }
                    self.state = EncState::Accepting;
                } else {
                    break;
                }
            }

            if matches!(self.state, EncState::Accepting) {
                let remaining = self.window.len() - self.cursor;
                if remaining >= self.block_size {
                    let end_rel = self.cursor + self.block_size;
                    self.compress_and_emit_block(end_rel, false);
                    self.state = EncState::Emitting;
                } else {
                    let end_rel = self.window.len();
                    self.compress_and_emit_block(end_rel, true);
                    self.final_emitted = true;
                    self.state = EncState::Emitting;
                }
            }
        }

        Ok(RawProgress {
            consumed: 0,
            written,
            done: false,
        })
    }

    fn raw_reset(&mut self) {
        self.window.clear();
        self.cursor = 0;
        self.window_start_abs = 0;
        self.match_finder.reset();
        self.block_symbols.clear();
        self.block_start = 0;
        self.bit_writer = BitWriter::new();
        self.out_buffer.clear();
        self.out_pos = 0;
        self.state = EncState::Accepting;
        self.final_emitted = false;
        self.mid_flush = false;
        self.history_floor = 0;
        self.prime_dictionary();
    }

    fn raw_flush(&mut self, output: &mut [u8], mode: Flush) -> Result<RawProgress, Error> {
        let kind = match mode {
            Flush::Sync => FlushKind::Sync,
            Flush::Full => FlushKind::Full,
        };
        self.raw_flush_kind(output, kind)
    }
}

impl Encoder {
    pub(crate) fn raw_flush_kind(
        &mut self,
        output: &mut [u8],
        kind: FlushKind,
    ) -> Result<RawProgress, Error> {
        if matches!(self.state, EncState::Done) || self.final_emitted {
            return Err(Error::Corrupt);
        }

        let mut written = 0usize;

        loop {
            if matches!(self.state, EncState::Emitting) {
                if self.drain(output, &mut written) {
                    self.out_buffer.clear();
                    self.out_pos = 0;
                    self.state = EncState::Accepting;
                    if self.mid_flush {
                        self.mid_flush = false;
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: true,
                        });
                    }
                } else {
                    return Ok(RawProgress {
                        consumed: 0,
                        written,
                        done: false,
                    });
                }
            }

            if self.mid_flush {
                self.mid_flush = false;
                return Ok(RawProgress {
                    consumed: 0,
                    written,
                    done: true,
                });
            }
            let remaining = self.window.len() - self.cursor;
            if remaining > 0 {
                let end_rel = self.window.len();
                self.compress_and_emit_block(end_rel, false);
            }
            match kind {
                FlushKind::Sync => self.emit_sync_marker(),
                FlushKind::Full => {
                    self.emit_sync_marker();
                    self.match_finder.reset();
                    self.history_floor = self.window_start_abs + self.cursor as u64;
                }
                FlushKind::Partial => {
                    let out = &mut self.out_buffer;
                    self.bit_writer.write(0b010, 3, out);
                    self.bit_writer.write(0, 7, out);
                }
                FlushKind::Block => {}
            }
            self.mid_flush = true;
            self.state = EncState::Emitting;
        }
    }
}
