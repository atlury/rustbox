//! Pointer-free `#![no_std]` implementation of GNU Gzip 1.14 utilities:
//! `gzip`, `gunzip`, `zcat`, `zcmp`, `zdiff`, `zforce`, `zgrep`, `zegrep`,
//! `zfgrep`, `zless`, `zmore`, `znew`, `gzexe`, and `uncompress`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use rustbox_core::diag::short_program_name;
use rustbox_sys::Sys;

use crate::wave31_catalog::{apply_prog_subst, lookup_wave31_doc, OverlaySys};

const OK: i32 = 0;
const ERROR: i32 = 1;
const WARNING: i32 = 2;

const STORED: i32 = 0;
const COMPRESSED: i32 = 1;
const PACKED: i32 = 2;
const LZHED: i32 = 3;
const DEFLATED: i32 = 8;

const WSIZE: usize = 0x8000;
const WMASK: usize = WSIZE - 1;
const WINDOW_SIZE: usize = 2 * WSIZE;
const HASH_BITS: usize = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const H_SHIFT: usize = (HASH_BITS + MIN_MATCH - 1) / MIN_MATCH;
const NIL: u16 = 0;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
const MAX_DIST: usize = WSIZE - MIN_LOOKAHEAD;
const TOO_FAR: usize = 4096;
const RSYNC_WIN: usize = 4096;

const LIT_BUFSIZE: usize = 0x8000;
const DIST_BUFSIZE: usize = 0x8000;

const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const LENGTH_CODES: usize = 29;
const LITERALS: usize = 256;
const END_BLOCK: usize = 256;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES; // 286
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1; // 573
const SMALLEST: usize = 1;

const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;

const STORED_BLOCK: u32 = 0;
const STATIC_TREES: u32 = 1;
const DYN_TREES: u32 = 2;

const HEADER_CRC: u8 = 0x02;
const EXTRA_FIELD: u8 = 0x04;
const ORIG_NAME: u8 = 0x08;
const COMMENT: u8 = 0x10;
const ENCRYPTED: u8 = 0x20;
const RESERVED: u8 = 0xC0;

const EXTRA_LBITS: [u8; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [u8; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const EXTRA_BLBITS: [u8; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const CONFIG_TABLE: [(usize, usize, usize, usize); 10] = [
    (0, 0, 0, 0),
    (4, 4, 8, 4),
    (4, 5, 16, 8),
    (4, 6, 32, 32),
    (4, 4, 16, 16),
    (8, 16, 32, 32),
    (8, 16, 128, 128),
    (8, 32, 128, 256),
    (32, 128, 258, 1024),
    (32, 258, 258, 4096),
];

#[derive(Clone, Copy, Default)]
struct CtNode {
    freq_or_code: u16,
    dad_or_len: u16,
}

const fn build_crc32_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0usize;
        while k < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
            k += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

const fn gf2_apply_mat(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut bit = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[bit];
        }
        vec >>= 1;
        bit += 1;
    }
    sum
}

const fn gf2_square_mat(mat: [u32; 32]) -> [u32; 32] {
    let mut out = [0u32; 32];
    let mut i = 0usize;
    while i < 32 {
        out[i] = gf2_apply_mat(&mat, mat[i]);
        i += 1;
    }
    out
}

const fn build_crc32_zero_4096() -> [[u32; 256]; 4] {
    let base_t0 = CRC32_TABLES[0];
    let mut m = [0u32; 32];
    let mut j = 0usize;
    while j < 32 {
        let v = 1u32 << j;
        m[j] = (v >> 8) ^ base_t0[(v & 0xFF) as usize];
        j += 1;
    }
    // 2^12 = 4096 zero bytes
    let mut p = 0usize;
    while p < 12 {
        m = gf2_square_mat(m);
        p += 1;
    }
    let mut tbl = [[0u32; 256]; 4];
    let mut k = 0usize;
    while k < 4 {
        let shift = k * 8;
        let mut b = 0usize;
        while b < 256 {
            tbl[k][b] = gf2_apply_mat(&m, (b as u32) << shift);
            b += 1;
        }
        k += 1;
    }
    tbl
}

const CRC32_TABLES: [[u32; 256]; 8] = build_crc32_tables();
const CRC32_ZERO_4096: [[u32; 256]; 4] = build_crc32_zero_4096();

#[inline]
fn is_all_zero_4096(block: &[u8]) -> bool {
    let mut acc = 0u64;
    for c in block.chunks_exact(8) {
        acc |= u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
    }
    acc == 0
}

fn crc32_fast_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    let mut i = 0usize;
    while i + 4096 <= data.len() {
        if is_all_zero_4096(&data[i..i + 4096]) {
            crc = CRC32_ZERO_4096[0][(crc & 0xFF) as usize]
                ^ CRC32_ZERO_4096[1][((crc >> 8) & 0xFF) as usize]
                ^ CRC32_ZERO_4096[2][((crc >> 16) & 0xFF) as usize]
                ^ CRC32_ZERO_4096[3][((crc >> 24) & 0xFF) as usize];
            i += 4096;
            continue;
        }
        let blk_end = i + 4096;
        while i + 8 <= blk_end {
            let lo = crc ^ u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            let hi = u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
            crc = CRC32_TABLES[7][(lo & 0xFF) as usize]
                ^ CRC32_TABLES[6][((lo >> 8) & 0xFF) as usize]
                ^ CRC32_TABLES[5][((lo >> 16) & 0xFF) as usize]
                ^ CRC32_TABLES[4][((lo >> 24) & 0xFF) as usize]
                ^ CRC32_TABLES[3][(hi & 0xFF) as usize]
                ^ CRC32_TABLES[2][((hi >> 8) & 0xFF) as usize]
                ^ CRC32_TABLES[1][((hi >> 16) & 0xFF) as usize]
                ^ CRC32_TABLES[0][((hi >> 24) & 0xFF) as usize];
            i += 8;
        }
    }
    while i + 8 <= data.len() {
        let lo = crc ^ u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let hi = u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
        crc = CRC32_TABLES[7][(lo & 0xFF) as usize]
            ^ CRC32_TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES[4][((lo >> 24) & 0xFF) as usize]
            ^ CRC32_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES[0][((hi >> 24) & 0xFF) as usize];
        i += 8;
    }
    while i < data.len() {
        crc = (crc >> 8) ^ CRC32_TABLES[0][((crc ^ (data[i] as u32)) & 0xFF) as usize];
        i += 1;
    }
    !crc
}

#[inline]
fn bi_reverse(mut code: u32, mut len: usize) -> u16 {
    let mut res = 0u32;
    loop {
        res |= code & 1;
        code >>= 1;
        res <<= 1;
        len -= 1;
        if len == 0 {
            break;
        }
    }
    (res >> 1) as u16
}

struct GzipDeflater {
    out: Vec<u8>,
    bi_buf: u16,
    bi_valid: usize,

    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    idle_slides: u8,
    block_start: isize,
    ins_h: usize,
    prev_length: usize,
    strstart: usize,
    match_start: usize,
    eofile: bool,
    lookahead: usize,
    max_chain_length: usize,
    max_lazy_match: usize,
    good_match: usize,
    nice_match: usize,
    level: usize,
    rsync: bool,
    rsync_sum: u32,
    rsync_chunk_end: usize,

    dyn_ltree: Vec<CtNode>,
    dyn_dtree: Vec<CtNode>,
    static_ltree: Vec<CtNode>,
    static_dtree: Vec<CtNode>,
    bl_tree: Vec<CtNode>,
    bl_count: [u16; MAX_BITS + 1],
    heap: Vec<usize>,
    heap_len: usize,
    heap_max: usize,
    depth: Vec<u8>,
    length_code: [u8; MAX_MATCH - MIN_MATCH + 1],
    dist_code: [u8; 512],
    base_length: [u16; LENGTH_CODES],
    base_dist: [u16; D_CODES],
    l_buf: Vec<u8>,
    d_buf: Vec<u16>,
    flag_buf: Vec<u8>,
    last_lit: usize,
    last_dist: usize,
    last_flags: usize,
    flags: u8,
    flag_bit: u8,
    opt_len: u32,
    static_len: u32,
    compressed_len: u64,
    l_max_code: usize,
    d_max_code: usize,
    bl_max_code: usize,
    total_in: u64,
    total_out: u64,
    crc: u32,
}

impl GzipDeflater {
    fn new(level: usize, rsync: bool) -> Self {
        let mut s = Self {
            out: Vec::new(),
            bi_buf: 0,
            bi_valid: 0,
            window: vec![0u8; WINDOW_SIZE],
            prev: vec![0u16; WSIZE],
            head: vec![0u16; HASH_SIZE],
            idle_slides: 2,
            block_start: 0,
            ins_h: 0,
            prev_length: MIN_MATCH - 1,
            strstart: 0,
            match_start: 0,
            eofile: false,
            lookahead: 0,
            max_chain_length: 0,
            max_lazy_match: 0,
            good_match: 0,
            nice_match: 0,
            level: level.clamp(1, 9),
            rsync,
            rsync_sum: 0,
            rsync_chunk_end: usize::MAX,
            dyn_ltree: vec![CtNode::default(); HEAP_SIZE],
            dyn_dtree: vec![CtNode::default(); 2 * D_CODES + 1],
            static_ltree: vec![CtNode::default(); L_CODES + 2],
            static_dtree: vec![CtNode::default(); D_CODES],
            bl_tree: vec![CtNode::default(); 2 * BL_CODES + 1],
            bl_count: [0u16; MAX_BITS + 1],
            heap: vec![0usize; HEAP_SIZE],
            heap_len: 0,
            heap_max: HEAP_SIZE,
            depth: vec![0u8; HEAP_SIZE],
            length_code: [0u8; MAX_MATCH - MIN_MATCH + 1],
            dist_code: [0u8; 512],
            base_length: [0u16; LENGTH_CODES],
            base_dist: [0u16; D_CODES],
            l_buf: vec![0u8; LIT_BUFSIZE],
            d_buf: vec![0u16; DIST_BUFSIZE],
            flag_buf: vec![0u8; LIT_BUFSIZE / 8],
            last_lit: 0,
            last_dist: 0,
            last_flags: 0,
            flags: 0,
            flag_bit: 1,
            opt_len: 0,
            static_len: 0,
            compressed_len: 0,
            l_max_code: 0,
            d_max_code: 0,
            bl_max_code: 0,
            total_in: 0,
            total_out: 0,
            crc: 0,
        };
        s.ct_init();
        s
    }

    fn ct_init(&mut self) {
        let mut length = 0usize;
        for code in 0..LENGTH_CODES - 1 {
            self.base_length[code] = length as u16;
            let count = 1usize << EXTRA_LBITS[code];
            for _ in 0..count {
                self.length_code[length] = code as u8;
                length += 1;
            }
        }
        self.length_code[length - 1] = (LENGTH_CODES - 1) as u8;

        let mut dist = 0usize;
        for code in 0..16usize {
            self.base_dist[code] = dist as u16;
            let count = 1usize << EXTRA_DBITS[code];
            for _ in 0..count {
                self.dist_code[dist] = code as u8;
                dist += 1;
            }
        }
        dist >>= 7;
        for code in 16..D_CODES {
            self.base_dist[code] = (dist << 7) as u16;
            let count = 1usize << (EXTRA_DBITS[code] - 7);
            for _ in 0..count {
                self.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
        }

        self.bl_count.fill(0);
        let mut n = 0usize;
        while n <= 143 {
            self.static_ltree[n].dad_or_len = 8;
            self.bl_count[8] += 1;
            n += 1;
        }
        while n <= 255 {
            self.static_ltree[n].dad_or_len = 9;
            self.bl_count[9] += 1;
            n += 1;
        }
        while n <= 279 {
            self.static_ltree[n].dad_or_len = 7;
            self.bl_count[7] += 1;
            n += 1;
        }
        while n <= 287 {
            self.static_ltree[n].dad_or_len = 8;
            self.bl_count[8] += 1;
            n += 1;
        }
        Self::gen_codes(&mut self.static_ltree, &self.bl_count, L_CODES + 1);
        for c in 0..D_CODES {
            self.static_dtree[c].dad_or_len = 5;
            self.static_dtree[c].freq_or_code = bi_reverse(c as u32, 5);
        }
        self.init_block();
    }

    fn init_block(&mut self) {
        for n in 0..L_CODES {
            self.dyn_ltree[n].freq_or_code = 0;
        }
        for n in 0..D_CODES {
            self.dyn_dtree[n].freq_or_code = 0;
        }
        for n in 0..BL_CODES {
            self.bl_tree[n].freq_or_code = 0;
        }
        self.dyn_ltree[END_BLOCK].freq_or_code = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.last_lit = 0;
        self.last_dist = 0;
        self.last_flags = 0;
        self.flags = 0;
        self.flag_bit = 1;
    }

    #[inline]
    fn send_bits(&mut self, value: u32, length: usize) {
        let buf_size = 16usize;
        if self.bi_valid > buf_size - length {
            self.bi_buf |= ((value << self.bi_valid) & 0xFFFF) as u16;
            self.out.extend_from_slice(&self.bi_buf.to_le_bytes());
            self.bi_buf = ((value & 0xFFFF) >> (buf_size - self.bi_valid)) as u16;
            self.bi_valid = self.bi_valid + length - buf_size;
        } else {
            self.bi_buf |= ((value << self.bi_valid) & 0xFFFF) as u16;
            self.bi_valid += length;
        }
    }

    fn bi_windup(&mut self) {
        if self.bi_valid > 8 {
            self.out.extend_from_slice(&self.bi_buf.to_le_bytes());
        } else if self.bi_valid > 0 {
            self.out.push((self.bi_buf & 0xFF) as u8);
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }

    fn copy_block(&mut self, start_idx: usize, len: usize, header: bool) {
        self.bi_windup();
        if header {
            self.out.extend_from_slice(&(len as u16).to_le_bytes());
            self.out.extend_from_slice(&(!(len as u16)).to_le_bytes());
        }
        self.out.extend_from_slice(&self.window[start_idx..start_idx + len]);
    }

    fn gen_codes(tree: &mut [CtNode], bl_count: &[u16; MAX_BITS + 1], max_code: usize) {
        let mut next_code = [0u16; MAX_BITS + 1];
        let mut code = 0u16;
        for bits in 1..=MAX_BITS {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = code;
        }
        for n in 0..=max_code {
            let len = tree[n].dad_or_len as usize;
            if len == 0 {
                continue;
            }
            tree[n].freq_or_code = bi_reverse(next_code[len] as u32, len);
            next_code[len] += 1;
        }
    }

    #[inline]
    fn smaller(tree: &[CtNode], depth: &[u8], n: usize, m: usize) -> bool {
        tree[n].freq_or_code < tree[m].freq_or_code
            || (tree[n].freq_or_code == tree[m].freq_or_code && depth[n] <= depth[m])
    }

    fn pqdownheap(&mut self, which: u8, mut k: usize) {
        let tree = match which {
            0 => &self.dyn_ltree,
            1 => &self.dyn_dtree,
            _ => &self.bl_tree,
        };
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && Self::smaller(tree, &self.depth, self.heap[j + 1], self.heap[j]) {
                j += 1;
            }
            if Self::smaller(tree, &self.depth, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn pqremove(&mut self, which: u8) -> usize {
        let top = self.heap[SMALLEST];
        self.heap[SMALLEST] = self.heap[self.heap_len];
        self.heap_len -= 1;
        self.pqdownheap(which, SMALLEST);
        top
    }

    fn gen_bitlen(&mut self, which: u8, max_code: usize) {
        let (extra, extra_base, max_length, has_stree): (&[u8], usize, usize, bool) = match which {
            0 => (&EXTRA_LBITS, LITERALS + 1, MAX_BITS, true),
            1 => (&EXTRA_DBITS, 0, MAX_BITS, true),
            _ => (&EXTRA_BLBITS, 0, MAX_BL_BITS, false),
        };
        self.bl_count.fill(0);
        let mut overflow = 0i32;

        let root = self.heap[self.heap_max];
        {
            let tree = match which {
                0 => &mut self.dyn_ltree,
                1 => &mut self.dyn_dtree,
                _ => &mut self.bl_tree,
            };
            tree[root].dad_or_len = 0;
        }

        for h in (self.heap_max + 1)..HEAP_SIZE {
            let n = self.heap[h];
            let bits = {
                let tree = match which {
                    0 => &mut self.dyn_ltree,
                    1 => &mut self.dyn_dtree,
                    _ => &mut self.bl_tree,
                };
                let mut b = tree[tree[n].dad_or_len as usize].dad_or_len as usize + 1;
                if b > max_length {
                    b = max_length;
                    overflow += 1;
                }
                tree[n].dad_or_len = b as u16;
                b
            };
            if n > max_code {
                continue;
            }
            self.bl_count[bits] += 1;
            let xbits = if n >= extra_base {
                extra[n - extra_base] as u32
            } else {
                0
            };
            let f = match which {
                0 => self.dyn_ltree[n].freq_or_code as u32,
                1 => self.dyn_dtree[n].freq_or_code as u32,
                _ => self.bl_tree[n].freq_or_code as u32,
            };
            self.opt_len = self
                .opt_len
                .wrapping_add(f.wrapping_mul(bits as u32 + xbits));
            if has_stree {
                let slen = if which == 0 {
                    self.static_ltree[n].dad_or_len as u32
                } else {
                    self.static_dtree[n].dad_or_len as u32
                };
                self.static_len = self
                    .static_len
                    .wrapping_add(f.wrapping_mul(slen + xbits));
            }
        }
        if overflow == 0 {
            return;
        }
        loop {
            let mut bits = max_length - 1;
            while self.bl_count[bits] == 0 {
                bits -= 1;
            }
            self.bl_count[bits] -= 1;
            self.bl_count[bits + 1] += 2;
            self.bl_count[max_length] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }

        let mut h = HEAP_SIZE;
        for bits in (1..=max_length).rev() {
            let mut n = self.bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > max_code {
                    continue;
                }
                let (cur_len, freq) = match which {
                    0 => (
                        self.dyn_ltree[m].dad_or_len as usize,
                        self.dyn_ltree[m].freq_or_code as i64,
                    ),
                    1 => (
                        self.dyn_dtree[m].dad_or_len as usize,
                        self.dyn_dtree[m].freq_or_code as i64,
                    ),
                    _ => (
                        self.bl_tree[m].dad_or_len as usize,
                        self.bl_tree[m].freq_or_code as i64,
                    ),
                };
                if cur_len != bits {
                    let delta = (bits as i64 - cur_len as i64) * freq;
                    self.opt_len = (self.opt_len as i64 + delta) as u32;
                    match which {
                        0 => self.dyn_ltree[m].dad_or_len = bits as u16,
                        1 => self.dyn_dtree[m].dad_or_len = bits as u16,
                        _ => self.bl_tree[m].dad_or_len = bits as u16,
                    }
                }
                n -= 1;
            }
        }
    }

    fn build_tree(&mut self, which: u8) {
        let (elems, has_stree) = match which {
            0 => (L_CODES, true),
            1 => (D_CODES, true),
            _ => (BL_CODES, false),
        };
        let mut max_code: isize = -1;
        let mut node = elems;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE;

        for n in 0..elems {
            let freq = match which {
                0 => self.dyn_ltree[n].freq_or_code,
                1 => self.dyn_dtree[n].freq_or_code,
                _ => self.bl_tree[n].freq_or_code,
            };
            if freq != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                max_code = n as isize;
                self.depth[n] = 0;
            } else {
                match which {
                    0 => self.dyn_ltree[n].dad_or_len = 0,
                    1 => self.dyn_dtree[n].dad_or_len = 0,
                    _ => self.bl_tree[n].dad_or_len = 0,
                }
            }
        }

        while self.heap_len < 2 {
            let new = if max_code < 2 {
                max_code += 1;
                max_code as usize
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = new;
            match which {
                0 => self.dyn_ltree[new].freq_or_code = 1,
                1 => self.dyn_dtree[new].freq_or_code = 1,
                _ => self.bl_tree[new].freq_or_code = 1,
            }
            self.depth[new] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            if has_stree {
                let slen = if which == 0 {
                    self.static_ltree[new].dad_or_len as u32
                } else {
                    self.static_dtree[new].dad_or_len as u32
                };
                self.static_len = self.static_len.wrapping_sub(slen);
            }
        }
        let max_c = max_code as usize;
        match which {
            0 => self.l_max_code = max_c,
            1 => self.d_max_code = max_c,
            _ => self.bl_max_code = max_c,
        }

        for n in (1..=self.heap_len / 2).rev() {
            self.pqdownheap(which, n);
        }

        loop {
            let n = self.pqremove(which);
            let m = self.heap[SMALLEST];
            self.heap_max -= 1;
            self.heap[self.heap_max] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max] = m;

            match which {
                0 => {
                    self.dyn_ltree[node].freq_or_code =
                        self.dyn_ltree[n].freq_or_code + self.dyn_ltree[m].freq_or_code;
                    self.dyn_ltree[n].dad_or_len = node as u16;
                    self.dyn_ltree[m].dad_or_len = node as u16;
                }
                1 => {
                    self.dyn_dtree[node].freq_or_code =
                        self.dyn_dtree[n].freq_or_code + self.dyn_dtree[m].freq_or_code;
                    self.dyn_dtree[n].dad_or_len = node as u16;
                    self.dyn_dtree[m].dad_or_len = node as u16;
                }
                _ => {
                    self.bl_tree[node].freq_or_code =
                        self.bl_tree[n].freq_or_code + self.bl_tree[m].freq_or_code;
                    self.bl_tree[n].dad_or_len = node as u16;
                    self.bl_tree[m].dad_or_len = node as u16;
                }
            }
            self.depth[node] = self.depth[n].max(self.depth[m]) + 1;
            self.heap[SMALLEST] = node;
            node += 1;
            self.pqdownheap(which, SMALLEST);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[SMALLEST];

        self.gen_bitlen(which, max_c);
        match which {
            0 => Self::gen_codes(&mut self.dyn_ltree, &self.bl_count, max_c),
            1 => Self::gen_codes(&mut self.dyn_dtree, &self.bl_count, max_c),
            _ => Self::gen_codes(&mut self.bl_tree, &self.bl_count, max_c),
        }
    }

    fn scan_tree(&mut self, which: u8, max_code: usize) {
        let mut prevlen: isize = -1;
        let mut nextlen = if which == 0 {
            self.dyn_ltree[0].dad_or_len
        } else {
            self.dyn_dtree[0].dad_or_len
        };
        let mut count = 0usize;
        let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
        if which == 0 {
            self.dyn_ltree[max_code + 1].dad_or_len = 0xFFFF;
        } else {
            self.dyn_dtree[max_code + 1].dad_or_len = 0xFFFF;
        }

        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = if which == 0 {
                self.dyn_ltree[n + 1].dad_or_len
            } else {
                self.dyn_dtree[n + 1].dad_or_len
            };
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                self.bl_tree[curlen as usize].freq_or_code += count as u16;
            } else if curlen != 0 {
                if curlen as isize != prevlen {
                    self.bl_tree[curlen as usize].freq_or_code += 1;
                }
                self.bl_tree[REP_3_6].freq_or_code += 1;
            } else if count <= 10 {
                self.bl_tree[REPZ_3_10].freq_or_code += 1;
            } else {
                self.bl_tree[REPZ_11_138].freq_or_code += 1;
            }
            count = 0;
            prevlen = curlen as isize;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn send_tree(&mut self, which: u8, max_code: usize) {
        let mut prevlen: isize = -1;
        let mut nextlen = if which == 0 {
            self.dyn_ltree[0].dad_or_len
        } else {
            self.dyn_dtree[0].dad_or_len
        };
        let mut count = 0usize;
        let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };

        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = if which == 0 {
                self.dyn_ltree[n + 1].dad_or_len
            } else {
                self.dyn_dtree[n + 1].dad_or_len
            };
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                let code = self.bl_tree[curlen as usize].freq_or_code as u32;
                let len = self.bl_tree[curlen as usize].dad_or_len as usize;
                while count != 0 {
                    self.send_bits(code, len);
                    count -= 1;
                }
            } else if curlen != 0 {
                if curlen as isize != prevlen {
                    let code = self.bl_tree[curlen as usize].freq_or_code as u32;
                    let len = self.bl_tree[curlen as usize].dad_or_len as usize;
                    self.send_bits(code, len);
                    count -= 1;
                }
                let rc = self.bl_tree[REP_3_6].freq_or_code as u32;
                let rl = self.bl_tree[REP_3_6].dad_or_len as usize;
                self.send_bits(rc, rl);
                self.send_bits((count - 3) as u32, 2);
            } else if count <= 10 {
                let rc = self.bl_tree[REPZ_3_10].freq_or_code as u32;
                let rl = self.bl_tree[REPZ_3_10].dad_or_len as usize;
                self.send_bits(rc, rl);
                self.send_bits((count - 3) as u32, 3);
            } else {
                let rc = self.bl_tree[REPZ_11_138].freq_or_code as u32;
                let rl = self.bl_tree[REPZ_11_138].dad_or_len as usize;
                self.send_bits(rc, rl);
                self.send_bits((count - 11) as u32, 7);
            }
            count = 0;
            prevlen = curlen as isize;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn build_bl_tree(&mut self) -> usize {
        self.scan_tree(0, self.l_max_code);
        self.scan_tree(1, self.d_max_code);
        self.build_tree(2);
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 {
            if self.bl_tree[BL_ORDER[max_blindex]].dad_or_len != 0 {
                break;
            }
            max_blindex -= 1;
        }
        self.opt_len = self
            .opt_len
            .wrapping_add(3 * (max_blindex as u32 + 1) + 5 + 5 + 4);
        max_blindex
    }

    fn send_all_trees(&mut self, lcodes: usize, dcodes: usize, blcodes: usize) {
        self.send_bits((lcodes - 257) as u32, 5);
        self.send_bits((dcodes - 1) as u32, 5);
        self.send_bits((blcodes - 4) as u32, 4);
        for rank in 0..blcodes {
            let bl = self.bl_tree[BL_ORDER[rank]].dad_or_len as u32;
            self.send_bits(bl, 3);
        }
        self.send_tree(0, lcodes - 1);
        self.send_tree(1, dcodes - 1);
    }

    fn compress_block(&mut self, use_static: bool) {
        let mut lx = 0usize;
        let mut dx = 0usize;
        let mut fx = 0usize;
        let mut flag = 0u8;

        if self.last_lit != 0 {
            loop {
                if (lx & 7) == 0 {
                    flag = self.flag_buf[fx];
                    fx += 1;
                }
                let lc = self.l_buf[lx] as usize;
                lx += 1;
                if (flag & 1) == 0 {
                    let (code, len) = if use_static {
                        (self.static_ltree[lc].freq_or_code, self.static_ltree[lc].dad_or_len)
                    } else {
                        (self.dyn_ltree[lc].freq_or_code, self.dyn_ltree[lc].dad_or_len)
                    };
                    self.send_bits(code as u32, len as usize);
                } else {
                    let lcode = self.length_code[lc] as usize;
                    let (sym_code, sym_len) = if use_static {
                        (
                            self.static_ltree[lcode + LITERALS + 1].freq_or_code,
                            self.static_ltree[lcode + LITERALS + 1].dad_or_len,
                        )
                    } else {
                        (
                            self.dyn_ltree[lcode + LITERALS + 1].freq_or_code,
                            self.dyn_ltree[lcode + LITERALS + 1].dad_or_len,
                        )
                    };
                    self.send_bits(sym_code as u32, sym_len as usize);
                    let extra_l = EXTRA_LBITS[lcode] as usize;
                    if extra_l != 0 {
                        self.send_bits((lc - self.base_length[lcode] as usize) as u32, extra_l);
                    }
                    let dist = self.d_buf[dx] as usize;
                    dx += 1;
                    let dcode = if dist < 256 {
                        self.dist_code[dist] as usize
                    } else {
                        self.dist_code[256 + (dist >> 7)] as usize
                    };
                    let (d_c, d_l) = if use_static {
                        (self.static_dtree[dcode].freq_or_code, self.static_dtree[dcode].dad_or_len)
                    } else {
                        (self.dyn_dtree[dcode].freq_or_code, self.dyn_dtree[dcode].dad_or_len)
                    };
                    self.send_bits(d_c as u32, d_l as usize);
                    let extra_d = EXTRA_DBITS[dcode] as usize;
                    if extra_d != 0 {
                        self.send_bits((dist - self.base_dist[dcode] as usize) as u32, extra_d);
                    }
                }
                flag >>= 1;
                if lx >= self.last_lit {
                    break;
                }
            }
        }
        let (eob_c, eob_l) = if use_static {
            (self.static_ltree[END_BLOCK].freq_or_code, self.static_ltree[END_BLOCK].dad_or_len)
        } else {
            (self.dyn_ltree[END_BLOCK].freq_or_code, self.dyn_ltree[END_BLOCK].dad_or_len)
        };
        self.send_bits(eob_c as u32, eob_l as usize);
    }

    #[inline]
    fn ct_tally(&mut self, mut dist: usize, lc: usize) -> bool {
        self.l_buf[self.last_lit] = lc as u8;
        self.last_lit += 1;
        if dist == 0 {
            self.dyn_ltree[lc].freq_or_code += 1;
        } else {
            dist -= 1;
            self.dyn_ltree[self.length_code[lc] as usize + LITERALS + 1].freq_or_code += 1;
            let dc = if dist < 256 {
                self.dist_code[dist] as usize
            } else {
                self.dist_code[256 + (dist >> 7)] as usize
            };
            self.dyn_dtree[dc].freq_or_code += 1;
            self.d_buf[self.last_dist] = dist as u16;
            self.last_dist += 1;
            self.flags |= self.flag_bit;
        }
        self.flag_bit = self.flag_bit.wrapping_shl(1);
        if (self.last_lit & 7) == 0 {
            self.flag_buf[self.last_flags] = self.flags;
            self.last_flags += 1;
            self.flags = 0;
            self.flag_bit = 1;
        }
        if self.level > 2 && (self.last_lit & 0xFFF) == 0 {
            let mut out_length = (self.last_lit as u64) * 8;
            let in_length = (self.strstart as isize - self.block_start) as u64;
            for dcode in 0..D_CODES {
                out_length +=
                    self.dyn_dtree[dcode].freq_or_code as u64 * (5 + EXTRA_DBITS[dcode] as u64);
            }
            out_length >>= 3;
            if self.last_dist < self.last_lit / 2 && out_length < in_length / 2 {
                return true;
            }
        }
        self.last_lit == LIT_BUFSIZE - 1 || self.last_dist == DIST_BUFSIZE
    }

    fn drain_out(
        &mut self,
        write_chunk: &mut dyn FnMut(&[u8]) -> Result<(), i32>,
        force_flush: bool,
    ) -> Result<(), i32> {
        if force_flush || self.out.len() >= 32768 {
            if !self.out.is_empty() {
                write_chunk(&self.out)?;
                self.total_out += self.out.len() as u64;
                self.out.clear();
            }
        }
        Ok(())
    }

    fn flush_block(
        &mut self,
        pad: bool,
        eof: bool,
        write_chunk: &mut dyn FnMut(&[u8]) -> Result<(), i32>,
    ) -> Result<(), i32> {
        self.flag_buf[self.last_flags] = self.flags;
        self.build_tree(0);
        self.build_tree(1);
        let max_blindex = self.build_bl_tree();

        let mut opt_lenb = self.opt_len.wrapping_add(10) >> 3;
        let static_lenb = self.static_len.wrapping_add(10) >> 3;
        if static_lenb <= opt_lenb {
            opt_lenb = static_lenb;
        }

        let stored_len = (self.strstart as isize - self.block_start) as u32;
        let buf_start = if self.block_start >= 0 {
            Some(self.block_start as usize)
        } else {
            None
        };
        let eof_bit = if eof { 1u32 } else { 0u32 };

        // seekable() is always 0 in gzip, so skip stored-file shortcut and check stored block:
        if stored_len + 4 <= opt_lenb && buf_start.is_some() {
            let start = buf_start.unwrap();
            self.send_bits((STORED_BLOCK << 1) + eof_bit, 3);
            self.compressed_len = (self.compressed_len + 3 + 7) & !7;
            self.compressed_len += ((stored_len as u64) + 4) << 3;
            self.copy_block(start, stored_len as usize, true);
        } else if static_lenb == opt_lenb {
            self.send_bits((STATIC_TREES << 1) + eof_bit, 3);
            self.compress_block(true);
            self.compressed_len += 3 + self.static_len as u64;
        } else {
            self.send_bits((DYN_TREES << 1) + eof_bit, 3);
            self.send_all_trees(self.l_max_code + 1, self.d_max_code + 1, max_blindex + 1);
            self.compress_block(false);
            self.compressed_len += 3 + self.opt_len as u64;
        }
        self.init_block();

        if eof {
            self.bi_windup();
            self.compressed_len += 7;
        } else if pad && (self.compressed_len % 8) != 0 {
            self.send_bits((STORED_BLOCK << 1) + eof_bit, 3);
            self.compressed_len = (self.compressed_len + 3 + 7) & !7;
            self.copy_block(0, 0, true);
        }
        self.drain_out(write_chunk, eof)
    }

    #[inline]
    fn update_hash(&mut self, c: u8) {
        self.ins_h = ((self.ins_h << H_SHIFT) ^ (c as usize)) & HASH_MASK;
    }

    #[inline]
    fn insert_string(&mut self, s: usize) -> usize {
        self.idle_slides = 0;
        self.update_hash(self.window[s + MIN_MATCH - 1]);
        let match_head = self.head[self.ins_h];
        self.prev[s & WMASK] = match_head;
        self.head[self.ins_h] = s as u16;
        match_head as usize
    }

    fn read_into_window(
        &mut self,
        dst_start: usize,
        max_bytes: usize,
        read_chunk: &mut dyn FnMut(&mut [u8]) -> Result<usize, i32>,
    ) -> Result<usize, i32> {
        let mut got = 0usize;
        while got < max_bytes {
            let n = read_chunk(&mut self.window[dst_start + got..dst_start + max_bytes])?;
            if n == 0 {
                break;
            }
            self.crc = crc32_fast_update(self.crc, &self.window[dst_start + got..dst_start + got + n]);
            self.total_in += n as u64;
            got += n;
        }
        Ok(got)
    }

    fn fill_window(
        &mut self,
        read_chunk: &mut dyn FnMut(&mut [u8]) -> Result<usize, i32>,
    ) -> Result<(), i32> {
        let mut more = WINDOW_SIZE - self.lookahead - self.strstart;
        if self.strstart >= WSIZE + MAX_DIST {
            self.window.copy_within(WSIZE..WINDOW_SIZE, 0);
            self.match_start = self.match_start.wrapping_sub(WSIZE);
            self.strstart -= WSIZE;
            if self.rsync_chunk_end != usize::MAX {
                self.rsync_chunk_end = self.rsync_chunk_end.wrapping_sub(WSIZE);
            }
            self.block_start -= WSIZE as isize;

            if self.idle_slides < 2 {
                let ws = WSIZE as u16;
                for c in self.head.chunks_exact_mut(4) {
                    c[0] = c[0].saturating_sub(ws);
                    c[1] = c[1].saturating_sub(ws);
                    c[2] = c[2].saturating_sub(ws);
                    c[3] = c[3].saturating_sub(ws);
                }
                for c in self.prev.chunks_exact_mut(4) {
                    c[0] = c[0].saturating_sub(ws);
                    c[1] = c[1].saturating_sub(ws);
                    c[2] = c[2].saturating_sub(ws);
                    c[3] = c[3].saturating_sub(ws);
                }
                self.idle_slides += 1;
            }
            more += WSIZE;
        }
        if !self.eofile && more > 0 {
            let dst_start = self.strstart + self.lookahead;
            let take = self.read_into_window(dst_start, more, read_chunk)?;
            if take == 0 {
                self.eofile = true;
                let end = (self.strstart + self.lookahead + MIN_MATCH - 1).min(WINDOW_SIZE);
                for b in &mut self.window[self.strstart + self.lookahead..end] {
                    *b = 0;
                }
            } else {
                self.lookahead += take;
            }
        }
        Ok(())
    }

    fn rsync_roll(&mut self, mut start: usize, mut num: usize) {
        if start < RSYNC_WIN {
            for i in start..RSYNC_WIN {
                if i == start + num {
                    return;
                }
                self.rsync_sum = self.rsync_sum.wrapping_add(self.window[i] as u32);
            }
            num -= RSYNC_WIN - start;
            start = RSYNC_WIN;
        }
        for i in start..start + num {
            self.rsync_sum = self.rsync_sum.wrapping_add(self.window[i] as u32);
            self.rsync_sum = self.rsync_sum.wrapping_sub(self.window[i - RSYNC_WIN] as u32);
            if self.rsync_chunk_end == usize::MAX && (self.rsync_sum % RSYNC_WIN as u32) == 0 {
                self.rsync_chunk_end = i;
            }
        }
    }

    #[inline]
    fn longest_match(&mut self, mut cur_match: usize) -> usize {
        let mut chain_length = self.max_chain_length;
        let scan_base = self.strstart;
        let mut best_len = self.prev_length;
        let limit = if self.strstart > MAX_DIST {
            self.strstart - MAX_DIST
        } else {
            0
        };
        let mut scan_end1 = self.window[scan_base + best_len - 1];
        let mut scan_end = self.window[scan_base + best_len];

        if self.prev_length >= self.good_match {
            chain_length >>= 2;
        }

        loop {
            if self.window[cur_match + best_len] == scan_end
                && self.window[cur_match + best_len - 1] == scan_end1
                && self.window[cur_match] == self.window[scan_base]
                && self.window[cur_match + 1] == self.window[scan_base + 1]
            {
                let mut len = 2usize;
                while len + 8 <= MAX_MATCH {
                    let s_slice: [u8; 8] = self.window[scan_base + len..scan_base + len + 8]
                        .try_into()
                        .unwrap();
                    let m_slice: [u8; 8] = self.window[cur_match + len..cur_match + len + 8]
                        .try_into()
                        .unwrap();
                    let a = u64::from_ne_bytes(s_slice);
                    let b = u64::from_ne_bytes(m_slice);
                    let diff = a ^ b;
                    if diff != 0 {
                        let extra = if cfg!(target_endian = "little") {
                            diff.trailing_zeros() as usize >> 3
                        } else {
                            diff.leading_zeros() as usize >> 3
                        };
                        len += extra;
                        break;
                    }
                    len += 8;
                }
                if len + 8 > MAX_MATCH {
                    while len < MAX_MATCH
                        && self.window[scan_base + len] == self.window[cur_match + len]
                    {
                        len += 1;
                    }
                }
                if len > best_len {
                    self.match_start = cur_match;
                    best_len = len;
                    if len >= self.nice_match {
                        break;
                    }
                    scan_end1 = self.window[scan_base + best_len - 1];
                    scan_end = self.window[scan_base + best_len];
                }
            }
            cur_match = self.prev[cur_match & WMASK] as usize;
            chain_length -= 1;
            if cur_match <= limit || chain_length == 0 {
                break;
            }
        }
        best_len
    }

    #[inline]
    fn match_rle_258(&self, s: usize, b: u8) -> bool {
        let pat = u64::from_ne_bytes([b; 8]);
        for c in self.window[s..s + 256].chunks_exact(8) {
            if u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) != pat {
                return false;
            }
        }
        self.window[s + 256] == b && self.window[s + 257] == b
    }

    fn deflate_fast(
        &mut self,
        read_chunk: &mut dyn FnMut(&mut [u8]) -> Result<usize, i32>,
        write_chunk: &mut dyn FnMut(&[u8]) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let mut match_length = 0usize;
        self.prev_length = MIN_MATCH - 1;
        while self.lookahead != 0 {
            if !self.rsync
                && self.strstart > 0
                && self.lookahead >= MAX_MATCH + 2
                && self.strstart <= WINDOW_SIZE - MIN_LOOKAHEAD
            {
                let rle_b = self.window[self.strstart - 1];
                if self.match_rle_258(self.strstart, rle_b) {
                    loop {
                        let flush = self.ct_tally(1, MAX_MATCH - MIN_MATCH);
                        self.lookahead -= MAX_MATCH;
                        self.strstart += MAX_MATCH;
                        if flush {
                            self.flush_block(false, false, write_chunk)?;
                            self.block_start = self.strstart as isize;
                        }
                        while self.lookahead < MIN_LOOKAHEAD && !self.eofile {
                            self.fill_window(read_chunk)?;
                        }
                        if !(self.lookahead >= MAX_MATCH + 2
                            && self.strstart <= WINDOW_SIZE - MIN_LOOKAHEAD
                            && self.match_rle_258(self.strstart, rle_b))
                        {
                            break;
                        }
                    }
                    self.ins_h = self.window[self.strstart] as usize;
                    let b1 = self.window[self.strstart + 1];
                    self.update_hash(b1);
                    match_length = 0;
                    if self.lookahead == 0 {
                        break;
                    }
                }
            }
            let hash_head = self.insert_string(self.strstart);
            if hash_head != NIL as usize
                && self.strstart - hash_head <= MAX_DIST
                && self.strstart <= WINDOW_SIZE - MIN_LOOKAHEAD
            {
                match_length = self.longest_match(hash_head);
                if match_length > self.lookahead {
                    match_length = self.lookahead;
                }
            }
            let mut flush = 0u8;
            if match_length >= MIN_MATCH {
                if self.ct_tally(self.strstart - self.match_start, match_length - MIN_MATCH) {
                    flush = 1;
                }
                self.lookahead -= match_length;
                if self.rsync {
                    self.rsync_roll(self.strstart, match_length);
                }
                if match_length <= self.max_lazy_match {
                    match_length -= 1;
                    while match_length != 0 {
                        self.strstart += 1;
                        self.insert_string(self.strstart);
                        match_length -= 1;
                    }
                    self.strstart += 1;
                } else {
                    self.strstart += match_length;
                    match_length = 0;
                    self.ins_h = self.window[self.strstart] as usize;
                    let b1 = self.window[self.strstart + 1];
                    self.update_hash(b1);
                }
            } else {
                if self.ct_tally(0, self.window[self.strstart] as usize) {
                    flush = 1;
                }
                if self.rsync {
                    self.rsync_roll(self.strstart, 1);
                }
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if self.rsync && self.strstart > self.rsync_chunk_end {
                self.rsync_chunk_end = usize::MAX;
                flush = 2;
            }
            if flush != 0 {
                self.flush_block(flush > 1, false, write_chunk)?;
                self.block_start = self.strstart as isize;
            }
            while self.lookahead < MIN_LOOKAHEAD && !self.eofile {
                self.fill_window(read_chunk)?;
            }
        }
        self.flush_block(false, true, write_chunk)
    }

    fn deflate_rw(
        &mut self,
        read_chunk: &mut dyn FnMut(&mut [u8]) -> Result<usize, i32>,
        write_chunk: &mut dyn FnMut(&[u8]) -> Result<(), i32>,
    ) -> Result<(), i32> {
        self.head.fill(NIL);
        self.rsync_chunk_end = usize::MAX;
        self.rsync_sum = 0;
        let (good, lazy, nice, chain) = CONFIG_TABLE[self.level];
        self.good_match = good;
        self.max_lazy_match = lazy;
        self.nice_match = nice;
        self.max_chain_length = chain;
        self.strstart = 0;
        self.block_start = 0;

        let init_take = self.read_into_window(0, WSIZE, read_chunk)?;
        self.lookahead = init_take;
        if self.lookahead == 0 {
            self.eofile = true;
            return self.flush_block(false, true, write_chunk);
        }
        self.eofile = false;
        while self.lookahead < MIN_LOOKAHEAD && !self.eofile {
            self.fill_window(read_chunk)?;
        }
        self.ins_h = 0;
        for j in 0..(MIN_MATCH - 1) {
            let c = self.window[j];
            self.update_hash(c);
        }

        if self.level <= 3 {
            return self.deflate_fast(read_chunk, write_chunk);
        }

        let mut match_available = false;
        let mut match_length = MIN_MATCH - 1;
        while self.lookahead != 0 {
            let hash_head = self.insert_string(self.strstart);
            self.prev_length = match_length;
            let prev_match = self.match_start;
            match_length = MIN_MATCH - 1;

            if hash_head != NIL as usize
                && self.prev_length < self.max_lazy_match
                && self.strstart - hash_head <= MAX_DIST
                && self.strstart <= WINDOW_SIZE - MIN_LOOKAHEAD
            {
                match_length = self.longest_match(hash_head);
                if match_length > self.lookahead {
                    match_length = self.lookahead;
                }
                if match_length == MIN_MATCH && self.strstart - self.match_start > TOO_FAR {
                    match_length -= 1;
                }
            }

            if self.prev_length >= MIN_MATCH && match_length <= self.prev_length {
                let mut flush = if self.ct_tally(
                    self.strstart - 1 - prev_match,
                    self.prev_length - MIN_MATCH,
                ) {
                    1u8
                } else {
                    0u8
                };
                self.lookahead -= self.prev_length - 1;
                let mut skip = self.prev_length - 2;
                if self.rsync {
                    self.rsync_roll(self.strstart, skip + 1);
                }
                while skip != 0 {
                    self.strstart += 1;
                    self.insert_string(self.strstart);
                    skip -= 1;
                }
                match_available = false;
                match_length = MIN_MATCH - 1;
                self.strstart += 1;

                if self.rsync && self.strstart > self.rsync_chunk_end {
                    self.rsync_chunk_end = usize::MAX;
                    flush = 2;
                }
                if flush != 0 {
                    self.flush_block(flush > 1, false, write_chunk)?;
                    self.block_start = self.strstart as isize;
                }
            } else if match_available {
                let mut flush = if self.ct_tally(0, self.window[self.strstart - 1] as usize) {
                    1u8
                } else {
                    0u8
                };
                if self.rsync && self.strstart > self.rsync_chunk_end {
                    self.rsync_chunk_end = usize::MAX;
                    flush = 2;
                }
                if flush != 0 {
                    self.flush_block(flush > 1, false, write_chunk)?;
                    self.block_start = self.strstart as isize;
                }
                if self.rsync {
                    self.rsync_roll(self.strstart, 1);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                if self.rsync && self.strstart > self.rsync_chunk_end {
                    self.rsync_chunk_end = usize::MAX;
                    self.flush_block(true, false, write_chunk)?;
                    self.block_start = self.strstart as isize;
                }
                match_available = true;
                if self.rsync {
                    self.rsync_roll(self.strstart, 1);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            }

            while self.lookahead < MIN_LOOKAHEAD && !self.eofile {
                self.fill_window(read_chunk)?;
            }
        }
        if match_available {
            self.ct_tally(0, self.window[self.strstart - 1] as usize);
        }
        self.flush_block(false, true, write_chunk)
    }
}

fn gzip_compress_rw(
    level: u8,
    mtime: u32,
    orig_name: Option<&[u8]>,
    rsyncable: bool,
    read_chunk: &mut dyn FnMut(&mut [u8]) -> Result<usize, i32>,
    write_chunk: &mut dyn FnMut(&[u8]) -> Result<(), i32>,
) -> Result<(u64, u64, usize), (bool, i32)> {
    let lvl = (level as usize).clamp(1, 9);
    let mut def = GzipDeflater::new(lvl, rsyncable);
    def.out.push(0x1F);
    def.out.push(0x8B);
    def.out.push(DEFLATED as u8);
    let flags = if orig_name.is_some() { ORIG_NAME } else { 0 };
    def.out.push(flags);
    def.out.extend_from_slice(&mtime.to_le_bytes());
    let xfl = if lvl == 1 {
        4u8
    } else if lvl == 9 {
        2u8
    } else {
        0u8
    };
    def.out.push(xfl);
    def.out.push(0x03); // Unix OS_CODE
    if let Some(name) = orig_name {
        let base = short_program_name(name);
        def.out.extend_from_slice(base);
        def.out.push(0);
    }
    let hdr_bytes = def.out.len() + 8;
    let mut write_failed = false;
    let mut wrapped_write = |chunk: &[u8]| -> Result<(), i32> {
        if let Err(e) = write_chunk(chunk) {
            write_failed = true;
            return Err(e);
        }
        Ok(())
    };
    if let Err(e) = def.deflate_rw(read_chunk, &mut wrapped_write) {
        return Err((write_failed, e));
    }
    let mut trailer = [0u8; 8];
    trailer[..4].copy_from_slice(&def.crc.to_le_bytes());
    trailer[4..8].copy_from_slice(&(def.total_in as u32).to_le_bytes());
    if let Err(e) = write_chunk(&trailer) {
        return Err((true, e));
    }
    def.total_out += 8;
    Ok((def.total_in, def.total_out, hdr_bytes))
}

pub fn gzip_compress_stream(
    input: &[u8],
    level: u8,
    mtime: u32,
    orig_name: Option<&[u8]>,
    rsyncable: bool,
) -> Vec<u8> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut reader = |dst: &mut [u8]| -> Result<usize, i32> {
        let avail = input.len() - pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&input[pos..pos + n]);
        pos += n;
        Ok(n)
    };
    let mut writer = |chunk: &[u8]| -> Result<(), i32> {
        out.extend_from_slice(chunk);
        Ok(())
    };
    let _ = gzip_compress_rw(level, mtime, orig_name, rsyncable, &mut reader, &mut writer);
    out
}

pub fn gzip_compress_bytes(input: &[u8], level: u8) -> Vec<u8> {
    gzip_compress_stream(input, level, 0, None, false)
}

// ---------- Decoders (DEFLATE / PKZIP / LZW / PACK / LZH) ----------

struct ByteCursor<'a> {
    read_fn: &'a mut dyn FnMut(&mut [u8]) -> Result<usize, i32>,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    unread: Vec<u8>,
    eof: bool,
    total_read: u64,
    io_err: Option<i32>,
}

impl<'a> ByteCursor<'a> {
    fn new(read_fn: &'a mut dyn FnMut(&mut [u8]) -> Result<usize, i32>) -> Self {
        Self {
            read_fn,
            buf: vec![0u8; 65536],
            pos: 0,
            len: 0,
            unread: Vec::new(),
            eof: false,
            total_read: 0,
            io_err: None,
        }
    }

    #[inline]
    fn refill(&mut self) -> Result<(), &'static str> {
        if self.eof {
            return Ok(());
        }
        self.pos = 0;
        self.len = 0;
        match (self.read_fn)(&mut self.buf) {
            Ok(0) => self.eof = true,
            Ok(n) => self.len = n,
            Err(e) => {
                self.io_err = Some(e);
                return Err("read error");
            }
        }
        Ok(())
    }

    #[inline]
    fn read_byte(&mut self) -> Result<Option<u8>, &'static str> {
        if let Some(b) = self.unread.pop() {
            self.total_read += 1;
            return Ok(Some(b));
        }
        if self.pos >= self.len {
            self.refill()?;
            if self.pos >= self.len {
                return Ok(None);
            }
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        self.total_read += 1;
        Ok(Some(b))
    }

    fn read_exact_into(&mut self, dst: &mut [u8]) -> Result<bool, &'static str> {
        for slot in dst.iter_mut() {
            let Some(b) = self.read_byte()? else {
                return Ok(false);
            };
            *slot = b;
        }
        Ok(true)
    }

    fn unread_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes.iter().rev() {
            self.unread.push(b);
        }
        self.total_read -= bytes.len() as u64;
    }

    fn read_remaining(&mut self, prefix: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::from(prefix);
        while let Some(b) = self.unread.pop() {
            out.push(b);
            self.total_read += 1;
        }
        if self.pos < self.len {
            out.extend_from_slice(&self.buf[self.pos..self.len]);
            self.total_read += (self.len - self.pos) as u64;
            self.pos = self.len;
        }
        while !self.eof {
            self.refill()?;
            if self.pos < self.len {
                out.extend_from_slice(&self.buf[self.pos..self.len]);
                self.total_read += (self.len - self.pos) as u64;
                self.pos = self.len;
            }
        }
        Ok(out)
    }

    fn stream_remaining_to(
        &mut self,
        prefix: &[u8],
        sink: &mut dyn FnMut(&[u8]) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        if !prefix.is_empty() {
            sink(prefix)?;
        }
        if !self.unread.is_empty() {
            let mut rem = Vec::with_capacity(self.unread.len());
            while let Some(b) = self.unread.pop() {
                rem.push(b);
                self.total_read += 1;
            }
            sink(&rem)?;
        }
        if self.pos < self.len {
            let chunk = &self.buf[self.pos..self.len];
            self.total_read += chunk.len() as u64;
            self.pos = self.len;
            sink(chunk)?;
        }
        while !self.eof {
            self.refill()?;
            if self.pos < self.len {
                let chunk = &self.buf[self.pos..self.len];
                self.total_read += chunk.len() as u64;
                self.pos = self.len;
                sink(chunk)?;
            }
        }
        Ok(())
    }
}

struct BitReader<'a, 'b> {
    cursor: &'a mut ByteCursor<'b>,
    bb: u64,
    bk: u32,
}

impl<'a, 'b> BitReader<'a, 'b> {
    fn new(cursor: &'a mut ByteCursor<'b>) -> Self {
        Self { cursor, bb: 0, bk: 0 }
    }

    #[inline]
    fn need_bits(&mut self, n: u32) -> Result<(), &'static str> {
        while self.bk < n {
            let Some(b) = self.cursor.read_byte()? else {
                return Err("unexpected end of file");
            };
            self.bb |= (b as u64) << self.bk;
            self.bk += 8;
        }
        Ok(())
    }

    #[inline]
    fn peek_bits(&mut self, n: u32) -> Result<u32, &'static str> {
        self.need_bits(n)?;
        Ok((self.bb & ((1u64 << n) - 1)) as u32)
    }

    #[inline]
    fn dump_bits(&mut self, n: u32) {
        self.bb >>= n;
        self.bk -= n;
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, &'static str> {
        let v = self.peek_bits(n)?;
        self.dump_bits(n);
        Ok(v)
    }

    fn align_byte(&mut self) {
        let drop = self.bk & 7;
        self.dump_bits(drop);
    }

    fn rewind_unused_bytes(&mut self) {
        let nbytes = (self.bk / 8) as usize;
        if nbytes > 0 {
            let mut tmp = [0u8; 8];
            for item in tmp[..nbytes].iter_mut() {
                *item = (self.bb & 0xFF) as u8;
                self.bb >>= 8;
                self.bk -= 8;
            }
            self.cursor.unread_bytes(&tmp[..nbytes]);
        }
    }
}

#[derive(Clone, Copy)]
struct HuffTableEntry {
    bits: u8,
    symbol: u16,
}

struct HuffDecoder {
    max_bits: u32,
    table: Vec<HuffTableEntry>,
}

impl HuffDecoder {
    fn build(lengths: &[u8]) -> Result<Self, &'static str> {
        let max_len = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_len == 0 {
            return Ok(Self {
                max_bits: 1,
                table: vec![HuffTableEntry { bits: 0, symbol: 0 }; 2],
            });
        }
        if max_len > MAX_BITS {
            return Err("invalid compressed data--format violated");
        }
        let mut count = [0u32; MAX_BITS + 1];
        for &l in lengths {
            if l != 0 {
                count[l as usize] += 1;
            }
        }
        let mut left = 1i32;
        for len in 1..=MAX_BITS {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 {
                return Err("invalid compressed data--format violated");
            }
        }
        let mut next_code = [0u32; MAX_BITS + 1];
        let mut code = 0u32;
        for bits in 1..=max_len {
            code = (code + count[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let table_size = 1usize << max_len;
        let mut table = vec![HuffTableEntry { bits: 0, symbol: 0 }; table_size];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l == 0 {
                continue;
            }
            let fwd = next_code[l];
            next_code[l] += 1;
            let rev = bi_reverse(fwd, l) as usize;
            let step = 1usize << l;
            let mut idx = rev;
            while idx < table_size {
                table[idx] = HuffTableEntry {
                    bits: l as u8,
                    symbol: sym as u16,
                };
                idx += step;
            }
        }
        Ok(Self {
            max_bits: max_len as u32,
            table,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_, '_>) -> Result<u16, &'static str> {
        let mask = (1u64 << self.max_bits) - 1;
        while br.bk < self.max_bits {
            let Some(b) = br.cursor.read_byte()? else {
                break;
            };
            br.bb |= (b as u64) << br.bk;
            br.bk += 8;
        }
        let idx = (br.bb & mask) as usize;
        let entry = self.table[idx];
        if entry.bits == 0 || (entry.bits as u32) > br.bk {
            return Err("invalid compressed data--format violated");
        }
        br.dump_bits(entry.bits as u32);
        Ok(entry.symbol)
    }
}

const CPLENS: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const CPDIST: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

fn inflate_deflate_stream(
    cursor: &mut ByteCursor<'_>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), &'static str>,
    mut budget: Option<&mut rustbox_core::limits::ResourceBudget>,
) -> Result<(u32, u64), &'static str> {
    let mut last_in = cursor.total_read;
    let mut br = BitReader::new(cursor);
    let mut win = vec![0u8; WSIZE];
    let mut win_pos = 0usize;
    let mut flush_start = 0usize;
    let mut total_out = 0u64;
    let mut crc = 0u32;

    let mut flush_span = |win: &[u8],
                          start: usize,
                          end: usize,
                          crc: &mut u32,
                          cur_in: u64,
                          sink: &mut dyn FnMut(&[u8]) -> Result<(), &'static str>|
     -> Result<(), &'static str> {
        if end > start {
            let s = &win[start..end];
            if let Some(b) = budget.as_deref_mut() {
                let in_delta = cur_in.saturating_sub(last_in);
                last_in = cur_in;
                b.record_io_and_check_ratio(in_delta, s.len() as u64)
                    .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
            }
            *crc = crc32_fast_update(*crc, s);
            sink(s)?;
        }
        Ok(())
    };

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_bits(16)? as u16;
                let nlen = br.read_bits(16)? as u16;
                if len != !nlen {
                    return Err("invalid compressed data--format violated");
                }
                let mut rem = len as usize;
                br.rewind_unused_bytes();
                while rem > 0 {
                    let avail = WSIZE - win_pos;
                    let take = rem.min(avail);
                    if !br.cursor.read_exact_into(&mut win[win_pos..win_pos + take])? {
                        return Err("unexpected end of file");
                    }
                    win_pos += take;
                    total_out += take as u64;
                    rem -= take;
                    if win_pos == WSIZE {
                        flush_span(&win, flush_start, WSIZE, &mut crc, br.cursor.total_read, sink)?;
                        win_pos = 0;
                        flush_start = 0;
                    }
                }
            }
            1 | 2 => {
                let (lt, dt) = if btype == 1 {
                    let mut ll = [0u8; 288];
                    ll[..144].fill(8);
                    ll[144..256].fill(9);
                    ll[256..280].fill(7);
                    ll[280..288].fill(8);
                    let dl = [5u8; 30];
                    (HuffDecoder::build(&ll)?, HuffDecoder::build(&dl)?)
                } else {
                    let nlit = 257 + br.read_bits(5)? as usize;
                    let ndist = 1 + br.read_bits(5)? as usize;
                    let nclen = 4 + br.read_bits(4)? as usize;
                    if nlit > 286 || ndist > 30 {
                        return Err("invalid compressed data--format violated");
                    }
                    let mut bl_lens = [0u8; 19];
                    for i in 0..nclen {
                        bl_lens[BL_ORDER[i]] = br.read_bits(3)? as u8;
                    }
                    let bl_dec = HuffDecoder::build(&bl_lens)?;
                    let total = nlit + ndist;
                    let mut lens = vec![0u8; total];
                    let mut i = 0usize;
                    let mut last_len = 0u8;
                    while i < total {
                        let sym = bl_dec.decode(&mut br)?;
                        if sym < 16 {
                            last_len = sym as u8;
                            lens[i] = last_len;
                            i += 1;
                        } else if sym == 16 {
                            if i == 0 {
                                return Err("invalid compressed data--format violated");
                            }
                            let rep = 3 + br.read_bits(2)? as usize;
                            if i + rep > total {
                                return Err("invalid compressed data--format violated");
                            }
                            for _ in 0..rep {
                                lens[i] = last_len;
                                i += 1;
                            }
                        } else if sym == 17 {
                            let rep = 3 + br.read_bits(3)? as usize;
                            if i + rep > total {
                                return Err("invalid compressed data--format violated");
                            }
                            lens[i..i + rep].fill(0);
                            last_len = 0;
                            i += rep;
                        } else {
                            let rep = 11 + br.read_bits(7)? as usize;
                            if i + rep > total {
                                return Err("invalid compressed data--format violated");
                            }
                            lens[i..i + rep].fill(0);
                            last_len = 0;
                            i += rep;
                        }
                    }
                    (
                        HuffDecoder::build(&lens[..nlit])?,
                        HuffDecoder::build(&lens[nlit..total])?,
                    )
                };

                loop {
                    let sym = lt.decode(&mut br)? as usize;
                    if sym < 256 {
                        win[win_pos] = sym as u8;
                        win_pos += 1;
                        total_out += 1;
                        if win_pos == WSIZE {
                            flush_span(&win, flush_start, WSIZE, &mut crc, br.cursor.total_read, sink)?;
                            win_pos = 0;
                            flush_start = 0;
                        }
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = sym - 257;
                        if lidx >= CPLENS.len() {
                            return Err("invalid compressed data--format violated");
                        }
                        let mlen = CPLENS[lidx] as usize
                            + br.read_bits(EXTRA_LBITS[lidx] as u32)? as usize;
                        let dsym = dt.decode(&mut br)? as usize;
                        if dsym >= CPDIST.len() {
                            return Err("invalid compressed data--format violated");
                        }
                        let dist = CPDIST[dsym] as usize
                            + br.read_bits(EXTRA_DBITS[dsym] as u32)? as usize;
                        if dist == 0 || (dist as u64) > total_out || dist > WSIZE {
                            return Err("invalid compressed data--format violated");
                        }
                        if dist == 1 {
                            let fill_byte = win[(win_pos + WSIZE - 1) & WMASK];
                            let mut rem = mlen;
                            while rem > 0 {
                                let take = rem.min(WSIZE - win_pos);
                                win[win_pos..win_pos + take].fill(fill_byte);
                                win_pos += take;
                                total_out += take as u64;
                                rem -= take;
                                if win_pos == WSIZE {
                                    flush_span(&win, flush_start, WSIZE, &mut crc, br.cursor.total_read, sink)?;
                                    win_pos = 0;
                                    flush_start = 0;
                                }
                            }
                        } else {
                            for _ in 0..mlen {
                                let b = win[(win_pos + WSIZE - dist) & WMASK];
                                win[win_pos] = b;
                                win_pos += 1;
                                total_out += 1;
                                if win_pos == WSIZE {
                                    flush_span(&win, flush_start, WSIZE, &mut crc, br.cursor.total_read, sink)?;
                                    win_pos = 0;
                                    flush_start = 0;
                                }
                            }
                        }
                    }
                }
            }
            _ => return Err("invalid compressed data--format violated"),
        }
        if bfinal != 0 {
            break;
        }
    }
    flush_span(&win, flush_start, win_pos, &mut crc, br.cursor.total_read, sink)?;
    br.rewind_unused_bytes();
    Ok((crc, total_out))
}

fn inflate_deflate(src: &[u8], pos: usize) -> Result<(Vec<u8>, usize), &'static str> {
    let mut p = pos;
    let mut reader = |dst: &mut [u8]| -> Result<usize, i32> {
        let avail = src.len() - p;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&src[p..p + n]);
        p += n;
        Ok(n)
    };
    let mut cursor = ByteCursor::new(&mut reader);
    let mut out = Vec::new();
    let mut writer = |chunk: &[u8]| -> Result<(), &'static str> {
        out.extend_from_slice(chunk);
        Ok(())
    };
    let mut budget = rustbox_core::limits::ResourceBudget::archive_default();
    let _ = inflate_deflate_stream(&mut cursor, &mut writer, Some(&mut budget))?;
    Ok((out, pos + cursor.total_read as usize))
}

fn decode_lzw(src: &[u8], start_pos: usize) -> Result<Vec<u8>, &'static str> {
    if start_pos >= src.len() {
        return Err("unexpected end of file");
    }
    let flags = src[start_pos];
    let block_mode = (flags & 0x80) != 0;
    let maxbits = (flags & 0x1F) as usize;
    if !(9..=16).contains(&maxbits) {
        return Err("compressed with unsupported bits");
    }
    let maxmaxcode = 1usize << maxbits;
    let mut prefix = vec![0u16; maxmaxcode];
    let mut suffix = vec![0u8; maxmaxcode];
    for i in 0..256 {
        suffix[i] = i as u8;
    }
    let mut n_bits = 9usize;
    let mut maxcode = (1usize << n_bits) - 1;
    let mut free_ent = if block_mode { 257usize } else { 256usize };
    let data = &src[start_pos + 1..];

    let mut out = Vec::new();
    let mut bit_off = 0usize;
    let total_bits = data.len() * 8;
    let mut oldcode: isize = -1;
    let mut finchar = 0u8;
    let mut stack = Vec::new();

    // LZW processes in chunks aligned on n_bits*8 boundaries after code resets/bumps
    let read_code = |bit_off: &mut usize, n_bits: usize| -> Option<usize> {
        if *bit_off + n_bits > total_bits {
            return None;
        }
        let byte_idx = *bit_off >> 3;
        let bit_shift = *bit_off & 7;
        let mut v = data[byte_idx] as u32;
        if byte_idx + 1 < data.len() {
            v |= (data[byte_idx + 1] as u32) << 8;
        }
        if byte_idx + 2 < data.len() {
            v |= (data[byte_idx + 2] as u32) << 16;
        }
        let mask = (1u32 << n_bits) - 1;
        let c = ((v >> bit_shift) & mask) as usize;
        *bit_off += n_bits;
        Some(c)
    };

    while let Some(code_in) = read_code(&mut bit_off, n_bits) {
        let mut code = code_in;
        if oldcode == -1 {
            if code >= 256 {
                return Err("corrupt input.");
            }
            finchar = code as u8;
            out.push(finchar);
            oldcode = code as isize;
            continue;
        }
        if code == 256 && block_mode {
            prefix[..256].fill(0);
            free_ent = 256;
            let align = n_bits * 8;
            let rem = bit_off % align;
            if rem != 0 {
                bit_off += align - rem;
            }
            n_bits = 9;
            maxcode = (1usize << n_bits) - 1;
            // Read next code at 9 bits
            let Some(next) = read_code(&mut bit_off, n_bits) else {
                break;
            };
            if free_ent < maxmaxcode {
                prefix[free_ent] = oldcode as u16;
                suffix[free_ent] = finchar;
                free_ent += 1;
            }
            code = next;
        }

        let incode = code;
        stack.clear();
        if code >= free_ent {
            if code > free_ent {
                return Err("corrupt input.");
            }
            stack.push(finchar);
            code = oldcode as usize;
        }
        while code >= 256 {
            if code >= maxmaxcode {
                return Err("corrupt input.");
            }
            stack.push(suffix[code]);
            code = prefix[code] as usize;
        }
        finchar = suffix[code];
        stack.push(finchar);
        for &b in stack.iter().rev() {
            out.push(b);
        }
        if free_ent < maxmaxcode {
            prefix[free_ent] = oldcode as u16;
            suffix[free_ent] = finchar;
            free_ent += 1;
            if free_ent > maxcode && n_bits < maxbits {
                let align = n_bits * 8;
                let rem = bit_off % align;
                if rem != 0 {
                    bit_off += align - rem;
                }
                n_bits += 1;
                maxcode = if n_bits == maxbits {
                    maxmaxcode
                } else {
                    (1usize << n_bits) - 1
                };
            }
        }
        oldcode = incode as isize;
    }
    Ok(out)
}

fn decode_pack(src: &[u8], start_pos: usize) -> Result<Vec<u8>, &'static str> {
    if start_pos + 5 > src.len() {
        return Err("invalid compressed data -- unexpected end of file");
    }
    let orig_len = u32::from_be_bytes(src[start_pos..start_pos + 4].try_into().unwrap()) as usize;
    let mut p = start_pos + 4;
    let max_len = src[p] as usize;
    p += 1;
    if max_len == 0 || max_len > 25 || p + max_len > src.len() {
        return Err("invalid compressed data -- Huffman code bit length out of range");
    }
    let mut leaves = [0usize; 26];
    let mut max_leaves = 1usize;
    let mut total_leaves = 0usize;
    for len in 1..=max_len {
        leaves[len] = src[p] as usize;
        p += 1;
        if max_leaves < leaves[len] + usize::from(len == max_len) {
            return Err("too many leaves in Huffman tree");
        }
        max_leaves = (max_leaves - leaves[len] + 1) * 2 - 1;
        total_leaves += leaves[len];
    }
    if total_leaves >= 256 {
        return Err("too many leaves in Huffman tree");
    }
    leaves[max_len] += 1;
    let mut lit_base = [0isize; 26];
    let mut literal = vec![0u8; 256];
    let mut base = 0usize;
    for len in 1..=max_len {
        lit_base[len] = base as isize;
        if p + leaves[len] > src.len() {
            return Err("invalid compressed data -- unexpected end of file");
        }
        for _ in 0..leaves[len] {
            literal[base] = src[p];
            base += 1;
            p += 1;
        }
    }
    leaves[max_len] += 1;

    let mut nodes = 0usize;
    let mut parents = [0usize; 26];
    for len in (1..=max_len).rev() {
        nodes >>= 1;
        parents[len] = nodes;
        lit_base[len] -= nodes as isize;
        nodes += leaves[len];
    }
    if (nodes >> 1) != 1 {
        return Err("too few leaves in Huffman tree");
    }

    let eob = leaves[max_len] - 1;
    let mut bitbuf = 0u64;
    let mut valid = 0usize;
    let mut out = Vec::with_capacity(orig_len);
    loop {
        let mut len = 1usize;
        let mut code = 0usize;
        loop {
            while valid < 1 {
                if p >= src.len() {
                    return Err("invalid compressed data -- unexpected end of file");
                }
                bitbuf = (bitbuf << 8) | src[p] as u64;
                p += 1;
                valid += 8;
            }
            valid -= 1;
            code = (code << 1) | (((bitbuf >> valid) & 1) as usize);
            if code >= parents[len] {
                break;
            }
            len += 1;
            if len > max_len {
                return Err("invalid compressed data--format violated");
            }
        }
        if code == eob && len == max_len {
            break;
        }
        let idx = (code as isize + lit_base[len]) as usize;
        out.push(literal[idx]);
    }
    if (out.len() as u32) != (orig_len as u32) {
        return Err("invalid compressed data--length error");
    }
    Ok(out)
}

fn decode_lzh(src: &[u8], start_pos: usize) -> Result<Vec<u8>, &'static str> {
    const DICSIZ: usize = 1 << 13;
    const NC: usize = 256 + 256 + 2 - 3; // 511
    const CBIT: usize = 9;
    const NP: usize = 14;
    const NT: usize = 19;
    const PBIT: usize = 4;
    const TBIT: usize = 5;

    struct LzhReader<'a> {
        src: &'a [u8],
        pos: usize,
        bitbuf: u16,
        subbitbuf: u8,
        bitcount: usize,
    }
    impl<'a> LzhReader<'a> {
        fn fillbuf(&mut self, mut n: usize) {
            self.bitbuf = self.bitbuf.wrapping_shl(n as u32);
            while n > self.bitcount {
                n -= self.bitcount;
                self.bitbuf |= (self.subbitbuf as u16) << n;
                self.subbitbuf = if self.pos < self.src.len() {
                    let b = self.src[self.pos];
                    self.pos += 1;
                    b
                } else {
                    0
                };
                self.bitcount = 8;
            }
            self.bitcount -= n;
            self.bitbuf |= (self.subbitbuf as u16) >> self.bitcount;
        }
        fn getbits(&mut self, n: usize) -> usize {
            if n == 0 {
                return 0;
            }
            let x = (self.bitbuf >> (16 - n)) as usize;
            self.fillbuf(n);
            x
        }
    }

    fn make_table(
        nchar: usize,
        bitlen: &[u8],
        tablebits: usize,
        table: &mut [u16],
        left: &mut Vec<u16>,
        right: &mut Vec<u16>,
    ) -> Result<(), &'static str> {
        let mut count = [0u16; 17];
        let mut weight = [0u16; 17];
        let mut start = [0u16; 18];
        for i in 0..nchar {
            let bl = bitlen[i] as usize;
            if bl > 16 {
                return Err("Bad table");
            }
            count[bl] += 1;
        }
        start[1] = 0;
        for i in 1..=16 {
            start[i + 1] = start[i].wrapping_add(count[i].wrapping_shl((16 - i) as u32));
        }
        if start[17] != 0 {
            return Err("Bad table");
        }
        let jutbits = 16 - tablebits;
        for i in 1..=tablebits {
            start[i] >>= jutbits;
            weight[i] = 1u16 << (tablebits - i);
        }
        for i in (tablebits + 1)..=16 {
            weight[i] = 1u16 << (16 - i);
        }
        let s_next = (start[tablebits + 1] >> jutbits) as usize;
        if s_next != 0 {
            let k = 1usize << tablebits;
            for item in &mut table[s_next..k] {
                *item = 0;
            }
        }
        let mut avail = nchar;
        let mask = 1usize << (15 - tablebits);
        for ch in 0..nchar {
            let len = bitlen[ch] as usize;
            if len == 0 {
                continue;
            }
            let nextcode = start[len].wrapping_add(weight[len]);
            if len <= tablebits {
                if (nextcode as usize) > (1usize << tablebits) {
                    return Err("Bad table");
                }
                for item in &mut table[start[len] as usize..nextcode as usize] {
                    *item = ch as u16;
                }
            } else {
                let mut k = start[len] as usize;
                let top_idx = k >> jutbits;
                let mut slot_is_root = true;
                let mut cur_node = 0usize;
                let mut is_right = false;
                let mut i = len - tablebits;
                while i != 0 {
                    let val = if slot_is_root {
                        table[top_idx]
                    } else if is_right {
                        right[cur_node]
                    } else {
                        left[cur_node]
                    };
                    let next_node = if val == 0 {
                        if avail >= left.len() {
                            left.resize(avail + 1, 0);
                            right.resize(avail + 1, 0);
                        }
                        left[avail] = 0;
                        right[avail] = 0;
                        let nn = avail as u16;
                        if slot_is_root {
                            table[top_idx] = nn;
                        } else if is_right {
                            right[cur_node] = nn;
                        } else {
                            left[cur_node] = nn;
                        }
                        avail += 1;
                        nn as usize
                    } else {
                        val as usize
                    };
                    slot_is_root = false;
                    cur_node = next_node;
                    is_right = (k & mask) != 0;
                    k <<= 1;
                    i -= 1;
                }
                if slot_is_root {
                    table[top_idx] = ch as u16;
                } else if is_right {
                    right[cur_node] = ch as u16;
                } else {
                    left[cur_node] = ch as u16;
                }
            }
            start[len] = nextcode;
        }
        Ok(())
    }

    let mut lr = LzhReader {
        src,
        pos: start_pos,
        bitbuf: 0,
        subbitbuf: 0,
        bitcount: 0,
    };
    lr.fillbuf(16);

    let mut pt_len = [0u8; NT];
    let mut pt_table = [0u16; 256];
    let mut c_len = [0u8; NC];
    let mut c_table = vec![0u16; 4096];
    let mut left = vec![0u16; 2 * NC];
    let mut right = vec![0u16; 2 * NC];
    let mut blocksize = 0usize;
    let mut window = vec![0u8; DICSIZ];
    let mut r = 0usize;
    let mut out = Vec::new();

    loop {
        if blocksize == 0 {
            blocksize = lr.getbits(16);
            if blocksize == 0 {
                break;
            }
            // read pt
            let n = lr.getbits(TBIT);
            if n == 0 {
                let c = lr.getbits(TBIT) as u16;
                pt_len.fill(0);
                pt_table.fill(c);
            } else {
                let mut i = 0usize;
                while i < n && i < NT {
                    let mut c = (lr.bitbuf >> 13) as usize;
                    if c == 7 {
                        let mut m = 1u16 << 12;
                        while (m & lr.bitbuf) != 0 {
                            m >>= 1;
                            c += 1;
                        }
                        if c > 16 {
                            return Err("Bad table");
                        }
                    }
                    lr.fillbuf(if c < 7 { 3 } else { c - 3 });
                    pt_len[i] = c as u8;
                    i += 1;
                    if i == 3 {
                        let z = lr.getbits(2);
                        for _ in 0..z {
                            if i < NT {
                                pt_len[i] = 0;
                                i += 1;
                            }
                        }
                    }
                }
                while i < NT {
                    pt_len[i] = 0;
                    i += 1;
                }
                make_table(NT, &pt_len, 8, &mut pt_table, &mut left, &mut right)?;
            }
            // read c_len
            let n = lr.getbits(CBIT);
            if n == 0 {
                let c = lr.getbits(CBIT) as u16;
                c_len.fill(0);
                c_table.fill(c);
            } else {
                let mut i = 0usize;
                while i < n && i < NC {
                    let mut c = pt_table[(lr.bitbuf >> 8) as usize] as usize;
                    if c >= NT {
                        let mut m = 1u16 << 7;
                        while c >= NT && m != 0 {
                            c = if (lr.bitbuf & m) != 0 {
                                right[c] as usize
                            } else {
                                left[c] as usize
                            };
                            m >>= 1;
                        }
                    }
                    lr.fillbuf(pt_len[c] as usize);
                    if c <= 2 {
                        let z = if c == 0 {
                            1
                        } else if c == 1 {
                            lr.getbits(4) + 3
                        } else {
                            lr.getbits(CBIT) + 20
                        };
                        for _ in 0..z {
                            if i < NC {
                                c_len[i] = 0;
                                i += 1;
                            }
                        }
                    } else {
                        c_len[i] = (c - 2) as u8;
                        i += 1;
                    }
                }
                while i < NC {
                    c_len[i] = 0;
                    i += 1;
                }
                make_table(NC, &c_len, 12, &mut c_table, &mut left, &mut right)?;
            }
            // read p_len
            let n = lr.getbits(PBIT);
            if n == 0 {
                let c = lr.getbits(PBIT) as u16;
                pt_len[..NP].fill(0);
                pt_table.fill(c);
            } else {
                let mut i = 0usize;
                while i < n && i < NP {
                    let mut c = (lr.bitbuf >> 13) as usize;
                    if c == 7 {
                        let mut m = 1u16 << 12;
                        while (m & lr.bitbuf) != 0 {
                            m >>= 1;
                            c += 1;
                        }
                        if c > 16 {
                            return Err("Bad table");
                        }
                    }
                    lr.fillbuf(if c < 7 { 3 } else { c - 3 });
                    pt_len[i] = c as u8;
                    i += 1;
                }
                while i < NP {
                    pt_len[i] = 0;
                    i += 1;
                }
                make_table(NP, &pt_len[..NP], 8, &mut pt_table, &mut left, &mut right)?;
            }
        }
        blocksize -= 1;
        let mut j = c_table[(lr.bitbuf >> 4) as usize] as usize;
        if j >= NC {
            let mut m = 1u16 << 3;
            while j >= NC && m != 0 {
                j = if (lr.bitbuf & m) != 0 {
                    right[j] as usize
                } else {
                    left[j] as usize
                };
                m >>= 1;
            }
        }
        lr.fillbuf(c_len[j] as usize);
        if j <= 255 {
            window[r] = j as u8;
            out.push(j as u8);
            r = (r + 1) & (DICSIZ - 1);
        } else {
            let len = j - (256 - 3);
            let mut pj = pt_table[(lr.bitbuf >> 8) as usize] as usize;
            if pj >= NP {
                let mut m = 1u16 << 7;
                while pj >= NP && m != 0 {
                    pj = if (lr.bitbuf & m) != 0 {
                        right[pj] as usize
                    } else {
                        left[pj] as usize
                    };
                    m >>= 1;
                }
            }
            lr.fillbuf(pt_len[pj] as usize);
            let p_off = if pj != 0 {
                (1usize << (pj - 1)) + lr.getbits(pj - 1)
            } else {
                0
            };
            let mut idx = r.wrapping_sub(p_off + 1) & (DICSIZ - 1);
            for _ in 0..len {
                let b = window[idx];
                idx = (idx + 1) & (DICSIZ - 1);
                window[r] = b;
                out.push(b);
                r = (r + 1) & (DICSIZ - 1);
            }
        }
    }
    Ok(out)
}

#[derive(Clone)]
struct GzipMemberMeta {
    method: i32,
    crc: u32,
    mtime: Option<u32>,
    header_bytes: usize,
    orig_name: Option<Vec<u8>>,
}

struct DecodeStreamMeta {
    total_in: u64,
    total_out: u64,
    exit_code: i32,
    err_msg: Option<String>,
    warn_msg: Option<String>,
    #[allow(dead_code)]
    first_orig_name: Option<Vec<u8>>,
    first_mtime: Option<u32>,
    list_member: Option<GzipMemberMeta>,
    aborted: bool,
}

struct DecodeStreamOutput {
    bytes: Vec<u8>,
    exit_code: i32,
    err_msg: Option<String>,
    list_member: Option<GzipMemberMeta>,
}

fn decode_zip_bytes(
    src: &[u8],
    force: usize,
    to_stdout: bool,
    list: bool,
    first_orig_name: Option<Vec<u8>>,
    first_mtime: Option<u32>,
    ifname: &str,
    prog: &str,
    on_first_header: &mut dyn FnMut(Option<&[u8]>, Option<u32>) -> Result<(), Option<String>>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), &'static str>,
) -> DecodeStreamMeta {
    let _ = (force, list);
    let mut out = Vec::new();
    let fail = |msg: String, fo: Option<Vec<u8>>, fm: Option<u32>| DecodeStreamMeta {
        total_in: src.len() as u64,
        total_out: 0,
        exit_code: ERROR,
        err_msg: Some(msg),
        warn_msg: None,
        first_orig_name: fo,
        first_mtime: fm,
        list_member: None,
        aborted: false,
    };
    if src.len() < 30 {
        return fail(format!("\n{prog}: {ifname}: not a valid zip file\n"), first_orig_name, first_mtime);
    }
    let lflg = u16::from_le_bytes([src[6], src[7]]);
    let how = src[8] as i32;
    if how != STORED && how != DEFLATED {
        return fail(
            format!("\n{prog}: {ifname}: first entry not deflated or stored -- use unzip\n"),
            first_orig_name,
            first_mtime,
        );
    }
    if (lflg & 1) != 0 {
        return fail(
            format!("\n{prog}: {ifname}: encrypted file -- use unzip\n"),
            first_orig_name,
            first_mtime,
        );
    }
    let ext_hdr = (lflg & 8) != 0;
    let mut orig_crc = u32::from_le_bytes(src[14..18].try_into().unwrap());
    let csiz = u32::from_le_bytes(src[18..22].try_into().unwrap()) as usize;
    let mut orig_len = u32::from_le_bytes(src[22..26].try_into().unwrap());
    let fn_len = u16::from_le_bytes([src[26], src[27]]) as usize;
    let ex_len = u16::from_le_bytes([src[28], src[29]]) as usize;
    if 30 + fn_len + ex_len > src.len() {
        return fail(format!("\n{prog}: {ifname}: not a valid zip file\n"), first_orig_name, first_mtime);
    }
    let data_pos = 30 + fn_len + ex_len;
    let (dec, mut after) = if how == STORED {
        if data_pos + csiz > src.len() {
            return fail(format!("\n{prog}: {ifname}: unexpected end of file\n"), first_orig_name, first_mtime);
        }
        (src[data_pos..data_pos + csiz].to_vec(), data_pos + csiz)
    } else {
        match inflate_deflate(src, data_pos) {
            Ok(v) => v,
            Err(m) => return fail(format!("\n{prog}: {ifname}: {m}\n"), first_orig_name, first_mtime),
        }
    };
    if ext_hdr {
        if after + 16 > src.len() {
            return fail(format!("\n{prog}: {ifname}: unexpected end of file\n"), first_orig_name, first_mtime);
        }
        orig_crc = u32::from_le_bytes(src[after + 4..after + 8].try_into().unwrap());
        orig_len = u32::from_le_bytes(src[after + 12..after + 16].try_into().unwrap());
        after += 16;
    }
    if crc32_fast_update(0, &dec) != orig_crc {
        return fail(
            format!("\n{prog}: {ifname}: invalid compressed data--crc error\n"),
            first_orig_name,
            first_mtime,
        );
    }
    if (dec.len() as u32) != orig_len {
        return fail(
            format!("\n{prog}: {ifname}: invalid compressed data--length error\n"),
            first_orig_name,
            first_mtime,
        );
    }
    let warn_msg = if after + 4 <= src.len() && &src[after..after + 4] == b"PK\x03\x04" {
        if to_stdout {
            Some(format!("{prog}: {ifname} has more than one entry--rest ignored\n"))
        } else {
            return fail(
                format!("{prog}: {ifname} has more than one entry -- unchanged\n"),
                first_orig_name,
                first_mtime,
            );
        }
    } else {
        None
    };
    if let Err(err_opt) = on_first_header(first_orig_name.as_deref(), first_mtime) {
        return DecodeStreamMeta {
            total_in: src.len() as u64,
            total_out: 0,
            exit_code: if err_opt.is_some() { ERROR } else { WARNING },
            err_msg: err_opt,
            warn_msg: None,
            first_orig_name,
            first_mtime,
            list_member: None,
            aborted: true,
        };
    }
    if let Err(m) = sink(&dec) {
        return fail(format!("\n{prog}: {ifname}: {m}\n"), first_orig_name, first_mtime);
    }
    out.extend_from_slice(&dec);
    DecodeStreamMeta {
        total_in: src.len() as u64,
        total_out: out.len() as u64,
        exit_code: if warn_msg.is_some() { WARNING } else { OK },
        err_msg: None,
        warn_msg,
        first_orig_name,
        first_mtime,
        list_member: Some(GzipMemberMeta {
            method: how,
            crc: orig_crc,
            mtime: None,
            header_bytes: 0,
            orig_name: None,
        }),
        aborted: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_gzip_reader(
    read_fn: &mut dyn FnMut(&mut [u8]) -> Result<usize, i32>,
    force: usize,
    to_stdout: bool,
    list: bool,
    no_time: bool,
    no_name: bool,
    verbose: usize,
    ifname: &str,
    prog: &str,
    budget: &mut rustbox_core::limits::ResourceBudget,
    on_first_header: &mut dyn FnMut(Option<&[u8]>, Option<u32>) -> Result<(), Option<String>>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), &'static str>,
) -> DecodeStreamMeta {
    let mut cursor = ByteCursor::new(read_fn);
    let mut part_nb = 0usize;
    let mut first_orig_name: Option<Vec<u8>> = None;
    let mut first_mtime: Option<u32> = None;
    let mut first_header_bytes = 0usize;
    let mut last_member_meta: Option<GzipMemberMeta> = None;
    let mut total_out = 0u64;
    let mut header_notified = false;

    macro_rules! err_ret {
        ($msg:expr) => {
            return DecodeStreamMeta {
                total_in: cursor.total_read,
                total_out,
                exit_code: ERROR,
                err_msg: Some($msg),
                warn_msg: None,
                first_orig_name,
                first_mtime,
                list_member: None,
                aborted: false,
            }
        };
    }

    loop {
        let m0 = match cursor.read_byte() {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
        };
        part_nb += 1;

        if force > 0 && to_stdout && !list {
            let m1_opt = match cursor.read_byte() {
                Ok(v) => v,
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            };
            let is_magic = match m1_opt {
                Some(m1) if m0 == 0x1F && (m1 == 0x8B || m1 == 0x9E || m1 == 0x9D || m1 == 0x1E || m1 == 0xA0) => true,
                Some(m1) if part_nb == 1 && m0 == b'P' && m1 == b'K' => {
                    let mut p2 = [0u8; 2];
                    let ok2 = match cursor.read_exact_into(&mut p2) {
                        Ok(v) => v,
                        Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                    };
                    if ok2 {
                        cursor.unread_bytes(&p2);
                        p2 == *b"\x03\x04"
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if !is_magic {
                if !header_notified {
                    if let Err(err_opt) = on_first_header(None, None) {
                        return DecodeStreamMeta {
                            total_in: cursor.total_read,
                            total_out,
                            exit_code: if err_opt.is_some() { ERROR } else { WARNING },
                            err_msg: err_opt,
                            warn_msg: None,
                            first_orig_name,
                            first_mtime,
                            list_member: None,
                            aborted: true,
                        };
                    }
                }
                let prefix_buf = match m1_opt {
                    Some(m1) => [m0, m1],
                    None => [m0, 0],
                };
                let prefix = if m1_opt.is_some() { &prefix_buf[..2] } else { &prefix_buf[..1] };
                let mut copied = 0u64;
                let mut copy_sink = |chunk: &[u8]| -> Result<(), &'static str> {
                    copied += chunk.len() as u64;
                    sink(chunk)
                };
                if let Err(m) = cursor.stream_remaining_to(prefix, &mut copy_sink) {
                    err_ret!(format!("\n{prog}: {ifname}: {m}\n"));
                }
                total_out += copied;
                return DecodeStreamMeta {
                    total_in: cursor.total_read,
                    total_out,
                    exit_code: OK,
                    err_msg: None,
                    warn_msg: None,
                    first_orig_name,
                    first_mtime,
                    list_member: Some(GzipMemberMeta {
                        method: STORED,
                        crc: 0xFFFF_FFFF,
                        mtime: first_mtime,
                        header_bytes: 0,
                        orig_name: None,
                    }),
                    aborted: false,
                };
            }
            let m1 = m1_opt.unwrap();
            cursor.unread_bytes(&[m1]);
        } else if m0 == 0 && part_nb > 1 {
            loop {
                match cursor.read_byte() {
                    Ok(Some(0)) => continue,
                    Ok(Some(_)) => {
                        let _ = cursor.stream_remaining_to(&[], &mut |_| Ok(()));
                        return DecodeStreamMeta {
                            total_in: cursor.total_read,
                            total_out,
                            exit_code: WARNING,
                            err_msg: None,
                            warn_msg: Some(format!("\n{prog}: {ifname}: decompression OK, trailing garbage ignored\n")),
                            first_orig_name,
                            first_mtime,
                            list_member: last_member_meta,
                            aborted: false,
                        };
                    }
                    Ok(None) => {
                        let warn_msg = if verbose > 0 {
                            Some(format!("\n{prog}: {ifname}: decompression OK, trailing zero bytes ignored\n"))
                        } else {
                            None
                        };
                        return DecodeStreamMeta {
                            total_in: cursor.total_read,
                            total_out,
                            exit_code: if verbose > 0 { WARNING } else { OK },
                            err_msg: None,
                            warn_msg,
                            first_orig_name,
                            first_mtime,
                            list_member: last_member_meta,
                            aborted: false,
                        };
                    }
                    Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                }
            }
        }

        let m1 = match cursor.read_byte() {
            Ok(Some(b)) => b,
            Ok(None) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
            Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
        };

        if (m0 == 0x1F && m1 == 0x8B) || (m0 == 0x1F && m1 == 0x9E) {
            let mut hdr = [0u8; 10];
            hdr[0] = m0;
            hdr[1] = m1;
            match cursor.read_exact_into(&mut hdr[2..10]) {
                Ok(true) => {}
                Ok(false) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            }
            let mut hdr_crc = crc32_fast_update(0, &hdr);
            let mut hdr_len = 10usize;
            let method = hdr[2] as i32;
            if method != DEFLATED {
                err_ret!(format!("{prog}: {ifname}: unknown method {method} -- not supported\n"));
            }
            let flags = hdr[3];
            if (flags & ENCRYPTED) != 0 {
                err_ret!(format!("{prog}: {ifname} is encrypted -- not supported\n"));
            }
            if (flags & RESERVED) != 0 && force <= 1 {
                err_ret!(format!("{prog}: {ifname} has flags 0x{flags:x} -- not supported\n"));
            }
            let stamp = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            if stamp != 0 && (!no_time || list) && part_nb == 1 {
                first_mtime = Some(stamp);
            }
            if (flags & EXTRA_FIELD) != 0 {
                let mut el = [0u8; 2];
                match cursor.read_exact_into(&mut el) {
                    Ok(true) => {}
                    Ok(false) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
                    Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                }
                hdr_crc = crc32_fast_update(hdr_crc, &el);
                let elen = u16::from_le_bytes(el) as usize;
                let mut extra = vec![0u8; elen];
                match cursor.read_exact_into(&mut extra) {
                    Ok(true) => {}
                    Ok(false) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
                    Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                }
                hdr_crc = crc32_fast_update(hdr_crc, &extra);
                hdr_len += 2 + elen;
            }
            if (flags & ORIG_NAME) != 0 {
                let mut name_buf = Vec::new();
                loop {
                    let b = match cursor.read_byte() {
                        Ok(Some(v)) => v,
                        Ok(None) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
                        Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                    };
                    hdr_crc = crc32_fast_update(hdr_crc, &[b]);
                    hdr_len += 1;
                    if b == 0 {
                        break;
                    }
                    name_buf.push(b);
                }
                if (!no_name && (!to_stdout || list)) && part_nb == 1 {
                    first_orig_name = Some(short_program_name(&name_buf).to_vec());
                }
            }
            if (flags & COMMENT) != 0 {
                loop {
                    let b = match cursor.read_byte() {
                        Ok(Some(v)) => v,
                        Ok(None) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
                        Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                    };
                    hdr_crc = crc32_fast_update(hdr_crc, &[b]);
                    hdr_len += 1;
                    if b == 0 {
                        break;
                    }
                }
            }
            if (flags & HEADER_CRC) != 0 {
                let mut hc = [0u8; 2];
                match cursor.read_exact_into(&mut hc) {
                    Ok(true) => {}
                    Ok(false) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
                    Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                }
                hdr_len += 2;
                let calc16 = (hdr_crc & 0xFFFF) as u16;
                let got16 = u16::from_le_bytes(hc);
                if calc16 != got16 && force <= 1 {
                    err_ret!(format!(
                        "{prog}: {ifname}: header checksum 0x{got16:04x} != computed checksum 0x{calc16:04x}\n"
                    ));
                }
            }
            if part_nb == 1 {
                first_header_bytes = hdr_len + 8;
            }
            if !header_notified {
                header_notified = true;
                if let Err(err_opt) = on_first_header(first_orig_name.as_deref(), first_mtime) {
                    return DecodeStreamMeta {
                        total_in: cursor.total_read,
                        total_out,
                        exit_code: if err_opt.is_some() { ERROR } else { WARNING },
                        err_msg: err_opt,
                        warn_msg: None,
                        first_orig_name,
                        first_mtime,
                        list_member: None,
                        aborted: true,
                    };
                }
            }
            let active_budget = if list { None } else { Some(&mut *budget) };
            let (calc_crc, member_out) = match inflate_deflate_stream(&mut cursor, sink, active_budget) {
                Ok(v) => v,
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            };
            let mut trailer = [0u8; 8];
            match cursor.read_exact_into(&mut trailer) {
                Ok(true) => {}
                Ok(false) => err_ret!(format!("\n{prog}: {ifname}: unexpected end of file\n")),
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            }
            let orig_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
            let orig_len = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
            if calc_crc != orig_crc {
                err_ret!(format!("\n{prog}: {ifname}: invalid compressed data--crc error\n"));
            }
            if (member_out as u32) != orig_len {
                err_ret!(format!("\n{prog}: {ifname}: invalid compressed data--length error\n"));
            }
            total_out += member_out;
            last_member_meta = Some(GzipMemberMeta {
                method: DEFLATED,
                crc: orig_crc,
                mtime: first_mtime,
                header_bytes: first_header_bytes,
                orig_name: first_orig_name.clone(),
            });
        } else if part_nb == 1 && m0 == b'P' && m1 == b'K' {
            let mut p2 = [0u8; 2];
            let ok2 = match cursor.read_exact_into(&mut p2) {
                Ok(v) => v,
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            };
            if ok2 && p2 == *b"\x03\x04" {
                let all = match cursor.read_remaining(&[m0, m1, p2[0], p2[1]]) {
                    Ok(v) => v,
                    Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
                };
                return decode_zip_bytes(
                    &all,
                    force,
                    to_stdout,
                    list,
                    first_orig_name,
                    first_mtime,
                    ifname,
                    prog,
                    on_first_header,
                    sink,
                );
            }
            err_ret!(format!("\n{prog}: {ifname}: not in gzip format\n"));
        } else if (part_nb == 1 && m0 == 0x1F && m1 == 0x9D)
            || (m0 == 0x1F && m1 == 0x1E)
            || (part_nb == 1 && m0 == 0x1F && m1 == 0xA0)
        {
            let method = if m1 == 0x9D {
                COMPRESSED
            } else if m1 == 0x1E {
                PACKED
            } else {
                LZHED
            };
            let all = match cursor.read_remaining(&[m0, m1]) {
                Ok(v) => v,
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            };
            let dec = match method {
                COMPRESSED => decode_lzw(&all, 2),
                PACKED => decode_pack(&all, 2),
                _ => decode_lzh(&all, 2),
            };
            let dec = match dec {
                Ok(d) => d,
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            };
            if budget
                .record_io_and_check_ratio(all.len() as u64, dec.len() as u64)
                .is_err()
            {
                err_ret!(format!(
                    "\n{prog}: {ifname}: decompression expansion ratio exceeds safety limit\n"
                ));
            }
            if !header_notified {
                if let Err(err_opt) = on_first_header(first_orig_name.as_deref(), first_mtime) {
                    return DecodeStreamMeta {
                        total_in: cursor.total_read,
                        total_out,
                        exit_code: if err_opt.is_some() { ERROR } else { WARNING },
                        err_msg: err_opt,
                        warn_msg: None,
                        first_orig_name,
                        first_mtime,
                        list_member: None,
                        aborted: true,
                    };
                }
            }
            if let Err(m) = sink(&dec) {
                err_ret!(format!("\n{prog}: {ifname}: {m}\n"));
            }
            total_out += dec.len() as u64;
            return DecodeStreamMeta {
                total_in: cursor.total_read,
                total_out,
                exit_code: OK,
                err_msg: None,
                warn_msg: None,
                first_orig_name,
                first_mtime,
                list_member: Some(GzipMemberMeta {
                    method,
                    crc: 0xFFFF_FFFF,
                    mtime: first_mtime,
                    header_bytes: 0,
                    orig_name: None,
                }),
                aborted: false,
            };
        } else if part_nb == 1 {
            err_ret!(format!("\n{prog}: {ifname}: not in gzip format\n"));
        } else {
            let _ = cursor.stream_remaining_to(&[], &mut |_| Ok(()));
            return DecodeStreamMeta {
                total_in: cursor.total_read,
                total_out,
                exit_code: WARNING,
                err_msg: None,
                warn_msg: Some(format!("\n{prog}: {ifname}: decompression OK, trailing garbage ignored\n")),
                first_orig_name,
                first_mtime,
                list_member: last_member_meta,
                aborted: false,
            };
        }
    }

    DecodeStreamMeta {
        total_in: cursor.total_read,
        total_out,
        exit_code: OK,
        err_msg: None,
        warn_msg: None,
        first_orig_name,
        first_mtime,
        list_member: last_member_meta,
        aborted: false,
    }
}

fn decode_gzip_container(
    src: &[u8],
    force: usize,
    to_stdout: bool,
    list: bool,
    no_time: bool,
    no_name: bool,
    verbose: usize,
    ifname: &str,
    prog: &str,
) -> DecodeStreamOutput {
    let mut pos = 0usize;
    let mut reader = |dst: &mut [u8]| -> Result<usize, i32> {
        let avail = src.len() - pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&src[pos..pos + n]);
        pos += n;
        Ok(n)
    };
    let mut out = Vec::new();
    let mut on_hdr = |_: Option<&[u8]>, _: Option<u32>| Ok(());
    let mut sink = |chunk: &[u8]| -> Result<(), &'static str> {
        out.extend_from_slice(chunk);
        Ok(())
    };
    let mut budget = rustbox_core::limits::ResourceBudget::archive_default();
    let meta = decode_gzip_reader(
        &mut reader,
        force,
        to_stdout,
        list,
        no_time,
        no_name,
        verbose,
        ifname,
        prog,
        &mut budget,
        &mut on_hdr,
        &mut sink,
    );
    DecodeStreamOutput {
        bytes: out,
        exit_code: meta.exit_code,
        err_msg: meta.err_msg,
        list_member: meta.list_member,
    }
}

pub fn gzip_decompress_bytes(input: &[u8]) -> Result<Vec<u8>, ()> {
    let res = decode_gzip_container(input, 0, true, false, true, true, 0, "input", "gzip");
    if res.exit_code == ERROR {
        Err(())
    } else {
        Ok(res.bytes)
    }
}

// ---------- GNU Gzip 1.14 CLI Helpers ----------

fn read_all_stdin(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn write_all_stdout(sys: &mut dyn Sys, data: &[u8]) -> Result<(), i32> {
    sys.write_stdout(data)?;
    sys.flush_stdout()
}

fn format_ratio(num: i64, den: i64) -> String {
    if den == 0 {
        return "  0.0%".into();
    }
    let pct = 100.0 * (num as f64) / (den as f64);
    format!("{pct:5.1}%")
}

fn format_month_day_time(secs: u32) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{} {:2} {:02}:{:02}", MONTHS[(m as usize) - 1], d, hour, min)
}

fn get_gzip_suffix(name: &[u8], z_suffix: &[u8]) -> Option<usize> {
    let mut known: Vec<Vec<u8>> = Vec::new();
    let builtins: [&[u8]; 7] = [b".gz", b".z", b".taz", b".tgz", b"-gz", b"-z", b"_z"];
    let z_low: Vec<u8> = z_suffix.iter().map(|b| b.to_ascii_lowercase()).collect();
    let suffix_of_builtin = builtins.iter().any(|b| {
        b.len() > z_low.len() && b[b.len() - z_low.len()..] == z_low[..]
    });
    if !suffix_of_builtin {
        known.push(z_low.clone());
    }
    for b in builtins {
        known.push(b.to_vec());
    }
    if suffix_of_builtin {
        known.push(z_low);
    }

    let low_name: Vec<u8> = name.iter().map(|b| b.to_ascii_lowercase()).collect();
    for suf in known {
        let s = suf.len();
        if low_name.len() > s
            && low_name[low_name.len() - s - 1] != b'/'
            && low_name[low_name.len() - s..] == suf[..]
        {
            return Some(name.len() - s);
        }
    }
    None
}

fn split_env_args(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        while i < raw.len() && matches!(raw[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        let start = i;
        while i < raw.len() && !matches!(raw[i], b' ' | b'\t') {
            i += 1;
        }
        out.push(raw[start..i].to_vec());
    }
    out
}

fn emit_doc_or_fallback(sys: &mut dyn Sys, applet: &[u8], flag: &[u8], prog: &[u8]) -> Option<i32> {
    if let Some((rc, full_prog, out, err)) = lookup_wave31_doc(applet, flag) {
        let out_b = apply_prog_subst(&out, prog, full_prog);
        let err_b = apply_prog_subst(&err, prog, full_prog);
        if !out_b.is_empty() && write_all_stdout(sys, &out_b).is_err() {
            let err_rc = if matches!(
                applet,
                b"zcmp" | b"zdiff" | b"zgrep" | b"zegrep" | b"zfgrep"
            ) {
                2
            } else {
                1
            };
            return Some(err_rc);
        }
        if !err_b.is_empty() {
            let _ = sys.write_stderr(&err_b);
        }
        return Some(rc);
    }
    None
}

fn is_zstd_magic4(hdr: &[u8]) -> bool {
    if hdr.len() < 4 {
        return false;
    }
    let m = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    m == 0xFD2F_B528 || (0x184D_2A50..=0x184D_2A5F).contains(&m)
}

struct GzipState {
    is_zcat: bool,
    decompress: bool,
    to_stdout: bool,
    force: usize,
    keep: bool,
    no_name: Option<bool>,
    no_time: Option<bool>,
    recursive: bool,
    list: bool,
    verbose: usize,
    quiet: bool,
    test: bool,
    rsync: bool,
    synchronous: bool,
    presume_input_tty: bool,
    maxbits: usize,
    level: u8,
    z_suffix: Vec<u8>,
    exit_code: i32,
    list_header_printed: bool,
    total_in: i64,
    total_out: i64,
    first_hdr_bytes: usize,
}

impl GzipState {
    fn set_warn(&mut self) {
        if self.exit_code == OK {
            self.exit_code = WARNING;
        }
    }

    fn emit_warn(&mut self, sys: &mut dyn Sys, msg: &str) {
        if !self.quiet {
            let _ = sys.write_stderr(msg.as_bytes());
        }
        self.set_warn();
    }

    fn process_dir(&mut self, sys: &mut dyn Sys, prog: &str, dir: &[u8]) {
        let entries = match sys.read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                let d_s = String::from_utf8_lossy(dir);
                let _ = sys.write_stderr(format!("{prog}: {d_s}: errno {e}\n").as_bytes());
                self.exit_code = ERROR;
                return;
            }
        };
        let mut names: Vec<Vec<u8>> = entries
            .into_iter()
            .filter(|(n, _)| n != b"." && n != b"..")
            .map(|(n, _)| n)
            .collect();
        names.sort();
        for name in names {
            let mut full = dir.to_vec();
            if !full.is_empty() && !full.ends_with(b"/") {
                full.push(b'/');
            }
            full.extend_from_slice(&name);
            self.treat_file(sys, prog, &full);
        }
    }

    fn treat_stdin(&mut self, sys: &mut dyn Sys, prog: &str) {
        let fd_check = if self.decompress { 0 } else { 1 };
        if self.force == 0 && !self.list && (self.presume_input_tty || sys.is_tty(fd_check)) {
            if !self.quiet {
                let dir_word = if self.decompress { "read from" } else { "written to" };
                let de_word = if self.decompress { "de" } else { "" };
                let _ = sys.write_stderr(
                    format!(
                        "{prog}: compressed data not {dir_word} a terminal. Use -f to force {de_word}compression.\nFor help, type: {prog} -h\n"
                    )
                    .as_bytes(),
                );
            }
            self.exit_code = ERROR;
            return;
        }
        let st = sys.fstat_fd(0).ok();
        let mtime = match st {
            Some(s) if (s.mode & 0o170000) == 0o100000 && (!self.no_time.unwrap_or(false) || self.list) => {
                if !self.decompress && !self.no_time.unwrap_or(false)
                    && (s.mtime_sec <= 0 || s.mtime_sec > u32::MAX as i64)
                {
                    self.emit_warn(
                        sys,
                        &format!("{prog}: standard input: file timestamp out of range for gzip format\n"),
                    );
                }
                if s.mtime_sec > 0 && s.mtime_sec <= u32::MAX as i64 {
                    s.mtime_sec as u32
                } else {
                    0
                }
            }
            _ => 0,
        };
        if self.decompress {
            let mut prefix = [0u8; 4];
            let mut prefix_len = 0usize;
            if self.is_zcat {
                while prefix_len < 4 {
                    match sys.read_stdin(&mut prefix[prefix_len..]) {
                        Ok(0) => break,
                        Ok(n) => prefix_len += n,
                        Err(e) => {
                            let _ = sys.write_stderr(format!("{prog}: standard input: errno {e}\n").as_bytes());
                            self.exit_code = ERROR;
                            return;
                        }
                    }
                }
                if is_zstd_magic4(&prefix[..prefix_len]) {
                    let mut all = prefix[..prefix_len].to_vec();
                    let mut buf = [0u8; 32768];
                    loop {
                        match sys.read_stdin(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => all.extend_from_slice(&buf[..n]),
                            Err(e) => {
                                let _ = sys.write_stderr(format!("{prog}: standard input: errno {e}\n").as_bytes());
                                self.exit_code = ERROR;
                                return;
                            }
                        }
                    }
                    match crate::zstd_cmd::zstd_decompress_bytes(&all) {
                        Ok(dec) => {
                            if !self.test && !self.list && write_all_stdout(sys, &dec).is_err() {
                                self.exit_code = ERROR;
                            }
                        }
                        Err(e) => {
                            let _ = sys.write_stderr(format!("{prog}: standard input: {e}\n").as_bytes());
                            self.exit_code = ERROR;
                        }
                    }
                    return;
                }
            }
            let prefix_off = RefCell::new(0usize);
            let sys_cell = RefCell::new(sys);
            let write_err = RefCell::new(false);
            let mut read_fn = |buf: &mut [u8]| -> Result<usize, i32> {
                let mut off = prefix_off.borrow_mut();
                if *off < prefix_len && !buf.is_empty() {
                    let n = (prefix_len - *off).min(buf.len());
                    buf[..n].copy_from_slice(&prefix[*off..*off + n]);
                    *off += n;
                    return Ok(n);
                }
                sys_cell.borrow_mut().read_stdin(buf)
            };
            let mut on_hdr = |_: Option<&[u8]>, _: Option<u32>| Ok(());
            let do_write = !self.test && !self.list;
            let mut sink = |chunk: &[u8]| -> Result<(), &'static str> {
                if do_write && !chunk.is_empty() && sys_cell.borrow_mut().write_stdout(chunk).is_err() {
                    *write_err.borrow_mut() = true;
                    return Err("write error");
                }
                Ok(())
            };
            let mut budget = crate::security_gate::resource_budget_for_env(b"gzip", *sys_cell.borrow());
            let dec = decode_gzip_reader(
                &mut read_fn,
                self.force,
                true,
                self.list,
                self.no_time.unwrap_or(true),
                self.no_name.unwrap_or(true),
                self.verbose,
                "stdin",
                prog,
                &mut budget,
                &mut on_hdr,
                &mut sink,
            );
            let sys = sys_cell.into_inner();
            if *write_err.borrow() || (do_write && sys.flush_stdout().is_err()) {
                self.exit_code = ERROR;
                return;
            }
            if let Some(err) = dec.err_msg {
                let _ = sys.write_stderr(err.as_bytes());
                self.exit_code = ERROR;
                return;
            }
            if let Some(w) = dec.warn_msg {
                self.emit_warn(sys, &w);
            }
            if self.list {
                if let Some(meta) = dec.list_member {
                    self.print_list_entry(
                        sys,
                        meta.method,
                        meta.crc,
                        meta.mtime.unwrap_or(mtime),
                        dec.total_in as i64,
                        dec.total_out as i64,
                        meta.header_bytes,
                        meta.orig_name.as_deref().unwrap_or(b"stdout"),
                    );
                }
                return;
            }
            if self.verbose > 0 && self.test {
                let _ = sys.write_stderr(b"stdin:\t OK\n");
            }
        } else {
            let sys_cell = RefCell::new(sys);
            let mut read_fn = |buf: &mut [u8]| -> Result<usize, i32> {
                sys_cell.borrow_mut().read_stdin(buf)
            };
            let mut write_fn = |chunk: &[u8]| -> Result<(), i32> {
                sys_cell.borrow_mut().write_stdout(chunk)
            };
            let res = gzip_compress_rw(self.level, mtime, None, self.rsync, &mut read_fn, &mut write_fn);
            let sys = sys_cell.into_inner();
            match res {
                Ok((total_in, total_out, hdr)) => {
                    if sys.flush_stdout().is_err() {
                        self.exit_code = ERROR;
                        return;
                    }
                    if self.verbose > 0 {
                        let ratio = format_ratio(
                            total_in as i64 - (total_out as i64 - hdr as i64),
                            total_in as i64,
                        );
                        let _ = sys.write_stderr(format!("stdin:\t{ratio}\n").as_bytes());
                    }
                }
                Err((true, _)) => {
                    self.exit_code = ERROR;
                }
                Err((false, e)) => {
                    let _ = sys.write_stderr(format!("{prog}: standard input: errno {e}\n").as_bytes());
                    self.exit_code = ERROR;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn print_list_entry(
        &mut self,
        sys: &mut dyn Sys,
        method: i32,
        crc: u32,
        mtime: u32,
        comp_len: i64,
        uncomp_len: i64,
        header_bytes: usize,
        out_name: &[u8],
    ) {
        if !self.list_header_printed {
            self.list_header_printed = true;
            if self.verbose > 0 && write_all_stdout(sys, b"method  crc     date  time  ").is_err() {
                self.exit_code = ERROR;
                return;
            }
            if !self.quiet
                && write_all_stdout(
                    sys,
                    format!("{:>19} {:>19}  ratio uncompressed_name\n", "compressed", "uncompressed").as_bytes(),
                )
                .is_err()
            {
                self.exit_code = ERROR;
                return;
            }
        }
        if self.verbose > 0 {
            let mname = match method {
                STORED => "store",
                COMPRESSED => "compr",
                PACKED => "pack ",
                LZHED => "lzh  ",
                DEFLATED => "defla",
                _ => "     ",
            };
            let dt = if mtime > 0 {
                format_month_day_time(mtime)
            } else {
                String::from("??? ?? ??:??")
            };
            if write_all_stdout(sys, format!("{mname:5} {crc:08x} {dt} ").as_bytes()).is_err() {
                self.exit_code = ERROR;
                return;
            }
        }
        let ratio = format_ratio(uncomp_len - (comp_len - header_bytes as i64), uncomp_len);
        if self.total_in >= 0 {
            self.total_in += comp_len;
        }
        if self.total_out >= 0 {
            self.total_out += uncomp_len;
        }
        self.first_hdr_bytes = header_bytes;
        let oname = String::from_utf8_lossy(out_name);
        if write_all_stdout(
            sys,
            format!("{comp_len:19} {uncomp_len:19} {ratio} {oname}\n").as_bytes(),
        )
        .is_err()
        {
            self.exit_code = ERROR;
        }
    }

    fn open_output_target(
        &mut self,
        sys: &mut dyn Sys,
        prog: &str,
        out_path: &[u8],
    ) -> Result<i32, bool> {
        let out_str = String::from_utf8_lossy(out_path);
        if self.force == 0 && sys.stat(out_path, false).is_ok() {
            let _ = sys.write_stderr(format!("{prog}: {out_str} already exists;").as_bytes());
            let mut ok = false;
            if self.presume_input_tty || sys.is_tty(0) {
                let _ = sys.write_stderr(b" do you wish to overwrite (y or n)? ");
                let mut ans = [0u8; 64];
                if let Ok(n) = sys.read_stdin(&mut ans) {
                    if n > 0 && matches!(ans[0], b'y' | b'Y') {
                        ok = true;
                    }
                }
            }
            if !ok {
                let _ = sys.write_stderr(b"\tnot overwritten\n");
                self.set_warn();
                return Err(false);
            }
        }
        let _ = sys.unlink(out_path);
        match sys.open_create_mode(out_path, 0o600, true, true) {
            Ok(fd) => Ok(fd),
            Err(e) => {
                let _ = sys.write_stderr(format!("{prog}: {out_str}: errno {e}\n").as_bytes());
                self.exit_code = ERROR;
                Err(true)
            }
        }
    }

    fn finalize_output_file(
        &self,
        sys: &mut dyn Sys,
        fd: i32,
        in_path: &[u8],
        out_path: &[u8],
        in_stat: &rustbox_sys::FileStat,
        restored_mtime: Option<u32>,
    ) {
        if self.synchronous {
            let _ = sys.fsync_fd(fd, false);
        }
        let _ = sys.fchmod_fd(fd, in_stat.mode & 0o777);
        let _ = sys.close_fd(fd);
        let mtime_sec = restored_mtime.map(|m| m as i64).unwrap_or(in_stat.mtime_sec);
        let mtime_nsec = if restored_mtime.is_some() { 0 } else { in_stat.mtime_nsec };
        let _ = sys.utimensat_path(
            None,
            Some(out_path),
            Some([(in_stat.atime_sec, in_stat.atime_nsec), (mtime_sec, mtime_nsec)]),
            true,
        );
        if !self.keep {
            let _ = sys.unlink(in_path);
        }
    }

    fn treat_file(&mut self, sys: &mut dyn Sys, prog: &str, iname: &[u8]) {
        if iname == b"-" {
            let prev_stdout = self.to_stdout;
            self.treat_stdin(sys, prog);
            self.to_stdout = prev_stdout;
            return;
        }
        let follow = self.to_stdout || self.force > 0;
        let mut actual_name = iname.to_vec();
        let st = match sys.stat(&actual_name, follow) {
            Ok(s) => s,
            Err(_) if self.decompress && get_gzip_suffix(&actual_name, &self.z_suffix).is_none() => {
                let mut found = None;
                let mut cands: Vec<Vec<u8>> = vec![self.z_suffix.clone()];
                if self.z_suffix != b".gz" {
                    cands.push(b".gz".to_vec());
                }
                for extra in [b".z".as_slice(), b"-z".as_slice(), b".Z".as_slice()] {
                    cands.push(extra.to_vec());
                }
                for suf in cands {
                    let mut p = iname.to_vec();
                    p.extend_from_slice(&suf);
                    if let Ok(s) = sys.stat(&p, follow) {
                        actual_name = p;
                        found = Some(s);
                        break;
                    }
                }
                if let Some(s) = found {
                    s
                } else {
                    let shown = format!("{}{}", String::from_utf8_lossy(iname), String::from_utf8_lossy(&self.z_suffix));
                    let _ = sys.write_stderr(format!("{prog}: {shown}: No such file or directory\n").as_bytes());
                    self.exit_code = ERROR;
                    return;
                }
            }
            Err(_) => {
                let s_name = String::from_utf8_lossy(iname);
                let _ = sys.write_stderr(format!("{prog}: {s_name}: No such file or directory\n").as_bytes());
                self.exit_code = ERROR;
                return;
            }
        };

        let in_str = String::from_utf8_lossy(&actual_name).into_owned();
        if (st.mode & 0o170000) == 0o040000 {
            if self.recursive {
                self.process_dir(sys, prog, &actual_name);
                return;
            }
            self.emit_warn(sys, &format!("{prog}: {in_str} is a directory -- ignored\n"));
            return;
        }
        if !self.to_stdout {
            if (st.mode & 0o170000) != 0o100000 {
                self.emit_warn(
                    sys,
                    &format!("{prog}: {in_str} is not a directory or a regular file - ignored\n"),
                );
                return;
            }
            if (st.mode & 0o4000) != 0 {
                self.emit_warn(sys, &format!("{prog}: {in_str} is set-user-ID on execution - ignored\n"));
                return;
            }
            if (st.mode & 0o2000) != 0 {
                self.emit_warn(sys, &format!("{prog}: {in_str} is set-group-ID on execution - ignored\n"));
                return;
            }
            if self.force == 0 {
                if (st.mode & 0o1000) != 0 {
                    self.emit_warn(sys, &format!("{prog}: {in_str} has the sticky bit set - file ignored\n"));
                    return;
                }
                if st.nlink >= 2 {
                    let others = st.nlink - 1;
                    let plural = if others == 1 { "" } else { "s" };
                    self.emit_warn(
                        sys,
                        &format!("{prog}: {in_str} has {others} other link{plural} -- file ignored\n"),
                    );
                    return;
                }
            }
        }

        let mut ofname: Vec<u8> = if self.to_stdout && !self.test {
            b"stdout".to_vec()
        } else {
            let suf_pos = get_gzip_suffix(&actual_name, &self.z_suffix);
            if self.decompress {
                match suf_pos {
                    Some(idx) => {
                        let s_low: Vec<u8> = actual_name[idx..].iter().map(|b| b.to_ascii_lowercase()).collect();
                        let mut out = actual_name[..idx].to_vec();
                        if s_low == b".tgz" || s_low == b".taz" {
                            out.extend_from_slice(b".tar");
                        }
                        out
                    }
                    None => {
                        if !self.recursive && self.test {
                            actual_name.clone()
                        } else {
                            if self.verbose > 0 || (!self.recursive && !self.quiet) {
                                self.emit_warn(
                                    sys,
                                    &format!("{prog}: {in_str}: unknown suffix -- ignored\n"),
                                );
                            } else {
                                self.set_warn();
                            }
                            return;
                        }
                    }
                }
            } else if suf_pos.is_some() && self.force == 0 {
                if self.verbose > 0 || (!self.recursive && !self.quiet) {
                    let suf = String::from_utf8_lossy(&actual_name[suf_pos.unwrap()..]);
                    let _ = sys.write_stderr(
                        format!("{prog}: {in_str} already has {suf} suffix -- unchanged\n").as_bytes(),
                    );
                }
                self.set_warn();
                return;
            } else {
                let mut out = actual_name.clone();
                out.extend_from_slice(&self.z_suffix);
                out
            }
        };

        let ifd = match sys.open_file_read(&actual_name) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = sys.write_stderr(format!("{prog}: {in_str}: errno {e}\n").as_bytes());
                self.exit_code = ERROR;
                return;
            }
        };

        let mtime_u32 = if st.mtime_sec > 0 && st.mtime_sec <= u32::MAX as i64 {
            st.mtime_sec as u32
        } else {
            0
        };

        if self.decompress {
            let mut prefix = [0u8; 4];
            let mut prefix_len = 0usize;
            if self.is_zcat {
                while prefix_len < 4 {
                    match sys.read_fd(ifd, &mut prefix[prefix_len..]) {
                        Ok(0) => break,
                        Ok(n) => prefix_len += n,
                        Err(e) => {
                            let _ = sys.close_fd(ifd);
                            let _ = sys.write_stderr(format!("{prog}: {in_str}: errno {e}\n").as_bytes());
                            self.exit_code = ERROR;
                            return;
                        }
                    }
                }
                if is_zstd_magic4(&prefix[..prefix_len]) {
                    let mut all = prefix[..prefix_len].to_vec();
                    let mut buf = [0u8; 32768];
                    loop {
                        match sys.read_fd(ifd, &mut buf) {
                            Ok(0) => break,
                            Ok(n) => all.extend_from_slice(&buf[..n]),
                            Err(e) => {
                                let _ = sys.close_fd(ifd);
                                let _ = sys.write_stderr(format!("{prog}: {in_str}: errno {e}\n").as_bytes());
                                self.exit_code = ERROR;
                                return;
                            }
                        }
                    }
                    let _ = sys.close_fd(ifd);
                    match crate::zstd_cmd::zstd_decompress_bytes(&all) {
                        Ok(dec) => {
                            if !self.test && !self.list && write_all_stdout(sys, &dec).is_err() {
                                self.exit_code = ERROR;
                            }
                        }
                        Err(e) => {
                            let _ = sys.write_stderr(format!("{prog}: {in_str}: {e}\n").as_bytes());
                            self.exit_code = ERROR;
                        }
                    }
                    return;
                }
            }
            let force = self.force;
            let to_stdout = self.to_stdout;
            let list = self.list;
            let test = self.test;
            let no_time = self.no_time.unwrap_or(true);
            let no_name = self.no_name.unwrap_or(true);
            let verbose = self.verbose;
            let presume_input_tty = self.presume_input_tty;
            let quiet = self.quiet;

            let prefix_off = RefCell::new(0usize);
            let sys_cell = RefCell::new(sys);
            let ofd_cell: RefCell<Option<i32>> = RefCell::new(None);
            let final_ofname = RefCell::new(ofname.clone());
            let write_err: RefCell<Option<i32>> = RefCell::new(None);
            let aborted_warn = RefCell::new(false);

            let mut read_fn = |buf: &mut [u8]| -> Result<usize, i32> {
                let mut off = prefix_off.borrow_mut();
                if *off < prefix_len && !buf.is_empty() {
                    let n = (prefix_len - *off).min(buf.len());
                    buf[..n].copy_from_slice(&prefix[*off..*off + n]);
                    *off += n;
                    return Ok(n);
                }
                sys_cell.borrow_mut().read_fd(ifd, buf)
            };
            let mut on_hdr = |orig: Option<&[u8]>, _: Option<u32>| -> Result<(), Option<String>> {
                if let Some(orig_name) = orig {
                    let mut of = final_ofname.borrow_mut();
                    let slash_idx = of.iter().rposition(|&b| b == b'/').map(|i| i + 1).unwrap_or(0);
                    of.truncate(slash_idx);
                    of.extend_from_slice(orig_name);
                }
                if !to_stdout && !list && !test {
                    let out_p = final_ofname.borrow().clone();
                    let out_str = String::from_utf8_lossy(&out_p);
                    let mut s = sys_cell.borrow_mut();
                    if force == 0 && s.stat(&out_p, false).is_ok() {
                        if !quiet {
                            let _ = s.write_stderr(format!("{prog}: {out_str} already exists;").as_bytes());
                        }
                        let mut ok = false;
                        if presume_input_tty || s.is_tty(0) {
                            if !quiet {
                                let _ = s.write_stderr(b" do you wish to overwrite (y or n)? ");
                            }
                            let mut ans = [0u8; 64];
                            if let Ok(n) = s.read_stdin(&mut ans) {
                                if n > 0 && matches!(ans[0], b'y' | b'Y') {
                                    ok = true;
                                }
                            }
                        }
                        if !ok {
                            if !quiet {
                                let _ = s.write_stderr(b"\tnot overwritten\n");
                            }
                            *aborted_warn.borrow_mut() = true;
                            return Err(None);
                        }
                    }
                    let _ = s.unlink(&out_p);
                    match s.open_create_mode(&out_p, 0o600, true, true) {
                        Ok(fd) => {
                            *ofd_cell.borrow_mut() = Some(fd);
                        }
                        Err(e) => {
                            return Err(Some(format!("{prog}: {out_str}: errno {e}\n")));
                        }
                    }
                }
                Ok(())
            };
            let mut sink = |chunk: &[u8]| -> Result<(), &'static str> {
                if list || test || chunk.is_empty() {
                    return Ok(());
                }
                if to_stdout {
                    if let Err(e) = sys_cell.borrow_mut().write_stdout(chunk) {
                        *write_err.borrow_mut() = Some(e);
                        return Err("write error");
                    }
                } else if let Some(fd) = *ofd_cell.borrow() {
                    if let Err(e) = sys_cell.borrow_mut().write_fd(fd, chunk) {
                        *write_err.borrow_mut() = Some(e);
                        return Err("write error");
                    }
                }
                Ok(())
            };

            let mut budget = crate::security_gate::resource_budget_for_env(b"gzip", *sys_cell.borrow());
            let dec = decode_gzip_reader(
                &mut read_fn,
                force,
                to_stdout,
                list,
                no_time,
                no_name,
                verbose,
                &in_str,
                prog,
                &mut budget,
                &mut on_hdr,
                &mut sink,
            );
            let sys = sys_cell.into_inner();
            let _ = sys.close_fd(ifd);
            ofname = final_ofname.into_inner();

            if dec.aborted {
                if let Some(err) = dec.err_msg {
                    let _ = sys.write_stderr(err.as_bytes());
                    self.exit_code = ERROR;
                } else if *aborted_warn.borrow() {
                    self.set_warn();
                }
                return;
            }
            if let Some(err) = dec.err_msg {
                if let Some(fd) = *ofd_cell.borrow() {
                    let _ = sys.close_fd(fd);
                    let _ = sys.unlink(&ofname);
                }
                if let Some(we) = *write_err.borrow() {
                    if !to_stdout {
                        let out_str = String::from_utf8_lossy(&ofname);
                        let _ = sys.write_stderr(format!("{prog}: {out_str}: errno {we}\n").as_bytes());
                    }
                } else {
                    let _ = sys.write_stderr(err.as_bytes());
                }
                self.exit_code = ERROR;
                return;
            }
            if self.list {
                if let Some(meta) = dec.list_member {
                    let mt = dec.first_mtime.unwrap_or(mtime_u32);
                    let comp_len = if st.size > 0 { st.size } else { dec.total_in as i64 };
                    self.print_list_entry(
                        sys,
                        meta.method,
                        meta.crc,
                        mt,
                        comp_len,
                        dec.total_out as i64,
                        meta.header_bytes,
                        &ofname,
                    );
                }
                return;
            }
            if let Some(w) = dec.warn_msg {
                self.emit_warn(sys, &w);
            }
            if self.test {
                if self.verbose > 0 {
                    let _ = sys.write_stderr(format!("{in_str}:\t OK\n").as_bytes());
                }
                return;
            }
            if self.to_stdout {
                if sys.flush_stdout().is_err() {
                    self.exit_code = ERROR;
                }
                return;
            }
            let ofd = match *ofd_cell.borrow() {
                Some(fd) => fd,
                None => match self.open_output_target(sys, prog, &ofname) {
                    Ok(fd) => fd,
                    Err(_) => return,
                },
            };
            self.finalize_output_file(sys, ofd, &actual_name, &ofname, &st, dec.first_mtime);
            if self.verbose > 0 {
                let hdr = dec.list_member.as_ref().map(|m| m.header_bytes as i64).unwrap_or(0);
                let ratio = format_ratio(
                    dec.total_out as i64 - (dec.total_in as i64 - hdr),
                    dec.total_out as i64,
                );
                let act = if self.keep { "created" } else { "replaced with" };
                let os = String::from_utf8_lossy(&ofname);
                let _ = sys.write_stderr(format!("{in_str}:\t{ratio} -- {act} {os}\n").as_bytes());
            }
        } else {
            let no_name = self.no_name.unwrap_or(false);
            let no_time = self.no_time.unwrap_or(false);
            if !no_time && (st.mtime_sec <= 0 || st.mtime_sec > u32::MAX as i64) {
                self.emit_warn(
                    sys,
                    &format!("{prog}: {in_str}: file timestamp out of range for gzip format\n"),
                );
            }
            let save_name = if no_name { None } else { Some(actual_name.as_slice()) };
            let comp_mtime = if no_time { 0 } else { mtime_u32 };

            if self.to_stdout {
                let sys_cell = RefCell::new(sys);
                let mut read_fn = |buf: &mut [u8]| -> Result<usize, i32> {
                    sys_cell.borrow_mut().read_fd(ifd, buf)
                };
                let mut write_fn = |chunk: &[u8]| -> Result<(), i32> {
                    sys_cell.borrow_mut().write_stdout(chunk)
                };
                let res = gzip_compress_rw(
                    self.level,
                    comp_mtime,
                    save_name,
                    self.rsync,
                    &mut read_fn,
                    &mut write_fn,
                );
                let sys = sys_cell.into_inner();
                let _ = sys.close_fd(ifd);
                match res {
                    Ok((total_in, total_out, hdr)) => {
                        if sys.flush_stdout().is_err() {
                            self.exit_code = ERROR;
                            return;
                        }
                        if self.verbose > 0 {
                            let ratio = format_ratio(
                                total_in as i64 - (total_out as i64 - hdr as i64),
                                total_in as i64,
                            );
                            let _ = sys.write_stderr(format!("{in_str}:\t{ratio} -- created stdout\n").as_bytes());
                        }
                    }
                    Err((true, _)) => {
                        self.exit_code = ERROR;
                    }
                    Err((false, e)) => {
                        let _ = sys.write_stderr(format!("{prog}: {in_str}: errno {e}\n").as_bytes());
                        self.exit_code = ERROR;
                    }
                }
                return;
            }

            let ofd = match self.open_output_target(sys, prog, &ofname) {
                Ok(fd) => fd,
                Err(_) => {
                    let _ = sys.close_fd(ifd);
                    return;
                }
            };
            let sys_cell = RefCell::new(sys);
            let mut read_fn = |buf: &mut [u8]| -> Result<usize, i32> {
                sys_cell.borrow_mut().read_fd(ifd, buf)
            };
            let mut write_fn = |chunk: &[u8]| -> Result<(), i32> {
                sys_cell.borrow_mut().write_fd(ofd, chunk)
            };
            let res = gzip_compress_rw(
                self.level,
                comp_mtime,
                save_name,
                self.rsync,
                &mut read_fn,
                &mut write_fn,
            );
            let sys = sys_cell.into_inner();
            let _ = sys.close_fd(ifd);
            match res {
                Ok((total_in, total_out, hdr)) => {
                    self.finalize_output_file(sys, ofd, &actual_name, &ofname, &st, None);
                    if self.verbose > 0 {
                        let ratio = format_ratio(
                            total_in as i64 - (total_out as i64 - hdr as i64),
                            total_in as i64,
                        );
                        let act = if self.keep { "created" } else { "replaced with" };
                        let os = String::from_utf8_lossy(&ofname);
                        let _ = sys.write_stderr(format!("{in_str}:\t{ratio} -- {act} {os}\n").as_bytes());
                    }
                }
                Err((is_write, e)) => {
                    let _ = sys.close_fd(ofd);
                    let _ = sys.unlink(&ofname);
                    if is_write {
                        let out_str = String::from_utf8_lossy(&ofname);
                        let _ = sys.write_stderr(format!("{prog}: {out_str}: errno {e}\n").as_bytes());
                    } else {
                        let _ = sys.write_stderr(format!("{prog}: {in_str}: errno {e}\n").as_bytes());
                    }
                    self.exit_code = ERROR;
                }
            }
        }
    }
}

fn run_gzip_core(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    default_decomp: bool,
    default_stdout: bool,
) -> i32 {
    let prog_b = short_program_name(program_name);
    let prog = if default_decomp || default_stdout {
        String::from("gzip")
    } else {
        String::from_utf8_lossy(prog_b).into_owned()
    };

    let mut st = GzipState {
        is_zcat: default_stdout,
        decompress: default_decomp,
        to_stdout: default_stdout,
        force: 0,
        keep: false,
        no_name: None,
        no_time: None,
        recursive: false,
        list: false,
        verbose: 0,
        quiet: false,
        test: false,
        rsync: false,
        synchronous: false,
        presume_input_tty: false,
        maxbits: 16,
        level: 6,
        z_suffix: b".gz".to_vec(),
        exit_code: OK,
        list_header_printed: false,
        total_in: 0,
        total_out: 0,
        first_hdr_bytes: 0,
    };

    if let Some(env_raw) = sys.env_var(b"GZIP") {
        for tok in split_env_args(&env_raw) {
            if tok == b"--rsyncable" {
                st.rsync = true;
            } else if tok == b"--synchronous" {
                st.synchronous = true;
            } else if tok == b"--fast" {
                st.level = 1;
            } else if tok == b"--best" {
                st.level = 9;
            } else if tok.starts_with(b"-") && !tok.starts_with(b"--") {
                for &ch in &tok[1..] {
                    if ch.is_ascii_digit() && ch != b'0' {
                        st.level = ch - b'0';
                    }
                }
            }
        }
    }

    let doc_key = if default_stdout {
        b"zcat".as_slice()
    } else if default_decomp {
        if prog_b == b"uncompress" {
            b"uncompress".as_slice()
        } else {
            b"gunzip".as_slice()
        }
    } else {
        b"gzip".as_slice()
    };

    let mut files: Vec<Vec<u8>> = Vec::new();
    let mut stop_opts = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if !stop_opts && a == b"--" {
            stop_opts = true;
        } else if !stop_opts && a.starts_with(b"--") {
            if a == b"--help" {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--help", program_name) {
                    return rc;
                }
            } else if a == b"--version" {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--version", program_name) {
                    return rc;
                }
            } else if a == b"--license" {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"-L", program_name) {
                    return rc;
                }
            } else if a == b"--ascii" {
                // accepted
            } else if a == b"--stdout" || a == b"--to-stdout" {
                st.to_stdout = true;
            } else if a == b"--decompress" || a == b"--uncompress" {
                st.decompress = true;
            } else if a == b"--force" {
                st.force += 1;
            } else if a == b"--keep" {
                st.keep = true;
            } else if a == b"--list" {
                st.list = true;
                st.decompress = true;
                st.test = true;
                st.to_stdout = true;
            } else if a == b"--no-name" {
                st.no_name = Some(true);
                st.no_time = Some(true);
            } else if a == b"--name" {
                st.no_name = Some(false);
                st.no_time = Some(false);
            } else if a == b"--quiet" || a == b"--silent" {
                st.quiet = true;
                st.verbose = 0;
            } else if a == b"--recursive" {
                st.recursive = true;
            } else if a == b"--rsyncable" {
                st.rsync = true;
            } else if a == b"--synchronous" {
                st.synchronous = true;
            } else if let Some(suf) = a.strip_prefix(b"--suffix=") {
                if suf.contains(&b'/') {
                    let _ = sys.write_stderr(format!("{prog}: suffix contains '/'\n").as_bytes());
                    return ERROR;
                }
                st.z_suffix = suf.to_vec();
            } else if a == b"--suffix" {
                idx += 1;
                if idx >= args.len() {
                    let _ = sys.write_stderr(
                        format!("{prog}: option '--suffix' requires an argument\nTry `{prog} --help' for more information.\n")
                            .as_bytes(),
                    );
                    return ERROR;
                }
                if args[idx].contains(&b'/') {
                    let _ = sys.write_stderr(format!("{prog}: suffix contains '/'\n").as_bytes());
                    return ERROR;
                }
                st.z_suffix = args[idx].to_vec();
            } else if a == b"--test" {
                st.test = true;
                st.decompress = true;
                st.to_stdout = true;
            } else if a == b"--verbose" {
                st.verbose += 1;
                st.quiet = false;
            } else if a == b"--fast" {
                st.level = 1;
            } else if a == b"--best" {
                st.level = 9;
            } else if a == b"--lzw" {
                let _ = sys.write_stderr(format!("{prog}: -Z not supported in this version\nTry `{prog} --help' for more information.\n").as_bytes());
                return ERROR;
            } else if a == b"---presume-input-tty" {
                st.presume_input_tty = true;
            } else if let Some(val) = a.strip_prefix(b"--bits=") {
                if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
                    let _ = sys.write_stderr(
                        format!("{prog}: -b operand is not an integer\nTry `{prog} --help' for more information.\n")
                            .as_bytes(),
                    );
                    return ERROR;
                }
                if let Some(bits) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()) {
                    st.maxbits = bits;
                }
            } else if a == b"--bits" {
                idx += 1;
                if idx >= args.len() {
                    let _ = sys.write_stderr(
                        format!("{prog}: option '--bits' requires an argument\nTry `{prog} --help' for more information.\n")
                            .as_bytes(),
                    );
                    return ERROR;
                }
                let val = args[idx];
                if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
                    let _ = sys.write_stderr(
                        format!("{prog}: -b operand is not an integer\nTry `{prog} --help' for more information.\n")
                            .as_bytes(),
                    );
                    return ERROR;
                }
                if let Some(bits) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()) {
                    st.maxbits = bits;
                }
            } else {
                let as_s = String::from_utf8_lossy(a);
                let _ = sys.write_stderr(
                    format!("{prog}: unrecognized option '{as_s}'\nTry `{prog} --help' for more information.\n")
                        .as_bytes(),
                );
                return ERROR;
            }
        } else if !stop_opts && a.starts_with(b"-") && a.len() > 1 {
            let mut j = 1usize;
            while j < a.len() {
                match a[j] {
                    b'a' => {}
                    b'b' => {
                        let val = if j + 1 < a.len() {
                            &a[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let _ = sys.write_stderr(
                                    format!("{prog}: option requires an argument -- 'b'\nTry `{prog} --help' for more information.\n")
                                        .as_bytes(),
                                );
                                return ERROR;
                            }
                            args[idx]
                        };
                        if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
                            let _ = sys.write_stderr(
                                format!("{prog}: -b operand is not an integer\nTry `{prog} --help' for more information.\n")
                                    .as_bytes(),
                            );
                            return ERROR;
                        }
                        if let Some(bits) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()) {
                            st.maxbits = bits;
                        }
                        break;
                    }
                    b'c' => st.to_stdout = true,
                    b'd' => st.decompress = true,
                    b'f' => st.force += 1,
                    b'h' | b'H' => {
                        if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--help", program_name) {
                            return rc;
                        }
                    }
                    b'k' => st.keep = true,
                    b'l' => {
                        st.list = true;
                        st.decompress = true;
                        st.test = true;
                        st.to_stdout = true;
                    }
                    b'L' => {
                        if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"-L", program_name) {
                            return rc;
                        }
                    }
                    b'm' => st.no_time = Some(true),
                    b'M' => st.no_time = Some(false),
                    b'n' => {
                        st.no_name = Some(true);
                        st.no_time = Some(true);
                    }
                    b'N' => {
                        st.no_name = Some(false);
                        st.no_time = Some(false);
                    }
                    b'q' => {
                        st.quiet = true;
                        st.verbose = 0;
                    }
                    b'r' => st.recursive = true,
                    b'S' => {
                        let suf = if j + 1 < a.len() {
                            &a[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let _ = sys.write_stderr(
                                    format!("{prog}: option requires an argument -- 'S'\nTry `{prog} --help' for more information.\n")
                                        .as_bytes(),
                                );
                                return ERROR;
                            }
                            args[idx]
                        };
                        if suf.contains(&b'/') {
                            let _ = sys.write_stderr(format!("{prog}: suffix contains '/'\n").as_bytes());
                            return ERROR;
                        }
                        st.z_suffix = suf.to_vec();
                        break;
                    }
                    b't' => {
                        st.test = true;
                        st.decompress = true;
                        st.to_stdout = true;
                    }
                    b'v' => {
                        st.verbose += 1;
                        st.quiet = false;
                    }
                    b'V' => {
                        if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--version", program_name) {
                            return rc;
                        }
                    }
                    b'1'..=b'9' => st.level = a[j] - b'0',
                    b'Z' => {
                        let _ = sys.write_stderr(format!("{prog}: -Z not supported in this version\nTry `{prog} --help' for more information.\n").as_bytes());
                        return ERROR;
                    }
                    bad => {
                        let ch = bad as char;
                        let _ = sys.write_stderr(
                            format!("{prog}: invalid option -- '{ch}'\nTry `{prog} --help' for more information.\n")
                                .as_bytes(),
                        );
                        return ERROR;
                    }
                }
                j += 1;
            }
        } else {
            files.push(a.to_vec());
        }
        idx += 1;
    }

    let _ = st.maxbits;
    if st.z_suffix.is_empty() || st.z_suffix.len() > 30 {
        let ss = String::from_utf8_lossy(&st.z_suffix);
        let _ = sys.write_stderr(format!("{prog}: invalid suffix '{ss}'\n").as_bytes());
        return ERROR;
    }

    if files.is_empty() {
        st.treat_stdin(sys, &prog);
    } else {
        for f in &files {
            st.treat_file(sys, &prog, f);
        }
    }

    if st.list && !st.quiet && files.len() > 1 && st.total_in > 0 && st.total_out > 0 {
        if st.verbose > 0 && write_all_stdout(sys, b"                            ").is_err() {
            st.exit_code = ERROR;
        }
        let ratio = format_ratio(
            st.total_out - (st.total_in - st.first_hdr_bytes as i64),
            st.total_out,
        );
        if write_all_stdout(
            sys,
            format!("{:19} {:19} {ratio} (totals)\n", st.total_in, st.total_out).as_bytes(),
        )
        .is_err()
        {
            st.exit_code = ERROR;
        }
    }
    st.exit_code
}

pub fn run_gzip(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_gzip_core(program_name, args, sys, false, false)
}

pub fn run_gunzip(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_gzip_core(program_name, args, sys, true, false)
}

pub fn run_zcat(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_gzip_core(program_name, args, sys, true, true)
}

pub fn run_uncompress(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_gzip_core(program_name, args, sys, true, false)
}

// ---------- Companion Scripts: zforce, zcmp, zdiff, zgrep, zegrep, zfgrep, zless, zmore, znew, gzexe ----------

pub fn run_zforce(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = String::from_utf8_lossy(program_name).into_owned();
    if args.is_empty() {
        let _ = sys.write_stderr(
            format!("{prog}: invalid number of operands; try `{prog} --help' for help\n").as_bytes(),
        );
        return ERROR;
    }
    let mut res = 0i32;
    for &a in args {
        if a.starts_with(b"--h") {
            if let Some(rc) = emit_doc_or_fallback(sys, b"zforce", b"--help", program_name) {
                return rc;
            }
        } else if a.starts_with(b"--v") {
            if let Some(rc) = emit_doc_or_fallback(sys, b"zforce", b"--version", program_name) {
                return rc;
            }
        }
        if get_gzip_suffix(a, b".gz").is_some() {
            continue;
        }
        let Ok(st) = sys.stat(a, true) else {
            let a_s = String::from_utf8_lossy(a);
            let _ = write_all_stdout(sys, format!("zforce: {a_s} not a file\n").as_bytes());
            res = 1;
            continue;
        };
        if (st.mode & 0o170000) != 0o100000 {
            let a_s = String::from_utf8_lossy(a);
            let _ = write_all_stdout(sys, format!("zforce: {a_s} not a file\n").as_bytes());
            res = 1;
            continue;
        }
        if let Ok(bytes) = sys.read_file(a) {
            let dec = decode_gzip_container(&bytes, 0, true, true, false, false, 0, "file", &prog);
            if dec.exit_code != ERROR
                && dec.list_member.as_ref().map(|m| m.method) == Some(DEFLATED)
            {
                let mut new_name = a.to_vec();
                new_name.extend_from_slice(b".gz");
                if sys.rename_noreplace(a, &new_name, false).is_ok() {
                    let a_s = String::from_utf8_lossy(a);
                    let n_s = String::from_utf8_lossy(&new_name);
                    let _ = write_all_stdout(sys, format!("{a_s} -- replaced with {n_s}\n").as_bytes());
                } else {
                    res = 1;
                }
            }
        } else {
            res = 1;
        }
    }
    res
}

fn is_gzip_ext(path: &[u8]) -> bool {
    get_gzip_suffix(path, b".gz").is_some()
}

fn replace_prog_basename(program_name: &[u8], new_base: &[u8]) -> Vec<u8> {
    if let Some(pos) = program_name.iter().rposition(|&c| c == b'/') {
        [&program_name[..=pos], new_base].concat()
    } else {
        new_base.to_vec()
    }
}

fn run_zcmp_or_zdiff(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    is_cmp: bool,
) -> i32 {
    let doc_key = if is_cmp { b"zcmp".as_slice() } else { b"zdiff".as_slice() };
    let zdiff_prog = if is_cmp {
        replace_prog_basename(program_name, b"zdiff")
    } else {
        program_name.to_vec()
    };
    let prog = String::from_utf8_lossy(&zdiff_prog).into_owned();

    let mut pass_opts: Vec<Vec<u8>> = Vec::new();
    let mut filesonly = false;
    let mut needop: Option<Vec<u8>> = None;
    let mut file1: Option<Vec<u8>> = None;
    let mut file2: Option<Vec<u8>> = None;

    for &arg in args {
        if !filesonly && needop.is_none() {
            if arg.starts_with(b"--h") {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--help", program_name) {
                    return rc;
                }
            } else if arg.starts_with(b"--v") {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--version", program_name) {
                    return rc;
                }
            } else if arg == b"--" {
                filesonly = true;
                continue;
            } else if arg.len() == 2 && arg[0] == b'-' && b"CDFISUWXx".contains(&arg[1]) {
                needop = Some(arg.to_vec());
                continue;
            } else if arg.len() > 1 && arg[0] == b'-' {
                pass_opts.push(arg.to_vec());
                continue;
            }
        }
        if let Some(op) = needop.take() {
            pass_opts.push(op);
            pass_opts.push(arg.to_vec());
            continue;
        }
        if arg.is_empty() {
            let _ = sys.write_stderr(format!("{prog}: empty file name\n").as_bytes());
            return 2;
        }
        if file1.is_none() {
            file1 = Some(arg.to_vec());
        } else if file2.is_none() {
            file2 = Some(arg.to_vec());
        } else {
            let a_s = String::from_utf8_lossy(arg);
            let _ = sys.write_stderr(format!("{prog}: extra operand '{a_s}'\n").as_bytes());
            return 2;
        }
    }
    if let Some(op) = needop {
        let op_s = String::from_utf8_lossy(&op);
        let _ = sys.write_stderr(format!("{prog}: option requires an argument -- {op_s}\n").as_bytes());
        return 2;
    }
    let Some(f1) = file1 else {
        let _ = sys.write_stderr(format!("{prog}: missing operand\n").as_bytes());
        return 2;
    };

    let (eff1, eff2, stdin_buf, vfiles) = match file2 {
        None => {
            let Some(suf_idx) = get_gzip_suffix(&f1, b".gz") else {
                let f1_s = String::from_utf8_lossy(&f1);
                let _ = sys.write_stderr(
                    format!("{prog}: {f1_s}: unknown compressed file extension\n").as_bytes(),
                );
                return 2;
            };
            let raw = match sys.read_file(&f1) {
                Ok(r) => r,
                Err(_) => return 2,
            };
            let dec = decode_gzip_container(&raw, 0, true, false, true, true, 0, &String::from_utf8_lossy(&f1), &prog);
            if dec.exit_code == ERROR {
                if let Some(m) = dec.err_msg {
                    let _ = sys.write_stderr(m.as_bytes());
                }
                return 2;
            }
            let base = f1[..suf_idx].to_vec();
            (b"-".to_vec(), base, Some(dec.bytes), Vec::new())
        }
        Some(f2) => {
            if f1 == b"-" && f2 == b"-" {
                let Ok(raw) = read_all_stdin(sys) else {
                    return 2;
                };
                let dec = decode_gzip_container(&raw, 1, true, false, true, true, 0, "stdin", &prog);
                if dec.exit_code == ERROR {
                    return 2;
                }
                (b"-".to_vec(), b"-".to_vec(), Some(dec.bytes), Vec::new())
            } else {
                let c1 = f1 == b"-" || is_gzip_ext(&f1);
                let c2 = f2 == b"-" || is_gzip_ext(&f2);
                let mut vf: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                let mut sin = None;
                let load_comp = |path: &[u8], sys: &mut dyn Sys| -> Result<Vec<u8>, i32> {
                    let raw = if path == b"-" {
                        read_all_stdin(sys).map_err(|_| 2)?
                    } else {
                        sys.read_file(path).map_err(|_| 2)?
                    };
                    let dec = decode_gzip_container(&raw, 1, true, false, true, true, 0, &String::from_utf8_lossy(path), &prog);
                    if dec.exit_code == ERROR {
                        if let Some(m) = dec.err_msg {
                            let _ = sys.write_stderr(m.as_bytes());
                        }
                        return Err(2);
                    }
                    Ok(dec.bytes)
                };
                if c1 && c2 {
                    let Ok(b1) = load_comp(&f1, sys) else { return 2; };
                    let Ok(b2) = load_comp(&f2, sys) else { return 2; };
                    let p1 = b"/dev/fd/5".to_vec();
                    vf.push((p1.clone(), b1));
                    sin = Some(b2);
                    (p1, b"-".to_vec(), sin, vf)
                } else {
                    if c1 {
                        let Ok(b) = load_comp(&f1, sys) else { return 2; };
                        sin = Some(b);
                    } else if sys.stat(&f1, true).is_err() {
                        return 2;
                    }
                    if c2 {
                        let Ok(b) = load_comp(&f2, sys) else { return 2; };
                        sin = Some(b);
                    } else if sys.stat(&f2, true).is_err() {
                        return 2;
                    }
                    let e1 = if c1 { b"-".to_vec() } else { f1 };
                    let e2 = if c2 { b"-".to_vec() } else { f2 };
                    (e1, e2, sin, vf)
                }
            }
        }
    };

    let mut overlay = OverlaySys::new(sys, stdin_buf, vfiles);
    let mut call_args: Vec<&[u8]> = pass_opts.iter().map(|v| v.as_slice()).collect();
    call_args.push(b"--");
    call_args.push(&eff1);
    call_args.push(&eff2);
    if is_cmp {
        crate::diffutils::run_cmp(b"cmp", &call_args, &mut overlay)
    } else {
        crate::diffutils::run_diff(b"diff", &call_args, &mut overlay)
    }
}

pub fn run_zcmp(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zcmp_or_zdiff(program_name, args, sys, true)
}

pub fn run_zdiff(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zcmp_or_zdiff(program_name, args, sys, false)
}

fn run_zgrep_mode(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys, mode: u8) -> i32 {
    let doc_key = match mode {
        1 => b"zegrep".as_slice(),
        2 => b"zfgrep".as_slice(),
        _ => b"zgrep".as_slice(),
    };
    let doc_prog: Vec<u8> = if mode == 0 {
        program_name.to_vec()
    } else {
        replace_prog_basename(program_name, b"zgrep")
    };
    let prog = String::from_utf8_lossy(&doc_prog).into_owned();

    let mut pass_args: Vec<Vec<u8>> = Vec::new();
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut have_pat = false;
    let mut files_with_matches = false;
    let mut files_without_matches = false;
    let mut no_filename = false;
    let mut with_filename = false;
    let mut need_arg: Option<Vec<u8>> = None;
    let mut stop = false;
    let mut pat_vfiles: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut cached_stdin: Option<Vec<u8>> = None;

    for &arg in args {
        if let Some(opt) = need_arg.take() {
            if opt == b"-f" || opt == b"--file" {
                have_pat = true;
                if arg == b"-" || arg == b"/dev/stdin" || arg == b"/dev/fd/0" {
                    let sdata = match cached_stdin.clone() {
                        Some(d) => d,
                        None => match read_all_stdin(sys) {
                            Ok(d) => {
                                cached_stdin = Some(d.clone());
                                d
                            }
                            Err(_) => return 2,
                        },
                    };
                    let vpath = b"/__rustbox_zgrep_pat__".to_vec();
                    pat_vfiles.push((vpath.clone(), sdata));
                    pass_args.push(opt);
                    pass_args.push(vpath);
                } else {
                    pass_args.push(opt);
                    pass_args.push(arg.to_vec());
                }
            } else {
                if opt == b"-e" || opt.starts_with(b"--reg") {
                    have_pat = true;
                }
                pass_args.push(opt);
                pass_args.push(arg.to_vec());
            }
            continue;
        }
        if !stop && arg == b"--" {
            stop = true;
            continue;
        }
        if !stop && arg.starts_with(b"--") {
            if arg == b"--help" {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--help", &doc_prog) {
                    return rc;
                }
            } else if arg == b"--version" {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--version", &doc_prog) {
                    return rc;
                }
            }
            let unsupported = arg.starts_with(b"--di")
                || arg.starts_with(b"--exc")
                || arg.starts_with(b"--inc")
                || arg.starts_with(b"--rec")
                || arg.starts_with(b"--nu");
            if unsupported {
                let a_s = String::from_utf8_lossy(arg);
                let _ = sys.write_stderr(format!("{prog}: {a_s}: option not supported\n").as_bytes());
                return 2;
            }
            if arg.starts_with(b"--with-file") {
                with_filename = true;
                continue;
            }
            if arg.starts_with(b"--no-f") {
                no_filename = true;
            }
            if arg.starts_with(b"--files-with-") {
                files_with_matches = true;
            }
            if arg.starts_with(b"--files-witho") {
                files_without_matches = true;
            }
            if matches!(
                arg,
                b"--file"
                    | b"--regexp"
                    | b"--label"
                    | b"--max-count"
                    | b"--binary-files"
                    | b"--context"
                    | b"--after-context"
                    | b"--before-context"
                    | b"--devices"
                    | b"--group-separator"
                    | b"--exclude-from"
            ) {
                need_arg = Some(arg.to_vec());
                continue;
            }
            if arg.starts_with(b"--regexp=") {
                have_pat = true;
            } else if let Some(fpath) = arg.strip_prefix(b"--file=") {
                have_pat = true;
                if fpath == b"-" || fpath == b"/dev/stdin" || fpath == b"/dev/fd/0" {
                    let sdata = match cached_stdin.clone() {
                        Some(d) => d,
                        None => match read_all_stdin(sys) {
                            Ok(d) => {
                                cached_stdin = Some(d.clone());
                                d
                            }
                            Err(_) => return 2,
                        },
                    };
                    let vpath = b"/__rustbox_zgrep_pat__".to_vec();
                    pat_vfiles.push((vpath.clone(), sdata));
                    pass_args.push(b"--file".to_vec());
                    pass_args.push(vpath);
                    continue;
                }
            }
            pass_args.push(arg.to_vec());
        } else if !stop && arg.starts_with(b"-") && arg.len() > 1 {
            let mut j = 1usize;
            while j < arg.len() {
                if arg[j].is_ascii_digit() {
                    let d_start = j;
                    while j < arg.len() && arg[j].is_ascii_digit() {
                        j += 1;
                    }
                    pass_args.push(b"-C".to_vec());
                    pass_args.push(arg[d_start..j].to_vec());
                    continue;
                }
                match arg[j] {
                    b'd' | b'r' | b'R' | b'z' | b'Z' => {
                        let ch = arg[j] as char;
                        let _ = sys.write_stderr(format!("{prog}: -{ch}: option not supported\n").as_bytes());
                        return 2;
                    }
                    b'H' => {
                        with_filename = true;
                    }
                    b'h' => {
                        no_filename = true;
                        pass_args.push(b"-h".to_vec());
                    }
                    b'l' => {
                        files_with_matches = true;
                        pass_args.push(b"-l".to_vec());
                    }
                    b'L' => {
                        files_without_matches = true;
                        pass_args.push(b"-L".to_vec());
                    }
                    b'A' | b'B' | b'C' | b'D' | b'X' | b'e' | b'f' | b'm' => {
                        let opt = vec![b'-', arg[j]];
                        if j + 1 < arg.len() {
                            let val = &arg[j + 1..];
                            if arg[j] == b'f' {
                                have_pat = true;
                                if val == b"-" || val == b"/dev/stdin" || val == b"/dev/fd/0" {
                                    let sdata = match cached_stdin.clone() {
                                        Some(d) => d,
                                        None => match read_all_stdin(sys) {
                                            Ok(d) => {
                                                cached_stdin = Some(d.clone());
                                                d
                                            }
                                            Err(_) => return 2,
                                        },
                                    };
                                    let vpath = b"/__rustbox_zgrep_pat__".to_vec();
                                    pat_vfiles.push((vpath.clone(), sdata));
                                    pass_args.push(opt);
                                    pass_args.push(vpath);
                                } else {
                                    pass_args.push(opt);
                                    pass_args.push(val.to_vec());
                                }
                            } else {
                                if arg[j] == b'e' {
                                    have_pat = true;
                                }
                                pass_args.push(opt);
                                pass_args.push(val.to_vec());
                            }
                        } else {
                            need_arg = Some(opt);
                        }
                        break;
                    }
                    ch => {
                        pass_args.push(vec![b'-', ch]);
                    }
                }
                j += 1;
            }
        } else {
            operands.push(arg.to_vec());
        }
    }
    if let Some(opt) = need_arg {
        let o_s = String::from_utf8_lossy(&opt);
        let _ = sys.write_stderr(format!("{prog}: {o_s} option requires an argument\n").as_bytes());
        return 2;
    }

    let mut op_idx = 0usize;
    if !have_pat {
        if operands.is_empty() {
            let _ = sys.write_stderr(
                format!("{prog}: missing pattern; try `{prog} --help' for help\n").as_bytes(),
            );
            return 2;
        }
        pass_args.push(b"-e".to_vec());
        pass_args.push(operands[0].clone());
        op_idx = 1;
    }

    let inputs: Vec<Vec<u8>> = if op_idx >= operands.len() {
        vec![b"-".to_vec()]
    } else {
        let rem = operands[op_idx..].to_vec();
        if rem.len() > 1 && !no_filename {
            with_filename = true;
        }
        rem
    };

    let mut res = 1i32;
    for inp in inputs {
        let raw = if inp == b"-" {
            match cached_stdin.take() {
                Some(d) => d,
                None => match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(_) => {
                        res = 2;
                        continue;
                    }
                },
            }
        } else {
            match sys.read_file(&inp) {
                Ok(d) => d,
                Err(_) => {
                    if get_gzip_suffix(&inp, b".gz").is_some() {
                        let s = String::from_utf8_lossy(&inp);
                        let _ = sys.write_stderr(format!("gzip: {s}: No such file or directory\n").as_bytes());
                        res = 2;
                        continue;
                    }
                    let with_gz = [inp.as_slice(), b".gz"].concat();
                    match sys.read_file(&with_gz) {
                        Ok(d) => d,
                        Err(_) => {
                            let s = String::from_utf8_lossy(&with_gz);
                            let _ = sys.write_stderr(format!("gzip: {s}: No such file or directory\n").as_bytes());
                            res = 2;
                            continue;
                        }
                    }
                }
            }
        };
        let dec = decode_gzip_container(&raw, 1, true, false, true, true, 0, &String::from_utf8_lossy(&inp), "gzip");
        let mut gzip_status = dec.exit_code;
        if let Some(err) = dec.err_msg {
            let _ = sys.write_stderr(err.as_bytes());
        }
        if gzip_status == WARNING {
            gzip_status = OK;
        } else if gzip_status == ERROR {
            gzip_status = 2;
        }

        let mut overlay = OverlaySys::new(sys, Some(dec.bytes), pat_vfiles.clone());
        let mut g_args: Vec<Vec<u8>> = Vec::new();
        if mode == 1 {
            g_args.push(b"-E".to_vec());
        } else if mode == 2 {
            g_args.push(b"-F".to_vec());
        }
        if files_with_matches || files_without_matches {
            g_args.push(b"-q".to_vec());
        } else {
            if with_filename {
                g_args.push(b"-H".to_vec());
            }
            if inp != b"-" {
                let mut lbl = b"--label=".to_vec();
                lbl.extend_from_slice(&inp);
                g_args.push(lbl);
            }
        }
        g_args.extend(pass_args.iter().cloned());
        let g_refs: Vec<&[u8]> = g_args.iter().map(|v| v.as_slice()).collect();
        let gr = crate::grep::run_grep(b"grep", &g_refs, &mut overlay);
        if files_with_matches && gr == 0 {
            let mut line = inp.clone();
            line.push(b'\n');
            if write_all_stdout(sys, &line).is_err() {
                res = 2;
            }
        } else if files_without_matches && gr == 1 {
            let mut line = inp.clone();
            line.push(b'\n');
            if write_all_stdout(sys, &line).is_err() {
                res = 2;
            }
        }
        let mut combined = if gr < gzip_status { gzip_status } else { gr };
        if files_without_matches {
            combined = if gr == 1 { 0 } else if gr == 0 { 1 } else { gr };
            if combined < gzip_status {
                combined = gzip_status;
            }
        }
        if combined <= 1 && res <= 1 {
            if combined < res {
                res = combined;
            }
        } else if res < combined {
            res = combined;
        }
    }
    res
}

pub fn run_zgrep(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zgrep_mode(program_name, args, sys, 0)
}

pub fn run_zegrep(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zgrep_mode(program_name, args, sys, 1)
}

pub fn run_zfgrep(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zgrep_mode(program_name, args, sys, 2)
}

fn run_zpager(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys, use_less: bool) -> i32 {
    let prog = String::from_utf8_lossy(program_name).into_owned();
    let doc_key = if use_less { b"zless".as_slice() } else { b"zmore".as_slice() };

    if use_less {
        if let Some(&first) = args.first() {
            if first == b"--help" {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--help", program_name) {
                    return rc;
                }
            } else if first == b"--version" {
                if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--version", program_name) {
                    return rc;
                }
            }
        }
        let mut files: Vec<&[u8]> = Vec::new();
        let mut stop = false;
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i];
            if !stop && arg == b"--" {
                stop = true;
                i += 1;
                continue;
            }
            if !stop && arg.starts_with(b"--") {
                if arg == b"--help" {
                    if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--help", program_name) {
                        return rc;
                    }
                } else if arg == b"--version" {
                    if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--version", program_name) {
                        return rc;
                    }
                }
                i += 1;
                continue;
            }
            if !stop && arg.starts_with(b"+") {
                if arg == b"+" && i + 1 < args.len() {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if !stop && arg.len() > 1 && arg[0] == b'-' {
                let mut skip_next = false;
                for (j, &ch) in arg[1..].iter().enumerate() {
                    if matches!(ch, b'p' | b'P' | b'x' | b'z' | b'b' | b'h' | b'j' | b'k' | b'o' | b'O' | b't' | b'T' | b'y') {
                        if j + 2 >= arg.len() && i + 1 < args.len() {
                            skip_next = true;
                        }
                        break;
                    }
                }
                i += if skip_next { 2 } else { 1 };
                continue;
            }
            files.push(arg);
            i += 1;
        }

        let mut vfiles: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut stdin_data = None;
        if files.is_empty() {
            let raw = read_all_stdin(sys).unwrap_or_default();
            let dec = decode_gzip_container(&raw, 1, true, false, true, true, 0, "-", "gzip");
            stdin_data = Some(dec.bytes);
        } else {
            for &f in &files {
                if f == b"-" {
                    if stdin_data.is_none() {
                        let raw = read_all_stdin(sys).unwrap_or_default();
                        let dec = decode_gzip_container(&raw, 1, true, false, true, true, 0, "-", "gzip");
                        stdin_data = Some(dec.bytes);
                    }
                } else if let Ok(raw) = sys.read_file(f) {
                    let dec = decode_gzip_container(&raw, 1, true, false, true, true, 0, &String::from_utf8_lossy(f), "gzip");
                    vfiles.push((f.to_vec(), dec.bytes));
                }
            }
        }
        let mut overlay = OverlaySys::new(sys, stdin_data, vfiles);
        return crate::less::run_less(b"less", args, &mut overlay);
    }

    let mut files: Vec<Vec<u8>> = Vec::new();
    let mut stop = false;
    for &arg in args {
        if !stop && arg == b"--" {
            stop = true;
            continue;
        }
        if !stop && arg.starts_with(b"--h") {
            if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--help", program_name) {
                return rc;
            }
        }
        if !stop && arg.starts_with(b"--v") {
            if let Some(rc) = emit_doc_or_fallback(sys, doc_key, b"--version", program_name) {
                return rc;
            }
        }
        if !stop && arg.starts_with(b"-") && arg.len() > 1 {
            let a_s = String::from_utf8_lossy(arg);
            let _ = sys.write_stderr(
                format!("{prog}: {a_s}: unknown option; try '{prog} --help' for help\n").as_bytes(),
            );
            return 1;
        } else {
            files.push(arg.to_vec());
        }
    }
    if files.is_empty() && sys.is_tty(0) {
        let _ = sys.write_stderr(
            format!("{prog}: missing operands; try '{prog} --help' for help\n").as_bytes(),
        );
        return 1;
    }
    if files.is_empty() {
        files.push(b"-".to_vec());
    }

    let mut combined = Vec::new();
    for f in &files {
        if files.len() > 1 {
            combined.extend_from_slice(b"::::::::::::::\n");
            combined.extend_from_slice(f);
            combined.extend_from_slice(b"\n::::::::::::::\n");
        }
        let raw = if f == b"-" {
            read_all_stdin(sys).unwrap_or_default()
        } else {
            match sys.read_file(f) {
                Ok(b) => b,
                Err(_) => {
                    let s = String::from_utf8_lossy(f);
                    let _ = sys.write_stderr(format!("{prog}: {s}: No such file or directory\n").as_bytes());
                    continue;
                }
            }
        };
        let dec = decode_gzip_container(&raw, 1, true, false, true, true, 0, &String::from_utf8_lossy(f), "gzip");
        combined.extend_from_slice(&dec.bytes);
    }

    let mut overlay = OverlaySys::new(sys, Some(combined), Vec::new());
    crate::more::run(b"more", &[], &mut overlay)
}

pub fn run_zless(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zpager(program_name, args, sys, true)
}

pub fn run_zmore(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zpager(program_name, args, sys, false)
}

pub fn run_znew(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = String::from_utf8_lossy(program_name).into_owned();
    let mut check = false;
    let mut keep_smaller = false;
    let mut level = 6u8;
    let mut force = false;
    let mut pipe = false;
    let mut files = Vec::new();
    let mut stop_opts = false;

    for &arg in args {
        if !stop_opts && arg == b"--help" {
            if let Some(rc) = emit_doc_or_fallback(sys, b"znew", b"--help", program_name) {
                return rc;
            }
        } else if !stop_opts && arg == b"--version" {
            if let Some(rc) = emit_doc_or_fallback(sys, b"znew", b"--version", program_name) {
                return rc;
            }
        } else if !stop_opts && arg.starts_with(b"-") && arg.len() > 1 {
            for &ch in &arg[1..] {
                match ch {
                    b't' => check = true,
                    b'K' => {
                        keep_smaller = true;
                        check = true;
                    }
                    b'f' => force = true,
                    b'9' => level = 9,
                    b'P' => pipe = true,
                    b'v' => {}
                    _ => {}
                }
            }
        } else {
            stop_opts = true;
            files.push(arg);
        }
    }
    if files.is_empty() {
        let _ = sys.write_stderr(
            format!("{prog}: invalid number of operands; try `{prog} --help' for help\n").as_bytes(),
        );
        return 1;
    }

    let mut res = 0i32;
    for f in files {
        let base = f.strip_suffix(b".Z").unwrap_or(f);
        let mut zpath = base.to_vec();
        zpath.extend_from_slice(b".Z");
        let Ok(st) = sys.stat(&zpath, true) else {
            let s = String::from_utf8_lossy(&zpath);
            let _ = write_all_stdout(sys, format!("{s} not found\n").as_bytes());
            res = 1;
            continue;
        };
        let Ok(raw) = sys.read_file(&zpath) else {
            res = 1;
            continue;
        };
        let dec = decode_gzip_container(&raw, 0, true, false, false, false, 0, &String::from_utf8_lossy(&zpath), &prog);
        if dec.exit_code == ERROR {
            let s = String::from_utf8_lossy(&zpath);
            let _ = write_all_stdout(sys, format!("error while uncompressing {s}\n").as_bytes());
            res = 1;
            continue;
        }
        let mtime = if st.mtime_sec > 0 && st.mtime_sec <= u32::MAX as i64 {
            st.mtime_sec as u32
        } else {
            0
        };
        let (hdr_mtime, hdr_name) = if pipe {
            (0, None)
        } else {
            (mtime, Some(base))
        };
        let comp = gzip_compress_stream(&dec.bytes, level, hdr_mtime, hdr_name, false);
        let old_blocks = (raw.len() + 1023) / 1024;
        let new_blocks = (comp.len() + 1023) / 1024;
        let mut gzpath = base.to_vec();
        gzpath.extend_from_slice(b".gz");
        if keep_smaller && old_blocks < new_blocks {
            let zs = String::from_utf8_lossy(&zpath);
            let gs = String::from_utf8_lossy(&gzpath);
            let _ = write_all_stdout(sys, format!("{zs} smaller than {gs} -- unchanged\n").as_bytes());
            continue;
        }
        if !force && sys.stat(&gzpath, false).is_ok() {
            res = 1;
            continue;
        }
        if check && gzip_decompress_bytes(&comp).is_err() {
            res = 1;
            continue;
        }
        let _ = sys.unlink(&gzpath);
        let Ok(fd) = sys.open_create_mode(&gzpath, st.mode & 0o777, true, true) else {
            res = 1;
            continue;
        };
        if sys.write_fd(fd, &comp).is_err() {
            let _ = sys.close_fd(fd);
            let _ = sys.unlink(&gzpath);
            res = 1;
            continue;
        }
        let _ = sys.fchmod_fd(fd, st.mode & 0o777);
        let _ = sys.close_fd(fd);
        let _ = sys.utimensat_path(
            None,
            Some(&gzpath),
            Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]),
            true,
        );
        let _ = sys.unlink(&zpath);
    }
    res
}

const GZEXE_HEADER: &[u8] = b"#!/bin/bash\nskip=49\n\ntab='\t'\nnl='\n'\nIFS=\" $tab$nl\"\n\numask=`umask`\numask 77\n\ngztmpdir=\ntrap 'res=$?\n  test -n \"$gztmpdir\" && rm -fr \"$gztmpdir\"\n  (exit $res); exit $res\n' 0 1 2 3 5 10 13 15\n\ncase $TMPDIR in\n  / | /*/) ;;\n  /*) TMPDIR=$TMPDIR/;;\n  *) TMPDIR=/tmp/;;\nesac\nif command -v mktemp >/dev/null 2>&1; then\n  gztmpdir=`mktemp -d \"${TMPDIR}gztmpXXXXXXXXX\"`\nelse\n  gztmpdir=${TMPDIR}gztmp$$; mkdir $gztmpdir\nfi || { (exit 127); exit 127; }\n\ngztmp=$gztmpdir/$0\ncase $0 in\n-* | */*'\n') mkdir -p \"$gztmp\" && rm -r \"$gztmp\";;\n*/*) gztmp=$gztmpdir/`basename \"$0\"`;;\nesac || { (exit 127); exit 127; }\n\ncase `printf 'X\\n' | tail -n +1 2>/dev/null` in\nX) tail_n=-n;;\n*) tail_n=;;\nesac\nif tail $tail_n +$skip <\"$0\" | gzip -cd > \"$gztmp\"; then\n  umask $umask\n  chmod 700 \"$gztmp\"\n  (sleep 5; rm -fr \"$gztmpdir\") 2>/dev/null &\n  \"$gztmp\" ${1+\"$@\"}; res=$?\nelse\n  printf >&2 '%s\\n' \"Cannot decompress $0\"\n  (exit 127); res=127\nfi; exit $res\n";

pub fn run_gzexe(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = String::from_utf8_lossy(program_name).into_owned();
    let mut decomp = false;
    let mut files = Vec::new();
    let mut stop = false;
    for &a in args {
        if !stop && a == b"-d" {
            decomp = true;
        } else if !stop && a.starts_with(b"--h") {
            if let Some(rc) = emit_doc_or_fallback(sys, b"gzexe", b"--help", program_name) {
                return rc;
            }
        } else if !stop && a.starts_with(b"--v") {
            if let Some(rc) = emit_doc_or_fallback(sys, b"gzexe", b"--version", program_name) {
                return rc;
            }
        } else if !stop && a == b"--" {
            stop = true;
        } else {
            stop = true;
            files.push(a);
        }
    }
    if files.is_empty() {
        let _ = sys.write_stderr(
            format!("{prog}: missing operand\nTry `{prog} --help' for more information.\n").as_bytes(),
        );
        return 1;
    }

    let mut res = 0i32;
    for f in files {
        let f_s = String::from_utf8_lossy(f);
        let Ok(st) = sys.stat(f, true) else {
            let _ = sys.write_stderr(format!("{prog}: {f_s} is not a readable regular file\n").as_bytes());
            continue;
        };
        if (st.mode & 0o170000) != 0o100000 {
            let _ = sys.write_stderr(format!("{prog}: {f_s} is not a readable regular file\n").as_bytes());
            continue;
        }
        if (st.mode & 0o4000) != 0 {
            let _ = sys.write_stderr(format!("{prog}: {f_s} has setuid permission, unchanged\n").as_bytes());
            continue;
        }
        if (st.mode & 0o2000) != 0 {
            let _ = sys.write_stderr(format!("{prog}: {f_s} has setgid permission, unchanged\n").as_bytes());
            continue;
        }
        let bname = short_program_name(f);
        if matches!(
            bname,
            b"basename"
                | b"bash"
                | b"cat"
                | b"chmod"
                | b"cp"
                | b"dirname"
                | b"expr"
                | b"gzip"
                | b"ln"
                | b"mkdir"
                | b"mktemp"
                | b"mv"
                | b"printf"
                | b"rm"
                | b"sed"
                | b"sh"
                | b"sleep"
                | b"test"
                | b"tail"
        ) {
            let _ = sys.write_stderr(format!("{prog}: {f_s} might depend on itself\n").as_bytes());
            continue;
        }
        let Ok(raw) = sys.read_file(f) else {
            res = 1;
            continue;
        };
        let mut lines = raw.split(|&b| b == b'\n');
        let _line1 = lines.next();
        let line2 = lines.next().unwrap_or(&[]);
        let existing_skip = line2.strip_prefix(b"skip=").and_then(|d| {
            if !d.is_empty() && d.len() <= 3 && d.iter().all(|c| c.is_ascii_digit()) {
                let mut v = 0usize;
                for &c in d {
                    v = v * 10 + (c - b'0') as usize;
                }
                Some(v)
            } else {
                None
            }
        });
        let new_bytes = if !decomp {
            if existing_skip.is_some() {
                let _ = sys.write_stderr(format!("{prog}: {f_s} is already gzexe'd\n").as_bytes());
                continue;
            }
            let comp = gzip_compress_stream(&raw, 9, st.mtime_sec as u32, Some(f), false);
            let hdr = 10 + short_program_name(f).len() + 1 + 8;
            let ratio = format_ratio(
                raw.len() as i64 - (comp.len() as i64 - hdr as i64),
                raw.len() as i64,
            );
            let _ = sys.write_stderr(format!("{f_s}:\t{ratio} -- replaced with stdout\n").as_bytes());
            let mut buf = Vec::with_capacity(GZEXE_HEADER.len() + comp.len());
            buf.extend_from_slice(GZEXE_HEADER);
            buf.extend_from_slice(&comp);
            buf
        } else {
            let skip = existing_skip.unwrap_or(44);
            let mut offset = 0usize;
            let mut line_no = 1usize;
            while line_no < skip && offset < raw.len() {
                if raw[offset] == b'\n' {
                    line_no += 1;
                }
                offset += 1;
            }
            match gzip_decompress_bytes(&raw[offset..]) {
                Ok(d) => d,
                Err(_) => {
                    let _ = sys.write_stderr(format!("{prog}: {f_s} probably not in gzexe format, file unchanged.\n").as_bytes());
                    res = 1;
                    continue;
                }
            }
        };
        let mut bak = f.to_vec();
        bak.push(b'~');
        let _ = sys.unlink(&bak);
        if sys.rename_noreplace(f, &bak, false).is_err() {
            res = 1;
            continue;
        }
        let Ok(fd) = sys.open_create_mode(f, st.mode & 0o777, true, true) else {
            res = 1;
            continue;
        };
        if sys.write_fd(fd, &new_bytes).is_err() {
            let _ = sys.close_fd(fd);
            res = 1;
            continue;
        }
        let _ = sys.fchmod_fd(fd, st.mode & 0o777);
        let _ = sys.close_fd(fd);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::FileStat;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn test_trailing_nul_and_non_nul() {
        let mut gz0 = gzip_compress_bytes(b"0\n", 6);
        gz0.push(0);
        let mut gz00 = gzip_compress_bytes(b"00\n", 6);
        gz00.extend_from_slice(&[0, 0]);
        let mut gz1 = gzip_compress_bytes(b"1\n", 6);
        gz1.push(1);

        let mut sys = MockSys::default();
        sys.files.insert(b"0.gz".to_vec(), gz0);
        sys.files.insert(b"00.gz".to_vec(), gz00);
        sys.files.insert(b"1.gz".to_vec(), gz1);
        for name in [b"0.gz".as_slice(), b"00.gz".as_slice(), b"1.gz".as_slice()] {
            sys.stats.insert(
                name.to_vec(),
                FileStat { mode: 0o100644, nlink: 1, ..FileStat::default() },
            );
        }

        assert_eq!(run_gzip(b"gzip", &[b"-d", b"0.gz"], &mut sys), 0);
        assert_eq!(sys.files.get(b"0".as_slice()).map(|v| v.as_slice()), Some(b"0\n".as_slice()));

        assert_eq!(run_gzip(b"gzip", &[b"-d", b"00.gz"], &mut sys), 0);
        assert_eq!(sys.files.get(b"00".as_slice()).map(|v| v.as_slice()), Some(b"00\n".as_slice()));

        assert_eq!(run_gzip(b"gzip", &[b"-d", b"1.gz"], &mut sys), 1);
        assert!(!sys.files.contains_key(b"1".as_slice()));
    }

    #[test]
    fn test_mixed_cdf_concatenation() {
        let mut mixed = gzip_compress_bytes(b"xxx\n", 6);
        mixed.extend_from_slice(b"yyy\n");

        let mut sys = MockSys::default();
        sys.stdin = mixed;
        assert_eq!(run_gzip(b"gzip", &[b"-cdf"], &mut sys), 0);
        assert_eq!(sys.stdout, b"xxx\nyyy\n");
        assert!(sys.stderr.is_empty());

        let mut two_gz = gzip_compress_bytes(b"xxx\n", 6);
        two_gz.extend_from_slice(&gzip_compress_bytes(b"yyy\n", 6));
        let mut sys2 = MockSys::default();
        sys2.stdin = two_gz;
        assert_eq!(run_gzip(b"gzip", &[b"-cdf"], &mut sys2), 0);
        assert_eq!(sys2.stdout, b"xxx\nyyy\n");
    }

    #[test]
    fn test_timestamp_warnings_and_valid_ranges() {
        for bad_mtime in [-1_000_000_000i64, -1, 0, 4_294_967_296] {
            let mut sys = MockSys::default();
            sys.files.insert(b"in".to_vec(), b"hello\n".to_vec());
            sys.stats.insert(
                b"in".to_vec(),
                FileStat {
                    mode: 0o100644,
                    nlink: 1,
                    size: 6,
                    mtime_sec: bad_mtime,
                    ..FileStat::default()
                },
            );
            assert_eq!(run_gzip(b"gzip", &[b"in"], &mut sys), 2, "mtime {bad_mtime}");
        }
        for good_mtime in [1i64, 2_147_483_647, 2_147_483_648, 4_294_967_295] {
            let mut sys = MockSys::default();
            sys.files.insert(b"in".to_vec(), b"hello\n".to_vec());
            sys.stats.insert(
                b"in".to_vec(),
                FileStat {
                    mode: 0o100644,
                    nlink: 1,
                    size: 6,
                    mtime_sec: good_mtime,
                    ..FileStat::default()
                },
            );
            assert_eq!(run_gzip(b"gzip", &[b"in"], &mut sys), 0, "mtime {good_mtime}");
        }
        let mut sys_n = MockSys::default();
        sys_n.files.insert(b"in".to_vec(), b"hello\n".to_vec());
        sys_n.stats.insert(
            b"in".to_vec(),
            FileStat { mode: 0o100644, nlink: 1, size: 6, mtime_sec: 0, ..FileStat::default() },
        );
        assert_eq!(run_gzip(b"gzip", &[b"-n", b"in"], &mut sys_n), 0);
    }

    #[test]
    fn test_help_version_and_pipe_output_write_errors() {
        for (name, runner, exp) in [
            (b"gzip".as_slice(), run_gzip as fn(&[u8], &[&[u8]], &mut dyn Sys) -> i32, 1),
            (b"gunzip", run_gunzip, 1),
            (b"zcat", run_zcat, 1),
            (b"zforce", run_zforce, 1),
            (b"zless", run_zless, 1),
            (b"zmore", run_zmore, 1),
            (b"znew", run_znew, 1),
            (b"gzexe", run_gzexe, 1),
            (b"zcmp", run_zcmp, 2),
            (b"zdiff", run_zdiff, 2),
            (b"zgrep", run_zgrep, 2),
            (b"zegrep", run_zegrep, 2),
            (b"zfgrep", run_zfgrep, 2),
        ] {
            for flag in [b"--help".as_slice(), b"--version".as_slice()] {
                let mut sys = MockSys::default();
                sys.stdout_err = Some(28);
                assert_eq!(runner(name, &[flag], &mut sys), exp, "{:?} {:?}", core::str::from_utf8(name), core::str::from_utf8(flag));
            }
        }

        let gz_a = gzip_compress_bytes(b"a\n", 6);
        let gz_b = gzip_compress_bytes(b"b\n", 6);
        let mut sys = MockSys::default();
        sys.stdin = gz_a.clone();
        sys.stdout_err = Some(32);
        assert_eq!(run_gunzip(b"gunzip", &[], &mut sys), 1);

        let mut sys2 = MockSys::default();
        sys2.stdin = gz_a.clone();
        sys2.files.insert(b"b.gz".to_vec(), gz_b.clone());
        sys2.stdout_err = Some(32);
        assert_eq!(run_zgrep(b"zgrep", &[b"a"], &mut sys2), 2);

        for (name, args, runner) in [
            (b"gunzip".as_slice(), [].as_slice(), run_gunzip as fn(&[u8], &[&[u8]], &mut dyn Sys) -> i32),
            (b"gunzip".as_slice(), [b"-q".as_slice()].as_slice(), run_gunzip),
            (b"gzip".as_slice(), [b"-d".as_slice()].as_slice(), run_gzip),
            (b"gzip".as_slice(), [b"-dq".as_slice()].as_slice(), run_gzip),
            (b"zcat".as_slice(), [].as_slice(), run_zcat),
            (b"zcmp".as_slice(), [b"-".as_slice(), b"b.gz".as_slice()].as_slice(), run_zcmp),
            (b"zdiff".as_slice(), [b"-".as_slice(), b"b.gz".as_slice()].as_slice(), run_zdiff),
            (b"zgrep".as_slice(), [b"a".as_slice()].as_slice(), run_zgrep),
        ] {
            let mut s = MockSys::default();
            s.stdin = gz_a.clone();
            s.files.insert(b"b.gz".to_vec(), gz_b.clone());
            s.stdout_err = Some(32);
            let rc = runner(name, args, &mut s);
            assert!(
                rc > 0 && rc < 128,
                "cmd={:?} args={:?} rc={rc}",
                core::str::from_utf8(name),
                args.iter().map(|a| core::str::from_utf8(a).unwrap_or("")).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn test_zgrep_binary_and_context() {
        let mut sys = MockSys::default();
        sys.files.insert(b"f".to_vec(), b"foo\0\n".to_vec());
        let rc = run_zgrep(b"zgrep", &[b"foo", b"f"], &mut sys);
        assert_eq!(rc, 0);
        let err_s = core::str::from_utf8(&sys.stderr).unwrap();
        assert!(!err_s.contains("(standard input)"), "stderr was: {err_s}");
        assert!(err_s.contains("f: binary file matches"), "stderr was: {err_s}");

        let mut lines = Vec::new();
        for i in 1..=40 {
            lines.extend_from_slice(format!("{i}\n").as_bytes());
        }
        let mut exp = Vec::new();
        for i in 2..=32 {
            exp.extend_from_slice(format!("{i}\n").as_bytes());
        }
        let mut sys2 = MockSys::default();
        sys2.stdin = gzip_compress_bytes(&lines, 6);
        assert_eq!(run_zgrep(b"zgrep", &[b"-15", b"17", b"-"], &mut sys2), 0);
        assert_eq!(sys2.stdout, exp);
    }

    #[test]
    fn test_list_big_64bit_streaming() {
        // Test streaming 64-bit output counting & list formatting (> 4 GiB boundary)
        let mut st = GzipState {
            is_zcat: false,
            decompress: true,
            to_stdout: true,
            force: 0,
            keep: false,
            no_name: None,
            no_time: None,
            recursive: false,
            list: true,
            verbose: 0,
            quiet: false,
            test: true,
            rsync: false,
            synchronous: false,
            presume_input_tty: false,
            maxbits: 16,
            level: 6,
            z_suffix: b".gz".to_vec(),
            exit_code: OK,
            list_header_printed: false,
            total_in: 0,
            total_out: 0,
            first_hdr_bytes: 0,
        };
        let mut sys = MockSys::default();
        st.print_list_entry(&mut sys, DEFLATED, 0, 0, 4_180_000, 4_294_967_296, 22, b"big");
        let out_s = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_s.contains(" 4294967296 "), "output was: {out_s}");
        assert!(out_s.ends_with(" big\n"), "output was: {out_s}");

        // Exercise real level-1 compression + gzip -l on 16 MiB sparse zero stream (no huge Vec allocation)
        let target_len: u64 = 16 * 1024 * 1024;
        let mut rem = target_len;
        let mut comp_out = Vec::new();
        let (tot_in, tot_out, _hdr) = gzip_compress_rw(
            1,
            0,
            Some(b"big"),
            false,
            &mut |dst| {
                let n = (rem.min(dst.len() as u64)) as usize;
                dst[..n].fill(0);
                rem -= n as u64;
                Ok(n)
            },
            &mut |chunk| {
                comp_out.extend_from_slice(chunk);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(tot_in, target_len);
        assert_eq!(tot_out as usize, comp_out.len());

        let mut list_sys = MockSys::default();
        list_sys.files.insert(b"big.gz".to_vec(), comp_out);
        assert_eq!(run_gzip(b"gzip", &[b"-l", b"big.gz"], &mut list_sys), 0);
        let list_s = core::str::from_utf8(&list_sys.stdout).unwrap();
        assert!(list_s.contains(" 16777216 "), "list_s={list_s}");
        assert!(list_s.ends_with(" big\n"), "list_s={list_s}");

        // Verify 4096-byte zero CRC32 step matches byte-by-byte CRC32 for arbitrary seeds
        for &seed in &[0u32, 1, 0x1234_5678, 0xDEAD_BEEF, u32::MAX] {
            let zeros = [0u8; 4096];
            let expected = {
                let mut c = !seed;
                for &b in &zeros {
                    c = (c >> 8) ^ CRC32_TABLES[0][((c ^ (b as u32)) & 0xFF) as usize];
                }
                !c
            };
            assert_eq!(crc32_fast_update(seed, &zeros), expected);
        }

        // Verify level-1 RLE path round-trips zeros + mixed trailer + zeros with exact CRC
        let mut mixed = vec![0u8; 100_000];
        mixed.extend_from_slice(b"middle-non-zero-payload-1234567890");
        mixed.extend(core::iter::repeat_n(0u8, 100_000));
        let gz1 = gzip_compress_bytes(&mixed, 1);
        let mut dec_sys = MockSys::default();
        dec_sys.files.insert(b"mix.gz".to_vec(), gz1);
        assert_eq!(run_gzip(b"gzip", &[b"-dc", b"mix.gz"], &mut dec_sys), 0);
        assert_eq!(dec_sys.stdout, mixed);
    }
}
