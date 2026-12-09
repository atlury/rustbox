//! Pointer-free `#![no_std]` implementation of GNU Gzip 1.14 utilities:
//! `gzip`, `gunzip`, `zcat`, `zcmp`, `zdiff`, `zforce`, `zgrep`, `zegrep`,
//! `zfgrep`, `zless`, `zmore`, `znew`, `gzexe`, and `uncompress`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::diag::{format_error, short_program_name as spn};
use rustbox_sys::Sys;

use crate::common::{
    collect_compressor_paths, emit_stderr, finish_compressor_output, read_input_or_stdin,
    strip_mapped_suffix, write_stdout_checked,
};

const OK: i32 = 0;
const ERROR: i32 = 1;
const WARNING: i32 = 2;

const STORED: i32 = 0;
const COMPRESSED: i32 = 1;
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

#[derive(Clone)]
#[allow(dead_code)]
struct GzipMemberMeta {
    method: i32,
    crc: u32,
    mtime: Option<u32>,
    header_bytes: usize,
    orig_name: Option<Vec<u8>>,
}

#[allow(dead_code)]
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
    #[allow(dead_code)]
    err_msg: Option<String>,
    #[allow(dead_code)]
    list_member: Option<GzipMemberMeta>,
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
            let is_magic = matches!(m1_opt, Some(m1) if m0 == 0x1F && (m1 == 0x8B || m1 == 0x9E || m1 == 0x9D));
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
            Ok(None) if part_nb > 1 && m0 != 0x1F => {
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
        } else if part_nb == 1 && m0 == 0x1F && m1 == 0x9D {
            let method = COMPRESSED;
            let all = match cursor.read_remaining(&[m0, m1]) {
                Ok(v) => v,
                Err(m) => err_ret!(format!("\n{prog}: {ifname}: {m}\n")),
            };
            let dec = decode_lzw(&all, 2);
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

// ---------- First-Principles Gzip / Gunzip / Zcat / Uncompress CLI ----------

const GZIP_HELP: &[u8] = b"Usage: gzip [-cdfhklnNqrtvV1..9] [-S suffix] [file...]\n";
const GZIP_VERSION: &[u8] = b"gzip (rustbox) 1.14\n";

pub(crate) fn gzip_decompress_with_budget(
    input: &[u8],
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut reader = |dst: &mut [u8]| -> Result<usize, i32> {
        let avail = input.len() - pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&input[pos..pos + n]);
        pos += n;
        Ok(n)
    };
    let mut out = Vec::new();
    let mut on_hdr = |_: Option<&[u8]>, _: Option<u32>| Ok(());
    let mut sink = |chunk: &[u8]| -> Result<(), &'static str> {
        out.extend_from_slice(chunk);
        Ok(())
    };
    let meta = decode_gzip_reader(
        &mut reader,
        0,
        true,
        false,
        true,
        true,
        0,
        "input",
        "gzip",
        budget,
        &mut on_hdr,
        &mut sink,
    );
    if meta.exit_code == ERROR {
        Err(meta.err_msg.unwrap_or_else(|| "invalid gzip stream".into()))
    } else {
        Ok(out)
    }
}

fn strip_gzip_suffix(src: &[u8], custom_suf: &[u8]) -> Option<Vec<u8>> {
    if !custom_suf.is_empty() && custom_suf != b".gz" {
        let map = [(custom_suf, b"".as_slice())];
        if let Some(v) = strip_mapped_suffix(src, &map, true) {
            return Some(v);
        }
    }
    const MAP: &[(&[u8], &[u8])] = &[
        (b".gz", b""),
        (b"-gz", b""),
        (b".z", b""),
        (b"-z", b""),
        (b"_z", b""),
        (b".Z", b""),
        (b".tgz", b".tar"),
        (b".taz", b".tar"),
    ];
    strip_mapped_suffix(src, MAP, true)
}

fn run_gzip_core(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    default_decompress: bool,
    default_stdout: bool,
) -> i32 {
    let prog = String::from_utf8_lossy(short_program_name(program_name)).into_owned();
    let mut decompress = default_decompress;
    let mut to_stdout = default_stdout;
    let mut force = false;
    let mut keep = false;
    let mut list_only = false;
    let mut test_only = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut recursive = false;
    let mut no_name = false;
    let mut save_name = false;
    let mut rsyncable = false;
    let mut level: u8 = 6;
    let mut suffix: Vec<u8> = b".gz".to_vec();
    let mut raw_files: Vec<Vec<u8>> = Vec::new();
    let mut stop_opts = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if stop_opts || a == b"-" || !a.starts_with(b"-") || a.len() == 1 {
            raw_files.push(a.to_vec());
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
                b"--help" => return write_stdout_checked(sys, program_name, GZIP_HELP, 1).err().unwrap_or(0),
                b"--version" | b"--license" => {
                    return write_stdout_checked(sys, program_name, GZIP_VERSION, 1).err().unwrap_or(0);
                }
                b"--stdout" | b"--to-stdout" => to_stdout = true,
                b"--decompress" | b"--uncompress" => decompress = true,
                b"--force" => force = true,
                b"--keep" => keep = true,
                b"--list" => {
                    list_only = true;
                    decompress = true;
                }
                b"--test" => {
                    test_only = true;
                    decompress = true;
                }
                b"--quiet" | b"--silent" => quiet = true,
                b"--verbose" => verbose = true,
                b"--recursive" => recursive = true,
                b"--no-name" => no_name = true,
                b"--name" => save_name = true,
                b"--rsyncable" => rsyncable = true,
                b"--fast" => level = 1,
                b"--best" => level = 9,
                b"--ascii" | b"--synchronous" => {}
                b"--suffix" => {
                    let val = if let Some(v) = inline {
                        v
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        emit_stderr(sys, format!("{prog}: option '--suffix' requires an argument\n").as_bytes());
                        return ERROR;
                    };
                    suffix = val.to_vec();
                }
                _ => {
                    emit_stderr(sys, format!("{prog}: unrecognized option '{}'\n", String::from_utf8_lossy(a)).as_bytes());
                    return ERROR;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'h' => return write_stdout_checked(sys, program_name, GZIP_HELP, 1).err().unwrap_or(0),
                b'V' | b'L' => return write_stdout_checked(sys, program_name, GZIP_VERSION, 1).err().unwrap_or(0),
                b'c' => to_stdout = true,
                b'd' => decompress = true,
                b'f' => force = true,
                b'k' => keep = true,
                b'l' => {
                    list_only = true;
                    decompress = true;
                }
                b't' => {
                    test_only = true;
                    decompress = true;
                }
                b'q' => quiet = true,
                b'v' => verbose = true,
                b'r' => recursive = true,
                b'n' => no_name = true,
                b'N' => save_name = true,
                b'a' => {}
                b'1'..=b'9' => level = a[j] - b'0',
                b'S' => {
                    let val = if j + 1 < a.len() {
                        &a[j + 1..]
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        emit_stderr(sys, format!("{prog}: option requires an argument -- 'S'\n").as_bytes());
                        return ERROR;
                    };
                    suffix = val.to_vec();
                    break;
                }
                ch => {
                    emit_stderr(sys, format!("{prog}: invalid option -- '{}'\n", ch as char).as_bytes());
                    return ERROR;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if suffix.is_empty() || suffix.len() > 30 || suffix.contains(&b'/') {
        emit_stderr(sys, format!("{prog}: invalid suffix '{}'\n", String::from_utf8_lossy(&suffix)).as_bytes());
        return ERROR;
    }

    if raw_files.is_empty() {
        raw_files.push(b"-".to_vec());
    }
    let files = collect_compressor_paths(sys, &raw_files, recursive, force);
    let mut exit_code = OK;

    if list_only && !quiet {
        let _ = write_stdout_checked(sys, program_name, b"         compressed        uncompressed  ratio uncompressed_name\n", 1);
    }

    for path in &files {
        let is_stdin = path == b"-";
        let raw = match read_input_or_stdin(path, sys) {
            Ok(d) => d,
            Err(errno) => {
                if !quiet {
                    emit_stderr(sys, &format_error(program_name, Some(errno), path));
                }
                exit_code = ERROR;
                continue;
            }
        };

        if decompress {
            let mut budget = crate::security_gate::resource_budget_for_env(b"gzip", sys);
            let mut pos = 0usize;
            let mut reader = |dst: &mut [u8]| -> Result<usize, i32> {
                let avail = raw.len() - pos;
                let n = avail.min(dst.len());
                dst[..n].copy_from_slice(&raw[pos..pos + n]);
                pos += n;
                Ok(n)
            };
            let mut out = Vec::new();
            let mut hdr_name: Option<Vec<u8>> = None;
            let mut on_hdr = |oname: Option<&[u8]>, _mtime: Option<u32>| {
                if save_name && let Some(n) = oname {
                    let base = spn(n);
                    if !base.is_empty() && base != b"." && base != b".." {
                        hdr_name = Some(base.to_vec());
                    }
                }
                Ok(())
            };
            let mut sink = |chunk: &[u8]| -> Result<(), &'static str> {
                out.extend_from_slice(chunk);
                Ok(())
            };
            let label = if is_stdin { "stdin".into() } else { String::from_utf8_lossy(path).into_owned() };
            let meta = decode_gzip_reader(
                &mut reader,
                usize::from(force),
                is_stdin || to_stdout,
                list_only,
                no_name,
                no_name,
                usize::from(verbose),
                &label,
                &prog,
                &mut budget,
                &mut on_hdr,
                &mut sink,
            );
            if meta.exit_code == ERROR {
                if !quiet && let Some(ref em) = meta.err_msg {
                    emit_stderr(sys, em.trim_start_matches('\n').as_bytes());
                }
                exit_code = ERROR;
                continue;
            }
            if meta.exit_code == WARNING {
                if !quiet && let Some(ref wm) = meta.warn_msg {
                    emit_stderr(sys, wm.trim_start_matches('\n').as_bytes());
                }
                if exit_code == OK {
                    exit_code = WARNING;
                }
            }
            if list_only {
                let unc_name = if is_stdin {
                    String::from("stdout")
                } else {
                    strip_gzip_suffix(path, &suffix)
                        .map(|v| String::from_utf8_lossy(&v).into_owned())
                        .unwrap_or_else(|| label.clone())
                };
                let ratio = if meta.total_out == 0 {
                    0.0
                } else {
                    100.0 * (1.0 - (raw.len() as f64 / meta.total_out as f64))
                };
                let line = format!("{:19} {:19} {:5.1}% {}\n", raw.len(), meta.total_out, ratio, unc_name);
                if let Err(rc) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                    return rc;
                }
                continue;
            }
            if test_only {
                if verbose && !quiet {
                    emit_stderr(sys, format!("{label}:\t OK\n").as_bytes());
                }
                continue;
            }
            let dst_path = if is_stdin || to_stdout {
                None
            } else if let Some(hn) = hdr_name {
                let mut dir = match path.iter().rposition(|&b| b == b'/') {
                    Some(slash) => path[..=slash].to_vec(),
                    None => Vec::new(),
                };
                dir.extend_from_slice(&hn);
                Some(dir)
            } else if let Some(stripped) = strip_gzip_suffix(path, &suffix) {
                Some(stripped)
            } else {
                if !quiet {
                    emit_stderr(sys, format!("{prog}: {label}: unknown suffix -- ignored\n").as_bytes());
                }
                if exit_code == OK {
                    exit_code = WARNING;
                }
                continue;
            };
            if finish_compressor_output(
                sys,
                program_name,
                path,
                dst_path.as_deref(),
                &out,
                is_stdin,
                to_stdout,
                keep,
                force,
                quiet,
                verbose,
            )
            .is_err()
            {
                exit_code = ERROR;
            }
        } else {
            if !is_stdin && !to_stdout && !force && path.ends_with(&suffix) {
                if !quiet {
                    emit_stderr(
                        sys,
                        format!(
                            "{prog}: {}: already has {} suffix -- unchanged\n",
                            String::from_utf8_lossy(path),
                            String::from_utf8_lossy(&suffix)
                        )
                        .as_bytes(),
                    );
                }
                if exit_code == OK {
                    exit_code = WARNING;
                }
                continue;
            }
            let mtime = if no_name || is_stdin {
                0
            } else {
                sys.stat(path, false)
                    .ok()
                    .and_then(|st| u32::try_from(st.mtime_sec).ok())
                    .unwrap_or(0)
            };
            let orig_name = if no_name || is_stdin {
                None
            } else {
                Some(spn(path))
            };
            let comp = gzip_compress_stream(&raw, level, mtime, orig_name, rsyncable);
            let dst_path = if is_stdin || to_stdout {
                None
            } else {
                let mut d = path.to_vec();
                d.extend_from_slice(&suffix);
                Some(d)
            };
            if finish_compressor_output(
                sys,
                program_name,
                path,
                dst_path.as_deref(),
                &comp,
                is_stdin,
                to_stdout,
                keep,
                force,
                quiet,
                verbose,
            )
            .is_err()
            {
                exit_code = ERROR;
            }
        }
    }
    exit_code
}

pub fn run_gzip(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let base = spn(program_name);
    if base == b"gunzip" || base == b"uncompress" {
        run_gzip_core(program_name, args, sys, true, false)
    } else if base == b"zcat" {
        run_gzip_core(program_name, args, sys, true, true)
    } else {
        run_gzip_core(program_name, args, sys, false, false)
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::FileStat;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn gzip_roundtrip_trailing_nul_and_file_replacement() {
        let mut gz0 = gzip_compress_bytes(b"hello gzip\n", 6);
        gz0.push(0);
        let mut gz_bad = gzip_compress_bytes(b"bad\n", 6);
        gz_bad.push(1);

        let mut sys = MockSys::default();
        sys.files.insert(b"ok.gz".to_vec(), gz0);
        sys.files.insert(b"bad.gz".to_vec(), gz_bad);
        for name in [b"ok.gz".as_slice(), b"bad.gz".as_slice()] {
            sys.stats.insert(
                name.to_vec(),
                FileStat { mode: 0o100644, nlink: 1, ..FileStat::default() },
            );
        }
        assert_eq!(run_gzip(b"gzip", &[b"-d", b"ok.gz"], &mut sys), 0);
        assert_eq!(sys.files.get(b"ok".as_slice()).map(Vec::as_slice), Some(b"hello gzip\n".as_slice()));
        assert_eq!(run_gzip(b"gzip", &[b"-d", b"bad.gz"], &mut sys), 2);
    }
}
