// SPDX-License-Identifier: GPL-3.0-or-later
//! Safe-Rust RFC 1950/1951 zlib codec, cramfs binary structures, and term(5) parser.

use alloc::vec;
use alloc::vec::Vec;

pub const CRAMFS_MAGIC: u32 = 0x28cd_3d45;
pub const CRAMFS_SIGNATURE: &[u8; 16] = b"Compressed ROMFS";

pub const CRAMFS_FLAG_FSID_VERSION_2: u32 = 0x0000_0001;
pub const CRAMFS_FLAG_SORTED_DIRS: u32 = 0x0000_0002;
pub const CRAMFS_FLAG_HOLES: u32 = 0x0000_0100;
pub const CRAMFS_FLAG_WRONG_SIGNATURE: u32 = 0x0000_0200;
pub const CRAMFS_FLAG_SHIFTED_ROOT_OFFSET: u32 = 0x0000_0400;
pub const CRAMFS_FLAG_EXT_BLOCK_POINTERS: u32 = 0x0000_0800;
pub const CRAMFS_SUPPORTED_FLAGS: u32 = 0x0000_00ff
    | CRAMFS_FLAG_HOLES
    | CRAMFS_FLAG_WRONG_SIGNATURE
    | CRAMFS_FLAG_SHIFTED_ROOT_OFFSET
    | CRAMFS_FLAG_EXT_BLOCK_POINTERS;

pub const CRAMFS_BLK_FLAG_UNCOMPRESSED: u32 = 1u32 << 31;
pub const CRAMFS_BLK_FLAG_DIRECT_PTR: u32 = 1u32 << 30;
pub const CRAMFS_BLK_FLAGS: u32 = CRAMFS_BLK_FLAG_UNCOMPRESSED | CRAMFS_BLK_FLAG_DIRECT_PTR;

pub const CRAMFS_MAXPATHLEN: usize = 252;

/// Pack cramfs inode word2 (`namelen:6, offset:26` in little-endian bit layout).
#[inline]
pub const fn cramfs_pack_word2(namelen: u32, offset: u32) -> u32 {
    (namelen & 0x3f) | ((offset & 0x03ff_ffff) << 6)
}

/// Unpack 6-bit `namelen` from cramfs inode word2.
#[inline]
pub const fn cramfs_unpack_namelen(word2: u32) -> u32 {
    word2 & 0x3f
}

/// Unpack 26-bit `offset` from cramfs inode word2.
#[inline]
pub const fn cramfs_unpack_offset(word2: u32) -> u32 {
    word2 >> 6
}

/// Align byte count up to a 4-byte boundary.
#[inline]
pub const fn cramfs_align4(len: u32) -> u32 {
    len.wrapping_add(3) & !3
}

/// Pack Adler-32 `(s1, s2)` into a 32-bit big-endian value.
#[inline]
pub const fn adler32_pack(s1: u32, s2: u32) -> u32 {
    (s1 & 0xffff) | ((s2 & 0xffff) << 16)
}

/// Extract `s1` (low 16 bits) from an Adler-32 checksum.
#[inline]
pub const fn adler32_s1(adler: u32) -> u32 {
    adler & 0xffff
}

/// Extract `s2` (high 16 bits) from an Adler-32 checksum.
#[inline]
pub const fn adler32_s2(adler: u32) -> u32 {
    adler >> 16
}

/// Compute RFC 1950 Adler-32 checksum over `data`.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    adler32_pack(s1, s2)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CramfsInode {
    pub mode: u16,
    pub uid: u16,
    pub size: u32,
    pub gid: u8,
    pub namelen: u8,
    pub offset: u32,
}

impl CramfsInode {
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 12 {
            return None;
        }
        let mode = u16::from_le_bytes([b[0], b[1]]);
        let uid = u16::from_le_bytes([b[2], b[3]]);
        let word1 = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        let word2 = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
        let size = word1 & 0x00ff_ffff;
        let gid = (word1 >> 24) as u8;
        let namelen = cramfs_unpack_namelen(word2) as u8;
        let offset = cramfs_unpack_offset(word2);
        Some(Self {
            mode,
            uid,
            size,
            gid,
            namelen,
            offset,
        })
    }

    pub fn to_le_bytes(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..2].copy_from_slice(&self.mode.to_le_bytes());
        out[2..4].copy_from_slice(&self.uid.to_le_bytes());
        let word1 = (self.size & 0x00ff_ffff) | ((self.gid as u32) << 24);
        out[4..8].copy_from_slice(&word1.to_le_bytes());
        let word2 = cramfs_pack_word2(self.namelen as u32, self.offset);
        out[8..12].copy_from_slice(&word2.to_le_bytes());
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CramfsSuper {
    pub magic: u32,
    pub size: u32,
    pub flags: u32,
    pub future: u32,
    pub signature: [u8; 16],
    pub crc: u32,
    pub edition: u32,
    pub blocks: u32,
    pub files: u32,
    pub name: [u8; 16],
    pub root: CramfsInode,
}

impl CramfsSuper {
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 76 {
            return None;
        }
        let mut signature = [0u8; 16];
        signature.copy_from_slice(&b[16..32]);
        let mut name = [0u8; 16];
        name.copy_from_slice(&b[48..64]);
        let root = CramfsInode::from_le_bytes(&b[64..76])?;
        Some(Self {
            magic: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            size: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            flags: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            future: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            signature,
            crc: u32::from_le_bytes([b[32], b[33], b[34], b[35]]),
            edition: u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
            blocks: u32::from_le_bytes([b[40], b[41], b[42], b[43]]),
            files: u32::from_le_bytes([b[44], b[45], b[46], b[47]]),
            name,
            root,
        })
    }

    pub fn to_le_bytes(&self) -> [u8; 76] {
        let mut out = [0u8; 76];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.size.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.future.to_le_bytes());
        out[16..32].copy_from_slice(&self.signature);
        out[32..36].copy_from_slice(&self.crc.to_le_bytes());
        out[36..40].copy_from_slice(&self.edition.to_le_bytes());
        out[40..44].copy_from_slice(&self.blocks.to_le_bytes());
        out[44..48].copy_from_slice(&self.files.to_le_bytes());
        out[48..64].copy_from_slice(&self.name);
        out[64..76].copy_from_slice(&self.root.to_le_bytes());
        out
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> Result<(), ()> {
        while self.bitcnt < n {
            if self.pos >= self.data.len() {
                return Err(());
            }
            self.bitbuf |= (self.data[self.pos] as u32) << self.bitcnt;
            self.pos += 1;
            self.bitcnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, ()> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = self.bitbuf & ((1u32 << n) - 1);
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bitcnt & 7;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, ()> {
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_byte(&mut self) -> Result<u8, ()> {
        Ok(self.read_bits(8)? as u8)
    }
}

const MAX_HUFF_BITS: usize = 15;

struct HuffTree {
    counts: [u16; MAX_HUFF_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffTree {
    fn build(lengths: &[u8]) -> Result<Self, ()> {
        let mut counts = [0u16; MAX_HUFF_BITS + 1];
        for &len in lengths {
            let l = len as usize;
            if l > MAX_HUFF_BITS {
                return Err(());
            }
            if l > 0 {
                counts[l] = counts[l].checked_add(1).ok_or(())?;
            }
        }
        let mut left: i32 = 1;
        for len in 1..=MAX_HUFF_BITS {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(());
            }
        }
        let mut offs = [0u16; MAX_HUFF_BITS + 1];
        let mut total = 0u16;
        for len in 1..=MAX_HUFF_BITS {
            offs[len] = total;
            total = total.checked_add(counts[len]).ok_or(())?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l != 0 {
                let idx = offs[l] as usize;
                symbols[idx] = sym as u16;
                offs[l] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, ()> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_HUFF_BITS {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                let pos = (index + (code - first)) as usize;
                return self.symbols.get(pos).copied().ok_or(());
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(())
    }
}

fn fixed_trees() -> Result<(HuffTree, HuffTree), ()> {
    let mut lit_lens = [0u8; 288];
    for i in 0..=143 {
        lit_lens[i] = 8;
    }
    for i in 144..=255 {
        lit_lens[i] = 9;
    }
    for i in 256..=279 {
        lit_lens[i] = 7;
    }
    for i in 280..=287 {
        lit_lens[i] = 8;
    }
    let dist_lens = [5u8; 32];
    Ok((HuffTree::build(&lit_lens)?, HuffTree::build(&dist_lens)?))
}

fn read_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffTree, HuffTree), ()> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(());
    }
    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_tree = HuffTree::build(&cl_lens)?;
    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = cl_tree.decode(br)?;
        match sym {
            0..=15 => lens.push(sym as u8),
            16 => {
                let prev = *lens.last().ok_or(())?;
                let rep = br.read_bits(2)? as usize + 3;
                if lens.len() + rep > total {
                    return Err(());
                }
                lens.resize(lens.len() + rep, prev);
            }
            17 => {
                let rep = br.read_bits(3)? as usize + 3;
                if lens.len() + rep > total {
                    return Err(());
                }
                lens.resize(lens.len() + rep, 0);
            }
            18 => {
                let rep = br.read_bits(7)? as usize + 11;
                if lens.len() + rep > total {
                    return Err(());
                }
                lens.resize(lens.len() + rep, 0);
            }
            _ => return Err(()),
        }
    }
    if lens.get(256).copied().unwrap_or(0) == 0 {
        return Err(());
    }
    let lit = HuffTree::build(&lens[..hlit])?;
    let dist = HuffTree::build(&lens[hlit..])?;
    Ok((lit, dist))
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Decompress a raw RFC 1951 DEFLATE stream, returning `(decompressed_bytes, consumed_input_bytes)`.
pub fn inflate_raw(src: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), ()> {
    let mut br = BitReader::new(src);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_aligned_u16()? as usize;
                let nlen = br.read_aligned_u16()?;
                if (len as u16) ^ nlen != 0xffff {
                    return Err(());
                }
                if out.len().saturating_add(len) > max_out {
                    return Err(());
                }
                for _ in 0..len {
                    out.push(br.read_aligned_byte()?);
                }
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    read_dynamic_trees(&mut br)?
                };
                loop {
                    let sym = lit_tree.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(());
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = (sym as usize).checked_sub(257).ok_or(())?;
                        if lidx >= LEN_BASE.len() {
                            return Err(());
                        }
                        let length =
                            LEN_BASE[lidx] as usize + br.read_bits(LEN_EXTRA[lidx])? as usize;
                        let dsym = dist_tree.decode(&mut br)? as usize;
                        if dsym >= DIST_BASE.len() {
                            return Err(());
                        }
                        let distance =
                            DIST_BASE[dsym] as usize + br.read_bits(DIST_EXTRA[dsym])? as usize;
                        if distance == 0 || distance > out.len() {
                            return Err(());
                        }
                        if out.len().saturating_add(length) > max_out {
                            return Err(());
                        }
                        for _ in 0..length {
                            let b = out[out.len() - distance];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err(()),
        }
        if bfinal != 0 {
            break;
        }
    }

    br.align_byte();
    let tail = (br.bitcnt / 8) as usize;
    let consumed = br.pos.saturating_sub(tail);
    Ok((out, consumed))
}

/// Decompress an RFC 1950 zlib stream, verifying Adler-32 and `max_out`.
pub fn zlib_decompress(src: &[u8], max_out: usize) -> Result<Vec<u8>, ()> {
    if src.len() < 6 {
        return Err(());
    }
    let cmf = src[0];
    let flg = src[1];
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
        return Err(());
    }
    if (((cmf as u16) << 8) | (flg as u16)) % 31 != 0 {
        return Err(());
    }
    if (flg & 0x20) != 0 {
        return Err(());
    }

    let (out, consumed) = inflate_raw(&src[2..], max_out)?;
    let trailer_pos = 2 + consumed;
    if trailer_pos + 4 > src.len() {
        return Err(());
    }
    let expected = u32::from_be_bytes([
        src[trailer_pos],
        src[trailer_pos + 1],
        src[trailer_pos + 2],
        src[trailer_pos + 3],
    ]);
    if adler32(&out) != expected {
        return Err(());
    }
    Ok(out)
}

struct BitWriter {
    out: Vec<u8>,
    bitbuf: u32,
    bitcnt: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            bitbuf: 0,
            bitcnt: 0,
        }
    }

    fn write_bits_lsb(&mut self, val: u32, n: u8) {
        self.bitbuf |= (val & ((1u32 << n) - 1)) << self.bitcnt;
        self.bitcnt += n;
        while self.bitcnt >= 8 {
            self.out.push((self.bitbuf & 0xff) as u8);
            self.bitbuf >>= 8;
            self.bitcnt -= 8;
        }
    }

    fn write_code_msb(&mut self, code: u32, n: u8) {
        for shift in (0..n).rev() {
            self.write_bits_lsb((code >> shift) & 1, 1);
        }
    }

    fn write_fixed_lit(&mut self, sym: u16) {
        match sym {
            0..=143 => self.write_code_msb(0x30 + sym as u32, 8),
            144..=255 => self.write_code_msb(0x190 + (sym - 144) as u32, 9),
            256..=279 => self.write_code_msb((sym - 256) as u32, 7),
            280..=287 => self.write_code_msb(0xc0 + (sym - 280) as u32, 8),
            _ => {}
        }
    }

    fn flush_byte(&mut self) {
        if self.bitcnt > 0 {
            self.out.push((self.bitbuf & 0xff) as u8);
            self.bitbuf = 0;
            self.bitcnt = 0;
        }
    }
}

fn encode_length(len: usize) -> (u16, u32, u8) {
    for i in 0..LEN_BASE.len() {
        let base = LEN_BASE[i] as usize;
        let max_len = if i + 1 < LEN_BASE.len() {
            LEN_BASE[i + 1] as usize - 1
        } else {
            258
        };
        if len >= base && len <= max_len {
            return (257 + i as u16, (len - base) as u32, LEN_EXTRA[i]);
        }
    }
    (285, 0, 0)
}

fn encode_distance(dist: usize) -> (u16, u32, u8) {
    for i in 0..DIST_BASE.len() {
        let base = DIST_BASE[i] as usize;
        let max_dist = if i + 1 < DIST_BASE.len() {
            DIST_BASE[i + 1] as usize - 1
        } else {
            32768
        };
        if dist >= base && dist <= max_dist {
            return (i as u16, (dist - base) as u32, DIST_EXTRA[i]);
        }
    }
    (29, 0, 13)
}

/// Compress `src` into a raw RFC 1951 DEFLATE stream using LZ77 + fixed-Huffman deflate
/// (or uncompressed stored blocks if smaller).
pub fn deflate_raw(src: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new();
    let compressed_payload = deflate_fixed_lz77(src);
    let stored_len = 2 + stored_blocks_len(src.len());
    if src.is_empty() || compressed_payload.len() <= stored_len {
        bw.out.extend_from_slice(&compressed_payload);
    } else {
        let mut offset = 0usize;
        while offset < src.len() {
            let chunk = (src.len() - offset).min(65535);
            let is_last = offset + chunk == src.len();
            bw.write_bits_lsb(if is_last { 1 } else { 0 }, 1);
            bw.write_bits_lsb(0, 2);
            bw.flush_byte();
            let len16 = chunk as u16;
            bw.out.extend_from_slice(&len16.to_le_bytes());
            bw.out.extend_from_slice(&(!len16).to_le_bytes());
            bw.out.extend_from_slice(&src[offset..offset + chunk]);
            offset += chunk;
        }
    }
    bw.out
}

/// Compress `src` into an RFC 1950 zlib stream using LZ77 + fixed-Huffman deflate
/// (or uncompressed stored blocks if smaller).
pub fn zlib_compress(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // Standard deflate CMF/FLG (CINFO=7, CM=8, FLEVEL=2 -> 0x78 0x9c).
    out.push(0x78);
    out.push(0x9c);
    out.extend_from_slice(&deflate_raw(src));
    out.extend_from_slice(&adler32(src).to_be_bytes());
    out
}

fn stored_blocks_len(len: usize) -> usize {
    if len == 0 {
        5
    } else {
        let blocks = len.div_ceil(65535);
        1 + blocks * 4 + len
    }
}

fn deflate_fixed_lz77(src: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.write_bits_lsb(1, 1); // BFINAL = 1
    bw.write_bits_lsb(1, 2); // BTYPE = 01 (fixed Huffman)

    const HASH_BITS: usize = 14;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; src.len()];

    let hash3 = |s: &[u8], i: usize| -> usize {
        (((s[i] as usize) << 10) ^ ((s[i + 1] as usize) << 5) ^ (s[i + 2] as usize))
            & (HASH_SIZE - 1)
    };

    let mut pos = 0usize;
    while pos < src.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + 3 <= src.len() {
            let h = hash3(src, pos);
            let mut cur = head[h];
            prev[pos] = cur;
            head[h] = pos as u32;
            let mut steps = 0u32;
            while cur != u32::MAX && steps < 64 {
                let c = cur as usize;
                let dist = pos - c;
                if dist > 32768 {
                    break;
                }
                let max_l = (src.len() - pos).min(258);
                if src[c + best_len.min(max_l - 1)] == src[pos + best_len.min(max_l - 1)] {
                    let mut m = 0usize;
                    while m < max_l && src[c + m] == src[pos + m] {
                        m += 1;
                    }
                    if m >= 3 && m > best_len {
                        best_len = m;
                        best_dist = dist;
                        if m == 258 {
                            break;
                        }
                    }
                }
                cur = prev[c];
                steps += 1;
            }
        }

        if best_len >= 3 {
            let (lsym, lextra, lbits) = encode_length(best_len);
            bw.write_fixed_lit(lsym);
            bw.write_bits_lsb(lextra, lbits);
            let (dsym, dextra, dbits) = encode_distance(best_dist);
            bw.write_code_msb(dsym as u32, 5);
            bw.write_bits_lsb(dextra, dbits);
            let end = pos + best_len;
            pos += 1;
            while pos < end {
                if pos + 3 <= src.len() {
                    let h = hash3(src, pos);
                    prev[pos] = head[h];
                    head[h] = pos as u32;
                }
                pos += 1;
            }
        } else {
            bw.write_fixed_lit(src[pos] as u16);
            pos += 1;
        }
    }

    bw.write_fixed_lit(256);
    bw.flush_byte();
    bw.out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TerminfoCaps {
    pub over_strike: bool,
    pub transparent_underline: bool,
    pub cols: Option<i32>,
    pub clear: Option<Vec<u8>>,
    pub ed: Option<Vec<u8>>,
    pub civis: Option<Vec<u8>>,
    pub cub1: Option<Vec<u8>>,
    pub cnorm: Option<Vec<u8>>,
    pub cuf1: Option<Vec<u8>>,
    pub cuu1: Option<Vec<u8>>,
    pub blink: Option<Vec<u8>>,
    pub bold: Option<Vec<u8>>,
    pub dim: Option<Vec<u8>>,
    pub rev: Option<Vec<u8>>,
    pub smso: Option<Vec<u8>>,
    pub smul: Option<Vec<u8>>,
    pub sgr0: Option<Vec<u8>>,
    pub rmso: Option<Vec<u8>>,
    pub rmul: Option<Vec<u8>>,
    pub is2: Option<Vec<u8>>,
    pub rs1: Option<Vec<u8>>,
    pub uc: Option<Vec<u8>>,
}

/// Strip ncurses `$<...>` delay specs from a terminfo capability string (`tputs` style).
pub fn strip_tputs_delays(cap: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cap.len());
    let mut i = 0usize;
    while i < cap.len() {
        if cap[i] == b'$' && i + 1 < cap.len() && cap[i + 1] == b'<' {
            let mut j = i + 2;
            let mut valid = false;
            while j < cap.len() {
                if cap[j] == b'>' {
                    valid = true;
                    break;
                }
                if !(cap[j].is_ascii_digit()
                    || cap[j] == b'.'
                    || cap[j] == b'*'
                    || cap[j] == b'/')
                {
                    break;
                }
                j += 1;
            }
            if valid {
                i = j + 1;
                continue;
            }
        }
        out.push(cap[i]);
        i += 1;
    }
    out
}

/// Parse compiled `term(5)` binary terminfo data (legacy `0x011a` and extended `0x021e`).
pub fn parse_terminfo_caps(data: &[u8]) -> Option<TerminfoCaps> {
    if data.len() < 12 {
        return None;
    }
    let magic = i16::from_le_bytes([data[0], data[1]]);
    let num_width = match magic {
        0x011a => 2usize,
        0x021e => 4usize,
        _ => return None,
    };
    let name_sz = i16::from_le_bytes([data[2], data[3]]);
    let bool_cnt = i16::from_le_bytes([data[4], data[5]]);
    let num_cnt = i16::from_le_bytes([data[6], data[7]]);
    let str_cnt = i16::from_le_bytes([data[8], data[9]]);
    let str_sz = i16::from_le_bytes([data[10], data[11]]);
    if name_sz < 0 || bool_cnt < 0 || num_cnt < 0 || str_cnt < 0 || str_sz < 0 {
        return None;
    }
    let name_sz = name_sz as usize;
    let bool_cnt = bool_cnt as usize;
    let num_cnt = num_cnt as usize;
    let str_cnt = str_cnt as usize;
    let str_sz = str_sz as usize;

    let mut pos = 12usize.checked_add(name_sz)?;
    if pos.checked_add(bool_cnt)? > data.len() {
        return None;
    }
    let bools = &data[pos..pos + bool_cnt];
    pos += bool_cnt;
    if !(name_sz + bool_cnt).is_multiple_of(2) {
        pos += 1;
    }
    let num_len = num_cnt.checked_mul(num_width)?;
    if pos.checked_add(num_len)? > data.len() {
        return None;
    }
    let nums = &data[pos..pos + num_len];
    pos += num_len;
    let str_offs_len = str_cnt.checked_mul(2)?;
    if pos.checked_add(str_offs_len)? > data.len() {
        return None;
    }
    let str_offs = &data[pos..pos + str_offs_len];
    pos += str_offs_len;
    if pos.checked_add(str_sz)? > data.len() {
        return None;
    }
    let str_tbl = &data[pos..pos + str_sz];

    let get_bool = |idx: usize| -> bool { bools.get(idx).copied().unwrap_or(0) == 1 };
    let get_num = |idx: usize| -> Option<i32> {
        if idx >= num_cnt {
            return None;
        }
        let v = if num_width == 4 {
            let o = idx * 4;
            i32::from_le_bytes([nums[o], nums[o + 1], nums[o + 2], nums[o + 3]])
        } else {
            let o = idx * 2;
            i16::from_le_bytes([nums[o], nums[o + 1]]) as i32
        };
        if v < 0 { None } else { Some(v) }
    };
    let get_str = |idx: usize| -> Option<Vec<u8>> {
        if idx >= str_cnt {
            return None;
        }
        let off = i16::from_le_bytes([str_offs[idx * 2], str_offs[idx * 2 + 1]]);
        if off < 0 {
            return None;
        }
        let start = off as usize;
        if start >= str_tbl.len() {
            return None;
        }
        let end = str_tbl[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(str_tbl.len());
        Some(str_tbl[start..end].to_vec())
    };

    Some(TerminfoCaps {
        over_strike: get_bool(15),
        transparent_underline: get_bool(19),
        cols: get_num(0),
        clear: get_str(5),
        ed: get_str(7),
        civis: get_str(13),
        cub1: get_str(14),
        cnorm: get_str(16),
        cuf1: get_str(17),
        cuu1: get_str(19),
        blink: get_str(26),
        bold: get_str(27),
        dim: get_str(30),
        rev: get_str(34),
        smso: get_str(35),
        smul: get_str(36),
        sgr0: get_str(39),
        rmso: get_str(43),
        rmul: get_str(44),
        is2: get_str(49),
        rs1: get_str(122),
        uc: get_str(136),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zlib_roundtrip_matches_cramfs_oracle_vector() {
        let compressed = zlib_compress(b"payload\n");
        let expected: [u8; 16] = [
            0x78, 0x9c, 0x2b, 0x48, 0xac, 0xcc, 0xc9, 0x4f, 0x4c, 0xe1, 0x02, 0x00, 0x0e, 0xd2,
            0x02, 0xf5,
        ];
        assert_eq!(compressed, expected);
        let decompressed = zlib_decompress(&compressed, 1024).unwrap();
        assert_eq!(decompressed, b"payload\n");
    }

    #[test]
    fn zlib_roundtrip_repetitive_and_incompressible() {
        let rep = b"ABCDABCDABCDABCDABCD0123456789ABCDABCDABCDABCD!".repeat(8);
        let z = zlib_compress(&rep);
        assert!(z.len() < rep.len());
        assert_eq!(zlib_decompress(&z, rep.len() + 64).unwrap(), rep);

        let empty = zlib_compress(b"");
        assert_eq!(zlib_decompress(&empty, 64).unwrap(), b"");
    }

    #[test]
    fn terminfo_parser_handles_minimal_binary() {
        // magic=0x011a, name_sz=5 ("dumb\0"), bool_cnt=20, num_cnt=0, str_cnt=40, str_sz=0
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x011ai16.to_le_bytes());
        buf.extend_from_slice(&5i16.to_le_bytes());
        buf.extend_from_slice(&20i16.to_le_bytes());
        buf.extend_from_slice(&0i16.to_le_bytes());
        buf.extend_from_slice(&40i16.to_le_bytes());
        buf.extend_from_slice(&4i16.to_le_bytes());
        buf.extend_from_slice(b"dumb\0");
        let mut bools = [0u8; 20];
        bools[15] = 1; // os
        buf.extend_from_slice(&bools);
        buf.push(0); // align pad (5 + 20 = 25 -> odd)
        for i in 0..40 {
            if i == 14 {
                buf.extend_from_slice(&0i16.to_le_bytes());
            } else {
                buf.extend_from_slice(&(-1i16).to_le_bytes());
            }
        }
        buf.extend_from_slice(b"\x08$<2>\0"); //Wait len=6
        // fix str_sz to 6
        buf[10..12].copy_from_slice(&6i16.to_le_bytes());
        let caps = parse_terminfo_caps(&buf).unwrap();
        assert!(caps.over_strike);
        assert!(!caps.transparent_underline);
        assert_eq!(caps.cub1.as_deref(), Some(b"\x08$<2>".as_slice()));
        assert_eq!(strip_tputs_delays(caps.cub1.as_deref().unwrap()), b"\x08");
    }
}
