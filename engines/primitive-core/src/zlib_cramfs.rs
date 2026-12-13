// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::vec;
use alloc::vec::Vec;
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
    const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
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
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195,
    227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
    4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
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
                        let length = LEN_BASE[lidx] as usize + br.read_bits(LEN_EXTRA[lidx])? as usize;
                        let dsym = dist_tree.decode(&mut br)? as usize;
                        if dsym >= DIST_BASE.len() {
                            return Err(());
                        }
                        let distance = DIST_BASE[dsym] as usize + br.read_bits(DIST_EXTRA[dsym])? as usize;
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
