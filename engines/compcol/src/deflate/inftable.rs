use alloc::vec::Vec;

use super::tables::{DIST_BASE, DIST_EXTRA, LENGTH_BASE, LENGTH_EXTRA};
use crate::error::Error;

pub(super) const LIT: u32 = 1 << 14;
pub(super) const EXC: u32 = 1 << 15;
const K_MASK: u32 = 3 << 12;
const SUB: u32 = 1 << 7;
pub(super) const K_EOB: u32 = 1 << 12;
pub(super) const K_BAD: u32 = 2 << 12;
pub(super) const K_NONE: u32 = 3 << 12;
const UNUSED: u32 = EXC | K_NONE;

#[inline(always)]
pub(super) const fn kind(e: u32) -> u32 {
    e & K_MASK
}

#[inline(always)]
pub(super) const fn total_len(e: u32) -> u32 {
    e & 0x3f
}

#[inline(always)]
pub(super) const fn code_len(e: u32) -> u32 {
    (e >> 8) & 0xf
}

#[inline(always)]
pub(super) const fn extra_bits(e: u32) -> u32 {
    total_len(e) - code_len(e)
}

#[inline(always)]
pub(super) const fn extra_value(e: u32, saved: u64) -> u32 {
    ((saved & ((1u64 << total_len(e)) - 1)) >> code_len(e)) as u32
}

#[inline(always)]
pub(super) const fn value(e: u32) -> u32 {
    e >> 16
}

fn lit_payload(sym: usize) -> (u32, u32) {
    match sym {
        0..=255 => (LIT | (sym as u32) << 16, 0),
        256 => (EXC | K_EOB, 0),
        257..=285 => {
            let i = sym - 257;
            ((LENGTH_BASE[i] as u32) << 16, LENGTH_EXTRA[i] as u32)
        }
        _ => (EXC | K_BAD, 0),
    }
}

fn dist_payload(sym: usize) -> (u32, u32) {
    if sym < 30 {
        ((DIST_BASE[sym] as u32) << 16, DIST_EXTRA[sym] as u32)
    } else {
        (EXC | K_BAD, 0)
    }
}

#[inline]
fn entry((payload, extra): (u32, u32), len: u32) -> u32 {
    payload | len << 8 | (len + extra)
}

#[derive(Clone, Copy)]
pub(super) enum Alphabet {
    LitLen,
    Dist,
}

pub(super) struct Table<const SIZE: usize> {
    root: [u32; SIZE],
    sub: Vec<u32>,
    max_len: u32,
}

impl<const SIZE: usize> Table<SIZE> {
    const BITS: u32 = SIZE.trailing_zeros();

    pub(super) fn new() -> Self {
        Self {
            root: [UNUSED; SIZE],
            sub: Vec::new(),
            max_len: 0,
        }
    }

    #[inline(always)]
    pub(super) fn lookup(&self, bits: u64) -> u32 {
        let e = self.root[(bits as usize) & (SIZE - 1)];
        if e & SUB != 0 {
            self.sub_entry(e, bits)
        } else {
            e
        }
    }

    #[inline(always)]
    fn sub_entry(&self, e: u32, bits: u64) -> u32 {
        let start = value(e) as usize;
        let width = code_len(e);
        let idx = ((bits >> Self::BITS) as usize) & ((1usize << width) - 1);
        self.sub[start + idx]
    }

    pub(super) fn decode_short(&self, bits: u64, avail: u32) -> Result<Option<u32>, Error> {
        if self.max_len == 0 {
            return Err(Error::InvalidHuffmanTree);
        }
        let e = self.lookup(bits);
        let len = code_len(e);
        if !(e & EXC != 0 && kind(e) == K_NONE) && len <= avail {
            return Ok(Some(e));
        }
        if avail >= self.max_len {
            Err(Error::InvalidHuffmanTree)
        } else {
            Ok(None)
        }
    }

    pub(super) fn build(&mut self, lengths: &[u8], alphabet: Alphabet) -> Result<(), Error> {
        debug_assert!(lengths.len() <= 288);
        let mut counts = [0u16; 16];
        let mut max_len = 0u32;
        for &len in lengths {
            if len > 15 {
                return Err(Error::InvalidHuffmanTree);
            }
            if len > 0 {
                counts[len as usize] += 1;
                max_len = max_len.max(len as u32);
            }
        }
        let mut kraft: u32 = 0;
        for l in 1..=15u32 {
            kraft += (counts[l as usize] as u32) << (15 - l);
        }
        if kraft > (1 << 15) {
            return Err(Error::InvalidHuffmanTree);
        }

        self.root.fill(UNUSED);
        self.sub.clear();
        self.max_len = max_len;
        if max_len == 0 {
            return Ok(());
        }

        let mut offs = [0u16; 17];
        for l in 1..16 {
            offs[l + 1] = offs[l] + counts[l];
        }
        let total = offs[16] as usize;
        let mut sorted = [0u16; 288];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                sorted[offs[len as usize] as usize] = sym as u16;
                offs[len as usize] += 1;
            }
        }

        let payload = |sym: usize| match alphabet {
            Alphabet::LitLen => lit_payload(sym),
            Alphabet::Dist => dist_payload(sym),
        };

        let mut long = [(0u16, 0u8, 0u16); 288]; // (stream-order code, len, sym)
        let mut nlong = 0usize;
        let mut code: u32 = 0;
        let mut i = 0usize;
        for len in 1..=max_len {
            for _ in 0..counts[len as usize] {
                let sym = sorted[i] as usize;
                i += 1;
                let rev = reverse(code, len);
                if len <= Self::BITS {
                    let e = entry(payload(sym), len);
                    let mut slot = rev as usize;
                    while slot < SIZE {
                        self.root[slot] = e;
                        slot += 1 << len;
                    }
                } else {
                    long[nlong] = (rev as u16, len as u8, sym as u16);
                    nlong += 1;
                }
                code += 1;
            }
            code <<= 1;
        }
        debug_assert_eq!(i, total);

        let mask = SIZE as u16 - 1;
        let mut g = 0usize;
        while g < nlong {
            let prefix = long[g].0 & mask;
            let mut end = g + 1;
            while end < nlong && long[end].0 & mask == prefix {
                end += 1;
            }
            let width = long[end - 1].1 as u32 - Self::BITS;
            let start = self.sub.len();
            self.sub.resize(start + (1 << width), UNUSED);
            self.root[prefix as usize] = EXC | SUB | (start as u32) << 16 | width << 8;
            for &(rev, len, sym) in &long[g..end] {
                let e = entry(payload(sym as usize), len as u32);
                let step = 1usize << (len as u32 - Self::BITS);
                let mut slot = (rev >> Self::BITS) as usize;
                while slot < (1 << width) {
                    self.sub[start + slot] = e;
                    slot += step;
                }
            }
            g = end;
        }
        Ok(())
    }
}

#[inline]
fn reverse(v: u32, n: u32) -> u32 {
    v.reverse_bits() >> (32 - n)
}
