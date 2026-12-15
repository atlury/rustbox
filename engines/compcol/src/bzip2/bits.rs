#![allow(dead_code)] // some helpers are read only by tests / future encoder polish

extern crate alloc;
use alloc::vec::Vec;

use crate::error::Error;

pub(crate) struct BitReader<'a> {
    buf: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, bit_pos: 0 }
    }

    pub(crate) fn new_at(buf: &'a [u8], bit_pos: usize) -> Self {
        Self { buf, bit_pos }
    }

    #[inline]
    pub(crate) fn total_bits(&self) -> usize {
        self.buf.len() * 8
    }

    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.total_bits().saturating_sub(self.bit_pos)
    }

    #[inline]
    pub(crate) fn position(&self) -> usize {
        self.bit_pos
    }

    #[inline]
    pub(crate) fn bytes_consumed(&self) -> usize {
        self.bit_pos / 8
    }

    pub(crate) fn align_to_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }

    #[inline]
    pub(crate) fn read_bit(&mut self) -> Result<u32, Error> {
        if self.bit_pos >= self.total_bits() {
            return Err(Error::UnexpectedEnd);
        }
        let byte = self.buf[self.bit_pos >> 3];
        let shift = 7 - (self.bit_pos & 7);
        let v = (byte >> shift) & 1;
        self.bit_pos += 1;
        Ok(v as u32)
    }

    pub(crate) fn read_bits(&mut self, n: u32) -> Result<u32, Error> {
        debug_assert!(n <= 32);
        let mut v: u32 = 0;
        for _ in 0..n {
            v = (v << 1) | self.read_bit()?;
        }
        Ok(v)
    }

    #[inline(always)]
    pub(crate) fn peek32(&self) -> (u32, usize) {
        let byte = self.bit_pos >> 3;
        let shift = (self.bit_pos & 7) as u32;
        if let Some(src) = self.buf.get(byte..byte + 8) {
            let mut w = [0u8; 8];
            w.copy_from_slice(src);
            return (((u64::from_be_bytes(w) << shift) >> 32) as u32, 32);
        }
        let mut w = [0u8; 8];
        let tail = self.buf.get(byte..).unwrap_or(&[]);
        w[..tail.len()].copy_from_slice(tail);
        let avail = (tail.len() * 8).saturating_sub(shift as usize).min(32);
        (((u64::from_be_bytes(w) << shift) >> 32) as u32, avail)
    }

    #[inline(always)]
    pub(crate) fn skip(&mut self, n: usize) {
        self.bit_pos += n;
    }

    pub(crate) fn read_bits_48(&mut self) -> Result<u64, Error> {
        let hi = self.read_bits(24)? as u64;
        let lo = self.read_bits(24)? as u64;
        Ok((hi << 24) | lo)
    }
}

pub(crate) struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u32,
    last_n: u32,
}

impl BitWriter {
    #[cfg(test)]
    pub(crate) fn into_bytes(mut self) -> Vec<u8> {
        self.align_to_byte();
        self.out
    }

    pub(crate) fn new() -> Self {
        Self {
            out: Vec::new(),
            acc: 0,
            nbits: 0,
            last_n: 0,
        }
    }

    #[inline]
    pub(crate) fn write_bit(&mut self, b: u32) {
        self.write_bits(1, b);
    }

    #[inline(always)]
    pub(crate) fn write_bits(&mut self, n: u32, v: u32) {
        debug_assert!((1..=32).contains(&n));
        self.put(n, v as u64 & ((1u64 << n) - 1));
    }

    #[inline(always)]
    pub(crate) fn put(&mut self, n: u32, v: u64) {
        debug_assert!(v >> n == 0);
        self.acc = (self.acc << n) | v;
        self.nbits += n;
        if self.nbits >= 32 {
            self.nbits -= 32;
            let word = (self.acc >> self.nbits) as u32;
            self.out.extend_from_slice(&word.to_be_bytes());
        }
        self.last_n = n;
    }

    pub(crate) fn write_codes(&mut self, codes: &[u32], symbols: &[u16]) {
        let Some(&last) = symbols.last() else {
            return;
        };
        self.spill();
        let start = self.out.len();
        self.out.resize(start + symbols.len() * 3 + 8, 0);
        let buf = &mut self.out[start..];
        let (mut acc, mut nbits, mut pos) = (self.acc, self.nbits, 0usize);
        for &s in symbols {
            let e = codes[s as usize];
            let n = e >> 24;
            debug_assert!((1..=24).contains(&n));
            acc = (acc << n) | u64::from(e & 0x00FF_FFFF);
            nbits += n;
            let top = acc << (64 - nbits);
            buf[pos..pos + 8].copy_from_slice(&top.to_be_bytes());
            pos += (nbits >> 3) as usize;
            nbits &= 7;
        }
        self.out.truncate(start + pos);
        (self.acc, self.nbits) = (acc, nbits);
        self.last_n = codes[last as usize] >> 24;
    }

    fn spill(&mut self) {
        while self.nbits >= 8 {
            self.nbits -= 8;
            self.out.push((self.acc >> self.nbits) as u8);
        }
    }

    pub(crate) fn write_bits_48(&mut self, v: u64) {
        let hi = ((v >> 24) & 0x00FF_FFFF) as u32;
        let lo = (v & 0x00FF_FFFF) as u32;
        self.write_bits(24, hi);
        self.write_bits(24, lo);
    }

    pub(crate) fn align_to_byte(&mut self) {
        self.spill();
        if self.nbits > 0 {
            self.out.push((self.acc << (8 - self.nbits)) as u8);
            self.acc = 0;
            self.nbits = 0;
        }
    }

    pub(crate) fn take_settled(&mut self, dst: &mut Vec<u8>) {
        self.spill();
        let pending = self.out.len() * 8 + self.nbits as usize;
        let settled = pending.saturating_sub(self.last_n as usize) / 8;
        dst.extend_from_slice(&self.out[..settled]);
        self.out.drain(..settled);
    }

    pub(crate) fn take_all(&mut self, dst: &mut Vec<u8>) {
        self.spill();
        dst.append(&mut self.out);
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn round_trip_msb_first() {
        // Write 0xAB byte = 1010 1011 as 8 bits, read back, get 0xAB.
        let mut w = BitWriter::new();
        w.write_bits(8, 0xAB);
        let bytes = w.into_bytes();
        assert_eq!(bytes, vec![0xAB]);
        let mut r = BitReader::new(&bytes);
        assert_eq!(r.read_bits(8).unwrap(), 0xAB);
    }

    #[test]
    fn nibble_split() {
        // Top nibble is read first.
        let mut w = BitWriter::new();
        w.write_bits(4, 0xA);
        w.write_bits(4, 0xB);
        let bytes = w.into_bytes();
        assert_eq!(bytes, vec![0xAB]);
        let mut r = BitReader::new(&bytes);
        assert_eq!(r.read_bits(4).unwrap(), 0xA);
        assert_eq!(r.read_bits(4).unwrap(), 0xB);
    }

    #[test]
    fn cross_byte_field() {
        // A 12-bit field spanning a byte boundary should preserve order.
        let mut w = BitWriter::new();
        w.write_bits(12, 0xABC);
        w.write_bits(4, 0xD);
        let bytes = w.into_bytes();
        assert_eq!(bytes, vec![0xAB, 0xCD]);
        let mut r = BitReader::new(&bytes);
        assert_eq!(r.read_bits(12).unwrap(), 0xABC);
        assert_eq!(r.read_bits(4).unwrap(), 0xD);
    }

    #[test]
    fn magic_48() {
        // bzip2 block magic = 0x31_4159_2653_59.
        let mut w = BitWriter::new();
        w.write_bits_48(0x3141_5926_5359);
        let bytes = w.into_bytes();
        assert_eq!(bytes, vec![0x31, 0x41, 0x59, 0x26, 0x53, 0x59]);
        let mut r = BitReader::new(&bytes);
        assert_eq!(r.read_bits_48().unwrap(), 0x3141_5926_5359);
    }

    #[test]
    fn unexpected_end() {
        let buf = [0u8; 0];
        let mut r = BitReader::new(&buf);
        assert!(r.read_bit().is_err());
    }
}
