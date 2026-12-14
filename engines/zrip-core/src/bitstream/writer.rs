#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use super::primitives;

pub struct BitWriter {
    #[cfg(feature = "alloc")]
    buf: Vec<u8>,
    bits: u64,
    bits_used: u8,
    pos: usize,
}

#[cfg(feature = "alloc")]
impl Default for BitWriter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "alloc")]
impl BitWriter {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64),
            bits: 0,
            bits_used: 0,
            pos: 0,
        }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap + 8),
            bits: 0,
            bits_used: 0,
            pos: 0,
        }
    }

    pub fn from_vec(mut buf: Vec<u8>) -> Self {
        buf.clear();
        buf.reserve(8);
        Self {
            buf,
            bits: 0,
            bits_used: 0,
            pos: 0,
        }
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        self.flush_remaining();
        self.buf
    }

    #[inline(always)]
    fn ensure_capacity(&mut self) {
        if self.pos + 8 > self.buf.capacity() {
            primitives::set_vec_len(&mut self.buf, self.pos);
            self.buf.reserve(64);
        }
    }

    #[inline(always)]
    pub fn write_bits(&mut self, value: u32, n: u8) {
        if n == 0 {
            return;
        }
        assert!(n <= 25, "bit count must be <= 25");
        assert!(value < (1u32 << n), "value does not fit in bit count");
        self.bits |= (value as u64) << self.bits_used;
        self.bits_used += n;
        if self.bits_used >= 32 {
            self.ensure_capacity();
            primitives::write_u64_le_unaligned(&mut self.buf, self.pos, self.bits);
            let nb = (self.bits_used >> 3) as usize;
            self.pos += nb;
            self.bits >>= nb << 3;
            self.bits_used &= 7;
        }
    }

    pub fn flush_remaining(&mut self) {
        primitives::set_vec_len(&mut self.buf, self.pos);
        while self.bits_used > 0 {
            self.buf.push(self.bits as u8);
            self.bits >>= 8;
            self.bits_used = self.bits_used.saturating_sub(8);
        }
        self.pos = self.buf.len();
    }

    pub fn close_reverse_stream(&mut self) {
        self.write_bits(1, 1);
        self.flush_remaining();
    }

    pub fn bits_written(&self) -> usize {
        self.pos * 8 + self.bits_used as usize
    }

    pub fn into_bytes(mut self) -> Vec<u8> {
        self.flush_remaining();
        self.buf
    }

    pub fn as_bytes(&mut self) -> &[u8] {
        primitives::set_vec_len(&mut self.buf, self.pos);
        &self.buf
    }

    pub fn write_byte(&mut self, b: u8) {
        self.write_bits(b as u32, 8);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }
}
