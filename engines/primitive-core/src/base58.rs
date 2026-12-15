// SPDX-License-Identifier: MIT
//! Streaming radix conversion for Base58 with `u32` super-limbs (`58^5` / `2^32`)
//! and `O(1)` symbol lookup.
extern crate alloc;
use alloc::{string::String, vec::Vec};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const ENCODE_RADIX: u64 = 58 * 58 * 58 * 58 * 58; // 58^5 = 656,356,768 < 2^30

const fn build_decode_table() -> [u8; 256] {
    let mut t = [0xFFu8; 256];
    let mut i = 0;
    while i < 58 {
        t[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    t
}

const DECODE: [u8; 256] = build_decode_table();

pub struct Base58 {
    decode: bool,
    limbs: Vec<u32>,
    leading_zeroes: usize,
    total_accepted: usize,
}

impl Base58 {
    pub fn new(decode: bool) -> Self {
        Self {
            decode,
            limbs: Vec::new(),
            leading_zeroes: 0,
            total_accepted: 0,
        }
    }

    pub fn update(&mut self, bytes: &[u8], ignore: bool) -> Result<(), String> {
        for &b in bytes {
            let val = if self.decode {
                if b == b'\n' {
                    continue;
                }
                let d = DECODE[b as usize];
                if d == 0xFF {
                    if ignore {
                        continue;
                    }
                    return Err("invalid input".into());
                }
                u64::from(d)
            } else {
                u64::from(b)
            };
            self.total_accepted = self
                .total_accepted
                .checked_add(1)
                .filter(|&n| n <= MAX_INPUT_BYTES)
                .ok_or("input too large")?;
            if val == 0 && self.limbs.is_empty() {
                self.leading_zeroes = self
                    .leading_zeroes
                    .checked_add(1)
                    .ok_or("input too large")?;
                continue;
            }
            let mut carry = val;
            if self.decode {
                for limb in &mut self.limbs {
                    let cur = u64::from(*limb) * 58 + carry;
                    *limb = cur as u32;
                    carry = cur >> 32;
                }
                if carry != 0 {
                    self.limbs.try_reserve(1).map_err(|_| "input too large")?;
                    self.limbs.push(carry as u32);
                }
            } else {
                for limb in &mut self.limbs {
                    let cur = (u64::from(*limb) << 8) + carry;
                    *limb = (cur % ENCODE_RADIX) as u32;
                    carry = cur / ENCODE_RADIX;
                }
                while carry != 0 {
                    self.limbs.try_reserve(1).map_err(|_| "input too large")?;
                    self.limbs.push((carry % ENCODE_RADIX) as u32);
                    carry /= ENCODE_RADIX;
                }
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Vec<u8>, String> {
        if self.decode {
            let payload_cap = self.limbs.len().saturating_mul(4);
            let mut out = Vec::new();
            out.try_reserve(self.leading_zeroes.saturating_add(payload_cap))
                .map_err(|_| "input too large")?;
            out.resize(self.leading_zeroes, 0);
            if let Some((&top, rest)) = self.limbs.split_last() {
                let top_bytes = top.to_be_bytes();
                let first_nz = top_bytes.iter().position(|&b| b != 0).unwrap_or(4);
                out.extend_from_slice(&top_bytes[first_nz..]);
                for &limb in rest.iter().rev() {
                    out.extend_from_slice(&limb.to_be_bytes());
                }
            }
            Ok(out)
        } else {
            let payload_cap = self.limbs.len().saturating_mul(5);
            let mut out = Vec::new();
            out.try_reserve(self.leading_zeroes.saturating_add(payload_cap))
                .map_err(|_| "input too large")?;
            out.resize(self.leading_zeroes, b'1');
            if let Some((&top, rest)) = self.limbs.split_last() {
                let mut v = top;
                let mut digits = [0u8; 5];
                let mut n = 0usize;
                while v != 0 {
                    digits[n] = ALPHABET[(v % 58) as usize];
                    v /= 58;
                    n += 1;
                }
                for i in (0..n).rev() {
                    out.push(digits[i]);
                }
                for &limb in rest.iter().rev() {
                    let mut v = limb;
                    let mut group = [b'1'; 5];
                    for slot in group.iter_mut().rev() {
                        *slot = ALPHABET[(v % 58) as usize];
                        v /= 58;
                    }
                    out.extend_from_slice(&group);
                }
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_boundaries_and_leading_zeroes() {
        let mut input = alloc::vec![0; 300];
        input.extend(0..=255);
        let mut encoder = Base58::new(false);
        for chunk in input.chunks(13) {
            encoder.update(chunk, false).unwrap();
        }
        let encoded = encoder.finish().unwrap();
        assert!(encoded[..301].iter().all(|&b| b == b'1'));
        let mut decoder = Base58::new(true);
        for chunk in encoded.chunks(17) {
            decoder.update(chunk, false).unwrap();
        }
        assert_eq!(decoder.finish().unwrap(), input);
    }

    #[test]
    fn rejects_non_alphabet_and_preserves_zero_digits() {
        for bad in [0, b'O', b'0', b'I', b'l', 255] {
            assert!(Base58::new(true).update(&[bad], false).is_err());
            let mut decoder = Base58::new(true);
            decoder.update(&[b'1', bad, b'1'], true).unwrap();
            assert_eq!(decoder.finish().unwrap(), [0, 0]);
        }
    }
}
