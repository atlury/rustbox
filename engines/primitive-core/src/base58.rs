// SPDX-License-Identifier: MIT
//! Streaming adaptation of the radix conversion in bs58 0.5.1.
//! The conversion state is a little-endian array of digits in the output radix.
extern crate alloc;
use alloc::{string::String, vec::Vec};
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub struct Base58 {
    decode: bool,
    digits: Vec<u8>,
    leading_zeroes: usize,
}
impl Base58 {
    pub fn new(decode: bool) -> Self {
        Self {
            decode,
            digits: Vec::new(),
            leading_zeroes: 0,
        }
    }
    pub fn update(&mut self, bytes: &[u8], ignore: bool) -> Result<(), String> {
        let (from, to) = if self.decode {
            (58u16, 256u16)
        } else {
            (256, 58)
        };
        for &b in bytes {
            let mut carry = if self.decode {
                if b == b'\n' {
                    continue;
                }
                let Some(i) = ALPHABET.iter().position(|&digit| digit == b) else {
                    if ignore {
                        continue;
                    }
                    return Err("invalid input".into());
                };
                i as u16
            } else {
                u16::from(b)
            };
            if carry == 0 && self.digits.is_empty() {
                self.leading_zeroes = self
                    .leading_zeroes
                    .checked_add(1)
                    .ok_or("input too large")?;
                continue;
            }
            for digit in &mut self.digits {
                carry += u16::from(*digit) * from;
                *digit = (carry % to) as u8;
                carry /= to;
            }
            while carry != 0 {
                self.digits.try_reserve(1).map_err(|_| "input too large")?;
                self.digits.push((carry % to) as u8);
                carry /= to;
            }
        }
        Ok(())
    }
    pub fn finish(mut self) -> Result<Vec<u8>, String> {
        self.digits
            .try_reserve(self.leading_zeroes)
            .map_err(|_| "input too large")?;
        self.digits
            .resize(self.digits.len() + self.leading_zeroes, 0);
        self.digits.reverse();
        if !self.decode {
            for d in &mut self.digits {
                *d = ALPHABET[usize::from(*d)];
            }
        }
        Ok(self.digits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_boundaries_and_leading_zeroes() {
        let mut input = alloc::vec![0;300];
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
