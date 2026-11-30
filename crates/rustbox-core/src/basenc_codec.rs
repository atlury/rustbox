// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use crate::base32::{Base32Decoder, encode_raw as b32_encode_raw};
use crate::base64::{
    Base64Decoder, encode_raw as b64_encode_raw, wrap_encoded as b64_wrap_encoded,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BasencMode {
    Base64,
    Base64Url,
    Base58,
    Base32,
    Base32Hex,
    Base16,
    Base2Msbf,
    Base2Lsbf,
    Z85,
}

#[inline]
pub const fn b16_enc_nibble(n: u8) -> u8 {
    let v = n & 0x0f;
    if v < 10 { v + b'0' } else { (v - 10) + b'A' }
}

#[inline]
pub const fn b16_dec_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

pub fn wrap_encoded(raw: &[u8], wrap_col: usize) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw.len() + raw.len() / wrap_col.max(1) + 2);
    let mut col = 0usize;
    b64_wrap_encoded(raw, wrap_col, &mut col, &mut out);
    if wrap_col > 0 && col > 0 {
        out.push(b'\n');
    }
    out
}

pub fn cut_range_contains(lo: usize, hi: usize, pos: usize) -> bool {
    pos >= 1 && pos >= lo && (hi == 0 || pos <= hi)
}

const Z85_ENC: &[u8; 85] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

#[rustfmt::skip]
const Z85_DEC: [i8; 93] = [
    68, -1, 84, 83, 82, 72, -1,
    75, 76, 70, 65, -1, 63, 62, 69,
     0,  1,  2,  3,  4,  5,  6,  7,  8,  9,
    64, -1, 73, 66, 74, 71, 81,
    36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
    46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
    56, 57, 58, 59, 60, 61,
    77, -1, 78, 67, -1, -1,
    10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    30, 31, 32, 33, 34, 35,
    79, -1, 80,
];

const B58_ALPHA: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_dec_digit(b: u8) -> Option<u8> {
    B58_ALPHA.iter().position(|&c| c == b).map(|i| i as u8)
}

fn base32_norm_to_hex_byte(b: u8) -> u8 {
    match b {
        b'A'..=b'J' => b - b'A' + b'0',
        b'K'..=b'Z' => b - b'K' + b'A',
        b'2'..=b'7' => b - b'2' + b'Q',
        _ => b,
    }
}

fn base32_hex_to_norm_byte(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0' + b'A',
        b'A'..=b'P' => b - b'A' + b'K',
        b'Q'..=b'V' => b - b'Q' + b'2',
        _ => b,
    }
}

fn encode_base58_raw(input: &[u8]) -> Vec<u8> {
    let mut zeros = 0usize;
    while zeros < input.len() && input[zeros] == 0 {
        zeros += 1;
    }
    let rem = &input[zeros..];
    if rem.is_empty() {
        return vec![b'1'; zeros];
    }
    // Convert big-endian base-256 slice into base-58 digits (least significant first).
    let mut digits = Vec::new();
    for &byte in rem {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            let v = u32::from(*d) * 256 + carry;
            *d = (v % 58) as u8;
            carry = v / 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = Vec::with_capacity(zeros + digits.len());
    out.resize(zeros, b'1');
    for &d in digits.iter().rev() {
        out.push(B58_ALPHA[d as usize]);
    }
    out
}

fn decode_base58_raw(input: &[u8], ignore_garbage: bool) -> (Vec<u8>, bool) {
    let mut filtered = Vec::with_capacity(input.len());
    for &b in input {
        if b == b'\n' {
            continue;
        }
        if let Some(d) = base58_dec_digit(b) {
            filtered.push(d);
        } else if ignore_garbage {
            continue;
        } else {
            return (Vec::new(), false);
        }
    }
    let mut zeros = 0usize;
    while zeros < filtered.len() && filtered[zeros] == 0 {
        zeros += 1;
    }
    let rem = &filtered[zeros..];
    if rem.is_empty() {
        return (vec![0u8; zeros], true);
    }
    let mut bytes = Vec::new();
    for &d in rem {
        let mut carry = u32::from(d);
        for byte in &mut bytes {
            let v = u32::from(*byte) * 58 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = Vec::with_capacity(zeros + bytes.len());
    out.resize(zeros, 0);
    for &b in bytes.iter().rev() {
        out.push(b);
    }
    (out, true)
}

/// Encode `input` according to `mode`, returning raw encoded bytes (before line wrapping)
/// or partial output + error for Z85 non-multiple-of-4 input.
pub fn encode_raw(mode: BasencMode, input: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    match mode {
        BasencMode::Base64 => Ok(b64_encode_raw(input)),
        BasencMode::Base64Url => {
            let mut v = b64_encode_raw(input);
            for b in &mut v {
                match *b {
                    b'+' => *b = b'-',
                    b'/' => *b = b'_',
                    _ => {}
                }
            }
            Ok(v)
        }
        BasencMode::Base32 => Ok(b32_encode_raw(input)),
        BasencMode::Base32Hex => {
            let mut v = b32_encode_raw(input);
            for b in &mut v {
                *b = base32_norm_to_hex_byte(*b);
            }
            Ok(v)
        }
        BasencMode::Base16 => {
            let mut out = Vec::with_capacity(input.len() * 2);
            for &b in input {
                out.push(b16_enc_nibble(b >> 4));
                out.push(b16_enc_nibble(b));
            }
            Ok(out)
        }
        BasencMode::Base2Msbf => {
            let mut out = Vec::with_capacity(input.len() * 8);
            for &b in input {
                for bit in (0..8).rev() {
                    out.push(if ((b >> bit) & 1) != 0 { b'1' } else { b'0' });
                }
            }
            Ok(out)
        }
        BasencMode::Base2Lsbf => {
            let mut out = Vec::with_capacity(input.len() * 8);
            for &b in input {
                for bit in 0..8 {
                    out.push(if ((b >> bit) & 1) != 0 { b'1' } else { b'0' });
                }
            }
            Ok(out)
        }
        BasencMode::Z85 => {
            let mut out = Vec::with_capacity((input.len() / 4) * 5);
            let mut chunks = input.chunks_exact(4);
            for q in &mut chunks {
                let mut v = (u32::from(q[0]) << 24)
                    | (u32::from(q[1]) << 16)
                    | (u32::from(q[2]) << 8)
                    | u32::from(q[3]);
                let mut enc = [0u8; 5];
                for j in (0..5).rev() {
                    enc[j] = Z85_ENC[(v % 85) as usize];
                    v /= 85;
                }
                out.extend_from_slice(&enc);
            }
            if !chunks.remainder().is_empty() {
                return Err(out);
            }
            Ok(out)
        }
        BasencMode::Base58 => Ok(encode_base58_raw(input)),
    }
}

/// Decode `input` according to `mode`, returning `(partial_or_full_decoded, ok)`.
pub fn decode(mode: BasencMode, input: &[u8], ignore_garbage: bool) -> (Vec<u8>, bool) {
    match mode {
        BasencMode::Base64 => {
            let mut out = Vec::new();
            let mut dec = Base64Decoder::new();
            let ok = dec.feed(input, ignore_garbage, &mut out) && dec.finalize(&mut out);
            (out, ok)
        }
        BasencMode::Base64Url => {
            let mut trans = Vec::with_capacity(input.len());
            for &b in input {
                if b == b'\n' {
                    continue;
                }
                if b == b'+' || b == b'/' {
                    if ignore_garbage {
                        continue;
                    }
                    let mut dec = Base64Decoder::new();
                    let mut out = Vec::new();
                    let _ = dec.feed(&trans, false, &mut out);
                    return (out, false);
                }
                trans.push(match b {
                    b'-' => b'+',
                    b'_' => b'/',
                    other => other,
                });
            }
            let mut out = Vec::new();
            let mut dec = Base64Decoder::new();
            let ok = dec.feed(&trans, ignore_garbage, &mut out) && dec.finalize(&mut out);
            (out, ok)
        }
        BasencMode::Base32 => {
            let mut out = Vec::new();
            let mut dec = Base32Decoder::new();
            let ok = dec.feed(input, ignore_garbage, &mut out) && dec.finalize(&mut out);
            (out, ok)
        }
        BasencMode::Base32Hex => {
            let mut trans = Vec::with_capacity(input.len());
            for &b in input {
                if b == b'\n' || b == b'=' {
                    trans.push(b);
                } else if matches!(b, b'0'..=b'9' | b'A'..=b'V') {
                    trans.push(base32_hex_to_norm_byte(b));
                } else if ignore_garbage {
                    continue;
                } else {
                    let mut dec = Base32Decoder::new();
                    let mut out = Vec::new();
                    let _ = dec.feed(&trans, false, &mut out);
                    return (out, false);
                }
            }
            let mut out = Vec::new();
            let mut dec = Base32Decoder::new();
            let ok = dec.feed(&trans, false, &mut out) && dec.finalize(&mut out);
            (out, ok)
        }
        BasencMode::Base16 => {
            let mut out = Vec::with_capacity(input.len() / 2);
            let mut hi: Option<u8> = None;
            for &b in input {
                if b == b'\n' {
                    continue;
                }
                if let Some(n) = b16_dec_nibble(b) {
                    if let Some(h) = hi.take() {
                        out.push((h << 4) | n);
                    } else {
                        hi = Some(n);
                    }
                } else if ignore_garbage {
                    continue;
                } else {
                    return (out, false);
                }
            }
            (out, hi.is_none())
        }
        BasencMode::Base2Msbf | BasencMode::Base2Lsbf => {
            let msb = mode == BasencMode::Base2Msbf;
            let mut out = Vec::with_capacity(input.len() / 8);
            let mut octet = 0u8;
            let mut bits = 0u8;
            for &b in input {
                if b == b'\n' {
                    continue;
                }
                let bit = match b {
                    b'0' => 0u8,
                    b'1' => 1u8,
                    _ if ignore_garbage => continue,
                    _ => return (out, false),
                };
                if msb {
                    octet = (octet << 1) | bit;
                } else {
                    octet |= bit << bits;
                }
                bits += 1;
                if bits == 8 {
                    out.push(octet);
                    octet = 0;
                    bits = 0;
                }
            }
            (out, bits == 0)
        }
        BasencMode::Z85 => {
            let mut out = Vec::with_capacity((input.len() / 5) * 4);
            let mut octets = [0u64; 5];
            let mut count = 0usize;
            for &b in input {
                if b == b'\n' {
                    continue;
                }
                let val = if (33..=125).contains(&b) {
                    Z85_DEC[(b - 33) as usize]
                } else {
                    -1
                };
                if val < 0 {
                    if ignore_garbage {
                        continue;
                    }
                    return (out, false);
                }
                octets[count] = val as u64;
                count += 1;
                if count == 5 {
                    count = 0;
                    let total = octets[0] * (85 * 85 * 85 * 85)
                        + octets[1] * (85 * 85 * 85)
                        + octets[2] * (85 * 85)
                        + octets[3] * 85
                        + octets[4];
                    if total > u64::from(u32::MAX) {
                        return (out, false);
                    }
                    let v = total as u32;
                    out.push((v >> 24) as u8);
                    out.push(((v >> 16) & 0xff) as u8);
                    out.push(((v >> 8) & 0xff) as u8);
                    out.push((v & 0xff) as u8);
                }
            }
            (out, count == 0)
        }
        BasencMode::Base58 => decode_base58_raw(input, ignore_garbage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basenc_codecs_match_gnu_vectors() {
        assert_eq!(encode_raw(BasencMode::Base16, b"\x00\xffabc").unwrap(), b"00FF616263");
        assert_eq!(decode(BasencMode::Base16, b"00FF616263", false), (b"\x00\xffabc".to_vec(), true));
        assert_eq!(encode_raw(BasencMode::Base2Msbf, b"A").unwrap(), b"01000001");
        assert_eq!(encode_raw(BasencMode::Base2Lsbf, b"A").unwrap(), b"10000010");
        assert_eq!(decode(BasencMode::Base2Msbf, b"01000001", false), (b"A".to_vec(), true));
        assert_eq!(decode(BasencMode::Base2Lsbf, b"10000010", false), (b"A".to_vec(), true));
        assert_eq!(encode_raw(BasencMode::Z85, b"abcd").unwrap(), b"vpA.S");
        assert_eq!(decode(BasencMode::Z85, b"vpA.S", false), (b"abcd".to_vec(), true));
        assert_eq!(decode(BasencMode::Base64, b"invalid!", false), (b"\x8a{\xda\x96'".to_vec(), false));
        let b58 = encode_raw(BasencMode::Base58, b"\x00\x00hello").unwrap();
        assert!(b58.starts_with(b"11"));
        assert_eq!(decode(BasencMode::Base58, &b58, false), (b"\x00\x00hello".to_vec(), true));
        let b64u = encode_raw(BasencMode::Base64Url, b"\xfb\xff").unwrap();
        assert_eq!(b64u, b"-_8=");
        assert_eq!(decode(BasencMode::Base64Url, &b64u, false), (b"\xfb\xff".to_vec(), true));
        let b32h = encode_raw(BasencMode::Base32Hex, b"foo").unwrap();
        assert_eq!(decode(BasencMode::Base32Hex, &b32h, false), (b"foo".to_vec(), true));
    }
}
