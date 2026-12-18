// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::vec::Vec;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B32_STD: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

#[inline]
pub fn decode_hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[inline]
pub fn append_hex_lower(out: &mut Vec<u8>, data: &[u8]) {
    out.reserve(data.len() * 2);
    for &b in data {
        out.push(HEX_LOWER[(b >> 4) as usize]);
        out.push(HEX_LOWER[(b & 0x0f) as usize]);
    }
}

#[inline]
pub fn encode_hex_upper(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX_UPPER[(b >> 4) as usize]);
        out.push(HEX_UPPER[(b & 0x0f) as usize]);
    }
    out
}

pub fn decode_hex(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.chunks_exact(2) {
        out.push((decode_hex_nibble(pair[0])? << 4) | decode_hex_nibble(pair[1])?);
    }
    Some(out)
}

#[inline]
pub fn decode_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn append_base64_std(out: &mut Vec<u8>, data: &[u8]) {
    out.reserve(data.len().div_ceil(3) * 4);
    let (triples, tail) = data.as_chunks::<3>();
    for &[b0, b1, b2] in triples {
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(B64_STD[((n >> 18) & 63) as usize]);
        out.push(B64_STD[((n >> 12) & 63) as usize]);
        out.push(B64_STD[((n >> 6) & 63) as usize]);
        out.push(B64_STD[(n & 63) as usize]);
    }
    if !tail.is_empty() {
        let b0 = u32::from(tail[0]);
        let b1 = if tail.len() > 1 { u32::from(tail[1]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8);
        out.push(B64_STD[((n >> 18) & 63) as usize]);
        out.push(B64_STD[((n >> 12) & 63) as usize]);
        out.push(if tail.len() > 1 {
            B64_STD[((n >> 6) & 63) as usize]
        } else {
            b'='
        });
        out.push(b'=');
    }
}

#[inline]
pub fn encode_base64_std(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    append_base64_std(&mut out, data);
    out
}

pub fn decode_base64_exact(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    for chunk in s.chunks_exact(4) {
        let a = u32::from(decode_sextet(chunk[0])?);
        let b = u32::from(decode_sextet(chunk[1])?);
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        if pad1 && !pad2 {
            return None;
        }
        let c = if pad1 { 0 } else { u32::from(decode_sextet(chunk[2])?) };
        let d = if pad2 { 0 } else { u32::from(decode_sextet(chunk[3])?) };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

/// Encode `data` using RFC 4648 Base32 (`hex_alphabet = false`) or Base32hex (`true`) with `=` padding.
pub fn encode_base32(data: &[u8], hex_alphabet: bool) -> Vec<u8> {
    let alpha = if hex_alphabet { B32_HEX } else { B32_STD };
    let mut out = Vec::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut block = [b'='; 8];
        encode_base32_block(chunk, alpha, &mut block);
        out.extend_from_slice(&block);
    }
    out
}

#[inline]
fn encode_base32_block(chunk: &[u8], alpha: &[u8; 32], out: &mut [u8; 8]) {
    let mut v = 0u64;
    for (i, &b) in chunk.iter().enumerate() {
        v |= u64::from(b) << (32 - i * 8);
    }
    let syms = (chunk.len() * 8).div_ceil(5);
    for (i, slot) in out.iter_mut().enumerate().take(syms) {
        *slot = alpha[((v >> (35 - i * 5)) & 31) as usize];
    }
    out[syms..].fill(b'=');
}

#[inline]
fn decode_quintet_std(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'2'..=b'7' => Some(b - b'2' + 26),
        _ => None,
    }
}

#[inline]
fn is_base32_symbol(b: u8, hex_alphabet: bool) -> bool {
    if hex_alphabet {
        matches!(b, b'0'..=b'9' | b'A'..=b'V')
    } else {
        matches!(b, b'A'..=b'Z' | b'2'..=b'7')
    }
}

#[derive(Clone, Debug, Default)]
pub struct Base32Decoder {
    block: [u8; 8],
    len: usize,
}

impl Base32Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(
        &mut self,
        hex_alphabet: bool,
        input: &[u8],
        ignore: bool,
        eof: bool,
        out: &mut Vec<u8>,
    ) -> bool {
        for &b in input {
            if b == b'\n' || (ignore && b != b'=' && !is_base32_symbol(b, hex_alphabet)) {
                continue;
            }
            // Translate only Base32hex digits. Preserve padding and map
            // every other byte to a non-digit, since W..Z would otherwise
            // be accepted by the standard decoder. Keep the decodable prefix.
            self.block[self.len] = if hex_alphabet {
                match b {
                    b'0'..=b'9' => B32_STD[(b - b'0') as usize],
                    b'A'..=b'V' => B32_STD[(b - b'A' + 10) as usize],
                    b'=' => b'=',
                    _ => b'!',
                }
            } else {
                b
            };
            self.len += 1;
            if self.len == 8 {
                self.len = 0;
                if !self.emit(out) {
                    return false;
                }
            }
        }
        if eof && self.len != 0 {
            let pending = self.len;
            self.len = 0;
            if self.block[..pending].contains(&b'=') {
                return false;
            }
            self.block[pending..].fill(b'=');
            return self.emit(out);
        }
        true
    }

    fn emit(&self, out: &mut Vec<u8>) -> bool {
        // GNU emits complete bytes preceding malformed padding or an invalid symbol.
        let mut v = 0u64;
        let mut n = 8usize;
        for (i, &c) in self.block.iter().enumerate() {
            let Some(q) = decode_quintet_std(c) else {
                n = i;
                break;
            };
            v |= u64::from(q) << (35 - i * 5);
        }
        let decoded = [
            (v >> 32) as u8,
            (v >> 24) as u8,
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ];
        let bytes = &decoded[..n * 5 / 8];
        out.extend_from_slice(bytes);
        if n == 8 {
            return true;
        }
        if bytes.is_empty() {
            return false;
        }
        let mut canonical = [b'='; 8];
        encode_base32_block(bytes, B32_STD, &mut canonical);
        canonical == self.block
    }
}

/// Wrap raw encoded bytes at `wrap_col` and write them into `out`.
pub fn wrap_encoded(encoded: &[u8], wrap_col: usize, current_col: &mut usize, out: &mut Vec<u8>) {
    if wrap_col == 0 {
        out.extend_from_slice(encoded);
        return;
    }
    let mut written = 0usize;
    while written < encoded.len() {
        let to_write = (wrap_col - *current_col).min(encoded.len() - written);
        if to_write == 0 {
            out.push(b'\n');
            *current_col = 0;
        } else {
            out.extend_from_slice(&encoded[written..written + to_write]);
            *current_col += to_write;
            written += to_write;
        }
    }
}

/// Decode 2..=4 bytes matching `lib/base64.c::decode_4`, emitting partial valid bytes
/// even on malformed tails before returning `false`.
fn decode_4_chunk(chunk: &[u8], out: &mut Vec<u8>) -> bool {
    if chunk.len() < 2 {
        return false;
    }
    let (Some(v0), Some(v1)) = (decode_sextet(chunk[0]), decode_sextet(chunk[1])) else {
        return false;
    };
    out.push((v0 << 2) | (v1 >> 4));
    if chunk.len() == 2 {
        return false;
    }
    if chunk[2] == b'=' {
        if chunk.len() != 4 || chunk[3] != b'=' {
            return false;
        }
        return (v1 & 0x0f) == 0;
    }
    let Some(v2) = decode_sextet(chunk[2]) else {
        return false;
    };
    out.push((v1 << 4) | (v2 >> 2));
    if chunk.len() == 3 {
        return false;
    }
    if chunk[3] == b'=' {
        if chunk.len() != 4 {
            return false;
        }
        return (v2 & 0x03) == 0;
    }
    let Some(v3) = decode_sextet(chunk[3]) else {
        return false;
    };
    out.push((v2 << 6) | v3);
    true
}

#[derive(Clone, Debug, Default)]
pub struct Base64Decoder {
    buf: [u8; 4],
    len: usize,
}

impl Base64Decoder {
    pub fn new() -> Self {
        Self {
            buf: [0; 4],
            len: 0,
        }
    }

    pub fn feed(&mut self, data: &[u8], ignore_garbage: bool, out: &mut Vec<u8>) -> bool {
        for &b in data {
            if b == b'\n' {
                continue;
            }
            if ignore_garbage && decode_sextet(b).is_none() && b != b'=' {
                continue;
            }
            self.buf[self.len] = b;
            self.len += 1;
            if self.len == 4 {
                self.len = 0;
                if !decode_4_chunk(&self.buf, out) {
                    return false;
                }
            }
        }
        true
    }

    pub fn finalize(&mut self, out: &mut Vec<u8>) -> bool {
        if self.len == 0 {
            return true;
        }
        let pending = self.len;
        let has_pad = self.buf[..pending].contains(&b'=');
        if !has_pad {
            let mut padded = self.buf;
            padded[pending..].fill(b'=');
            self.len = 0;
            decode_4_chunk(&padded, out)
        } else {
            self.len = 0;
            decode_4_chunk(&self.buf[..pending], out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_test_vectors() {
        let cases: &[(&[u8], &[u8], &[u8], &[u8])] = &[
            (b"", b"", b"", b""),
            (b"f", b"Zg==", b"MY======", b"CO======"),
            (b"fo", b"Zm8=", b"MZXQ====", b"CPNG===="),
            (b"foo", b"Zm9v", b"MZXW6===", b"CPNMU==="),
            (b"foob", b"Zm9vYg==", b"MZXW6YQ=", b"CPNMUOG="),
            (b"fooba", b"Zm9vYmE=", b"MZXW6YTB", b"CPNMUOJ1"),
            (b"foobar", b"Zm9vYmFy", b"MZXW6YTBOI======", b"CPNMUOJ1E8======"),
        ];
        for &(raw, b64, b32, b32h) in cases {
            assert_eq!(encode_base64_std(raw), b64);
            assert_eq!(decode_base64_exact(b64).as_deref(), Some(raw));
            assert_eq!(encode_base32(raw, false), b32);
            assert_eq!(encode_base32(raw, true), b32h);

            let mut out = Vec::new();
            let mut d32 = Base32Decoder::new();
            assert!(d32.feed(false, b32, false, true, &mut out));
            assert_eq!(out, raw);

            out.clear();
            let mut d32h = Base32Decoder::new();
            assert!(d32h.feed(true, b32h, false, true, &mut out));
            assert_eq!(out, raw);
        }
    }
}
