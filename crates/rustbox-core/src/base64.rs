// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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

pub fn encode_sextet(v: u8) -> u8 {
    B64_ALPHABET[(v & 63) as usize]
}

pub fn encode_block3(b0: u8, b1: u8, b2: u8) -> [u8; 4] {
    [
        encode_sextet(b0 >> 2),
        encode_sextet(((b0 & 0x03) << 4) | (b1 >> 4)),
        encode_sextet(((b1 & 0x0f) << 2) | (b2 >> 6)),
        encode_sextet(b2 & 0x3f),
    ]
}

pub fn decode_block4(c0: u8, c1: u8, c2: u8, c3: u8) -> Option<[u8; 3]> {
    let v0 = decode_sextet(c0)?;
    let v1 = decode_sextet(c1)?;
    let v2 = decode_sextet(c2)?;
    let v3 = decode_sextet(c3)?;
    Some([(v0 << 2) | (v1 >> 4), (v1 << 4) | (v2 >> 2), (v2 << 6) | v3])
}

/// Encode raw bytes into RFC 4648 Base64 without line breaks.
pub fn encode_raw(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0usize;
    while i + 3 <= input.len() {
        out.extend_from_slice(&encode_block3(input[i], input[i + 1], input[i + 2]));
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let b0 = input[i];
        out.push(encode_sextet(b0 >> 2));
        out.push(encode_sextet((b0 & 0x03) << 4));
        out.push(b'=');
        out.push(b'=');
    } else if rem == 2 {
        let b0 = input[i];
        let b1 = input[i + 1];
        out.push(encode_sextet(b0 >> 2));
        out.push(encode_sextet(((b0 & 0x03) << 4) | (b1 >> 4)));
        out.push(encode_sextet((b1 & 0x0f) << 2));
        out.push(b'=');
    }
    out
}

/// Wrap raw encoded bytes at `wrap_col` and write them via `emit`.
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
            let mut i = pending;
            while i < 4 {
                padded[i] = b'=';
                i += 1;
            }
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
    fn encodes_and_decodes_rfc4648_and_partial_invalid_gnu_style() {
        assert_eq!(encode_raw(b"abc"), b"YWJj");
        assert_eq!(encode_raw(b"foobar"), b"Zm9vYmFy");
        let mut out = Vec::new();
        let mut col = 0;
        let enc = encode_raw(b"abcdef");
        wrap_encoded(&enc, 4, &mut col, &mut out);
        out.push(b'\n');
        assert_eq!(out, b"YWJj\nZGVm\n");

        // Canonical GNU `base64 --decode <<< "invalid!"` outputs partial bytes and fails
        let mut dec = Base64Decoder::new();
        let mut decoded = Vec::new();
        let ok = dec.feed(b"invalid!", false, &mut decoded);
        assert!(!ok);
        assert_eq!(decoded, b"\x8a{\xda\x96'");

        // Canonical auto-padding on unpadded tail (`YWJjCg` -> `abc\n`)
        let mut dec2 = Base64Decoder::new();
        let mut dec2_out = Vec::new();
        assert!(dec2.feed(b"YWJjCg", false, &mut dec2_out));
        assert!(dec2.finalize(&mut dec2_out));
        assert_eq!(dec2_out, b"abc\n");
    }
}
