// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn decode_quintet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'2'..=b'7' => Some(b - b'2' + 26),
        _ => None,
    }
}

pub fn encode_quintet(v: u8) -> u8 {
    B32_ALPHABET[(v & 31) as usize]
}

pub fn encode_block5(b: [u8; 5]) -> [u8; 8] {
    [
        encode_quintet(b[0] >> 3),
        encode_quintet(((b[0] & 0x07) << 2) | (b[1] >> 6)),
        encode_quintet((b[1] >> 1) & 0x1f),
        encode_quintet(((b[1] & 0x01) << 4) | (b[2] >> 4)),
        encode_quintet(((b[2] & 0x0f) << 1) | (b[3] >> 7)),
        encode_quintet((b[3] >> 2) & 0x1f),
        encode_quintet(((b[3] & 0x03) << 3) | (b[4] >> 5)),
        encode_quintet(b[4] & 0x1f),
    ]
}

pub fn decode_block8(c: [u8; 8]) -> Option<[u8; 5]> {
    let v0 = decode_quintet(c[0])?;
    let v1 = decode_quintet(c[1])?;
    let v2 = decode_quintet(c[2])?;
    let v3 = decode_quintet(c[3])?;
    let v4 = decode_quintet(c[4])?;
    let v5 = decode_quintet(c[5])?;
    let v6 = decode_quintet(c[6])?;
    let v7 = decode_quintet(c[7])?;
    Some([
        (v0 << 3) | (v1 >> 2),
        (v1 << 6) | (v2 << 1) | (v3 >> 4),
        (v3 << 4) | (v4 >> 1),
        (v4 << 7) | (v5 << 2) | (v6 >> 3),
        (v6 << 5) | v7,
    ])
}

/// Encode raw bytes into RFC 4648 Base32 without line breaks.
pub fn encode_raw(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(((input.len() + 4) / 5) * 8);
    let mut i = 0usize;
    while i + 5 <= input.len() {
        out.extend_from_slice(&encode_block5([
            input[i],
            input[i + 1],
            input[i + 2],
            input[i + 3],
            input[i + 4],
        ]));
        i += 5;
    }
    let rem = input.len() - i;
    if rem > 0 {
        let b0 = input[i];
        let b1 = if rem > 1 { input[i + 1] } else { 0 };
        let b2 = if rem > 2 { input[i + 2] } else { 0 };
        let b3 = if rem > 3 { input[i + 3] } else { 0 };
        out.push(encode_quintet(b0 >> 3));
        out.push(encode_quintet(((b0 & 0x07) << 2) | (b1 >> 6)));
        if rem == 1 {
            out.extend_from_slice(b"======");
        } else {
            out.push(encode_quintet((b1 >> 1) & 0x1f));
            out.push(encode_quintet(((b1 & 0x01) << 4) | (b2 >> 4)));
            if rem == 2 {
                out.extend_from_slice(b"====");
            } else {
                out.push(encode_quintet(((b2 & 0x0f) << 1) | (b3 >> 7)));
                if rem == 3 {
                    out.extend_from_slice(b"===");
                } else {
                    out.push(encode_quintet((b3 >> 2) & 0x1f));
                    out.push(encode_quintet((b3 & 0x03) << 3));
                    out.push(b'=');
                }
            }
        }
    }
    out
}

/// Decode up to 8 bytes matching `lib/base32.c::decode_8`.
fn decode_8_chunk(chunk: &[u8], out: &mut Vec<u8>) -> bool {
    if chunk.len() < 8 {
        return false;
    }
    let (Some(v0), Some(v1)) = (decode_quintet(chunk[0]), decode_quintet(chunk[1])) else {
        return false;
    };
    out.push((v0 << 3) | (v1 >> 2));

    if chunk[2] == b'=' {
        if chunk[3] != b'=' || chunk[4] != b'=' || chunk[5] != b'=' || chunk[6] != b'='
            || chunk[7] != b'='
        {
            return false;
        }
        return (v1 & 0x03) == 0;
    }

    let (Some(v2), Some(v3)) = (decode_quintet(chunk[2]), decode_quintet(chunk[3])) else {
        return false;
    };
    out.push((v1 << 6) | (v2 << 1) | (v3 >> 4));

    if chunk[4] == b'=' {
        if chunk[5] != b'=' || chunk[6] != b'=' || chunk[7] != b'=' {
            return false;
        }
        return (v3 & 0x0f) == 0;
    }

    let Some(v4) = decode_quintet(chunk[4]) else {
        return false;
    };
    out.push((v3 << 4) | (v4 >> 1));

    if chunk[5] == b'=' {
        if chunk[6] != b'=' || chunk[7] != b'=' {
            return false;
        }
        return (v4 & 0x01) == 0;
    }

    let (Some(v5), Some(v6)) = (decode_quintet(chunk[5]), decode_quintet(chunk[6])) else {
        return false;
    };
    out.push((v4 << 7) | (v5 << 2) | (v6 >> 3));

    if chunk[7] == b'=' {
        return (v6 & 0x07) == 0;
    }

    let Some(v7) = decode_quintet(chunk[7]) else {
        return false;
    };
    out.push((v6 << 5) | v7);
    true
}

#[derive(Clone, Debug, Default)]
pub struct Base32Decoder {
    buf: [u8; 8],
    len: usize,
}

impl Base32Decoder {
    pub fn new() -> Self {
        Self {
            buf: [0; 8],
            len: 0,
        }
    }

    pub fn feed(&mut self, data: &[u8], ignore_garbage: bool, out: &mut Vec<u8>) -> bool {
        for &b in data {
            if b == b'\n' {
                continue;
            }
            if ignore_garbage && decode_quintet(b).is_none() && b != b'=' {
                continue;
            }
            self.buf[self.len] = b;
            self.len += 1;
            if self.len == 8 {
                self.len = 0;
                if !decode_8_chunk(&self.buf, out) {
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
            while i < 8 {
                padded[i] = b'=';
                i += 1;
            }
            self.len = 0;
            decode_8_chunk(&padded, out)
        } else {
            self.len = 0;
            decode_8_chunk(&self.buf[..pending], out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_rfc4648_and_gnu_cases() {
        assert_eq!(encode_raw(b""), b"");
        assert_eq!(encode_raw(b"abc"), b"MFRGG===");
        assert_eq!(encode_raw(b"\x00\xffbinary\n"), b"AD7WE2LOMFZHSCQ=");

        let mut out = Vec::new();
        let mut dec = Base32Decoder::new();
        assert!(dec.feed(b"MFRGG===\n", false, &mut out));
        assert!(dec.finalize(&mut out));
        assert_eq!(out, b"abc");

        let mut out_ig = Vec::new();
        let mut dec_ig = Base32Decoder::new();
        assert!(dec_ig.feed(b"M F!R G G===\n", true, &mut out_ig));
        assert!(dec_ig.finalize(&mut out_ig));
        assert_eq!(out_ig, b"abc");

        let mut out_bad = Vec::new();
        let mut dec_bad = Base32Decoder::new();
        assert!(!dec_bad.feed(b"invalid!", false, &mut out_bad));
        assert_eq!(out_bad, b"");
    }
}
