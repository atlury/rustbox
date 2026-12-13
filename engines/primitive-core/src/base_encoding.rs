// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::vec::Vec;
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
