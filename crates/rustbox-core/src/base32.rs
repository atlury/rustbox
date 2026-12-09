// SPDX-License-Identifier: GPL-3.0-or-later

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
