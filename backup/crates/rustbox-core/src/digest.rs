// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

use crate::base64::{decode_block4, encode_block3};

/// Advance one byte of POSIX `cksum` CRC-32 (`0x04C11DB7`, MSB-first).
#[inline]
pub fn crc32_posix_byte_step(crc: u32, byte: u8) -> u32 {
    let mut c = crc ^ ((byte as u32) << 24);
    let mut i = 0;
    while i < 8 {
        if (c & 0x8000_0000) != 0 {
            c = (c << 1) ^ 0x04C1_1DB7;
        } else {
            c <<= 1;
        }
        i += 1;
    }
    c
}

/// Compute POSIX `cksum` CRC-32 over `data`, folding big-endian/LSB-first length octets and complementing.
pub fn crc32_posix(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc = crc32_posix_byte_step(crc, b);
    }
    let mut len = data.len() as u64;
    while len != 0 {
        crc = crc32_posix_byte_step(crc, (len & 0xff) as u8);
        len >>= 8;
    }
    !crc
}

pub const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Advance one byte of IEEE 802.3 CRC-32B (`0xEDB88320`, LSB-first).
#[inline]
pub fn crc32_ieee_byte_step(crc: u32, byte: u8) -> u32 {
    CRC32_IEEE_TABLE[((crc ^ (byte as u32)) & 0xFF) as usize] ^ (crc >> 8)
}

/// Incrementally update standard IEEE CRC-32B (`crc` is un-inverted, starting from `0`).
#[inline]
pub fn crc32_ieee_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC32_IEEE_TABLE[((c ^ (b as u32)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// Compute standard IEEE CRC-32B over `data`.
pub fn crc32b_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}

/// Raw un-inverted IEEE CRC-32 update starting from `seed`.
pub fn crc32_raw(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &b in data {
        crc = crc32_ieee_byte_step(crc, b);
    }
    crc
}

/// Raw un-inverted IEEE CRC-32 over `data` replacing `[excl_off..excl_off + excl_len]` with `excl_fill`.
pub fn crc32_exclude(
    seed: u32,
    data: &[u8],
    excl_off: usize,
    excl_len: usize,
    excl_fill: u8,
) -> u32 {
    let mut crc = seed;
    for (i, &b) in data.iter().enumerate() {
        let x = if i >= excl_off && i < excl_off + excl_len {
            excl_fill
        } else {
            b
        };
        crc = crc32_ieee_byte_step(crc, x);
    }
    crc
}

pub const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0x82F6_3B78;
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

#[inline]
pub fn crc32c_byte_step(crc: u32, byte: u8) -> u32 {
    CRC32C_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8)
}

pub fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = crc32c_byte_step(crc, b);
    }
    crc
}

pub fn crc32c_exclude(mut crc: u32, data: &[u8], excl_off: usize, excl_len: usize) -> u32 {
    for (i, &b) in data.iter().enumerate() {
        let x = if i >= excl_off && i < excl_off + excl_len { 0 } else { b };
        crc = crc32c_byte_step(crc, x);
    }
    crc
}

/// Compute XZ / ECMA-182 reflected CRC-64 (`0xC96C5795D7870F42`).
pub fn crc64_xz(data: &[u8]) -> u64 {
    const POLY: u64 = 0xC96C_5795_D787_0F42;
    let mut c = u64::MAX;
    for &b in data {
        c ^= u64::from(b);
        for _ in 0..8 {
            c = if (c & 1) != 0 { (c >> 1) ^ POLY } else { c >> 1 };
        }
    }
    !c
}

/// Compute CRC-64/WE (`0x42F0E1EBA9EA3693`, MSB-first).
pub fn crc64_we(data: &[u8]) -> u64 {
    let mut crc: u64 = u64::MAX;
    for &b in data {
        crc ^= u64::from(b) << 56;
        for _ in 0..8 {
            crc = if (crc & (1u64 << 63)) != 0 {
                (crc << 1) ^ 0x42F0_E1EB_A9EA_3693
            } else {
                crc << 1
            };
        }
    }
    crc ^ u64::MAX
}

/// Streaming xxHash32 state (used by LZ4 frame/content checksums).
#[derive(Clone, Copy, Debug)]
pub struct Xxh32 {
    total_len: u64,
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    mem: [u8; 16],
    memsize: usize,
}

impl Xxh32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    pub const fn new(seed: u32) -> Self {
        Self {
            total_len: 0,
            v1: seed.wrapping_add(Self::P1).wrapping_add(Self::P2),
            v2: seed.wrapping_add(Self::P2),
            v3: seed,
            v4: seed.wrapping_sub(Self::P1),
            mem: [0u8; 16],
            memsize: 0,
        }
    }

    #[inline]
    fn round(acc: u32, input: u32) -> u32 {
        acc.wrapping_add(input.wrapping_mul(Self::P2))
            .rotate_left(13)
            .wrapping_mul(Self::P1)
    }

    pub fn update(&mut self, data: &[u8]) {
        use crate::byte_io::read_u32_le;
        self.total_len += data.len() as u64;
        let mut p = 0usize;
        if self.memsize + data.len() < 16 {
            self.mem[self.memsize..self.memsize + data.len()].copy_from_slice(data);
            self.memsize += data.len();
            return;
        }
        if self.memsize > 0 {
            let need = 16 - self.memsize;
            self.mem[self.memsize..16].copy_from_slice(&data[..need]);
            self.v1 = Self::round(self.v1, read_u32_le(&self.mem, 0));
            self.v2 = Self::round(self.v2, read_u32_le(&self.mem, 4));
            self.v3 = Self::round(self.v3, read_u32_le(&self.mem, 8));
            self.v4 = Self::round(self.v4, read_u32_le(&self.mem, 12));
            p = need;
            self.memsize = 0;
        }
        while p + 16 <= data.len() {
            self.v1 = Self::round(self.v1, read_u32_le(data, p));
            self.v2 = Self::round(self.v2, read_u32_le(data, p + 4));
            self.v3 = Self::round(self.v3, read_u32_le(data, p + 8));
            self.v4 = Self::round(self.v4, read_u32_le(data, p + 12));
            p += 16;
        }
        if p < data.len() {
            let rem = data.len() - p;
            self.mem[..rem].copy_from_slice(&data[p..]);
            self.memsize = rem;
        }
    }

    pub fn digest(&self) -> u32 {
        use crate::byte_io::read_u32_le;
        let mut h32 = if self.total_len >= 16 {
            self.v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18))
        } else {
            self.v3.wrapping_add(Self::P5)
        };
        h32 = h32.wrapping_add(self.total_len as u32);
        let mut p = 0usize;
        while p + 4 <= self.memsize {
            h32 = h32
                .wrapping_add(read_u32_le(&self.mem, p).wrapping_mul(Self::P3))
                .rotate_left(17)
                .wrapping_mul(Self::P4);
            p += 4;
        }
        while p < self.memsize {
            h32 = h32
                .wrapping_add(u32::from(self.mem[p]).wrapping_mul(Self::P5))
                .rotate_left(11)
                .wrapping_mul(Self::P1);
            p += 1;
        }
        h32 ^= h32 >> 15;
        h32 = h32.wrapping_mul(Self::P2);
        h32 ^= h32 >> 13;
        h32 = h32.wrapping_mul(Self::P3);
        h32 ^= h32 >> 16;
        h32
    }
}

pub fn xxh32(data: &[u8], seed: u32) -> u32 {
    let mut h = Xxh32::new(seed);
    h.update(data);
    h.digest()
}

/// Compute xxHash64 over `data` with `seed` (shared by Zstandard frames and blkid superblocks).
pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    use crate::byte_io::{read_u32_le, read_u64_le};
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;
    let round = |acc: u64, input: u64| -> u64 {
        acc.wrapping_add(input.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    };
    let merge_round = |mut acc: u64, val: u64| -> u64 {
        acc ^= round(0, val);
        acc.wrapping_mul(P1).wrapping_add(P4)
    };
    let len = data.len();
    let mut idx = 0usize;
    let mut h = if len >= 32 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while idx + 32 <= len {
            v1 = round(v1, read_u64_le(data, idx));
            v2 = round(v2, read_u64_le(data, idx + 8));
            v3 = round(v3, read_u64_le(data, idx + 16));
            v4 = round(v4, read_u64_le(data, idx + 24));
            idx += 32;
        }
        let mut acc = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        acc = merge_round(acc, v1);
        acc = merge_round(acc, v2);
        acc = merge_round(acc, v3);
        merge_round(acc, v4)
    } else {
        seed.wrapping_add(P5)
    };
    h = h.wrapping_add(len as u64);
    while idx + 8 <= len {
        h ^= round(0, read_u64_le(data, idx));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        idx += 8;
    }
    if idx + 4 <= len {
        h ^= u64::from(read_u32_le(data, idx)).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        idx += 4;
    }
    while idx < len {
        h ^= u64::from(data[idx]).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        idx += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

/// Compute RFC 1321 MD5 digest.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            let off = i * 4;
            *w = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(SHIFTS[i]),
            );
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Compute FIPS 180-4 SHA-1 digest.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_core(data: &[u8], iv: [u32; 8]) -> [u32; 8] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h = iv;
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h
}

/// Compute FIPS 180-4 SHA-224 digest.
pub fn sha224(data: &[u8]) -> [u8; 28] {
    let h = sha256_core(
        data,
        [
            0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
            0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
        ],
    );
    let mut out = [0u8; 28];
    for (i, word) in h[..7].iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let h = sha256_core(
        data,
        [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ],
    );
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha512_core(data: &[u8], iv: [u64; 8]) -> [u64; 8] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    let bit_len = (data.len() as u128).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h = iv;
    for chunk in msg.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            let off = i * 8;
            w[i] = u64::from_be_bytes(chunk[off..off + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h
}

/// Compute FIPS 180-4 SHA-384 digest.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let h = sha512_core(
        data,
        [
            0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
            0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
        ],
    );
    let mut out = [0u8; 48];
    for (i, word) in h[..6].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute FIPS 180-4 SHA-512 digest.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let h = sha512_core(
        data,
        [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ],
    );
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute FIPS 202 SHA-3 digest (`bits` in `224 | 256 | 384 | 512`).
pub fn sha3(data: &[u8], bits: usize) -> Vec<u8> {
    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
    ];
    let keccak_f1600 = |state: &mut [u64; 25]| {
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    state[x + 5 * y] ^= d;
                }
            }
            let mut b = [0u64; 25];
            for x in 0..5 {
                for y in 0..5 {
                    let nx = y;
                    let ny = (2 * x + 3 * y) % 5;
                    b[nx + 5 * ny] = state[x + 5 * y].rotate_left(RHO[x + 5 * y]);
                }
            }
            for x in 0..5 {
                for y in 0..5 {
                    let idx = x + 5 * y;
                    let n1 = ((x + 1) % 5) + 5 * y;
                    let n2 = ((x + 2) % 5) + 5 * y;
                    state[idx] = b[idx] ^ ((!b[n1]) & b[n2]);
                }
            }
            state[0] ^= rc;
        }
    };

    let rate = (1600 - 2 * bits) / 8;
    let out_bytes = bits / 8;
    let mut padded = data.to_vec();
    padded.push(0x06);
    while (padded.len() % rate) != 0 {
        padded.push(0);
    }
    let last = padded.len() - 1;
    padded[last] |= 0x80;

    let mut state = [0u64; 25];
    for block in padded.chunks_exact(rate) {
        for (i, w) in block.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes(w.try_into().unwrap());
        }
        keccak_f1600(&mut state);
    }
    let mut out = Vec::with_capacity(out_bytes);
    for word in &state {
        if out.len() >= out_bytes {
            break;
        }
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_bytes);
    out
}

/// Compute RFC 7693 BLAKE2b digest with output length `out_bytes` (`1..=64`).
pub fn blake2b(data: &[u8], out_bytes: usize) -> Vec<u8> {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];
    let g_mix = |v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    };

    let mut h = IV;
    h[0] ^= 0x0101_0000u64 ^ (out_bytes as u64);

    let compress = |h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool| {
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        let mut m = [0u64; 16];
        for i in 0..16 {
            let off = i * 8;
            m[i] = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
        }
        for s in &SIGMA {
            g_mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g_mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g_mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g_mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g_mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g_mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g_mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g_mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };

    if data.is_empty() {
        compress(&mut h, &[0u8; 128], 0, true);
    } else {
        let mut off = 0usize;
        while off < data.len() {
            let end = (off + 128).min(data.len());
            let mut block = [0u8; 128];
            let len = end - off;
            block[..len].copy_from_slice(&data[off..end]);
            compress(&mut h, &block, end as u128, end == data.len());
            off = end;
        }
    }

    let mut out = Vec::with_capacity(64);
    for word in &h {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_bytes);
    out
}

/// Compute GM/T 0004-2012 SM3 digest.
pub fn sm3(data: &[u8]) -> [u8; 32] {
    let p0 = |x: u32| x ^ x.rotate_left(9) ^ x.rotate_left(17);
    let p1 = |x: u32| x ^ x.rotate_left(15) ^ x.rotate_left(23);
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut v: [u32; 8] = [
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
    ];
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 68];
        let mut w1 = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for j in 16..68 {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
                ^ w[j - 13].rotate_left(7)
                ^ w[j - 6];
        }
        for j in 0..64 {
            w1[j] = w[j] ^ w[j + 4];
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
            (v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
        for j in 0..64 {
            let tj = if j < 16 { 0x79cc4519u32 } else { 0x7a879d8au32 };
            let ss1 = a
                .rotate_left(12)
                .wrapping_add(e)
                .wrapping_add(tj.rotate_left((j % 32) as u32))
                .rotate_left(7);
            let ss2 = ss1 ^ a.rotate_left(12);
            let ff = if j < 16 { a ^ b ^ c } else { (a & b) | (a & c) | (b & c) };
            let gg = if j < 16 { e ^ f ^ g } else { (e & f) | ((!e) & g) };
            let tt1 = ff.wrapping_add(d).wrapping_add(ss2).wrapping_add(w1[j]);
            let tt2 = gg.wrapping_add(h).wrapping_add(ss1).wrapping_add(w[j]);
            d = c;
            c = b.rotate_left(9);
            b = a;
            a = tt1;
            h = g;
            g = f.rotate_left(19);
            f = e;
            e = p0(tt2);
        }
        v[0] ^= a;
        v[1] ^= b;
        v[2] ^= c;
        v[3] ^= d;
        v[4] ^= e;
        v[5] ^= f;
        v[6] ^= g;
        v[7] ^= h;
    }
    let mut out = [0u8; 32];
    for (i, word) in v.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn needs_filename_escape(name: &[u8]) -> bool {
    name.iter().any(|&b| b == b'\\' || b == b'\n' || b == b'\r')
}

pub fn append_escaped_filename(out: &mut Vec<u8>, name: &[u8]) {
    for &b in name {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            _ => out.push(b),
        }
    }
}

pub fn decode_escaped_filename(name: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len());
    let mut i = 0;
    while i < name.len() {
        if name[i] == b'\\' {
            if i + 1 >= name.len() {
                return None;
            }
            match name[i + 1] {
                b'\\' => out.push(b'\\'),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                _ => return None,
            }
            i += 2;
        } else {
            out.push(name[i]);
            i += 1;
        }
    }
    Some(out)
}

pub fn append_hex_lower(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
}

pub fn encode_base64_std(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let len = chunk.len();
        let b0 = chunk[0];
        let b1 = if len > 1 { chunk[1] } else { 0 };
        let b2 = if len > 2 { chunk[2] } else { 0 };
        let mut enc = encode_block3(b0, b1, b2);
        if len == 1 {
            enc[2] = b'=';
            enc[3] = b'=';
        } else if len == 2 {
            enc[3] = b'=';
        }
        out.extend_from_slice(&enc);
    }
    out
}

pub fn decode_hex(hex: &[u8]) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.chunks_exact(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

pub fn decode_base64_str(s: &[u8]) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    for (idx, chunk) in s.chunks_exact(4).enumerate() {
        let last = idx + 1 == s.len() / 4;
        if chunk.contains(&b'=') && !last {
            return None;
        }
        let decoded = decode_block4(chunk[0], chunk[1], chunk[2], chunk[3])?;
        let n = if chunk[2] == b'=' && chunk[3] == b'=' {
            1
        } else if chunk[3] == b'=' {
            2
        } else {
            3
        };
        out.extend_from_slice(&decoded[..n]);
    }
    Some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedChecksumLine {
    pub alg: Option<Vec<u8>>,
    pub len_bits: Option<usize>,
    pub digest: Vec<u8>,
    pub filename: Vec<u8>,
    pub binary: bool,
}

fn parse_uint_ascii(s: &[u8]) -> Option<usize> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0usize;
    for &b in s {
        v = v.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
    }
    Some(v)
}

/// Parse one GNU `cksum`/`b2sum` `--check` line (tagged or untagged).
pub fn parse_checksum_line(mut line: &[u8], expected_hex_bytes: Option<usize>) -> Option<ParsedChecksumLine> {
    if line.ends_with(b"\n") {
        line = &line[..line.len() - 1];
    }
    if line.ends_with(b"\r") {
        line = &line[..line.len() - 1];
    }
    let escaped = line.starts_with(b"\\");
    if escaped {
        line = &line[1..];
    }
    let start = line.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(line.len());
    line = &line[start..];
    if line.is_empty() || line.starts_with(b"#") {
        return None;
    }

    // Try tagged format: ALGO[-BITS] (FILENAME) = DIGEST or ALGO(FILENAME)= DIGEST
    if let Some(lp) = line.iter().position(|&b| b == b'(') {
        let after_paren = &line[lp + 1..];
        if let Some(rp_off) = after_paren.iter().rposition(|&b| b == b')') {
            let mut rest = &after_paren[rp_off + 1..];
            while rest.first().is_some_and(|&b| b == b' ' || b == b'\t') {
                rest = &rest[1..];
            }
            if let Some(mut dig_raw) = rest.strip_prefix(b"=") {
                while dig_raw.first().is_some_and(|&b| b == b' ' || b == b'\t') {
                    dig_raw = &dig_raw[1..];
                }
                let alg_part = line[..lp].strip_suffix(b" ").unwrap_or(&line[..lp]);
                let (alg, len_bits) = if let Some(dash) = alg_part.iter().position(|&b| b == b'-') {
                    let b = parse_uint_ascii(&alg_part[dash + 1..])?;
                    (&alg_part[..dash], Some(b))
                } else {
                    (alg_part, None)
                };
                let raw_name = &after_paren[..rp_off];
                let filename = if escaped {
                    decode_escaped_filename(raw_name)?
                } else {
                    raw_name.to_vec()
                };
                let digest = if let Some(h) = decode_hex(dig_raw) {
                    h
                } else {
                    decode_base64_str(dig_raw)?
                };
                return Some(ParsedChecksumLine {
                    alg: Some(alg.to_vec()),
                    len_bits,
                    digest,
                    filename,
                    binary: true,
                });
            }
        }
    }

    // Untagged format: HEX [ *]FILENAME
    let sp = line.iter().position(|&b| b == b' ' || b == b'\t')?;
    let dig_raw = &line[..sp];
    let digest = decode_hex(dig_raw)?;
    if let Some(exp) = expected_hex_bytes {
        if digest.len() != exp {
            return None;
        }
    }
    let rest = &line[sp + 1..];
    if rest.is_empty() {
        return None;
    }
    let (binary, raw_name) = match rest[0] {
        b'*' => (true, &rest[1..]),
        b' ' => (false, &rest[1..]),
        _ => return None,
    };
    let filename = if escaped {
        decode_escaped_filename(raw_name)?
    } else {
        raw_name.to_vec()
    };
    Some(ParsedChecksumLine {
        alg: None,
        len_bits: None,
        digest,
        filename,
        binary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_digest_vectors() {
        assert_eq!(crc32_posix(b""), 4294967295);
        assert_eq!(crc32_posix(b"abc\n"), 1112837078);
        assert_eq!(crc32b_ieee(b"abc\n"), 1200128334);

        let mut h = Vec::new();
        append_hex_lower(&mut h, &md5(b"abc\n"));
        assert_eq!(&h, b"0bee89b07a248e27c83fc3d5951213c1");

        h.clear();
        append_hex_lower(&mut h, &blake2b(b"hello\n", 16));
        assert_eq!(&h, b"ea41b4de6c03f13a95758b28dd75693e");

        h.clear();
        append_hex_lower(&mut h, &blake2b(b"abc\n", 32));
        assert_eq!(
            &h,
            b"6e25640baa7f9d4186663d80e7d62a82d4851651322ab4e68147533260c13d03"
        );

        h.clear();
        append_hex_lower(&mut h, &sm3(b"abc\n"));
        assert_eq!(
            &h,
            b"12d4e804e1fcfdc181ed383aa07ba76cc69d8aedcbb7742d6e28ff4fb7776c34"
        );

        assert_eq!(encode_base64_std(&sha256(b"abc\n")), b"7eqv8/F3StKIhnN3DG1kCX45G8Ni19b7NJgt3w79GMs=");
        assert!(!sha3(b"abc\n", 256).is_empty());
        assert_eq!(sha1(b"abc\n").len(), 20);
        assert_eq!(sha224(b"abc\n").len(), 28);
        assert_eq!(sha384(b"abc\n").len(), 48);
        assert_eq!(sha512(b"abc\n").len(), 64);
    }
}
