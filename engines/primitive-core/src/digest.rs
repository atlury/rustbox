// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::vec::Vec;

pub use crate::base_encoding::{
    append_hex_lower, decode_hex, encode_base64_std, encode_hex_upper,
};

/// Keep one block until EOF. BLAKE2b marks an exact final block instead of
/// appending padding. MD5, SHA-1/SM3 and SHA-3 append a block in that case.
enum Padding {
    Length64Be,
    Length64Le,
    Keccak(usize),
    Blake,
}

type Read<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<usize, i32>;

fn blocks(
    read: Read<'_>,
    pad: Padding,
    compress: &mut dyn FnMut(&[u8], u64, bool),
) -> Result<u64, i32> {
    let size = match pad {
        Padding::Length64Be | Padding::Length64Le => 64,
        Padding::Keccak(rate) => rate,
        Padding::Blake => 128,
    };
    let mut buf = alloc::boxed::Box::new([0u8; 65536]);
    let mut used = 0;
    let mut total = 0u64;
    loop {
        let n = read(&mut buf[used..])?;
        if n == 0 {
            break;
        }
        if n > buf.len() - used {
            return Err(5);
        }
        used += n;
        let mut off = 0;
        while used - off > size {
            total = total.checked_add(size as u64).ok_or(75)?;
            compress(&buf[off..off + size], total, false);
            off += size;
        }
        buf.copy_within(off..used, 0);
        used -= off;
    }
    total = total.checked_add(used as u64).ok_or(75)?;
    let block = &mut buf[..size];
    block[used..].fill(0);
    if !matches!(pad, Padding::Blake) && used == size {
        compress(block, total, false);
        block.fill(0);
        used = 0;
    }
    match pad {
        Padding::Length64Be => {
            block[used] = 0x80;
            if used >= 56 {
                compress(block, total, false);
                block.fill(0);
            }
            block[56..].copy_from_slice(&total.checked_mul(8).ok_or(75)?.to_be_bytes());
        }
        Padding::Length64Le => {
            block[used] = 0x80;
            if used >= 56 {
                compress(block, total, false);
                block.fill(0);
            }
            block[56..].copy_from_slice(&total.wrapping_mul(8).to_le_bytes());
        }
        Padding::Keccak(_) => {
            block[used] = 6;
            block[size - 1] |= 0x80;
        }
        Padding::Blake => {}
    }
    compress(block, total, true);
    Ok(total)
}

/// Compute RFC 1321 MD5.
pub fn md5(read: Read<'_>) -> Result<(Vec<u8>, u64), i32> {
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    const S1: [u32; 4] = [7, 12, 17, 22];
    const S2: [u32; 4] = [5, 9, 14, 20];
    const S3: [u32; 4] = [4, 11, 16, 23];
    const S4: [u32; 4] = [6, 10, 15, 21];

    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let n = blocks(read, Padding::Length64Le, &mut |chunk, _, _| {
        let mut m = [0u32; 16];
        for i in 0..16 {
            let off = i * 4;
            m[i] = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        for i in 0..64 {
            let (f, g, s) = match i {
                0..=15 => ((b & c) | ((!b) & d), i, S1[i & 3]),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) & 15, S2[i & 3]),
                32..=47 => (b ^ c ^ d, (3 * i + 5) & 15, S3[i & 3]),
                _ => (c ^ (b | (!d)), (7 * i) & 15, S4[i & 3]),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(s),
            );
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    })?;
    Ok((h.into_iter().flat_map(u32::to_le_bytes).collect(), n))
}

pub fn sha1(read: Read<'_>) -> Result<(Vec<u8>, u64), i32> {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let n = blocks(read, Padding::Length64Be, &mut |chunk, _, _| {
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
    })?;
    Ok((h.into_iter().flat_map(u32::to_be_bytes).collect(), n))
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const K512: [u64; 80] = [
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

const H224: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];
const H256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const H384: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];
const H512: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

fn compress_sha256(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let off = i * 4;
        w[i] = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K256[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

fn compress_sha512(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        let off = i * 8;
        w[i] = u64::from_be_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K512[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

#[derive(Clone, Copy)]
struct Sha256Core {
    state: [u32; 8],
    buf: [u8; 64],
    len: usize,
    total_bytes: u64,
}

impl Sha256Core {
    const fn new(iv: [u32; 8]) -> Self {
        Self {
            state: iv,
            buf: [0u8; 64],
            len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u64);
        if self.len != 0 {
            let take = (64 - self.len).min(input.len());
            self.buf[self.len..self.len + take].copy_from_slice(&input[..take]);
            self.len += take;
            input = &input[take..];
            if self.len == 64 {
                compress_sha256(&mut self.state, &self.buf);
                self.len = 0;
            }
        }
        let (chunks, tail) = input.as_chunks::<64>();
        for chunk in chunks {
            compress_sha256(&mut self.state, chunk);
        }
        if !tail.is_empty() {
            self.buf[..tail.len()].copy_from_slice(tail);
            self.len = tail.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buf[self.len] = 0x80;
        self.buf[self.len + 1..].fill(0);
        if self.len >= 56 {
            compress_sha256(&mut self.state, &self.buf);
            self.buf.fill(0);
        }
        self.buf[56..64].copy_from_slice(&self.total_bytes.wrapping_mul(8).to_be_bytes());
        compress_sha256(&mut self.state, &self.buf);
        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

#[derive(Clone, Copy)]
struct Sha512Core {
    state: [u64; 8],
    buf: [u8; 128],
    len: usize,
    total_bytes: u128,
}

impl Sha512Core {
    const fn new(iv: [u64; 8]) -> Self {
        Self {
            state: iv,
            buf: [0u8; 128],
            len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u128);
        if self.len != 0 {
            let take = (128 - self.len).min(input.len());
            self.buf[self.len..self.len + take].copy_from_slice(&input[..take]);
            self.len += take;
            input = &input[take..];
            if self.len == 128 {
                compress_sha512(&mut self.state, &self.buf);
                self.len = 0;
            }
        }
        let (chunks, tail) = input.as_chunks::<128>();
        for chunk in chunks {
            compress_sha512(&mut self.state, chunk);
        }
        if !tail.is_empty() {
            self.buf[..tail.len()].copy_from_slice(tail);
            self.len = tail.len();
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        self.buf[self.len] = 0x80;
        self.buf[self.len + 1..].fill(0);
        if self.len >= 112 {
            compress_sha512(&mut self.state, &self.buf);
            self.buf.fill(0);
        }
        self.buf[112..128].copy_from_slice(&self.total_bytes.wrapping_mul(8).to_be_bytes());
        compress_sha512(&mut self.state, &self.buf);
        let mut out = [0u8; 64];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

macro_rules! impl_sha2 {
    ($name:ident, $core:ident, $iv:ident, $block:literal, $digest:literal) => {
        #[derive(Clone, Copy)]
        pub struct $name {
            inner: $core,
        }

        impl $name {
            pub const BLOCK_SIZE: usize = $block;
            pub const DIGEST_SIZE: usize = $digest;

            #[inline]
            pub const fn new() -> Self {
                Self {
                    inner: $core::new($iv),
                }
            }

            #[inline]
            pub fn reset(&mut self) {
                self.inner = $core::new($iv);
            }

            #[must_use]
            #[inline]
            pub fn update(mut self, input: &[u8]) -> Self {
                self.inner.update(input);
                self
            }

            #[inline]
            pub fn update_mut(&mut self, input: &[u8]) {
                self.inner.update(input);
            }

            #[must_use]
            #[inline]
            pub fn finalize(self) -> [u8; $digest] {
                let full = self.inner.finalize();
                let mut out = [0u8; $digest];
                out.copy_from_slice(&full[..$digest]);
                out
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

impl_sha2!(Sha224, Sha256Core, H224, 64, 28);
impl_sha2!(Sha256, Sha256Core, H256, 64, 32);
impl_sha2!(Sha384, Sha512Core, H384, 128, 48);
impl_sha2!(Sha512, Sha512Core, H512, 128, 64);

/// Compute XXHash64 (`xxh64`) over `data` with `seed`.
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

pub fn sha3(read: Read<'_>, bits: usize) -> Result<(Vec<u8>, u64), i32> {
    if !matches!(bits, 224 | 256 | 384 | 512) {
        return Err(22);
    }
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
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
    let mut state = [0u64; 25];
    let n = blocks(read, Padding::Keccak(rate), &mut |block, _, _| {
        for (i, w) in block.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes(w.try_into().unwrap());
        }
        keccak_f1600(&mut state);
    })?;
    Ok((
        state
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .take(out_bytes)
            .collect(),
        n,
    ))
}

/// Compute RFC 7693 BLAKE2b with output length in bytes.
pub fn blake2b(read: Read<'_>, out_bytes: usize) -> Result<(Vec<u8>, u64), i32> {
    if !(1..=64).contains(&out_bytes) {
        return Err(22);
    }
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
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

    let n = blocks(read, Padding::Blake, &mut |block, t, last| {
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&h);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= t;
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
    })?;
    Ok((
        h.into_iter()
            .flat_map(u64::to_le_bytes)
            .take(out_bytes)
            .collect(),
        n,
    ))
}

/// Compute GM/T 0004-2012 SM3.
pub fn sm3(read: Read<'_>) -> Result<(Vec<u8>, u64), i32> {
    let p0 = |x: u32| x ^ x.rotate_left(9) ^ x.rotate_left(17);
    let p1 = |x: u32| x ^ x.rotate_left(15) ^ x.rotate_left(23);
    let mut v: [u32; 8] = [
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d,
        0xb0fb0e4e,
    ];
    let n = blocks(read, Padding::Length64Be, &mut |chunk, _, _| {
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
            let ff = if j < 16 {
                a ^ b ^ c
            } else {
                (a & b) | (a & c) | (b & c)
            };
            let gg = if j < 16 {
                e ^ f ^ g
            } else {
                (e & f) | ((!e) & g)
            };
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
    })?;
    Ok((v.into_iter().flat_map(u32::to_be_bytes).collect(), n))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn partition(data: &[u8], stride: usize, pad: Padding) -> Vec<(Vec<u8>, u64, bool)> {
        let mut input = data;
        let mut log = Vec::new();
        let n = blocks(
            &mut |buf| {
                let n = stride.min(buf.len()).min(input.len());
                buf[..n].copy_from_slice(&input[..n]);
                input = &input[n..];
                Ok(n)
            },
            pad,
            &mut |block, count, last| log.push((block.to_vec(), count, last)),
        )
        .unwrap();
        assert_eq!(n as usize, data.len());
        assert_eq!(log.iter().filter(|x| x.2).count(), 1);
        assert_eq!(log.last().map(|x| (x.1, x.2)), Some((n, true)));
        assert!(log.iter().flat_map(|x| &x.0).take(data.len()).eq(data));
        log
    }

    #[test]
    fn arbitrary_short_reads_preserve_data_and_padding() {
        let data: Vec<_> = (0..16529).map(|x| (x * 37) as u8).collect();
        for width in [64, 72, 104, 128, 136, 144] {
            let pad = || match width {
                64 => Padding::Length64Be,
                128 => Padding::Blake,
                _ => Padding::Keccak(width),
            };
            for n in [
                0,
                1,
                55,
                56,
                width - 1,
                width,
                width + 1,
                8191,
                8192,
                8193,
                data.len(),
            ] {
                let expected = partition(&data[..n], 8192, pad());
                for stride in [1, 7, width - 1, width, width + 1, 509] {
                    assert_eq!(partition(&data[..n], stride, pad()), expected);
                }
            }
        }
    }

    #[test]
    fn read_failure_never_finalizes() {
        let mut calls = 0;
        let result = blocks(
            &mut |_| {
                calls += 1;
                if calls == 1 { Ok(65) } else { Err(5) }
            },
            Padding::Length64Be,
            &mut |_, _, last| assert!(!last),
        );
        assert_eq!(result, Err(5));
        assert_eq!(calls, 2);
    }

    #[test]
    fn sha2_and_md5_test_vectors() {
        let mut slice: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
        let (md5_out, len) = md5(&mut |buf| {
            let n = buf.len().min(slice.len()).min(5);
            buf[..n].copy_from_slice(&slice[..n]);
            slice = &slice[n..];
            Ok(n)
        })
        .unwrap();
        assert_eq!(len, 26);
        assert_eq!(
            md5_out,
            decode_hex(b"c3fcd3d76192e4007dfb496cca67e13b").unwrap()
        );

        let fox = b"The quick brown fox jumps over the lazy dog";
        assert_eq!(
            Sha224::new().update(&fox[..20]).update(&fox[20..]).finalize().as_slice(),
            decode_hex(b"730e109bd7a8a32b1cb9d9a09aa2325d2430587ddbc0c38bad911525").unwrap()
        );
        assert_eq!(
            Sha256::new().update(b"abc").finalize().as_slice(),
            decode_hex(b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap()
        );
        assert_eq!(
            Sha384::new().update(b"abc").finalize().as_slice(),
            decode_hex(
                b"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                  8086072ba1e7cc2358baeca134c825a7"
            )
            .unwrap()
        );
        assert_eq!(
            Sha512::new().update(b"abc").finalize().as_slice(),
            decode_hex(
                b"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                  2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
            .unwrap()
        );
    }
}
