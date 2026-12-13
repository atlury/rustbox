// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::vec::Vec;
use base64::Engine;

/// Keep one block until EOF. BLAKE2b marks an exact final block instead of
/// appending padding. SHA-1/SM3 and SHA-3 append a block in that case.
enum Padding {
    Length64,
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
        Padding::Length64 => 64,
        Padding::Keccak(rate) => rate,
        Padding::Blake => 128,
    };
    let mut buf = [0u8; 8192];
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
        Padding::Length64 => {
            block[used] = 0x80;
            if used >= 56 {
                compress(block, total, false);
                block.fill(0);
            }
            block[56..].copy_from_slice(&total.checked_mul(8).ok_or(75)?.to_be_bytes());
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

pub fn sha1(read: Read<'_>) -> Result<(Vec<u8>, u64), i32> {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let n = blocks(read, Padding::Length64, &mut |chunk, _, _| {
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
    let n = blocks(read, Padding::Length64, &mut |chunk, _, _| {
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

pub fn append_hex_lower(out: &mut Vec<u8>, data: &[u8]) {
    out.extend(hex::encode(data).bytes())
}
pub fn decode_hex(s: &[u8]) -> Option<Vec<u8>> {
    hex::decode(s).ok()
}
pub fn encode_base64_std(data: &[u8]) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .encode(data)
        .into_bytes()
}

pub fn encode_hex_upper(data: &[u8]) -> Vec<u8> {
    hex::encode_upper(data).into_bytes()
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
                64 => Padding::Length64,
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
            Padding::Length64,
            &mut |_, _, last| assert!(!last),
        );
        assert_eq!(result, Err(5));
        assert_eq!(calls, 2);
    }
}
