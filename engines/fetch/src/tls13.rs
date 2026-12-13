// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use rustbox_primitive_core::base_encoding::Base64Decoder;
use crate::{sha256, sha384, sha512};
use crate::dns::{parse_ipv4, parse_ipv6};

// ---------------------------------------------------------------------------
// Public I/O, Config, Error types
// ---------------------------------------------------------------------------

pub trait TlsIo {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    Io(i32),
    UnexpectedEof,
    InvalidInput,
    Protocol(&'static str),
    Crypto(&'static str),
    Alert(u8, u8),
    Certificate(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsConfig {
    pub server_name: Vec<u8>,
    pub ca_pem: Vec<u8>,
    pub alpn: Vec<Vec<u8>>,
    pub now_unix_sec: i64,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            server_name: Vec::new(),
            ca_pem: Vec::new(),
            alpn: Vec::new(),
            now_unix_sec: 0,
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// RFC 7748 X25519
// ---------------------------------------------------------------------------

type Fe = [i64; 16];

fn fe_zero() -> Fe {
    [0; 16]
}

fn fe_one() -> Fe {
    let mut r = [0; 16];
    r[0] = 1;
    r
}

fn fe_sel(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i128; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += (a[i] as i128) * (b[j] as i128);
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = t[i] as i64;
    }
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

/// RFC 7748 X25519 scalar multiplication (`k * u`).
pub fn x25519(k: [u8; 32], u: [u8; 32]) -> [u8; 32] {
    let mut z = k;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x1 = fe_unpack(&u);
    let mut x2 = fe_one();
    let mut z2 = fe_zero();
    let mut x3 = x1;
    let mut z3 = fe_one();

    let mut a24 = fe_zero();
    a24[0] = 0xdb41;
    a24[1] = 1;

    let mut swap = 0i64;
    for t in (0..255).rev() {
        let kt = ((z[t >> 3] >> (t & 7)) & 1) as i64;
        swap ^= kt;
        fe_sel(&mut x2, &mut x3, swap);
        fe_sel(&mut z2, &mut z3, swap);
        swap = kt;

        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        x3 = fe_sq(&fe_add(&da, &cb));
        z3 = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb)));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_sel(&mut x2, &mut x3, swap);
    fe_sel(&mut z2, &mut z3, swap);

    let res = fe_mul(&x2, &fe_inv(&z2));
    fe_pack(&res)
}

/// RFC 7748 X25519 scalar multiplication with the standard basepoint `u = 9`.
pub fn x25519_base(k: [u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(k, base)
}

// ---------------------------------------------------------------------------
// RFC 2104 HMAC & RFC 5869 / RFC 8446 HKDF
// ---------------------------------------------------------------------------

fn hmac_core<const B: usize, const H: usize>(
    key: &[u8],
    data: &[u8],
    hash_fn: fn(&[u8]) -> [u8; H],
) -> [u8; H] {
    let mut k_pad = [0u8; B];
    if key.len() > B {
        let hk = hash_fn(key);
        k_pad[..H].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(B + data.len());
    for &kb in &k_pad {
        inner.push(kb ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = hash_fn(&inner);

    let mut outer = Vec::with_capacity(B + H);
    for &kb in &k_pad {
        outer.push(kb ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    hash_fn(&outer)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_core::<64, 32>(key, data, sha256)
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    hmac_core::<128, 48>(key, data, sha384)
}

pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let eff_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    hmac_sha256(eff_salt, ikm)
}

pub fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
    let eff_salt = if salt.is_empty() { &[0u8; 48][..] } else { salt };
    hmac_sha384(eff_salt, ikm)
}

pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    hkdf_expand_core::<32>(prk, info, len, hmac_sha256)
}

pub fn hkdf_expand_sha384(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    hkdf_expand_core::<48>(prk, info, len, hmac_sha384)
}

fn hkdf_expand_core<const H: usize>(
    prk: &[u8],
    info: &[u8],
    len: usize,
    hmac_fn: fn(&[u8], &[u8]) -> [u8; H],
) -> Vec<u8> {
    let mut okm = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_fn(prk, &msg);
        let take = (len - okm.len()).min(H);
        okm.extend_from_slice(&t[..take]);
        prev.clear();
        prev.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm
}

pub fn hkdf_expand_label(
    is_sha384: bool,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    if is_sha384 {
        hkdf_expand_sha384(secret, &info, len)
    } else {
        hkdf_expand_sha256(secret, &info, len)
    }
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20-Poly1305 AEAD
// ---------------------------------------------------------------------------

#[inline]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        let off = i * 4;
        state[4 + i] = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        let off = i * 4;
        state[13 + i] =
            u32::from_le_bytes([nonce[off], nonce[off + 1], nonce[off + 2], nonce[off + 3]]);
    }

    let mut work = state;
    for _ in 0..10 {
        chacha_qr(&mut work, 0, 4, 8, 12);
        chacha_qr(&mut work, 1, 5, 9, 13);
        chacha_qr(&mut work, 2, 6, 10, 14);
        chacha_qr(&mut work, 3, 7, 11, 15);
        chacha_qr(&mut work, 0, 5, 10, 15);
        chacha_qr(&mut work, 1, 6, 11, 12);
        chacha_qr(&mut work, 2, 7, 8, 13);
        chacha_qr(&mut work, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = work[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = counter;
    for chunk in data.chunks(64) {
        let ks = chacha20_block(key, ctr, nonce);
        for i in 0..chunk.len() {
            out.push(chunk[i] ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r0 = (u32::from_le_bytes([key[0], key[1], key[2], key[3]]) & 0x03ff_ffff) as u128;
    let r1 = ((u32::from_le_bytes([key[3], key[4], key[5], key[6]]) >> 2) & 0x03ff_ff03) as u128;
    let r2 = ((u32::from_le_bytes([key[6], key[7], key[8], key[9]]) >> 4) & 0x03ff_c0ff) as u128;
    let r3 =
        ((u32::from_le_bytes([key[9], key[10], key[11], key[12]]) >> 6) & 0x03f0_3fff) as u128;
    let r4 =
        ((u32::from_le_bytes([key[12], key[13], key[14], key[15]]) >> 8) & 0x000f_ffff) as u128;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u128, 0u128, 0u128, 0u128, 0u128);

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;

        let t0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]) as u128;
        let t1 = u32::from_le_bytes([blk[3], blk[4], blk[5], blk[6]]) as u128;
        let t2 = u32::from_le_bytes([blk[6], blk[7], blk[8], blk[9]]) as u128;
        let t3 = u32::from_le_bytes([blk[9], blk[10], blk[11], blk[12]]) as u128;
        let t4 = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]) as u128;
        let hibit = (blk[16] as u128) << 24;

        h0 += t0 & 0x03ff_ffff;
        h1 += (t1 >> 2) & 0x03ff_ffff;
        h2 += (t2 >> 4) & 0x03ff_ffff;
        h3 += (t3 >> 6) & 0x03ff_ffff;
        h4 += (t4 >> 8) | hibit;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    // Compare h >= p (2^130 - 5) by computing g = h + 5 - 2^130
    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = (h4 + c).wrapping_sub(1 << 26);
    let mask = ((g4 >> 127) & 1).wrapping_sub(1); // all 1s if h >= p, else 0
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | (g2 & mask);
    h3 = (h3 & !mask) | (g3 & mask);
    h4 = (h4 & !mask) | (g4 & mask);

    let f0 = ((h0 | (h1 << 26)) as u64) & 0xffff_ffff;
    let f1 = (((h1 >> 6) | (h2 << 20)) as u64) & 0xffff_ffff;
    let f2 = (((h2 >> 12) | (h3 << 14)) as u64) & 0xffff_ffff;
    let f3 = (((h3 >> 18) | (h4 << 8)) as u64) & 0xffff_ffff;

    let mut acc = f0 + (u32::from_le_bytes([key[16], key[17], key[18], key[19]]) as u64);
    let w0 = acc as u32;
    acc = (acc >> 32) + f1 + (u32::from_le_bytes([key[20], key[21], key[22], key[23]]) as u64);
    let w1 = acc as u32;
    acc = (acc >> 32) + f2 + (u32::from_le_bytes([key[24], key[25], key[26], key[27]]) as u64);
    let w2 = acc as u32;
    acc = (acc >> 32) + f3 + (u32::from_le_bytes([key[28], key[29], key[30], key[31]]) as u64);
    let w3 = acc as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&w0.to_le_bytes());
    tag[4..8].copy_from_slice(&w1.to_le_bytes());
    tag[8..12].copy_from_slice(&w2.to_le_bytes());
    tag[12..16].copy_from_slice(&w3.to_le_bytes());
    tag
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let pad16 = |len: usize| -> usize { (16 - (len % 16)) % 16 };
    let mut mac_in =
        Vec::with_capacity(aad.len() + pad16(aad.len()) + ct.len() + pad16(ct.len()) + 16);
    mac_in.extend_from_slice(aad);
    mac_in.resize(mac_in.len() + pad16(aad.len()), 0);
    mac_in.extend_from_slice(ct);
    mac_in.resize(mac_in.len() + pad16(ct.len()), 0);
    mac_in.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_in.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    poly1305_mac(otk, &mac_in)
}

pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let ct = chacha20_xor(key, 1, nonce, plaintext);
    let tag = poly1305_aead_tag(&otk, aad, &ct);
    (ct, tag)
}

pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, ()> {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let expected = poly1305_aead_tag(&otk, aad, ciphertext);
    if !ct_eq(&expected, tag) {
        return Err(());
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}

// ---------------------------------------------------------------------------
// FIPS 197 AES-128 / AES-256 & NIST SP 800-38D AES-GCM
// ---------------------------------------------------------------------------

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

fn aes_key_expand(key: &[u8]) -> (usize, Vec<[u8; 16]>) {
    let nk = key.len() / 4; // 4 for AES-128, 8 for AES-256
    let nr = nk + 6; // 10 or 14
    let total_words = 4 * (nr + 1);
    let mut w = Vec::with_capacity(total_words);
    for i in 0..nk {
        w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    for i in nk..total_words {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = [
                AES_SBOX[temp[1] as usize] ^ RCON[i / nk],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
                AES_SBOX[temp[0] as usize],
            ];
        } else if nk > 6 && i % nk == 4 {
            temp = [
                AES_SBOX[temp[0] as usize],
                AES_SBOX[temp[1] as usize],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
            ];
        }
        let prev = w[i - nk];
        w.push([
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ]);
    }

    let mut rks = Vec::with_capacity(nr + 1);
    for r in 0..=nr {
        let mut rk = [0u8; 16];
        for c in 0..4 {
            rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
        rks.push(rk);
    }
    (nr, rks)
}

fn aes_encrypt_block(nr: usize, rks: &[[u8; 16]], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rks[0][i];
    }
    for round in 1..=nr {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows (column-major state)
        let t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;

        s.swap(2, 10);
        s.swap(6, 14);

        let t3 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t3;

        if round < nr {
            for c in 0..4 {
                let off = c * 4;
                let (a0, a1, a2, a3) = (s[off], s[off + 1], s[off + 2], s[off + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[off] ^= t ^ xtime(a0 ^ a1);
                s[off + 1] ^= t ^ xtime(a1 ^ a2);
                s[off + 2] ^= t ^ xtime(a2 ^ a3);
                s[off + 3] ^= t ^ xtime(a3 ^ a0);
            }
        }
        let rk = &rks[round];
        for i in 0..16 {
            s[i] ^= rk[i];
        }
    }
    s
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    let feed_blocks = |y: &mut u128, data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            *y ^= u128::from_be_bytes(blk);
            *y = gf128_mul(*y, h);
        }
    };
    feed_blocks(&mut y, aad);
    feed_blocks(&mut y, ct);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y ^= u128::from_be_bytes(lens);
    y = gf128_mul(y, h);
    y.to_be_bytes()
}

pub fn aes_gcm_seal(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let (nr, rks) = aes_key_expand(key);
    let h = u128::from_be_bytes(aes_encrypt_block(nr, &rks, &[0u8; 16]));

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let e_j0 = aes_encrypt_block(nr, &rks, &j0);

    let mut ct = Vec::with_capacity(plaintext.len());
    let mut ctr = 2u32;
    let mut cb = j0;
    for chunk in plaintext.chunks(16) {
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes_encrypt_block(nr, &rks, &cb);
        for i in 0..chunk.len() {
            ct.push(chunk[i] ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }

    let mut tag = ghash(h, aad, &ct);
    for i in 0..16 {
        tag[i] ^= e_j0[i];
    }
    (ct, tag)
}

pub fn aes_gcm_open(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, ()> {
    let (nr, rks) = aes_key_expand(key);
    let h = u128::from_be_bytes(aes_encrypt_block(nr, &rks, &[0u8; 16]));

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let e_j0 = aes_encrypt_block(nr, &rks, &j0);

    let mut expected_tag = ghash(h, aad, ciphertext);
    for i in 0..16 {
        expected_tag[i] ^= e_j0[i];
    }
    if !ct_eq(&expected_tag, tag) {
        return Err(());
    }

    let mut pt = Vec::with_capacity(ciphertext.len());
    let mut ctr = 2u32;
    let mut cb = j0;
    for chunk in ciphertext.chunks(16) {
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes_encrypt_block(nr, &rks, &cb);
        for i in 0..chunk.len() {
            pt.push(chunk[i] ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    Ok(pt)
}

// ---------------------------------------------------------------------------
// Minimal BigUint, RSA (PKCS#1 v1.5 & PSS), and ECDSA P-256 verification
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>, // little-endian base 2^32
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut nz = 0usize;
        while nz < bytes.len() && bytes[nz] == 0 {
            nz += 1;
        }
        let s = &bytes[nz..];
        if s.is_empty() {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity(s.len().div_ceil(4));
        let mut end = s.len();
        while end > 0 {
            let start = end.saturating_sub(4);
            let mut w = 0u32;
            for &b in &s[start..end] {
                w = (w << 8) | (b as u32);
            }
            limbs.push(w);
            end = start;
        }
        let mut r = Self { limbs };
        r.normalize();
        r
    }

    fn to_be_bytes_padded(&self, len: usize) -> Option<Vec<u8>> {
        let mut raw = Vec::with_capacity(self.limbs.len() * 4);
        for &l in self.limbs.iter().rev() {
            raw.extend_from_slice(&l.to_be_bytes());
        }
        let nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
        let sig = &raw[nz..];
        if sig.len() > len {
            return None;
        }
        let mut out = vec![0u8; len];
        out[len - sig.len()..].copy_from_slice(sig);
        Some(out)
    }

    fn bit_len(&self) -> usize {
        if let Some(&top) = self.limbs.last() {
            (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
        } else {
            0
        }
    }

    fn bit(&self, idx: usize) -> u32 {
        let limb = idx / 32;
        if limb >= self.limbs.len() {
            0
        } else {
            (self.limbs[limb] >> (idx % 32)) & 1
        }
    }

    fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        core::cmp::Ordering::Equal
    }

    fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = *self.limbs.get(i).unwrap_or(&0) as u64;
            let b = *other.limbs.get(i).unwrap_or(&0) as u64;
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut r = Self { limbs: out };
        r.normalize();
        r
    }

    fn sub(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = *other.limbs.get(i).unwrap_or(&0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut r = Self { limbs: out };
        r.normalize();
        r
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for i in 0..self.limbs.len() {
            let mut carry = 0u64;
            let a = self.limbs[i] as u64;
            for j in 0..other.limbs.len() {
                let prod = a * (other.limbs[j] as u64) + (out[i + j] as u64) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut r = Self { limbs: out };
        r.normalize();
        r
    }

    fn shl1_add_bit(&mut self, bit: u32) {
        let mut carry = bit & 1;
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn rem(&self, modulus: &Self) -> Self {
        if self.cmp_val(modulus) == core::cmp::Ordering::Less {
            return self.clone();
        }
        let mut r = Self::zero();
        let bits = self.bit_len();
        for i in (0..bits).rev() {
            r.shl1_add_bit(self.bit(i));
            if r.cmp_val(modulus) != core::cmp::Ordering::Less {
                r = r.sub(modulus);
            }
        }
        r
    }

    fn mul_mod(&self, other: &Self, modulus: &Self) -> Self {
        self.mul(other).rem(modulus)
    }

    fn add_mod(&self, other: &Self, modulus: &Self) -> Self {
        let s = self.add(other);
        if s.cmp_val(modulus) != core::cmp::Ordering::Less {
            s.sub(modulus)
        } else {
            s
        }
    }

    fn sub_mod(&self, other: &Self, modulus: &Self) -> Self {
        if self.cmp_val(other) != core::cmp::Ordering::Less {
            self.sub(other)
        } else {
            self.add(modulus).sub(other)
        }
    }

    fn mod_pow(&self, exp: &Self, modulus: &Self) -> Self {
        if modulus.limbs == [1] {
            return Self::zero();
        }
        let mut res = Self::one();
        let bits = exp.bit_len();
        for i in (0..bits).rev() {
            res = res.mul_mod(&res, modulus);
            if exp.bit(i) == 1 {
                res = res.mul_mod(self, modulus);
            }
        }
        res
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn digest_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => sha256(data).to_vec(),
            HashAlg::Sha384 => sha384(data).to_vec(),
            HashAlg::Sha512 => sha512(data).to_vec(),
        }
    }

    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            HashAlg::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            HashAlg::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            HashAlg::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

const MIN_RSA_MOD_BITS: usize = 2048;
const MAX_RSA_MOD_BITS: usize = 8192;
const MAX_RSA_EXP_BITS: usize = 32;

fn validate_rsa_params(n_int: &BigUint, e_int: &BigUint) -> Result<usize, ()> {
    let mod_bits = n_int.bit_len();
    if !(MIN_RSA_MOD_BITS..=MAX_RSA_MOD_BITS).contains(&mod_bits) {
        return Err(());
    }
    if n_int.bit(0) == 0 {
        return Err(());
    }
    let exp_bits = e_int.bit_len();
    if !(2..=MAX_RSA_EXP_BITS).contains(&exp_bits) || e_int.bit(0) == 0 {
        return Err(());
    }
    Ok(mod_bits)
}

fn rsa_verify_pkcs1(n: &[u8], e: &[u8], alg: HashAlg, msg: &[u8], sig: &[u8]) -> Result<(), ()> {
    let n_int = BigUint::from_be_bytes(n);
    let e_int = BigUint::from_be_bytes(e);
    let mod_bits = validate_rsa_params(&n_int, &e_int)?;
    let s_int = BigUint::from_be_bytes(sig);
    if s_int.cmp_val(&n_int) != core::cmp::Ordering::Less {
        return Err(());
    }
    let k = mod_bits.div_ceil(8);
    if sig.len() != k || k < 11 {
        return Err(());
    }
    let m_int = s_int.mod_pow(&e_int, &n_int);
    let em = m_int.to_be_bytes_padded(k).ok_or(())?;

    let prefix = alg.digest_info_prefix();
    let digest = alg.hash(msg);
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return Err(());
    }
    let ps_len = k - t_len - 3;
    if em[0] != 0x00 || em[1] != 0x01 || em[2 + ps_len] != 0x00 {
        return Err(());
    }
    if !em[2..2 + ps_len].iter().all(|&b| b == 0xff) {
        return Err(());
    }
    let t_slice = &em[3 + ps_len..];
    if &t_slice[..prefix.len()] != prefix || !ct_eq(&t_slice[prefix.len()..], &digest) {
        return Err(());
    }
    Ok(())
}

fn mgf1(alg: HashAlg, seed: &[u8], mask_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(mask_len);
    let mut ctr = 0u32;
    let mut buf = Vec::with_capacity(seed.len() + 4);
    while out.len() < mask_len {
        buf.clear();
        buf.extend_from_slice(seed);
        buf.extend_from_slice(&ctr.to_be_bytes());
        let h = alg.hash(&buf);
        let take = (mask_len - out.len()).min(h.len());
        out.extend_from_slice(&h[..take]);
        ctr += 1;
    }
    out
}

fn rsa_verify_pss(
    n: &[u8],
    e: &[u8],
    alg: HashAlg,
    salt_len: usize,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), ()> {
    let n_int = BigUint::from_be_bytes(n);
    let e_int = BigUint::from_be_bytes(e);
    let mod_bits = validate_rsa_params(&n_int, &e_int)?;
    let s_int = BigUint::from_be_bytes(sig);
    if s_int.cmp_val(&n_int) != core::cmp::Ordering::Less {
        return Err(());
    }
    let k = mod_bits.div_ceil(8);
    if sig.len() != k {
        return Err(());
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let m_int = s_int.mod_pow(&e_int, &n_int);
    let em_full = m_int.to_be_bytes_padded(k).ok_or(())?;
    let em = if em_len < k {
        if em_full[0] != 0 {
            return Err(());
        }
        &em_full[1..]
    } else {
        &em_full[..]
    };

    let h_len = alg.digest_len();
    if em_len < h_len + salt_len + 2 {
        return Err(());
    }
    if em[em_len - 1] != 0xbc {
        return Err(());
    }
    let top_zero_bits = 8 * em_len - em_bits;
    let top_mask = 0xffu8 >> top_zero_bits;
    if (em[0] & !top_mask) != 0 {
        return Err(());
    }

    let db_len = em_len - h_len - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + h_len];
    let mut db = mgf1(alg, h, db_len);
    for i in 0..db_len {
        db[i] ^= masked_db[i];
    }
    db[0] &= top_mask;

    let sep_idx = em_len - h_len - salt_len - 2;
    if !db[..sep_idx].iter().all(|&b| b == 0) || db[sep_idx] != 0x01 {
        return Err(());
    }
    let salt = &db[db_len - salt_len..];
    let m_hash = alg.hash(msg);
    let mut m_prime = Vec::with_capacity(8 + h_len + salt_len);
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    let h_prime = alg.hash(&m_prime);
    if !ct_eq(&h_prime, h) {
        return Err(());
    }
    Ok(())
}

// --- P-256 ECDSA ---

const P256_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const P256_B: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];
const P256_GX: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];
const P256_GY: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

#[derive(Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl JacPoint {
    fn infinity() -> Self {
        Self {
            x: BigUint::one(),
            y: BigUint::one(),
            z: BigUint::zero(),
        }
    }

    fn is_inf(&self) -> bool {
        self.z.is_zero()
    }
}

fn p256_double(pt: &JacPoint, p: &BigUint) -> JacPoint {
    if pt.is_inf() || pt.y.is_zero() {
        return JacPoint::infinity();
    }
    let two = BigUint { limbs: vec![2] };
    let three = BigUint { limbs: vec![3] };
    let four = BigUint { limbs: vec![4] };
    let eight = BigUint { limbs: vec![8] };

    // a = -3 mod p
    let z2 = pt.z.mul_mod(&pt.z, p);
    let m = three
        .mul_mod(&pt.x.sub_mod(&z2, p), p)
        .mul_mod(&pt.x.add_mod(&z2, p), p);
    let y2 = pt.y.mul_mod(&pt.y, p);
    let s = four.mul_mod(&pt.x, p).mul_mod(&y2, p);
    let x3 = m.mul_mod(&m, p).sub_mod(&two.mul_mod(&s, p), p);
    let y4 = y2.mul_mod(&y2, p);
    let y3 = m
        .mul_mod(&s.sub_mod(&x3, p), p)
        .sub_mod(&eight.mul_mod(&y4, p), p);
    let z3 = two.mul_mod(&pt.y, p).mul_mod(&pt.z, p);
    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p256_add(a: &JacPoint, b: &JacPoint, p: &BigUint) -> JacPoint {
    if a.is_inf() {
        return b.clone();
    }
    if b.is_inf() {
        return a.clone();
    }
    let z1z1 = a.z.mul_mod(&a.z, p);
    let z2z2 = b.z.mul_mod(&b.z, p);
    let u1 = a.x.mul_mod(&z2z2, p);
    let u2 = b.x.mul_mod(&z1z1, p);
    let s1 = a.y.mul_mod(&b.z, p).mul_mod(&z2z2, p);
    let s2 = b.y.mul_mod(&a.z, p).mul_mod(&z1z1, p);
    if u1 == u2 {
        if s1 == s2 {
            return p256_double(a, p);
        }
        return JacPoint::infinity();
    }
    let h = u2.sub_mod(&u1, p);
    let r = s2.sub_mod(&s1, p);
    let h2 = h.mul_mod(&h, p);
    let h3 = h2.mul_mod(&h, p);
    let v = u1.mul_mod(&h2, p);
    let two = BigUint { limbs: vec![2] };
    let x3 = r
        .mul_mod(&r, p)
        .sub_mod(&h3, p)
        .sub_mod(&two.mul_mod(&v, p), p);
    let y3 = r
        .mul_mod(&v.sub_mod(&x3, p), p)
        .sub_mod(&s1.mul_mod(&h3, p), p);
    let z3 = h.mul_mod(&a.z, p).mul_mod(&b.z, p);
    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p256_scalar_mul(pt: &JacPoint, k: &BigUint, p: &BigUint) -> JacPoint {
    let mut acc = JacPoint::infinity();
    let bits = k.bit_len();
    for i in (0..bits).rev() {
        acc = p256_double(&acc, p);
        if k.bit(i) == 1 {
            acc = p256_add(&acc, pt, p);
        }
    }
    acc
}

fn ecdsa_p256_verify(pub_uncompressed: &[u8], alg: HashAlg, msg: &[u8], der_sig: &[u8]) -> Result<(), ()> {
    if pub_uncompressed.len() != 65 || pub_uncompressed[0] != 0x04 {
        return Err(());
    }
    let p = BigUint::from_be_bytes(&P256_P);
    let n = BigUint::from_be_bytes(&P256_N);
    let b_coef = BigUint::from_be_bytes(&P256_B);

    let qx = BigUint::from_be_bytes(&pub_uncompressed[1..33]);
    let qy = BigUint::from_be_bytes(&pub_uncompressed[33..65]);
    if qx.cmp_val(&p) != core::cmp::Ordering::Less || qy.cmp_val(&p) != core::cmp::Ordering::Less {
        return Err(());
    }
    // Check y^2 == x^3 - 3x + b mod p
    let lhs = qy.mul_mod(&qy, &p);
    let three = BigUint { limbs: vec![3] };
    let rhs = qx
        .mul_mod(&qx, &p)
        .mul_mod(&qx, &p)
        .sub_mod(&three.mul_mod(&qx, &p), &p)
        .add_mod(&b_coef, &p);
    if lhs != rhs {
        return Err(());
    }

    // Parse DER SEQUENCE { INTEGER r, INTEGER s }
    let (seq_tag, seq_body, rest) = read_der_tlv(der_sig).ok_or(())?;
    if seq_tag != 0x30 || !rest.is_empty() {
        return Err(());
    }
    let (r_tag, r_bytes, after_r) = read_der_tlv(seq_body).ok_or(())?;
    let (s_tag, s_bytes, after_s) = read_der_tlv(after_r).ok_or(())?;
    if r_tag != 0x02 || s_tag != 0x02 || !after_s.is_empty() {
        return Err(());
    }
    let r = BigUint::from_be_bytes(r_bytes);
    let s = BigUint::from_be_bytes(s_bytes);
    if r.is_zero()
        || s.is_zero()
        || r.cmp_val(&n) != core::cmp::Ordering::Less
        || s.cmp_val(&n) != core::cmp::Ordering::Less
    {
        return Err(());
    }

    let digest = alg.hash(msg);
    let z = BigUint::from_be_bytes(&digest[..digest.len().min(32)]);
    let two = BigUint { limbs: vec![2] };
    let w = s.mod_pow(&n.sub(&two), &n);
    let u1 = z.mul_mod(&w, &n);
    let u2 = r.mul_mod(&w, &n);

    let g_pt = JacPoint {
        x: BigUint::from_be_bytes(&P256_GX),
        y: BigUint::from_be_bytes(&P256_GY),
        z: BigUint::one(),
    };
    let q_pt = JacPoint {
        x: qx,
        y: qy,
        z: BigUint::one(),
    };
    let p1 = p256_scalar_mul(&g_pt, &u1, &p);
    let p2 = p256_scalar_mul(&q_pt, &u2, &p);
    let sum = p256_add(&p1, &p2, &p);
    if sum.is_inf() {
        return Err(());
    }
    let z_inv = sum.z.mod_pow(&p.sub(&two), &p);
    let z_inv2 = z_inv.mul_mod(&z_inv, &p);
    let x1 = sum.x.mul_mod(&z_inv2, &p);
    if x1.rem(&n) == r {
        Ok(())
    } else {
        Err(())
    }
}

// ---------------------------------------------------------------------------
// DER, X.509, PEM, SAN matching, and Chain Verification
// ---------------------------------------------------------------------------

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || 2 + num_bytes > input.len() {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        if l < 128 {
            return None;
        }
        (l, 2 + num_bytes)
    };
    if hdr_len.checked_add(len)? > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
}

fn read_der_tlv_raw(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (tag, val, rest) = read_der_tlv(input)?;
    let total = input.len() - rest.len();
    Some((tag, val, &input[..total], rest))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PubKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigAlg {
    RsaPkcs1(HashAlg),
    RsaPss(HashAlg, usize),
    EcdsaP256(HashAlg),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SanEntry {
    Dns(Vec<u8>),
    Ip4([u8; 4]),
    Ip6([u8; 16]),
}

#[derive(Clone, Debug)]
struct X509Cert {
    raw_der: Vec<u8>,
    tbs_raw: Vec<u8>,
    issuer_raw: Vec<u8>,
    subject_raw: Vec<u8>,
    not_before: i64,
    not_after: i64,
    pub_key: PubKey,
    is_ca: Option<bool>,
    path_len: Option<usize>,
    has_key_usage: bool,
    ku_digital_signature: bool,
    ku_key_cert_sign: bool,
    has_eku: bool,
    eku_server_auth: bool,
    eku_any: bool,
    has_name_constraints: bool,
    nc_permitted_dns: Vec<Vec<u8>>,
    nc_excluded_dns: Vec<Vec<u8>>,
    nc_permitted_ip4: Vec<([u8; 4], [u8; 4])>,
    nc_excluded_ip4: Vec<([u8; 4], [u8; 4])>,
    nc_permitted_ip6: Vec<([u8; 16], [u8; 16])>,
    nc_excluded_ip6: Vec<([u8; 16], [u8; 16])>,
    has_san_extension: bool,
    sans: Vec<SanEntry>,
    common_name: Option<Vec<u8>>,
    sig_alg: SigAlg,
    sig_bytes: Vec<u8>,
}

const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EXT_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_EXT_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_ANY_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];

fn parse_hash_oid(oid: &[u8]) -> Option<HashAlg> {
    match oid {
        OID_SHA256 => Some(HashAlg::Sha256),
        OID_SHA384 => Some(HashAlg::Sha384),
        OID_SHA512 => Some(HashAlg::Sha512),
        _ => None,
    }
}

fn is_canonical_pos_der_int(val: &[u8]) -> bool {
    if val.is_empty() || (val[0] & 0x80) != 0 {
        return false;
    }
    if val.len() > 1 && val[0] == 0 && (val[1] & 0x80) == 0 {
        return false;
    }
    true
}

fn parse_pss_params(params: &[u8]) -> Option<(HashAlg, usize)> {
    let (tag, body, rest) = read_der_tlv(params)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let mut hash_alg: Option<HashAlg> = None;
    let mut mgf_hash: Option<HashAlg> = None;
    let mut salt_len: Option<usize> = None;
    let mut saw_trailer = false;
    let mut cur = body;
    while !cur.is_empty() {
        let (ftag, fval, next) = read_der_tlv(cur)?;
        cur = next;
        match ftag {
            0xa0 => {
                if hash_alg.is_some() {
                    return None;
                }
                let (atag, abody, arem) = read_der_tlv(fval)?;
                if atag != 0x30 || !arem.is_empty() {
                    return None;
                }
                let (otag, oval, _) = read_der_tlv(abody)?;
                if otag != 0x06 {
                    return None;
                }
                hash_alg = Some(parse_hash_oid(oval)?);
            }
            0xa1 => {
                if mgf_hash.is_some() {
                    return None;
                }
                let (mtag, mbody, mrem) = read_der_tlv(fval)?;
                if mtag != 0x30 || !mrem.is_empty() {
                    return None;
                }
                let (motag, moid, mparams) = read_der_tlv(mbody)?;
                if motag != 0x06 || moid != OID_RSA_MGF1 {
                    return None;
                }
                let (htag, hbody, hrem) = read_der_tlv(mparams)?;
                if htag != 0x30 || !hrem.is_empty() {
                    return None;
                }
                let (hotag, hoid, _) = read_der_tlv(hbody)?;
                if hotag != 0x06 {
                    return None;
                }
                mgf_hash = Some(parse_hash_oid(hoid)?);
            }
            0xa2 => {
                if salt_len.is_some() {
                    return None;
                }
                let (itag, ival, irem) = read_der_tlv(fval)?;
                if itag != 0x02 || !irem.is_empty() || !is_canonical_pos_der_int(ival) || ival.len() > 4 {
                    return None;
                }
                let mut sl = 0usize;
                for &b in ival {
                    sl = (sl << 8) | (b as usize);
                }
                salt_len = Some(sl);
            }
            0xa3 => {
                if saw_trailer {
                    return None;
                }
                saw_trailer = true;
                let (ttag, tval, trem) = read_der_tlv(fval)?;
                if ttag != 0x02 || !trem.is_empty() || tval != [1] {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let h = hash_alg?;
    if mgf_hash != Some(h) {
        return None;
    }
    let sl = salt_len.unwrap_or(h.digest_len());
    if sl > 256 {
        return None;
    }
    Some((h, sl))
}

fn parse_sig_alg(alg_seq: &[u8]) -> Option<SigAlg> {
    let (otag, oid, params) = read_der_tlv(alg_seq)?;
    if otag != 0x06 {
        return None;
    }
    match oid {
        OID_SHA256_RSA => Some(SigAlg::RsaPkcs1(HashAlg::Sha256)),
        OID_SHA384_RSA => Some(SigAlg::RsaPkcs1(HashAlg::Sha384)),
        OID_SHA512_RSA => Some(SigAlg::RsaPkcs1(HashAlg::Sha512)),
        OID_ECDSA_SHA256 => Some(SigAlg::EcdsaP256(HashAlg::Sha256)),
        OID_ECDSA_SHA384 => Some(SigAlg::EcdsaP256(HashAlg::Sha384)),
        OID_RSA_PSS => {
            let (h, sl) = parse_pss_params(params)?;
            Some(SigAlg::RsaPss(h, sl))
        }
        _ => None,
    }
}

fn parse_2_digits(b: &[u8]) -> Option<i64> {
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return None;
    }
    Some(((b[0] - b'0') as i64) * 10 + ((b[1] - b'0') as i64))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_x509_time(tag: u8, val: &[u8]) -> Option<i64> {
    let (year, rest) = match tag {
        0x17 => {
            if val.len() != 13 || val[12] != b'Z' {
                return None;
            }
            let yy = parse_2_digits(&val[0..2])?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &val[2..12])
        }
        0x18 => {
            if val.len() != 15 || val[14] != b'Z' {
                return None;
            }
            let hi = parse_2_digits(&val[0..2])?;
            let lo = parse_2_digits(&val[2..4])?;
            (hi * 100 + lo, &val[4..14])
        }
        _ => return None,
    };
    let month = parse_2_digits(&rest[0..2])?;
    let day = parse_2_digits(&rest[2..4])?;
    let hour = parse_2_digits(&rest[4..6])?;
    let min = parse_2_digits(&rest[6..8])?;
    let sec = parse_2_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

fn parse_spki(spki_body: &[u8]) -> Option<PubKey> {
    let (alg_tag, alg_body, after_alg) = read_der_tlv(spki_body)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid, alg_params) = read_der_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return None;
    }
    let (bs_tag, bs_val, rest) = read_der_tlv(after_alg)?;
    if bs_tag != 0x03 || !rest.is_empty() || bs_val.is_empty() || bs_val[0] != 0 {
        return None;
    }
    let key_bytes = &bs_val[1..];
    if oid == OID_RSA_ENCRYPTION || oid == OID_RSA_PSS {
        let (seq_tag, seq_body, rem) = read_der_tlv(key_bytes)?;
        if seq_tag != 0x30 || !rem.is_empty() {
            return None;
        }
        let (n_tag, n_val, after_n) = read_der_tlv(seq_body)?;
        let (e_tag, e_val, after_e) = read_der_tlv(after_n)?;
        if n_tag != 0x02
            || e_tag != 0x02
            || !after_e.is_empty()
            || !is_canonical_pos_der_int(n_val)
            || !is_canonical_pos_der_int(e_val)
        {
            return None;
        }
        let n_int = BigUint::from_be_bytes(n_val);
        let e_int = BigUint::from_be_bytes(e_val);
        if validate_rsa_params(&n_int, &e_int).is_err() {
            return None;
        }
        Some(PubKey::Rsa {
            n: n_val.to_vec(),
            e: e_val.to_vec(),
        })
    } else if oid == OID_EC_PUBLIC_KEY {
        let (ctag, curve_oid, _) = read_der_tlv(alg_params)?;
        if ctag != 0x06 || curve_oid != OID_PRIME256V1 {
            return None;
        }
        Some(PubKey::EcP256(key_bytes.to_vec()))
    } else {
        None
    }
}

fn extract_cn(name_seq: &[u8]) -> Option<Vec<u8>> {
    let mut cur = name_seq;
    while !cur.is_empty() {
        let (set_tag, set_body, next_set) = read_der_tlv(cur)?;
        cur = next_set;
        if set_tag != 0x31 {
            continue;
        }
        let mut inner = set_body;
        while !inner.is_empty() {
            let (seq_tag, seq_body, next_seq) = read_der_tlv(inner)?;
            inner = next_seq;
            if seq_tag != 0x30 {
                continue;
            }
            let (otag, oid, after_oid) = read_der_tlv(seq_body)?;
            if otag == 0x06 && oid == OID_CN {
                let (_vtag, val, _) = read_der_tlv(after_oid)?;
                return Some(val.to_vec());
            }
        }
    }
    None
}

fn parse_x509_cert(der: &[u8]) -> Result<X509Cert, TlsError> {
    let err = || TlsError::Certificate("invalid X.509 DER");
    if der.len() > 65536 {
        return Err(TlsError::Certificate("certificate exceeds maximum size"));
    }
    let (cert_tag, cert_body, rest) = read_der_tlv(der).ok_or_else(err)?;
    if cert_tag != 0x30 || !rest.is_empty() {
        return Err(err());
    }
    let (tbs_tag, tbs_body, tbs_raw, after_tbs) = read_der_tlv_raw(cert_body).ok_or_else(err)?;
    if tbs_tag != 0x30 {
        return Err(err());
    }
    let (sa_tag, sa_body, after_sa) = read_der_tlv(after_tbs).ok_or_else(err)?;
    let (sv_tag, sv_body, after_sv) = read_der_tlv(after_sa).ok_or_else(err)?;
    if sa_tag != 0x30 || sv_tag != 0x03 || !after_sv.is_empty() || sv_body.is_empty() || sv_body[0] != 0 {
        return Err(err());
    }
    let sig_alg = parse_sig_alg(sa_body).ok_or(TlsError::Certificate("unsupported sig alg"))?;
    let sig_bytes = sv_body[1..].to_vec();

    let mut cur = tbs_body;
    // Optional version [0]
    if let Some((t, _, next)) = read_der_tlv(cur) {
        if t == 0xa0 {
            cur = next;
        }
    }
    // serialNumber
    let (ser_tag, _, next) = read_der_tlv(cur).ok_or_else(err)?;
    if ser_tag != 0x02 {
        return Err(err());
    }
    cur = next;
    // signature AlgorithmIdentifier (RFC 5280 §4.1.1.2: must match outer signatureAlgorithm)
    let (tbs_sa_tag, tbs_sa_body, next) = read_der_tlv(cur).ok_or_else(err)?;
    if tbs_sa_tag != 0x30 || tbs_sa_body != sa_body {
        return Err(TlsError::Certificate("tbs signatureAlgorithm mismatch"));
    }
    cur = next;
    // issuer
    let (iss_tag, _, issuer_raw, next) = read_der_tlv_raw(cur).ok_or_else(err)?;
    if iss_tag != 0x30 {
        return Err(err());
    }
    cur = next;
    // validity
    let (val_tag, val_body, next) = read_der_tlv(cur).ok_or_else(err)?;
    if val_tag != 0x30 {
        return Err(err());
    }
    cur = next;
    let (nb_tag, nb_val, after_nb) = read_der_tlv(val_body).ok_or_else(err)?;
    let (na_tag, na_val, after_na) = read_der_tlv(after_nb).ok_or_else(err)?;
    if !after_na.is_empty() {
        return Err(err());
    }
    let not_before = parse_x509_time(nb_tag, nb_val).ok_or_else(err)?;
    let not_after = parse_x509_time(na_tag, na_val).ok_or_else(err)?;

    // subject
    let (sub_tag, sub_body, subject_raw, next) = read_der_tlv_raw(cur).ok_or_else(err)?;
    if sub_tag != 0x30 {
        return Err(err());
    }
    cur = next;
    let common_name = extract_cn(sub_body);

    // subjectPublicKeyInfo
    let (spki_tag, spki_body, next) = read_der_tlv(cur).ok_or_else(err)?;
    if spki_tag != 0x30 {
        return Err(err());
    }
    cur = next;
    let pub_key = parse_spki(spki_body).ok_or(TlsError::Certificate("unsupported SPKI"))?;

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    let mut is_ca = None;
    let mut path_len = None;
    let mut has_key_usage = false;
    let mut ku_digital_signature = false;
    let mut ku_key_cert_sign = false;
    let mut has_eku = false;
    let mut eku_server_auth = false;
    let mut eku_any = false;
    let mut has_name_constraints = false;
    let mut nc_permitted_dns = Vec::new();
    let mut nc_excluded_dns = Vec::new();
    let mut nc_permitted_ip4 = Vec::new();
    let mut nc_excluded_ip4 = Vec::new();
    let mut nc_permitted_ip6 = Vec::new();
    let mut nc_excluded_ip6 = Vec::new();
    let mut has_san_extension = false;
    let mut sans = Vec::new();
    let mut seen_ext_oids: Vec<&[u8]> = Vec::new();
    while !cur.is_empty() {
        let (tag, body, next) = read_der_tlv(cur).ok_or_else(err)?;
        cur = next;
        if tag == 0xa3 {
            let (exts_tag, exts_body, rem) = read_der_tlv(body).ok_or_else(err)?;
            if exts_tag != 0x30 || !rem.is_empty() {
                return Err(err());
            }
            let mut ecur = exts_body;
            while !ecur.is_empty() {
                let (etag, ebody, enext) = read_der_tlv(ecur).ok_or_else(err)?;
                ecur = enext;
                if etag != 0x30 {
                    return Err(err());
                }
                let (oid_tag, oid, mut rest_ext) = read_der_tlv(ebody).ok_or_else(err)?;
                if oid_tag != 0x06 {
                    return Err(err());
                }
                if seen_ext_oids.iter().any(|&seen| seen == oid) {
                    return Err(TlsError::Certificate("duplicate X.509 extension"));
                }
                seen_ext_oids.push(oid);
                let mut critical = false;
                if let Some((ctag, cval, after_crit)) = read_der_tlv(rest_ext) {
                    if ctag == 0x01 {
                        if cval.len() != 1 {
                            return Err(err());
                        }
                        critical = cval[0] != 0;
                        rest_ext = after_crit;
                    }
                }
                let (vtag, vbody, rem_ext) = read_der_tlv(rest_ext).ok_or_else(err)?;
                if vtag != 0x04 || !rem_ext.is_empty() {
                    return Err(err());
                }
                if oid == OID_EXT_BASIC_CONSTRAINTS {
                    let (btag, bbody, brem) = read_der_tlv(vbody).ok_or_else(err)?;
                    if btag != 0x30 || !brem.is_empty() {
                        return Err(err());
                    }
                    let mut bc_cur = bbody;
                    let mut bc_ca = false;
                    if let Some((bool_tag, bool_val, after_bool)) = read_der_tlv(bc_cur) {
                        if bool_tag == 0x01 {
                            if bool_val.len() != 1 {
                                return Err(err());
                            }
                            bc_ca = bool_val[0] != 0;
                            bc_cur = after_bool;
                        }
                    }
                    is_ca = Some(bc_ca);
                    if !bc_cur.is_empty() {
                        let (pl_tag, pl_val, pl_rem) = read_der_tlv(bc_cur).ok_or_else(err)?;
                        if pl_tag != 0x02 || !pl_rem.is_empty() || !is_canonical_pos_der_int(pl_val) {
                            return Err(err());
                        }
                        if pl_val.len() > 4 {
                            return Err(err());
                        }
                        let mut pl = 0usize;
                        for &b in pl_val {
                            pl = (pl << 8) | (b as usize);
                        }
                        path_len = Some(pl);
                    }
                } else if oid == OID_EXT_SAN {
                    has_san_extension = true;
                    let (stag, mut sbody, srem) = read_der_tlv(vbody).ok_or_else(err)?;
                    if stag != 0x30 || !srem.is_empty() {
                        return Err(err());
                    }
                    while !sbody.is_empty() {
                        let (gn_tag, gn_val, gn_next) = read_der_tlv(sbody).ok_or_else(err)?;
                        sbody = gn_next;
                        if gn_tag == 0x82 {
                            sans.push(SanEntry::Dns(gn_val.to_vec()));
                        } else if gn_tag == 0x87 {
                            if gn_val.len() == 4 {
                                sans.push(SanEntry::Ip4([
                                    gn_val[0], gn_val[1], gn_val[2], gn_val[3],
                                ]));
                            } else if gn_val.len() == 16 {
                                let mut ip = [0u8; 16];
                                ip.copy_from_slice(gn_val);
                                sans.push(SanEntry::Ip6(ip));
                            }
                        } else if critical {
                            return Err(TlsError::Certificate("unsupported critical SAN type"));
                        }
                    }
                } else if oid == OID_EXT_KEY_USAGE {
                    let (kutag, kuval, kurem) = read_der_tlv(vbody).ok_or_else(err)?;
                    if kutag != 0x03 || !kurem.is_empty() || kuval.len() < 2 || kuval[0] > 7 {
                        return Err(err());
                    }
                    has_key_usage = true;
                    let mut bits0 = kuval[1];
                    if kuval.len() == 2 && kuval[0] > 0 {
                        bits0 &= !((1u8 << kuval[0]) - 1);
                    }
                    ku_digital_signature = (bits0 & 0x80) != 0;
                    ku_key_cert_sign = (bits0 & 0x04) != 0;
                } else if oid == OID_EXT_EXT_KEY_USAGE {
                    let (ekutag, mut ekubody, ekurem) = read_der_tlv(vbody).ok_or_else(err)?;
                    if ekutag != 0x30 || !ekurem.is_empty() {
                        return Err(err());
                    }
                    has_eku = true;
                    while !ekubody.is_empty() {
                        let (ot, ov, onext) = read_der_tlv(ekubody).ok_or_else(err)?;
                        ekubody = onext;
                        if ot != 0x06 {
                            return Err(err());
                        }
                        if ov == OID_KP_SERVER_AUTH {
                            eku_server_auth = true;
                        } else if ov == OID_ANY_EXTENDED_KEY_USAGE {
                            eku_any = true;
                        }
                    }
                } else if oid == OID_EXT_NAME_CONSTRAINTS {
                    let (nctag, mut ncbody, ncrem) = read_der_tlv(vbody).ok_or_else(err)?;
                    if nctag != 0x30 || !ncrem.is_empty() {
                        return Err(err());
                    }
                    has_name_constraints = true;
                    while !ncbody.is_empty() {
                        let (sub_tag, mut sub_body, sub_next) = read_der_tlv(ncbody).ok_or_else(err)?;
                        ncbody = sub_next;
                        let is_permitted = match sub_tag {
                            0xa0 => true,
                            0xa1 => false,
                            _ => return Err(TlsError::Certificate("invalid NameConstraints field")),
                        };
                        while !sub_body.is_empty() {
                            let (gtag, gbody, gnext) = read_der_tlv(sub_body).ok_or_else(err)?;
                            sub_body = gnext;
                            if gtag != 0x30 {
                                return Err(err());
                            }
                            let (gn_tag, gn_val, _) = read_der_tlv(gbody).ok_or_else(err)?;
                            match gn_tag {
                                0x82 => {
                                    if is_permitted {
                                        nc_permitted_dns.push(gn_val.to_vec());
                                    } else {
                                        nc_excluded_dns.push(gn_val.to_vec());
                                    }
                                }
                                0x87 => {
                                    if gn_val.len() == 8 {
                                        let net = [gn_val[0], gn_val[1], gn_val[2], gn_val[3]];
                                        let mask = [gn_val[4], gn_val[5], gn_val[6], gn_val[7]];
                                        if is_permitted {
                                            nc_permitted_ip4.push((net, mask));
                                        } else {
                                            nc_excluded_ip4.push((net, mask));
                                        }
                                    } else if gn_val.len() == 32 {
                                        let mut net = [0u8; 16];
                                        let mut mask = [0u8; 16];
                                        net.copy_from_slice(&gn_val[..16]);
                                        mask.copy_from_slice(&gn_val[16..]);
                                        if is_permitted {
                                            nc_permitted_ip6.push((net, mask));
                                        } else {
                                            nc_excluded_ip6.push((net, mask));
                                        }
                                    } else {
                                        return Err(TlsError::Certificate("invalid IP constraint length"));
                                    }
                                }
                                _ => {
                                    return Err(TlsError::Certificate("unsupported NameConstraints subtree"));
                                }
                            }
                        }
                    }
                } else if critical {
                    return Err(TlsError::Certificate("unsupported critical X.509 extension"));
                }
            }
        }
    }

    Ok(X509Cert {
        raw_der: der.to_vec(),
        tbs_raw: tbs_raw.to_vec(),
        issuer_raw: issuer_raw.to_vec(),
        subject_raw: subject_raw.to_vec(),
        not_before,
        not_after,
        pub_key,
        is_ca,
        path_len,
        has_key_usage,
        ku_digital_signature,
        ku_key_cert_sign,
        has_eku,
        eku_server_auth,
        eku_any,
        has_name_constraints,
        nc_permitted_dns,
        nc_excluded_dns,
        nc_permitted_ip4,
        nc_excluded_ip4,
        nc_permitted_ip6,
        nc_excluded_ip6,
        has_san_extension,
        sans,
        common_name,
        sig_alg,
        sig_bytes,
    })
}

fn parse_ca_pem(pem: &[u8]) -> Vec<X509Cert> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut pos = 0usize;
    while pos < pem.len() {
        let Some(rel_b) = pem[pos..].windows(BEGIN.len()).position(|w| w == BEGIN) else {
            break;
        };
        let b_end = pos + rel_b + BEGIN.len();
        let Some(rel_e) = pem[b_end..].windows(END.len()).position(|w| w == END) else {
            break;
        };
        let b64_slice = &pem[b_end..b_end + rel_e];
        let mut dec = Base64Decoder::new();
        let mut der = Vec::new();
        if dec.feed(b64_slice, true, &mut der) && dec.finalize(&mut der) {
            if let Ok(c) = parse_x509_cert(&der) {
                certs.push(c);
            }
        }
        pos = b_end + rel_e + END.len();
    }
    certs
}

// A single terminal dot denotes the DNS root. Compare the same labels for
// certificate identities, CA subtrees and the name sent on the wire.
fn dns_labels(name: &[u8]) -> &[u8] {
    name.strip_suffix(b".").unwrap_or(name)
}

fn dns_pattern_matches(pattern: &[u8], host: &[u8]) -> bool {
    let (pattern, host) = (dns_labels(pattern), dns_labels(host));
    if host.ends_with(b".") || pattern.ends_with(b".") { return false; }
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    if let Some(rest_pat) = pattern.strip_prefix(b"*.") {
        // Must have at least 2 non-empty labels in rest_pat, no leading/trailing dot, and no '*'
        if rest_pat.is_empty()
            || rest_pat.starts_with(b".")
            || rest_pat.ends_with(b".")
            || rest_pat.contains(&b'*')
        {
            return false;
        }
        let mut label_count = 0usize;
        for lbl in rest_pat.split(|&b| b == b'.') {
            if lbl.is_empty() {
                return false;
            }
            label_count += 1;
        }
        if label_count < 2 {
            return false;
        }
        let Some(dot_pos) = host.iter().position(|&b| b == b'.') else {
            return false;
        };
        if dot_pos == 0 {
            return false;
        }
        return host[dot_pos + 1..].eq_ignore_ascii_case(rest_pat);
    }
    false
}

fn cert_matches_server_name(cert: &X509Cert, server_name: &[u8]) -> bool {
    if server_name.is_empty() {
        return false;
    }
    if let Some(ip4) = parse_ipv4(server_name) {
        return cert
            .sans
            .iter()
            .any(|s| matches!(s, SanEntry::Ip4(a) if *a == ip4));
    }
    if let Some(ip6) = parse_ipv6(server_name) {
        return cert
            .sans
            .iter()
            .any(|s| matches!(s, SanEntry::Ip6(a) if *a == ip6));
    }
    if cert.has_san_extension {
        return cert
            .sans
            .iter()
            .any(|s| matches!(s, SanEntry::Dns(p) if dns_pattern_matches(p, server_name)));
    }
    if let Some(cn) = &cert.common_name {
        return dns_pattern_matches(cn, server_name);
    }
    false
}

fn verify_signature_with_pubkey(
    pk: &PubKey,
    alg: SigAlg,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), TlsError> {
    let ok = match (pk, alg) {
        (PubKey::Rsa { n, e }, SigAlg::RsaPkcs1(h)) => rsa_verify_pkcs1(n, e, h, msg, sig),
        (PubKey::Rsa { n, e }, SigAlg::RsaPss(h, sl)) => rsa_verify_pss(n, e, h, sl, msg, sig),
        (PubKey::EcP256(q), SigAlg::EcdsaP256(h)) => ecdsa_p256_verify(q, h, msg, sig),
        _ => Err(()),
    };
    ok.map_err(|()| TlsError::Certificate("signature verification failed"))
}

fn dns_name_matches_constraint(host: &[u8], constraint: &[u8]) -> bool {
    let (host, constraint) = (dns_labels(host), dns_labels(constraint));
    if host.is_empty() {
        return false;
    }
    // RFC 5280 §4.2.1.10: empty dNSName constraint matches every DNS name.
    if constraint.is_empty() {
        return true;
    }
    let clean_host = host.strip_prefix(b"*.").unwrap_or(host);
    if constraint.starts_with(b".") {
        clean_host.len() > constraint.len()
            && clean_host[clean_host.len() - constraint.len()..].eq_ignore_ascii_case(constraint)
    } else if clean_host.eq_ignore_ascii_case(constraint) {
        true
    } else {
        clean_host.len() > constraint.len()
            && clean_host[clean_host.len() - constraint.len() - 1] == b'.'
            && clean_host[clean_host.len() - constraint.len()..].eq_ignore_ascii_case(constraint)
    }
}

fn ip4_matches_constraint(ip: &[u8; 4], net: &[u8; 4], mask: &[u8; 4]) -> bool {
    for i in 0..4 {
        if (ip[i] & mask[i]) != (net[i] & mask[i]) {
            return false;
        }
    }
    true
}

fn ip6_matches_constraint(ip: &[u8; 16], net: &[u8; 16], mask: &[u8; 16]) -> bool {
    for i in 0..16 {
        if (ip[i] & mask[i]) != (net[i] & mask[i]) {
            return false;
        }
    }
    true
}

fn check_ca_constraints(
    issuer: &X509Cert,
    non_self_issued_below: usize,
    leaf: &X509Cert,
    server_name: &[u8],
    is_root: bool,
) -> Result<(), TlsError> {
    if is_root {
        if issuer.is_ca == Some(false) {
            return Err(TlsError::Certificate("CA basicConstraints is false"));
        }
    } else if issuer.is_ca != Some(true) {
        return Err(TlsError::Certificate("intermediate lacks basicConstraints CA=true"));
    }
    if issuer.has_key_usage && !issuer.ku_key_cert_sign {
        return Err(TlsError::Certificate("CA keyUsage lacks keyCertSign"));
    }
    if issuer.has_eku && !(issuer.eku_server_auth || issuer.eku_any) {
        return Err(TlsError::Certificate("CA EKU lacks serverAuth"));
    }
    if let Some(max_pl) = issuer.path_len {
        if non_self_issued_below > max_pl {
            return Err(TlsError::Certificate("pathLenConstraint exceeded"));
        }
    }
    if issuer.has_name_constraints {
        let check_dns = |name: &[u8]| -> Result<(), TlsError> {
            if dns_labels(name).is_empty() || dns_labels(name).ends_with(b".") {
                return Err(TlsError::Certificate("invalid DNS name"));
            }
            for excl in &issuer.nc_excluded_dns {
                if dns_name_matches_constraint(name, excl) {
                    return Err(TlsError::Certificate("DNS name matches excluded NameConstraint"));
                }
            }
            if !issuer.nc_permitted_dns.is_empty()
                && !issuer
                    .nc_permitted_dns
                    .iter()
                    .any(|p| dns_name_matches_constraint(name, p))
            {
                return Err(TlsError::Certificate("DNS name outside permitted NameConstraints"));
            }
            Ok(())
        };
        let check_ip4 = |ip: &[u8; 4]| -> Result<(), TlsError> {
            if issuer.nc_excluded_ip4.iter().any(|(n, m)| ip4_matches_constraint(ip, n, m)) {
                return Err(TlsError::Certificate("IPv4 matches excluded NameConstraint"));
            }
            if !issuer.nc_permitted_ip4.is_empty()
                && !issuer.nc_permitted_ip4.iter().any(|(n, m)| ip4_matches_constraint(ip, n, m))
            {
                return Err(TlsError::Certificate("IPv4 outside permitted NameConstraints"));
            }
            Ok(())
        };
        let check_ip6 = |ip: &[u8; 16]| -> Result<(), TlsError> {
            if issuer.nc_excluded_ip6.iter().any(|(n, m)| ip6_matches_constraint(ip, n, m)) {
                return Err(TlsError::Certificate("IPv6 matches excluded NameConstraint"));
            }
            if !issuer.nc_permitted_ip6.is_empty()
                && !issuer.nc_permitted_ip6.iter().any(|(n, m)| ip6_matches_constraint(ip, n, m))
            {
                return Err(TlsError::Certificate("IPv6 outside permitted NameConstraints"));
            }
            Ok(())
        };

        if !server_name.is_empty() {
            if let Some(ip4) = parse_ipv4(server_name) {
                check_ip4(&ip4)?;
            } else if let Some(ip6) = parse_ipv6(server_name) {
                check_ip6(&ip6)?;
            } else {
                check_dns(server_name)?;
            }
        }
        for san in &leaf.sans {
            match san {
                SanEntry::Dns(d) => check_dns(d)?,
                SanEntry::Ip4(ip) => check_ip4(ip)?,
                SanEntry::Ip6(ip) => check_ip6(ip)?,
            }
        }
        if !leaf.has_san_extension {
            if let Some(cn) = &leaf.common_name {
                check_dns(cn)?;
            }
        }
    }
    Ok(())
}

fn verify_chain_dfs(
    cur: &X509Cert,
    leaf: &X509Cert,
    chain: &[X509Cert],
    roots: &[X509Cert],
    server_name: &[u8],
    now: i64,
    depth: usize,
    non_self_issued: usize,
    used: &mut [bool],
    sig_budget: &mut usize,
) -> Result<(), TlsError> {
    if depth >= 8 {
        return Err(TlsError::Certificate("certificate chain too deep"));
    }
    // 1. Check direct issuance by any trusted root first
    for root in roots {
        if now >= root.not_before
            && now <= root.not_after
            && root.subject_raw == cur.issuer_raw
            && check_ca_constraints(root, non_self_issued, leaf, server_name, true).is_ok()
        {
            if *sig_budget == 0 {
                return Err(TlsError::Certificate("signature verification budget exceeded"));
            }
            *sig_budget -= 1;
            if verify_signature_with_pubkey(
                &root.pub_key,
                cur.sig_alg,
                &cur.tbs_raw,
                &cur.sig_bytes,
            )
            .is_ok()
            {
                return Ok(());
            }
        }
    }
    // 2. Try each matching, valid intermediate in `chain` with backtracking
    for (idx, inter) in chain.iter().enumerate() {
        if used[idx]
            || now < inter.not_before
            || now > inter.not_after
            || inter.subject_raw != cur.issuer_raw
        {
            continue;
        }
        let is_pinned_root = roots.iter().any(|r| r.raw_der == inter.raw_der);
        if check_ca_constraints(inter, non_self_issued, leaf, server_name, is_pinned_root).is_err() {
            continue;
        }
        if *sig_budget == 0 {
            return Err(TlsError::Certificate("signature verification budget exceeded"));
        }
        *sig_budget -= 1;
        if verify_signature_with_pubkey(
            &inter.pub_key,
            cur.sig_alg,
            &cur.tbs_raw,
            &cur.sig_bytes,
        )
        .is_err()
        {
            continue;
        }
        if is_pinned_root {
            return Ok(());
        }
        used[idx] = true;
        let next_non_self = if inter.subject_raw != inter.issuer_raw {
            non_self_issued + 1
        } else {
            non_self_issued
        };
        if verify_chain_dfs(
            inter,
            leaf,
            chain,
            roots,
            server_name,
            now,
            depth + 1,
            next_non_self,
            used,
            sig_budget,
        )
        .is_ok()
        {
            return Ok(());
        }
        used[idx] = false;
    }
    Err(TlsError::Certificate("untrusted certificate chain"))
}

fn verify_cert_chain(
    chain: &[X509Cert],
    roots: &[X509Cert],
    server_name: &[u8],
    now: i64,
) -> Result<(), TlsError> {
    if chain.is_empty() {
        return Err(TlsError::Certificate("empty certificate chain"));
    }
    if chain.len() > 16 {
        return Err(TlsError::Certificate("certificate chain too long"));
    }
    let leaf = &chain[0];
    if now < leaf.not_before || now > leaf.not_after {
        return Err(TlsError::Certificate("certificate expired or not yet valid"));
    }
    if !cert_matches_server_name(leaf, server_name) {
        return Err(TlsError::Certificate("server name mismatch"));
    }
    if leaf.has_key_usage && !leaf.ku_digital_signature {
        return Err(TlsError::Certificate("leaf keyUsage lacks digitalSignature"));
    }
    if leaf.has_eku && !(leaf.eku_server_auth || leaf.eku_any) {
        return Err(TlsError::Certificate("leaf EKU lacks serverAuth"));
    }

    // Check if leaf is directly pinned in trust store
    if roots.iter().any(|r| r.raw_der == leaf.raw_der) {
        return Ok(());
    }

    let mut used = vec![false; chain.len()];
    used[0] = true;
    let mut sig_budget = 32usize;
    verify_chain_dfs(leaf, leaf, chain, roots, server_name, now, 0, 0, &mut used, &mut sig_budget)
}

// ---------------------------------------------------------------------------
// TLS 1.3 Cipher Suite, Key Schedule, Record Layer & Client State Machine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    fn hash_len(self) -> usize {
        if self.is_sha384() { 48 } else { 32 }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn name(self) -> &'static [u8] {
        match self {
            Self::Aes128GcmSha256 => b"TLS_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => b"TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => b"TLS_CHACHA20_POLY1305_SHA256",
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        if self.is_sha384() {
            sha384(data).to_vec()
        } else {
            sha256(data).to_vec()
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        if self.is_sha384() {
            hmac_sha384(key, data).to_vec()
        } else {
            hmac_sha256(key, data).to_vec()
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        if self.is_sha384() {
            hkdf_extract_sha384(salt, ikm).to_vec()
        } else {
            hkdf_extract_sha256(salt, ikm).to_vec()
        }
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript: &[u8]) -> Vec<u8> {
        let th = self.hash(transcript);
        hkdf_expand_label(self.is_sha384(), secret, label, &th, self.hash_len())
    }

    fn derive_traffic_keys(self, secret: &[u8]) -> TrafficKeys {
        let key = hkdf_expand_label(self.is_sha384(), secret, b"key", b"", self.key_len());
        let iv_vec = hkdf_expand_label(self.is_sha384(), secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        TrafficKeys { key, iv, seq: 0 }
    }

    fn seal(
        self,
        keys: &mut TrafficKeys,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        let nonce = keys.next_nonce()?;
        let (mut ct, tag) = match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => {
                aes_gcm_seal(&keys.key, &nonce, aad, plaintext)
            }
            Self::ChaCha20Poly1305Sha256 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&keys.key);
                chacha20_poly1305_seal(&k, &nonce, aad, plaintext)
            }
        };
        ct.extend_from_slice(&tag);
        Ok(ct)
    }

    fn open(
        self,
        keys: &mut TrafficKeys,
        aad: &[u8],
        ct_and_tag: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        if ct_and_tag.len() < 16 {
            return Err(TlsError::Crypto("ciphertext shorter than tag"));
        }
        let split = ct_and_tag.len() - 16;
        let ct = &ct_and_tag[..split];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&ct_and_tag[split..]);
        let nonce = keys.next_nonce()?;
        let res = match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => {
                aes_gcm_open(&keys.key, &nonce, aad, ct, &tag)
            }
            Self::ChaCha20Poly1305Sha256 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&keys.key);
                chacha20_poly1305_open(&k, &nonce, aad, ct, &tag)
            }
        };
        res.map_err(|()| TlsError::Crypto("AEAD authentication failed"))
    }
}

#[derive(Clone)]
struct TrafficKeys {
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn next_nonce(&mut self) -> Result<[u8; 12], TlsError> {
        if self.seq == u64::MAX {
            return Err(TlsError::Crypto("sequence number overflow"));
        }
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        Ok(nonce)
    }
}

fn io_read_exact<S: TlsIo>(io: &mut S, out: &mut [u8]) -> Result<(), TlsError> {
    let mut off = 0usize;
    while off < out.len() {
        let n = io.read(&mut out[off..]).map_err(TlsError::Io)?;
        if n == 0 {
            return Err(TlsError::UnexpectedEof);
        }
        off += n;
    }
    Ok(())
}

fn read_tls_record<S: TlsIo>(io: &mut S) -> Result<(u8, [u8; 5], Vec<u8>), TlsError> {
    let mut hdr = [0u8; 5];
    io_read_exact(io, &mut hdr)?;
    let rtype = hdr[0];
    if !matches!(rtype, 20..=23) || hdr[1] != 0x03 {
        return Err(TlsError::Protocol("unexpected non-TLS record header"));
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 16384 + 256 {
        return Err(TlsError::Protocol("record exceeds maximum length"));
    }
    let mut payload = vec![0u8; len];
    io_read_exact(io, &mut payload)?;
    Ok((rtype, hdr, payload))
}

fn write_encrypted_record<S: TlsIo>(
    io: &mut S,
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    inner_type: u8,
    plaintext: &[u8],
) -> Result<(), TlsError> {
    let mut inner = Vec::with_capacity(plaintext.len() + 1);
    inner.extend_from_slice(plaintext);
    inner.push(inner_type);
    let out_len = inner.len() + 16;
    let hdr = [
        0x17,
        0x03,
        0x03,
        ((out_len >> 8) & 0xff) as u8,
        (out_len & 0xff) as u8,
    ];
    let ct = suite.seal(keys, &hdr, &inner)?;
    let mut rec = Vec::with_capacity(5 + ct.len());
    rec.extend_from_slice(&hdr);
    rec.extend_from_slice(&ct);
    io.write_all(&rec).map_err(TlsError::Io)
}

fn decrypt_inner_record(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    hdr: &[u8; 5],
    payload: &[u8],
) -> Result<(u8, Vec<u8>), TlsError> {
    let mut inner = suite.open(keys, hdr, payload)?;
    while inner.last() == Some(&0) {
        inner.pop();
    }
    let Some(content_type) = inner.pop() else {
        return Err(TlsError::Protocol("empty inner plaintext"));
    };
    Ok((content_type, inner))
}

fn push_u16_vec(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn push_u16_vec_checked(out: &mut Vec<u8>, data: &[u8]) -> Result<(), TlsError> {
    if data.len() > u16::MAX as usize {
        return Err(TlsError::InvalidInput);
    }
    push_u16_vec(out, data);
    Ok(())
}

fn push_u24_len(out: &mut Vec<u8>, len: usize) {
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
}

fn build_client_hello(
    config: &TlsConfig,
    random: &[u8; 32],
    sess_id: &[u8; 32],
    x25519_pub: &[u8; 32],
) -> Result<Vec<u8>, TlsError> {
    let mut exts = Vec::new();

    // SNI (0x0000) - omitted for IP literals per RFC 6066
    let name = dns_labels(&config.server_name);
    if !config.server_name.is_empty() && (name.is_empty() || name.ends_with(b".")) {
        return Err(TlsError::InvalidInput);
    }
    if !name.is_empty() && parse_ipv4(name).is_none() && parse_ipv6(name).is_none()
    {
        if name.len() > 255 {
            return Err(TlsError::InvalidInput);
        }
        let mut sni_list = Vec::new();
        sni_list.push(0x00); // host_name
        push_u16_vec_checked(&mut sni_list, name)?;
        let mut sni_ext = Vec::new();
        push_u16_vec_checked(&mut sni_ext, &sni_list)?;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        push_u16_vec_checked(&mut exts, &sni_ext)?;
    }

    // supported_groups (0x000a): x25519 (0x001d)
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());

    // signature_algorithms (0x000d): TLS 1.3 handshake CertificateVerify schemes only (RFC 8446 §4.2.3)
    const SIG_ALGS: [u16; 4] = [
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
    ];
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((2 + SIG_ALGS.len() * 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((SIG_ALGS.len() * 2) as u16).to_be_bytes());
    for alg in SIG_ALGS {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // signature_algorithms_cert (0x0032): schemes accepted in X.509 certificate chains
    const SIG_ALGS_CERT: [u16; 7] = [
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0401, // rsa_pkcs1_sha256 (X.509 cert chains only)
        0x0501, // rsa_pkcs1_sha384 (X.509 cert chains only)
        0x0601, // rsa_pkcs1_sha512 (X.509 cert chains only)
    ];
    exts.extend_from_slice(&0x0032u16.to_be_bytes());
    exts.extend_from_slice(&((2 + SIG_ALGS_CERT.len() * 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((SIG_ALGS_CERT.len() * 2) as u16).to_be_bytes());
    for alg in SIG_ALGS_CERT {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // ALPN (0x0010)
    if !config.alpn.is_empty() {
        let mut proto_list = Vec::new();
        for p in &config.alpn {
            if p.is_empty() || p.len() > 255 {
                return Err(TlsError::InvalidInput);
            }
            proto_list.push(p.len() as u8);
            proto_list.extend_from_slice(p);
        }
        let mut alpn_ext = Vec::new();
        push_u16_vec_checked(&mut alpn_ext, &proto_list)?;
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        push_u16_vec_checked(&mut exts, &alpn_ext)?;
    }

    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    // psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    exts.extend_from_slice(&0x002du16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.push(1);
    exts.push(1);

    // key_share (0x0033): x25519 (kept last)
    let mut ks_entry = Vec::new();
    ks_entry.extend_from_slice(&0x001du16.to_be_bytes());
    push_u16_vec_checked(&mut ks_entry, x25519_pub)?;
    let mut ks_ext = Vec::new();
    push_u16_vec_checked(&mut ks_ext, &ks_entry)?;
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    push_u16_vec_checked(&mut exts, &ks_ext)?;

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(sess_id);
    // cipher_suites: 0x1301, 0x1302, 0x1303
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&0x1302u16.to_be_bytes());
    body.extend_from_slice(&0x1303u16.to_be_bytes());
    // legacy_compression_methods: [1, 0]
    body.push(1);
    body.push(0);
    push_u16_vec_checked(&mut body, &exts)?;

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    push_u24_len(&mut hs, body.len());
    hs.extend_from_slice(&body);
    if hs.len() > 16384 {
        return Err(TlsError::InvalidInput);
    }
    Ok(hs)
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn parse_server_hello(
    msg: &[u8],
    expected_sess_id: &[u8; 32],
) -> Result<(CipherSuite, [u8; 32]), TlsError> {
    if msg.len() < 42 || msg[0] != 0x02 {
        return Err(TlsError::Protocol("expected ServerHello"));
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize);
    if 4 + body_len != msg.len() {
        return Err(TlsError::Protocol("malformed ServerHello length"));
    }
    let body = &msg[4..];
    if body.len() < 38 {
        return Err(TlsError::Protocol("truncated ServerHello"));
    }
    if body[0..2] != [0x03, 0x03] {
        return Err(TlsError::Protocol("invalid ServerHello legacy_version"));
    }
    if body[2..34] == HRR_RANDOM {
        return Err(TlsError::Protocol("HelloRetryRequest unsupported"));
    }
    let sess_len = body[34] as usize;
    let off = 35 + sess_len;
    if off + 5 > body.len() {
        return Err(TlsError::Protocol("truncated ServerHello fields"));
    }
    if &body[35..off] != expected_sess_id {
        return Err(TlsError::Protocol("ServerHello legacy_session_id_echo mismatch"));
    }
    let cs_id = u16::from_be_bytes([body[off], body[off + 1]]);
    let suite = CipherSuite::from_u16(cs_id).ok_or(TlsError::Protocol("unsupported cipher suite"))?;
    if body[off + 2] != 0 {
        return Err(TlsError::Protocol("invalid ServerHello legacy_compression_method"));
    }
    let ext_len = u16::from_be_bytes([body[off + 3], body[off + 4]]) as usize;
    let ext_start = off + 5;
    if ext_start + ext_len != body.len() {
        return Err(TlsError::Protocol("malformed ServerHello extensions"));
    }

    let mut exts = &body[ext_start..];
    let mut got_tls13 = false;
    let mut server_pub: Option<[u8; 32]> = None;
    let mut seen_exts: Vec<u16> = Vec::new();
    while !exts.is_empty() {
        if exts.len() < 4 {
            return Err(TlsError::Protocol("truncated ServerHello extension"));
        }
        let etype = u16::from_be_bytes([exts[0], exts[1]]);
        let elen = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if 4 + elen > exts.len() {
            return Err(TlsError::Protocol("truncated ServerHello extension body"));
        }
        if seen_exts.contains(&etype) {
            return Err(TlsError::Protocol("duplicate ServerHello extension"));
        }
        seen_exts.push(etype);
        let edata = &exts[4..4 + elen];
        exts = &exts[4 + elen..];
        match etype {
            0x002b => {
                if edata != [0x03, 0x04] {
                    return Err(TlsError::Protocol("server did not negotiate TLS 1.3"));
                }
                got_tls13 = true;
            }
            0x0033 => {
                if edata.len() < 4 {
                    return Err(TlsError::Protocol("malformed server key_share"));
                }
                let group = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if group != 0x001d || klen != 32 || edata.len() != 4 + 32 {
                    return Err(TlsError::Protocol("server key_share not x25519"));
                }
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&edata[4..36]);
                server_pub = Some(pk);
            }
            _ => return Err(TlsError::Protocol("unexpected ServerHello extension")),
        }
    }
    if !got_tls13 {
        return Err(TlsError::Protocol("server did not negotiate TLS 1.3"));
    }
    let pub_key = server_pub.ok_or(TlsError::Protocol("missing server key_share"))?;
    Ok((suite, pub_key))
}

fn parse_encrypted_extensions_alpn(
    body: &[u8],
    offered_alpn: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, TlsError> {
    if body.len() < 2 {
        return Err(TlsError::Protocol("truncated EncryptedExtensions"));
    }
    let ext_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if 2 + ext_len != body.len() {
        return Err(TlsError::Protocol("malformed EncryptedExtensions"));
    }
    let mut exts = &body[2..];
    let mut alpn = None;
    let mut seen_exts: Vec<u16> = Vec::new();
    while !exts.is_empty() {
        if exts.len() < 4 {
            return Err(TlsError::Protocol("truncated EncryptedExtensions item"));
        }
        let etype = u16::from_be_bytes([exts[0], exts[1]]);
        let elen = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if 4 + elen > exts.len() {
            return Err(TlsError::Protocol("truncated EncryptedExtensions body"));
        }
        if seen_exts.contains(&etype) {
            return Err(TlsError::Protocol("duplicate EncryptedExtensions item"));
        }
        seen_exts.push(etype);
        let edata = &exts[4..4 + elen];
        exts = &exts[4 + elen..];
        if etype == 0x0010 {
            if offered_alpn.is_empty() {
                return Err(TlsError::Protocol("unsolicited ALPN extension"));
            }
            if edata.len() < 3 {
                return Err(TlsError::Protocol("malformed ALPN extension"));
            }
            let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
            if 2 + list_len != edata.len() || list_len < 2 {
                return Err(TlsError::Protocol("malformed ALPN list"));
            }
            let plen = edata[2] as usize;
            if plen == 0 || 1 + plen != list_len {
                return Err(TlsError::Protocol("malformed ALPN protocol"));
            }
            let selected = &edata[3..3 + plen];
            if !offered_alpn.iter().any(|p| p.as_slice() == selected) {
                return Err(TlsError::Protocol("unoffered ALPN protocol selected"));
            }
            alpn = Some(selected.to_vec());
        }
    }
    Ok(alpn)
}

fn parse_certificate_msg(body: &[u8]) -> Result<Vec<X509Cert>, TlsError> {
    if body.len() < 4 {
        return Err(TlsError::Protocol("truncated Certificate message"));
    }
    let ctx_len = body[0] as usize;
    let off = 1 + ctx_len;
    if off + 3 > body.len() {
        return Err(TlsError::Protocol("truncated Certificate list"));
    }
    let list_len =
        ((body[off] as usize) << 16) | ((body[off + 1] as usize) << 8) | (body[off + 2] as usize);
    if off + 3 + list_len != body.len() {
        return Err(TlsError::Protocol("malformed Certificate list length"));
    }
    let mut cur = &body[off + 3..];
    let mut certs = Vec::new();
    while !cur.is_empty() {
        if certs.len() >= 16 {
            return Err(TlsError::Certificate("too many certificates in chain"));
        }
        if cur.len() < 3 {
            return Err(TlsError::Protocol("truncated Certificate entry"));
        }
        let cert_len = ((cur[0] as usize) << 16) | ((cur[1] as usize) << 8) | (cur[2] as usize);
        if 3 + cert_len + 2 > cur.len() {
            return Err(TlsError::Protocol("truncated Certificate DER"));
        }
        let der = &cur[3..3 + cert_len];
        let ext_off = 3 + cert_len;
        let ext_len = u16::from_be_bytes([cur[ext_off], cur[ext_off + 1]]) as usize;
        if ext_off + 2 + ext_len > cur.len() {
            return Err(TlsError::Protocol("truncated Certificate extensions"));
        }
        certs.push(parse_x509_cert(der)?);
        cur = &cur[ext_off + 2 + ext_len..];
    }
    Ok(certs)
}

fn sig_alg_from_tls13_scheme(scheme: u16) -> Option<SigAlg> {
    // RFC 8446 §4.2.3: RSASSA-PKCS1-v1_5 schemes (0x0401/0x0501/0x0601) are
    // forbidden in TLS 1.3 CertificateVerify handshake signatures.
    match scheme {
        0x0403 => Some(SigAlg::EcdsaP256(HashAlg::Sha256)),
        0x0804 => Some(SigAlg::RsaPss(HashAlg::Sha256, 32)),
        0x0805 => Some(SigAlg::RsaPss(HashAlg::Sha384, 48)),
        0x0806 => Some(SigAlg::RsaPss(HashAlg::Sha512, 64)),
        _ => None,
    }
}

const MAX_TLS_HS_BUF: usize = 256 * 1024;
const MAX_TLS_HS_RECORDS: usize = 64;
const MAX_TLS_EMPTY_RECORDS: usize = 64;
const MAX_TLS_KEY_UPDATES: usize = 64;

pub struct Tls13ClientStream<S: TlsIo> {
    io: S,
    suite: CipherSuite,
    client_app_secret: Vec<u8>,
    server_app_secret: Vec<u8>,
    client_app_keys: TrafficKeys,
    server_app_keys: TrafficKeys,
    alpn: Option<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    post_hs_buf: Vec<u8>,
    key_updates_seen: usize,
    eof: bool,
}

impl<S: TlsIo> Tls13ClientStream<S> {
    /// Perform an RFC 8446 TLS 1.3 handshake over `io`.
    ///
    /// `random_material` must provide at least 64 independent bytes:
    /// bytes `0..32` supply `ClientHello.random`, and bytes `32..64` supply
    /// the ephemeral X25519 scalar.
    pub fn connect(mut io: S, config: &TlsConfig, random_material: &[u8]) -> Result<Self, TlsError> {
        if random_material.len() < 64 {
            return Err(TlsError::InvalidInput);
        }
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&random_material[..32]);

        let mut ecdhe_priv = [0u8; 32];
        ecdhe_priv.copy_from_slice(&random_material[32..64]);
        if client_random == ecdhe_priv
            || client_random.iter().all(|&b| b == 0)
            || ecdhe_priv.iter().all(|&b| b == 0)
        {
            return Err(TlsError::InvalidInput);
        }
        let ecdhe_pub = x25519_base(ecdhe_priv);

        let mut sess_seed = Vec::with_capacity(36);
        sess_seed.extend_from_slice(b"sess");
        sess_seed.extend_from_slice(&client_random);
        let sess_id = sha256(&sess_seed);

        let ch_msg = build_client_hello(config, &client_random, &sess_id, &ecdhe_pub)?;
        let mut transcript = Vec::with_capacity(2048);
        transcript.extend_from_slice(&ch_msg);

        let mut ch_rec = Vec::with_capacity(5 + ch_msg.len());
        ch_rec.push(0x16);
        ch_rec.extend_from_slice(&[0x03, 0x01]);
        ch_rec.extend_from_slice(&(ch_msg.len() as u16).to_be_bytes());
        ch_rec.extend_from_slice(&ch_msg);
        io.write_all(&ch_rec).map_err(TlsError::Io)?;

        // Read ServerHello (bounded handshake records; at most one middlebox CCS [1])
        let mut hs_plain_buf = Vec::new();
        let mut ccs_seen = false;
        let mut hs_recs_seen = 0usize;
        let sh_msg = loop {
            if hs_plain_buf.len() >= 4 {
                let mlen = ((hs_plain_buf[1] as usize) << 16)
                    | ((hs_plain_buf[2] as usize) << 8)
                    | (hs_plain_buf[3] as usize);
                if mlen > MAX_TLS_HS_BUF {
                    return Err(TlsError::Protocol("ServerHello exceeds maximum size"));
                }
                if hs_plain_buf.len() >= 4 + mlen {
                    let msg = hs_plain_buf[..4 + mlen].to_vec();
                    hs_plain_buf.drain(..4 + mlen);
                    break msg;
                }
            }
            if hs_recs_seen >= MAX_TLS_HS_RECORDS {
                return Err(TlsError::Protocol("too many handshake records before ServerHello"));
            }
            hs_recs_seen += 1;
            let (rtype, _hdr, payload) = read_tls_record(&mut io)?;
            match rtype {
                0x14 => {
                    if ccs_seen || payload != [1] {
                        return Err(TlsError::Protocol("unexpected ChangeCipherSpec"));
                    }
                    ccs_seen = true;
                }
                0x15 => {
                    if payload.len() == 2 {
                        return Err(TlsError::Alert(payload[0], payload[1]));
                    }
                    return Err(TlsError::Protocol("malformed alert"));
                }
                0x16 => {
                    if payload.is_empty() {
                        return Err(TlsError::Protocol("zero-length handshake record"));
                    }
                    if hs_plain_buf.len().saturating_add(payload.len()) > MAX_TLS_HS_BUF {
                        return Err(TlsError::Protocol("handshake buffer limit exceeded"));
                    }
                    hs_plain_buf.extend_from_slice(&payload);
                }
                _ => return Err(TlsError::Protocol("unexpected record before ServerHello")),
            }
        };
        if !hs_plain_buf.is_empty() {
            return Err(TlsError::Protocol("trailing plaintext handshake bytes after ServerHello"));
        }

        let (suite, server_pub) = parse_server_hello(&sh_msg, &sess_id)?;
        transcript.extend_from_slice(&sh_msg);

        let shared_secret = x25519(ecdhe_priv, server_pub);
        if shared_secret.iter().all(|&b| b == 0) {
            return Err(TlsError::Crypto("X25519 shared secret is all zeros"));
        }

        let hlen = suite.hash_len();
        let zeros = vec![0u8; hlen];
        let early_secret = suite.hkdf_extract(&zeros, &zeros);
        let derived1 = suite.derive_secret(&early_secret, b"derived", b"");
        let hs_secret = suite.hkdf_extract(&derived1, &shared_secret);
        let c_hs_secret = suite.derive_secret(&hs_secret, b"c hs traffic", &transcript);
        let s_hs_secret = suite.derive_secret(&hs_secret, b"s hs traffic", &transcript);

        let mut c_hs_keys = suite.derive_traffic_keys(&c_hs_secret);
        let mut s_hs_keys = suite.derive_traffic_keys(&s_hs_secret);

        let mut hs_enc_buf = Vec::new();
        let mut next_hs_msg = |io: &mut S,
                               s_hs_keys: &mut TrafficKeys,
                               buf: &mut Vec<u8>|
         -> Result<Vec<u8>, TlsError> {
            loop {
                if buf.len() >= 4 {
                    let mlen = ((buf[1] as usize) << 16)
                        | ((buf[2] as usize) << 8)
                        | (buf[3] as usize);
                    if mlen > MAX_TLS_HS_BUF {
                        return Err(TlsError::Protocol("handshake message exceeds maximum size"));
                    }
                    if buf.len() >= 4 + mlen {
                        let msg = buf[..4 + mlen].to_vec();
                        buf.drain(..4 + mlen);
                        return Ok(msg);
                    }
                }
                if hs_recs_seen >= MAX_TLS_HS_RECORDS {
                    return Err(TlsError::Protocol("too many handshake records"));
                }
                hs_recs_seen += 1;
                let (rtype, hdr, payload) = read_tls_record(io)?;
                match rtype {
                    0x14 => {
                        if ccs_seen || payload != [1] {
                            return Err(TlsError::Protocol("unexpected ChangeCipherSpec"));
                        }
                        ccs_seen = true;
                    }
                    0x17 => {
                        let (inner_type, inner_data) =
                            decrypt_inner_record(suite, s_hs_keys, &hdr, &payload)?;
                        match inner_type {
                            0x16 => {
                                if inner_data.is_empty() {
                                    return Err(TlsError::Protocol("zero-length encrypted handshake record"));
                                }
                                if buf.len().saturating_add(inner_data.len()) > MAX_TLS_HS_BUF {
                                    return Err(TlsError::Protocol("handshake buffer limit exceeded"));
                                }
                                buf.extend_from_slice(&inner_data);
                            }
                            0x15 => {
                                if inner_data.len() == 2 {
                                    return Err(TlsError::Alert(inner_data[0], inner_data[1]));
                                }
                                return Err(TlsError::Protocol("malformed encrypted alert"));
                            }
                            _ => return Err(TlsError::Protocol("unexpected handshake record type")),
                        }
                    }
                    _ => return Err(TlsError::Protocol("unexpected plaintext record during encrypted handshake")),
                }
            }
        };

        // 1. EncryptedExtensions (0x08)
        let ee_msg = next_hs_msg(&mut io, &mut s_hs_keys, &mut hs_enc_buf)?;
        if ee_msg[0] != 0x08 {
            return Err(TlsError::Protocol("expected EncryptedExtensions"));
        }
        let alpn = parse_encrypted_extensions_alpn(&ee_msg[4..], &config.alpn)?;
        transcript.extend_from_slice(&ee_msg);

        // 2. Optional CertificateRequest (0x0d), then Certificate (0x0b)
        let mut cert_req_ctx: Option<Vec<u8>> = None;
        let mut msg = next_hs_msg(&mut io, &mut s_hs_keys, &mut hs_enc_buf)?;
        if msg[0] == 0x0d {
            if msg.len() < 5 {
                return Err(TlsError::Protocol("truncated CertificateRequest"));
            }
            let ctx_len = msg[4] as usize;
            if 5 + ctx_len > msg.len() {
                return Err(TlsError::Protocol("malformed CertificateRequest context"));
            }
            cert_req_ctx = Some(msg[5..5 + ctx_len].to_vec());
            transcript.extend_from_slice(&msg);
            msg = next_hs_msg(&mut io, &mut s_hs_keys, &mut hs_enc_buf)?;
        }
        if msg[0] != 0x0b {
            return Err(TlsError::Protocol("expected Certificate"));
        }
        let chain = parse_certificate_msg(&msg[4..])?;
        if chain.is_empty() {
            return Err(TlsError::Certificate("server sent empty certificate chain"));
        }
        transcript.extend_from_slice(&msg);

        {
            let roots = parse_ca_pem(&config.ca_pem);
            verify_cert_chain(&chain, &roots, &config.server_name, config.now_unix_sec)?;
        }

        // 3. CertificateVerify (0x0f)
        let cv_msg = next_hs_msg(&mut io, &mut s_hs_keys, &mut hs_enc_buf)?;
        if cv_msg[0] != 0x0f || cv_msg.len() < 8 {
            return Err(TlsError::Protocol("expected CertificateVerify"));
        }
        let cv_scheme = u16::from_be_bytes([cv_msg[4], cv_msg[5]]);
        let cv_sig_len = u16::from_be_bytes([cv_msg[6], cv_msg[7]]) as usize;
        if 8 + cv_sig_len != cv_msg.len() {
            return Err(TlsError::Protocol("malformed CertificateVerify length"));
        }
        let cv_sig = &cv_msg[8..];
        let cv_alg = sig_alg_from_tls13_scheme(cv_scheme)
            .ok_or(TlsError::Certificate("unsupported CertificateVerify scheme"))?;
        let th_cv = suite.hash(&transcript);
        let mut cv_signed = Vec::with_capacity(64 + 34 + th_cv.len());
        cv_signed.resize(64, 0x20);
        cv_signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        cv_signed.extend_from_slice(&th_cv);
        verify_signature_with_pubkey(&chain[0].pub_key, cv_alg, &cv_signed, cv_sig)?;
        transcript.extend_from_slice(&cv_msg);

        // 4. Server Finished (0x14)
        let sf_msg = next_hs_msg(&mut io, &mut s_hs_keys, &mut hs_enc_buf)?;
        if sf_msg[0] != 0x14 || sf_msg.len() != 4 + hlen {
            return Err(TlsError::Protocol("expected Server Finished"));
        }
        if !hs_enc_buf.is_empty() {
            return Err(TlsError::Protocol("trailing handshake bytes after Server Finished"));
        }
        let s_fin_key = hkdf_expand_label(suite.is_sha384(), &s_hs_secret, b"finished", b"", hlen);
        let expected_sf = suite.hmac(&s_fin_key, &suite.hash(&transcript));
        if !ct_eq(&expected_sf, &sf_msg[4..]) {
            return Err(TlsError::Crypto("Server Finished MAC mismatch"));
        }
        transcript.extend_from_slice(&sf_msg);

        // Master secret & application traffic keys
        let derived2 = suite.derive_secret(&hs_secret, b"derived", b"");
        let master_secret = suite.hkdf_extract(&derived2, &zeros);
        let client_app_secret = suite.derive_secret(&master_secret, b"c ap traffic", &transcript);
        let server_app_secret = suite.derive_secret(&master_secret, b"s ap traffic", &transcript);
        let client_app_keys = suite.derive_traffic_keys(&client_app_secret);
        let server_app_keys = suite.derive_traffic_keys(&server_app_secret);

        if let Some(ctx) = cert_req_ctx {
            let mut empty_cert = Vec::with_capacity(8 + ctx.len());
            empty_cert.push(0x0b);
            push_u24_len(&mut empty_cert, 1 + ctx.len() + 3);
            empty_cert.push(ctx.len() as u8);
            empty_cert.extend_from_slice(&ctx);
            empty_cert.extend_from_slice(&[0x00, 0x00, 0x00]);
            transcript.extend_from_slice(&empty_cert);
            write_encrypted_record(&mut io, suite, &mut c_hs_keys, 0x16, &empty_cert)?;
        }

        // Client Finished (0x14)
        let c_fin_key = hkdf_expand_label(suite.is_sha384(), &c_hs_secret, b"finished", b"", hlen);
        let c_verify = suite.hmac(&c_fin_key, &suite.hash(&transcript));
        let mut cf_msg = Vec::with_capacity(4 + hlen);
        cf_msg.push(0x14);
        push_u24_len(&mut cf_msg, hlen);
        cf_msg.extend_from_slice(&c_verify);
        write_encrypted_record(&mut io, suite, &mut c_hs_keys, 0x16, &cf_msg)?;

        Ok(Self {
            io,
            suite,
            client_app_secret,
            server_app_secret,
            client_app_keys,
            server_app_keys,
            alpn,
            read_buf: Vec::new(),
            read_pos: 0,
            post_hs_buf: Vec::new(),
            key_updates_seen: 0,
            eof: false,
        })
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        for chunk in data.chunks(16384) {
            write_encrypted_record(
                &mut self.io,
                self.suite,
                &mut self.client_app_keys,
                0x17,
                chunk,
            )?;
        }
        Ok(())
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.read_pos < self.read_buf.len() {
            let avail = self.read_buf.len() - self.read_pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Ok(n);
        }
        if self.eof {
            return Ok(0);
        }

        let mut non_app_records = 0usize;
        loop {
            // RFC 8446 §6.1: TCP EOF without an authenticated encrypted close_notify
            // MUST NOT be treated as a clean EOF (truncation attack).
            let (rtype, hdr, payload) = read_tls_record(&mut self.io)?;
            // RFC 8446 §5: Post-handshake records MUST be TLSCiphertext (0x17).
            if rtype != 0x17 {
                return Err(TlsError::Protocol("unexpected plaintext record after handshake"));
            }
            let (inner_type, inner_data) =
                decrypt_inner_record(self.suite, &mut self.server_app_keys, &hdr, &payload)?;
            match inner_type {
                0x17 => {
                    if inner_data.is_empty() {
                        non_app_records += 1;
                        if non_app_records > MAX_TLS_EMPTY_RECORDS {
                            return Err(TlsError::Protocol("too many empty application records"));
                        }
                        continue;
                    }
                    let n = inner_data.len().min(buf.len());
                    buf[..n].copy_from_slice(&inner_data[..n]);
                    if n < inner_data.len() {
                        self.read_buf.extend_from_slice(&inner_data[n..]);
                        self.read_pos = 0;
                    }
                    return Ok(n);
                }
                0x15 => {
                    if inner_data.len() == 2 {
                        if inner_data[0] == 1 && inner_data[1] == 0 {
                            self.eof = true;
                            return Ok(0);
                        }
                        return Err(TlsError::Alert(inner_data[0], inner_data[1]));
                    }
                    return Err(TlsError::Protocol("malformed encrypted alert"));
                }
                0x16 => {
                    non_app_records += 1;
                    if non_app_records > MAX_TLS_EMPTY_RECORDS {
                        return Err(TlsError::Protocol("too many post-handshake records"));
                    }
                    self.handle_post_handshake(&inner_data)?;
                }
                _ => return Err(TlsError::Protocol("unexpected inner content type")),
            }
        }
    }

    fn handle_post_handshake(&mut self, data: &[u8]) -> Result<(), TlsError> {
        if data.is_empty() {
            return Err(TlsError::Protocol("zero-length post-handshake record"));
        }
        if self.post_hs_buf.len().saturating_add(data.len()) > 65536 {
            return Err(TlsError::Protocol("post-handshake buffer exceeded"));
        }
        self.post_hs_buf.extend_from_slice(data);
        let hlen = self.suite.hash_len();
        loop {
            if self.post_hs_buf.len() < 4 {
                break;
            }
            let htype = self.post_hs_buf[0];
            let mlen = ((self.post_hs_buf[1] as usize) << 16)
                | ((self.post_hs_buf[2] as usize) << 8)
                | (self.post_hs_buf[3] as usize);
            if mlen > 65536 {
                return Err(TlsError::Protocol("oversized post-handshake message"));
            }
            if 4 + mlen > self.post_hs_buf.len() {
                break;
            }
            let body = self.post_hs_buf[4..4 + mlen].to_vec();
            self.post_hs_buf.drain(..4 + mlen);
            match htype {
                0x18 => {
                    self.key_updates_seen += 1;
                    if self.key_updates_seen > MAX_TLS_KEY_UPDATES {
                        return Err(TlsError::Protocol("too many KeyUpdate messages"));
                    }
                    if body.len() != 1 {
                        return Err(TlsError::Protocol("malformed KeyUpdate"));
                    }
                    let req_update = body[0];
                    if req_update > 1 {
                        return Err(TlsError::Protocol("invalid KeyUpdate value"));
                    }
                    self.server_app_secret = hkdf_expand_label(
                        self.suite.is_sha384(),
                        &self.server_app_secret,
                        b"traffic upd",
                        b"",
                        hlen,
                    );
                    self.server_app_keys = self.suite.derive_traffic_keys(&self.server_app_secret);
                    if req_update == 1 {
                        let ku = [0x18, 0x00, 0x00, 0x01, 0x00];
                        write_encrypted_record(
                            &mut self.io,
                            self.suite,
                            &mut self.client_app_keys,
                            0x16,
                            &ku,
                        )?;
                        self.client_app_secret = hkdf_expand_label(
                            self.suite.is_sha384(),
                            &self.client_app_secret,
                            b"traffic upd",
                            b"",
                            hlen,
                        );
                        self.client_app_keys =
                            self.suite.derive_traffic_keys(&self.client_app_secret);
                    }
                }
                0x04 => {
                    // NewSessionTicket (0x04) is accepted and ignored.
                }
                _ => return Err(TlsError::Protocol("unexpected post-handshake message type")),
            }
        }
        Ok(())
    }

    pub fn close_notify(&mut self) -> Result<(), TlsError> {
        write_encrypted_record(
            &mut self.io,
            self.suite,
            &mut self.client_app_keys,
            0x15,
            &[1, 0],
        )
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    pub fn cipher_suite_name(&self) -> &'static [u8] {
        self.suite.name()
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_primitive_core::base_encoding::decode_hex;

    #[test]
    fn rfc7748_x25519_vectors() {
        // RFC 7748 Section 5.2
        let scalar: [u8; 32] = decode_hex(
            b"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let u_coord: [u8; 32] = decode_hex(
            b"e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected: [u8; 32] = decode_hex(
            b"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(x25519(scalar, u_coord), expected);

        // RFC 7748 Section 6.1 Alice & Bob
        let alice_priv: [u8; 32] = decode_hex(
            b"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let alice_pub_expected: [u8; 32] = decode_hex(
            b"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let bob_priv: [u8; 32] = decode_hex(
            b"5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let bob_pub_expected: [u8; 32] = decode_hex(
            b"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let shared_expected: [u8; 32] = decode_hex(
            b"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        )
        .unwrap()
        .try_into()
        .unwrap();

        let alice_pub = x25519_base(alice_priv);
        let bob_pub = x25519_base(bob_priv);
        assert_eq!(alice_pub, alice_pub_expected);
        assert_eq!(bob_pub, bob_pub_expected);
        assert_eq!(x25519(alice_priv, bob_pub), shared_expected);
        assert_eq!(x25519(bob_priv, alice_pub), shared_expected);
    }

    #[test]
    fn rfc5869_hkdf_sha256_vector() {
        // RFC 5869 Appendix A.1
        let ikm = decode_hex(b"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = decode_hex(b"000102030405060708090a0b0c").unwrap();
        let info = decode_hex(b"f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk = hkdf_extract_sha256(&salt, &ikm);
        assert_eq!(
            prk.as_slice(),
            decode_hex(b"077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
                .unwrap()
                .as_slice()
        );
        let okm = hkdf_expand_sha256(&prk, &info, 42);
        assert_eq!(
            okm,
            decode_hex(
                b"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
            .unwrap()
        );
    }

    #[test]
    fn rfc8439_chacha20_poly1305_vector() {
        // RFC 8439 Section 2.8.2
        let key: [u8; 32] = decode_hex(
            b"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = decode_hex(b"070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = decode_hex(b"50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = decode_hex(
            b"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
              3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
              92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
              3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag: [u8; 16] = decode_hex(b"1ae10b594f09e26a7e902ecbd0600691")
            .unwrap()
            .try_into()
            .unwrap();

        let (ct, tag) = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);
        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(opened, pt);

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(chacha20_poly1305_open(&key, &nonce, &aad, &ct, &bad_tag).is_err());
    }

    #[test]
    fn nist_aes128_gcm_vector() {
        // NIST SP 800-38D / GCM Test Case 4 (AES-128, 96-bit IV, AAD + PT)
        let key = decode_hex(b"feffe9928665731c6d6a8f9467308308").unwrap();
        let nonce: [u8; 12] = decode_hex(b"cafebabefacedbaddecaf888")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = decode_hex(b"feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let pt = decode_hex(
            b"d9313225f88406e5a55909c5aff5269a\
              86a7a9531534f7da2e4c303d8a318a72\
              1c3c0c95956809532fcf0e2449a6b525\
              b16aedf5aa0de657ba637b39",
        )
        .unwrap();
        let expected_ct = decode_hex(
            b"42831ec2217774244b7221b784d0d49c\
              e3aa212f2c02a4e035c17e2329aca12e\
              21d514b25466931c7d8f6a5aac84aa05\
              1ba30b396a0aac973d58e091",
        )
        .unwrap();
        let expected_tag: [u8; 16] = decode_hex(b"5bc94fbc3221a5db94fae95ae7121a47")
            .unwrap()
            .try_into()
            .unwrap();

        let (ct, tag) = aes_gcm_seal(&key, &nonce, &aad, &pt);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);
        assert_eq!(aes_gcm_open(&key, &nonce, &aad, &ct, &tag).unwrap(), pt);
    }

    #[test]
    fn x509_der_pem_and_san_wildcard_matching() {
        // Minimal synthetic X.509 DER certificate with SANs (*.example.com, IP 192.0.2.1) and P-256 key
        fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if val.len() < 128 {
                out.push(val.len() as u8);
            } else {
                let mut tmp = val.len();
                let mut lb = Vec::new();
                while tmp > 0 {
                    lb.push((tmp & 0xff) as u8);
                    tmp >>= 8;
                }
                lb.reverse();
                out.push(0x80 | (lb.len() as u8));
                out.extend_from_slice(&lb);
            }
            out.extend_from_slice(val);
            out
        }

        let alg_ecdsa = der_tlv(0x30, &der_tlv(0x06, OID_ECDSA_SHA256));
        let cn_attr = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_CN), der_tlv(0x0c, b"fallback.example.com")].concat(),
        );
        let name = der_tlv(0x30, &der_tlv(0x31, &cn_attr));
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"240101000000Z"),
                der_tlv(0x17, b"300101000000Z"),
            ]
            .concat(),
        );
        let spki_alg = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_EC_PUBLIC_KEY), der_tlv(0x06, OID_PRIME256V1)].concat(),
        );
        let mut pub_bytes = vec![0x00, 0x04];
        pub_bytes.extend_from_slice(&P256_GX);
        pub_bytes.extend_from_slice(&P256_GY);
        let spki = der_tlv(0x30, &[spki_alg, der_tlv(0x03, &pub_bytes)].concat());

        let san_seq = der_tlv(
            0x30,
            &[
                der_tlv(0x82, b"*.example.com"),
                der_tlv(0x87, &[192, 0, 2, 1]),
            ]
            .concat(),
        );
        let san_ext = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_EXT_SAN), der_tlv(0x04, &san_seq)].concat(),
        );
        let bc_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_EXT_BASIC_CONSTRAINTS),
                der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x01, &[0xff]))),
            ]
            .concat(),
        );
        let exts = der_tlv(0xa3, &der_tlv(0x30, &[bc_ext, san_ext].concat()));

        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[1]),
                alg_ecdsa.clone(),
                name.clone(),
                validity,
                name,
                spki,
                exts,
            ]
            .concat(),
        );
        let cert_der = der_tlv(
            0x30,
            &[tbs, alg_ecdsa, der_tlv(0x03, &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])].concat(),
        );

        let b64 = crate::encode_raw(&cert_der);
        let mut pem = Vec::new();
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        pem.extend_from_slice(&b64);
        pem.extend_from_slice(b"\n-----END CERTIFICATE-----\n");

        let parsed = parse_ca_pem(&pem);
        assert_eq!(parsed.len(), 1);
        let cert = &parsed[0];
        assert_eq!(cert.is_ca, Some(true));
        assert!(cert_matches_server_name(cert, b"api.example.com"));
        assert!(cert_matches_server_name(cert, b"API.EXAMPLE.COM"));
        assert!(!cert_matches_server_name(cert, b"a.b.example.com"));
        assert!(!cert_matches_server_name(cert, b"example.com"));
        assert!(cert_matches_server_name(cert, b"192.0.2.1"));
        assert!(!cert_matches_server_name(cert, b"192.0.2.2"));
    }

    fn p256_sign_d1(alg: HashAlg, msg: &[u8]) -> Vec<u8> {
        let n = BigUint::from_be_bytes(&P256_N);
        let r = BigUint::from_be_bytes(&P256_GX).rem(&n);
        let digest = alg.hash(msg);
        let z = BigUint::from_be_bytes(&digest[..digest.len().min(32)]);
        // k = 1, d = 1 => s = (z + r) mod n
        let s = z.add_mod(&r, &n);
        let r_bytes = r.to_be_bytes_padded(32).unwrap();
        let s_bytes = s.to_be_bytes_padded(32).unwrap();
        let mut body = Vec::new();
        let push_int = |out: &mut Vec<u8>, b: &[u8]| {
            out.push(0x02);
            if (b[0] & 0x80) != 0 {
                out.push(33);
                out.push(0x00);
            } else {
                out.push(32);
            }
            out.extend_from_slice(b);
        };
        push_int(&mut body, &r_bytes);
        push_int(&mut body, &s_bytes);
        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);
        der
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else {
            let mut tmp = val.len();
            let mut lb = Vec::new();
            while tmp > 0 {
                lb.push((tmp & 0xff) as u8);
                tmp >>= 8;
            }
            lb.reverse();
            out.push(0x80 | (lb.len() as u8));
            out.extend_from_slice(&lb);
        }
        out.extend_from_slice(val);
        out
    }

    #[test]
    fn tls13_handshake_and_record_roundtrip_mock_io() {
        // Test full TLS 1.3 ClientHandshake + ServerHandshake simulation over an in-memory pipe
        // using TLS_CHACHA20_POLY1305_SHA256 (0x1303) and P-256 leaf cert / CA!

        let alg_ecdsa = der_tlv(0x30, &der_tlv(0x06, OID_ECDSA_SHA256));
        let cn_attr = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_CN), der_tlv(0x0c, b"test.local")].concat(),
        );
        let name = der_tlv(0x30, &der_tlv(0x31, &cn_attr));
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"250101000000Z"),
                der_tlv(0x17, b"280101000000Z"),
            ]
            .concat(),
        );
        let spki_alg = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_EC_PUBLIC_KEY), der_tlv(0x06, OID_PRIME256V1)].concat(),
        );
        let mut pub_bytes = vec![0x00, 0x04];
        pub_bytes.extend_from_slice(&P256_GX);
        pub_bytes.extend_from_slice(&P256_GY);
        let spki = der_tlv(0x30, &[spki_alg, der_tlv(0x03, &pub_bytes)].concat());
        let san_seq = der_tlv(0x30, &der_tlv(0x82, b"test.local"));
        let san_ext = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_EXT_SAN), der_tlv(0x04, &san_seq)].concat(),
        );
        let bc_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_EXT_BASIC_CONSTRAINTS),
                der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x01, &[0xff]))),
            ]
            .concat(),
        );
        let exts = der_tlv(0xa3, &der_tlv(0x30, &[bc_ext, san_ext].concat()));
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[1]),
                alg_ecdsa.clone(),
                name.clone(),
                validity,
                name,
                spki,
                exts,
            ]
            .concat(),
        );
        let cert_sig = p256_sign_d1(HashAlg::Sha256, &tbs);
        let mut cert_sig_bs = vec![0x00];
        cert_sig_bs.extend_from_slice(&cert_sig);
        let cert_der = der_tlv(
            0x30,
            &[tbs, alg_ecdsa, der_tlv(0x03, &cert_sig_bs)].concat(),
        );

        let mut ca_pem = Vec::new();
        ca_pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        ca_pem.extend_from_slice(&crate::encode_raw(&cert_der));
        ca_pem.extend_from_slice(b"\n-----END CERTIFICATE-----\n");

        // Mock bidirectional TLS transport that drives the server side lazily on first read!
        struct MockTlsServerIo {
            cert_der: Vec<u8>,
            from_client: Vec<u8>,
            to_client: Vec<u8>,
            to_client_pos: usize,
            stage: u8,
            suite: CipherSuite,
            c_hs_keys: Option<TrafficKeys>,
            s_hs_keys: Option<TrafficKeys>,
            c_app_keys: Option<TrafficKeys>,
            s_app_keys: Option<TrafficKeys>,
            c_hs_secret: Vec<u8>,
            transcript: Vec<u8>,
        }

        impl TlsIo for MockTlsServerIo {
            fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
                self.from_client.extend_from_slice(buf);
                Ok(())
            }

            fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
                if self.stage == 0 {
                    // Process ClientHello from self.from_client
                    assert!(self.from_client.len() > 5);
                    let ch = self.from_client[5..].to_vec();
                    self.from_client.clear();
                    self.transcript.extend_from_slice(&ch);

                    // Parse client x25519 pub (last 32 bytes of ClientHello!)
                    let mut c_pub = [0u8; 32];
                    c_pub.copy_from_slice(&ch[ch.len() - 32..]);

                    let s_priv = [0x42u8; 32];
                    let s_pub = x25519_base(s_priv);
                    let shared = x25519(s_priv, c_pub);

                    // Build ServerHello (0x1303 ChaCha20-Poly1305)
                    let mut sh_body = Vec::new();
                    sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
                    sh_body.extend_from_slice(&[0x11u8; 32]);
                    sh_body.push(32);
                    sh_body.extend_from_slice(&ch[39..71]); // echo session_id
                    sh_body.extend_from_slice(&0x1303u16.to_be_bytes());
                    sh_body.push(0); // compression
                    let mut exts = Vec::new();
                    // supported_versions
                    exts.extend_from_slice(&0x002bu16.to_be_bytes());
                    exts.extend_from_slice(&2u16.to_be_bytes());
                    exts.extend_from_slice(&0x0304u16.to_be_bytes());
                    // key_share
                    exts.extend_from_slice(&0x0033u16.to_be_bytes());
                    exts.extend_from_slice(&36u16.to_be_bytes());
                    exts.extend_from_slice(&0x001du16.to_be_bytes());
                    exts.extend_from_slice(&32u16.to_be_bytes());
                    exts.extend_from_slice(&s_pub);
                    push_u16_vec(&mut sh_body, &exts);

                    let mut sh_msg = vec![0x02];
                    push_u24_len(&mut sh_msg, sh_body.len());
                    sh_msg.extend_from_slice(&sh_body);
                    self.transcript.extend_from_slice(&sh_msg);

                    self.to_client.push(0x16);
                    self.to_client.extend_from_slice(&[0x03, 0x03]);
                    self.to_client.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                    self.to_client.extend_from_slice(&sh_msg);

                    let zeros = vec![0u8; 32];
                    let early = self.suite.hkdf_extract(&zeros, &zeros);
                    let d1 = self.suite.derive_secret(&early, b"derived", b"");
                    let hs_sec = self.suite.hkdf_extract(&d1, &shared);
                    let c_hs = self.suite.derive_secret(&hs_sec, b"c hs traffic", &self.transcript);
                    let s_hs = self.suite.derive_secret(&hs_sec, b"s hs traffic", &self.transcript);
                    self.c_hs_secret = c_hs.clone();
                    let mut c_hs_k = self.suite.derive_traffic_keys(&c_hs);
                    let mut s_hs_k = self.suite.derive_traffic_keys(&s_hs);

                    // EncryptedExtensions with ALPN "http/1.1"
                    let mut ee_msg = vec![0x08, 0x00, 0x00, 0x11];
                    ee_msg.extend_from_slice(&15u16.to_be_bytes());
                    ee_msg.extend_from_slice(&0x0010u16.to_be_bytes());
                    ee_msg.extend_from_slice(&11u16.to_be_bytes());
                    ee_msg.extend_from_slice(&9u16.to_be_bytes());
                    ee_msg.push(8);
                    ee_msg.extend_from_slice(b"http/1.1");
                    self.transcript.extend_from_slice(&ee_msg);

                    // Certificate
                    let mut cert_list = Vec::new();
                    push_u24_len(&mut cert_list, self.cert_der.len());
                    cert_list.extend_from_slice(&self.cert_der);
                    cert_list.extend_from_slice(&0u16.to_be_bytes());
                    let mut cert_body = vec![0u8]; // context len 0
                    push_u24_len(&mut cert_body, cert_list.len());
                    cert_body.extend_from_slice(&cert_list);
                    let mut cert_msg = vec![0x0b];
                    push_u24_len(&mut cert_msg, cert_body.len());
                    cert_msg.extend_from_slice(&cert_body);
                    self.transcript.extend_from_slice(&cert_msg);

                    // CertificateVerify
                    let th = self.suite.hash(&self.transcript);
                    let mut cv_in = vec![0x20u8; 64];
                    cv_in.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                    cv_in.extend_from_slice(&th);
                    let cv_sig = p256_sign_d1(HashAlg::Sha256, &cv_in);
                    let mut cv_body = Vec::new();
                    cv_body.extend_from_slice(&0x0403u16.to_be_bytes());
                    push_u16_vec(&mut cv_body, &cv_sig);
                    let mut cv_msg = vec![0x0f];
                    push_u24_len(&mut cv_msg, cv_body.len());
                    cv_msg.extend_from_slice(&cv_body);
                    self.transcript.extend_from_slice(&cv_msg);

                    // Server Finished
                    let s_fin_k = hkdf_expand_label(false, &s_hs, b"finished", b"", 32);
                    let s_ver = self.suite.hmac(&s_fin_k, &self.suite.hash(&self.transcript));
                    let mut sf_msg = vec![0x14];
                    push_u24_len(&mut sf_msg, 32);
                    sf_msg.extend_from_slice(&s_ver);
                    self.transcript.extend_from_slice(&sf_msg);

                    let mut coalesced = Vec::new();
                    coalesced.extend_from_slice(&ee_msg);
                    coalesced.extend_from_slice(&cert_msg);
                    coalesced.extend_from_slice(&cv_msg);
                    coalesced.extend_from_slice(&sf_msg);

                    let mut inner = coalesced;
                    inner.push(0x16);
                    let out_len = inner.len() + 16;
                    let hdr = [0x17, 0x03, 0x03, (out_len >> 8) as u8, out_len as u8];
                    let ct = self.suite.seal(&mut s_hs_k, &hdr, &inner).unwrap();
                    self.to_client.extend_from_slice(&hdr);
                    self.to_client.extend_from_slice(&ct);

                    let d2 = self.suite.derive_secret(&hs_sec, b"derived", b"");
                    let master = self.suite.hkdf_extract(&d2, &zeros);
                    let c_ap = self.suite.derive_secret(&master, b"c ap traffic", &self.transcript);
                    let s_ap = self.suite.derive_secret(&master, b"s ap traffic", &self.transcript);
                    self.c_app_keys = Some(self.suite.derive_traffic_keys(&c_ap));
                    self.s_app_keys = Some(self.suite.derive_traffic_keys(&s_ap));
                    let _ = &mut c_hs_k;
                    self.c_hs_keys = Some(c_hs_k);
                    self.s_hs_keys = Some(s_hs_k);
                    self.stage = 1;
                } else if self.to_client_pos >= self.to_client.len() && !self.from_client.is_empty() {
                    // Stage 1: verify Client Finished, decrypt client app data, echo back + close_notify!
                    let mut pos = 0usize;
                    let mut hdr = [0u8; 5];
                    hdr.copy_from_slice(&self.from_client[pos..pos + 5]);
                    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let payload = &self.from_client[pos + 5..pos + 5 + rlen];
                    let (ityp, cf) = decrypt_inner_record(
                        self.suite,
                        self.c_hs_keys.as_mut().unwrap(),
                        &hdr,
                        payload,
                    )
                    .unwrap();
                    assert_eq!(ityp, 0x16);
                    let c_fin_k = hkdf_expand_label(false, &self.c_hs_secret, b"finished", b"", 32);
                    let expected_cf = self.suite.hmac(&c_fin_k, &self.suite.hash(&self.transcript));
                    assert_eq!(&cf[4..], expected_cf.as_slice());
                    pos += 5 + rlen;

                    while pos < self.from_client.len() {
                        hdr.copy_from_slice(&self.from_client[pos..pos + 5]);
                        let alen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        let apay = &self.from_client[pos + 5..pos + 5 + alen];
                        pos += 5 + alen;
                        let (atyp, adata) = decrypt_inner_record(
                            self.suite,
                            self.c_app_keys.as_mut().unwrap(),
                            &hdr,
                            apay,
                        )
                        .unwrap();
                        if atyp == 0x17 {
                            // Echo back uppercase
                            let mut resp: Vec<u8> = adata.iter().map(|b| b.to_ascii_uppercase()).collect();
                            resp.push(0x17);
                            let olen = resp.len() + 16;
                            let rhdr = [0x17, 0x03, 0x03, (olen >> 8) as u8, olen as u8];
                            let rct = self
                                .suite
                                .seal(self.s_app_keys.as_mut().unwrap(), &rhdr, &resp)
                                .unwrap();
                            self.to_client.extend_from_slice(&rhdr);
                            self.to_client.extend_from_slice(&rct);
                        } else if atyp == 0x15 {
                            // close_notify alert
                            let mut close_inner = vec![1u8, 0, 0x15];
                            let olen = close_inner.len() + 16;
                            let rhdr = [0x17, 0x03, 0x03, (olen >> 8) as u8, olen as u8];
                            let rct = self
                                .suite
                                .seal(self.s_app_keys.as_mut().unwrap(), &rhdr, &close_inner)
                                .unwrap();
                            self.to_client.extend_from_slice(&rhdr);
                            self.to_client.extend_from_slice(&rct);
                            let _ = &mut close_inner;
                        }
                    }
                    self.from_client.clear();
                }

                let avail = self.to_client.len() - self.to_client_pos;
                if avail == 0 {
                    return Ok(0);
                }
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&self.to_client[self.to_client_pos..self.to_client_pos + n]);
                self.to_client_pos += n;
                Ok(n)
            }
        }

        let mock = MockTlsServerIo {
            cert_der: cert_der.clone(),
            from_client: Vec::new(),
            to_client: Vec::new(),
            to_client_pos: 0,
            stage: 0,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            c_hs_keys: None,
            s_hs_keys: None,
            c_app_keys: None,
            s_app_keys: None,
            c_hs_secret: Vec::new(),
            transcript: Vec::new(),
        };

        let cfg = TlsConfig {
            server_name: b"test.local".to_vec(),
            ca_pem,
            alpn: vec![b"http/1.1".to_vec()],
            now_unix_sec: 1_760_000_000, // 2025-10-xx (inside 2025..2028)
        };
        let mut rand = [0u8; 64];
        for (i, slot) in rand.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(11).wrapping_add(17);
        }
        let mut stream = Tls13ClientStream::connect(mock, &cfg, &rand).unwrap();
        assert_eq!(stream.negotiated_alpn(), Some(b"http/1.1".as_slice()));
        assert_eq!(stream.cipher_suite_name(), b"TLS_CHACHA20_POLY1305_SHA256");

        stream.write_all(b"ping tls13").unwrap();
        stream.close_notify().unwrap();

        let mut out = [0u8; 64];
        let n = stream.read(&mut out).unwrap();
        assert_eq!(&out[..n], b"PING TLS13");
        assert_eq!(stream.read(&mut out).unwrap(), 0);

        // End-to-end HTTP/1.1 over TLS 1.3 (verified X.509 SAN + chunked framing + unauthenticated EOF rejection)
        struct TlsHttpTestAdapter<I: TlsIo>(Tls13ClientStream<I>);
        impl<I: TlsIo> crate::http_client::HttpTransport for TlsHttpTestAdapter<I> {
            fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::http_client::HttpError> {
                self.0.read(buf).map_err(crate::http_client::HttpError::Tls)
            }
            fn write_all(&mut self, data: &[u8]) -> Result<(), crate::http_client::HttpError> {
                self.0.write_all(data).map_err(crate::http_client::HttpError::Tls)
            }
        }

        // Reuse MockTlsServerIo with a fixed HTTP response + optional close_notify!
        struct MockHttpsServerIo {
            inner: MockTlsServerIo,
            http_resp: Vec<u8>,
            send_close_notify: bool,
        }
        impl TlsIo for MockHttpsServerIo {
            fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
                self.inner.write_all(buf)
            }
            fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
                if self.inner.stage == 1
                    && self.inner.to_client_pos >= self.inner.to_client.len()
                    && !self.inner.from_client.is_empty()
                {
                    let mut pos = 0usize;
                    let mut hdr = [0u8; 5];
                    hdr.copy_from_slice(&self.inner.from_client[pos..pos + 5]);
                    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let payload = &self.inner.from_client[pos + 5..pos + 5 + rlen];
                    let (ityp, _cf) = decrypt_inner_record(
                        self.inner.suite,
                        self.inner.c_hs_keys.as_mut().unwrap(),
                        &hdr,
                        payload,
                    )
                    .unwrap();
                    assert_eq!(ityp, 0x16);
                    pos += 5 + rlen;
                    while pos < self.inner.from_client.len() {
                        hdr.copy_from_slice(&self.inner.from_client[pos..pos + 5]);
                        let alen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        let apay = &self.inner.from_client[pos + 5..pos + 5 + alen];
                        pos += 5 + alen;
                        let (atyp, _req) = decrypt_inner_record(
                            self.inner.suite,
                            self.inner.c_app_keys.as_mut().unwrap(),
                            &hdr,
                            apay,
                        )
                        .unwrap();
                        if atyp == 0x17 {
                            let mut resp = self.http_resp.clone();
                            resp.push(0x17);
                            let olen = resp.len() + 16;
                            let rhdr = [0x17, 0x03, 0x03, (olen >> 8) as u8, olen as u8];
                            let rct = self
                                .inner
                                .suite
                                .seal(self.inner.s_app_keys.as_mut().unwrap(), &rhdr, &resp)
                                .unwrap();
                            self.inner.to_client.extend_from_slice(&rhdr);
                            self.inner.to_client.extend_from_slice(&rct);
                            if self.send_close_notify {
                                let close_inner = vec![1u8, 0, 0x15];
                                let clen = close_inner.len() + 16;
                                let chdr = [0x17, 0x03, 0x03, (clen >> 8) as u8, clen as u8];
                                let cct = self
                                    .inner
                                    .suite
                                    .seal(self.inner.s_app_keys.as_mut().unwrap(), &chdr, &close_inner)
                                    .unwrap();
                                self.inner.to_client.extend_from_slice(&chdr);
                                self.inner.to_client.extend_from_slice(&cct);
                            }
                        }
                    }
                    self.inner.from_client.clear();
                }
                self.inner.read(buf)
            }
        }

        // 1) Verified HTTPS chunked response succeeds
        let https_ok = MockHttpsServerIo {
            inner: MockTlsServerIo {
                cert_der: cert_der.clone(),
                from_client: Vec::new(),
                to_client: Vec::new(),
                to_client_pos: 0,
                stage: 0,
                suite: CipherSuite::ChaCha20Poly1305Sha256,
                c_hs_keys: None,
                s_hs_keys: None,
                c_app_keys: None,
                s_app_keys: None,
                c_hs_secret: Vec::new(),
                transcript: Vec::new(),
            },
            http_resp: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nLINUX_\r\n4\r\n6.12\r\n0\r\n\r\n".to_vec(),
            send_close_notify: true,
        };
        let mut h_stream = TlsHttpTestAdapter(Tls13ClientStream::connect(https_ok, &cfg, &rand).unwrap());
        let mut body = Vec::new();
        let mut budget = crate::limits::ResourceBudget::archive_default();
        let (head, _) = crate::http_client::execute_http11_exchange(
            &mut h_stream,
            b"GET /linux.tar.xz HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n",
            false,
            &mut budget,
            |_| Ok(crate::http_client::BodyDisposition::Deliver),
            |c| {
                body.extend_from_slice(c);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(body, b"LINUX_6.12");

        // 2) Unframed UntilEof HTTPS response WITHOUT close_notify MUST fail closed against truncation!
        let https_trunc = MockHttpsServerIo {
            inner: MockTlsServerIo {
                cert_der,
                from_client: Vec::new(),
                to_client: Vec::new(),
                to_client_pos: 0,
                stage: 0,
                suite: CipherSuite::ChaCha20Poly1305Sha256,
                c_hs_keys: None,
                s_hs_keys: None,
                c_app_keys: None,
                s_app_keys: None,
                c_hs_secret: Vec::new(),
                transcript: Vec::new(),
            },
            http_resp: b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nPARTIAL_UNAUTHENTICATED_EOF".to_vec(),
            send_close_notify: false,
        };
        let mut t_stream = TlsHttpTestAdapter(Tls13ClientStream::connect(https_trunc, &cfg, &rand).unwrap());
        let mut t_body = Vec::new();
        let res_trunc = crate::http_client::execute_http11_exchange(
            &mut t_stream,
            b"GET /eof HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n",
            false,
            &mut budget,
            |_| Ok(crate::http_client::BodyDisposition::Deliver),
            |c| {
                t_body.extend_from_slice(c);
                Ok(())
            },
        );
        assert!(matches!(
            res_trunc,
            Err(crate::http_client::HttpError::Tls(TlsError::UnexpectedEof))
        ));
    }

    fn build_signed_cert(
        subject_cn: &[u8],
        issuer_cn: &[u8],
        san_dns: &[u8],
        exts_vec: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let alg_ecdsa = der_tlv(0x30, &der_tlv(0x06, OID_ECDSA_SHA256));
        let make_name = |cn: &[u8]| {
            let attr = der_tlv(0x30, &[der_tlv(0x06, OID_CN), der_tlv(0x0c, cn)].concat());
            der_tlv(0x30, &der_tlv(0x31, &attr))
        };
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"250101000000Z"),
                der_tlv(0x17, b"280101000000Z"),
            ]
            .concat(),
        );
        let spki_alg = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_EC_PUBLIC_KEY), der_tlv(0x06, OID_PRIME256V1)].concat(),
        );
        let mut pub_bytes = vec![0x00, 0x04];
        pub_bytes.extend_from_slice(&P256_GX);
        pub_bytes.extend_from_slice(&P256_GY);
        let spki = der_tlv(0x30, &[spki_alg, der_tlv(0x03, &pub_bytes)].concat());
        let mut all_exts = Vec::new();
        if !san_dns.is_empty() {
            let san_seq = der_tlv(0x30, &der_tlv(0x82, san_dns));
            all_exts.push(der_tlv(
                0x30,
                &[der_tlv(0x06, OID_EXT_SAN), der_tlv(0x04, &san_seq)].concat(),
            ));
        }
        all_exts.extend(exts_vec);
        let exts = der_tlv(0xa3, &der_tlv(0x30, &all_exts.concat()));
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[1]),
                alg_ecdsa.clone(),
                make_name(issuer_cn),
                validity,
                make_name(subject_cn),
                spki,
                exts,
            ]
            .concat(),
        );
        let cert_sig = p256_sign_d1(HashAlg::Sha256, &tbs);
        let mut cert_sig_bs = vec![0x00];
        cert_sig_bs.extend_from_slice(&cert_sig);
        der_tlv(0x30, &[tbs, alg_ecdsa, der_tlv(0x03, &cert_sig_bs)].concat())
    }

    #[test]
    fn tls13_rejects_short_or_coupled_random_material() {
        struct DummyIo;
        impl TlsIo for DummyIo {
            fn write_all(&mut self, _buf: &[u8]) -> Result<(), i32> {
                Ok(())
            }
            fn read(&mut self, _buf: &mut [u8]) -> Result<usize, i32> {
                Ok(0)
            }
        }
        let cfg = TlsConfig {
            server_name: b"test.local".to_vec(),
            ca_pem: Vec::new(),
            alpn: Vec::new(),
            now_unix_sec: 1_760_000_000,
        };
        assert!(matches!(
            Tls13ClientStream::connect(DummyIo, &cfg, &[1u8; 32]),
            Err(TlsError::InvalidInput)
        ));
        let mut coupled = [0x22u8; 64];
        coupled[..32].copy_from_slice(&[0x55u8; 32]);
        coupled[32..64].copy_from_slice(&[0x55u8; 32]);
        assert!(matches!(
            Tls13ClientStream::connect(DummyIo, &cfg, &coupled),
            Err(TlsError::InvalidInput)
        ));
    }

    #[test]
    fn x509_rejects_unknown_critical_and_enforces_ca_constraints() {
        let now = 1_760_000_000;
        let mk_ext = |oid: &[u8], critical: bool, val: &[u8]| {
            let mut body = vec![der_tlv(0x06, oid)];
            if critical {
                body.push(der_tlv(0x01, &[0xff]));
            }
            body.push(der_tlv(0x04, val));
            der_tlv(0x30, &body.concat())
        };
        let mk_bc = |ca: bool, plen: Option<u8>| {
            let mut inner = vec![der_tlv(0x01, &[if ca { 0xff } else { 0x00 }])];
            if let Some(p) = plen {
                inner.push(der_tlv(0x02, &[p]));
            }
            mk_ext(OID_EXT_BASIC_CONSTRAINTS, true, &der_tlv(0x30, &inner.concat()))
        };
        let mk_ku = |bits: u8| mk_ext(OID_EXT_KEY_USAGE, true, &der_tlv(0x03, &[0x00, bits]));
        let mk_eku = |oid: &[u8]| {
            let seq = der_tlv(0x30, &der_tlv(0x06, oid));
            mk_ext(OID_EXT_EXT_KEY_USAGE, false, &seq)
        };

        // 1. Unknown critical extension rejected at parse
        let unknown_crit = build_signed_cert(
            b"bad.local",
            b"bad.local",
            b"bad.local",
            vec![mk_ext(&[0x55, 0x1d, 0x3b], true, &[0x05, 0x00])],
        );
        assert!(parse_x509_cert(&unknown_crit).is_err());

        // 2. CA lacking keyCertSign bit rejected
        let root_no_kcs = parse_x509_cert(&build_signed_cert(
            b"RootCA",
            b"RootCA",
            b"",
            vec![mk_bc(true, None), mk_ku(0x80)], // digitalSignature only, no keyCertSign
        ))
        .unwrap();
        let leaf_ok = parse_x509_cert(&build_signed_cert(
            b"srv.local",
            b"RootCA",
            b"srv.local",
            vec![mk_bc(false, None), mk_ku(0x80), mk_eku(OID_KP_SERVER_AUTH)],
        ))
        .unwrap();
        assert!(verify_cert_chain(&[leaf_ok.clone()], &[root_no_kcs], b"srv.local", now).is_err());

        // 3. Leaf with clientAuth-only EKU rejected
        let root_ok = parse_x509_cert(&build_signed_cert(
            b"RootCA",
            b"RootCA",
            b"",
            vec![mk_bc(true, None), mk_ku(0x04)],
        ))
        .unwrap();
        let leaf_client_eku = parse_x509_cert(&build_signed_cert(
            b"srv.local",
            b"RootCA",
            b"srv.local",
            vec![
                mk_bc(false, None),
                mk_ku(0x80),
                mk_eku(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]), // id-kp-clientAuth
            ],
        ))
        .unwrap();
        assert!(verify_cert_chain(&[leaf_client_eku], &[root_ok.clone()], b"srv.local", now).is_err());

        // 4. pathLenConstraint=0 on intermediate rejects sub-CA below it, allows direct leaf
        let root_pl0 = parse_x509_cert(&build_signed_cert(
            b"RootPL0",
            b"RootPL0",
            b"",
            vec![mk_bc(true, Some(0)), mk_ku(0x04)],
        ))
        .unwrap();
        let inter_ca = parse_x509_cert(&build_signed_cert(
            b"InterCA",
            b"RootPL0",
            b"",
            vec![mk_bc(true, None), mk_ku(0x04)],
        ))
        .unwrap();
        let leaf_under_inter = parse_x509_cert(&build_signed_cert(
            b"srv.local",
            b"InterCA",
            b"srv.local",
            vec![mk_bc(false, None), mk_ku(0x80), mk_eku(OID_KP_SERVER_AUTH)],
        ))
        .unwrap();
        assert!(
            verify_cert_chain(
                &[leaf_under_inter, inter_ca],
                &[root_pl0],
                b"srv.local",
                now
            )
            .is_err()
        );

        // 5. NameConstraints permittedSubtrees rejects outside domain, accepts inside
        let nc_val = der_tlv(
            0x30,
            &der_tlv(0xa0, &der_tlv(0x30, &der_tlv(0x82, b"allowed.example"))),
        );
        let nc_ca = parse_x509_cert(&build_signed_cert(
            b"NCCa",
            b"NCCa",
            b"",
            vec![mk_bc(true, None), mk_ku(0x04), mk_ext(OID_EXT_NAME_CONSTRAINTS, true, &nc_val)],
        ))
        .unwrap();
        let leaf_bad_nc = parse_x509_cert(&build_signed_cert(
            b"evil.org",
            b"NCCa",
            b"evil.org",
            vec![mk_bc(false, None), mk_ku(0x80), mk_eku(OID_KP_SERVER_AUTH)],
        ))
        .unwrap();
        let leaf_good_nc = parse_x509_cert(&build_signed_cert(
            b"api.allowed.example",
            b"NCCa",
            b"api.allowed.example",
            vec![mk_bc(false, None), mk_ku(0x80), mk_eku(OID_KP_SERVER_AUTH)],
        ))
        .unwrap();
        assert!(verify_cert_chain(&[leaf_bad_nc], &[nc_ca.clone()], b"evil.org", now).is_err());
        assert!(verify_cert_chain(&[leaf_good_nc], &[nc_ca], b"api.allowed.example", now).is_ok());

        // 6. Intermediate CA with non-serverAuth EKU rejected (F889)
        let inter_client_eku = parse_x509_cert(&build_signed_cert(
            b"InterClientOnly",
            b"RootCA",
            b"",
            vec![
                mk_bc(true, None),
                mk_ku(0x04),
                mk_eku(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]),
            ],
        ))
        .unwrap();
        let leaf_under_client_inter = parse_x509_cert(&build_signed_cert(
            b"srv.local",
            b"InterClientOnly",
            b"srv.local",
            vec![mk_bc(false, None), mk_ku(0x80), mk_eku(OID_KP_SERVER_AUTH)],
        ))
        .unwrap();
        assert!(verify_cert_chain(
            &[leaf_under_client_inter, inter_client_eku],
            &[root_ok.clone()],
            b"srv.local",
            now
        )
        .is_err());

        // 7. Empty dNSName excludedSubtree excludes ALL DNS names (RFC 5280 §4.2.1.10)
        assert!(dns_name_matches_constraint(b"any.example.com", b""));
        let roots = core::slice::from_ref(&root_ok);
        assert!(verify_cert_chain(core::slice::from_ref(&leaf_ok), roots, b"srv.local.", now).is_ok());
        let mut issuer = root_ok.clone();
        issuer.has_name_constraints = true;
        issuer.nc_excluded_dns.push(b"srv.local".to_vec());
        let mut leaf = leaf_ok.clone();
        leaf.sans = vec![SanEntry::Dns(b"api.srv.local.".to_vec())];
        assert!(check_ca_constraints(&issuer, 0, &leaf, b"other.local", true).is_err());
        leaf.sans = vec![SanEntry::Dns(b"other.local".to_vec())];
        assert!(check_ca_constraints(&issuer, 0, &leaf, b"other.local", true).is_ok());
        assert!(check_ca_constraints(&issuer, 0, &leaf, b"srv.local.", true).is_err());
        assert!(dns_name_matches_constraint(b"api.SRV.local.", b".srv.local"));
        assert!(!dns_name_matches_constraint(b"othersrv.local.", b"srv.local"));
        assert!(dns_pattern_matches(b"srv.local", b"SRV.local."));
        assert!(dns_pattern_matches(b"*.srv.local", b"api.srv.local."));
        assert!(!dns_pattern_matches(b"srv.local", b"srv.local.."));
        let mut cfg = TlsConfig { server_name: b"srv.local.".to_vec(), ..Default::default() };
        let hello = |cfg: &TlsConfig| build_client_hello(cfg, &[0; 32], &[1; 32], &[2; 32]).unwrap();
        let absolute = hello(&cfg);
        cfg.server_name.pop();
        assert_eq!(absolute, hello(&cfg));
        // Trailing-dot single-label wildcard rejected
        assert!(!dns_pattern_matches(b"*.com.", b"foo.com."));
        // Empty server_name fails closed
        assert!(!cert_matches_server_name(&leaf_ok, b""));

        // 8. SAN present with non-DNS entry does NOT fall back to CN
        let non_dns_san = der_tlv(0x30, &der_tlv(0x86, b"https://uri.example"));
        let leaf_uri_san = parse_x509_cert(&build_signed_cert(
            b"srv.local",
            b"RootCA",
            b"",
            vec![
                mk_bc(false, None),
                mk_ku(0x80),
                mk_ext(OID_EXT_SAN, false, &non_dns_san),
            ],
        ))
        .unwrap();
        assert!(!cert_matches_server_name(&leaf_uri_san, b"srv.local"));
    }

    #[test]
    fn tls13_rejects_plaintext_close_notify_truncation_and_pkcs1_cv() {
        // RFC 8446 §4.2.3: PKCS#1 v1.5 schemes forbidden in TLS 1.3 CertificateVerify
        assert!(sig_alg_from_tls13_scheme(0x0401).is_none());
        assert!(sig_alg_from_tls13_scheme(0x0501).is_none());
        assert!(sig_alg_from_tls13_scheme(0x0601).is_none());
        assert!(sig_alg_from_tls13_scheme(0x0403).is_some());
        assert!(sig_alg_from_tls13_scheme(0x0804).is_some());

        // Unsolicited / mismatched ALPN rejected
        let ee_alpn = {
            let mut b = Vec::new();
            b.extend_from_slice(&15u16.to_be_bytes());
            b.extend_from_slice(&0x0010u16.to_be_bytes());
            b.extend_from_slice(&11u16.to_be_bytes());
            b.extend_from_slice(&9u16.to_be_bytes());
            b.push(8);
            b.extend_from_slice(b"http/1.1");
            b
        };
        assert!(parse_encrypted_extensions_alpn(&ee_alpn, &[]).is_err());
        assert!(parse_encrypted_extensions_alpn(&ee_alpn, &[b"h2".to_vec()]).is_err());
        assert_eq!(
            parse_encrypted_extensions_alpn(&ee_alpn, &[b"http/1.1".to_vec()]).unwrap(),
            Some(b"http/1.1".to_vec())
        );

        // C48: Post-handshake plaintext close_notify (0x15), plaintext CCS (0x14),
        // and unauthenticated TCP EOF must all return Err (never Ok(0)).
        struct ReplayIo {
            data: Vec<u8>,
            pos: usize,
        }
        impl TlsIo for ReplayIo {
            fn write_all(&mut self, _buf: &[u8]) -> Result<(), i32> {
                Ok(())
            }
            fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
                let rem = self.data.len() - self.pos;
                if rem == 0 {
                    return Ok(0);
                }
                let n = rem.min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let make_stream = |wire: Vec<u8>| Tls13ClientStream {
            io: ReplayIo { data: wire, pos: 0 },
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            client_app_secret: vec![0x11; 32],
            server_app_secret: vec![0x22; 32],
            client_app_keys: TrafficKeys {
                key: vec![0x33; 32],
                iv: [0x44; 12],
                seq: 0,
            },
            server_app_keys: TrafficKeys {
                key: vec![0x55; 32],
                iv: [0x66; 12],
                seq: 0,
            },
            alpn: None,
            read_buf: Vec::new(),
            read_pos: 0,
            post_hs_buf: Vec::new(),
            key_updates_seen: 0,
            eof: false,
        };

        let mut buf = [0u8; 32];
        // 1. Injected plaintext close_notify record (0x15 0x03 0x03 0x00 0x02 0x01 0x00)
        let mut s_alert = make_stream(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]);
        assert!(matches!(s_alert.read(&mut buf), Err(TlsError::Protocol(_))));

        // 2. Post-handshake plaintext CCS (0x14 0x03 0x03 0x00 0x01 0x01)
        let mut s_ccs = make_stream(vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert!(matches!(s_ccs.read(&mut buf), Err(TlsError::Protocol(_))));

        // 3. Raw TCP FIN / EOF without encrypted close_notify
        let mut s_eof = make_stream(Vec::new());
        assert!(matches!(s_eof.read(&mut buf), Err(TlsError::UnexpectedEof)));

        // 4. RSA modulus < 2048 bits or > 8192 bits or even/1 exponent rejected (F889/F891)
        assert!(rsa_verify_pkcs1(&[0xff; 128], &[1, 0, 1], HashAlg::Sha256, b"m", &[0; 128]).is_err());
        assert!(rsa_verify_pkcs1(&[0xff; 1025], &[1, 0, 1], HashAlg::Sha256, b"m", &[0; 1025]).is_err());
        assert!(rsa_verify_pkcs1(&[0xff; 256], &[1], HashAlg::Sha256, b"m", &[0; 256]).is_err());
        assert!(rsa_verify_pkcs1(&[0xff; 256], &[2], HashAlg::Sha256, b"m", &[0; 256]).is_err());
    }
}
