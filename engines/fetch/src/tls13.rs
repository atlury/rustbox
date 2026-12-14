// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use rustbox_primitive_core::base_encoding::Base64Decoder;
use rustbox_primitive_core::digest::{Sha256, Sha384, Sha512};
use crate::{sha256, sha384, sha512};
use crate::dns::{parse_ipv4, parse_ipv6};

// ---------------------------------------------------------------------------
// Public I/O, Config, Cached Trust Store, Error types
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsConfig {
    pub server_name: Vec<u8>,
    pub ca_pem: Vec<u8>,
    pub alpn: Vec<Vec<u8>>,
    pub now_unix_sec: i64,
}

/// Pre-parsed X.509 trust anchor bundle that can be reused across HTTPS redirect hops.
#[derive(Clone, Debug)]
pub struct TlsTrustStore {
    roots: Vec<X509Cert>,
}

impl TlsTrustStore {
    pub fn from_pem(pem: &[u8]) -> Self {
        Self {
            roots: parse_ca_pem(pem),
        }
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

#[inline]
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
// RFC 7748 X25519 — Constant-time 5x51-bit radix-2^51 arithmetic
// ---------------------------------------------------------------------------

pub(crate) type Fe = [u64; 5];
const MASK51: u64 = (1u64 << 51) - 1;

#[inline]
pub(crate) const fn fe_zero() -> Fe {
    [0; 5]
}

#[inline]
pub(crate) const fn fe_one() -> Fe {
    [1, 0, 0, 0, 0]
}

#[inline]
pub(crate) fn fe_cswap(p: &mut Fe, q: &mut Fe, swap: u64) {
    let mask = swap.wrapping_neg();
    for i in 0..5 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

#[inline]
pub(crate) fn fe_add(a: &Fe, b: &Fe) -> Fe {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

#[inline]
pub(crate) fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // Add 4*p (`4 * (2^255 - 19)`) and carry once so chained `fe_sub`/`fe_add` never underflow.
    const P4_0: u64 = 0x001f_ffff_ffff_ffb4;
    const P4_I: u64 = 0x001f_ffff_ffff_fffc;
    let mut t = [
        (a[0] + P4_0) - b[0],
        (a[1] + P4_I) - b[1],
        (a[2] + P4_I) - b[2],
        (a[3] + P4_I) - b[3],
        (a[4] + P4_I) - b[4],
    ];
    for i in 0..4 {
        t[i + 1] += t[i] >> 51;
        t[i] &= MASK51;
    }
    let c = t[4] >> 51;
    t[4] &= MASK51;
    t[0] += c * 19;
    t
}

#[inline]
pub(crate) fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let (a0, a1, a2, a3, a4) = (
        a[0] as u128,
        a[1] as u128,
        a[2] as u128,
        a[3] as u128,
        a[4] as u128,
    );
    let (b0, b1, b2, b3, b4) = (
        b[0] as u128,
        b[1] as u128,
        b[2] as u128,
        b[3] as u128,
        b[4] as u128,
    );
    let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);

    let r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mut o0 = (r0 as u64) & MASK51;
    r1 += r0 >> 51;
    let mut o1 = (r1 as u64) & MASK51;
    r2 += r1 >> 51;
    let mut o2 = (r2 as u64) & MASK51;
    r3 += r2 >> 51;
    let o3 = (r3 as u64) & MASK51;
    r4 += r3 >> 51;
    let o4 = (r4 as u64) & MASK51;

    let tot0 = u128::from(o0) + (r4 >> 51) * 19;
    o0 = (tot0 as u64) & MASK51;
    let tot1 = u128::from(o1) + (tot0 >> 51);
    o1 = (tot1 as u64) & MASK51;
    o2 += (tot1 >> 51) as u64;
    [o0, o1, o2, o3, o4]
}

#[inline]
pub(crate) fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

#[inline]
fn fe_mul_a24(a: &Fe) -> Fe {
    const A24: u128 = 121_665;
    let r0 = (a[0] as u128) * A24;
    let mut r1 = (a[1] as u128) * A24 + (r0 >> 51);
    let mut r2 = (a[2] as u128) * A24 + (r1 >> 51);
    let mut r3 = (a[3] as u128) * A24 + (r2 >> 51);
    let r4 = (a[4] as u128) * A24 + (r3 >> 51);
    let mut o0 = ((r0 as u64) & MASK51) + ((r4 >> 51) as u64) * 19;
    let o1 = ((r1 as u64) & MASK51) + (o0 >> 51);
    o0 &= MASK51;
    r1 &= MASK51 as u128;
    let _ = r1;
    r2 &= MASK51 as u128;
    r3 &= MASK51 as u128;
    [o0, o1, r2 as u64, r3 as u64, (r4 as u64) & MASK51]
}

pub(crate) fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

pub(crate) fn fe_unpack(n: &[u8; 32]) -> Fe {
    let w0 = u64::from_le_bytes([n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]]);
    let w1 = u64::from_le_bytes([n[8], n[9], n[10], n[11], n[12], n[13], n[14], n[15]]);
    let w2 = u64::from_le_bytes([n[16], n[17], n[18], n[19], n[20], n[21], n[22], n[23]]);
    let w3 = u64::from_le_bytes([n[24], n[25], n[26], n[27], n[28], n[29], n[30], n[31]])
        & 0x7fff_ffff_ffff_ffff;
    [
        w0 & MASK51,
        ((w0 >> 51) | (w1 << 13)) & MASK51,
        ((w1 >> 38) | (w2 << 26)) & MASK51,
        ((w2 >> 25) | (w3 << 39)) & MASK51,
        (w3 >> 12) & MASK51,
    ]
}

pub(crate) fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    for _ in 0..2 {
        let c0 = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c0;
        let c1 = t[1] >> 51;
        t[1] &= MASK51;
        t[2] += c1;
        let c2 = t[2] >> 51;
        t[2] &= MASK51;
        t[3] += c2;
        let c3 = t[3] >> 51;
        t[3] &= MASK51;
        t[4] += c3;
        let c4 = t[4] >> 51;
        t[4] &= MASK51;
        t[0] += c4 * 19;
    }
    // Constant-time canonical reduction modulo 2^255 - 19 (`q == 1` iff `t >= p`).
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;

    t[0] += 19 * q;
    let c0 = t[0] >> 51;
    t[0] &= MASK51;
    t[1] += c0;
    let c1 = t[1] >> 51;
    t[1] &= MASK51;
    t[2] += c1;
    let c2 = t[2] >> 51;
    t[2] &= MASK51;
    t[3] += c2;
    let c3 = t[3] >> 51;
    t[3] &= MASK51;
    t[4] = (t[4] + c3) & MASK51;

    let w0 = t[0] | (t[1] << 51);
    let w1 = (t[1] >> 13) | (t[2] << 38);
    let w2 = (t[2] >> 26) | (t[3] << 25);
    let w3 = (t[3] >> 39) | (t[4] << 12);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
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

    let mut swap = 0u64;
    for t in (0..255).rev() {
        let kt = ((z[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= kt;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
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
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul_a24(&e)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);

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
// RFC 2104 Zero-Allocation Streaming HMAC & RFC 5869 / RFC 8446 HKDF
// ---------------------------------------------------------------------------

fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
        k_pad[..32].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update_mut(&ipad);
    for p in parts {
        inner.update_mut(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update_mut(&opad);
    outer.update_mut(&inner_digest);
    outer.finalize()
}

fn hmac_sha384_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let mut k_pad = [0u8; 128];
    if key.len() > 128 {
        let hk = sha384(key);
        k_pad[..48].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 128];
    let mut opad = [0u8; 128];
    for i in 0..128 {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }
    let mut inner = Sha384::new();
    inner.update_mut(&ipad);
    for p in parts {
        inner.update_mut(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha384::new();
    outer.update_mut(&opad);
    outer.update_mut(&inner_digest);
    outer.finalize()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, &[data])
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    hmac_sha384_slices(key, &[data])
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
    let mut okm = Vec::with_capacity(len);
    let mut prev = [0u8; 32];
    let mut prev_len = 0usize;
    let mut counter = 1u8;
    while okm.len() < len {
        let ctr = [counter];
        let t = hmac_sha256_slices(prk, &[&prev[..prev_len], info, &ctr]);
        let take = (len - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        prev = t;
        prev_len = 32;
        counter = counter.wrapping_add(1);
    }
    okm
}

pub fn hkdf_expand_sha384(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut okm = Vec::with_capacity(len);
    let mut prev = [0u8; 48];
    let mut prev_len = 0usize;
    let mut counter = 1u8;
    while okm.len() < len {
        let ctr = [counter];
        let t = hmac_sha384_slices(prk, &[&prev[..prev_len], info, &ctr]);
        let take = (len - okm.len()).min(48);
        okm.extend_from_slice(&t[..take]);
        prev = t;
        prev_len = 48;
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
    let mut info = [0u8; 512];
    let total = 2 + 1 + 6 + label.len() + 1 + context.len();
    if total <= info.len() {
        let len_be = (len as u16).to_be_bytes();
        info[0] = len_be[0];
        info[1] = len_be[1];
        info[2] = (6 + label.len()) as u8;
        info[3..9].copy_from_slice(b"tls13 ");
        let mut off = 9;
        info[off..off + label.len()].copy_from_slice(label);
        off += label.len();
        info[off] = context.len() as u8;
        off += 1;
        info[off..off + context.len()].copy_from_slice(context);
        off += context.len();
        return if is_sha384 {
            hkdf_expand_sha384(secret, &info[..off], len)
        } else {
            hkdf_expand_sha256(secret, &info[..off], len)
        };
    }
    let mut dyn_info = Vec::with_capacity(total);
    dyn_info.extend_from_slice(&(len as u16).to_be_bytes());
    dyn_info.push((6 + label.len()) as u8);
    dyn_info.extend_from_slice(b"tls13 ");
    dyn_info.extend_from_slice(label);
    dyn_info.push(context.len() as u8);
    dyn_info.extend_from_slice(context);
    if is_sha384 {
        hkdf_expand_sha384(secret, &dyn_info, len)
    } else {
        hkdf_expand_sha256(secret, &dyn_info, len)
    }
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20-Poly1305 AEAD (Streaming Poly1305 — 0 mac_in Vec alloc)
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

#[inline]
fn xor_keystream_block(dst: &mut [u8], ks: &[u8; 64]) {
    let words = dst.len() / 8;
    for w in 0..words {
        let off = w * 8;
        let mut d = [0u8; 8];
        let mut k = [0u8; 8];
        d.copy_from_slice(&dst[off..off + 8]);
        k.copy_from_slice(&ks[off..off + 8]);
        let x = u64::from_ne_bytes(d) ^ u64::from_ne_bytes(k);
        dst[off..off + 8].copy_from_slice(&x.to_ne_bytes());
    }
    for i in words * 8..dst.len() {
        dst[i] ^= ks[i];
    }
}

fn chacha20_xor_in_place(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = counter;
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block(key, ctr, nonce);
        xor_keystream_block(chunk, &ks);
        ctr = ctr.wrapping_add(1);
    }
}

struct Poly1305State {
    r: [u128; 5],
    s: [u128; 4],
    h: [u128; 5],
    pad: [u8; 16],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305State {
    #[inline]
    fn new(key: &[u8; 32]) -> Self {
        let r0 = (u32::from_le_bytes([key[0], key[1], key[2], key[3]]) & 0x03ff_ffff) as u128;
        let r1 = ((u32::from_le_bytes([key[3], key[4], key[5], key[6]]) >> 2) & 0x03ff_ff03) as u128;
        let r2 = ((u32::from_le_bytes([key[6], key[7], key[8], key[9]]) >> 4) & 0x03ff_c0ff) as u128;
        let r3 = ((u32::from_le_bytes([key[9], key[10], key[11], key[12]]) >> 6) & 0x03f0_3fff) as u128;
        let r4 = ((u32::from_le_bytes([key[12], key[13], key[14], key[15]]) >> 8) & 0x000f_ffff) as u128;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&key[16..32]);
        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad,
            buf: [0; 16],
            buf_len: 0,
        }
    }

    #[inline]
    fn process_block(&mut self, chunk: &[u8]) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;

        let t0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]) as u128;
        let t1 = u32::from_le_bytes([blk[3], blk[4], blk[5], blk[6]]) as u128;
        let t2 = u32::from_le_bytes([blk[6], blk[7], blk[8], blk[9]]) as u128;
        let t3 = u32::from_le_bytes([blk[9], blk[10], blk[11], blk[12]]) as u128;
        let t4 = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]) as u128;
        let hibit = (blk[16] as u128) << 24;

        let mut h0 = self.h[0] + (t0 & 0x03ff_ffff);
        let mut h1 = self.h[1] + ((t1 >> 2) & 0x03ff_ffff);
        let mut h2 = self.h[2] + ((t2 >> 4) & 0x03ff_ffff);
        let mut h3 = self.h[3] + ((t3 >> 6) & 0x03ff_ffff);
        let mut h4 = self.h[4] + ((t4 >> 8) | hibit);

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s;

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

        self.h = [h0, h1, h2, h3, h4];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..16].copy_from_slice(&data[..need]);
            let full = self.buf;
            self.buf_len = 0;
            self.process_block(&full);
            data = &data[need..];
        }
        while data.len() >= 16 {
            self.process_block(&data[..16]);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn pad16(&mut self) {
        if self.buf_len > 0 {
            for b in &mut self.buf[self.buf_len..16] {
                *b = 0;
            }
            let full = self.buf;
            self.buf_len = 0;
            self.process_block(&full);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let tail_len = self.buf_len;
            let tail = self.buf;
            self.buf_len = 0;
            self.process_block(&tail[..tail_len]);
        }
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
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
        let mask = ((g4 >> 127) & 1).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let f0 = ((h0 | (h1 << 26)) as u64) & 0xffff_ffff;
        let f1 = (((h1 >> 6) | (h2 << 20)) as u64) & 0xffff_ffff;
        let f2 = (((h2 >> 12) | (h3 << 14)) as u64) & 0xffff_ffff;
        let f3 = (((h3 >> 18) | (h4 << 8)) as u64) & 0xffff_ffff;

        let key = &self.pad;
        let mut acc = f0 + (u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as u64);
        let w0 = acc as u32;
        acc = (acc >> 32) + f1 + (u32::from_le_bytes([key[4], key[5], key[6], key[7]]) as u64);
        let w1 = acc as u32;
        acc = (acc >> 32) + f2 + (u32::from_le_bytes([key[8], key[9], key[10], key[11]]) as u64);
        let w2 = acc as u32;
        acc = (acc >> 32) + f3 + (u32::from_le_bytes([key[12], key[13], key[14], key[15]]) as u64);
        let w3 = acc as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&w0.to_le_bytes());
        tag[4..8].copy_from_slice(&w1.to_le_bytes());
        tag[8..12].copy_from_slice(&w2.to_le_bytes());
        tag[12..16].copy_from_slice(&w3.to_le_bytes());
        tag
    }
}

pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut st = Poly1305State::new(key);
    st.update(msg);
    st.finalize()
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut st = Poly1305State::new(otk);
    st.update(aad);
    st.pad16();
    st.update(ct);
    st.pad16();
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    st.update(&lens);
    st.finalize()
}

fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    chacha20_xor_in_place(key, 1, nonce, data);
    poly1305_aead_tag(&otk, aad, data)
}

fn chacha20_poly1305_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), ()> {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let expected = poly1305_aead_tag(&otk, aad, data);
    if !ct_eq(&expected, tag) {
        return Err(());
    }
    chacha20_xor_in_place(key, 1, nonce, data);
    Ok(())
}

pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut ct = plaintext.to_vec();
    let tag = chacha20_poly1305_seal_in_place(key, nonce, aad, &mut ct);
    (ct, tag)
}

pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, ()> {
    let mut pt = ciphertext.to_vec();
    chacha20_poly1305_open_in_place(key, nonce, aad, &mut pt, tag)?;
    Ok(pt)
}

// ---------------------------------------------------------------------------
// Constant-Time Bitsliced AES-128/256 (`ct64`) & Constant-Time Karatsuba GHASH
// ---------------------------------------------------------------------------

#[inline]
fn swap_bits(a: &mut u64, b: &mut u64, mask: u64, shift: u32) {
    let t = ((*a >> shift) ^ *b) & mask;
    *b ^= t;
    *a ^= t << shift;
}

/// Self-inverse 8x64 bit-matrix orthogonalization:
/// maps bit `bit` (`0..8`) of byte `(k, j)` (`w[k]` byte `j`) <-> bit `8*j + k` of `w[bit]`.
#[inline]
fn ortho64(w: &mut [u64; 8]) {
    for i in (0..8).step_by(2) {
        let (lo, hi) = w.split_at_mut(i + 1);
        swap_bits(&mut lo[i], &mut hi[0], 0x5555_5555_5555_5555, 1);
    }
    for i in [0usize, 1, 4, 5] {
        let (lo, hi) = w.split_at_mut(i + 2);
        swap_bits(&mut lo[i], &mut hi[0], 0x3333_3333_3333_3333, 2);
    }
    for i in 0..4 {
        let (lo, hi) = w.split_at_mut(i + 4);
        swap_bits(&mut lo[i], &mut hi[0], 0x0f0f_0f0f_0f0f_0f0f, 4);
    }
}

#[inline]
fn pack_64bytes_bs(flat: &[u8; 64]) -> [u64; 8] {
    let mut w = [0u64; 8];
    for k in 0..8 {
        w[k] = u64::from_le_bytes([
            flat[k],
            flat[8 + k],
            flat[16 + k],
            flat[24 + k],
            flat[32 + k],
            flat[40 + k],
            flat[48 + k],
            flat[56 + k],
        ]);
    }
    ortho64(&mut w);
    w
}

#[inline]
fn unpack_64bytes_bs(mut w: [u64; 8]) -> [u8; 64] {
    ortho64(&mut w);
    let mut flat = [0u8; 64];
    for k in 0..8 {
        let bytes = w[k].to_le_bytes();
        flat[k] = bytes[0];
        flat[8 + k] = bytes[1];
        flat[16 + k] = bytes[2];
        flat[24 + k] = bytes[3];
        flat[32 + k] = bytes[4];
        flat[40 + k] = bytes[5];
        flat[48 + k] = bytes[6];
        flat[56 + k] = bytes[7];
    }
    flat
}

#[inline]
fn xtime_bs(a: [u64; 8]) -> [u64; 8] {
    [
        a[7],
        a[0] ^ a[7],
        a[1],
        a[2] ^ a[7],
        a[3] ^ a[7],
        a[4],
        a[5],
        a[6],
    ]
}

#[inline]
fn gf256_mul_bs(a: [u64; 8], b: [u64; 8]) -> [u64; 8] {
    let mut p = [0u64; 8];
    let mut cur = a;
    for i in 0..8 {
        let mask = b[i];
        for j in 0..8 {
            p[j] ^= cur[j] & mask;
        }
        if i < 7 {
            cur = xtime_bs(cur);
        }
    }
    p
}

#[inline]
fn gf256_sq_bs(a: [u64; 8]) -> [u64; 8] {
    // Linear squaring in GF(2^8) = F_2[x]/(x^8 + x^4 + x^3 + x + 1): 13 XORs, 0 ANDs.
    [
        a[0] ^ a[4] ^ a[6],
        a[4] ^ a[6] ^ a[7],
        a[1] ^ a[5],
        a[4] ^ a[5] ^ a[6] ^ a[7],
        a[2] ^ a[4] ^ a[7],
        a[5] ^ a[6],
        a[3] ^ a[5],
        a[6] ^ a[7],
    ]
}

/// Constant-time bitsliced AES SubBytes across 64 bytes simultaneously (0 lookup tables, 0 branches).
#[inline]
fn sbox_bs(x: [u64; 8]) -> [u64; 8] {
    // Multiplicative inverse in GF(2^8): x^254 via 7 squarings + 4 multiplications.
    let x2 = gf256_sq_bs(x);
    let x3 = gf256_mul_bs(x2, x);
    let x6 = gf256_sq_bs(x3);
    let x12 = gf256_sq_bs(x6);
    let x15 = gf256_mul_bs(x12, x3);
    let x30 = gf256_sq_bs(x15);
    let x60 = gf256_sq_bs(x30);
    let x63 = gf256_mul_bs(x60, x3);
    let x126 = gf256_sq_bs(x63);
    let x252 = gf256_sq_bs(x126);
    let b = gf256_mul_bs(x252, x2);

    // FIPS 197 §5.1.1 affine transformation + 0x63 (`0b0110_0011`).
    [
        b[0] ^ b[4] ^ b[5] ^ b[6] ^ b[7] ^ !0u64,
        b[1] ^ b[5] ^ b[6] ^ b[7] ^ b[0] ^ !0u64,
        b[2] ^ b[6] ^ b[7] ^ b[0] ^ b[1],
        b[3] ^ b[7] ^ b[0] ^ b[1] ^ b[2],
        b[4] ^ b[0] ^ b[1] ^ b[2] ^ b[3],
        b[5] ^ b[1] ^ b[2] ^ b[3] ^ b[4] ^ !0u64,
        b[6] ^ b[2] ^ b[3] ^ b[4] ^ b[5] ^ !0u64,
        b[7] ^ b[3] ^ b[4] ^ b[5] ^ b[6],
    ]
}

/// Constant-time single-word SubWord for AES key expansion (4 bytes in low 4 bit positions).
#[inline]
fn aes_sub_word_ct(word: [u8; 4]) -> [u8; 4] {
    let mut q = [0u64; 8];
    for idx in 0..4 {
        let b = word[idx];
        for bit in 0..8 {
            q[bit] |= (((b >> bit) & 1) as u64) << idx;
        }
    }
    let sq = sbox_bs(q);
    let mut out = [0u8; 4];
    for idx in 0..4 {
        let mut v = 0u8;
        for bit in 0..8 {
            v |= (((sq[bit] >> idx) & 1) as u8) << bit;
        }
        out[idx] = v;
    }
    out
}

#[inline]
fn shift_rows_bs(q: &mut [u64; 8]) {
    for w in q.iter_mut() {
        let x = *w;
        let r0 = x & 0x1111_1111_1111_1111;
        let r1 = ((x & 0x2220_2220_2220_2220) >> 4) | ((x & 0x0002_0002_0002_0002) << 12);
        let r2 = ((x & 0x4400_4400_4400_4400) >> 8) | ((x & 0x0044_0044_0044_0044) << 8);
        let r3 = ((x & 0x0888_0888_0888_0888) << 4) | ((x & 0x8000_8000_8000_8000) >> 12);
        *w = r0 | r1 | r2 | r3;
    }
}

#[inline]
fn mix_columns_bs(q: &mut [u64; 8]) {
    let mut ab = [0u64; 8];
    let mut t = [0u64; 8];
    for i in 0..8 {
        let w = q[i];
        let nxt = ((w & 0xeeee_eeee_eeee_eeee) >> 1) | ((w & 0x1111_1111_1111_1111) << 3);
        let d = w ^ nxt;
        ab[i] = d;
        t[i] = d ^ (((d & 0xcccc_cccc_cccc_cccc) >> 2) | ((d & 0x3333_3333_3333_3333) << 2));
    }
    let xab = xtime_bs(ab);
    for i in 0..8 {
        q[i] ^= t[i] ^ xab[i];
    }
}

#[derive(Clone)]
pub struct AesGcmPrecomputed {
    nr: usize,
    rk_bs: [[u64; 8]; 15],
    ghash_h: u128,
}

impl Drop for AesGcmPrecomputed {
    fn drop(&mut self) {
        self.rk_bs = [[0; 8]; 15];
        self.ghash_h = 0;
        core::hint::black_box(&mut self.rk_bs);
        core::hint::black_box(&mut self.ghash_h);
    }
}

impl AesGcmPrecomputed {
    pub fn new(key: &[u8]) -> Self {
        let nk = key.len() / 4; // 4 for AES-128, 8 for AES-256
        let nr = nk + 6; // 10 or 14
        let total_words = 4 * (nr + 1);
        let mut w = [[0u8; 4]; 60];
        for i in 0..nk {
            w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
        }
        const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                let rot = [temp[1], temp[2], temp[3], temp[0]];
                temp = aes_sub_word_ct(rot);
                temp[0] ^= RCON[i / nk];
            } else if nk > 6 && i % nk == 4 {
                temp = aes_sub_word_ct(temp);
            }
            let prev = w[i - nk];
            w[i] = [
                prev[0] ^ temp[0],
                prev[1] ^ temp[1],
                prev[2] ^ temp[2],
                prev[3] ^ temp[3],
            ];
        }

        let mut rk_bs = [[0u64; 8]; 15];
        for r in 0..=nr {
            let mut rk4 = [0u8; 64];
            for c in 0..4 {
                rk4[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
            let rk16: [u8; 16] = rk4[0..16].try_into().unwrap();
            rk4[16..32].copy_from_slice(&rk16);
            rk4[32..48].copy_from_slice(&rk16);
            rk4[48..64].copy_from_slice(&rk16);
            rk_bs[r] = pack_64bytes_bs(&rk4);
        }

        let mut sched = Self {
            nr,
            rk_bs,
            ghash_h: 0,
        };
        let h_blk = sched.encrypt_1block(&[0u8; 16]);
        sched.ghash_h = u128::from_be_bytes(h_blk);
        sched
    }

    #[inline]
    fn encrypt_4blocks(&self, input: &[u8; 64]) -> [u8; 64] {
        let mut q = pack_64bytes_bs(input);
        for i in 0..8 {
            q[i] ^= self.rk_bs[0][i];
        }
        for round in 1..=self.nr {
            q = sbox_bs(q);
            shift_rows_bs(&mut q);
            if round < self.nr {
                mix_columns_bs(&mut q);
            }
            let rk = &self.rk_bs[round];
            for i in 0..8 {
                q[i] ^= rk[i];
            }
        }
        unpack_64bytes_bs(q)
    }

    #[inline]
    fn encrypt_1block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut in64 = [0u8; 64];
        in64[..16].copy_from_slice(input);
        let out64 = self.encrypt_4blocks(&in64);
        let mut out = [0u8; 16];
        out.copy_from_slice(&out64[..16]);
        out
    }

    fn ctr_xor_in_place(&self, j0: &[u8; 16], data: &mut [u8]) {
        let mut ctr = 2u32;
        let mut chunks = data.chunks_exact_mut(64);
        for chunk64 in &mut chunks {
            let mut in64 = [0u8; 64];
            for b in 0..4 {
                in64[b * 16..b * 16 + 12].copy_from_slice(&j0[..12]);
                in64[b * 16 + 12..b * 16 + 16].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            let ks = self.encrypt_4blocks(&in64);
            xor_keystream_block(chunk64, &ks);
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut in64 = [0u8; 64];
            let blocks_needed = rem.len().div_ceil(16);
            for b in 0..blocks_needed {
                in64[b * 16..b * 16 + 12].copy_from_slice(&j0[..12]);
                in64[b * 16 + 12..b * 16 + 16].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            let ks = self.encrypt_4blocks(&in64);
            xor_keystream_block(rem, &ks);
        }
    }

    pub fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        let e_j0 = self.encrypt_1block(&j0);
        self.ctr_xor_in_place(&j0, data);
        let mut tag = ghash(self.ghash_h, aad, data);
        for i in 0..16 {
            tag[i] ^= e_j0[i];
        }
        tag
    }

    pub fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), ()> {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        let e_j0 = self.encrypt_1block(&j0);
        let mut expected_tag = ghash(self.ghash_h, aad, data);
        for i in 0..16 {
            expected_tag[i] ^= e_j0[i];
        }
        if !ct_eq(&expected_tag, tag) {
            return Err(());
        }
        self.ctr_xor_in_place(&j0, data);
        Ok(())
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let mut ct = plaintext.to_vec();
        let tag = self.seal_in_place(nonce, aad, &mut ct);
        (ct, tag)
    }

    fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>, ()> {
        let mut pt = ciphertext.to_vec();
        self.open_in_place(nonce, aad, &mut pt, tag)?;
        Ok(pt)
    }
}

/// Constant-time 32x32 -> 64 carryless multiplication over GF(2)[x] via BearSSL 1-in-4 hole masking.
#[inline]
fn bmul32(x: u32, y: u32) -> u64 {
    let x0 = (x & 0x1111_1111) as u64;
    let x1 = (x & 0x2222_2222) as u64;
    let x2 = (x & 0x4444_4444) as u64;
    let x3 = (x & 0x8888_8888) as u64;
    let y0 = (y & 0x1111_1111) as u64;
    let y1 = (y & 0x2222_2222) as u64;
    let y2 = (y & 0x4444_4444) as u64;
    let y3 = (y & 0x8888_8888) as u64;

    let z0 = (x0.wrapping_mul(y0)
        ^ x1.wrapping_mul(y3)
        ^ x2.wrapping_mul(y2)
        ^ x3.wrapping_mul(y1))
        & 0x1111_1111_1111_1111;
    let z1 = (x0.wrapping_mul(y1)
        ^ x1.wrapping_mul(y0)
        ^ x2.wrapping_mul(y3)
        ^ x3.wrapping_mul(y2))
        & 0x2222_2222_2222_2222;
    let z2 = (x0.wrapping_mul(y2)
        ^ x1.wrapping_mul(y1)
        ^ x2.wrapping_mul(y0)
        ^ x3.wrapping_mul(y3))
        & 0x4444_4444_4444_4444;
    let z3 = (x0.wrapping_mul(y3)
        ^ x1.wrapping_mul(y2)
        ^ x2.wrapping_mul(y1)
        ^ x3.wrapping_mul(y0))
        & 0x8888_8888_8888_8888;
    z0 | z1 | z2 | z3
}

/// Constant-time 64x64 -> 128 carryless multiplication via 3-way Karatsuba over `bmul32`.
#[inline]
fn bmul64(x: u64, y: u64) -> u128 {
    let xl = x as u32;
    let xh = (x >> 32) as u32;
    let yl = y as u32;
    let yh = (y >> 32) as u32;
    let z0 = bmul32(xl, yl) as u128;
    let z2 = bmul32(xh, yh) as u128;
    let z1 = (bmul32(xl ^ xh, yl ^ yh) as u128) ^ z0 ^ z2;
    z0 ^ (z1 << 32) ^ (z2 << 64)
}

/// Constant-time GHASH multiplication in GF(2^128) modulo `1 + a + a^2 + a^7 + a^128` (0 branches, 0 loops).
#[inline]
fn gf128_mul(x: u128, y: u128) -> u128 {
    let xr = x.reverse_bits();
    let yr = y.reverse_bits();
    let xl = xr as u64;
    let xh = (xr >> 64) as u64;
    let yl = yr as u64;
    let yh = (yr >> 64) as u64;

    let z0 = bmul64(xl, yl);
    let z2 = bmul64(xh, yh);
    let z1 = bmul64(xl ^ xh, yl ^ yh) ^ z0 ^ z2;
    let lo = z0 ^ (z1 << 64);
    let hi = z2 ^ (z1 >> 64);

    let hi_lo = hi & ((1u128 << 121) - 1);
    let hi_top = hi >> 121;
    let t = hi_top ^ (hi_top << 1) ^ (hi_top << 2) ^ (hi_top << 7);
    let ov = t >> 7;
    let r = lo
        ^ hi_lo
        ^ (hi_lo << 1)
        ^ (hi_lo << 2)
        ^ (hi_lo << 7)
        ^ ((t & 0x7f) << 121)
        ^ ov
        ^ (ov << 1)
        ^ (ov << 2)
        ^ (ov << 7);
    r.reverse_bits()
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    let feed_blocks = |y: &mut u128, data: &[u8]| {
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            let blk: [u8; 16] = chunk.try_into().unwrap();
            *y = gf128_mul(*y ^ u128::from_be_bytes(blk), h);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut blk = [0u8; 16];
            blk[..rem.len()].copy_from_slice(rem);
            *y = gf128_mul(*y ^ u128::from_be_bytes(blk), h);
        }
    };
    feed_blocks(&mut y, aad);
    feed_blocks(&mut y, ct);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(lens), h);
    y.to_be_bytes()
}

pub fn aes_gcm_seal(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    AesGcmPrecomputed::new(key).seal(nonce, aad, plaintext)
}

pub fn aes_gcm_open(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, ()> {
    AesGcmPrecomputed::new(key).open(nonce, aad, ciphertext, tag)
}

// ---------------------------------------------------------------------------
// Zero-Heap Fixed-Limb Stack Montgomery Engine for RSA (2048..8192) & ECDSA (P-256 / P-384)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FixedUint<const N: usize> {
    limbs: [u64; N],
}

impl<const N: usize> FixedUint<N> {
    #[inline]
    const fn zero() -> Self {
        Self { limbs: [0; N] }
    }

    #[inline]
    const fn from_u64(v: u64) -> Self {
        let mut limbs = [0; N];
        limbs[0] = v;
        Self { limbs }
    }

    fn is_zero(&self, active: usize) -> bool {
        for i in 0..active {
            if self.limbs[i] != 0 {
                return false;
            }
        }
        true
    }

    fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        let mut nz = 0usize;
        while nz < bytes.len() && bytes[nz] == 0 {
            nz += 1;
        }
        let s = &bytes[nz..];
        if s.len() > N * 8 {
            return None;
        }
        let mut limbs = [0u64; N];
        let mut end = s.len();
        let mut idx = 0usize;
        while end > 0 {
            let start = end.saturating_sub(8);
            let mut w = 0u64;
            for &b in &s[start..end] {
                w = (w << 8) | (b as u64);
            }
            limbs[idx] = w;
            idx += 1;
            end = start;
        }
        Some(Self { limbs })
    }

    fn to_be_bytes(&self, out: &mut [u8]) -> bool {
        let active_bytes = self.bit_len().div_ceil(8);
        if active_bytes > out.len() {
            return false;
        }
        out.fill(0);
        let mut pos = out.len();
        let mut limb_idx = 0usize;
        while pos > 0 && limb_idx < N {
            let bytes = self.limbs[limb_idx].to_be_bytes();
            let take = pos.min(8);
            out[pos - take..pos].copy_from_slice(&bytes[8 - take..]);
            pos -= take;
            limb_idx += 1;
        }
        true
    }

    fn active_limbs(&self) -> usize {
        let mut i = N;
        while i > 0 && self.limbs[i - 1] == 0 {
            i -= 1;
        }
        i
    }

    fn bit_len(&self) -> usize {
        let al = self.active_limbs();
        if al == 0 {
            0
        } else {
            (al - 1) * 64 + (64 - self.limbs[al - 1].leading_zeros() as usize)
        }
    }

    #[inline]
    fn bit(&self, idx: usize) -> u64 {
        let w = idx / 64;
        if w >= N {
            0
        } else {
            (self.limbs[w] >> (idx % 64)) & 1
        }
    }

    #[inline]
    fn cmp_active(&self, other: &Self, active: usize) -> Ordering {
        for i in (0..active).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        Ordering::Equal
    }

    #[inline]
    fn sub_in_place(&mut self, other: &Self, active: usize) {
        let mut borrow = 0u128;
        for i in 0..active {
            let a = self.limbs[i] as u128;
            let b = (other.limbs[i] as u128) + borrow;
            if a >= b {
                self.limbs[i] = (a - b) as u64;
                borrow = 0;
            } else {
                self.limbs[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
    }
}

#[derive(Clone, Copy)]
struct MontCtx<const N: usize> {
    m: FixedUint<N>,
    r2: FixedUint<N>,
    one: FixedUint<N>,
    m0_inv: u64,
    active: usize,
}

impl<const N: usize> MontCtx<N> {
    fn new(m: FixedUint<N>, active: usize) -> Self {
        debug_assert!(active > 0 && active <= N && (m.limbs[0] & 1) == 1);
        let m0 = m.limbs[0];
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        }
        let m0_inv = inv.wrapping_neg();

        // Compute `one = 2^(64 * active) mod m` in <= 64 doublings from `2^(bit_len - 1)`,
        // then compute `r2 = 2^(128 * active) mod m` in O(log(64 * active)) Montgomery squarings.
        let bits = m.bit_len();
        debug_assert!(bits >= 2 && bits <= 64 * active);
        let top_bit = bits - 1;
        let mut one = FixedUint::zero();
        one.limbs[top_bit / 64] = 1u64 << (top_bit % 64);
        let rem_shifts = 64 * active - top_bit;
        for _ in 0..rem_shifts {
            one = Self::add_mod_raw(&one, &one, &m, active);
        }
        let mut ctx = Self {
            m,
            r2: FixedUint::zero(),
            one,
            m0_inv,
            active,
        };
        let exp = (64 * active) as u32;
        let mut r2 = ctx.add(&one, &one); // 2^1 * R mod m
        let msb = 31 - exp.leading_zeros();
        for bit in (0..msb).rev() {
            r2 = ctx.mul(&r2, &r2);
            if ((exp >> bit) & 1) == 1 {
                r2 = ctx.add(&r2, &r2);
            }
        }
        ctx.r2 = r2;
        ctx
    }

    #[inline]
    fn add_mod_raw(
        a: &FixedUint<N>,
        b: &FixedUint<N>,
        m: &FixedUint<N>,
        active: usize,
    ) -> FixedUint<N> {
        let mut out = FixedUint::zero();
        let mut carry = 0u128;
        for i in 0..active {
            let s = (a.limbs[i] as u128) + (b.limbs[i] as u128) + carry;
            out.limbs[i] = s as u64;
            carry = s >> 64;
        }
        if carry != 0 || out.cmp_active(m, active) != Ordering::Less {
            out.sub_in_place(m, active);
        }
        out
    }

    #[inline]
    fn add(&self, a: &FixedUint<N>, b: &FixedUint<N>) -> FixedUint<N> {
        Self::add_mod_raw(a, b, &self.m, self.active)
    }

    #[inline]
    fn sub(&self, a: &FixedUint<N>, b: &FixedUint<N>) -> FixedUint<N> {
        if a.cmp_active(b, self.active) != Ordering::Less {
            let mut out = *a;
            out.sub_in_place(b, self.active);
            out
        } else {
            let mut out = FixedUint::zero();
            let mut carry = 0u128;
            for i in 0..self.active {
                let s = (a.limbs[i] as u128) + (self.m.limbs[i] as u128) + carry;
                out.limbs[i] = s as u64;
                carry = s >> 64;
            }
            out.sub_in_place(b, self.active);
            out
        }
    }

    /// CIOS (Coarsely Integrated Operand Scanning) stack Montgomery multiplication.
    #[inline]
    fn mul(&self, a: &FixedUint<N>, b: &FixedUint<N>) -> FixedUint<N> {
        let l = self.active;
        let mut t = FixedUint::<N>::zero();
        let mut t_n = 0u64;
        let mut t_n1: u64;
        for i in 0..l {
            let mut c = 0u128;
            let ai = a.limbs[i] as u128;
            for j in 0..l {
                let s = (t.limbs[j] as u128) + ai * (b.limbs[j] as u128) + c;
                t.limbs[j] = s as u64;
                c = s >> 64;
            }
            let s = (t_n as u128) + c;
            t_n = s as u64;
            t_n1 = (s >> 64) as u64;

            let q = t.limbs[0].wrapping_mul(self.m0_inv) as u128;
            let s0 = (t.limbs[0] as u128) + q * (self.m.limbs[0] as u128);
            c = s0 >> 64;
            for j in 1..l {
                let s = (t.limbs[j] as u128) + q * (self.m.limbs[j] as u128) + c;
                t.limbs[j - 1] = s as u64;
                c = s >> 64;
            }
            let s = (t_n as u128) + c;
            t.limbs[l - 1] = s as u64;
            t_n = t_n1 + ((s >> 64) as u64);
        }
        if t_n != 0 || t.cmp_active(&self.m, l) != Ordering::Less {
            t.sub_in_place(&self.m, l);
        }
        t
    }

    #[inline]
    fn to_mont(&self, x: &FixedUint<N>) -> FixedUint<N> {
        self.mul(x, &self.r2)
    }

    #[inline]
    fn from_mont(&self, x: &FixedUint<N>) -> FixedUint<N> {
        self.mul(x, &FixedUint::from_u64(1))
    }

    fn pow_mont(&self, base_mont: &FixedUint<N>, exp: &FixedUint<N>) -> FixedUint<N> {
        let mut res = self.one;
        let bits = exp.bit_len();
        for i in (0..bits).rev() {
            res = self.mul(&res, &res);
            if exp.bit(i) == 1 {
                res = self.mul(&res, base_mont);
            }
        }
        res
    }

    fn pow_u64(&self, base: &FixedUint<N>, exp: u64) -> FixedUint<N> {
        let mut res = self.one;
        let bm = self.to_mont(base);
        if exp == 0 {
            return self.from_mont(&res);
        }
        let bits = 64 - exp.leading_zeros();
        for i in (0..bits).rev() {
            res = self.mul(&res, &res);
            if ((exp >> i) & 1) == 1 {
                res = self.mul(&res, &bm);
            }
        }
        self.from_mont(&res)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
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
const RSA_LIMBS: usize = 128; // 8192 bits on stack (1 KiB, 0 heap allocs)

fn validate_rsa_bytes(n: &[u8], e: &[u8]) -> Result<(FixedUint<RSA_LIMBS>, u64, usize), ()> {
    let n_int = FixedUint::<RSA_LIMBS>::from_be_bytes(n).ok_or(())?;
    let e_int = FixedUint::<2>::from_be_bytes(e).ok_or(())?;
    let mod_bits = n_int.bit_len();
    if !(MIN_RSA_MOD_BITS..=MAX_RSA_MOD_BITS).contains(&mod_bits) || n_int.bit(0) == 0 {
        return Err(());
    }
    let exp_bits = e_int.bit_len();
    if !(2..=MAX_RSA_EXP_BITS).contains(&exp_bits) || e_int.bit(0) == 0 {
        return Err(());
    }
    Ok((n_int, e_int.limbs[0], mod_bits))
}

fn rsa_mod_exp_padded(n: &[u8], e: &[u8], sig: &[u8]) -> Result<(usize, Vec<u8>), ()> {
    let (n_int, e_val, mod_bits) = validate_rsa_bytes(n, e)?;
    let k = mod_bits.div_ceil(8);
    if sig.len() != k || k < 11 {
        return Err(());
    }
    let s_int = FixedUint::<RSA_LIMBS>::from_be_bytes(sig).ok_or(())?;
    let active = n_int.active_limbs();
    if s_int.active_limbs() > active || s_int.cmp_active(&n_int, active) != Ordering::Less {
        return Err(());
    }
    let mont = MontCtx::new(n_int, active);
    let m_int = mont.pow_u64(&s_int, e_val);
    let mut em = vec![0u8; k];
    if !m_int.to_be_bytes(&mut em) {
        return Err(());
    }
    Ok((mod_bits, em))
}

fn rsa_verify_pkcs1(n: &[u8], e: &[u8], alg: HashAlg, msg: &[u8], sig: &[u8]) -> Result<(), ()> {
    rsa_verify_pkcs1_digest(n, e, alg, &alg.hash(msg), sig)
}

/// RSASSA-PKCS1-v1_5 for streaming callers with an already finalized SHA-2 digest.
pub fn rsa_verify_pkcs1_digest(
    n: &[u8], e: &[u8], alg: HashAlg, digest: &[u8], sig: &[u8],
) -> Result<(), ()> {
    if digest.len() != alg.digest_len() {
        return Err(());
    }
    let (_mod_bits, em) = rsa_mod_exp_padded(n, e, sig)?;
    let k = em.len();
    let prefix = alg.digest_info_prefix();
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
    if &t_slice[..prefix.len()] != prefix || !ct_eq(&t_slice[prefix.len()..], digest) {
        return Err(());
    }
    Ok(())
}

fn mgf1(alg: HashAlg, seed: &[u8], mask_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(mask_len);
    let mut ctr = 0u32;
    while out.len() < mask_len {
        let ctr_be = ctr.to_be_bytes();
        match alg {
            HashAlg::Sha256 => {
                let h = Sha256::new().update(seed).update(&ctr_be).finalize();
                let take = (mask_len - out.len()).min(32);
                out.extend_from_slice(&h[..take]);
            }
            HashAlg::Sha384 => {
                let h = Sha384::new().update(seed).update(&ctr_be).finalize();
                let take = (mask_len - out.len()).min(48);
                out.extend_from_slice(&h[..take]);
            }
            HashAlg::Sha512 => {
                let h = Sha512::new().update(seed).update(&ctr_be).finalize();
                let take = (mask_len - out.len()).min(64);
                out.extend_from_slice(&h[..take]);
            }
        }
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
    let (mod_bits, em_full) = rsa_mod_exp_padded(n, e, sig)?;
    let k = em_full.len();
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let em = if em_len < k {
        if em_full[0] != 0 {
            return Err(());
        }
        &em_full[1..]
    } else {
        &em_full[..]
    };

    let h_len = alg.digest_len();
    if em_len < h_len + salt_len + 2 || em[em_len - 1] != 0xbc {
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
    let h_prime_match = match alg {
        HashAlg::Sha256 => {
            let hp = Sha256::new()
                .update(&[0u8; 8])
                .update(&m_hash)
                .update(salt)
                .finalize();
            ct_eq(&hp, h)
        }
        HashAlg::Sha384 => {
            let hp = Sha384::new()
                .update(&[0u8; 8])
                .update(&m_hash)
                .update(salt)
                .finalize();
            ct_eq(&hp, h)
        }
        HashAlg::Sha512 => {
            let hp = Sha512::new()
                .update(&[0u8; 8])
                .update(&m_hash)
                .update(salt)
                .finalize();
            ct_eq(&hp, h)
        }
    };
    if !h_prime_match {
        return Err(());
    }
    Ok(())
}

// --- Zero-Heap Generic Short-Weierstrass (`a = -3`) ECDSA (P-256 & P-384) with Shamir's Trick ---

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

const P384_P: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];
const P384_N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];
const P384_B: [u8; 48] = [
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
];
const P384_GX: [u8; 48] = [
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
];
const P384_GY: [u8; 48] = [
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
];

#[derive(Clone, Copy)]
struct JacPt<const N: usize> {
    x: FixedUint<N>,
    y: FixedUint<N>,
    z: FixedUint<N>,
    inf: bool,
}

impl<const N: usize> JacPt<N> {
    #[inline]
    const fn infinity() -> Self {
        Self {
            x: FixedUint::zero(),
            y: FixedUint::zero(),
            z: FixedUint::zero(),
            inf: true,
        }
    }
}

fn ec_double(pt: &JacPt<6>, fp: &MontCtx<6>) -> JacPt<6> {
    if pt.inf || pt.y.is_zero(fp.active) {
        return JacPt::infinity();
    }
    let z2 = fp.mul(&pt.z, &pt.z);
    let x_sub = fp.sub(&pt.x, &z2);
    let x_add = fp.add(&pt.x, &z2);
    let m1 = fp.mul(&x_sub, &x_add);
    let m = fp.add(&fp.add(&m1, &m1), &m1); // 3 * (x - z^2) * (x + z^2)

    let y2 = fp.mul(&pt.y, &pt.y);
    let xy2 = fp.mul(&pt.x, &y2);
    let two_xy2 = fp.add(&xy2, &xy2);
    let s = fp.add(&two_xy2, &two_xy2); // 4 * x * y^2

    let m2 = fp.mul(&m, &m);
    let x3 = fp.sub(&m2, &fp.add(&s, &s));

    let y4 = fp.mul(&y2, &y2);
    let two_y4 = fp.add(&y4, &y4);
    let four_y4 = fp.add(&two_y4, &two_y4);
    let eight_y4 = fp.add(&four_y4, &four_y4);
    let y3 = fp.sub(&fp.mul(&m, &fp.sub(&s, &x3)), &eight_y4);

    let yz = fp.mul(&pt.y, &pt.z);
    let z3 = fp.add(&yz, &yz);
    JacPt {
        x: x3,
        y: y3,
        z: z3,
        inf: false,
    }
}

fn ec_add(a: &JacPt<6>, b: &JacPt<6>, fp: &MontCtx<6>) -> JacPt<6> {
    if a.inf {
        return *b;
    }
    if b.inf {
        return *a;
    }
    let z1z1 = fp.mul(&a.z, &a.z);
    // Mixed Jacobian-Affine (`8M + 3S`) fast path when `b.z == 1` in Montgomery domain (`G`, `Q`, `G+Q`).
    if b.z.cmp_active(&fp.one, fp.active) == Ordering::Equal {
        let u1 = a.x;
        let u2 = fp.mul(&b.x, &z1z1);
        let s1 = a.y;
        let s2 = fp.mul(&b.y, &fp.mul(&a.z, &z1z1));
        if u1.cmp_active(&u2, fp.active) == Ordering::Equal {
            if s1.cmp_active(&s2, fp.active) == Ordering::Equal {
                return ec_double(a, fp);
            }
            return JacPt::infinity();
        }
        let h = fp.sub(&u2, &u1);
        let r = fp.sub(&s2, &s1);
        let h2 = fp.mul(&h, &h);
        let h3 = fp.mul(&h2, &h);
        let v = fp.mul(&u1, &h2);
        let x3 = fp.sub(&fp.sub(&fp.mul(&r, &r), &h3), &fp.add(&v, &v));
        let y3 = fp.sub(&fp.mul(&r, &fp.sub(&v, &x3)), &fp.mul(&s1, &h3));
        let z3 = fp.mul(&h, &a.z);
        return JacPt {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        };
    }
    let z2z2 = fp.mul(&b.z, &b.z);
    let u1 = fp.mul(&a.x, &z2z2);
    let u2 = fp.mul(&b.x, &z1z1);
    let s1 = fp.mul(&fp.mul(&a.y, &b.z), &z2z2);
    let s2 = fp.mul(&fp.mul(&b.y, &a.z), &z1z1);
    if u1.cmp_active(&u2, fp.active) == Ordering::Equal {
        if s1.cmp_active(&s2, fp.active) == Ordering::Equal {
            return ec_double(a, fp);
        }
        return JacPt::infinity();
    }
    let h = fp.sub(&u2, &u1);
    let r = fp.sub(&s2, &s1);
    let h2 = fp.mul(&h, &h);
    let h3 = fp.mul(&h2, &h);
    let v = fp.mul(&u1, &h2);
    let x3 = fp.sub(&fp.sub(&fp.mul(&r, &r), &h3), &fp.add(&v, &v));
    let y3 = fp.sub(&fp.mul(&r, &fp.sub(&v, &x3)), &fp.mul(&s1, &h3));
    let z3 = fp.mul(&fp.mul(&h, &a.z), &b.z);
    JacPt {
        x: x3,
        y: y3,
        z: z3,
        inf: false,
    }
}

fn ecdsa_verify_curve(
    active: usize,
    coord_len: usize,
    p_be: &[u8],
    n_be: &[u8],
    b_be: &[u8],
    gx_be: &[u8],
    gy_be: &[u8],
    pub_uncompressed: &[u8],
    alg: HashAlg,
    msg: &[u8],
    der_sig: &[u8],
) -> Result<(), ()> {
    if pub_uncompressed.len() != 1 + 2 * coord_len || pub_uncompressed[0] != 0x04 {
        return Err(());
    }
    let p = FixedUint::<6>::from_be_bytes(p_be).ok_or(())?;
    let n = FixedUint::<6>::from_be_bytes(n_be).ok_or(())?;
    let b_raw = FixedUint::<6>::from_be_bytes(b_be).ok_or(())?;

    let qx_raw = FixedUint::<6>::from_be_bytes(&pub_uncompressed[1..1 + coord_len]).ok_or(())?;
    let qy_raw = FixedUint::<6>::from_be_bytes(&pub_uncompressed[1 + coord_len..]).ok_or(())?;
    if qx_raw.active_limbs() > active
        || qy_raw.active_limbs() > active
        || qx_raw.cmp_active(&p, active) != Ordering::Less
        || qy_raw.cmp_active(&p, active) != Ordering::Less
    {
        return Err(());
    }

    let fp = MontCtx::new(p, active);
    let qx = fp.to_mont(&qx_raw);
    let qy = fp.to_mont(&qy_raw);
    let b_m = fp.to_mont(&b_raw);

    // Check y^2 == x^3 - 3x + b mod p
    let lhs = fp.mul(&qy, &qy);
    let qx2 = fp.mul(&qx, &qx);
    let qx3 = fp.mul(&qx2, &qx);
    let three_qx = fp.add(&fp.add(&qx, &qx), &qx);
    let rhs = fp.add(&fp.sub(&qx3, &three_qx), &b_m);
    if lhs.cmp_active(&rhs, active) != Ordering::Equal {
        return Err(());
    }

    // Parse strict canonical DER SEQUENCE { INTEGER r, INTEGER s }
    let (seq_tag, seq_body, rest) = read_der_tlv(der_sig).ok_or(())?;
    if seq_tag != 0x30 || !rest.is_empty() {
        return Err(());
    }
    let (r_tag, r_bytes, after_r) = read_der_tlv(seq_body).ok_or(())?;
    let (s_tag, s_bytes, after_s) = read_der_tlv(after_r).ok_or(())?;
    if r_tag != 0x02
        || s_tag != 0x02
        || !after_s.is_empty()
        || !is_canonical_pos_der_int(r_bytes)
        || !is_canonical_pos_der_int(s_bytes)
    {
        return Err(());
    }
    let r = FixedUint::<6>::from_be_bytes(r_bytes).ok_or(())?;
    let s = FixedUint::<6>::from_be_bytes(s_bytes).ok_or(())?;
    if r.active_limbs() > active
        || s.active_limbs() > active
        || r.is_zero(active)
        || s.is_zero(active)
        || r.cmp_active(&n, active) != Ordering::Less
        || s.cmp_active(&n, active) != Ordering::Less
    {
        return Err(());
    }

    let digest = alg.hash(msg);
    let mut z = FixedUint::<6>::from_be_bytes(&digest[..digest.len().min(coord_len)]).ok_or(())?;
    if z.cmp_active(&n, active) != Ordering::Less {
        z.sub_in_place(&n, active);
    }

    let fn_ctx = MontCtx::new(n, active);
    let mut n_minus_2 = n;
    n_minus_2.sub_in_place(&FixedUint::from_u64(2), active);
    let s_mont = fn_ctx.to_mont(&s);
    let w_mont = fn_ctx.pow_mont(&s_mont, &n_minus_2);
    let u1 = fn_ctx.from_mont(&fn_ctx.mul(&fn_ctx.to_mont(&z), &w_mont));
    let u2 = fn_ctx.from_mont(&fn_ctx.mul(&fn_ctx.to_mont(&r), &w_mont));

    let gx_m = fp.to_mont(&FixedUint::<6>::from_be_bytes(gx_be).ok_or(())?);
    let gy_m = fp.to_mont(&FixedUint::<6>::from_be_bytes(gy_be).ok_or(())?);
    let g_pt = JacPt {
        x: gx_m,
        y: gy_m,
        z: fp.one,
        inf: false,
    };
    let q_pt = JacPt {
        x: qx,
        y: qy,
        z: fp.one,
        inf: false,
    };
    // Shamir's simultaneous double-and-add (`u1 * G + u2 * Q`) with mixed Affine additions.
    let gq_pt = ec_add(&g_pt, &q_pt, &fp);
    let bits = u1.bit_len().max(u2.bit_len());
    let mut acc = JacPt::infinity();
    for i in (0..bits).rev() {
        acc = ec_double(&acc, &fp);
        match (u1.bit(i), u2.bit(i)) {
            (1, 1) => acc = ec_add(&acc, &gq_pt, &fp),
            (1, 0) => acc = ec_add(&acc, &g_pt, &fp),
            (0, 1) => acc = ec_add(&acc, &q_pt, &fp),
            _ => {}
        }
    }
    if acc.inf {
        return Err(());
    }

    let mut p_minus_2 = p;
    p_minus_2.sub_in_place(&FixedUint::from_u64(2), active);
    let z_inv = fp.pow_mont(&acc.z, &p_minus_2);
    let z_inv2 = fp.mul(&z_inv, &z_inv);
    let mut x1 = fp.from_mont(&fp.mul(&acc.x, &z_inv2));
    if x1.cmp_active(&n, active) != Ordering::Less {
        x1.sub_in_place(&n, active);
    }
    if x1.cmp_active(&r, active) == Ordering::Equal {
        Ok(())
    } else {
        Err(())
    }
}

fn ecdsa_p256_verify(pub_uncompressed: &[u8], alg: HashAlg, msg: &[u8], der_sig: &[u8]) -> Result<(), ()> {
    ecdsa_verify_curve(
        4,
        32,
        &P256_P,
        &P256_N,
        &P256_B,
        &P256_GX,
        &P256_GY,
        pub_uncompressed,
        alg,
        msg,
        der_sig,
    )
}

fn ecdsa_p384_verify(pub_uncompressed: &[u8], alg: HashAlg, msg: &[u8], der_sig: &[u8]) -> Result<(), ()> {
    ecdsa_verify_curve(
        6,
        48,
        &P384_P,
        &P384_N,
        &P384_B,
        &P384_GX,
        &P384_GY,
        pub_uncompressed,
        alg,
        msg,
        der_sig,
    )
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
    EcP384(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigAlg {
    RsaPkcs1(HashAlg),
    RsaPss(HashAlg, usize),
    Ecdsa(HashAlg),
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
    tbs_range: (u32, u32),
    issuer_range: (u32, u32),
    subject_range: (u32, u32),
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
    sig_range: (u32, u32),
}

impl X509Cert {
    #[inline]
    fn tbs_raw(&self) -> &[u8] {
        &self.raw_der[self.tbs_range.0 as usize..self.tbs_range.1 as usize]
    }
    #[inline]
    fn issuer_raw(&self) -> &[u8] {
        &self.raw_der[self.issuer_range.0 as usize..self.issuer_range.1 as usize]
    }
    #[inline]
    fn subject_raw(&self) -> &[u8] {
        &self.raw_der[self.subject_range.0 as usize..self.subject_range.1 as usize]
    }
    #[inline]
    fn sig_bytes(&self) -> &[u8] {
        &self.raw_der[self.sig_range.0 as usize..self.sig_range.1 as usize]
    }
}

const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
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
        OID_ECDSA_SHA256 => Some(SigAlg::Ecdsa(HashAlg::Sha256)),
        OID_ECDSA_SHA384 => Some(SigAlg::Ecdsa(HashAlg::Sha384)),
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
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=max_day).contains(&day)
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
        if validate_rsa_bytes(n_val, e_val).is_err() {
            return None;
        }
        Some(PubKey::Rsa {
            n: n_val.to_vec(),
            e: e_val.to_vec(),
        })
    } else if oid == OID_EC_PUBLIC_KEY {
        let (ctag, curve_oid, _) = read_der_tlv(alg_params)?;
        if ctag != 0x06 {
            return None;
        }
        if curve_oid == OID_PRIME256V1 {
            Some(PubKey::EcP256(key_bytes.to_vec()))
        } else if curve_oid == OID_SECP384R1 {
            Some(PubKey::EcP384(key_bytes.to_vec()))
        } else {
            None
        }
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
    let tbs_end = der.len() - after_tbs.len();
    let tbs_start = der.len() - cert_body.len();
    let tbs_range = (tbs_start as u32, tbs_end as u32);
    debug_assert_eq!(&der[tbs_start..tbs_end], tbs_raw);

    let (sa_tag, sa_body, after_sa) = read_der_tlv(after_tbs).ok_or_else(err)?;
    let (sv_tag, sv_body, after_sv) = read_der_tlv(after_sa).ok_or_else(err)?;
    if sa_tag != 0x30 || sv_tag != 0x03 || !after_sv.is_empty() || sv_body.is_empty() || sv_body[0] != 0 {
        return Err(err());
    }
    let sig_alg = parse_sig_alg(sa_body).ok_or(TlsError::Certificate("unsupported sig alg"))?;
    let sig_len = sv_body.len() - 1;
    let sig_start = der.len() - sig_len;
    let sig_range = (sig_start as u32, der.len() as u32);
    debug_assert_eq!(&der[sig_start..], &sv_body[1..]);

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
    let iss_start = tbs_end - cur.len();
    let (iss_tag, _, issuer_raw, next) = read_der_tlv_raw(cur).ok_or_else(err)?;
    if iss_tag != 0x30 {
        return Err(err());
    }
    let iss_end = tbs_end - next.len();
    let issuer_range = (iss_start as u32, iss_end as u32);
    debug_assert_eq!(&der[iss_start..iss_end], issuer_raw);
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
    let sub_start = tbs_end - cur.len();
    let (sub_tag, sub_body, subject_raw, next) = read_der_tlv_raw(cur).ok_or_else(err)?;
    if sub_tag != 0x30 {
        return Err(err());
    }
    let sub_end = tbs_end - next.len();
    let subject_range = (sub_start as u32, sub_end as u32);
    debug_assert_eq!(&der[sub_start..sub_end], subject_raw);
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
        tbs_range,
        issuer_range,
        subject_range,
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
        sig_range,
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
        (PubKey::EcP256(q), SigAlg::Ecdsa(h)) => ecdsa_p256_verify(q, h, msg, sig),
        (PubKey::EcP384(q), SigAlg::Ecdsa(h)) => ecdsa_p384_verify(q, h, msg, sig),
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
            && root.subject_raw() == cur.issuer_raw()
            && check_ca_constraints(root, non_self_issued, leaf, server_name, true).is_ok()
        {
            if *sig_budget == 0 {
                return Err(TlsError::Certificate("signature verification budget exceeded"));
            }
            *sig_budget -= 1;
            if verify_signature_with_pubkey(
                &root.pub_key,
                cur.sig_alg,
                cur.tbs_raw(),
                cur.sig_bytes(),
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
            || inter.subject_raw() != cur.issuer_raw()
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
            cur.tbs_raw(),
            cur.sig_bytes(),
        )
        .is_err()
        {
            continue;
        }
        if is_pinned_root {
            return Ok(());
        }
        used[idx] = true;
        let next_non_self = if inter.subject_raw() != inter.issuer_raw() {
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

    fn derive_secret_hash(self, secret: &[u8], label: &[u8], th: &[u8]) -> Vec<u8> {
        hkdf_expand_label(self.is_sha384(), secret, label, th, self.hash_len())
    }

    #[cfg(test)]
    fn derive_secret(self, secret: &[u8], label: &[u8], transcript: &[u8]) -> Vec<u8> {
        let th = self.hash(transcript);
        self.derive_secret_hash(secret, label, &th)
    }

    fn derive_traffic_keys(self, secret: &[u8]) -> TrafficKeys {
        let key = hkdf_expand_label(self.is_sha384(), secret, b"key", b"", self.key_len());
        let iv_vec = hkdf_expand_label(self.is_sha384(), secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        TrafficKeys::new(self, &key, iv)
    }

    fn seal_in_place(
        self,
        keys: &mut TrafficKeys,
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; 16], TlsError> {
        let nonce = keys.next_nonce()?;
        let tag = match &keys.aead {
            PrecomputedAead::AesGcm(aes) => aes.seal_in_place(&nonce, aad, data),
            PrecomputedAead::ChaCha20(k) => chacha20_poly1305_seal_in_place(k, &nonce, aad, data),
        };
        Ok(tag)
    }

    fn open_in_place(
        self,
        keys: &mut TrafficKeys,
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        if buf.len() < 16 {
            return Err(TlsError::Crypto("ciphertext shorter than tag"));
        }
        let split = buf.len() - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&buf[split..]);
        let nonce = keys.next_nonce()?;
        let res = match &keys.aead {
            PrecomputedAead::AesGcm(aes) => aes.open_in_place(&nonce, aad, &mut buf[..split], &tag),
            PrecomputedAead::ChaCha20(k) => {
                chacha20_poly1305_open_in_place(k, &nonce, aad, &mut buf[..split], &tag)
            }
        };
        res.map_err(|()| TlsError::Crypto("AEAD authentication failed"))?;
        buf.truncate(split);
        Ok(())
    }

    #[cfg(test)]
    fn seal(
        self,
        keys: &mut TrafficKeys,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        let mut ct = Vec::with_capacity(plaintext.len() + 16);
        ct.extend_from_slice(plaintext);
        let tag = self.seal_in_place(keys, aad, &mut ct)?;
        ct.extend_from_slice(&tag);
        Ok(ct)
    }
}

#[derive(Clone)]
enum PrecomputedAead {
    AesGcm(alloc::boxed::Box<AesGcmPrecomputed>),
    ChaCha20([u8; 32]),
}

#[derive(Clone)]
struct TrafficKeys {
    aead: PrecomputedAead,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn new(suite: CipherSuite, key: &[u8], iv: [u8; 12]) -> Self {
        let aead = match suite {
            CipherSuite::Aes128GcmSha256 | CipherSuite::Aes256GcmSha384 => {
                PrecomputedAead::AesGcm(alloc::boxed::Box::new(AesGcmPrecomputed::new(key)))
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(key);
                PrecomputedAead::ChaCha20(k)
            }
        };
        Self { aead, iv, seq: 0 }
    }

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

/// Incremental running transcript hash (0 multi-KiB transcript Vec or quadratic re-hashing).
enum TranscriptHash {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl TranscriptHash {
    fn from_initial(suite: CipherSuite, ch_msg: &[u8], sh_msg: &[u8]) -> Self {
        if suite.is_sha384() {
            let mut h = Sha384::new();
            h.update_mut(ch_msg);
            h.update_mut(sh_msg);
            Self::Sha384(h)
        } else {
            let mut h = Sha256::new();
            h.update_mut(ch_msg);
            h.update_mut(sh_msg);
            Self::Sha256(h)
        }
    }

    fn update(&mut self, msg: &[u8]) {
        match self {
            Self::Sha256(h) => h.update_mut(msg),
            Self::Sha384(h) => h.update_mut(msg),
        }
    }

    fn current_hash(&self, out: &mut [u8; 48]) -> usize {
        match self {
            Self::Sha256(h) => {
                let d = h.clone().finalize();
                out[..32].copy_from_slice(&d);
                32
            }
            Self::Sha384(h) => {
                let d = h.clone().finalize();
                out.copy_from_slice(&d);
                48
            }
        }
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

fn read_tls_record_into<S: TlsIo>(
    io: &mut S,
    payload: &mut Vec<u8>,
) -> Result<(u8, [u8; 5]), TlsError> {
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
    payload.resize(len, 0);
    io_read_exact(io, payload)?;
    Ok((rtype, hdr))
}

fn read_tls_record<S: TlsIo>(io: &mut S) -> Result<(u8, [u8; 5], Vec<u8>), TlsError> {
    let mut payload = Vec::new();
    let (rtype, hdr) = read_tls_record_into(io, &mut payload)?;
    Ok((rtype, hdr, payload))
}

fn write_encrypted_record_into<S: TlsIo>(
    io: &mut S,
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    inner_type: u8,
    plaintext: &[u8],
    rec: &mut Vec<u8>,
) -> Result<(), TlsError> {
    let inner_len = plaintext.len() + 1;
    let out_len = inner_len + 16;
    let hdr = [
        0x17,
        0x03,
        0x03,
        ((out_len >> 8) & 0xff) as u8,
        (out_len & 0xff) as u8,
    ];
    rec.clear();
    rec.reserve(5 + out_len);
    rec.extend_from_slice(&hdr);
    rec.extend_from_slice(plaintext);
    rec.push(inner_type);
    let tag = suite.seal_in_place(keys, &hdr, &mut rec[5..])?;
    rec.extend_from_slice(&tag);
    io.write_all(rec).map_err(TlsError::Io)
}

fn write_encrypted_record<S: TlsIo>(
    io: &mut S,
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    inner_type: u8,
    plaintext: &[u8],
) -> Result<(), TlsError> {
    let mut rec = Vec::with_capacity(5 + plaintext.len() + 17);
    write_encrypted_record_into(io, suite, keys, inner_type, plaintext, &mut rec)
}

fn decrypt_inner_record_in_place(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    hdr: &[u8; 5],
    buf: &mut Vec<u8>,
) -> Result<u8, TlsError> {
    suite.open_in_place(keys, hdr, buf)?;
    while buf.last() == Some(&0) {
        buf.pop();
    }
    let Some(content_type) = buf.pop() else {
        return Err(TlsError::Protocol("empty inner plaintext"));
    };
    if buf.len() > 16384 {
        return Err(TlsError::Protocol("inner plaintext exceeds 16384 bytes"));
    }
    Ok(content_type)
}

fn decrypt_inner_record(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    hdr: &[u8; 5],
    payload: &[u8],
) -> Result<(u8, Vec<u8>), TlsError> {
    let mut inner = payload.to_vec();
    let content_type = decrypt_inner_record_in_place(suite, keys, hdr, &mut inner)?;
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
    const SIG_ALGS: [u16; 5] = [
        0x0403, // ecdsa_secp256r1_sha256
        0x0503, // ecdsa_secp384r1_sha384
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
    const SIG_ALGS_CERT: [u16; 8] = [
        0x0403, // ecdsa_secp256r1_sha256
        0x0503, // ecdsa_secp384r1_sha384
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

fn sig_alg_from_tls13_scheme(scheme: u16) -> Option<(SigAlg, bool)> {
    // RFC 8446 §4.2.3: RSASSA-PKCS1-v1_5 schemes (0x0401/0x0501/0x0601) are
    // forbidden in TLS 1.3 CertificateVerify handshake signatures, and ECDSA
    // schemes bind the curve (`0x0403` -> P-256, `0x0503` -> P-384).
    match scheme {
        0x0403 => Some((SigAlg::Ecdsa(HashAlg::Sha256), false)),
        0x0503 => Some((SigAlg::Ecdsa(HashAlg::Sha384), true)),
        0x0804 => Some((SigAlg::RsaPss(HashAlg::Sha256, 32), false)),
        0x0805 => Some((SigAlg::RsaPss(HashAlg::Sha384, 48), false)),
        0x0806 => Some((SigAlg::RsaPss(HashAlg::Sha512, 64), false)),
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
    record_buf: Vec<u8>,
    write_buf: Vec<u8>,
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
    pub fn connect(io: S, config: &TlsConfig, random_material: &[u8]) -> Result<Self, TlsError> {
        Self::connect_with_store(io, config, None, random_material)
    }

    /// Perform a TLS 1.3 handshake using an optional pre-parsed `TlsTrustStore` (avoiding
    /// re-parsing system CA PEM bundles across HTTPS redirect hops).
    pub fn connect_with_store(
        mut io: S,
        config: &TlsConfig,
        trust_store: Option<&TlsTrustStore>,
        random_material: &[u8],
    ) -> Result<Self, TlsError> {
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

        let sess_id = Sha256::new().update(b"sess").update(&client_random).finalize();

        let ch_msg = build_client_hello(config, &client_random, &sess_id, &ecdhe_pub)?;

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
        let mut transcript = TranscriptHash::from_initial(suite, &ch_msg, &sh_msg);
        drop(ch_msg);
        drop(sh_msg);

        let shared_secret = x25519(ecdhe_priv, server_pub);
        if shared_secret.iter().all(|&b| b == 0) {
            return Err(TlsError::Crypto("X25519 shared secret is all zeros"));
        }

        let hlen = suite.hash_len();
        let zeros = [0u8; 48];
        let empty_th = suite.hash(b"");
        let early_secret = suite.hkdf_extract(&zeros[..hlen], &zeros[..hlen]);
        let derived1 = suite.derive_secret_hash(&early_secret, b"derived", &empty_th);
        let hs_secret = suite.hkdf_extract(&derived1, &shared_secret);
        let mut th_buf = [0u8; 48];
        let th_len = transcript.current_hash(&mut th_buf);
        let c_hs_secret = suite.derive_secret_hash(&hs_secret, b"c hs traffic", &th_buf[..th_len]);
        let s_hs_secret = suite.derive_secret_hash(&hs_secret, b"s hs traffic", &th_buf[..th_len]);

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
        transcript.update(&ee_msg);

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
            transcript.update(&msg);
            msg = next_hs_msg(&mut io, &mut s_hs_keys, &mut hs_enc_buf)?;
        }
        if msg[0] != 0x0b {
            return Err(TlsError::Protocol("expected Certificate"));
        }
        let chain = parse_certificate_msg(&msg[4..])?;
        if chain.is_empty() {
            return Err(TlsError::Certificate("server sent empty certificate chain"));
        }
        transcript.update(&msg);

        if let Some(store) = trust_store {
            verify_cert_chain(&chain, &store.roots, &config.server_name, config.now_unix_sec)?;
        } else {
            let parsed_roots = parse_ca_pem(&config.ca_pem);
            verify_cert_chain(&chain, &parsed_roots, &config.server_name, config.now_unix_sec)?;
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
        let (cv_alg, want_p384) = sig_alg_from_tls13_scheme(cv_scheme)
            .ok_or(TlsError::Certificate("unsupported CertificateVerify scheme"))?;
        if matches!(cv_alg, SigAlg::Ecdsa(_)) {
            let is_p384 = matches!(chain[0].pub_key, PubKey::EcP384(_));
            if want_p384 != is_p384 {
                return Err(TlsError::Certificate("ECDSA CertificateVerify curve mismatch"));
            }
        }
        let th_cv_len = transcript.current_hash(&mut th_buf);
        let mut cv_signed = [0u8; 64 + 34 + 48];
        cv_signed[..64].fill(0x20);
        cv_signed[64..98].copy_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        cv_signed[98..98 + th_cv_len].copy_from_slice(&th_buf[..th_cv_len]);
        verify_signature_with_pubkey(&chain[0].pub_key, cv_alg, &cv_signed[..98 + th_cv_len], cv_sig)?;
        transcript.update(&cv_msg);

        // 4. Server Finished (0x14)
        let sf_msg = next_hs_msg(&mut io, &mut s_hs_keys, &mut hs_enc_buf)?;
        if sf_msg[0] != 0x14 || sf_msg.len() != 4 + hlen {
            return Err(TlsError::Protocol("expected Server Finished"));
        }
        if !hs_enc_buf.is_empty() {
            return Err(TlsError::Protocol("trailing handshake bytes after Server Finished"));
        }
        let s_fin_key = hkdf_expand_label(suite.is_sha384(), &s_hs_secret, b"finished", b"", hlen);
        let th_sf_len = transcript.current_hash(&mut th_buf);
        let expected_sf = suite.hmac(&s_fin_key, &th_buf[..th_sf_len]);
        if !ct_eq(&expected_sf, &sf_msg[4..]) {
            return Err(TlsError::Crypto("Server Finished MAC mismatch"));
        }
        transcript.update(&sf_msg);

        // Master secret & application traffic keys
        let derived2 = suite.derive_secret_hash(&hs_secret, b"derived", &empty_th);
        let master_secret = suite.hkdf_extract(&derived2, &zeros[..hlen]);
        let th_ap_len = transcript.current_hash(&mut th_buf);
        let client_app_secret = suite.derive_secret_hash(&master_secret, b"c ap traffic", &th_buf[..th_ap_len]);
        let server_app_secret = suite.derive_secret_hash(&master_secret, b"s ap traffic", &th_buf[..th_ap_len]);
        let client_app_keys = suite.derive_traffic_keys(&client_app_secret);
        let server_app_keys = suite.derive_traffic_keys(&server_app_secret);

        if let Some(ctx) = cert_req_ctx {
            let mut empty_cert = Vec::with_capacity(8 + ctx.len());
            empty_cert.push(0x0b);
            push_u24_len(&mut empty_cert, 1 + ctx.len() + 3);
            empty_cert.push(ctx.len() as u8);
            empty_cert.extend_from_slice(&ctx);
            empty_cert.extend_from_slice(&[0x00, 0x00, 0x00]);
            transcript.update(&empty_cert);
            write_encrypted_record(&mut io, suite, &mut c_hs_keys, 0x16, &empty_cert)?;
        }

        // Client Finished (0x14)
        let c_fin_key = hkdf_expand_label(suite.is_sha384(), &c_hs_secret, b"finished", b"", hlen);
        let th_cf_len = transcript.current_hash(&mut th_buf);
        let c_verify = suite.hmac(&c_fin_key, &th_buf[..th_cf_len]);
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
            record_buf: Vec::with_capacity(16645),
            write_buf: Vec::new(),
            post_hs_buf: Vec::new(),
            key_updates_seen: 0,
            eof: false,
        })
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        for chunk in data.chunks(16384) {
            write_encrypted_record_into(
                &mut self.io,
                self.suite,
                &mut self.client_app_keys,
                0x17,
                chunk,
                &mut self.write_buf,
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
            let (rtype, hdr) = read_tls_record_into(&mut self.io, &mut self.record_buf)?;
            // RFC 8446 §5: Post-handshake records MUST be TLSCiphertext (0x17).
            if rtype != 0x17 {
                return Err(TlsError::Protocol("unexpected plaintext record after handshake"));
            }
            let inner_type = decrypt_inner_record_in_place(
                self.suite,
                &mut self.server_app_keys,
                &hdr,
                &mut self.record_buf,
            )?;
            match inner_type {
                0x17 => {
                    if self.record_buf.is_empty() {
                        non_app_records += 1;
                        if non_app_records > MAX_TLS_EMPTY_RECORDS {
                            return Err(TlsError::Protocol("too many empty application records"));
                        }
                        continue;
                    }
                    let n = self.record_buf.len().min(buf.len());
                    buf[..n].copy_from_slice(&self.record_buf[..n]);
                    if n < self.record_buf.len() {
                        core::mem::swap(&mut self.read_buf, &mut self.record_buf);
                        self.read_pos = n;
                    }
                    return Ok(n);
                }
                0x15 => {
                    if self.record_buf.len() == 2 {
                        if self.record_buf[0] == 1 && self.record_buf[1] == 0 {
                            self.eof = true;
                            return Ok(0);
                        }
                        return Err(TlsError::Alert(self.record_buf[0], self.record_buf[1]));
                    }
                    return Err(TlsError::Protocol("malformed encrypted alert"));
                }
                0x16 => {
                    non_app_records += 1;
                    if non_app_records > MAX_TLS_EMPTY_RECORDS {
                        return Err(TlsError::Protocol("too many post-handshake records"));
                    }
                    let mut hs = core::mem::take(&mut self.record_buf);
                    let res = self.handle_post_handshake(&hs);
                    hs.clear();
                    self.record_buf = hs;
                    res?;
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
        let n = FixedUint::<4>::from_be_bytes(&P256_N).unwrap();
        let mut r = FixedUint::<4>::from_be_bytes(&P256_GX).unwrap();
        if r.cmp_active(&n, 4) != Ordering::Less {
            r.sub_in_place(&n, 4);
        }
        let digest = alg.hash(msg);
        let mut z = FixedUint::<4>::from_be_bytes(&digest[..digest.len().min(32)]).unwrap();
        if z.cmp_active(&n, 4) != Ordering::Less {
            z.sub_in_place(&n, 4);
        }
        // k = 1, d = 1 => s = (z + r) mod n
        let s = MontCtx::<4>::add_mod_raw(&z, &r, &n, 4);
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        assert!(r.to_be_bytes(&mut r_bytes));
        assert!(s.to_be_bytes(&mut s_bytes));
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
            client_app_keys: TrafficKeys::new(
                CipherSuite::ChaCha20Poly1305Sha256,
                &[0x33; 32],
                [0x44; 12],
            ),
            server_app_keys: TrafficKeys::new(
                CipherSuite::ChaCha20Poly1305Sha256,
                &[0x55; 32],
                [0x66; 12],
            ),
            alpn: None,
            read_buf: Vec::new(),
            read_pos: 0,
            record_buf: Vec::new(),
            write_buf: Vec::new(),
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

    #[test]
    fn wave4_bitsliced_aes256_gcm_p384_der_and_record_bounds() {
        // 1. FIPS 197 Appendix C.3 AES-256 single-block vector + multi-block AES-256-GCM roundtrip (>64 bytes)
        let k256 = decode_hex(
            b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap();
        let pt_block: [u8; 16] = decode_hex(b"00112233445566778899aabbccddeeff")
            .unwrap()
            .try_into()
            .unwrap();
        let exp_block: [u8; 16] = decode_hex(b"8ea2b7ca516745bfeafc49904b496089")
            .unwrap()
            .try_into()
            .unwrap();
        let sched = AesGcmPrecomputed::new(&k256);
        assert_eq!(sched.encrypt_1block(&pt_block), exp_block);

        let nonce = [0x42u8; 12];
        let aad = b"tls13-header-aad";
        let big_pt = vec![0xa5u8; 300]; // exercises 4x64-byte bitsliced CTR + 44-byte remainder
        let (ct, tag) = sched.seal(&nonce, aad, &big_pt);
        assert_eq!(sched.open(&nonce, aad, &ct, &tag).unwrap(), big_pt);

        // 2. P-384 generator on-curve + ECDSA P-384 sign (d = 1, k = 1) & Shamir verification
        let n384 = FixedUint::<6>::from_be_bytes(&P384_N).unwrap();
        let mut r384 = FixedUint::<6>::from_be_bytes(&P384_GX).unwrap();
        if r384.cmp_active(&n384, 6) != Ordering::Less {
            r384.sub_in_place(&n384, 6);
        }
        let msg = b"TLS 1.3 P-384 CertificateVerify";
        let digest = HashAlg::Sha384.hash(msg);
        let mut z384 = FixedUint::<6>::from_be_bytes(&digest).unwrap();
        if z384.cmp_active(&n384, 6) != Ordering::Less {
            z384.sub_in_place(&n384, 6);
        }
        let s384 = MontCtx::<6>::add_mod_raw(&z384, &r384, &n384, 6);
        let mut rb = [0u8; 48];
        let mut sb = [0u8; 48];
        assert!(r384.to_be_bytes(&mut rb));
        assert!(s384.to_be_bytes(&mut sb));
        let encode_der_int = |raw: &[u8]| -> Vec<u8> {
            let nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
            let s = &raw[nz..];
            let mut v = Vec::new();
            if (s[0] & 0x80) != 0 {
                v.push(0x00);
            }
            v.extend_from_slice(s);
            der_tlv(0x02, &v)
        };
        let sig384 = der_tlv(0x30, &[encode_der_int(&rb), encode_der_int(&sb)].concat());
        let mut pub384 = vec![0x04];
        pub384.extend_from_slice(&P384_GX);
        pub384.extend_from_slice(&P384_GY);
        assert!(ecdsa_p384_verify(&pub384, HashAlg::Sha384, msg, &sig384).is_ok());

        // 3. Non-canonical leading-zero DER INTEGER in ECDSA signature MUST be rejected
        let mut non_canon_r = vec![0x00, 0x00];
        non_canon_r.extend_from_slice(&rb);
        let bad_der = der_tlv(0x30, &[der_tlv(0x02, &non_canon_r), encode_der_int(&sb)].concat());
        assert!(ecdsa_p384_verify(&pub384, HashAlg::Sha384, msg, &bad_der).is_err());

        // 4. RFC 8446 §5.4: inner plaintext > 16384 bytes after content-type unpadding MUST fail closed
        let suite = CipherSuite::Aes128GcmSha256;
        let mut w_keys = suite.derive_traffic_keys(&[0x77; 32]);
        let mut r_keys = w_keys.clone();
        let mut oversized_inner = vec![b'X'; 16385];
        oversized_inner.push(0x17);
        let rec_len = (oversized_inner.len() + 16) as u16;
        let hdr = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, rec_len as u8];
        let payload = suite.seal(&mut w_keys, &hdr, &oversized_inner).unwrap();
        assert!(matches!(
            decrypt_inner_record(suite, &mut r_keys, &hdr, &payload),
            Err(TlsError::Protocol(_))
        ));
    }
}
