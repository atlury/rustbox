// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 8032 constant-time Ed25519 sharing GF(2^255 - 19) with X25519 and SHA-512 with primitive-core.

use crate::tls13::{Fe, fe_add, fe_inv, fe_mul, fe_one, fe_pack, fe_sq, fe_sub, fe_unpack, fe_zero};
use core::ops::{Deref, DerefMut};
use rustbox_primitive_core::digest::Sha512;

/// Group order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian u64 limbs.
const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// RFC 8032 §5.1 twisted Edwards curve constant `d = -121665 / 121666 mod p` (32-byte LE).
const D_BYTES: [u8; 32] = [
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
];

/// Basepoint `B` compressed encoding (`y = 4/5 mod p`, positive even `x`): `0x58` followed by 31 `0x66`s.
const BASEPOINT_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

#[inline]
fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
}

#[inline]
fn ct_eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for i in 0..32 {
        d |= a[i] ^ b[i];
    }
    d == 0
}

/// Extended twisted Edwards point `(X : Y : Z : T)` with `X * Y = Z * T`.
#[derive(Clone, Copy)]
struct GeP3 {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl GeP3 {
    #[inline]
    const fn identity() -> Self {
        Self {
            x: fe_zero(),
            y: fe_one(),
            z: fe_one(),
            t: fe_zero(),
        }
    }

    #[inline]
    fn neg(&self) -> Self {
        Self {
            x: fe_sub(&fe_zero(), &self.x),
            y: self.y,
            z: self.z,
            t: fe_sub(&fe_zero(), &self.t),
        }
    }

    fn to_bytes(&self) -> [u8; 32] {
        let zi = fe_inv(&self.z);
        let x = fe_pack(&fe_mul(&self.x, &zi));
        let mut y = fe_pack(&fe_mul(&self.y, &zi));
        y[31] |= (x[0] & 1) << 7;
        y
    }

    fn has_small_order(&self) -> bool {
        let k2d = fe_add(&fe_unpack(&D_BYTES), &fe_unpack(&D_BYTES));
        let p2 = ge_add(self, self, &k2d);
        let p4 = ge_add(&p2, &p2, &k2d);
        let p8 = ge_add(&p4, &p4, &k2d);
        ct_eq32(&fe_pack(&p8.x), &[0; 32]) && ct_eq32(&fe_pack(&fe_sub(&p8.y, &p8.z)), &[0; 32])
    }
}

/// Complete unified twisted Edwards addition (`8M`, Hisil–Wong–Carter–Dawson 2008 §3.1).
#[inline]
fn ge_add(p: &GeP3, q: &GeP3, k2d: &Fe) -> GeP3 {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, &q.t), k2d);
    let zz = fe_mul(&p.z, &q.z);
    let d = fe_add(&zz, &zz);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    GeP3 {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

#[inline]
fn ge_cselect(a: &GeP3, b: &GeP3, bit: u64) -> GeP3 {
    let mask = bit.wrapping_neg();
    let mut out = *a;
    for i in 0..5 {
        out.x[i] ^= mask & (a.x[i] ^ b.x[i]);
        out.y[i] ^= mask & (a.y[i] ^ b.y[i]);
        out.z[i] ^= mask & (a.z[i] ^ b.z[i]);
        out.t[i] ^= mask & (a.t[i] ^ b.t[i]);
    }
    out
}

/// Constant-time 256-bit scalar multiplication `[s]P`.
fn ge_scalarmult_ct(s: &[u8; 32], p: &GeP3) -> GeP3 {
    let k2d = fe_add(&fe_unpack(&D_BYTES), &fe_unpack(&D_BYTES));
    let mut acc = GeP3::identity();
    for bit in (0..256).rev() {
        acc = ge_add(&acc, &acc, &k2d);
        let sum = ge_add(&acc, p, &k2d);
        let b = ((s[bit >> 3] >> (bit & 7)) & 1) as u64;
        acc = ge_cselect(&acc, &sum, b);
    }
    acc
}

/// `z^((p - 5) / 8) = z^(2^252 - 3) mod p`.
fn fe_pow22523(z: &Fe) -> Fe {
    let mut c = *z;
    for i in (0..=250).rev() {
        c = fe_sq(&c);
        if i != 1 {
            c = fe_mul(&c, z);
        }
    }
    c
}

/// RFC 8032 §5.1.3 canonical point decompression.
fn decode_point(s: &[u8; 32]) -> Option<GeP3> {
    let x_0 = (s[31] >> 7) & 1;
    let mut y_bytes = *s;
    y_bytes[31] &= 0x7f;
    let y = fe_unpack(&y_bytes);
    if !ct_eq32(&fe_pack(&y), &y_bytes) {
        return None; // Non-canonical `y >= p`
    }
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &fe_one());
    let v = fe_add(&fe_mul(&fe_unpack(&D_BYTES), &y2), &fe_one());

    let v2 = fe_sq(&v);
    let v3 = fe_mul(&v2, &v);
    let uv3 = fe_mul(&u, &v3);
    let uv7 = fe_mul(&uv3, &fe_sq(&v2));
    let mut x = fe_mul(&uv3, &fe_pow22523(&uv7));

    let vx2 = fe_mul(&v, &fe_sq(&x));
    if !ct_eq32(&fe_pack(&fe_sub(&vx2, &u)), &[0; 32]) {
        if !ct_eq32(&fe_pack(&fe_add(&vx2, &u)), &[0; 32]) {
            return None;
        }
        // Multiply by `sqrt(-1) = 2^((p - 1) / 4) = 2 * 4^(2^252 - 3) mod p`.
        let two = fe_add(&fe_one(), &fe_one());
        let four = fe_add(&two, &two);
        let sqrt_m1 = fe_mul(&two, &fe_pow22523(&four));
        x = fe_mul(&x, &sqrt_m1);
    }

    let x_bytes = fe_pack(&x);
    if ct_eq32(&x_bytes, &[0; 32]) && x_0 == 1 {
        return None;
    }
    if (x_bytes[0] & 1) != x_0 {
        x = fe_sub(&fe_zero(), &x);
    }
    Some(GeP3 {
        x,
        y,
        z: fe_one(),
        t: fe_mul(&x, &y),
    })
}

fn sc_is_canonical(s: &[u8; 32]) -> bool {
    let w = [
        u64::from_le_bytes(s[0..8].try_into().unwrap()),
        u64::from_le_bytes(s[8..16].try_into().unwrap()),
        u64::from_le_bytes(s[16..24].try_into().unwrap()),
        u64::from_le_bytes(s[24..32].try_into().unwrap()),
    ];
    (w[3], w[2], w[1], w[0]) < (L[3], L[2], L[1], L[0])
}

/// Constant-time 512-bit reduction modulo `L` (`2L - 1 < 2^254 < 2^256`).
fn sc_reduce_512(x: &[u8; 64]) -> [u8; 32] {
    let mut r = [0u64; 4];
    for bit in (0..512).rev() {
        let b = ((x[bit >> 3] >> (bit & 7)) & 1) as u64;
        r[3] = (r[3] << 1) | (r[2] >> 63);
        r[2] = (r[2] << 1) | (r[1] >> 63);
        r[1] = (r[1] << 1) | (r[0] >> 63);
        r[0] = (r[0] << 1) | b;

        let (d0, b0) = r[0].overflowing_sub(L[0]);
        let (d1a, b1a) = r[1].overflowing_sub(L[1]);
        let (d1, b1b) = d1a.overflowing_sub(u64::from(b0));
        let (d2, b2) = r[2].overflowing_sub(u64::from(b1a | b1b));
        let (d3a, b3a) = r[3].overflowing_sub(L[3]);
        let (d3, b3b) = d3a.overflowing_sub(u64::from(b2));
        let keep = u64::from(b3a | b3b).wrapping_neg(); // all-1s if r < L, 0 if r >= L
        r[0] = (r[0] & keep) | (d0 & !keep);
        r[1] = (r[1] & keep) | (d1 & !keep);
        r[2] = (r[2] & keep) | (d2 & !keep);
        r[3] = (r[3] & keep) | (d3 & !keep);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

/// Constant-time `(a * b + c) mod L`. Since `(2^256 - 1)^2 + (2^256 - 1) < 2^512`, 64 bytes never overflows.
fn sc_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut acc = [0u64; 8];
    for i in 0..4 {
        acc[i] = u64::from_le_bytes(c[8 * i..8 * i + 8].try_into().unwrap());
    }
    for i in 0..4 {
        let ai = u128::from(u64::from_le_bytes(a[8 * i..8 * i + 8].try_into().unwrap()));
        let mut carry = 0u128;
        for j in 0..4 {
            let bj = u128::from(u64::from_le_bytes(b[8 * j..8 * j + 8].try_into().unwrap()));
            let t = u128::from(acc[i + j]) + ai * bj + carry;
            acc[i + j] = t as u64;
            carry = t >> 64;
        }
        let mut k = i + 4;
        while carry != 0 && k < 8 {
            let t = u128::from(acc[k]) + carry;
            acc[k] = t as u64;
            carry = t >> 64;
            k += 1;
        }
    }
    let mut raw = [0u8; 64];
    for i in 0..8 {
        raw[8 * i..8 * i + 8].copy_from_slice(&acc[i].to_le_bytes());
    }
    let out = sc_reduce_512(&raw);
    wipe(&mut raw);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed([u8; 32]);

impl Seed {
    pub const BYTES: usize = 32;
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn wipe_mut(&mut self) {
        wipe(&mut self.0);
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl Deref for Seed {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Seed {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub const BYTES: usize = 32;
    pub fn from_slice(pk: &[u8]) -> Result<Self, ()> {
        let bytes: [u8; 32] = pk.try_into().map_err(|_| ())?;
        Ok(Self(bytes))
    }

    pub fn validate(&self) -> Result<(), ()> {
        let p = decode_point(&self.0).ok_or(())?;
        if p.has_small_order() {
            return Err(());
        }
        Ok(())
    }

    pub fn verify(&self, message: impl AsRef<[u8]>, signature: &Signature) -> Result<(), ()> {
        let r_bytes: [u8; 32] = signature.0[0..32].try_into().unwrap();
        let s_bytes: [u8; 32] = signature.0[32..64].try_into().unwrap();
        if !sc_is_canonical(&s_bytes) {
            return Err(());
        }
        let a_pt = decode_point(&self.0).ok_or(())?;
        let r_pt = decode_point(&r_bytes).ok_or(())?;
        if a_pt.has_small_order() || r_pt.has_small_order() {
            return Err(());
        }
        let hram = Sha512::new()
            .update(&r_bytes)
            .update(&self.0)
            .update(message.as_ref())
            .finalize();
        let k = sc_reduce_512(&hram);
        let base = decode_point(&BASEPOINT_BYTES).ok_or(())?;
        let k2d = fe_add(&fe_unpack(&D_BYTES), &fe_unpack(&D_BYTES));
        let sb = ge_scalarmult_ct(&s_bytes, &base);
        let minus_ka = ge_scalarmult_ct(&k, &a_pt.neg());
        let diff = ge_add(&ge_add(&sb, &minus_ka, &k2d), &r_pt.neg(), &k2d);
        if diff.has_small_order() {
            Ok(())
        } else {
            Err(())
        }
    }
}

impl Deref for PublicKey {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretKey([u8; 64]);

impl SecretKey {
    pub const BYTES: usize = 64;
    pub fn from_slice(sk: &[u8]) -> Result<Self, ()> {
        let bytes: [u8; 64] = sk.try_into().map_err(|_| ())?;
        Ok(Self(bytes))
    }

    pub fn sign(&self, message: impl AsRef<[u8]>, noise: Option<&[u8; 16]>) -> Signature {
        let msg = message.as_ref();
        let seed = &self.0[0..32];
        let pk = &self.0[32..64];
        let mut az = Sha512::new().update(seed).finalize();
        az[0] &= 248;
        az[31] &= 63;
        az[31] |= 64;

        let mut h_nonce = Sha512::new();
        if let Some(n) = noise {
            h_nonce.update_mut(n);
            h_nonce.update_mut(&az);
        } else {
            h_nonce.update_mut(&az[32..64]);
        }
        h_nonce.update_mut(msg);
        let mut nonce_raw = h_nonce.finalize();
        let mut r_scalar = sc_reduce_512(&nonce_raw);
        wipe(&mut nonce_raw);

        let base = decode_point(&BASEPOINT_BYTES).expect("valid Ed25519 basepoint");
        let r_bytes = ge_scalarmult_ct(&r_scalar, &base).to_bytes();

        let hram = Sha512::new()
            .update(&r_bytes)
            .update(pk)
            .update(msg)
            .finalize();
        let k = sc_reduce_512(&hram);
        let az_lo: [u8; 32] = az[0..32].try_into().unwrap();
        let s_bytes = sc_muladd(&k, &az_lo, &r_scalar);
        wipe(&mut az);
        wipe(&mut r_scalar);

        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&r_bytes);
        sig[32..64].copy_from_slice(&s_bytes);
        Signature(sig)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl Deref for SecretKey {
    type Target = [u8; 64];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPair {
    pub pk: PublicKey,
    pub sk: SecretKey,
}

impl KeyPair {
    pub fn try_from_seed(seed: &Seed) -> Result<Self, ()> {
        if seed.iter().fold(0u8, |a, &b| a | b) == 0 {
            return Err(());
        }
        let mut az = Sha512::new().update(&seed[..]).finalize();
        az[0] &= 248;
        az[31] &= 63;
        az[31] |= 64;
        let mut scalar: [u8; 32] = az[0..32].try_into().unwrap();
        wipe(&mut az);

        let base = decode_point(&BASEPOINT_BYTES).ok_or(())?;
        let pk = ge_scalarmult_ct(&scalar, &base).to_bytes();
        wipe(&mut scalar);

        let mut sk = [0u8; 64];
        sk[0..32].copy_from_slice(&seed[..]);
        sk[32..64].copy_from_slice(&pk);
        Ok(Self {
            pk: PublicKey(pk),
            sk: SecretKey(sk),
        })
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, ()> {
        let sk = SecretKey::from_slice(bytes)?;
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&sk[32..64]);
        Ok(Self {
            pk: PublicKey(pk),
            sk,
        })
    }

    pub fn validate(&self) -> Result<(), ()> {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&self.sk[0..32]);
        let seed = Seed::new(raw);
        wipe(&mut raw);
        let expected = Self::try_from_seed(&seed)?;
        let embedded: [u8; 32] = self.sk[32..64].try_into().unwrap();
        if !ct_eq32(&expected.pk.0, &self.pk.0) || !ct_eq32(&expected.pk.0, &embedded) {
            return Err(());
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature([u8; 64]);

impl Signature {
    pub const BYTES: usize = 64;
    pub const fn new(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
    pub fn from_slice(sig: &[u8]) -> Result<Self, ()> {
        let bytes: [u8; 64] = sig.try_into().map_err(|_| ())?;
        Ok(Self(bytes))
    }
}

impl Deref for Signature {
    type Target = [u8; 64];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ed25519_compact_and_rfc8032_vectors() {
        // Vector from ed25519-compact test_ed25519:
        let kp = KeyPair::try_from_seed(&Seed::new([42u8; 32])).unwrap();
        let msg = b"Hello, World!";
        let sig = kp.sk.sign(msg, None);
        assert!(kp.pk.verify(msg, &sig).is_ok());
        assert!(kp.pk.verify(b"Hello, world!", &sig).is_err());
        assert_eq!(
            &sig[..],
            &[
                196, 182, 1, 15, 182, 182, 231, 166, 227, 62, 243, 85, 49, 174, 169, 9, 162, 196,
                98, 104, 30, 81, 22, 38, 184, 136, 253, 128, 10, 160, 128, 105, 127, 130, 138, 164,
                57, 86, 94, 160, 216, 85, 153, 139, 81, 100, 38, 124, 235, 210, 26, 95, 231, 90,
                73, 206, 33, 216, 171, 15, 188, 181, 136, 7,
            ]
        );

        // RFC 8032 §7.1 Test 1 (empty message):
        let seed1 = Seed::new([
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ]);
        let kp1 = KeyPair::try_from_seed(&seed1).unwrap();
        assert_eq!(
            &kp1.pk[..],
            &[
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a,
            ]
        );
        let sig1 = kp1.sk.sign(b"", None);
        assert_eq!(
            &sig1[..],
            &[
                0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e,
                0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65,
                0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e,
                0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
                0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
            ]
        );
        assert!(kp1.pk.verify(b"", &sig1).is_ok());

        // RFC 8032 §7.1 Test 2 (1-byte message 0x72):
        let seed2 = Seed::new([
            0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11,
            0x4e, 0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed,
            0x4f, 0xb8, 0xa6, 0xfb,
        ]);
        let kp2 = KeyPair::try_from_seed(&seed2).unwrap();
        assert_eq!(
            &kp2.pk[..],
            &[
                0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b,
                0x7e, 0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1,
                0x2a, 0xf4, 0x66, 0x0c,
            ]
        );
        let sig2 = kp2.sk.sign(&[0x72], None);
        assert_eq!(
            &sig2[..],
            &[
                0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64,
                0x25, 0x40, 0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23,
                0xeb, 0xdb, 0x69, 0xda, 0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f,
                0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c, 0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
                0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
            ]
        );
        assert!(kp2.pk.verify(&[0x72], &sig2).is_ok());
    }

    #[test]
    fn rejects_weak_keys_noncanonical_s_and_zero_seed() {
        assert!(KeyPair::try_from_seed(&Seed::new([0u8; 32])).is_err());

        // Identity point `(0, 1)` = `[1, 0, ..., 0]` has small order 1 -> rejected!
        let mut id = [0u8; 32];
        id[0] = 1;
        assert!(PublicKey::from_slice(&id).unwrap().validate().is_err());
        // `x == 0` with sign bit 1 (`id[31] = 0x80`) -> non-canonical!
        id[31] = 0x80;
        assert!(PublicKey::from_slice(&id).unwrap().validate().is_err());
        // `y = p` (`2^255 - 19`) -> non-canonical!
        let mut y_eq_p = [0xffu8; 32];
        y_eq_p[0] = 0xed;
        y_eq_p[31] = 0x7f;
        assert!(PublicKey::from_slice(&y_eq_p).unwrap().validate().is_err());

        // Non-canonical `S + L`:
        let kp = KeyPair::try_from_seed(&Seed::new([7u8; 32])).unwrap();
        let mut raw_sig = *kp.sk.sign(b"message", None);
        let l_bytes: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(raw_sig[32 + i]) + u16::from(l_bytes[i]) + carry;
            raw_sig[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert!(kp.pk.verify(b"message", &Signature::new(raw_sig)).is_err());

        // Forged small-order R (`[1, 0, ..., 0]`) with S = 0:
        let mut forged = [0u8; 64];
        forged[0] = 1;
        assert!(kp.pk.verify(b"message", &Signature::new(forged)).is_err());
    }
}
