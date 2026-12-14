// SPDX-License-Identifier: GPL-3.0-or-later
//! Slice-backed constant-time Coarsely Integrated Operand Scanning (CIOS) Montgomery arithmetic
//! (Koç–Acar–Kaliski, IEEE Micro 1996). Shared across arbitrary-precision factorization/primality
//! and BearSSL-style public-key cryptography (RSA, P-256, P-384).

/// Compute `-m0^{-1} mod 2^64` for odd `m0` via 6-step Hensel/Newton lifting.
#[inline]
pub const fn n0_inv(m0: u64) -> u64 {
    let mut inv = 1u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

/// Constant-time conditional subtraction: if `carry != 0` or `acc >= m`, sets `acc = acc - m`.
#[inline]
pub fn mont_sub_cond(acc: &mut [u64], carry: u64, m: &[u8_or_u64::U64]) {
    let k = m.len();
    let mut borrow = 0u64;
    for i in 0..k {
        let (d1, b1) = acc[i].overflowing_sub(m[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        let _ = d2;
        borrow = u64::from(b1 | b2);
    }
    // Subtract iff `carry != 0 || borrow == 0`.
    let do_sub = (carry | (borrow ^ 1)) & 1;
    let mask = do_sub.wrapping_neg();
    let mut b = 0u64;
    for i in 0..k {
        let (d1, b1) = acc[i].overflowing_sub(m[i]);
        let (d2, b2) = d1.overflowing_sub(b);
        b = u64::from(b1 | b2);
        acc[i] ^= mask & (acc[i] ^ d2);
    }
}

mod u8_or_u64 {
    pub type U64 = u64;
}

/// CIOS Montgomery multiplication: `out = a * b * R^{-1} mod m` (`R = 2^{64 * m.len()}`).
/// Requires `out.len() == k`, `a.len() == k`, `b.len() == k`, `m.len() == k`, and `scratch.len() >= k + 2`.
pub fn mont_mul(
    out: &mut [u64],
    a: &[u64],
    b: &[u64],
    m: &[u64],
    n0i: u64,
    scratch: &mut [u64],
) {
    let k = m.len();
    let t = &mut scratch[..k + 2];
    t.fill(0);

    for &ai in &a[..k] {
        let ai128 = u128::from(ai);
        let mut c = 0u128;
        for j in 0..k {
            let sum = u128::from(t[j]) + ai128 * u128::from(b[j]) + c;
            t[j] = sum as u64;
            c = sum >> 64;
        }
        let sum = u128::from(t[k]) + c;
        t[k] = sum as u64;
        t[k + 1] = (sum >> 64) as u64;

        let q = u128::from(t[0].wrapping_mul(n0i));
        let sum0 = u128::from(t[0]) + q * u128::from(m[0]);
        let mut c2 = sum0 >> 64;
        for j in 1..k {
            let sumj = u128::from(t[j]) + q * u128::from(m[j]) + c2;
            t[j - 1] = sumj as u64;
            c2 = sumj >> 64;
        }
        let sumk = u128::from(t[k]) + c2;
        t[k - 1] = sumk as u64;
        t[k] = t[k + 1].wrapping_add((sumk >> 64) as u64);
        t[k + 1] = 0;
    }

    let carry = t[k];
    mont_sub_cond(&mut t[..k], carry, m);
    out[..k].copy_from_slice(&t[..k]);
}

/// Convert `xR mod m` back to `[0, m)` via `mont_mul(x, 1)`.
pub fn mont_from(out: &mut [u64], x: &[u64], m: &[u64], n0i: u64, scratch: &mut [u64]) {
    let k = m.len();
    let t = &mut scratch[..k + 2];
    t[..k].copy_from_slice(&x[..k]);
    t[k] = 0;
    t[k + 1] = 0;
    for _ in 0..k {
        let q = u128::from(t[0].wrapping_mul(n0i));
        let sum0 = u128::from(t[0]) + q * u128::from(m[0]);
        let mut c = sum0 >> 64;
        for j in 1..k {
            let sumj = u128::from(t[j]) + q * u128::from(m[j]) + c;
            t[j - 1] = sumj as u64;
            c = sumj >> 64;
        }
        let sumk = u128::from(t[k]) + c;
        t[k - 1] = sumk as u64;
        t[k] = (sumk >> 64) as u64;
    }
    let carry = t[k];
    mont_sub_cond(&mut t[..k], carry, m);
    out[..k].copy_from_slice(&t[..k]);
}

/// Constant-time modular addition `out = (a + b) mod m` for `a, b < m`.
#[inline]
pub fn mont_add(out: &mut [u64], a: &[u64], b: &[u64], m: &[u64]) {
    let k = m.len();
    let mut carry = 0u64;
    for i in 0..k {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        out[i] = s2;
        carry = u64::from(c1 | c2);
    }
    mont_sub_cond(out, carry, m);
}

/// Absolute difference `out = |a - b|` for equal-length limb slices.
#[inline]
pub fn limbs_abs_diff(out: &mut [u64], a: &[u64], b: &[u64]) {
    let k = a.len();
    let mut borrow = 0u64;
    for i in 0..k {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    if borrow != 0 {
        let mut c = 0u64;
        for i in 0..k {
            let (d1, c1) = (!out[i]).overflowing_add(u64::from(i == 0));
            let (d2, c2) = d1.overflowing_add(c);
            out[i] = d2;
            c = u64::from(c1 | c2);
        }
    }
}

/// Compute `(one, r2)` = `(R mod m, R^2 mod m)` for odd `m` (`m[k - 1] != 0`) using bit-doubling.
pub fn mont_r_and_r2(one: &mut [u64], r2: &mut [u64], m: &[u64]) {
    let k = m.len();
    r2.fill(0);
    r2[0] = 1;
    mont_sub_cond(r2, 0, m);
    for step in 0..(128 * k) {
        if step == 64 * k {
            one.copy_from_slice(r2);
        }
        let mut carry = 0u64;
        for limb in r2.iter_mut() {
            let next = (*limb << 1) | carry;
            carry = *limb >> 63;
            *limb = next;
        }
        mont_sub_cond(r2, carry, m);
    }
}
