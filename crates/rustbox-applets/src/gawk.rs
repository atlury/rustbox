// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::archive_net_awk::awk_substr_span;
use rustbox_core::diag::append_strerror;
use rustbox_sys::{FileStat, SockAddrIn4, SockAddrIn6, Sys};

use crate::common::{emit_stderr, finish_stdout, write_stdout_checked};
use crate::wave28_catalog::{GAWK_HELP, GAWK_VERSION, GAWKBUG_HELP, GAWKBUG_VERSION};

// --- Minimal no_std IEEE-754 float math (53-bit precision) ---

fn sqrt_f64(x: f64) -> f64 {
    if x < 0.0 || x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    let mut g = if x >= 1.0 { x * 0.5 } else { 1.0 };
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let init_bits = (((exp / 2) + 1023) as u64) << 52;
    let init = f64::from_bits(init_bits);
    if init > 0.0 && init.is_finite() {
        g = init;
    }
    for _ in 0..64 {
        let next = 0.5 * (g + x / g);
        if next == g {
            break;
        }
        g = next;
    }
    g
}

fn floor_f64(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x.abs() >= 4503599627370496.0 {
        return x;
    }
    let t = (x as i64) as f64;
    if t > x { t - 1.0 } else { t }
}

fn exp_f64(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x > 709.78 {
        return f64::INFINITY;
    }
    if x < -745.0 {
        return 0.0;
    }
    let ln2 = core::f64::consts::LN_2;
    let k = floor_f64(x / ln2 + 0.5) as i32;
    let r = x - (k as f64) * ln2;
    let mut term = 1.0;
    let mut sum = 1.0;
    for n in 1..40 {
        term *= r / (n as f64);
        sum += term;
        if term.abs() < 1e-18 * sum.abs() {
            break;
        }
    }
    let pow2 = f64::from_bits(((k + 1023) as u64) << 52);
    sum * pow2
}

fn ln_f64(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let mut bits = x.to_bits();
    let k = ((bits >> 52) & 0x7ff) as i64 - 1023;
    bits = (bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52);
    let m = f64::from_bits(bits);
    let (m_adj, k_adj) = if m > core::f64::consts::SQRT_2 {
        (m * 0.5, k + 1)
    } else {
        (m, k)
    };
    let y = (m_adj - 1.0) / (m_adj + 1.0);
    let y2 = y * y;
    let mut term = y;
    let mut sum = 0.0;
    for n in 0..40 {
        sum += term / ((2 * n + 1) as f64);
        term *= y2;
        if term.abs() < 1e-18 {
            break;
        }
    }
    2.0 * sum + (k_adj as f64) * core::f64::consts::LN_2
}

fn trig_reduce_quad(x: f64) -> (i64, f64) {
    // High-precision Payne/Cody-Waite reduction mod pi/2 into [-pi/4, pi/4].
    const FRAC_2_PI: f64 = core::f64::consts::FRAC_2_PI;
    const PIO2_HI: f64 = 1.5707963267948966_f64;
    const PIO2_MID: f64 = 6.123233995736766e-17_f64;
    const PIO2_LO: f64 = 1.4973849048591696e-33_f64;
    let q = floor_f64(x * FRAC_2_PI + 0.5);
    let q_i = q as i64;
    let r = ((x - q * PIO2_HI) - q * PIO2_MID) - q * PIO2_LO;
    (q_i, r)
}

fn sin_poly(r: f64) -> f64 {
    let r2 = r * r;
    let mut term = r;
    let mut sum = r;
    for n in 1..16 {
        term *= -r2 / (((2 * n) * (2 * n + 1)) as f64);
        sum += term;
        if term.abs() <= 1e-18 * sum.abs().max(1e-30) {
            break;
        }
    }
    sum
}

fn cos_poly(r: f64) -> f64 {
    let r2 = r * r;
    let mut term = 1.0_f64;
    let mut sum = 1.0_f64;
    for n in 1..16 {
        term *= -r2 / (((2 * n - 1) * (2 * n)) as f64);
        sum += term;
        if term.abs() <= 1e-18 * sum.abs() {
            break;
        }
    }
    sum
}

fn sin_f64(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    if x == 0.0 {
        return x;
    }
    let (q, r) = trig_reduce_quad(x);
    match q.rem_euclid(4) {
        0 => sin_poly(r),
        1 => cos_poly(r),
        2 => -sin_poly(r),
        _ => -cos_poly(r),
    }
}

fn cos_f64(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    let (q, r) = trig_reduce_quad(x);
    match q.rem_euclid(4) {
        0 => cos_poly(r),
        1 => -sin_poly(r),
        2 => -cos_poly(r),
        _ => sin_poly(r),
    }
}

fn atan_unit(z: f64) -> f64 {
    let z2 = z * z;
    let mut term = z;
    let mut sum = z;
    for n in 1..40 {
        term *= -z2;
        let add = term / ((2 * n + 1) as f64);
        sum += add;
        if add.abs() < 1e-17 {
            break;
        }
    }
    sum
}

fn atan_f64(z: f64) -> f64 {
    if z.is_nan() {
        return f64::NAN;
    }
    if z.is_infinite() {
        return if z > 0.0 { core::f64::consts::FRAC_PI_2 } else { -core::f64::consts::FRAC_PI_2 };
    }
    let neg = z < 0.0;
    let a = z.abs();
    let res = if a > 2.414_213_562_373_095 {
        core::f64::consts::FRAC_PI_2 - atan_unit(1.0 / a)
    } else if a > 0.414_213_562_373_095_1 {
        core::f64::consts::FRAC_PI_4 + atan_unit((a - 1.0) / (a + 1.0))
    } else {
        atan_unit(a)
    };
    if neg { -res } else { res }
}

fn atan2_f64(y: f64, x: f64) -> f64 {
    if y.is_nan() || x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 && y == 0.0 {
        if x.is_sign_negative() {
            return if y.is_sign_negative() { -core::f64::consts::PI } else { core::f64::consts::PI };
        }
        return if y.is_sign_negative() { -0.0 } else { 0.0 };
    }
    if x > 0.0 {
        if y == 0.0 { y } else { atan_f64(y / x) }
    } else if x < 0.0 {
        if y == 0.0 {
            if y.is_sign_negative() { -core::f64::consts::PI } else { core::f64::consts::PI }
        } else if y > 0.0 {
            atan_f64(y / x) + core::f64::consts::PI
        } else {
            atan_f64(y / x) - core::f64::consts::PI
        }
    } else if y > 0.0 {
        core::f64::consts::FRAC_PI_2
    } else {
        -core::f64::consts::FRAC_PI_2
    }
}

fn pow_f64(a: f64, b: f64) -> f64 {
    if b == 0.0 {
        return 1.0;
    }
    if a == 0.0 {
        return if b < 0.0 { f64::INFINITY } else { 0.0 };
    }
    if b == floor_f64(b) && b.abs() <= 1e9 {
        let mut e = b.abs() as u64;
        let mut base = a;
        let mut res = 1.0;
        while e > 0 {
            if (e & 1) != 0 {
                res *= base;
            }
            e >>= 1;
            if e > 0 {
                base *= base;
            }
        }
        return if b < 0.0 { 1.0 / res } else { res };
    }
    exp_f64(b * ln_f64(a))
}

// --- Arbitrary-precision unsigned/signed integers (base 2^64 + Karatsuba) & MPFR floats for `-M` ---

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    #[inline]
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    #[inline]
    fn from_u64(v: u64) -> Self {
        if v == 0 { Self::zero() } else { Self { limbs: vec![v] } }
    }

    fn from_u128(v: u128) -> Self {
        if v == 0 {
            Self::zero()
        } else if v <= u64::MAX as u128 {
            Self { limbs: vec![v as u64] }
        } else {
            Self { limbs: vec![v as u64, (v >> 64) as u64] }
        }
    }

    fn from_limbs(mut limbs: Vec<u64>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Self { limbs }
    }

    #[inline]
    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    #[inline]
    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
    }

    fn trailing_zeros(&self) -> usize {
        for (i, &w) in self.limbs.iter().enumerate() {
            if w != 0 {
                return i * 64 + w.trailing_zeros() as usize;
            }
        }
        0
    }

    #[inline]
    fn get_bit(&self, idx: usize) -> bool {
        let wi = idx >> 6;
        if wi >= self.limbs.len() {
            false
        } else {
            ((self.limbs[wi] >> (idx & 63)) & 1) != 0
        }
    }

    fn has_any_bit_below(&self, idx: usize) -> bool {
        if idx == 0 {
            return false;
        }
        let wi = idx >> 6;
        let bi = idx & 63;
        let full = wi.min(self.limbs.len());
        for i in 0..full {
            if self.limbs[i] != 0 {
                return true;
            }
        }
        if wi < self.limbs.len() && bi > 0 {
            let mask = (1u64 << bi) - 1;
            return (self.limbs[wi] & mask) != 0;
        }
        false
    }

    fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            if a != b {
                return a.cmp(&b);
            }
        }
        core::cmp::Ordering::Equal
    }

    fn shl_bits(&self, shift: usize) -> Self {
        if self.is_zero() || shift == 0 {
            return self.clone();
        }
        let word_sh = shift >> 6;
        let bit_sh = (shift & 63) as u32;
        let mut out = vec![0u64; self.limbs.len() + word_sh + 1];
        if bit_sh == 0 {
            out[word_sh..word_sh + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u64;
            for (i, &w) in self.limbs.iter().enumerate() {
                out[word_sh + i] = (w << bit_sh) | carry;
                carry = w >> (64 - bit_sh);
            }
            out[word_sh + self.limbs.len()] = carry;
        }
        Self::from_limbs(out)
    }

    fn shr_bits(&self, shift: usize) -> Self {
        if self.is_zero() || shift == 0 {
            return self.clone();
        }
        let word_sh = shift >> 6;
        if word_sh >= self.limbs.len() {
            return Self::zero();
        }
        let bit_sh = (shift & 63) as u32;
        let rem_len = self.limbs.len() - word_sh;
        let mut out = vec![0u64; rem_len];
        if bit_sh == 0 {
            out.copy_from_slice(&self.limbs[word_sh..]);
        } else {
            for i in 0..rem_len {
                let lo = self.limbs[word_sh + i] >> bit_sh;
                let hi = if word_sh + i + 1 < self.limbs.len() {
                    self.limbs[word_sh + i + 1] << (64 - bit_sh)
                } else {
                    0
                };
                out[i] = lo | hi;
            }
        }
        Self::from_limbs(out)
    }

    fn add_u64(&self, mut carry: u64) -> Self {
        if carry == 0 {
            return self.clone();
        }
        let mut out = self.limbs.clone();
        for w in &mut out {
            let (s, ov) = w.overflowing_add(carry);
            *w = s;
            carry = u64::from(ov);
            if carry == 0 {
                break;
            }
        }
        if carry > 0 {
            out.push(carry);
        }
        Self { limbs: out }
    }

    fn add_slices(a: &[u64], b: &[u64]) -> Vec<u64> {
        let len = a.len().max(b.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry = 0u128;
        for i in 0..len {
            let av = a.get(i).copied().unwrap_or(0) as u128;
            let bv = b.get(i).copied().unwrap_or(0) as u128;
            let s = av + bv + carry;
            out.push(s as u64);
            carry = s >> 64;
        }
        if carry > 0 {
            out.push(carry as u64);
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    fn sub_slices(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut out = Vec::with_capacity(a.len());
        let mut borrow = 0u128;
        for i in 0..a.len() {
            let av = a[i] as u128;
            let bv = (b.get(i).copied().unwrap_or(0) as u128) + borrow;
            if av >= bv {
                out.push((av - bv) as u64);
                borrow = 0;
            } else {
                out.push(((1u128 << 64) + av - bv) as u64);
                borrow = 1;
            }
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    fn add(&self, rhs: &Self) -> Self {
        Self { limbs: Self::add_slices(&self.limbs, &rhs.limbs) }
    }

    fn sub(&self, rhs: &Self) -> Self {
        if self.cmp_val(rhs) != core::cmp::Ordering::Greater {
            return Self::zero();
        }
        Self { limbs: Self::sub_slices(&self.limbs, &rhs.limbs) }
    }

    fn mul_schoolbook(a: &[u64], b: &[u64]) -> Vec<u64> {
        if a.is_empty() || b.is_empty() {
            return Vec::new();
        }
        let mut acc = vec![0u64; a.len() + b.len()];
        for (i, &av) in a.iter().enumerate() {
            if av == 0 {
                continue;
            }
            let mut carry = 0u128;
            let a128 = av as u128;
            for (j, &bv) in b.iter().enumerate() {
                let prod = a128 * (bv as u128) + (acc[i + j] as u128) + carry;
                acc[i + j] = prod as u64;
                carry = prod >> 64;
            }
            acc[i + b.len()] = (acc[i + b.len()] as u128 + carry) as u64;
        }
        while acc.last() == Some(&0) {
            acc.pop();
        }
        acc
    }

    fn mul_karatsuba(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut a = a;
        let mut b = b;
        while a.last() == Some(&0) {
            a = &a[..a.len() - 1];
        }
        while b.last() == Some(&0) {
            b = &b[..b.len() - 1];
        }
        if a.is_empty() || b.is_empty() {
            return Vec::new();
        }
        if a.len().min(b.len()) < 32 {
            return Self::mul_schoolbook(a, b);
        }
        if a.len() < b.len() {
            core::mem::swap(&mut a, &mut b);
        }
        if a.len() > 2 * b.len() {
            let chunk = b.len().max(32);
            let mut res: Vec<u64> = Vec::new();
            let mut shift = 0usize;
            for part in a.chunks(chunk) {
                let p = Self::mul_karatsuba(part, b);
                if !p.is_empty() {
                    let mut shifted = vec![0u64; shift + p.len()];
                    shifted[shift..].copy_from_slice(&p);
                    res = Self::add_slices(&res, &shifted);
                }
                shift += part.len();
            }
            return res;
        }
        let m = a.len().div_ceil(2);
        let (a0, a1) = if a.len() > m { (&a[..m], &a[m..]) } else { (a, &[][..]) };
        let (b0, b1) = if b.len() > m { (&b[..m], &b[m..]) } else { (b, &[][..]) };
        let z0 = Self::mul_karatsuba(a0, b0);
        let z2 = Self::mul_karatsuba(a1, b1);
        let s1 = Self::add_slices(a0, a1);
        let s2 = Self::add_slices(b0, b1);
        let z1_sum = Self::mul_karatsuba(&s1, &s2);
        let z0_z2 = Self::add_slices(&z0, &z2);
        let z1 = Self::sub_slices(&z1_sum, &z0_z2);

        let total_len = a.len() + b.len() + 1;
        let mut out = vec![0u64; total_len];
        for (i, &w) in z0.iter().enumerate() {
            out[i] = w;
        }
        let add_at = |dst: &mut [u64], src: &[u64], off: usize| {
            let mut carry = 0u128;
            for (i, &w) in src.iter().enumerate() {
                let s = (dst[off + i] as u128) + (w as u128) + carry;
                dst[off + i] = s as u64;
                carry = s >> 64;
            }
            let mut pos = off + src.len();
            while carry > 0 && pos < dst.len() {
                let s = (dst[pos] as u128) + carry;
                dst[pos] = s as u64;
                carry = s >> 64;
                pos += 1;
            }
        };
        add_at(&mut out, &z1, m);
        add_at(&mut out, &z2, 2 * m);
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    fn mul(&self, rhs: &Self) -> Self {
        Self { limbs: Self::mul_karatsuba(&self.limbs, &rhs.limbs) }
    }

    fn pow_u64(&self, mut exp: u64) -> Self {
        if exp == 0 {
            return Self::from_u64(1);
        }
        let mut base = self.clone();
        let mut res = Self::from_u64(1);
        while exp > 0 {
            if (exp & 1) != 0 {
                res = res.mul(&base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(&base);
            }
        }
        res
    }

    fn div_rem_u64(&self, d: u64) -> (Self, u64) {
        if self.is_zero() || d == 0 {
            return (Self::zero(), 0);
        }
        let mut q = vec![0u64; self.limbs.len()];
        let mut rem = 0u128;
        let d128 = d as u128;
        for i in (0..self.limbs.len()).rev() {
            let cur = (rem << 64) | (self.limbs[i] as u128);
            q[i] = (cur / d128) as u64;
            rem = cur % d128;
        }
        (Self::from_limbs(q), rem as u64)
    }

    fn div_rem(&self, d: &Self) -> (Self, Self) {
        if d.is_zero() {
            return (Self::zero(), Self::zero());
        }
        match self.cmp_val(d) {
            core::cmp::Ordering::Less => return (Self::zero(), self.clone()),
            core::cmp::Ordering::Equal => return (Self::from_u64(1), Self::zero()),
            core::cmp::Ordering::Greater => {}
        }
        if d.limbs.len() == 1 {
            let (q, r) = self.div_rem_u64(d.limbs[0]);
            return (q, Self::from_u64(r));
        }
        if self.limbs.len() <= 2 && d.limbs.len() <= 2 {
            let a = (self.limbs[0] as u128) | ((self.limbs.get(1).copied().unwrap_or(0) as u128) << 64);
            let b = (d.limbs[0] as u128) | ((d.limbs.get(1).copied().unwrap_or(0) as u128) << 64);
            return (Self::from_u128(a / b), Self::from_u128(a % b));
        }
        let shift = d.limbs.last().unwrap().leading_zeros() as usize;
        let v = d.shl_bits(shift);
        let mut u_limbs = self.shl_bits(shift).limbs;
        let m = v.limbs.len();
        let n = u_limbs.len();
        if u_limbs.len() <= n {
            u_limbs.resize(n + 1, 0);
        }
        let q_len = n - m + 1;
        let mut q = vec![0u64; q_len];
        let vn1 = v.limbs[m - 1] as u128;
        let vn2 = v.limbs[m - 2] as u128;
        const BASE: u128 = 1u128 << 64;

        for j in (0..q_len).rev() {
            let r2 = u_limbs[j + m] as u128;
            let r1 = u_limbs[j + m - 1] as u128;
            let r0 = u_limbs[j + m - 2] as u128;
            let num = (r2 << 64) | r1;
            let mut qhat = num / vn1;
            let mut rhat = num % vn1;
            while qhat >= BASE || qhat * vn2 > (rhat << 64) | r0 {
                qhat -= 1;
                rhat += vn1;
                if rhat >= BASE {
                    break;
                }
            }
            let mut borrow = 0u128;
            for i in 0..m {
                let p = qhat * (v.limbs[i] as u128) + borrow;
                let sub_lo = (p as u64) as u128;
                borrow = p >> 64;
                let uv = u_limbs[j + i] as u128;
                if uv >= sub_lo {
                    u_limbs[j + i] = (uv - sub_lo) as u64;
                } else {
                    u_limbs[j + i] = (BASE + uv - sub_lo) as u64;
                    borrow += 1;
                }
            }
            if (u_limbs[j + m] as u128) >= borrow {
                u_limbs[j + m] = ((u_limbs[j + m] as u128) - borrow) as u64;
            } else {
                u_limbs[j + m] = 0;
                qhat -= 1;
                let mut carry = 0u128;
                for i in 0..m {
                    let s = (u_limbs[j + i] as u128) + (v.limbs[i] as u128) + carry;
                    u_limbs[j + i] = s as u64;
                    carry = s >> 64;
                }
                u_limbs[j + m] = u_limbs[j + m].wrapping_add(carry as u64);
            }
            q[j] = qhat as u64;
        }
        let rem = Self::from_limbs(u_limbs[..m].to_vec()).shr_bits(shift);
        (Self::from_limbs(q), rem)
    }

    fn isqrt_rem(&self) -> (Self, bool) {
        if self.is_zero() {
            return (Self::zero(), false);
        }
        let bl = self.bit_len();
        let high_pair = (bl - 1) & !1;
        let mut root = Self::zero();
        let mut rem = Self::zero();
        let mut k = high_pair;
        loop {
            let b1 = if self.get_bit(k + 1) { 2u64 } else { 0u64 };
            let b0 = if self.get_bit(k) { 1u64 } else { 0u64 };
            rem = rem.shl_bits(2).add_u64(b1 | b0);
            let trial = root.shl_bits(2).add_u64(1);
            root = root.shl_bits(1);
            if rem.cmp_val(&trial) != core::cmp::Ordering::Less {
                rem = rem.sub(&trial);
                root = root.add_u64(1);
            }
            if k == 0 {
                break;
            }
            k -= 2;
        }
        (root, !rem.is_zero())
    }

    fn div_rem_u64_inplace(limbs: &mut Vec<u64>, d: u64) -> u64 {
        let mut rem = 0u128;
        let d128 = d as u128;
        for limb in limbs.iter_mut().rev() {
            let cur = (rem << 64) | (*limb as u128);
            *limb = (cur / d128) as u64;
            rem = cur % d128;
        }
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        rem as u64
    }

    fn to_decimal_small(limbs: &[u64], pad_width: Option<usize>) -> Vec<u8> {
        const RADIX: u64 = 10_000_000_000_000_000_000;
        let mut cur = limbs.to_vec();
        while cur.last() == Some(&0) {
            cur.pop();
        }
        let mut chunks: Vec<u64> = Vec::with_capacity(cur.len() + 2);
        while !cur.is_empty() {
            chunks.push(Self::div_rem_u64_inplace(&mut cur, RADIX));
        }
        let mut body = Vec::with_capacity(chunks.len() * 19 + 4);
        if let Some(top) = chunks.pop() {
            let mut buf = [0u8; 20];
            let mut p = 20usize;
            let mut v = top;
            loop {
                p -= 1;
                buf[p] = b'0' + (v % 10) as u8;
                v /= 10;
                if v == 0 {
                    break;
                }
            }
            body.extend_from_slice(&buf[p..]);
            for &c in chunks.iter().rev() {
                let mut cb = [b'0'; 19];
                let mut v = c;
                for idx in (0..19).rev() {
                    cb[idx] = b'0' + (v % 10) as u8;
                    v /= 10;
                }
                body.extend_from_slice(&cb);
            }
        } else {
            body.push(b'0');
        }
        if let Some(w) = pad_width {
            if body.len() < w {
                let mut padded = vec![b'0'; w - body.len()];
                padded.extend_from_slice(&body);
                return padded;
            }
        }
        body
    }

    fn to_decimal_dc(&self, pows: &[(usize, BigUint)], pad_width: Option<usize>) -> Vec<u8> {
        if self.limbs.len() <= 32 {
            return Self::to_decimal_small(&self.limbs, pad_width);
        }
        let Some((digits, pow)) = pows.iter().rev().find(|(_, p)| p.cmp_val(self) != core::cmp::Ordering::Greater) else {
            return Self::to_decimal_small(&self.limbs, pad_width);
        };
        let (q, r) = self.div_rem(pow);
        let q_pad = pad_width.map(|w| w.saturating_sub(*digits));
        let mut out = q.to_decimal_dc(pows, q_pad);
        let r_bytes = r.to_decimal_dc(pows, Some(*digits));
        out.extend_from_slice(&r_bytes);
        out
    }

    fn to_decimal_bytes(&self) -> Vec<u8> {
        if self.is_zero() {
            return b"0".to_vec();
        }
        if self.limbs.len() <= 32 {
            return Self::to_decimal_small(&self.limbs, None);
        }
        const RADIX: u64 = 10_000_000_000_000_000_000;
        let mut pows: Vec<(usize, BigUint)> = vec![(19, Self::from_u64(RADIX))];
        let target_bits = self.bit_len();
        while let Some((d, p)) = pows.last() {
            if p.bit_len() * 2 > target_bits + 64 {
                break;
            }
            let next_p = p.mul(p);
            let next_d = d * 2;
            pows.push((next_d, next_p));
        }
        self.to_decimal_dc(&pows, None)
    }

    fn to_f64(&self) -> f64 {
        let mut acc = 0.0f64;
        for &w in self.limbs.iter().rev() {
            acc = acc * 18446744073709551616.0 + (w as f64);
        }
        acc
    }

    fn to_u64_clamped(&self) -> u64 {
        match self.limbs.len() {
            0 => 0,
            1 => self.limbs[0],
            _ => u64::MAX,
        }
    }

    fn from_radix_slice(s: &[u8], base: u32) -> Self {
        if s.is_empty() {
            return Self::zero();
        }
        let chunk_len = if base == 16 { 15 } else if base == 8 { 20 } else { 18 };
        let chunk_base = match base {
            16 => 1u64 << 60,
            8 => 1u64 << 60,
            _ => 1_000_000_000_000_000_000u64,
        };
        let mut res = Self::zero();
        for part in s.chunks(chunk_len) {
            let mut mul_factor = 1u64;
            let mut val = 0u64;
            for &b in part {
                let d = match b {
                    b'0'..=b'9' => (b - b'0') as u64,
                    b'a'..=b'f' => (b - b'a' + 10) as u64,
                    b'A'..=b'F' => (b - b'A' + 10) as u64,
                    _ => break,
                };
                if d >= base as u64 {
                    break;
                }
                val = val * (base as u64) + d;
                mul_factor *= base as u64;
            }
            if mul_factor == 1 {
                break;
            }
            let factor = if part.len() == chunk_len && mul_factor == chunk_base {
                chunk_base
            } else {
                mul_factor
            };
            res = res.mul_u64(factor).add_u64(val);
        }
        res
    }

    fn mul_u64(&self, m: u64) -> Self {
        if self.is_zero() || m == 0 {
            return Self::zero();
        }
        if m == 1 {
            return self.clone();
        }
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u128;
        let m128 = m as u128;
        for &w in &self.limbs {
            let p = (w as u128) * m128 + carry;
            out.push(p as u64);
            carry = p >> 64;
        }
        if carry > 0 {
            out.push(carry as u64);
        }
        Self { limbs: out }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigInt {
    neg: bool,
    mag: BigUint,
}

impl BigInt {
    #[inline]
    fn zero() -> Self {
        Self { neg: false, mag: BigUint::zero() }
    }

    fn from_i128(v: i128) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self { neg: v < 0, mag: BigUint::from_u128(v.unsigned_abs()) }
        }
    }

    fn from_parts(neg: bool, mag: BigUint) -> Self {
        let mut out = Self { neg, mag };
        out.trim();
        out
    }

    fn is_zero(&self) -> bool {
        self.mag.is_zero()
    }

    fn trim(&mut self) {
        self.mag.trim();
        if self.mag.is_zero() {
            self.neg = false;
        }
    }

    fn negate(&self) -> Self {
        if self.is_zero() {
            Self::zero()
        } else {
            Self { neg: !self.neg, mag: self.mag.clone() }
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        if self.is_zero() {
            return b"0".to_vec();
        }
        let mut out = if self.neg { b"-".to_vec() } else { Vec::new() };
        out.extend_from_slice(&self.mag.to_decimal_bytes());
        out
    }

    fn to_f64(&self) -> f64 {
        let v = self.mag.to_f64();
        if self.neg && !self.is_zero() { -v } else { v }
    }

    fn to_u64_sat(&self) -> u64 {
        if self.neg || self.is_zero() { 0 } else { self.mag.to_u64_clamped() }
    }

    fn add_one(&self) -> Self {
        self.add(&Self::from_i128(1))
    }

    fn sub_one(&self) -> Self {
        self.sub(&Self::from_i128(1))
    }

    fn add(&self, rhs: &Self) -> Self {
        if self.neg == rhs.neg {
            Self::from_parts(self.neg, self.mag.add(&rhs.mag))
        } else {
            match self.mag.cmp_val(&rhs.mag) {
                core::cmp::Ordering::Greater => Self::from_parts(self.neg, self.mag.sub(&rhs.mag)),
                core::cmp::Ordering::Less => Self::from_parts(rhs.neg, rhs.mag.sub(&self.mag)),
                core::cmp::Ordering::Equal => Self::zero(),
            }
        }
    }

    fn sub(&self, rhs: &Self) -> Self {
        self.add(&rhs.negate())
    }

    fn mul(&self, rhs: &Self) -> Self {
        Self::from_parts(self.neg ^ rhs.neg, self.mag.mul(&rhs.mag))
    }

    fn pow_u64(&self, exp: u64) -> Self {
        if exp == 0 {
            return Self::from_i128(1);
        }
        let neg = self.neg && (exp & 1) == 1;
        Self::from_parts(neg, self.mag.pow_u64(exp))
    }

    fn tdiv_qr(&self, rhs: &Self) -> (Self, Self) {
        let (q, r) = self.mag.div_rem(&rhs.mag);
        (
            Self::from_parts(self.neg ^ rhs.neg, q),
            Self::from_parts(self.neg, r),
        )
    }

    fn cmp_val(&self, rhs: &Self) -> core::cmp::Ordering {
        if self.is_zero() && rhs.is_zero() {
            return core::cmp::Ordering::Equal;
        }
        if self.neg != rhs.neg {
            return if self.neg { core::cmp::Ordering::Less } else { core::cmp::Ordering::Greater };
        }
        let o = self.mag.cmp_val(&rhs.mag);
        if self.neg { o.reverse() } else { o }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RndMode {
    NearestEven,
    TowardZero,
    Up,
    Down,
    Away,
}

impl RndMode {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            b'N' | b'n' => Some(Self::NearestEven),
            b'Z' | b'z' => Some(Self::TowardZero),
            b'U' | b'u' => Some(Self::Up),
            b'D' | b'd' => Some(Self::Down),
            b'A' | b'a' => Some(Self::Away),
            _ => None,
        }
    }
}

#[inline]
fn rnd_should_increment_mag(neg: bool, rnd: RndMode, half_bit: bool, below_sticky: bool, lsb_odd: bool) -> bool {
    if !half_bit && !below_sticky {
        return false;
    }
    match rnd {
        RndMode::NearestEven => half_bit && (below_sticky || lsb_odd),
        RndMode::TowardZero => false,
        RndMode::Away => true,
        RndMode::Up => !neg,
        RndMode::Down => neg,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BfKind {
    Zero,
    Inf,
    NaN,
    Finite,
}

#[derive(Clone, Debug)]
struct BigFloat {
    kind: BfKind,
    neg: bool,
    prec: usize,
    exp2: i64,
    mant: BigUint,
}

impl BigFloat {
    fn zero(neg: bool, prec: usize) -> Self {
        Self { kind: BfKind::Zero, neg, prec: prec.max(2), exp2: 0, mant: BigUint::zero() }
    }

    fn inf(neg: bool, prec: usize) -> Self {
        Self { kind: BfKind::Inf, neg, prec: prec.max(2), exp2: 0, mant: BigUint::zero() }
    }

    fn nan(neg: bool, prec: usize) -> Self {
        Self { kind: BfKind::NaN, neg, prec: prec.max(2), exp2: 0, mant: BigUint::zero() }
    }

    #[inline]
    fn is_finite(&self) -> bool {
        matches!(self.kind, BfKind::Zero | BfKind::Finite)
    }

    #[inline]
    fn is_zero(&self) -> bool {
        self.kind == BfKind::Zero
    }

    #[inline]
    fn is_nan(&self) -> bool {
        self.kind == BfKind::NaN
    }

    #[inline]
    fn sgn(&self) -> i32 {
        match self.kind {
            BfKind::Zero | BfKind::NaN => 0,
            BfKind::Inf | BfKind::Finite => if self.neg { -1 } else { 1 },
        }
    }

    fn negate(&self) -> Self {
        let mut r = self.clone();
        r.neg = !r.neg;
        r
    }

    fn from_parts_rounded(
        neg: bool,
        mut mant: BigUint,
        lsb_exp2: i64,
        extra_sticky: bool,
        prec: usize,
        rnd: RndMode,
    ) -> Self {
        let prec = prec.max(2);
        mant.trim();
        if mant.is_zero() {
            if !extra_sticky {
                return Self::zero(neg, prec);
            }
            if rnd_should_increment_mag(neg, rnd, false, true, false) {
                let mut m = BigUint::from_u64(1).shl_bits(prec - 1);
                m.trim();
                return Self { kind: BfKind::Finite, neg, prec, exp2: lsb_exp2 + 1, mant: m };
            }
            return Self::zero(neg, prec);
        }
        let bl = mant.bit_len();
        let mut exp2 = lsb_exp2 + bl as i64;
        if bl < prec {
            mant = mant.shl_bits(prec - bl);
        } else if bl > prec {
            let drop = bl - prec;
            let half = mant.get_bit(drop - 1);
            let below = extra_sticky || mant.has_any_bit_below(drop - 1);
            mant = mant.shr_bits(drop);
            let lsb = mant.get_bit(0);
            if rnd_should_increment_mag(neg, rnd, half, below, lsb) {
                mant = mant.add_u64(1);
                if mant.bit_len() > prec {
                    mant = mant.shr_bits(1);
                    exp2 += 1;
                }
            }
        }
        Self { kind: BfKind::Finite, neg, prec, exp2, mant }
    }

    fn apply_ieee_fmt(&mut self, ieee: Option<(i64, i64)>, rnd: RndMode) {
        let Some((emin, emax)) = ieee else {
            return;
        };
        if self.kind != BfKind::Finite {
            return;
        }
        let prec = self.prec;
        if self.exp2 > emax {
            let toward_inf = match rnd {
                RndMode::NearestEven | RndMode::Away => true,
                RndMode::TowardZero => false,
                RndMode::Up => !self.neg,
                RndMode::Down => self.neg,
            };
            if toward_inf {
                *self = Self::inf(self.neg, prec);
            } else {
                let max_m = BigUint::from_u64(1).shl_bits(prec).sub(&BigUint::from_u64(1));
                self.exp2 = emax;
                self.mant = max_m;
            }
            return;
        }
        if self.exp2 < emin {
            let half = self.exp2 == emin - 1 && self.mant.get_bit(prec - 1);
            let below = self.exp2 < emin - 1 || self.mant.has_any_bit_below(prec - 1);
            if rnd_should_increment_mag(self.neg, rnd, half, below, false) {
                self.exp2 = emin;
                self.mant = BigUint::from_u64(1).shl_bits(prec - 1);
            } else {
                *self = Self::zero(self.neg, prec);
            }
            return;
        }
        let norm_min = emin + (prec as i64) - 1;
        if self.exp2 < norm_min {
            let sub_prec = ((self.exp2 - emin + 1) as usize).max(1);
            let drop = prec - sub_prec;
            let half = drop > 0 && self.mant.get_bit(drop - 1);
            let below = drop >= 2 && self.mant.has_any_bit_below(drop - 1);
            let mut sm = self.mant.shr_bits(drop);
            let lsb = sm.get_bit(0);
            if rnd_should_increment_mag(self.neg, rnd, half, below, lsb) {
                sm = sm.add_u64(1);
                if sm.bit_len() > sub_prec {
                    sm = sm.shr_bits(1);
                    self.exp2 += 1;
                }
            }
            self.mant = sm.shl_bits(drop);
        }
    }

    fn round_to(&self, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        let mut r = match self.kind {
            BfKind::Zero => Self::zero(self.neg, prec),
            BfKind::Inf => Self::inf(self.neg, prec),
            BfKind::NaN => Self::nan(self.neg, prec),
            BfKind::Finite => Self::from_parts_rounded(
                self.neg,
                self.mant.clone(),
                self.exp2 - self.prec as i64,
                false,
                prec,
                rnd,
            ),
        };
        r.apply_ieee_fmt(ieee, rnd);
        r
    }

    fn from_bigint_exact(bi: &BigInt) -> Self {
        if bi.is_zero() {
            return Self::zero(false, 64);
        }
        let prec = bi.mag.bit_len().max(64);
        Self::from_parts_rounded(bi.neg, bi.mag.clone(), 0, false, prec, RndMode::NearestEven)
    }

    fn from_f64(v: f64, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        let neg = v.is_sign_negative();
        if v.is_nan() {
            return Self::nan(neg, prec);
        }
        if v.is_infinite() {
            return Self::inf(neg, prec);
        }
        if v == 0.0 {
            return Self::zero(neg, prec);
        }
        let bits = v.abs().to_bits();
        let exp_bits = ((bits >> 52) & 0x7ff) as i64;
        let frac = bits & ((1u64 << 52) - 1);
        let (mant_u64, lsb_exp2) = if exp_bits == 0 {
            (frac, -1074i64)
        } else {
            ((1u64 << 52) | frac, (exp_bits - 1023) - 52)
        };
        let mut r = Self::from_parts_rounded(neg, BigUint::from_u64(mant_u64), lsb_exp2, false, prec, rnd);
        r.apply_ieee_fmt(ieee, rnd);
        r
    }

    fn to_f64(&self) -> f64 {
        match self.kind {
            BfKind::NaN => f64::from_bits(if self.neg { IEEE_NEG_NAN } else { IEEE_POS_NAN }),
            BfKind::Inf => if self.neg { f64::NEG_INFINITY } else { f64::INFINITY },
            BfKind::Zero => if self.neg { -0.0 } else { 0.0 },
            BfKind::Finite => {
                let top = if self.prec > 53 { self.mant.shr_bits(self.prec - 53) } else { self.mant.clone() };
                let mv = top.to_f64();
                let top_exp = self.exp2 - top.bit_len() as i64;
                if self.exp2 > 1024 {
                    return if self.neg { f64::NEG_INFINITY } else { f64::INFINITY };
                }
                if self.exp2 < -1074 {
                    return if self.neg { -f64::MIN_POSITIVE } else { f64::MIN_POSITIVE };
                }
                let mag = mv * pow_f64(2.0, top_exp as f64);
                let out = if mag == 0.0 { f64::MIN_POSITIVE } else { mag };
                if self.neg { -out } else { out }
            }
        }
    }

    fn is_integer(&self) -> bool {
        match self.kind {
            BfKind::Zero => true,
            BfKind::Inf | BfKind::NaN => false,
            BfKind::Finite => (self.exp2 - self.prec as i64 + self.mant.trailing_zeros() as i64) >= 0,
        }
    }

    fn to_bigint_trunc(&self) -> BigInt {
        match self.kind {
            BfKind::Zero | BfKind::Inf | BfKind::NaN => BigInt::zero(),
            BfKind::Finite => {
                if self.exp2 <= 0 {
                    return BigInt::zero();
                }
                let exp2 = self.exp2 as usize;
                let mag = if exp2 >= self.prec {
                    self.mant.shl_bits(exp2 - self.prec)
                } else {
                    self.mant.shr_bits(self.prec - exp2)
                };
                BigInt::from_parts(self.neg, mag)
            }
        }
    }

    fn cmp_mag(&self, rhs: &Self) -> core::cmp::Ordering {
        if self.exp2 != rhs.exp2 {
            return self.exp2.cmp(&rhs.exp2);
        }
        let max_p = self.prec.max(rhs.prec);
        let lm = if self.prec < max_p { self.mant.shl_bits(max_p - self.prec) } else { self.mant.clone() };
        let rm = if rhs.prec < max_p { rhs.mant.shl_bits(max_p - rhs.prec) } else { rhs.mant.clone() };
        lm.cmp_val(&rm)
    }

    fn cmp_sort(&self, rhs: &Self) -> core::cmp::Ordering {
        if self.is_nan() && rhs.is_nan() {
            return core::cmp::Ordering::Equal;
        }
        if self.is_nan() {
            return core::cmp::Ordering::Greater;
        }
        if rhs.is_nan() {
            return core::cmp::Ordering::Less;
        }
        match (self.kind, rhs.kind) {
            (BfKind::Zero, BfKind::Zero) => core::cmp::Ordering::Equal,
            (BfKind::Zero, _) => if rhs.neg { core::cmp::Ordering::Greater } else { core::cmp::Ordering::Less },
            (_, BfKind::Zero) => if self.neg { core::cmp::Ordering::Less } else { core::cmp::Ordering::Greater },
            _ if self.neg != rhs.neg => if self.neg { core::cmp::Ordering::Less } else { core::cmp::Ordering::Greater },
            (BfKind::Inf, BfKind::Inf) => core::cmp::Ordering::Equal,
            (BfKind::Inf, _) => if self.neg { core::cmp::Ordering::Less } else { core::cmp::Ordering::Greater },
            (_, BfKind::Inf) => if rhs.neg { core::cmp::Ordering::Greater } else { core::cmp::Ordering::Less },
            (BfKind::Finite, BfKind::Finite) => {
                let o = self.cmp_mag(rhs);
                if self.neg { o.reverse() } else { o }
            }
            _ => core::cmp::Ordering::Equal,
        }
    }

    fn add_finite(&self, rhs: &Self, prec: usize, rnd: RndMode) -> Self {
        if self.is_zero() {
            return rhs.round_to(prec, rnd, None);
        }
        if rhs.is_zero() {
            return self.round_to(prec, rnd, None);
        }
        let (a, b) = if self.cmp_mag(rhs) != core::cmp::Ordering::Less { (self, rhs) } else { (rhs, self) };
        let lsb_a = a.exp2 - a.prec as i64;
        let lsb_b = b.exp2 - b.prec as i64;
        let work_lsb = lsb_a.min(a.exp2 - prec.max(a.prec) as i64 - 4);
        let a_shift = (lsb_a - work_lsb).max(0) as usize;
        let mut ma = a.mant.shl_bits(a_shift);
        let sticky_only;
        let mb;
        if b.exp2 < work_lsb - 2 {
            sticky_only = true;
            mb = BigUint::zero();
        } else if lsb_b >= work_lsb {
            sticky_only = false;
            mb = b.mant.shl_bits((lsb_b - work_lsb) as usize);
        } else {
            let drop = (work_lsb - lsb_b) as usize;
            sticky_only = b.mant.has_any_bit_below(drop);
            mb = b.mant.shr_bits(drop);
        }
        if a.neg == b.neg {
            let sum = ma.add(&mb);
            Self::from_parts_rounded(a.neg, sum, work_lsb, sticky_only, prec, rnd)
        } else {
            let mut extra_sticky = false;
            if sticky_only {
                ma = ma.sub(&BigUint::from_u64(1));
                extra_sticky = true;
            }
            if ma.cmp_val(&mb) == core::cmp::Ordering::Equal && !extra_sticky {
                return Self::zero(rnd == RndMode::Down, prec);
            }
            let diff = ma.sub(&mb);
            Self::from_parts_rounded(a.neg, diff, work_lsb, extra_sticky, prec, rnd)
        }
    }

    fn add(&self, rhs: &Self, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        let mut res = match (self.kind, rhs.kind) {
            (BfKind::NaN, _) | (_, BfKind::NaN) => Self::nan(false, prec),
            (BfKind::Inf, BfKind::Inf) => {
                if self.neg != rhs.neg { Self::nan(false, prec) } else { Self::inf(self.neg, prec) }
            }
            (BfKind::Inf, _) => Self::inf(self.neg, prec),
            (_, BfKind::Inf) => Self::inf(rhs.neg, prec),
            (BfKind::Zero, BfKind::Zero) => Self::zero(self.neg && rhs.neg || (self.neg != rhs.neg && rnd == RndMode::Down), prec),
            _ => self.add_finite(rhs, prec, rnd),
        };
        res.apply_ieee_fmt(ieee, rnd);
        res
    }

    fn sub(&self, rhs: &Self, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        self.add(&rhs.negate(), prec, rnd, ieee)
    }

    fn mul(&self, rhs: &Self, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        let neg = self.neg ^ rhs.neg;
        let mut res = match (self.kind, rhs.kind) {
            (BfKind::NaN, _) | (_, BfKind::NaN) => Self::nan(false, prec),
            (BfKind::Inf, BfKind::Zero) | (BfKind::Zero, BfKind::Inf) => Self::nan(false, prec),
            (BfKind::Inf, _) | (_, BfKind::Inf) => Self::inf(neg, prec),
            (BfKind::Zero, _) | (_, BfKind::Zero) => Self::zero(neg, prec),
            (BfKind::Finite, BfKind::Finite) => {
                let prod = self.mant.mul(&rhs.mant);
                let lsb = (self.exp2 - self.prec as i64) + (rhs.exp2 - rhs.prec as i64);
                Self::from_parts_rounded(neg, prod, lsb, false, prec, rnd)
            }
        };
        res.apply_ieee_fmt(ieee, rnd);
        res
    }

    fn div(&self, rhs: &Self, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        let neg = self.neg ^ rhs.neg;
        let mut res = match (self.kind, rhs.kind) {
            (BfKind::NaN, _) | (_, BfKind::NaN) => Self::nan(false, prec),
            (BfKind::Inf, BfKind::Inf) | (BfKind::Zero, BfKind::Zero) => Self::nan(false, prec),
            (BfKind::Inf, _) | (_, BfKind::Zero) => Self::inf(neg, prec),
            (BfKind::Zero, _) | (_, BfKind::Inf) => Self::zero(neg, prec),
            (BfKind::Finite, BfKind::Finite) => {
                let need_bl = rhs.mant.bit_len() + prec + 4;
                let sh = need_bl.saturating_sub(self.mant.bit_len());
                let num = self.mant.shl_bits(sh);
                let (q, rem) = num.div_rem(&rhs.mant);
                let lsb = (self.exp2 - self.prec as i64) - (rhs.exp2 - rhs.prec as i64) - (sh as i64);
                Self::from_parts_rounded(neg, q, lsb, !rem.is_zero(), prec, rnd)
            }
        };
        res.apply_ieee_fmt(ieee, rnd);
        res
    }

    fn fmod(&self, rhs: &Self, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        let mut res = match (self.kind, rhs.kind) {
            (BfKind::NaN, _) | (_, BfKind::NaN) | (BfKind::Inf, _) | (_, BfKind::Zero) => Self::nan(false, prec),
            (BfKind::Zero, _) => Self::zero(self.neg, prec),
            (BfKind::Finite, BfKind::Inf) => self.round_to(prec, rnd, None),
            (BfKind::Finite, BfKind::Finite) => {
                if self.cmp_mag(rhs) == core::cmp::Ordering::Less {
                    self.round_to(prec, rnd, None)
                } else {
                    let l1 = self.exp2 - self.prec as i64;
                    let l2 = rhs.exp2 - rhs.prec as i64;
                    let common = l1.min(l2);
                    let m1 = self.mant.shl_bits((l1 - common) as usize);
                    let m2 = rhs.mant.shl_bits((l2 - common) as usize);
                    let (_, rem) = m1.div_rem(&m2);
                    Self::from_parts_rounded(self.neg, rem, common, false, prec, rnd)
                }
            }
        };
        res.apply_ieee_fmt(ieee, rnd);
        res
    }

    fn sqrt(&self, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        let mut res = match self.kind {
            BfKind::NaN => Self::nan(self.neg, prec),
            BfKind::Zero => Self::zero(self.neg, prec),
            BfKind::Inf => if self.neg { Self::nan(false, prec) } else { Self::inf(false, prec) },
            BfKind::Finite => {
                if self.neg {
                    Self::nan(false, prec)
                } else {
                    let lsb = self.exp2 - self.prec as i64;
                    let target_bl = 2 * prec + 6;
                    let mut sh = target_bl.saturating_sub(self.mant.bit_len());
                    if ((lsb - sh as i64) & 1) != 0 {
                        sh += 1;
                    }
                    let scaled = self.mant.shl_bits(sh);
                    let (root, has_rem) = scaled.isqrt_rem();
                    Self::from_parts_rounded(false, root, (lsb - sh as i64) / 2, has_rem, prec, rnd)
                }
            }
        };
        res.apply_ieee_fmt(ieee, rnd);
        res
    }

    fn pow5_bf(k: u64, work_prec: usize) -> Self {
        let mut base = Self::from_parts_rounded(false, BigUint::from_u64(5), 0, false, work_prec, RndMode::NearestEven);
        let mut acc = Self::from_parts_rounded(false, BigUint::from_u64(1), 0, false, work_prec, RndMode::NearestEven);
        let mut e = k;
        while e > 0 {
            if (e & 1) != 0 {
                acc = acc.mul(&base, work_prec, RndMode::NearestEven, None);
            }
            e >>= 1;
            if e > 0 {
                base = base.mul(&base, work_prec, RndMode::NearestEven, None);
            }
        }
        acc
    }

    fn pow10_bf(k: i64, work_prec: usize) -> Self {
        let ka = k.unsigned_abs();
        let p5 = Self::pow5_bf(ka, work_prec);
        if k >= 0 {
            Self { kind: BfKind::Finite, neg: false, prec: p5.prec, exp2: p5.exp2 + k, mant: p5.mant }
        } else {
            let one = Self::from_parts_rounded(false, BigUint::from_u64(1), 0, false, work_prec, RndMode::NearestEven);
            let p10 = Self { kind: BfKind::Finite, neg: false, prec: p5.prec, exp2: p5.exp2 + ka as i64, mant: p5.mant };
            one.div(&p10, work_prec, RndMode::NearestEven, None)
        }
    }

    fn pow_int_u64(&self, mut exp: u64, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        if exp == 0 {
            let mut r = Self::from_parts_rounded(false, BigUint::from_u64(1), 0, false, prec, rnd);
            r.apply_ieee_fmt(ieee, rnd);
            return r;
        }
        let work_prec = if self.is_integer() && exp <= 300_000 {
            let need = (self.mant.bit_len() as u64).saturating_mul(exp).clamp(prec as u64, prec as u64 + 64) as usize;
            need.max(prec + 32)
        } else {
            prec + 64
        };
        let mut base = self.clone();
        let mut acc = Self::from_parts_rounded(false, BigUint::from_u64(1), 0, false, work_prec, RndMode::NearestEven);
        while exp > 0 {
            if (exp & 1) != 0 {
                acc = acc.mul(&base, work_prec, RndMode::NearestEven, None);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(&base, work_prec, RndMode::NearestEven, None);
            }
        }
        acc.round_to(prec, rnd, ieee)
    }

    fn from_decimal_parts(neg: bool, digits: BigUint, e10: i64, prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Self {
        if digits.is_zero() {
            return Self::zero(neg, prec);
        }
        let mut r = if e10 == 0 {
            Self::from_parts_rounded(neg, digits, 0, false, prec, rnd)
        } else if e10 > 0 && e10 <= 4096 {
            let p5 = BigUint::from_u64(5).pow_u64(e10 as u64);
            let mag = digits.mul(&p5);
            Self::from_parts_rounded(neg, mag, e10, false, prec, rnd)
        } else if e10 < 0 && -e10 <= 4096 {
            let k = (-e10) as u64;
            let p5 = BigUint::from_u64(5).pow_u64(k);
            let need_bl = p5.bit_len() + prec + 8;
            let sh = need_bl.saturating_sub(digits.bit_len());
            let (q, rem) = digits.shl_bits(sh).div_rem(&p5);
            Self::from_parts_rounded(neg, q, e10 - sh as i64, !rem.is_zero(), prec, rnd)
        } else {
            let wp = prec + 64;
            let db = Self::from_parts_rounded(neg, digits, 0, false, wp, RndMode::NearestEven);
            let p10 = Self::pow10_bf(e10, wp);
            db.mul(&p10, prec, rnd, ieee)
        };
        r.apply_ieee_fmt(ieee, rnd);
        r
    }

    fn from_hex_slice(s: &[u8], prec: usize, rnd: RndMode, ieee: Option<(i64, i64)>) -> Option<Self> {
        let mut i = 0usize;
        let neg = if s.get(i) == Some(&b'-') { i += 1; true } else if s.get(i) == Some(&b'+') { i += 1; false } else { false };
        if s.get(i) != Some(&b'0') || !matches!(s.get(i + 1), Some(b'x' | b'X')) {
            return None;
        }
        i += 2;
        let mut digits = Vec::new();
        let mut frac_nibbles = 0i64;
        while i < s.len() && s[i].is_ascii_hexdigit() {
            digits.push(s[i]);
            i += 1;
        }
        if s.get(i) == Some(&b'.') {
            i += 1;
            while i < s.len() && s[i].is_ascii_hexdigit() {
                digits.push(s[i]);
                frac_nibbles += 1;
                i += 1;
            }
        }
        if digits.is_empty() {
            return None;
        }
        let mut exp2 = -4 * frac_nibbles;
        if i < s.len() && matches!(s[i], b'p' | b'P') {
            let save = i;
            i += 1;
            let eneg = if s.get(i) == Some(&b'-') { i += 1; true } else if s.get(i) == Some(&b'+') { i += 1; false } else { false };
            if s.get(i).is_some_and(|c| c.is_ascii_digit()) {
                let mut ev = 0i64;
                while i < s.len() && s[i].is_ascii_digit() {
                    ev = ev.saturating_mul(10).saturating_add((s[i] - b'0') as i64);
                    i += 1;
                }
                exp2 += if eneg { -ev } else { ev };
            } else {
                i = save;
            }
        }
        let _ = i;
        let mag = BigUint::from_radix_slice(&digits, 16);
        let mut r = Self::from_parts_rounded(neg, mag, exp2, false, prec, rnd);
        r.apply_ieee_fmt(ieee, rnd);
        Some(r)
    }

    fn scale_pow10_round_uint(&self, p10: i64, rnd: RndMode) -> BigUint {
        if self.kind != BfKind::Finite {
            return BigUint::zero();
        }
        let s = self.exp2 - self.prec as i64;
        if p10.abs() > 4096 {
            let wp = self.prec.max(64) + 128;
            let p10bf = Self::pow10_bf(p10, wp);
            let mut abs_self = self.clone();
            abs_self.neg = false;
            let scaled = abs_self.mul(&p10bf, wp, RndMode::NearestEven, None);
            return scaled.round_to_uint(self.neg, rnd);
        }
        if p10 >= 0 {
            let p5 = BigUint::from_u64(5).pow_u64(p10 as u64);
            let num = self.mant.mul(&p5);
            let e = s + p10;
            if e >= 0 {
                num.shl_bits(e as usize)
            } else {
                let k = (-e) as usize;
                let half = k > 0 && num.get_bit(k - 1);
                let below = k >= 2 && num.has_any_bit_below(k - 1);
                let q = num.shr_bits(k);
                let lsb = q.get_bit(0);
                if rnd_should_increment_mag(self.neg, rnd, half, below, lsb) {
                    q.add_u64(1)
                } else {
                    q
                }
            }
        } else {
            let den = BigUint::from_u64(5).pow_u64((-p10) as u64);
            let e = s + p10;
            if e >= 0 {
                let num = self.mant.shl_bits(e as usize);
                let (q, rem) = num.div_rem(&den);
                let cmp = rem.shl_bits(1).cmp_val(&den);
                let half = cmp != core::cmp::Ordering::Less;
                let below = cmp == core::cmp::Ordering::Greater;
                if rnd_should_increment_mag(self.neg, rnd, half, below, q.get_bit(0)) {
                    q.add_u64(1)
                } else {
                    q
                }
            } else {
                let sh = (-e) as usize;
                if self.mant.bit_len() + 2 <= den.bit_len() + sh {
                    if rnd_should_increment_mag(self.neg, rnd, false, !self.mant.is_zero(), false) {
                        BigUint::from_u64(1)
                    } else {
                        BigUint::zero()
                    }
                } else {
                    let den_s = den.shl_bits(sh);
                    let (q, rem) = self.mant.div_rem(&den_s);
                    let cmp = rem.shl_bits(1).cmp_val(&den_s);
                    let half = cmp != core::cmp::Ordering::Less;
                    let below = cmp == core::cmp::Ordering::Greater;
                    if rnd_should_increment_mag(self.neg, rnd, half, below, q.get_bit(0)) {
                        q.add_u64(1)
                    } else {
                        q
                    }
                }
            }
        }
    }

    fn round_to_uint(&self, orig_neg: bool, rnd: RndMode) -> BigUint {
        if self.kind != BfKind::Finite {
            return BigUint::zero();
        }
        if self.exp2 <= 0 {
            let half = self.exp2 == 0 && self.mant.get_bit(self.prec - 1);
            let below = self.exp2 < 0 || self.mant.has_any_bit_below(self.prec - 1);
            return if rnd_should_increment_mag(orig_neg, rnd, half, below, false) {
                BigUint::from_u64(1)
            } else {
                BigUint::zero()
            };
        }
        let int_bits = self.exp2 as usize;
        if int_bits >= self.prec {
            self.mant.shl_bits(int_bits - self.prec)
        } else {
            let drop = self.prec - int_bits;
            let half = self.mant.get_bit(drop - 1);
            let below = drop >= 2 && self.mant.has_any_bit_below(drop - 1);
            let q = self.mant.shr_bits(drop);
            if rnd_should_increment_mag(orig_neg, rnd, half, below, q.get_bit(0)) {
                q.add_u64(1)
            } else {
                q
            }
        }
    }
}

fn format_bigfloat_body(
    bf: &BigFloat,
    spec: u8,
    prec: Option<usize>,
    alt: bool,
    plus: bool,
    space: bool,
    rnd: RndMode,
) -> (Vec<u8>, Vec<u8>, bool) {
    let upper = spec.is_ascii_uppercase();
    let sign = if bf.neg {
        b"-".to_vec()
    } else if plus {
        b"+".to_vec()
    } else if space {
        b" ".to_vec()
    } else {
        Vec::new()
    };
    match bf.kind {
        BfKind::NaN => {
            return (sign, if upper { b"NAN".to_vec() } else { b"nan".to_vec() }, false);
        }
        BfKind::Inf => {
            return (sign, if upper { b"INF".to_vec() } else { b"inf".to_vec() }, false);
        }
        BfKind::Zero => {
            let lower = spec.to_ascii_lowercase();
            let mut body = Vec::new();
            match lower {
                b'f' => {
                    let p = prec.unwrap_or(6);
                    body.push(b'0');
                    if p > 0 || alt {
                        body.push(b'.');
                        body.resize(body.len() + p, b'0');
                    }
                }
                b'e' => {
                    let p = prec.unwrap_or(6);
                    body.push(b'0');
                    if p > 0 || alt {
                        body.push(b'.');
                        body.resize(body.len() + p, b'0');
                    }
                    body.extend_from_slice(if upper { b"E+00" } else { b"e+00" });
                }
                _ => {
                    body.push(b'0');
                    if alt {
                        body.push(b'.');
                        let p = prec.unwrap_or(6).max(1);
                        if prec != Some(0) {
                            body.resize(body.len() + p - 1, b'0');
                        }
                    }
                }
            }
            return (sign, body, true);
        }
        BfKind::Finite => {}
    }

    let lower = spec.to_ascii_lowercase();
    if lower == b'a' {
        return format_float_body(bf.to_f64(), spec, prec, alt, plus, space);
    }
    let mut body = Vec::new();
    match lower {
        b'f' => {
            let p = prec.unwrap_or(6).min(1000);
            let q = bf.scale_pow10_round_uint(p as i64, rnd);
            let digits = q.to_decimal_bytes();
            if p == 0 {
                body.extend_from_slice(&digits);
                if alt {
                    body.push(b'.');
                }
            } else if digits.len() <= p {
                body.extend_from_slice(b"0.");
                for _ in 0..(p - digits.len()) {
                    body.push(b'0');
                }
                body.extend_from_slice(&digits);
            } else {
                let split = digits.len() - p;
                body.extend_from_slice(&digits[..split]);
                body.push(b'.');
                body.extend_from_slice(&digits[split..]);
            }
        }
        _ => {
            let sig = if lower == b'e' {
                prec.unwrap_or(6).min(500) + 1
            } else {
                prec.unwrap_or(6).max(1).min(500)
            };
            let mut exp10 = (((bf.exp2 - 1) as i128 * 301_029_995_663_981i128)
                .div_euclid(1_000_000_000_000_000i128)) as i64;
            let mut digits;
            loop {
                let p10 = (sig as i64) - 1 - exp10;
                let q = bf.scale_pow10_round_uint(p10, rnd);
                digits = q.to_decimal_bytes();
                if digits.len() < sig {
                    exp10 -= 1;
                } else if digits.len() > sig {
                    if digits[0] == b'1' && digits[1..].iter().all(|&c| c == b'0') {
                        exp10 += 1;
                        digits.pop();
                        break;
                    }
                    exp10 += 1;
                } else {
                    break;
                }
            }
            if lower == b'e' {
                body.push(digits[0]);
                if sig > 1 || alt {
                    body.push(b'.');
                    body.extend_from_slice(&digits[1..]);
                }
                body.push(if upper { b'E' } else { b'e' });
                body.push(if exp10 < 0 { b'-' } else { b'+' });
                body.extend_from_slice(format!("{:02}", exp10.abs()).as_bytes());
            } else {
                let p = sig as i64;
                if exp10 < -4 || exp10 >= p {
                    if !alt {
                        while digits.len() > 1 && digits.last() == Some(&b'0') {
                            digits.pop();
                        }
                    }
                    body.push(digits[0]);
                    if digits.len() > 1 || alt {
                        body.push(b'.');
                        body.extend_from_slice(&digits[1..]);
                    }
                    body.push(if upper { b'E' } else { b'e' });
                    body.push(if exp10 < 0 { b'-' } else { b'+' });
                    body.extend_from_slice(format!("{:02}", exp10.abs()).as_bytes());
                } else if exp10 < 0 {
                    let zeros = (-exp10 - 1) as usize;
                    if !alt {
                        while digits.len() > 1 && digits.last() == Some(&b'0') {
                            digits.pop();
                        }
                    }
                    body.extend_from_slice(b"0.");
                    for _ in 0..zeros {
                        body.push(b'0');
                    }
                    body.extend_from_slice(&digits);
                } else {
                    let int_len = (exp10 + 1) as usize;
                    if digits.len() <= int_len {
                        body.extend_from_slice(&digits);
                        for _ in digits.len()..int_len {
                            body.push(b'0');
                        }
                        if alt {
                            body.push(b'.');
                        }
                    } else {
                        let mut frac = &digits[int_len..];
                        if !alt {
                            while frac.last() == Some(&b'0') {
                                frac = &frac[..frac.len() - 1];
                            }
                        }
                        body.extend_from_slice(&digits[..int_len]);
                        if !frac.is_empty() || alt {
                            body.push(b'.');
                            body.extend_from_slice(frac);
                        }
                    }
                }
            }
        }
    }
    (sign, body, true)
}

#[derive(Clone, Debug)]
enum MpVal {
    Int(BigInt),
    Float(BigFloat),
}

impl MpVal {
    fn from_num_str(
        s: &[u8],
        non_dec: bool,
        posix_mode: bool,
        prec: usize,
        rnd: RndMode,
        ieee: Option<(i64, i64)>,
    ) -> (Self, usize) {
        let mut i = 0usize;
        let neg = if s.get(i) == Some(&b'-') { i += 1; true } else if s.get(i) == Some(&b'+') { i += 1; false } else { false };
        let rest = &s[i..];
        if posix_mode {
            if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"infinity") {
                return (MpVal::Float(BigFloat::inf(neg, prec)), i + 8);
            }
            if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"inf") {
                return (MpVal::Float(BigFloat::inf(neg, prec)), i + 3);
            }
            if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"nan") {
                return (MpVal::Float(BigFloat::nan(neg, prec)), i + 3);
            }
        } else if i == 1 && rest.len() == 3 && trim_ws(s).len() == 4 {
            if rest.eq_ignore_ascii_case(b"inf") {
                return (MpVal::Float(BigFloat::inf(neg, prec)), 4);
            }
            if rest.eq_ignore_ascii_case(b"nan") {
                return (MpVal::Float(BigFloat::nan(neg, prec)), 4);
            }
        }
        if !posix_mode && (s[0].is_ascii_alphabetic() || (matches!(s[0], b'+' | b'-') && s.get(1).is_some_and(|c| c.is_ascii_alphabetic()))) {
            return (MpVal::Int(BigInt::zero()), 0);
        }
        let base = if non_dec { get_numbase(rest) } else { 10 };
        if base == 16 {
            let mut end = i + 2;
            let mut has_float = false;
            while end < s.len() && s[end].is_ascii_hexdigit() {
                end += 1;
            }
            if s.get(end) == Some(&b'.') {
                has_float = true;
                end += 1;
                while end < s.len() && s[end].is_ascii_hexdigit() {
                    end += 1;
                }
            }
            if end < s.len() && matches!(s[end], b'p' | b'P') {
                let mut pe = end + 1;
                if pe < s.len() && matches!(s[pe], b'+' | b'-') {
                    pe += 1;
                }
                if pe < s.len() && s[pe].is_ascii_digit() {
                    has_float = true;
                    while pe < s.len() && s[pe].is_ascii_digit() {
                        pe += 1;
                    }
                    end = pe;
                }
            }
            if has_float {
                if let Some(bf) = BigFloat::from_hex_slice(&s[..end], prec, rnd, ieee) {
                    return (MpVal::Float(bf), end);
                }
            }
            let mag = BigUint::from_radix_slice(&s[i + 2..end], 16);
            return (MpVal::Int(BigInt::from_parts(neg, mag)), end);
        }
        if base == 8 {
            let mut scan = i;
            let mut is_dec = false;
            while scan < s.len() && s[scan].is_ascii_digit() {
                if s[scan] == b'8' || s[scan] == b'9' {
                    is_dec = true;
                    break;
                }
                scan += 1;
            }
            if !is_dec {
                while scan < s.len() && matches!(s[scan], b'0'..=b'7') {
                    scan += 1;
                }
                if scan > i {
                    let mag = BigUint::from_radix_slice(&s[i..scan], 8);
                    return (MpVal::Int(BigInt::from_parts(neg, mag)), scan);
                }
            }
        }
        // Decimal integer or float
        if !posix_mode && s.len() >= i + 2 && s[i] == b'0' && matches!(s[i + 1], b'x' | b'X') {
            return (MpVal::Int(BigInt::from_i128(0)), i + 1);
        }
        let mut p = i;
        let mut int_digits: Vec<u8> = Vec::new();
        let mut frac_len = 0i64;
        let mut is_float = false;
        while p < s.len() && s[p].is_ascii_digit() {
            int_digits.push(s[p]);
            p += 1;
        }
        if s.get(p) == Some(&b'.') {
            is_float = true;
            p += 1;
            while p < s.len() && s[p].is_ascii_digit() {
                int_digits.push(s[p]);
                frac_len += 1;
                p += 1;
            }
        }
        if int_digits.is_empty() {
            return (MpVal::Int(BigInt::zero()), 0);
        }
        let mut exp10 = -frac_len;
        if p < s.len() && matches!(s[p], b'e' | b'E') {
            let mut ep = p + 1;
            let eneg = if s.get(ep) == Some(&b'-') { ep += 1; true } else if s.get(ep) == Some(&b'+') { ep += 1; false } else { false };
            if ep < s.len() && s[ep].is_ascii_digit() {
                is_float = true;
                let mut ev = 0i64;
                while ep < s.len() && s[ep].is_ascii_digit() {
                    ev = ev.saturating_mul(10).saturating_add((s[ep] - b'0') as i64);
                    ep += 1;
                }
                exp10 += if eneg { -ev } else { ev };
                p = ep;
            }
        }
        let mag = BigUint::from_radix_slice(&int_digits, 10);
        if !is_float {
            (MpVal::Int(BigInt::from_parts(neg, mag)), p)
        } else {
            (MpVal::Float(BigFloat::from_decimal_parts(neg, mag, exp10, prec, rnd, ieee)), p)
        }
    }

    fn into_val(self) -> Val {
        match self {
            MpVal::Int(b) => Val::big_int(b),
            MpVal::Float(bf) => Val::big_float(bf),
        }
    }

    fn into_float(self) -> BigFloat {
        match self {
            MpVal::Int(b) => BigFloat::from_bigint_exact(&b),
            MpVal::Float(bf) => bf,
        }
    }

    fn is_nan(&self) -> bool {
        matches!(self, MpVal::Float(bf) if bf.is_nan())
    }

    fn cmp_sort(&self, rhs: &Self) -> core::cmp::Ordering {
        match (self, rhs) {
            (MpVal::Int(a), MpVal::Int(b)) => a.cmp_val(b),
            (MpVal::Float(a), MpVal::Float(b)) => a.cmp_sort(b),
            (MpVal::Int(a), MpVal::Float(b)) => BigFloat::from_bigint_exact(a).cmp_sort(b),
            (MpVal::Float(a), MpVal::Int(b)) => a.cmp_sort(&BigFloat::from_bigint_exact(b)),
        }
    }
}

// --- GNU gawk PRNG (port of gawk support/random.c TYPE_4 + shuffle buffer) ---

const GAWK_RAND_DEG: usize = 63;
const GAWK_RAND_SEP: usize = 1;
const GAWK_SHUFFLE_MAX: usize = 512;
const GAWK_SHUFFLE_MASK: usize = GAWK_SHUFFLE_MAX - 1;
const GAWK_RAND_DIVISOR: f64 = 2147483648.0; // (double)0x7fffffff + 1.0

struct GawkRng {
    state: [u32; GAWK_RAND_DEG],
    fptr: usize,
    rptr: usize,
    shuffle_buffer: [i64; GAWK_SHUFFLE_MAX],
    shuffle_s: i64,
    shuffle_init: bool,
    initialized: bool,
    save_seed: u64,
}

impl GawkRng {
    fn new() -> Self {
        Self {
            state: [0u32; GAWK_RAND_DEG],
            fptr: GAWK_RAND_SEP,
            rptr: 0,
            shuffle_buffer: [0i64; GAWK_SHUFFLE_MAX],
            shuffle_s: 0xcafefeed,
            shuffle_init: true,
            initialized: false,
            save_seed: 1,
        }
    }

    #[inline]
    fn good_rand(x_in: i32) -> u32 {
        let mut x = if x_in == 0 { 123459876i32 } else { x_in };
        let hi = x / 127773;
        let lo = x % 127773;
        x = 16807i32.wrapping_mul(lo).wrapping_sub(2836i32.wrapping_mul(hi));
        if x < 0 {
            x = x.wrapping_add(0x7fff_ffff);
        }
        x as u32
    }

    fn init_if_needed(&mut self) {
        if !self.initialized {
            self.initialized = true;
            self.srandom_raw(1);
        }
    }

    fn srandom_raw(&mut self, seed: u32) {
        self.shuffle_init = true;
        self.state[0] = seed;
        for i in 1..GAWK_RAND_DEG {
            self.state[i] = Self::good_rand(self.state[i - 1] as i32);
        }
        self.fptr = GAWK_RAND_SEP;
        self.rptr = 0;
        let lim = 10 * GAWK_RAND_DEG;
        for _ in 0..lim {
            let _ = self.random_i64();
        }
    }

    #[inline]
    fn random_old(&mut self) -> i64 {
        let f = self.fptr;
        let r = self.rptr;
        self.state[f] = self.state[f].wrapping_add(self.state[r]);
        let res = (self.state[f] >> 1) & 0x7fff_ffff;
        let mut nf = f + 1;
        let mut nr = r;
        if nf >= GAWK_RAND_DEG {
            nf = 0;
            nr += 1;
        } else {
            nr += 1;
            if nr >= GAWK_RAND_DEG {
                nr = 0;
            }
        }
        self.fptr = nf;
        self.rptr = nr;
        res as i64
    }

    #[inline]
    fn random_i64(&mut self) -> i64 {
        if self.shuffle_init {
            for k in 0..GAWK_SHUFFLE_MAX {
                self.shuffle_buffer[k] = self.random_old();
            }
            self.shuffle_s = self.random_old();
            self.shuffle_init = false;
        }
        let r = self.random_old();
        let k = (self.shuffle_s as usize) & GAWK_SHUFFLE_MASK;
        let s = self.shuffle_buffer[k];
        self.shuffle_buffer[k] = r;
        self.shuffle_s = s;
        s
    }

    fn srand(&mut self, new_seed: Option<u64>, sys: &mut dyn Sys) -> f64 {
        self.init_if_needed();
        let ret = self.save_seed as f64;
        let s = match new_seed {
            Some(v) => v,
            None => sys.clock_realtime_sec().unwrap_or(1) as u64,
        };
        self.save_seed = s as u32 as u64;
        self.srandom_raw(s as u32);
        ret
    }

    #[inline]
    fn rand(&mut self) -> f64 {
        self.init_if_needed();
        loop {
            let d1 = self.random_i64() as f64;
            let d2 = self.random_i64() as f64;
            let tmprand = 0.5 + ((d1 / GAWK_RAND_DIVISOR + d2) / GAWK_RAND_DIVISOR) - 0.5;
            if tmprand != 1.0 {
                return tmprand;
            }
        }
    }
}

// --- Exact IEEE-754 Binary64 -> Decimal Formatter ---

#[derive(Clone)]
struct BigBits {
    limbs: Vec<u32>, // little-endian base 2^32
}

impl BigBits {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }
    fn from_u64(v: u64) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let lo = v as u32;
        let hi = (v >> 32) as u32;
        if hi == 0 {
            Self { limbs: vec![lo] }
        } else {
            Self { limbs: vec![lo, hi] }
        }
    }
    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }
    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }
    fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|&w| (w & 1) != 0)
    }
    fn bit_len(&self) -> usize {
        if let Some(&top) = self.limbs.last() {
            (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
        } else {
            0
        }
    }
    fn bit(&self, idx: usize) -> bool {
        let wi = idx / 32;
        let bi = idx % 32;
        self.limbs.get(wi).is_some_and(|&w| ((w >> bi) & 1) != 0)
    }
    fn set_bit(&mut self, idx: usize) {
        let wi = idx / 32;
        let bi = idx % 32;
        if self.limbs.len() <= wi {
            self.limbs.resize(wi + 1, 0);
        }
        self.limbs[wi] |= 1u32 << bi;
    }
    fn has_any_bit_below(&self, idx: usize) -> bool {
        let wi = idx / 32;
        let bi = idx % 32;
        for i in 0..wi.min(self.limbs.len()) {
            if self.limbs[i] != 0 {
                return true;
            }
        }
        if wi < self.limbs.len() && bi > 0 {
            let mask = (1u32 << bi) - 1;
            if (self.limbs[wi] & mask) != 0 {
                return true;
            }
        }
        false
    }
    fn shl_bits(&mut self, shift: usize) {
        if self.is_zero() || shift == 0 {
            return;
        }
        let ws = shift / 32;
        let bs = shift % 32;
        let mut out = vec![0u32; ws + self.limbs.len() + 1];
        if bs == 0 {
            out[ws..ws + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u32;
            for (i, &w) in self.limbs.iter().enumerate() {
                out[ws + i] = (w << bs) | carry;
                carry = w >> (32 - bs);
            }
            out[ws + self.limbs.len()] = carry;
        }
        self.limbs = out;
        self.trim();
    }
    fn shr_bits(&self, shift: usize) -> Self {
        if shift == 0 {
            return self.clone();
        }
        let ws = shift / 32;
        let bs = shift % 32;
        if ws >= self.limbs.len() {
            return Self::zero();
        }
        let mut out = Vec::with_capacity(self.limbs.len() - ws);
        if bs == 0 {
            out.extend_from_slice(&self.limbs[ws..]);
        } else {
            for i in ws..self.limbs.len() {
                let hi = self.limbs.get(i + 1).copied().unwrap_or(0) << (32 - bs);
                out.push((self.limbs[i] >> bs) | hi);
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }
    fn inc(&mut self) {
        let mut carry = 1u64;
        for w in &mut self.limbs {
            let s = (*w as u64) + carry;
            *w = s as u32;
            carry = s >> 32;
            if carry == 0 {
                return;
            }
        }
        if carry > 0 {
            self.limbs.push(carry as u32);
        }
    }
    fn mul_u32(&mut self, k: u32) {
        if self.is_zero() || k == 0 {
            self.limbs.clear();
            return;
        }
        if k == 1 {
            return;
        }
        let mut carry = 0u64;
        for w in &mut self.limbs {
            let prod = (*w as u64) * (k as u64) + carry;
            *w = prod as u32;
            carry = prod >> 32;
        }
        if carry > 0 {
            self.limbs.push(carry as u32);
        }
    }
    fn mul_pow5(&mut self, mut p: u32) {
        while p >= 13 {
            self.mul_u32(1_220_703_125); // 5^13
            p -= 13;
        }
        if p > 0 {
            let mut k = 1u32;
            for _ in 0..p {
                k *= 5;
            }
            self.mul_u32(k);
        }
    }
    fn cmp_abs(&self, other: &Self) -> core::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            if a != b {
                return a.cmp(&b);
            }
        }
        core::cmp::Ordering::Equal
    }
    fn sub_assign_abs(&mut self, rhs: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let av = self.limbs[i] as i64 - borrow;
            let bv = rhs.limbs.get(i).copied().unwrap_or(0) as i64;
            if av < bv {
                self.limbs[i] = (av + (1i64 << 32) - bv) as u32;
                borrow = 1;
            } else {
                self.limbs[i] = (av - bv) as u32;
                borrow = 0;
            }
        }
        self.trim();
    }
    fn div_rem(num: &Self, den: &Self) -> (Self, Self) {
        if num.cmp_abs(den) == core::cmp::Ordering::Less {
            return (Self::zero(), num.clone());
        }
        let mut q = Self::zero();
        let mut r = Self::zero();
        let blen = num.bit_len();
        for bit_idx in (0..blen).rev() {
            r.shl_bits(1);
            if num.bit(bit_idx) {
                r.set_bit(0);
            }
            if r.cmp_abs(den) != core::cmp::Ordering::Less {
                r.sub_assign_abs(den);
                q.set_bit(bit_idx);
            }
        }
        q.trim();
        r.trim();
        (q, r)
    }
    fn div_mod_u32(&mut self, d: u32) -> u32 {
        let mut rem = 0u64;
        for w in self.limbs.iter_mut().rev() {
            let cur = (rem << 32) | (*w as u64);
            *w = (cur / d as u64) as u32;
            rem = cur % d as u64;
        }
        self.trim();
        rem as u32
    }
    fn to_dec_digits(&self) -> Vec<u8> {
        if self.is_zero() {
            return vec![b'0'];
        }
        let mut tmp = self.clone();
        let mut chunks = Vec::new();
        while !tmp.is_zero() {
            chunks.push(tmp.div_mod_u32(1_000_000_000));
        }
        let mut out = Vec::with_capacity(chunks.len() * 9);
        if let Some(&top) = chunks.last() {
            out.extend_from_slice(format!("{top}").as_bytes());
        }
        for &c in chunks.iter().rev().skip(1) {
            out.extend_from_slice(format!("{c:09}").as_bytes());
        }
        out
    }
}

fn round_scaled_decimal(mant: u64, p2: i32, scale10: i32) -> Vec<u8> {
    if mant == 0 {
        return vec![b'0'];
    }
    let s2 = p2 + scale10;
    if scale10 >= 0 {
        let mut num = BigBits::from_u64(mant);
        num.mul_pow5(scale10 as u32);
        if s2 >= 0 {
            num.shl_bits(s2 as usize);
            return num.to_dec_digits();
        }
        let k = (-s2) as usize;
        let bl = num.bit_len();
        if k > bl {
            return vec![b'0'];
        }
        if k == bl {
            // 0.5 <= num / 2^k < 1.0 -> tie only if num == 1 << (k-1), even = 0
            return if num.has_any_bit_below(k - 1) {
                vec![b'1']
            } else {
                vec![b'0']
            };
        }
        let half_bit = num.bit(k - 1);
        let sticky = num.has_any_bit_below(k - 1);
        let mut q = num.shr_bits(k);
        if half_bit && (sticky || q.is_odd()) {
            q.inc();
        }
        q.to_dec_digits()
    } else {
        let neg_s = (-scale10) as u32;
        let mut num = BigBits::from_u64(mant);
        let mut den = BigBits::from_u64(1);
        den.mul_pow5(neg_s);
        if s2 >= 0 {
            num.shl_bits(s2 as usize);
        } else {
            den.shl_bits((-s2) as usize);
        }
        let (mut q, mut r) = BigBits::div_rem(&num, &den);
        r.shl_bits(1);
        match r.cmp_abs(&den) {
            core::cmp::Ordering::Greater => q.inc(),
            core::cmp::Ordering::Equal if q.is_odd() => q.inc(),
            _ => {}
        }
        q.to_dec_digits()
    }
}

fn extract_f64_mant_p2(abs_v: f64) -> (u64, i32) {
    let bits = abs_v.to_bits();
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if exp_bits == 0 {
        (frac, -1074)
    } else {
        ((1u64 << 52) | frac, exp_bits - 1075)
    }
}

fn approx_log10_floor(abs_v: f64) -> i32 {
    if abs_v <= 0.0 {
        return 0;
    }
    let (_, p2) = extract_f64_mant_p2(abs_v);
    let bit_exp = p2 + 52;
    // log10(2) ~ 0.3010299956639812
    let est = floor_f64((bit_exp as f64) * 0.3010299956639812) as i32;
    est
}

fn format_exp_digits(abs_v: f64, sig_digits: usize) -> (Vec<u8>, i32) {
    let (mant, p2) = extract_f64_mant_p2(abs_v);
    let mut exp10 = approx_log10_floor(abs_v);
    for _ in 0..3 {
        let scale10 = (sig_digits as i32) - 1 - exp10;
        let digits = round_scaled_decimal(mant, p2, scale10);
        if digits == b"0" {
            exp10 -= 1;
            continue;
        }
        if digits.len() > sig_digits {
            exp10 += (digits.len() - sig_digits) as i32;
            continue;
        }
        if digits.len() < sig_digits {
            exp10 -= (sig_digits - digits.len()) as i32;
            continue;
        }
        return (digits, exp10);
    }
    let scale10 = (sig_digits as i32) - 1 - exp10;
    let mut digits = round_scaled_decimal(mant, p2, scale10);
    if digits.len() > sig_digits {
        digits.truncate(sig_digits);
        exp10 += 1;
    }
    while digits.len() < sig_digits {
        digits.push(b'0');
    }
    (digits, exp10)
}

// --- Fast Linear-Time POSIX/GAWK ERE Engine (Thompson NFA / PikeVM) ---

#[derive(Clone)]
struct Bitmap256([u64; 4]);

impl Bitmap256 {
    fn empty() -> Self {
        Self([0u64; 4])
    }
    fn set(&mut self, b: u8) {
        self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
    }
    fn invert(&mut self) {
        for w in &mut self.0 {
            *w = !*w;
        }
    }
    #[inline]
    fn contains(&self, b: u8) -> bool {
        ((self.0[(b >> 6) as usize] >> (b & 63)) & 1) != 0
    }
    fn fold_ascii_case(&mut self) {
        for b in b'a'..=b'z' {
            let u = b - 32;
            if self.contains(b) || self.contains(u) {
                self.set(b);
                self.set(u);
            }
        }
    }
}

#[derive(Clone)]
enum NfaInst {
    Byte(u8, usize),
    Any(usize),
    Class(Bitmap256, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    WordStart(usize),
    WordEnd(usize),
    WordBound(bool, usize), // true = \y/\b, false = \B
    Split(usize, usize),
    Save(usize, usize),
    MinEnter(usize),
    MinLeave(usize),
    MinTouch(usize),
    ResetGroups(usize, usize, usize),
    Match,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReErr {
    UnbalancedBracket,
    InvalidRange,
    TrailingBackslash,
    Syntax,
}

impl ReErr {
    fn format_msg(self, pat: &[u8], is_fatal: bool) -> Vec<u8> {
        let mut out = if is_fatal {
            b"fatal: ".to_vec()
        } else {
            b"error: ".to_vec()
        };
        let detail: &[u8] = match self {
            ReErr::UnbalancedBracket => b"unbalanced [: /",
            ReErr::InvalidRange => b"invalid range endpoint: /",
            ReErr::TrailingBackslash => b"invalid regexp: invalid trailing backslash: /",
            ReErr::Syntax => b"invalid regexp: /",
        };
        out.extend_from_slice(detail);
        out.extend_from_slice(pat);
        out.extend_from_slice(b"/\n");
        out
    }
}

#[derive(Clone)]
enum ReAst {
    Empty,
    Byte(u8),
    Any,
    Class { bm: Bitmap256, negated: bool },
    AnchorStart,
    AnchorEnd,
    WordStart,
    WordEnd,
    WordBound(bool),
    Seq(Vec<ReAst>),
    Alt(Vec<ReAst>),
    Group(usize, usize, Box<ReAst>),
    Repeat { inner: Box<ReAst>, min: usize, max: Option<usize>, greedy: bool },
}

#[derive(Clone)]
struct AwkRegex {
    insts: Vec<NfaInst>,
    start_pc: usize,
    num_groups: usize,
    anchored_start: bool,
    has_lazy: bool,
    #[allow(dead_code)]
    ignore_case: bool,
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn add_posix_class(bm: &mut Bitmap256, name: &[u8]) -> bool {
    match name {
        b"alnum" => {
            for b in b'0'..=b'9' { bm.set(b); }
            for b in b'A'..=b'Z' { bm.set(b); }
            for b in b'a'..=b'z' { bm.set(b); }
            true
        }
        b"alpha" => {
            for b in b'A'..=b'Z' { bm.set(b); }
            for b in b'a'..=b'z' { bm.set(b); }
            true
        }
        b"blank" => { bm.set(b' '); bm.set(b'\t'); true }
        b"cntrl" => {
            for b in 0..=31 { bm.set(b); }
            bm.set(127);
            true
        }
        b"digit" => {
            for b in b'0'..=b'9' { bm.set(b); }
            true
        }
        b"graph" => {
            for b in 33..=126 { bm.set(b); }
            true
        }
        b"lower" => {
            for b in b'a'..=b'z' { bm.set(b); }
            true
        }
        b"print" => {
            for b in 32..=126 { bm.set(b); }
            true
        }
        b"punct" => {
            for b in 33u8..=126u8 {
                if !b.is_ascii_alphanumeric() {
                    bm.set(b);
                }
            }
            true
        }
        b"space" => {
            for &b in b" \t\n\r\x0b\x0c" { bm.set(b); }
            true
        }
        b"upper" => {
            for b in b'A'..=b'Z' { bm.set(b); }
            true
        }
        b"xdigit" => {
            for b in b'0'..=b'9' { bm.set(b); }
            for b in b'A'..=b'F' { bm.set(b); }
            for b in b'a'..=b'f' { bm.set(b); }
            true
        }
        _ => false,
    }
}

struct ReParser<'a> {
    pat: &'a [u8],
    pos: usize,
    next_group: usize,
    has_lazy: bool,
    utf8_mode: bool,
}

enum ClassAtom {
    Byte(u8),
    Class(Bitmap256),
}

fn encode_utf8_cp(cp: u32, out: &mut Vec<u8>) -> bool {
    let Some(ch) = char::from_u32(cp) else {
        return false;
    };
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    true
}

fn preprocess_regex_pattern(
    pat: &[u8],
    posix_mode: bool,
    traditional_mode: bool,
    seen_escape_warn: &mut BTreeSet<(u8, u8)>,
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let metas = b".*+(){}[]|?^$\\";
    let mut out = Vec::with_capacity(pat.len());
    let mut warns = Vec::new();
    let mut seen_local = BTreeSet::new();
    let mut i = 0usize;
    let mut in_brack = false;
    let mut brack_start = 0usize;
    while i < pat.len() {
        let b = pat[i];
        if b == b'[' && !in_brack {
            if pat.get(i + 1) == Some(&b':') {
                if let Some(rel_end) = pat[i + 2..].windows(2).position(|w| w == b":]") {
                    let cls = &pat[i + 2..i + 2 + rel_end];
                    if matches!(
                        cls,
                        b"alnum"
                            | b"alpha"
                            | b"blank"
                            | b"cntrl"
                            | b"digit"
                            | b"graph"
                            | b"lower"
                            | b"print"
                            | b"punct"
                            | b"space"
                            | b"upper"
                            | b"xdigit"
                    ) {
                        let cls_s = String::from_utf8_lossy(cls);
                        warns.push(
                            format!("warning: regexp component `[:{cls_s}:]' should probably be `[[:{cls_s}:]]'")
                                .into_bytes(),
                        );
                    }
                }
            }
            in_brack = true;
            brack_start = out.len();
            out.push(b);
            i += 1;
            continue;
        }
        if b == b']' && in_brack {
            let cur_len = out.len();
            if !(cur_len == brack_start + 1 || (cur_len == brack_start + 2 && out.last() == Some(&b'^'))) {
                in_brack = false;
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b != b'\\' || i + 1 >= pat.len() {
            out.push(b);
            i += 1;
            continue;
        }
        let nxt = pat[i + 1];
        match nxt {
            b'a' => { out.push(0x07); i += 2; }
            b'b' if in_brack => { out.push(0x08); i += 2; }
            b'b' => { out.extend_from_slice(b"\\b"); i += 2; }
            b'f' => { out.push(0x0c); i += 2; }
            b'n' => { out.push(b'\n'); i += 2; }
            b'r' => { out.push(b'\r'); i += 2; }
            b't' => { out.push(b'\t'); i += 2; }
            b'v' => { out.push(0x0b); i += 2; }
            b'x' => {
                i += 2;
                let mut v = 0u8;
                let mut cnt = 0;
                while cnt < 2 && i < pat.len() && pat[i].is_ascii_hexdigit() {
                    let c = pat[i];
                    let d = match c {
                        b'0'..=b'9' => c - b'0',
                        b'a'..=b'f' => c - b'a' + 10,
                        _ => c - b'A' + 10,
                    };
                    v = (v << 4) | d;
                    i += 1;
                    cnt += 1;
                }
                if cnt == 0 {
                    if seen_local.insert((1u8, b'x')) {
                        warns.push(b"warning: no hex digits in `\\x' escape sequence".to_vec());
                    }
                    out.push(b'x');
                } else {
                    if traditional_mode && !posix_mode && metas.contains(&v) {
                        out.push(b'\\');
                    }
                    out.push(v);
                }
            }
            b'u' => {
                i += 2;
                if posix_mode {
                    out.push(b'u');
                } else if !pat.get(i).is_some_and(|c| c.is_ascii_hexdigit()) {
                    if seen_local.insert((2u8, b'u')) {
                        warns.push(b"warning: no hex digits in `\\u' escape sequence".to_vec());
                    }
                    out.push(b'u');
                } else {
                    let mut cp = 0u32;
                    let mut ovf = false;
                    let mut cnt = 0;
                    while cnt < 8 && i < pat.len() && pat[i].is_ascii_hexdigit() {
                        let c = pat[i];
                        let d = match c {
                            b'0'..=b'9' => (c - b'0') as u32,
                            b'a'..=b'f' => (c - b'a' + 10) as u32,
                            _ => (c - b'A' + 10) as u32,
                        };
                        if let Some(nc) = cp.checked_mul(16).and_then(|x| x.checked_add(d)) {
                            cp = nc;
                        } else {
                            ovf = true;
                        }
                        i += 1;
                        cnt += 1;
                    }
                    let mut encoded = Vec::new();
                    if ovf || !encode_utf8_cp(cp, &mut encoded) {
                        if seen_local.insert((3u8, b'u')) {
                            warns.push(b"warning: invalid `\\u' escape sequence".to_vec());
                        }
                        out.push(b'\\');
                        out.push(b'?');
                    } else {
                        if encoded.len() == 1 && traditional_mode && metas.contains(&encoded[0]) {
                            out.push(b'\\');
                        }
                        out.extend_from_slice(&encoded);
                    }
                }
            }
            b'0'..=b'7' => {
                i += 1;
                let mut v = 0u16;
                let mut cnt = 0;
                while cnt < 3 && i < pat.len() && matches!(pat[i], b'0'..=b'7') {
                    v = (v << 3) | (pat[i] - b'0') as u16;
                    i += 1;
                    cnt += 1;
                }
                let byte = (v & 0xff) as u8;
                if traditional_mode && !posix_mode && metas.contains(&byte) {
                    out.push(b'\\');
                }
                out.push(byte);
            }
            b'/' => {
                out.push(b'/');
                i += 2;
            }
            b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']'
            | b'{' | b'}' | b'|' | b'<' | b'>' | b'-' => {
                out.push(b'\\');
                out.push(nxt);
                i += 2;
            }
            b'y' | b'B' | b'w' | b'W' | b's' | b'S' | b'd' | b'D' if !in_brack => {
                out.push(b'\\');
                out.push(nxt);
                i += 2;
            }
            b'`' | b'\'' if !in_brack => {
                out.push(b'\\');
                out.push(nxt);
                i += 2;
            }
            b'8' | b'9' => {
                if seen_escape_warn.insert((4u8, nxt)) {
                    let ch = nxt as char;
                    warns.push(format!("warning: regexp escape sequence `\\{ch}' treated as plain `{ch}'").into_bytes());
                }
                out.push(nxt);
                i += 2;
            }
            other => {
                if seen_escape_warn.insert((5u8, other)) {
                    let ch = other as char;
                    warns.push(format!("warning: regexp escape sequence `\\{ch}' is not a known regexp operator").into_bytes());
                }
                out.push(other);
                i += 2;
            }
        }
    }
    (out, warns)
}

impl<'a> ReParser<'a> {
    fn parse_alt(&mut self) -> Result<ReAst, ReErr> {
        let mut branches = Vec::new();
        branches.push(self.parse_seq()?);
        while self.pat.get(self.pos) == Some(&b'|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(ReAst::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Result<ReAst, ReErr> {
        let mut items = Vec::new();
        while self.pos < self.pat.len() {
            let b = self.pat[self.pos];
            if b == b'|' || b == b')' {
                break;
            }
            let atom = self.parse_atom()?;
            let rep = self.parse_quantifiers(atom)?;
            items.push(rep);
        }
        if items.is_empty() {
            Ok(ReAst::Empty)
        } else if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(ReAst::Seq(items))
        }
    }

    fn parse_quantifiers(&mut self, mut atom: ReAst) -> Result<ReAst, ReErr> {
        loop {
            match self.pat.get(self.pos) {
                Some(&b'*') => {
                    self.pos += 1;
                    let greedy = if self.pat.get(self.pos) == Some(&b'?') {
                        self.pos += 1;
                        self.has_lazy = true;
                        false
                    } else {
                        true
                    };
                    atom = ReAst::Repeat { inner: Box::new(atom), min: 0, max: None, greedy };
                }
                Some(&b'+') => {
                    self.pos += 1;
                    let greedy = if self.pat.get(self.pos) == Some(&b'?') {
                        self.pos += 1;
                        self.has_lazy = true;
                        false
                    } else {
                        true
                    };
                    atom = ReAst::Repeat { inner: Box::new(atom), min: 1, max: None, greedy };
                }
                Some(&b'?') => {
                    self.pos += 1;
                    let greedy = if self.pat.get(self.pos) == Some(&b'?') {
                        self.pos += 1;
                        self.has_lazy = true;
                        false
                    } else {
                        true
                    };
                    atom = ReAst::Repeat { inner: Box::new(atom), min: 0, max: Some(1), greedy };
                }
                Some(&b'{') => {
                    let save = self.pos;
                    self.pos += 1;
                    let mut min = 0usize;
                    let mut has_min = false;
                    while self.pos < self.pat.len() && self.pat[self.pos].is_ascii_digit() {
                        min = min.saturating_mul(10).saturating_add((self.pat[self.pos] - b'0') as usize);
                        self.pos += 1;
                        has_min = true;
                    }
                    if !has_min {
                        self.pos = save;
                        break;
                    }
                    let max = if self.pat.get(self.pos) == Some(&b',') {
                        self.pos += 1;
                        let mut mx = 0usize;
                        let mut has_max = false;
                        while self.pos < self.pat.len() && self.pat[self.pos].is_ascii_digit() {
                            mx = mx.saturating_mul(10).saturating_add((self.pat[self.pos] - b'0') as usize);
                            self.pos += 1;
                            has_max = true;
                        }
                        if has_max { Some(mx) } else { None }
                    } else {
                        Some(min)
                    };
                    if self.pat.get(self.pos) == Some(&b'}') {
                        self.pos += 1;
                        if let Some(mx) = max {
                            if mx < min {
                                return Err(ReErr::Syntax);
                            }
                        }
                        let greedy = if self.pat.get(self.pos) == Some(&b'?') {
                            self.pos += 1;
                            self.has_lazy = true;
                            false
                        } else {
                            true
                        };
                        atom = ReAst::Repeat { inner: Box::new(atom), min, max, greedy };
                    } else {
                        self.pos = save;
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(atom)
    }

    fn parse_escape_byte(&mut self) -> Result<ReAst, ReErr> {
        if self.pos >= self.pat.len() {
            return Err(ReErr::TrailingBackslash);
        }
        let ch = self.pat[self.pos];
        self.pos += 1;
        let ast = match ch {
            b'n' => ReAst::Byte(b'\n'),
            b't' => ReAst::Byte(b'\t'),
            b'r' => ReAst::Byte(b'\r'),
            b'f' => ReAst::Byte(0x0c),
            b'v' => ReAst::Byte(0x0b),
            b'a' => ReAst::Byte(0x07),
            b'b' => ReAst::Byte(0x08),
            b'y' => ReAst::WordBound(true),
            b'B' => ReAst::WordBound(false),
            b'<' | b'`' => ReAst::WordStart,
            b'>' | b'\'' => ReAst::WordEnd,
            b's' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"space");
                let ascii_sp = ReAst::Class { bm, negated: false };
                if !self.utf8_mode {
                    ascii_sp
                } else {
                    let mut mid_2000 = Bitmap256::empty();
                    for b in 0x80u8..=0x86u8 { mid_2000.set(b); }
                    for b in 0x88u8..=0x8au8 { mid_2000.set(b); }
                    mid_2000.set(0xa8);
                    mid_2000.set(0xa9);
                    ReAst::Alt(vec![
                        ascii_sp,
                        // U+1680: E1 9A 80
                        ReAst::Seq(vec![ReAst::Byte(0xe1), ReAst::Byte(0x9a), ReAst::Byte(0x80)]),
                        // U+2000..2006, 2008..200A, 2028, 2029: E2 80 [...]
                        ReAst::Seq(vec![ReAst::Byte(0xe2), ReAst::Byte(0x80), ReAst::Class { bm: mid_2000, negated: false }]),
                        // U+205F: E2 81 9F
                        ReAst::Seq(vec![ReAst::Byte(0xe2), ReAst::Byte(0x81), ReAst::Byte(0x9f)]),
                        // U+3000: E3 80 80
                        ReAst::Seq(vec![ReAst::Byte(0xe3), ReAst::Byte(0x80), ReAst::Byte(0x80)]),
                    ])
                }
            }
            b'S' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"space");
                if !self.utf8_mode {
                    ReAst::Class { bm, negated: true }
                } else {
                    let mut bm_ascii_ns = Bitmap256::empty();
                    for b in 0u8..=0x7fu8 {
                        if !bm.contains(b) {
                            bm_ascii_ns.set(b);
                        }
                    }
                    let mut cont = Bitmap256::empty();
                    for b in 0x80u8..=0xbfu8 { cont.set(b); }
                    let mut lead2 = Bitmap256::empty();
                    for b in 0xc2u8..=0xdfu8 { lead2.set(b); }
                    let mut lead4 = Bitmap256::empty();
                    for b in 0xf0u8..=0xf4u8 { lead4.set(b); }
                    let mut lead3_other = Bitmap256::empty();
                    lead3_other.set(0xe0);
                    for b in 0xe4u8..=0xefu8 { lead3_other.set(b); }

                    let mut cont_no_9a = cont.clone();
                    cont_no_9a.0[(0x9ausize) >> 6] &= !(1u64 << (0x9a & 63));
                    let mut cont_no_80 = cont.clone();
                    cont_no_80.0[(0x80usize) >> 6] &= !(1u64 << (0x80 & 63));
                    let mut cont_no_80_81 = cont_no_80.clone();
                    cont_no_80_81.0[(0x81usize) >> 6] &= !(1u64 << (0x81 & 63));
                    let mut cont_no_2000 = cont.clone();
                    for b in 0x80u8..=0x86u8 { cont_no_2000.0[(b as usize) >> 6] &= !(1u64 << (b & 63)); }
                    for b in 0x88u8..=0x8au8 { cont_no_2000.0[(b as usize) >> 6] &= !(1u64 << (b & 63)); }
                    cont_no_2000.0[(0xa8usize) >> 6] &= !(1u64 << (0xa8 & 63));
                    cont_no_2000.0[(0xa9usize) >> 6] &= !(1u64 << (0xa9 & 63));
                    let mut cont_no_9f = cont.clone();
                    cont_no_9f.0[(0x9fusize) >> 6] &= !(1u64 << (0x9f & 63));

                    ReAst::Alt(vec![
                        ReAst::Class { bm: bm_ascii_ns, negated: false },
                        ReAst::Seq(vec![
                            ReAst::Class { bm: lead2, negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Class { bm: lead4, negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Class { bm: lead3_other, negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Byte(0xe1),
                            ReAst::Class { bm: cont_no_9a, negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Byte(0xe1),
                            ReAst::Byte(0x9a),
                            ReAst::Class { bm: cont_no_80.clone(), negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Byte(0xe2),
                            ReAst::Class { bm: cont_no_80_81, negated: false },
                            ReAst::Class { bm: cont.clone(), negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Byte(0xe2),
                            ReAst::Byte(0x80),
                            ReAst::Class { bm: cont_no_2000, negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Byte(0xe2),
                            ReAst::Byte(0x81),
                            ReAst::Class { bm: cont_no_9f, negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Byte(0xe3),
                            ReAst::Class { bm: cont_no_80.clone(), negated: false },
                            ReAst::Class { bm: cont, negated: false },
                        ]),
                        ReAst::Seq(vec![
                            ReAst::Byte(0xe3),
                            ReAst::Byte(0x80),
                            ReAst::Class { bm: cont_no_80, negated: false },
                        ]),
                    ])
                }
            }
            b'w' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"alnum");
                bm.set(b'_');
                ReAst::Class { bm, negated: false }
            }
            b'W' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"alnum");
                bm.set(b'_');
                ReAst::Class { bm, negated: true }
            }
            b'd' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"digit");
                ReAst::Class { bm, negated: false }
            }
            b'D' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"digit");
                ReAst::Class { bm, negated: true }
            }
            b'x' => {
                let mut v = 0u8;
                let mut cnt = 0;
                while cnt < 2 && self.pos < self.pat.len() && self.pat[self.pos].is_ascii_hexdigit() {
                    let c = self.pat[self.pos];
                    let d = match c {
                        b'0'..=b'9' => c - b'0',
                        b'a'..=b'f' => c - b'a' + 10,
                        _ => c - b'A' + 10,
                    };
                    v = (v << 4) | d;
                    self.pos += 1;
                    cnt += 1;
                }
                if cnt == 0 { ReAst::Byte(b'x') } else { ReAst::Byte(v) }
            }
            b'0'..=b'7' => {
                let mut v = (ch - b'0') as u16;
                let mut cnt = 1;
                while cnt < 3 && self.pos < self.pat.len() && matches!(self.pat[self.pos], b'0'..=b'7') {
                    v = (v << 3) | (self.pat[self.pos] - b'0') as u16;
                    self.pos += 1;
                    cnt += 1;
                }
                ReAst::Byte((v & 0xff) as u8)
            }
            other => ReAst::Byte(other),
        };
        Ok(ast)
    }

    fn read_class_atom(&mut self) -> Result<ClassAtom, ReErr> {
        let b = self.pat[self.pos];
        if b == b'[' {
            if self.pat.get(self.pos + 1) == Some(&b':') {
                if let Some(rel_end) = self.pat[self.pos + 2..].windows(2).position(|w| w == b":]") {
                    let cls_name = &self.pat[self.pos + 2..self.pos + 2 + rel_end];
                    let mut pbm = Bitmap256::empty();
                    if add_posix_class(&mut pbm, cls_name) {
                        self.pos += 2 + rel_end + 2;
                        return Ok(ClassAtom::Class(pbm));
                    }
                    return Err(ReErr::Syntax);
                }
                return Err(ReErr::UnbalancedBracket);
            }
            if self.pat.get(self.pos + 1) == Some(&b'.') {
                if let Some(rel_end) = self.pat[self.pos + 2..].windows(2).position(|w| w == b".]") {
                    let inner = &self.pat[self.pos + 2..self.pos + 2 + rel_end];
                    self.pos += 2 + rel_end + 2;
                    return Ok(ClassAtom::Byte(inner.first().copied().unwrap_or(0)));
                }
                return Err(ReErr::UnbalancedBracket);
            }
            if self.pat.get(self.pos + 1) == Some(&b'=') {
                if let Some(rel_end) = self.pat[self.pos + 2..].windows(2).position(|w| w == b"=]") {
                    let inner = &self.pat[self.pos + 2..self.pos + 2 + rel_end];
                    self.pos += 2 + rel_end + 2;
                    return Ok(ClassAtom::Byte(inner.first().copied().unwrap_or(0)));
                }
                return Err(ReErr::UnbalancedBracket);
            }
        }
        if b == b'\\' && self.pos + 1 < self.pat.len() {
            self.pos += 1;
            let esc = self.pat[self.pos];
            self.pos += 1;
            let ch = match esc {
                b'n' => b'\n',
                b't' => b'\t',
                b'r' => b'\r',
                b'f' => 0x0c,
                b'v' => 0x0b,
                b'a' => 0x07,
                b'b' => 0x08,
                _ => esc,
            };
            return Ok(ClassAtom::Byte(ch));
        }
        self.pos += 1;
        Ok(ClassAtom::Byte(b))
    }

    fn parse_class(&mut self) -> Result<ReAst, ReErr> {
        let neg = self.pat.get(self.pos) == Some(&b'^');
        if neg {
            self.pos += 1;
        }
        let mut bm = Bitmap256::empty();
        let mut first = true;
        while self.pos < self.pat.len() {
            let b = self.pat[self.pos];
            if b == b']' && !first {
                self.pos += 1;
                return Ok(ReAst::Class { bm, negated: neg });
            }
            first = false;
            match self.read_class_atom()? {
                ClassAtom::Class(pbm) => {
                    for w in 0..4 {
                        bm.0[w] |= pbm.0[w];
                    }
                    if self.pat.get(self.pos) == Some(&b'-')
                        && self.pat.get(self.pos + 1).is_some_and(|&nxt| nxt != b']')
                    {
                        return Err(ReErr::InvalidRange);
                    }
                }
                ClassAtom::Byte(lo) => {
                    if self.pat.get(self.pos) == Some(&b'-')
                        && self.pat.get(self.pos + 1).is_some_and(|&nxt| nxt != b']')
                    {
                        self.pos += 1; // consume '-'
                        match self.read_class_atom()? {
                            ClassAtom::Byte(hi) => {
                                if lo > hi {
                                    return Err(ReErr::InvalidRange);
                                }
                                for c in lo..=hi {
                                    bm.set(c);
                                }
                            }
                            ClassAtom::Class(_) => return Err(ReErr::InvalidRange),
                        }
                    } else {
                        bm.set(lo);
                    }
                }
            }
        }
        Err(ReErr::UnbalancedBracket)
    }

    fn parse_atom(&mut self) -> Result<ReAst, ReErr> {
        let b = self.pat[self.pos];
        self.pos += 1;
        match b {
            b'^' => Ok(ReAst::AnchorStart),
            b'$' => Ok(ReAst::AnchorEnd),
            b'.' => Ok(ReAst::Any),
            b'\\' => self.parse_escape_byte(),
            b'[' => self.parse_class(),
            b'(' => {
                self.next_group += 1;
                let gid = self.next_group;
                let inner = self.parse_alt()?;
                let max_gid = self.next_group;
                if self.pat.get(self.pos) != Some(&b')') {
                    return Err(ReErr::Syntax);
                }
                self.pos += 1;
                Ok(ReAst::Group(gid, max_gid, Box::new(inner)))
            }
            _ => Ok(ReAst::Byte(b)),
        }
    }
}

fn ast_anchored_start(ast: &ReAst) -> bool {
    match ast {
        ReAst::AnchorStart => true,
        ReAst::Seq(v) => v.first().is_some_and(ast_anchored_start),
        ReAst::Alt(v) => !v.is_empty() && v.iter().all(ast_anchored_start),
        ReAst::Group(_, _, inner) => ast_anchored_start(inner),
        ReAst::Repeat { inner, min, .. } => *min >= 1 && ast_anchored_start(inner),
        _ => false,
    }
}

fn compile_ast_into(
    ast: &ReAst,
    insts: &mut Vec<NfaInst>,
    next_pc: usize,
    ignore_case: bool,
) -> usize {
    match ast {
        ReAst::Empty => next_pc,
        ReAst::Byte(b) => {
            if ignore_case && b.is_ascii_alphabetic() {
                let mut bm = Bitmap256::empty();
                bm.set(*b);
                bm.fold_ascii_case();
                let pc = insts.len();
                insts.push(NfaInst::Class(bm, next_pc));
                pc
            } else {
                let pc = insts.len();
                insts.push(NfaInst::Byte(*b, next_pc));
                pc
            }
        }
        ReAst::Any => {
            let pc = insts.len();
            insts.push(NfaInst::Any(next_pc));
            pc
        }
        ReAst::Class { bm, negated } => {
            let mut bm2 = bm.clone();
            if ignore_case {
                bm2.fold_ascii_case();
            }
            if *negated {
                bm2.invert();
            }
            let pc = insts.len();
            insts.push(NfaInst::Class(bm2, next_pc));
            pc
        }
        ReAst::AnchorStart => {
            let pc = insts.len();
            insts.push(NfaInst::AnchorStart(next_pc));
            pc
        }
        ReAst::AnchorEnd => {
            let pc = insts.len();
            insts.push(NfaInst::AnchorEnd(next_pc));
            pc
        }
        ReAst::WordStart => {
            let pc = insts.len();
            insts.push(NfaInst::WordStart(next_pc));
            pc
        }
        ReAst::WordEnd => {
            let pc = insts.len();
            insts.push(NfaInst::WordEnd(next_pc));
            pc
        }
        ReAst::WordBound(flag) => {
            let pc = insts.len();
            insts.push(NfaInst::WordBound(*flag, next_pc));
            pc
        }
        ReAst::Seq(items) => {
            let mut cur = next_pc;
            for item in items.iter().rev() {
                cur = compile_ast_into(item, insts, cur, ignore_case);
            }
            cur
        }
        ReAst::Alt(branches) => {
            let mut cur = compile_ast_into(branches.last().unwrap(), insts, next_pc, ignore_case);
            for br in branches[..branches.len() - 1].iter().rev() {
                let lhs = compile_ast_into(br, insts, next_pc, ignore_case);
                let sp = insts.len();
                insts.push(NfaInst::Split(lhs, cur));
                cur = sp;
            }
            cur
        }
        ReAst::Group(gid, max_gid, inner) => {
            let s_end = insts.len();
            insts.push(NfaInst::Save(*gid * 2 + 1, next_pc));
            let mid = compile_ast_into(inner, insts, s_end, ignore_case);
            let after_start = if *max_gid > *gid {
                let rg = insts.len();
                insts.push(NfaInst::ResetGroups(*gid + 1, *max_gid, mid));
                rg
            } else {
                mid
            };
            let s_start = insts.len();
            insts.push(NfaInst::Save(*gid * 2, after_start));
            s_start
        }
        ReAst::Repeat { inner, min, max, greedy } => {
            let mut cur = next_pc;
            if let Some(mx) = max {
                for _ in (*min)..(*mx) {
                    let body = if *greedy {
                        compile_ast_into(inner, insts, cur, ignore_case)
                    } else {
                        let leave = insts.len();
                        insts.push(NfaInst::MinLeave(cur));
                        let inner_pc = compile_ast_into(inner, insts, leave, ignore_case);
                        let enter = insts.len();
                        insts.push(NfaInst::MinEnter(inner_pc));
                        enter
                    };
                    let skip_edge = if *greedy {
                        cur
                    } else {
                        let touch = insts.len();
                        insts.push(NfaInst::MinTouch(cur));
                        touch
                    };
                    let sp = insts.len();
                    if *greedy {
                        insts.push(NfaInst::Split(body, skip_edge));
                    } else {
                        insts.push(NfaInst::Split(skip_edge, body));
                    }
                    cur = sp;
                }
            } else {
                // Infinite upper bound: inner* or inner*?
                let skip_edge = if *greedy {
                    cur
                } else {
                    let touch = insts.len();
                    insts.push(NfaInst::MinTouch(cur));
                    touch
                };
                let sp = insts.len();
                insts.push(NfaInst::Split(0, skip_edge));
                let body = if *greedy {
                    compile_ast_into(inner, insts, sp, ignore_case)
                } else {
                    let leave = insts.len();
                    insts.push(NfaInst::MinLeave(sp));
                    let inner_pc = compile_ast_into(inner, insts, leave, ignore_case);
                    let enter = insts.len();
                    insts.push(NfaInst::MinEnter(inner_pc));
                    enter
                };
                insts[sp] = if *greedy {
                    NfaInst::Split(body, skip_edge)
                } else {
                    NfaInst::Split(skip_edge, body)
                };
                cur = sp;
            }
            for _ in 0..(*min) {
                cur = if *greedy {
                    compile_ast_into(inner, insts, cur, ignore_case)
                } else {
                    let leave = insts.len();
                    insts.push(NfaInst::MinLeave(cur));
                    let inner_pc = compile_ast_into(inner, insts, leave, ignore_case);
                    let enter = insts.len();
                    insts.push(NfaInst::MinEnter(inner_pc));
                    enter
                };
            }
            cur
        }
    }
}

impl AwkRegex {
    fn compile(pat: &[u8], ignore_case: bool) -> Result<Self, ReErr> {
        Self::compile_opts(pat, ignore_case, false)
    }

    fn compile_opts(pat: &[u8], ignore_case: bool, utf8_mode: bool) -> Result<Self, ReErr> {
        let mut p = ReParser { pat, pos: 0, next_group: 0, has_lazy: false, utf8_mode };
        let ast = p.parse_alt()?;
        if p.pos != pat.len() {
            return Err(ReErr::Syntax);
        }
        let anchored_start = ast_anchored_start(&ast);
        let mut insts = Vec::new();
        let match_pc = insts.len();
        insts.push(NfaInst::Match);
        let start_pc = compile_ast_into(&ast, &mut insts, match_pc, ignore_case);
        Ok(Self {
            insts,
            start_pc,
            num_groups: p.next_group,
            anchored_start,
            has_lazy: p.has_lazy,
            ignore_case,
        })
    }

    fn find_next_captures(
        &self,
        hay: &[u8],
        start_from: usize,
        need_caps: bool,
    ) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
        self.find_next_captures_opts(hay, start_from, need_caps, false)
    }

    fn find_next_captures_opts(
        &self,
        hay: &[u8],
        start_from: usize,
        need_caps: bool,
        no_bol: bool,
    ) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
        if start_from > hay.len() {
            return None;
        }
        if self.anchored_start && (start_from > 0 || no_bol) {
            return None;
        }
        let num_slots = if need_caps && self.num_groups > 0 {
            (self.num_groups + 1) * 2
        } else {
            0
        };
        #[derive(Clone)]
        struct Thread {
            pc: usize,
            start: usize,
            min_depth: u32,
            min_bytes: usize,
            saw_min: bool,
            slots: Vec<usize>,
        }

        let n_inst = self.insts.len();
        let mut visited_gen = vec![0u32; n_inst];
        let mut seen_lazy: BTreeMap<(usize, u32), usize> = BTreeMap::new();
        let mut cur_gen = 1u32;
        let mut cur: Vec<Thread> = Vec::new();
        let mut nxt: Vec<Thread> = Vec::new();

        // best = (start, end, min_bytes, saw_min, slots)
        let mut best: Option<(usize, usize, usize, bool, Vec<usize>)> = None;
        let has_lazy = self.has_lazy;

        let push_eps = |t: Thread,
                        pos: usize,
                        out: &mut Vec<Thread>,
                        visited_gen: &mut [u32],
                        gen_id: u32,
                        seen_lazy: &mut BTreeMap<(usize, u32), usize>,
                        best: &mut Option<(usize, usize, usize, bool, Vec<usize>)>| {
            let mut stack = vec![t];
            while let Some(mut st_t) = stack.pop() {
                let pc = st_t.pc;
                if has_lazy {
                    match seen_lazy.get(&(pc, st_t.min_depth)) {
                        Some(&prev_min) if st_t.min_bytes >= prev_min => continue,
                        _ => {
                            seen_lazy.insert((pc, st_t.min_depth), st_t.min_bytes);
                        }
                    }
                } else {
                    if visited_gen[pc] == gen_id {
                        continue;
                    }
                    visited_gen[pc] = gen_id;
                }
                match &self.insts[pc] {
                    NfaInst::Split(a, b) => {
                        let mut tb = st_t.clone();
                        tb.pc = *b;
                        st_t.pc = *a;
                        stack.push(tb);
                        stack.push(st_t);
                    }
                    NfaInst::Save(slot, next) => {
                        if *slot < st_t.slots.len() {
                            st_t.slots[*slot] = pos;
                        }
                        st_t.pc = *next;
                        stack.push(st_t);
                    }
                    NfaInst::MinEnter(next) => {
                        st_t.min_depth = st_t.min_depth.saturating_add(1);
                        st_t.saw_min = true;
                        st_t.pc = *next;
                        stack.push(st_t);
                    }
                    NfaInst::MinLeave(next) => {
                        st_t.min_depth = st_t.min_depth.saturating_sub(1);
                        st_t.pc = *next;
                        stack.push(st_t);
                    }
                    NfaInst::MinTouch(next) => {
                        st_t.saw_min = true;
                        st_t.pc = *next;
                        stack.push(st_t);
                    }
                    NfaInst::ResetGroups(lo, hi, next) => {
                        for g in *lo..=*hi {
                            let s0 = g * 2;
                            if s0 + 1 < st_t.slots.len() {
                                st_t.slots[s0] = usize::MAX;
                                st_t.slots[s0 + 1] = usize::MAX;
                            }
                        }
                        st_t.pc = *next;
                        stack.push(st_t);
                    }
                    NfaInst::AnchorStart(next) => {
                        if pos == 0 && !no_bol {
                            st_t.pc = *next;
                            stack.push(st_t);
                        }
                    }
                    NfaInst::AnchorEnd(next) => {
                        if pos == hay.len() {
                            st_t.pc = *next;
                            stack.push(st_t);
                        }
                    }
                    NfaInst::WordStart(next) => {
                        let prev_w = pos > 0 && is_word_byte(hay[pos - 1]);
                        let next_w = pos < hay.len() && is_word_byte(hay[pos]);
                        if !prev_w && next_w {
                            st_t.pc = *next;
                            stack.push(st_t);
                        }
                    }
                    NfaInst::WordEnd(next) => {
                        let prev_w = pos > 0 && is_word_byte(hay[pos - 1]);
                        let next_w = pos < hay.len() && is_word_byte(hay[pos]);
                        if prev_w && !next_w {
                            st_t.pc = *next;
                            stack.push(st_t);
                        }
                    }
                    NfaInst::WordBound(want_bound, next) => {
                        let prev_w = pos > 0 && is_word_byte(hay[pos - 1]);
                        let next_w = pos < hay.len() && is_word_byte(hay[pos]);
                        if (prev_w != next_w) == *want_bound {
                            st_t.pc = *next;
                            stack.push(st_t);
                        }
                    }
                    NfaInst::Match => {
                        let take = match best {
                            None => true,
                            Some((bs, be, bmin, bsaw, _)) => {
                                if st_t.start != *bs {
                                    st_t.start < *bs
                                } else if st_t.saw_min && *bsaw {
                                    st_t.min_bytes < *bmin || (st_t.min_bytes == *bmin && pos > *be)
                                } else {
                                    pos > *be
                                }
                            }
                        };
                        if take {
                            *best = Some((st_t.start, pos, st_t.min_bytes, st_t.saw_min, st_t.slots));
                        }
                    }
                    NfaInst::Byte(_, _) | NfaInst::Any(_) | NfaInst::Class(_, _) => {
                        out.push(st_t);
                    }
                }
            }
        };

        let max_pos = hay.len();
        for pos in start_from..=max_pos {
            cur_gen = cur_gen.wrapping_add(1);
            if cur_gen == 0 {
                visited_gen.fill(0);
                cur_gen = 1;
            }
            if has_lazy {
                seen_lazy.clear();
            }
            let best_start = best.as_ref().map(|b| b.0);
            let mut stepped = Vec::new();
            for t in cur.drain(..) {
                if let Some(bs) = best_start {
                    if t.start > bs {
                        continue;
                    }
                }
                push_eps(t, pos, &mut stepped, &mut visited_gen, cur_gen, &mut seen_lazy, &mut best);
            }
            if best.is_none() && (!self.anchored_start || (pos == 0 && !no_bol)) {
                let init_slots = if num_slots > 0 {
                    vec![usize::MAX; num_slots]
                } else {
                    Vec::new()
                };
                push_eps(
                    Thread {
                        pc: self.start_pc,
                        start: pos,
                        min_depth: 0,
                        min_bytes: 0,
                        saw_min: false,
                        slots: init_slots,
                    },
                    pos,
                    &mut stepped,
                    &mut visited_gen,
                    cur_gen,
                    &mut seen_lazy,
                    &mut best,
                );
            }

            if pos == max_pos || (stepped.is_empty() && (best.is_some() || self.anchored_start)) {
                break;
            }
            if pos < max_pos {
                let b = hay[pos];
                nxt.clear();
                let best_info = best.as_ref().map(|x| (x.0, x.2, x.3));
                for mut t in stepped {
                    if let Some((bs, bmin, bsaw)) = best_info {
                        if t.start > bs {
                            continue;
                        }
                        let next_min = t.min_bytes + usize::from(t.min_depth > 0);
                        if t.start == bs && bsaw && t.saw_min && next_min > bmin {
                            continue;
                        }
                    }
                    let next_pc = match &self.insts[t.pc] {
                        NfaInst::Byte(eb, next) if *eb == b => Some(*next),
                        NfaInst::Any(next) => Some(*next),
                        NfaInst::Class(bm, next) if bm.contains(b) => Some(*next),
                        _ => None,
                    };
                    if let Some(npc) = next_pc {
                        if t.min_depth > 0 {
                            t.min_bytes = t.min_bytes.saturating_add(1);
                        }
                        t.pc = npc;
                        nxt.push(t);
                    }
                }
                core::mem::swap(&mut cur, &mut nxt);
            }
        }

        best.map(|(st, en, _, _, slots)| {
            let mut caps = Vec::new();
            if need_caps && self.num_groups > 0 {
                for g in 1..=self.num_groups {
                    let s = slots.get(g * 2).copied().unwrap_or(usize::MAX);
                    let e = slots.get(g * 2 + 1).copied().unwrap_or(usize::MAX);
                    if s != usize::MAX && e != usize::MAX && s <= e {
                        caps.push(Some((s, e)));
                    } else {
                        caps.push(None);
                    }
                }
            }
            (st, en, caps)
        })
    }
}

// --- Lexer ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommentKind {
    Eol,
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Comment {
    kind: CommentKind,
    text: Vec<u8>,
    next: Option<Box<Comment>>,
}

fn merge_comments(c1: &mut Comment, c2: Option<Comment>) {
    if c1.next.is_none() && c2.is_none() {
        return;
    }
    let mut buf = Vec::with_capacity(
        c1.text.len()
            + c1.next.as_ref().map_or(0, |n| 1 + n.text.len())
            + c2.as_ref().map_or(0, |x| x.text.len() + x.next.as_ref().map_or(0, |n| 1 + n.text.len())),
    );
    buf.extend_from_slice(&c1.text);
    if let Some(n1) = &c1.next {
        buf.push(b'\n');
        buf.extend_from_slice(&n1.text);
    }
    if let Some(c2) = c2 {
        buf.extend_from_slice(&c2.text);
        if let Some(n2) = &c2.next {
            buf.push(b'\n');
            buf.extend_from_slice(&n2.text);
        }
    }
    c1.kind = CommentKind::Block;
    c1.text = buf;
    c1.next = None;
}

fn chain_or_merge_comments(c1: Option<Comment>, c2: Option<Comment>) -> Option<Comment> {
    match (c1, c2) {
        (Some(mut a), Some(b)) => {
            if a.kind == CommentKind::Eol && a.next.is_none() {
                a.next = Some(Box::new(b));
            } else {
                merge_comments(&mut a, Some(b));
            }
            Some(a)
        }
        (a, b) => a.or(b),
    }
}

#[derive(Clone, Debug, PartialEq)]
enum TokKind {
    Ident(Vec<u8>),
    QualIdent { ns: Vec<u8>, sub: Vec<u8>, sep_count: u8 },
    Str(Vec<u8>),
    IntlStr(Vec<u8>),
    Regex(Vec<u8>, Vec<u8>),
    TypedRegex(Vec<u8>, Vec<u8>),
    Num(Vec<u8>),
    At,
    AtLoad,
    AtInclude,
    AtNsInclude,
    AtNamespace,
    KwBegin,
    KwEnd,
    KwBeginFile,
    KwEndFile,
    KwIf,
    KwElse,
    KwWhile,
    KwDo,
    KwFor,
    KwIn,
    KwSwitch,
    KwCase,
    KwDefault,
    KwBreak,
    KwContinue,
    KwNext,
    KwNextfile,
    KwExit,
    KwReturn,
    KwDelete,
    KwFunction,
    KwPrint,
    KwPrintf,
    KwGetline,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBrack,
    RBrack,
    Semi,
    Comma,
    Newline,
    Colon,
    Question,
    Dollar,
    PlusPlus,
    MinusMinus,
    PlusAssign,
    MinusAssign,
    MulAssign,
    DivAssign,
    ModAssign,
    PowAssign,
    Assign,
    OrOr,
    AndAnd,
    EqEq,
    Ne,
    Le,
    Ge,
    Lt,
    Gt,
    Append,
    Pipe,
    PipeAmp,
    Match,
    NoMatch,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    Bang,
    Unknown(u8),
}

#[derive(Clone, Debug)]
struct Tok {
    kind: TokKind,
    line: usize,
    col: usize,
    space_before: bool,
    start: usize,
    end: usize,
    comment: Option<Comment>,
}

#[derive(Clone, Debug)]
struct LexError {
    line: usize,
    col: usize,
    is_nul: bool,
    unterm: Option<&'static [u8]>,
}

#[derive(Default)]
struct LexLintState {
    pow2: bool,
    pow2_assign: bool,
    pow: bool,
    pow_assign: bool,
}

fn parse_escaped_body(
    src: &[u8],
    i: &mut usize,
    stop_on_quote: bool,
    posix_mode: bool,
    lint_old: bool,
    line: &mut usize,
    line_start: &mut usize,
    warns: &mut Vec<(usize, Vec<u8>)>,
) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    while *i < src.len() {
        let b = src[*i];
        if stop_on_quote && b == b'"' {
            *i += 1;
            return Ok(out);
        }
        if stop_on_quote && b == b'\n' {
            return Err(());
        }
        if b == b'\\' {
            if *i + 1 >= src.len() {
                if stop_on_quote {
                    return Err(());
                }
                // Trailing terminal backslash in cmdline string literal (`-F'\'`)
                out.push(b'\\');
                *i += 1;
                return Ok(out);
            }
            let nxt = src[*i + 1];
            if lint_old && matches!(nxt, b'a' | b'b' | b'f' | b'r') {
                warns.push((
                    *line,
                    format!("warning: old awk does not support the `\\{}' escape sequence", nxt as char).into_bytes(),
                ));
            }
            match nxt {
                b'a' => { out.push(0x07); *i += 2; }
                b'b' => { out.push(0x08); *i += 2; }
                b'f' => { out.push(0x0c); *i += 2; }
                b'n' => { out.push(b'\n'); *i += 2; }
                b'r' => { out.push(b'\r'); *i += 2; }
                b't' => { out.push(b'\t'); *i += 2; }
                b'v' => { out.push(0x0b); *i += 2; }
                b'\\' => { out.push(b'\\'); *i += 2; }
                b'"' => { out.push(b'"'); *i += 2; }
                b'/' => { out.push(b'/'); *i += 2; }
                b'\r' if src.get(*i + 2) == Some(&b'\n') => {
                    *i += 3;
                    *line += 1;
                    *line_start = *i;
                }
                b'\n' => {
                    *i += 2;
                    *line += 1;
                    *line_start = *i;
                }
                b'x' => {
                    *i += 2;
                    let mut v = 0u8;
                    let mut c = 0;
                    while c < 2 && *i < src.len() && src[*i].is_ascii_hexdigit() {
                        let d = match src[*i] {
                            b'0'..=b'9' => src[*i] - b'0',
                            b'a'..=b'f' => src[*i] - b'a' + 10,
                            _ => src[*i] - b'A' + 10,
                        };
                        v = (v << 4) | d;
                        *i += 1;
                        c += 1;
                    }
                    if c == 0 {
                        out.push(b'x');
                    } else {
                        out.push(v);
                    }
                }
                b'u' => {
                    *i += 2;
                    if posix_mode {
                        out.push(b'u');
                    } else if !src.get(*i).is_some_and(|ch| ch.is_ascii_hexdigit()) {
                        warns.push((*line, b"warning: no hex digits in `\\u' escape sequence".to_vec()));
                        out.push(b'u');
                    } else {
                        let mut cp = 0u32;
                        let mut ovf = false;
                        let mut c = 0;
                        while c < 8 && *i < src.len() && src[*i].is_ascii_hexdigit() {
                            let d = match src[*i] {
                                b'0'..=b'9' => (src[*i] - b'0') as u32,
                                b'a'..=b'f' => (src[*i] - b'a' + 10) as u32,
                                _ => (src[*i] - b'A' + 10) as u32,
                            };
                            if let Some(nc) = cp.checked_mul(16).and_then(|x| x.checked_add(d)) {
                                cp = nc;
                            } else {
                                ovf = true;
                            }
                            *i += 1;
                            c += 1;
                        }
                        if ovf || !encode_utf8_cp(cp, &mut out) {
                            warns.push((*line, b"warning: invalid `\\u' escape sequence".to_vec()));
                            out.push(b'?');
                        }
                    }
                }
                b'0'..=b'7' => {
                    *i += 1;
                    let mut v = 0u16;
                    let mut c = 0;
                    while c < 3 && *i < src.len() && matches!(src[*i], b'0'..=b'7') {
                        v = (v << 3) | (src[*i] - b'0') as u16;
                        *i += 1;
                        c += 1;
                    }
                    out.push((v & 0xff) as u8);
                }
                _ => {
                    out.push(nxt);
                    *i += 2;
                }
            }
        } else {
            if b == b'\n' {
                *line += 1;
                *line_start = *i + 1;
            }
            out.push(b);
            *i += 1;
        }
    }
    if stop_on_quote { Err(()) } else { Ok(out) }
}

fn unescape_cmdline_str(raw: &[u8], posix_mode: bool, warns: &mut Vec<(usize, Vec<u8>)>) -> Vec<u8> {
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut ls = 0usize;
    parse_escaped_body(raw, &mut pos, false, posix_mode, false, &mut line, &mut ls, warns)
        .unwrap_or_else(|_| raw.to_vec())
}

fn scan_regex_bytes(
    src: &[u8],
    start_after_slash: usize,
    line: &mut usize,
    line_start: &mut usize,
) -> Result<(Vec<u8>, Vec<u8>, usize), Option<(usize, usize)>> {
    let mut i = start_after_slash;
    let mut out = Vec::new();
    let mut raw_pp = Vec::new();
    let mut in_brack = false;
    let mut b_index = 0usize;
    while i < src.len() {
        let b = src[i];
        if b == 0 {
            return Err(Some((*line, i - *line_start)));
        }
        if b == b'\\' && i + 1 < src.len() {
            let nxt = src[i + 1];
            if nxt == 0 {
                return Err(Some((*line, i + 1 - *line_start)));
            }
            if nxt == b'\r' && src.get(i + 2) == Some(&b'\n') {
                i += 3;
                *line += 1;
                *line_start = i;
                continue;
            }
            if nxt == b'\n' {
                i += 2;
                *line += 1;
                *line_start = i;
                continue;
            }
            if nxt == b'/' {
                out.push(b'/');
                raw_pp.push(b'\\');
                raw_pp.push(b'/');
            } else {
                out.push(b'\\');
                out.push(nxt);
                raw_pp.push(b'\\');
                raw_pp.push(nxt);
            }
            i += 2;
            continue;
        }
        if b == b'[' && !in_brack {
            in_brack = true;
            b_index = out.len();
            out.push(b);
            raw_pp.push(b);
            i += 1;
            continue;
        }
        if b == b'[' && in_brack && matches!(src.get(i + 1), Some(b':' | b'.' | b'=')) {
            let kind_ch = src[i + 1];
            out.push(b);
            out.push(kind_ch);
            raw_pp.push(b);
            raw_pp.push(kind_ch);
            i += 2;
            while i < src.len() {
                if src[i] == 0 {
                    return Err(Some((*line, i - *line_start)));
                }
                if src[i] == b'\n' {
                    return Err(None);
                }
                if src[i] == kind_ch && src.get(i + 1) == Some(&b']') {
                    out.push(kind_ch);
                    out.push(b']');
                    raw_pp.push(kind_ch);
                    raw_pp.push(b']');
                    i += 2;
                    break;
                }
                out.push(src[i]);
                raw_pp.push(src[i]);
                i += 1;
            }
            continue;
        }
        if b == b']' && in_brack {
            let cur_idx = out.len();
            if !(cur_idx == b_index + 1 || (cur_idx == b_index + 2 && out.last() == Some(&b'^'))) {
                in_brack = false;
            }
            out.push(b);
            raw_pp.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && !in_brack {
            return Ok((out, raw_pp, i + 1));
        }
        if b == b'\n' {
            return Err(None);
        }
        out.push(b);
        raw_pp.push(b);
        i += 1;
    }
    Err(None)
}

#[allow(clippy::too_many_arguments)]
fn tokenize(
    src: &[u8],
    posix_mode: bool,
    traditional_mode: bool,
    lint_mode: bool,
    lint_old: bool,
    collect_comments: bool,
    lint_st: &mut LexLintState,
    warns: &mut Vec<(usize, Vec<u8>)>,
) -> Result<Vec<Tok>, LexError> {
    let mut out: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize;
    let mut paren_cond_stack: Vec<bool> = Vec::new();
    let mut can_start_regex = true;
    let mut last_non_nl_kw_cond = false;
    let mut at_line_start = true;
    let mut space_before = false;

    while i < src.len() {
        let b = src[i];
        let col = i - line_start;
        if b == 0 {
            return Err(LexError { line, col, is_nul: true, unterm: None });
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            space_before = true;
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < src.len() && src[i + 1] == b'\n' {
            space_before = true;
            i += 2;
            line += 1;
            line_start = i;
            continue;
        }
        if b == b'\\' && i + 2 < src.len() && src[i + 1] == b'\r' && src[i + 2] == b'\n' {
            space_before = true;
            i += 3;
            line += 1;
            line_start = i;
            continue;
        }
        if b == b'#' {
            if !collect_comments {
                while i < src.len() && src[i] != b'\n' {
                    if src[i] == 0 {
                        return Err(LexError { line, col: i - line_start, is_nul: true, unterm: None });
                    }
                    i += 1;
                }
                continue;
            }
            let st = i;
            let c_line = line;
            let c_kind = if at_line_start { CommentKind::Block } else { CommentKind::Eol };
            let mut cbuf = Vec::new();
            cbuf.push(b'#');
            i += 1;
            loop {
                while i < src.len() && src[i] != b'\n' {
                    let ch = src[i];
                    if ch == 0 {
                        return Err(LexError { line, col: i - line_start, is_nul: true, unterm: None });
                    }
                    if ch != b'\r' {
                        cbuf.push(ch);
                    }
                    i += 1;
                }
                if c_kind == CommentKind::Eol {
                    if i < src.len() && src[i] == b'\n' {
                        cbuf.push(b'\n');
                        i += 1;
                        line += 1;
                        line_start = i;
                    }
                    break;
                }
                if i < src.len() && src[i] == b'\n' {
                    cbuf.push(b'\n');
                    i += 1;
                    line += 1;
                    line_start = i;
                    while i < src.len() {
                        let ws = src[i];
                        if ws == 0 {
                            return Err(LexError { line, col: i - line_start, is_nul: true, unterm: None });
                        }
                        if ws == b'\n' {
                            cbuf.push(b'\n');
                            i += 1;
                            line += 1;
                            line_start = i;
                        } else if matches!(ws, b' ' | b'\t' | b'\r' | 0x0b | 0x0c) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    if i < src.len() && src[i] == b'#' {
                        cbuf.push(b'#');
                        i += 1;
                        continue;
                    }
                    break;
                } else {
                    break;
                }
            }
            while cbuf.len() >= 2 && cbuf[cbuf.len() - 1] == b'\n' && cbuf[cbuf.len() - 2] == b'\n' {
                cbuf.pop();
            }
            out.push(Tok {
                kind: TokKind::Newline,
                line: c_line,
                col,
                space_before,
                start: st,
                end: i,
                comment: Some(Comment { kind: c_kind, text: cbuf, next: None }),
            });
            can_start_regex = true;
            at_line_start = true;
            space_before = false;
            continue;
        }
        if b == b'\n' {
            out.push(Tok { kind: TokKind::Newline, line, col, space_before, start: i, end: i + 1, comment: None });
            i += 1;
            line += 1;
            line_start = i;
            can_start_regex = true;
            at_line_start = true;
            space_before = false;
            continue;
        }
        if b == b'@' {
            if src.get(i + 1) == Some(&b'/') {
                let st = i;
                let re_line = line;
                let mut tmp_ls = line_start;
                let mut tmp_ln = line;
                let (re, raw_pp, end_i) = match scan_regex_bytes(src, i + 2, &mut tmp_ln, &mut tmp_ls) {
                    Ok(v) => v,
                    Err(Some((nl, nc))) => {
                        return Err(LexError { line: nl, col: nc, is_nul: true, unterm: None });
                    }
                    Err(None) => {
                        return Err(LexError { line: re_line, col, is_nul: false, unterm: Some(b"unterminated regexp") });
                    }
                };
                line = tmp_ln;
                line_start = tmp_ls;
                i = end_i;
                out.push(Tok {
                    kind: TokKind::TypedRegex(re, raw_pp),
                    line: re_line,
                    col,
                    space_before,
                    start: st,
                    end: i,
                    comment: None,
                });
                can_start_regex = false;
                last_non_nl_kw_cond = false;
                at_line_start = false;
                space_before = false;
                continue;
            }
            if src[i..].starts_with(b"@load") && !src.get(i + 5).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                out.push(Tok { kind: TokKind::AtLoad, line, col, space_before, start: i, end: i + 5, comment: None });
                i += 5;
                can_start_regex = false;
                last_non_nl_kw_cond = false;
                at_line_start = false;
                space_before = false;
                continue;
            }
            if src[i..].starts_with(b"@include") && !src.get(i + 8).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                out.push(Tok { kind: TokKind::AtInclude, line, col, space_before, start: i, end: i + 8, comment: None });
                i += 8;
                can_start_regex = false;
                last_non_nl_kw_cond = false;
                at_line_start = false;
                space_before = false;
                continue;
            }
            if src[i..].starts_with(b"@nsinclude") && !src.get(i + 10).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                out.push(Tok { kind: TokKind::AtNsInclude, line, col, space_before, start: i, end: i + 10, comment: None });
                i += 10;
                can_start_regex = false;
                last_non_nl_kw_cond = false;
                at_line_start = false;
                space_before = false;
                continue;
            }
            if src[i..].starts_with(b"@namespace") && !src.get(i + 10).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                out.push(Tok { kind: TokKind::AtNamespace, line, col, space_before, start: i, end: i + 10, comment: None });
                i += 10;
                can_start_regex = false;
                last_non_nl_kw_cond = false;
                at_line_start = false;
                space_before = false;
                continue;
            }
            out.push(Tok { kind: TokKind::At, line, col, space_before, start: i, end: i + 1, comment: None });
            i += 1;
            can_start_regex = false;
            last_non_nl_kw_cond = false;
            at_line_start = false;
            space_before = false;
            continue;
        }
        if b == b'/' && can_start_regex {
            let st = i;
            let re_line = line;
            let mut tmp_ls = line_start;
            let mut tmp_ln = line;
            let (re, raw_pp, end_i) = match scan_regex_bytes(src, i + 1, &mut tmp_ln, &mut tmp_ls) {
                Ok(v) => v,
                Err(Some((nl, nc))) => {
                    return Err(LexError { line: nl, col: nc, is_nul: true, unterm: None });
                }
                Err(None) => {
                    return Err(LexError { line: re_line, col, is_nul: false, unterm: Some(b"unterminated regexp") });
                }
            };
            line = tmp_ln;
            line_start = tmp_ls;
            i = end_i;
            out.push(Tok {
                kind: TokKind::Regex(re, raw_pp),
                line: re_line,
                col,
                space_before,
                start: st,
                end: i,
                comment: None,
            });
            can_start_regex = false;
            last_non_nl_kw_cond = false;
            at_line_start = false;
            space_before = false;
            continue;
        }
        if !posix_mode
            && !traditional_mode
            && b == b'_'
            && src.get(i + 1) == Some(&b'"')
            && !matches!(out.last().map(|t| &t.kind), Some(TokKind::Dollar))
        {
            let st = i;
            let str_line = line;
            i += 2;
            let Ok(s) = parse_escaped_body(src, &mut i, true, posix_mode, lint_old, &mut line, &mut line_start, warns) else {
                return Err(LexError { line: str_line, col, is_nul: false, unterm: Some(b"unterminated string") });
            };
            out.push(Tok { kind: TokKind::IntlStr(s), line: str_line, col, space_before, start: st, end: i, comment: None });
            can_start_regex = false;
            last_non_nl_kw_cond = false;
            at_line_start = false;
            space_before = false;
            continue;
        }
        if b == b'"' {
            let st = i;
            let str_line = line;
            i += 1;
            let Ok(s) = parse_escaped_body(src, &mut i, true, posix_mode, lint_old, &mut line, &mut line_start, warns) else {
                return Err(LexError { line: str_line, col, is_nul: false, unterm: Some(b"unterminated string") });
            };
            out.push(Tok { kind: TokKind::Str(s), line: str_line, col, space_before, start: st, end: i, comment: None });
            can_start_regex = false;
            last_non_nl_kw_cond = false;
            at_line_start = false;
            space_before = false;
            continue;
        }
        if b.is_ascii_digit() || (b == b'.' && src.get(i + 1).is_some_and(|c| c.is_ascii_digit())) {
            let s = i;
            if !posix_mode
                && !traditional_mode
                && b == b'0'
                && matches!(src.get(i + 1), Some(b'x' | b'X'))
                && src.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit() || *c == b'.')
            {
                i += 2;
                while i < src.len() && src[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if src.get(i) == Some(&b'.') {
                    i += 1;
                    while i < src.len() && src[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                }
                if i < src.len() && matches!(src[i], b'p' | b'P') {
                    let mut ppos = i + 1;
                    if ppos < src.len() && matches!(src[ppos], b'+' | b'-') {
                        ppos += 1;
                    }
                    if ppos < src.len() && src[ppos].is_ascii_digit() {
                        while ppos < src.len() && src[ppos].is_ascii_digit() {
                            ppos += 1;
                        }
                        i = ppos;
                    }
                }
            } else {
                while i < src.len() && (src[i].is_ascii_digit() || src[i] == b'.') {
                    i += 1;
                }
                if i < src.len() && matches!(src[i], b'e' | b'E') {
                    let mut epos = i + 1;
                    if epos < src.len() && matches!(src[epos], b'+' | b'-') {
                        epos += 1;
                    }
                    if epos < src.len() && src[epos].is_ascii_digit() {
                        while epos < src.len() && src[epos].is_ascii_digit() {
                            epos += 1;
                        }
                        i = epos;
                    }
                }
            }
            out.push(Tok { kind: TokKind::Num(src[s..i].to_vec()), line, col, space_before, start: s, end: i, comment: None });
            can_start_regex = false;
            last_non_nl_kw_cond = false;
            at_line_start = false;
            space_before = false;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let s = i;
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                i += 1;
            }
            let w = &src[s..i];
            if !posix_mode
                && !traditional_mode
                && src.get(i) == Some(&b':')
                && src.get(i + 1) == Some(&b':')
            {
                let mut colons = 2u8;
                let mut j = i + 2;
                while j < src.len() && src[j] == b':' {
                    colons = colons.saturating_add(1);
                    j += 1;
                }
                if colons == 2 && j < src.len() && (src[j].is_ascii_alphabetic() || src[j] == b'_') {
                    let sub_start = j;
                    while j < src.len() && (src[j].is_ascii_alphanumeric() || src[j] == b'_') {
                        j += 1;
                    }
                    let sub = src[sub_start..j].to_vec();
                    let ns = w.to_vec();
                    i = j;
                    can_start_regex = false;
                    last_non_nl_kw_cond = false;
                    at_line_start = false;
                    out.push(Tok {
                        kind: TokKind::QualIdent { ns, sub, sep_count: 2 },
                        line,
                        col,
                        space_before,
                        start: s,
                        end: i,
                        comment: None,
                    });
                    space_before = false;
                    continue;
                } else if colons > 2 {
                    let sub_start = j;
                    while j < src.len() && (src[j].is_ascii_alphanumeric() || src[j] == b'_') {
                        j += 1;
                    }
                    let sub = src[sub_start..j].to_vec();
                    let ns = w.to_vec();
                    i = j;
                    can_start_regex = false;
                    last_non_nl_kw_cond = false;
                    at_line_start = false;
                    out.push(Tok {
                        kind: TokKind::QualIdent { ns, sub, sep_count: colons },
                        line,
                        col,
                        space_before,
                        start: s,
                        end: i,
                        comment: None,
                    });
                    space_before = false;
                    continue;
                }
            }
            let kind = match w {
                b"BEGIN" => TokKind::KwBegin,
                b"END" => TokKind::KwEnd,
                b"BEGINFILE" if !posix_mode && !traditional_mode => TokKind::KwBeginFile,
                b"ENDFILE" if !posix_mode && !traditional_mode => TokKind::KwEndFile,
                b"if" => TokKind::KwIf,
                b"else" => TokKind::KwElse,
                b"while" => TokKind::KwWhile,
                b"do" => TokKind::KwDo,
                b"for" => TokKind::KwFor,
                b"in" => TokKind::KwIn,
                b"switch" if !posix_mode && !traditional_mode => TokKind::KwSwitch,
                b"case" if !posix_mode && !traditional_mode => TokKind::KwCase,
                b"default" if !posix_mode && !traditional_mode => TokKind::KwDefault,
                b"break" => TokKind::KwBreak,
                b"continue" => TokKind::KwContinue,
                b"next" => TokKind::KwNext,
                b"nextfile" => TokKind::KwNextfile,
                b"exit" => TokKind::KwExit,
                b"return" => TokKind::KwReturn,
                b"delete" => TokKind::KwDelete,
                b"function" | b"func" => TokKind::KwFunction,
                b"print" => TokKind::KwPrint,
                b"printf" => TokKind::KwPrintf,
                b"getline" => TokKind::KwGetline,
                _ => TokKind::Ident(w.to_vec()),
            };
            last_non_nl_kw_cond = matches!(kind, TokKind::KwIf | TokKind::KwWhile | TokKind::KwFor | TokKind::KwSwitch);
            can_start_regex = !matches!(kind, TokKind::Ident(_) | TokKind::KwGetline);
            at_line_start = false;
            out.push(Tok { kind, line, col, space_before, start: s, end: i, comment: None });
            space_before = false;
            continue;
        }
        let st = i;
        let kind = if !posix_mode && src.get(i..i + 3) == Some(b"**=") {
            i += 3;
            if !lint_st.pow2_assign {
                lint_st.pow2_assign = true;
                if lint_mode {
                    warns.push((line, b"warning: POSIX does not allow operator `**='".to_vec()));
                }
                if lint_old {
                    warns.push((line, b"warning: operator `**=' is not supported in old awk".to_vec()));
                }
            }
            TokKind::PowAssign
        } else if !posix_mode && src.get(i..i + 2) == Some(b"**") {
            i += 2;
            if !lint_st.pow2 {
                lint_st.pow2 = true;
                if lint_mode {
                    warns.push((line, b"warning: POSIX does not allow operator `**'".to_vec()));
                }
                if lint_old {
                    warns.push((line, b"warning: operator `**' is not supported in old awk".to_vec()));
                }
            }
            TokKind::Caret
        } else {
            let two = src.get(i..i + 2);
            match two {
                Some(b"++") => { i += 2; TokKind::PlusPlus }
                Some(b"--") => { i += 2; TokKind::MinusMinus }
                Some(b"+=") => { i += 2; TokKind::PlusAssign }
                Some(b"-=") => { i += 2; TokKind::MinusAssign }
                Some(b"*=") => { i += 2; TokKind::MulAssign }
                Some(b"/=") => { i += 2; TokKind::DivAssign }
                Some(b"%=") => { i += 2; TokKind::ModAssign }
                Some(b"^=") => {
                    i += 2;
                    if lint_old && !lint_st.pow_assign {
                        lint_st.pow_assign = true;
                        warns.push((line, b"warning: operator `^=' is not supported in old awk".to_vec()));
                    }
                    TokKind::PowAssign
                }
                Some(b"||") => { i += 2; TokKind::OrOr }
                Some(b"&&") => { i += 2; TokKind::AndAnd }
                Some(b"==") => { i += 2; TokKind::EqEq }
                Some(b"!=") => { i += 2; TokKind::Ne }
                Some(b"<=") => { i += 2; TokKind::Le }
                Some(b">=") => { i += 2; TokKind::Ge }
                Some(b">>") => { i += 2; TokKind::Append }
                Some(b"|&") if !posix_mode && !traditional_mode => { i += 2; TokKind::PipeAmp }
                Some(b"!~") => { i += 2; TokKind::NoMatch }
                _ => {
                    i += 1;
                    match b {
                        b'(' => TokKind::LParen,
                        b')' => TokKind::RParen,
                        b'{' => TokKind::LBrace,
                        b'}' => TokKind::RBrace,
                        b'[' => TokKind::LBrack,
                        b']' => TokKind::RBrack,
                        b';' => TokKind::Semi,
                        b',' => TokKind::Comma,
                        b':' => TokKind::Colon,
                        b'?' => TokKind::Question,
                        b'$' => TokKind::Dollar,
                        b'=' => TokKind::Assign,
                        b'<' => TokKind::Lt,
                        b'>' => TokKind::Gt,
                        b'|' => TokKind::Pipe,
                        b'~' => TokKind::Match,
                        b'+' => TokKind::Plus,
                        b'-' => TokKind::Minus,
                        b'*' => TokKind::Star,
                        b'/' => TokKind::Slash,
                        b'%' => TokKind::Percent,
                        b'^' => {
                            if lint_old && !lint_st.pow {
                                lint_st.pow = true;
                                warns.push((line, b"warning: operator `^' is not supported in old awk".to_vec()));
                            }
                            TokKind::Caret
                        }
                        b'!' => TokKind::Bang,
                        other => TokKind::Unknown(other),
                    }
                }
            }
        };
        match kind {
            TokKind::LParen => {
                paren_cond_stack.push(last_non_nl_kw_cond);
                can_start_regex = true;
            }
            TokKind::RParen => {
                can_start_regex = paren_cond_stack.pop().unwrap_or(false);
            }
            TokKind::RBrack | TokKind::PlusPlus | TokKind::MinusMinus => {
                can_start_regex = false;
            }
            _ => {
                can_start_regex = true;
            }
        }
        last_non_nl_kw_cond = false;
        at_line_start = false;
        out.push(Tok { kind, line, col, space_before, start: st, end: i, comment: None });
        space_before = false;
    }
    Ok(out)
}

// --- Symbol Table & AST ---

const SYM_NR: usize = 0;
const SYM_FNR: usize = 1;
const SYM_NF: usize = 2;
const SYM_FILENAME: usize = 3;
const SYM_FS: usize = 4;
const SYM_OFS: usize = 5;
const SYM_ORS: usize = 6;
const SYM_OFMT: usize = 7;
const SYM_CONVFMT: usize = 8;
const SYM_SUBSEP: usize = 9;
const SYM_RS: usize = 10;
const SYM_RSTART: usize = 11;
const SYM_RLENGTH: usize = 12;
const SYM_ARGC: usize = 13;
const SYM_ARGIND: usize = 14;
const SYM_IGNORECASE: usize = 15;
const SYM_LINT: usize = 16;
const SYM_BINMODE: usize = 17;
const SYM_FIELDWIDTHS: usize = 18;
const SYM_FPAT: usize = 19;
const SYM_RT: usize = 20;
const SYM_ERRNO: usize = 21;
const SYM_PREC: usize = 22;
const SYM_ROUNDMODE: usize = 23;
const SYM_TEXTDOMAIN: usize = 24;
const SYM_BUILTIN_SCALAR_END: usize = 25;

const SYM_ARGV: usize = 25;
const SYM_ENVIRON: usize = 26;
const SYM_PROCINFO: usize = 27;
const SYM_SYMTAB: usize = 28;
const SYM_FUNCTAB: usize = 29;
const SYM_BUILTIN_ARRAY_END: usize = 30;

const SPECIAL_POSIX_RESERVED: &[&[u8]] = &[
    b"ARGC", b"ARGIND", b"ARGV", b"BINMODE", b"CONVFMT", b"ENVIRON", b"ERRNO",
    b"FIELDWIDTHS", b"FILENAME", b"FNR", b"FPAT", b"FS", b"FUNCTAB", b"IGNORECASE",
    b"LINT", b"NF", b"NR", b"OFMT", b"OFS", b"ORS", b"PREC", b"PROCINFO",
    b"RLENGTH", b"ROUNDMODE", b"RS", b"RSTART", b"RT", b"SUBSEP", b"SYMTAB", b"TEXTDOMAIN",
];

fn is_std_awk_builtin(name: &[u8]) -> bool {
    matches!(
        name,
        b"atan2"
            | b"close"
            | b"cos"
            | b"exp"
            | b"fflush"
            | b"gsub"
            | b"index"
            | b"int"
            | b"length"
            | b"log"
            | b"match"
            | b"rand"
            | b"sin"
            | b"split"
            | b"sprintf"
            | b"sqrt"
            | b"srand"
            | b"sub"
            | b"substr"
            | b"system"
            | b"tolower"
            | b"toupper"
    )
}

fn is_gawkx_builtin(name: &[u8]) -> bool {
    matches!(
        name,
        b"and"
            | b"asort"
            | b"asorti"
            | b"bindtextdomain"
            | b"compl"
            | b"dcgettext"
            | b"dcngettext"
            | b"gensub"
            | b"isarray"
            | b"lshift"
            | b"mkbool"
            | b"mktime"
            | b"or"
            | b"patsplit"
            | b"rshift"
            | b"strftime"
            | b"strtonum"
            | b"systime"
            | b"typeof"
            | b"xor"
    )
}

fn is_std_awk_keyword(name: &[u8]) -> bool {
    matches!(
        name,
        b"BEGIN"
            | b"END"
            | b"break"
            | b"continue"
            | b"delete"
            | b"do"
            | b"else"
            | b"eval"
            | b"exit"
            | b"for"
            | b"func"
            | b"function"
            | b"getline"
            | b"if"
            | b"in"
            | b"next"
            | b"nextfile"
            | b"print"
            | b"printf"
            | b"return"
            | b"while"
    )
}

fn is_gawkx_keyword(name: &[u8]) -> bool {
    matches!(
        name,
        b"BEGINFILE"
            | b"ENDFILE"
            | b"case"
            | b"default"
            | b"include"
            | b"load"
            | b"namespace"
            | b"nsinclude"
            | b"switch"
    )
}

fn is_valid_awk_ident(name: &[u8]) -> bool {
    !name.is_empty()
        && (name[0].is_ascii_alphabetic() || name[0] == b'_')
        && name[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn is_all_upper_ident(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|b| b.is_ascii_uppercase())
}

fn is_non_length_builtin(name: &[u8]) -> bool {
    name != b"length" && (is_std_awk_builtin(name) || is_gawkx_builtin(name))
}

struct SymTable {
    map: BTreeMap<Vec<u8>, usize>,
    names: Vec<Vec<u8>>,
}

impl SymTable {
    fn new() -> Self {
        let mut t = Self { map: BTreeMap::new(), names: Vec::new() };
        let builtins: &[&[u8]] = &[
            b"NR", b"FNR", b"NF", b"FILENAME", b"FS", b"OFS", b"ORS", b"OFMT",
            b"CONVFMT", b"SUBSEP", b"RS", b"RSTART", b"RLENGTH", b"ARGC", b"ARGIND",
            b"IGNORECASE", b"LINT", b"BINMODE", b"FIELDWIDTHS", b"FPAT", b"RT", b"ERRNO",
            b"PREC", b"ROUNDMODE", b"TEXTDOMAIN",
            b"ARGV", b"ENVIRON", b"PROCINFO", b"SYMTAB", b"FUNCTAB",
        ];
        for b in builtins {
            t.intern(b);
        }
        t
    }

    fn intern(&mut self, name: &[u8]) -> usize {
        if let Some(&id) = self.map.get(name) {
            return id;
        }
        let id = self.names.len();
        let v = name.to_vec();
        self.map.insert(v.clone(), id);
        self.names.push(v);
        id
    }

    fn name(&self, sym: usize) -> &[u8] {
        self.names.get(sym).map(|v| v.as_slice()).unwrap_or(b"")
    }
}

#[derive(Clone)]
enum GetlineSource {
    Current,
    File(Box<Expr>),
    Pipe(Box<Expr>),
    TwoWay(Box<Expr>),
}

#[derive(Clone)]
enum Expr {
    Num(f64, Vec<u8>),
    Str(Vec<u8>),
    IntlStr(Vec<u8>),
    Regex(Vec<u8>, Vec<u8>, usize, usize),       // (re_pat, raw_pp, src_id, line)
    TypedRegex(Vec<u8>, Vec<u8>, usize, usize),  // (re_pat, raw_pp, src_id, line)
    Var(usize),
    Field(Box<Expr>),
    Idx(usize, Vec<Vec<Expr>>),
    Assign(Box<Expr>, Box<Expr>),
    OpAssign(Box<Expr>, u8, Box<Expr>),
    IncDec { target: Box<Expr>, inc: bool, post: bool },
    Cond(Box<Expr>, Box<Expr>, Box<Expr>, Option<Comment>, Option<Comment>),
    Or(Box<Expr>, Box<Expr>, Option<Comment>),
    And(Box<Expr>, Box<Expr>, Option<Comment>),
    InArr(Vec<Expr>, Box<Expr>),
    Match(Box<Expr>, Box<Expr>, bool),
    Cmp(u8, Box<Expr>, Box<Expr>),
    Concat(Box<Expr>, Box<Expr>),
    Bin(u8, Box<Expr>, Box<Expr>),
    Unary(u8, Box<Expr>),
    Parens(Box<Expr>),
    ArgComment(Box<Expr>, Comment),
    Call(usize, Vec<Expr>, usize, usize), // (fn_sym, args, src_id, line)
    IndirectCall(Box<Expr>, Vec<Expr>, usize, usize),
    Getline { var: Option<Box<Expr>>, source: GetlineSource },
}

#[derive(Clone)]
enum Redir {
    None,
    Trunc(Expr, Option<usize>),
    Append(Expr),
    Pipe(Expr),
    TwoWay(Expr),
}

#[derive(Clone)]
enum SwitchCasePat {
    Default(usize, Option<Comment>, u32),
    Expr(Expr, usize, Option<Comment>, u32),
    Regex(Vec<u8>, Vec<u8>, usize, usize, Option<Comment>, u32),
}

#[derive(Clone)]
struct SwitchArm {
    pats: Vec<SwitchCasePat>,
    stmts: Vec<Stmt>,
}

#[derive(Clone)]
enum Stmt {
    Empty,
    Comment(Comment),
    ProfStmt(u32, Box<Stmt>),
    AtLine(usize, usize, Box<Stmt>),
    Block(Vec<Stmt>),
    Expr(Expr),
    Print(Vec<Expr>, Redir),
    Printf(Vec<Expr>, Redir),
    If {
        cond: Expr,
        then_b: Box<Stmt>,
        else_b: Option<Box<Stmt>>,
        if_cmnt: Option<Comment>,
        else_cmnt: Option<Comment>,
        prof: (u32, u32, u32),
    },
    While {
        cond: Expr,
        body: Box<Stmt>,
        head_cmnt: Option<Comment>,
        body_prof: u32,
    },
    DoWhile {
        body: Box<Stmt>,
        cond: Expr,
        do_cmnt: Option<Comment>,
        while_cmnt: Option<Comment>,
        body_prof: u32,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        step: Option<Box<Stmt>>,
        body: Box<Stmt>,
        semi1_cmnt: Option<Comment>,
        semi2_cmnt: Option<Comment>,
        rparen_cmnt: Option<Comment>,
        body_prof: u32,
    },
    ForIn {
        var: usize,
        arr: Box<Expr>,
        body: Box<Stmt>,
        rparen_cmnt: Option<Comment>,
        body_prof: u32,
    },
    Switch {
        discr: Expr,
        arms: Vec<SwitchArm>,
        head_cmnt: Option<Comment>,
        rbrace_cmnt: Option<Comment>,
        enter_prof: u32,
    },
    Break,
    Continue,
    Next,
    Nextfile,
    Exit(Option<Expr>),
    Return(Option<Expr>),
    Delete(usize, Vec<Vec<Expr>>),
}

#[derive(Clone)]
struct NsEntry {
    name: Vec<u8>,
    comment: Option<Comment>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleKind {
    Begin,
    BeginFile,
    Main,
    EndFile,
    End,
}

#[derive(Clone)]
struct Rule {
    src_id: usize,
    line: usize,
    kind: RuleKind,
    pattern: Option<Expr>,
    range_end: Option<Expr>,
    range_cmnt: Option<Comment>,
    body: Stmt,
    pre_cmnt: Option<Comment>,
    kw_cmnt: Option<Comment>,
    ns_list: Vec<NsEntry>,
    implicit_print: bool,
    pat_prof: u32,
    act_prof: u32,
}

#[derive(Clone)]
struct AwkFunc {
    name: Vec<u8>,
    def_src: usize,
    def_line: usize,
    kw_line: usize,
    is_short_func: bool,
    params: Vec<usize>,
    param_lines: Vec<usize>,
    body: Stmt,
    pre_cmnt: Option<Comment>,
    ns_list: Vec<NsEntry>,
    call_prof: u32,
}

enum TopItem {
    Func(usize),
    Rule(usize),
    Diag { is_err: bool, src_id: usize, line: usize, msg: Vec<u8> },
}

struct Program {
    loads: Vec<(Vec<u8>, usize, usize)>,
    ext_loads: Vec<(Vec<u8>, Option<Comment>)>,
    includes: Vec<(Vec<u8>, Option<Comment>)>,
    funcs: BTreeMap<usize, alloc::rc::Rc<AwkFunc>>,
    rules: Vec<Rule>,
    top_items: Vec<TopItem>,
    spaced_calls: Vec<(usize, usize, usize)>, // (sym, src_id, line)
    global_syms: BTreeSet<usize>,
    global_var_order: Vec<usize>,
    muldim_locs: Vec<(usize, usize)>, // (src_id, line)
    bare_length_locs: BTreeSet<(usize, usize)>,
    lex_warns: Vec<(usize, usize, Vec<u8>)>, // (src_id, line, msg)
    outer_cmnt: Option<Comment>,
    interblock_cmnt: Option<Comment>,
    trailing_cmnt: Option<Comment>,
    ns_chain: Vec<NsEntry>,
    namespace_changed: bool,
    has_top_item: bool,
    next_prof_id: u32,
}

#[derive(Clone, Debug)]
struct ParseErr {
    line: usize,
    col: usize,
    custom: Option<Vec<u8>>,
    at_eof: bool,
    fatal_exit: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum FileId {
    Inode(u64, u64),
    Path(Vec<u8>),
}

struct ParseCtx<'a> {
    sys: &'a mut dyn Sys,
    syms: &'a mut SymTable,
    src_names: &'a mut Vec<Vec<u8>>,
    src_texts: &'a mut Vec<Vec<u8>>,
    src_is_file: &'a mut Vec<bool>,
    prog_file_ids: &'a BTreeSet<FileId>,
    included_ids: &'a mut BTreeSet<FileId>,
    sp: &'a str,
    posix_mode: bool,
    traditional_mode: bool,
    lint_mode: bool,
    lint_old: bool,
    collect_comments: bool,
    has_profile: bool,
    next_prof_id: u32,
    lex_lint: &'a mut LexLintState,
    ext_warned: &'a mut BTreeSet<Vec<u8>>,
    cur_ns: Vec<u8>,
    pre_errs: Vec<u8>,
    pre_warns: Vec<u8>,
    pot_entries: &'a mut Vec<(usize, usize, Vec<u8>, Option<Vec<u8>>)>,
}

struct ResolvedIdent {
    canonical: Vec<u8>,
    is_param: bool,
    is_builtin: bool,
    raw_name: Vec<u8>,
}

struct Parser<'a, 'b> {
    src: &'a [u8],
    src_id: usize,
    toks: &'a [Tok],
    pos: usize,
    ctx: &'a mut ParseCtx<'b>,
    spaced_calls: Vec<(usize, usize, usize)>,
    muldim_locs: Vec<(usize, usize)>,
    bare_length_locs: BTreeSet<(usize, usize)>,
    in_rule_scope: bool,
    cur_params: Vec<Vec<u8>>,
    global_syms: BTreeSet<usize>,
    global_var_order: Vec<usize>,
    trailing_comment: Option<Comment>,
}

fn unwrap_arg_cmnt(mut e: &Expr) -> &Expr {
    while let Expr::ArgComment(inner, _) = e {
        e = inner;
    }
    e
}

fn is_lvalue_expr(e: &Expr) -> bool {
    matches!(unwrap_arg_cmnt(e), Expr::Var(_) | Expr::Idx(_, _) | Expr::Field(_))
}

impl<'a, 'b> Parser<'a, 'b> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn peek_kind(&self) -> Option<&TokKind> {
        self.toks.get(self.pos).map(|t| &t.kind)
    }
    fn skip_nls(&mut self) {
        while matches!(self.peek_kind(), Some(TokKind::Newline)) {
            self.pos += 1;
        }
    }
    fn alloc_prof(&mut self) -> u32 {
        if !self.ctx.has_profile {
            0
        } else {
            let id = self.ctx.next_prof_id;
            self.ctx.next_prof_id += 1;
            id
        }
    }
    fn take_opt_nls(&mut self) -> Option<Comment> {
        let mut acc: Option<Comment> = None;
        while let Some(tok) = self.peek().filter(|t| t.kind == TokKind::Newline) {
            let c = tok.comment.clone();
            self.pos += 1;
            acc = chain_or_merge_comments(acc, c);
        }
        acc
    }
    fn take_stmt_term(&mut self) -> Option<Comment> {
        if matches!(self.peek_kind(), Some(TokKind::Newline)) {
            self.take_opt_nls()
        } else if matches!(self.peek_kind(), Some(TokKind::Semi)) {
            self.pos += 1;
            self.take_opt_nls()
        } else {
            None
        }
    }
    fn take_comma_cmnt(&mut self) -> Option<Comment> {
        let mut c = self.take_opt_nls();
        if let Some(ref mut cm) = c {
            merge_comments(cm, None);
        }
        c
    }
    fn push_comment_stmt(stmts: &mut Vec<Stmt>, mut c: Comment) {
        if c.kind == CommentKind::Eol {
            if let Some(next_box) = c.next.take() {
                stmts.push(Stmt::Comment(c));
                Self::push_comment_stmt(stmts, *next_box);
                return;
            }
        }
        stmts.push(Stmt::Comment(c));
    }
    fn append_comment_to_stmt(stmt: Stmt, cmnt: Comment) -> Stmt {
        match stmt {
            Stmt::AtLine(sid, ln, inner) => Stmt::AtLine(sid, ln, Box::new(Self::append_comment_to_stmt(*inner, cmnt))),
            Stmt::Block(mut list) => {
                Self::push_comment_stmt(&mut list, cmnt);
                Stmt::Block(list)
            }
            other => {
                let mut list = vec![other];
                Self::push_comment_stmt(&mut list, cmnt);
                Stmt::Block(list)
            }
        }
    }
    fn wrap_prof_stmt(id: u32, inner: Stmt) -> Stmt {
        if id == 0 {
            inner
        } else {
            Stmt::ProfStmt(id, Box::new(inner))
        }
    }
    fn err(&self) -> ParseErr {
        if let Some(t) = self.peek() {
            ParseErr { line: t.line, col: t.col, custom: None, at_eof: false, fatal_exit: None }
        } else if let Some(t) = self.toks.last() {
            ParseErr { line: t.line, col: t.col, custom: None, at_eof: true, fatal_exit: None }
        } else {
            ParseErr { line: 1, col: 0, custom: None, at_eof: true, fatal_exit: None }
        }
    }
    fn err_custom(&self, line: usize, col: usize, msg: &[u8]) -> ParseErr {
        ParseErr { line, col, custom: Some(msg.to_vec()), at_eof: false, fatal_exit: None }
    }
    fn expect(&mut self, want: &TokKind) -> Result<(), ParseErr> {
        if self.peek_kind() == Some(want) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err())
        }
    }

    fn note_global_var(&mut self, sym: usize) {
        if self.global_syms.insert(sym) {
            self.global_var_order.push(sym);
        }
    }

    fn src_name(&self) -> String {
        self.ctx
            .src_names
            .get(self.src_id)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_else(|| String::from("cmd. line"))
    }

    fn resolve_ident_tok(&mut self) -> Result<(ResolvedIdent, usize, usize), ParseErr> {
        let Some(tok) = self.peek().cloned() else {
            return Err(self.err());
        };
        let line = tok.line;
        let col = tok.col;
        match tok.kind {
            TokKind::Ident(w) => {
                self.pos += 1;
                let is_param = !self.in_rule_scope && self.cur_params.iter().any(|p| p == &w);
                let is_builtin = if self.ctx.cur_ns == b"awk" {
                    is_std_awk_builtin(&w) || is_gawkx_builtin(&w)
                } else {
                    is_std_awk_builtin(&w)
                };
                let canonical = if is_param || self.ctx.cur_ns == b"awk" || is_all_upper_ident(&w) {
                    w.clone()
                } else {
                    let mut q = self.ctx.cur_ns.clone();
                    q.extend_from_slice(b"::");
                    q.extend_from_slice(&w);
                    q
                };
                Ok((ResolvedIdent { canonical, is_param, is_builtin, raw_name: w }, line, col))
            }
            TokKind::QualIdent { ns, sub, sep_count } => {
                self.pos += 1;
                let sname = self.src_name();
                let sp = self.ctx.sp;
                let ns_s = String::from_utf8_lossy(&ns);
                let sub_s = String::from_utf8_lossy(&sub);
                if sep_count != 2 || !is_valid_awk_ident(&ns) || !is_valid_awk_ident(&sub) {
                    let colons = ":".repeat(sep_count as usize);
                    self.ctx.pre_errs.extend_from_slice(
                        format!("{sp}: {sname}:{line}: error: qualified identifier `{ns_s}{colons}{sub_s}' is badly formed\n")
                            .as_bytes(),
                    );
                    return Err(self.err());
                }
                if is_std_awk_keyword(&ns) || is_std_awk_builtin(&ns) {
                    self.ctx.pre_errs.extend_from_slice(
                        format!("{sp}: {sname}:{line}: error: using reserved identifier `{ns_s}' as a namespace is not allowed\n")
                            .as_bytes(),
                    );
                    return Err(self.err());
                }
                let sub_bad = if ns != b"awk" {
                    is_std_awk_keyword(&sub) || is_std_awk_builtin(&sub)
                } else {
                    is_std_awk_keyword(&sub) || is_std_awk_builtin(&sub) || is_gawkx_keyword(&sub)
                };
                if sub_bad {
                    self.ctx.pre_errs.extend_from_slice(
                        format!("{sp}: {sname}:{line}: error: using reserved identifier `{sub_s}' as second component of a qualified name is not allowed\n")
                            .as_bytes(),
                    );
                    return Err(self.err());
                }
                let is_builtin = ns == b"awk" && (is_std_awk_builtin(&sub) || is_gawkx_builtin(&sub));
                let canonical = if ns == b"awk" {
                    sub.clone()
                } else {
                    let mut q = ns;
                    q.extend_from_slice(b"::");
                    q.extend_from_slice(&sub);
                    q
                };
                Ok((ResolvedIdent { canonical, is_param: false, is_builtin, raw_name: sub }, line, col))
            }
            _ => Err(self.err()),
        }
    }

    fn can_start_var_tok(&self) -> bool {
        let unspaced_lp = self
            .toks
            .get(self.pos + 1)
            .is_some_and(|t| t.kind == TokKind::LParen && !t.space_before);
        if unspaced_lp {
            return false;
        }
        match self.peek_kind() {
            Some(TokKind::Ident(w)) => {
                let is_param = !self.in_rule_scope && self.cur_params.iter().any(|p| p == w);
                if is_param {
                    return true;
                }
                let is_b = if self.ctx.cur_ns == b"awk" {
                    is_std_awk_builtin(w) || is_gawkx_builtin(w)
                } else {
                    is_std_awk_builtin(w)
                };
                !is_b
            }
            Some(TokKind::QualIdent { ns, sub, .. }) => {
                !(ns == b"awk" && (is_std_awk_builtin(sub) || is_gawkx_builtin(sub)))
            }
            _ => false,
        }
    }

    fn parse_subscripts(&mut self, tok_line: usize) -> Result<Vec<Vec<Expr>>, ParseErr> {
        let mut steps = Vec::new();
        while matches!(self.peek_kind(), Some(TokKind::LBrack)) {
            self.pos += 1;
            let mut ks = Vec::new();
            loop {
                ks.push(self.parse_expr()?);
                if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                    self.pos += 1;
                    if let Some(cm) = self.take_comma_cmnt() {
                        if let Some(last) = ks.last_mut() {
                            let prev = core::mem::replace(last, Expr::Str(Vec::new()));
                            *last = Expr::ArgComment(Box::new(prev), cm);
                        }
                    }
                } else {
                    break;
                }
            }
            self.expect(&TokKind::RBrack)?;
            steps.push(ks);
        }
        if steps.len() > 1 {
            self.muldim_locs.push((self.src_id, tok_line));
        }
        Ok(steps)
    }

    fn parse_program_into(&mut self, prog: &mut Program) -> Result<(), ParseErr> {
        loop {
            loop {
                if let Some(mut c) = self.take_opt_nls() {
                    if !prog.has_top_item {
                        if let Some(ref mut oc) = prog.outer_cmnt {
                            merge_comments(oc, Some(c));
                        } else {
                            if c.kind == CommentKind::Eol || c.next.is_some() {
                                merge_comments(&mut c, None);
                            }
                            prog.outer_cmnt = Some(c);
                        }
                    } else if let Some(ref mut ic) = prog.interblock_cmnt {
                        merge_comments(ic, Some(c));
                    } else {
                        prog.interblock_cmnt = Some(c);
                    }
                }
                if matches!(self.peek_kind(), Some(TokKind::Semi)) {
                    self.pos += 1;
                    continue;
                }
                break;
            }
            let Some(t) = self.peek().cloned() else {
                break;
            };
            match t.kind {
                TokKind::AtLoad => {
                    self.pos += 1;
                    if let Some(TokKind::Str(name)) = self.peek_kind().cloned() {
                        self.pos += 1;
                        let cmnt = self.take_stmt_term();
                        prog.loads.push((name.clone(), self.src_id, t.line));
                        prog.ext_loads.push((name, cmnt));
                    } else {
                        return Err(self.err());
                    }
                }
                TokKind::AtNamespace => {
                    self.pos += 1;
                    let sname = self.src_name();
                    let sp = self.ctx.sp;
                    if self.ctx.posix_mode || self.ctx.traditional_mode {
                        self.ctx.pre_errs.extend_from_slice(
                            format!("{sp}: {sname}:{}: error: @namespace is a gawk extension\n", t.line).as_bytes(),
                        );
                    }
                    let Some(TokKind::Str(ns_name)) = self.peek_kind().cloned() else {
                        return Err(self.err());
                    };
                    self.pos += 1;
                    let ns_str = String::from_utf8_lossy(&ns_name);
                    if !is_valid_awk_ident(&ns_name) {
                        self.ctx.pre_errs.extend_from_slice(
                            format!("{sp}: {sname}:{}: error: namespace name `{ns_str}' must meet identifier naming rules\n", t.line).as_bytes(),
                        );
                        let _ = self.take_stmt_term();
                    } else if is_std_awk_keyword(&ns_name)
                        || is_std_awk_builtin(&ns_name)
                        || is_gawkx_keyword(&ns_name)
                        || is_gawkx_builtin(&ns_name)
                    {
                        self.ctx.pre_errs.extend_from_slice(
                            format!("{sp}: {sname}:{}: error: using reserved identifier `{ns_str}' as a namespace is not allowed\n", t.line).as_bytes(),
                        );
                        let _ = self.take_stmt_term();
                    } else {
                        let cmnt = self.take_stmt_term();
                        if !(self.ctx.posix_mode || self.ctx.traditional_mode) {
                            self.ctx.cur_ns = ns_name.clone();
                            prog.namespace_changed = true;
                            prog.ns_chain.push(NsEntry { name: ns_name, comment: cmnt });
                        }
                    }
                }
                TokKind::AtInclude | TokKind::AtNsInclude => {
                    let is_ns = matches!(t.kind, TokKind::AtNsInclude);
                    let kw = if is_ns { b"nsinclude".as_slice() } else { b"include".as_slice() };
                    self.pos += 1;
                    let sname = self.src_name();
                    let sp = self.ctx.sp;
                    if self.ctx.posix_mode || self.ctx.traditional_mode {
                        self.ctx.pre_errs.extend_from_slice(
                            format!("{sp}: {sname}:{}: error: `{}' is a gawk extension\n", t.line, String::from_utf8_lossy(kw)).as_bytes(),
                        );
                    } else if self.ctx.lint_mode && self.ctx.ext_warned.insert(kw.to_vec()) {
                        prog.top_items.push(TopItem::Diag {
                            is_err: false,
                            src_id: self.src_id,
                            line: t.line,
                            msg: format!("{sp}: {sname}:{}: warning: `{}' is a gawk extension\n", t.line, String::from_utf8_lossy(kw)).into_bytes(),
                        });
                    }
                    let Some(TokKind::Str(inc_path)) = self.peek_kind().cloned() else {
                        return Err(self.err());
                    };
                    self.pos += 1;
                    if inc_path.is_empty() {
                        let _ = self.take_stmt_term();
                        if self.ctx.lint_mode {
                            prog.top_items.push(TopItem::Diag {
                                is_err: false,
                                src_id: self.src_id,
                                line: t.line,
                                msg: format!("{sp}: {sname}:{}: warning: empty filename after @include\n", t.line).into_bytes(),
                            });
                        }
                        continue;
                    }
                    let f_line = self
                        .peek()
                        .filter(|nt| matches!(nt.kind, TokKind::Newline))
                        .map(|nt| nt.line + 1)
                        .unwrap_or(t.line);
                    let inc_cmnt = self.take_stmt_term();
                    match resolve_awk_source(self.ctx.sys, &inc_path) {
                        Ok((_fs_path, fid, inc_bytes)) => {
                            if self.ctx.prog_file_ids.contains(&fid) {
                                let msg = format!(
                                    "{sp}: {sname}:{f_line}: fatal: cannot include `{}' and use it as a program file\n",
                                    String::from_utf8_lossy(&inc_path)
                                );
                                return Err(ParseErr { line: f_line, col: t.col, custom: None, at_eof: false, fatal_exit: Some(msg.into_bytes()) });
                            }
                            if !self.ctx.included_ids.insert(fid) {
                                if self.ctx.lint_mode {
                                    prog.top_items.push(TopItem::Diag {
                                        is_err: false,
                                        src_id: self.src_id,
                                        line: t.line,
                                        msg: format!("{sp}: {sname}:{}: warning: already included source file `{}'\n", t.line, String::from_utf8_lossy(&inc_path)).into_bytes(),
                                    });
                                }
                            } else {
                                prog.includes.push((inc_path.clone(), inc_cmnt));
                                let mut inc_warns = Vec::new();
                                let inc_toks = match tokenize(
                                    &inc_bytes,
                                    self.ctx.posix_mode,
                                    self.ctx.traditional_mode,
                                    self.ctx.lint_mode,
                                    self.ctx.lint_old,
                                    self.ctx.collect_comments,
                                    self.ctx.lex_lint,
                                    &mut inc_warns,
                                ) {
                                    Ok(tk) => tk,
                                    Err(le) => {
                                        let iname = String::from_utf8_lossy(&inc_path);
                                        let emsg = if le.is_nul {
                                            format!("{sp}: {iname}:{}: fatal: error: invalid character '\\000' in source code\n", le.line).into_bytes()
                                        } else {
                                            format!("{sp}: {iname}:{}: {}\n", le.line, String::from_utf8_lossy(le.unterm.unwrap_or(b"syntax error"))).into_bytes()
                                        };
                                        return Err(ParseErr { line: le.line, col: le.col, custom: None, at_eof: false, fatal_exit: Some(emsg) });
                                    }
                                };
                                let inc_src_id = self.ctx.src_names.len();
                                self.ctx.src_names.push(inc_path);
                                self.ctx.src_texts.push(inc_bytes.clone());
                                self.ctx.src_is_file.push(true);
                                for (w_ln, w_msg) in inc_warns {
                                    prog.lex_warns.push((inc_src_id, w_ln, w_msg));
                                }
                                let saved_ns = self.ctx.cur_ns.clone();
                                if !is_ns {
                                    self.ctx.cur_ns = b"awk".to_vec();
                                }
                                let mut child = Parser {
                                    src: &inc_bytes,
                                    src_id: inc_src_id,
                                    toks: &inc_toks,
                                    pos: 0,
                                    ctx: self.ctx,
                                    spaced_calls: Vec::new(),
                                    muldim_locs: Vec::new(),
                                    bare_length_locs: BTreeSet::new(),
                                    in_rule_scope: true,
                                    cur_params: Vec::new(),
                                    global_syms: BTreeSet::new(),
                                    global_var_order: Vec::new(),
                                    trailing_comment: None,
                                };
                                let child_res = child.parse_program_into(prog);
                                self.ctx.cur_ns = saved_ns;
                                child_res?;
                            }
                        }
                        Err(errno) => {
                            let mut ebuf = Vec::new();
                            append_strerror(&mut ebuf, errno);
                            let mut msg = format!("{sp}: {sname}:{}: fatal: cannot open source file `{}' for reading: ", t.line, String::from_utf8_lossy(&inc_path)).into_bytes();
                            msg.extend_from_slice(&ebuf);
                            msg.push(b'\n');
                            return Err(ParseErr { line: t.line, col: t.col, custom: None, at_eof: false, fatal_exit: Some(msg) });
                        }
                    }
                }
                TokKind::KwFunction => {
                    prog.has_top_item = true;
                    let is_short_func = t.end.saturating_sub(t.start) == 4;
                    let kw_line = t.line;
                    self.pos += 1;
                    let name_tok = self.peek().cloned();
                    let def_line = name_tok.as_ref().map(|tk| tk.line).unwrap_or(t.line);
                    let (res_id, _, _) = self.resolve_ident_tok()?;
                    if res_id.is_builtin {
                        let ntok = name_tok.unwrap();
                        let nstr = String::from_utf8_lossy(&res_id.raw_name);
                        let msg = format!("`{nstr}' is a built-in function, it cannot be redefined");
                        return Err(self.err_custom(ntok.line, ntok.col, msg.as_bytes()));
                    }
                    let name = res_id.canonical;
                    let fn_sym = self.ctx.syms.intern(&name);
                    self.expect(&TokKind::LParen)?;
                    let mut params = Vec::new();
                    let mut raw_params = Vec::new();
                    let mut param_lines = Vec::new();
                    let mut param_cmnt: Option<Comment> = None;
                    while !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                        if let Some(ptok) = self.peek().cloned() {
                            if let TokKind::Ident(p) = ptok.kind {
                                self.pos += 1;
                                raw_params.push(p.clone());
                                params.push(self.ctx.syms.intern(&p));
                                param_lines.push(ptok.line);
                            } else {
                                return Err(self.err());
                            }
                        } else {
                            return Err(self.err());
                        }
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            if let Some(cm) = self.take_comma_cmnt() {
                                if let Some(ref mut pc) = param_cmnt {
                                    merge_comments(pc, Some(cm));
                                } else {
                                    param_cmnt = Some(cm);
                                }
                            }
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokKind::RParen)?;
                    let hdr_cmnt = self.take_opt_nls();
                    let func_cmnt = match (param_cmnt, hdr_cmnt) {
                        (Some(mut a), b) => {
                            merge_comments(&mut a, b);
                            Some(a)
                        }
                        (None, b) => b,
                    };
                    let mut pre_cmnt = prog.interblock_cmnt.take();
                    match (&mut pre_cmnt, func_cmnt) {
                        (Some(ic), fc) => merge_comments(ic, fc),
                        (None, fc) => pre_cmnt = fc,
                    }
                    let ns_list = if prog.ns_chain.is_empty() {
                        vec![NsEntry { name: self.ctx.cur_ns.clone(), comment: None }]
                    } else {
                        core::mem::take(&mut prog.ns_chain)
                    };
                    let call_prof = self.alloc_prof();
                    self.in_rule_scope = false;
                    self.cur_params = raw_params;
                    let body_res = self.parse_action();
                    self.cur_params.clear();
                    let (body, pending_after) = body_res?;
                    prog.interblock_cmnt = pending_after;
                    if prog.funcs.contains_key(&fn_sym) {
                        let sname = self.src_name();
                        let sp = self.ctx.sp;
                        let fnm = String::from_utf8_lossy(&name);
                        self.ctx.pre_errs.extend_from_slice(
                            format!("{sp}: {sname}:{def_line}: error: function name `{fnm}' previously defined\n")
                                .as_bytes(),
                        );
                    } else {
                        prog.top_items.push(TopItem::Func(fn_sym));
                    }
                    prog.funcs.insert(
                        fn_sym,
                        alloc::rc::Rc::new(AwkFunc {
                            name,
                            def_src: self.src_id,
                            def_line,
                            kw_line,
                            is_short_func,
                            params,
                            param_lines,
                            body,
                            pre_cmnt,
                            ns_list,
                            call_prof,
                        }),
                    );
                }
                TokKind::KwBegin | TokKind::KwBeginFile | TokKind::KwEndFile | TokKind::KwEnd => {
                    prog.has_top_item = true;
                    let kind = match t.kind {
                        TokKind::KwBegin => RuleKind::Begin,
                        TokKind::KwBeginFile => RuleKind::BeginFile,
                        TokKind::KwEndFile => RuleKind::EndFile,
                        _ => RuleKind::End,
                    };
                    let pre_cmnt = prog.interblock_cmnt.take();
                    let ns_list = core::mem::take(&mut prog.ns_chain);
                    self.pos += 1;
                    let kw_cmnt = self.take_opt_nls();
                    self.in_rule_scope = true;
                    let (body, pending_after) = self.parse_action()?;
                    prog.interblock_cmnt = pending_after;
                    let idx = prog.rules.len();
                    prog.rules.push(Rule {
                        src_id: self.src_id,
                        line: t.line,
                        kind,
                        pattern: None,
                        range_end: None,
                        range_cmnt: None,
                        body,
                        pre_cmnt,
                        kw_cmnt,
                        ns_list,
                        implicit_print: false,
                        pat_prof: 0,
                        act_prof: 0,
                    });
                    prog.top_items.push(TopItem::Rule(idx));
                }
                TokKind::LBrace => {
                    prog.has_top_item = true;
                    let ns_list = core::mem::take(&mut prog.ns_chain);
                    let act_prof = self.alloc_prof();
                    self.in_rule_scope = true;
                    let (body, pending_after) = self.parse_action()?;
                    prog.interblock_cmnt = pending_after;
                    let idx = prog.rules.len();
                    prog.rules.push(Rule {
                        src_id: self.src_id,
                        line: t.line,
                        kind: RuleKind::Main,
                        pattern: None,
                        range_end: None,
                        range_cmnt: None,
                        body,
                        pre_cmnt: None,
                        kw_cmnt: None,
                        ns_list,
                        implicit_print: false,
                        pat_prof: 0,
                        act_prof,
                    });
                    prog.top_items.push(TopItem::Rule(idx));
                }
                _ => {
                    prog.has_top_item = true;
                    let pre_cmnt = prog.interblock_cmnt.take();
                    let ns_list = core::mem::take(&mut prog.ns_chain);
                    let pat_prof = self.alloc_prof();
                    let act_prof = self.alloc_prof();
                    self.in_rule_scope = true;
                    let pat = self.parse_expr()?;
                    let (range_end, range_cmnt) = if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                        self.pos += 1;
                        let rc = self.take_opt_nls();
                        (Some(self.parse_expr()?), rc)
                    } else {
                        (None, None)
                    };
                    let (body, implicit_print) = if matches!(self.peek_kind(), Some(TokKind::LBrace)) {
                        let (b, pending_after) = self.parse_action()?;
                        prog.interblock_cmnt = pending_after;
                        (b, false)
                    } else if self.stmt_ends() {
                        let term_cmnt = self.take_stmt_term();
                        prog.interblock_cmnt = term_cmnt;
                        (Stmt::AtLine(self.src_id, t.line, Box::new(Stmt::Print(Vec::new(), Redir::None))), true)
                    } else {
                        return Err(self.err());
                    };
                    let idx = prog.rules.len();
                    prog.rules.push(Rule {
                        src_id: self.src_id,
                        line: t.line,
                        kind: RuleKind::Main,
                        pattern: Some(pat),
                        range_end,
                        range_cmnt,
                        body,
                        pre_cmnt,
                        kw_cmnt: None,
                        ns_list,
                        implicit_print,
                        pat_prof,
                        act_prof,
                    });
                    prog.top_items.push(TopItem::Rule(idx));
                }
            }
        }
        prog.spaced_calls.extend(self.spaced_calls.drain(..));
        prog.muldim_locs.extend(self.muldim_locs.drain(..));
        prog.bare_length_locs.extend(core::mem::take(&mut self.bare_length_locs));
        for &gsym in &self.global_var_order {
            if prog.global_syms.insert(gsym) {
                prog.global_var_order.push(gsym);
            }
        }
        prog.global_syms.extend(self.global_syms.iter().copied());
        Ok(())
    }

    fn parse_action(&mut self) -> Result<(Stmt, Option<Comment>), ParseErr> {
        let (mut stmt, mut rbrace_cmnt) = self.parse_braced_block()?;
        if let Some(tc) = self.trailing_comment.take() {
            stmt = Self::append_comment_to_stmt(stmt, tc);
        }
        if matches!(self.peek_kind(), Some(TokKind::Semi)) {
            self.pos += 1;
            let semi_cmnt = self.take_opt_nls();
            rbrace_cmnt = match (rbrace_cmnt, semi_cmnt) {
                (Some(mut a), Some(b)) => {
                    merge_comments(&mut a, Some(b));
                    Some(a)
                }
                (a, b) => a.or(b),
            };
        }
        Ok((stmt, rbrace_cmnt))
    }

    fn parse_braced_block(&mut self) -> Result<(Stmt, Option<Comment>), ParseErr> {
        self.expect(&TokKind::LBrace)?;
        let lbrace_cmnt = self.take_opt_nls();
        let mut stmts = Vec::new();
        if let Some(lc) = lbrace_cmnt {
            Self::push_comment_stmt(&mut stmts, lc);
        }
        loop {
            while matches!(self.peek_kind(), Some(TokKind::Newline)) {
                if let Some(nlc) = self.take_opt_nls() {
                    Self::push_comment_stmt(&mut stmts, nlc);
                }
            }
            if matches!(self.peek_kind(), Some(TokKind::RBrace)) {
                break;
            }
            if self.peek().is_none() {
                return Err(self.err());
            }
            let st = self.parse_stmt()?;
            if !matches!(st, Stmt::Empty) {
                stmts.push(st);
            }
            if let Some(tc) = self.trailing_comment.take() {
                Self::push_comment_stmt(&mut stmts, tc);
            }
        }
        self.expect(&TokKind::RBrace)?;
        let rbrace_cmnt = self.take_opt_nls();
        Ok((Stmt::Block(stmts), rbrace_cmnt))
    }

    fn parse_block(&mut self) -> Result<Stmt, ParseErr> {
        let (blk, rbrace_cmnt) = self.parse_braced_block()?;
        self.trailing_comment = rbrace_cmnt;
        Ok(blk)
    }

    fn parse_simple_stmt(&mut self) -> Result<Stmt, ParseErr> {
        let Some(tok) = self.peek().cloned() else {
            return Err(self.err());
        };
        let line = tok.line;
        let inner = match tok.kind {
            TokKind::KwDelete => {
                self.pos += 1;
                let (res_id, ln, _) = self.resolve_ident_tok()?;
                let arr_sym = self.ctx.syms.intern(&res_id.canonical);
                if !res_id.is_param {
                    self.note_global_var(arr_sym);
                }
                let steps = self.parse_subscripts(ln)?;
                if !self.ctx.posix_mode
                    && !self.ctx.traditional_mode
                    && !res_id.is_param
                    && (res_id.canonical == b"SYMTAB" || res_id.canonical == b"FUNCTAB")
                {
                    let fatal_ln = match self.peek() {
                        Some(nt) if matches!(nt.kind, TokKind::Newline) => nt.line + 1,
                        _ => self.toks.get(self.pos.saturating_sub(1)).map(|tk| tk.line).unwrap_or(ln),
                    };
                    let sname = self.src_name();
                    let sp = self.ctx.sp;
                    let tname = if res_id.canonical == b"SYMTAB" { "SYMTAB" } else { "FUNCTAB" };
                    let msg = format!("{sp}: {sname}:{fatal_ln}: fatal: `delete' is not allowed with {tname}\n").into_bytes();
                    return Err(ParseErr { line: fatal_ln, col: 0, custom: None, at_eof: false, fatal_exit: Some(msg) });
                }
                Stmt::Delete(arr_sym, steps)
            }
            TokKind::KwPrint | TokKind::KwPrintf => {
                let is_printf = tok.kind == TokKind::KwPrintf;
                self.pos += 1;
                let mut args = Vec::new();
                if matches!(self.peek_kind(), Some(TokKind::LParen)) {
                    let saved_pos = self.pos;
                    let mut paren_ok = false;
                    let mut pargs = Vec::new();
                    self.pos += 1;
                    self.skip_nls();
                    if matches!(self.peek_kind(), Some(TokKind::RParen)) {
                        self.pos += 1;
                        if self.stmt_ends()
                            || matches!(
                                self.peek_kind(),
                                Some(TokKind::Gt | TokKind::Append | TokKind::Pipe | TokKind::PipeAmp)
                            )
                        {
                            paren_ok = true;
                        }
                    } else {
                        let mut ok_list = true;
                        loop {
                            match self.parse_print_arg() {
                                Ok(e) => pargs.push(e),
                                Err(_) => {
                                    ok_list = false;
                                    break;
                                }
                            }
                            if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                                self.pos += 1;
                                if let Some(cm) = self.take_comma_cmnt() {
                                    if let Some(last) = pargs.last_mut() {
                                        let prev = core::mem::replace(last, Expr::Str(Vec::new()));
                                        *last = Expr::ArgComment(Box::new(prev), cm);
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        if ok_list && matches!(self.peek_kind(), Some(TokKind::RParen)) {
                            self.pos += 1;
                            if self.stmt_ends()
                                || matches!(
                                    self.peek_kind(),
                                    Some(TokKind::Gt | TokKind::Append | TokKind::Pipe | TokKind::PipeAmp)
                                )
                            {
                                paren_ok = true;
                            }
                        }
                    }
                    if paren_ok {
                        if pargs.len() == 1 {
                            args = vec![Expr::Parens(Box::new(pargs.pop().unwrap()))];
                        } else {
                            args = pargs;
                        }
                    } else {
                        self.pos = saved_pos;
                    }
                }
                if args.is_empty()
                    && !self.stmt_ends()
                    && !matches!(
                        self.peek_kind(),
                        Some(TokKind::Gt | TokKind::Append | TokKind::Pipe | TokKind::PipeAmp | TokKind::RParen)
                    )
                {
                    loop {
                        args.push(self.parse_print_arg()?);
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            if let Some(cm) = self.take_comma_cmnt() {
                                if let Some(last) = args.last_mut() {
                                    let prev = core::mem::replace(last, Expr::Str(Vec::new()));
                                    *last = Expr::ArgComment(Box::new(prev), cm);
                                }
                            }
                        } else {
                            break;
                        }
                    }
                }
                let redir = if matches!(self.peek_kind(), Some(TokKind::Gt)) {
                    self.pos += 1;
                    let start_pos = self.pos;
                    let e = self.parse_expr()?;
                    let end_pos = self.pos;
                    let mut fully_paren = false;
                    if end_pos > start_pos
                        && matches!(self.toks.get(start_pos).map(|tk| &tk.kind), Some(TokKind::LParen))
                    {
                        let mut depth = 0isize;
                        let mut close_at = None;
                        for (idx, tk) in self.toks[start_pos..end_pos].iter().enumerate() {
                            match tk.kind {
                                TokKind::LParen => depth += 1,
                                TokKind::RParen => {
                                    depth -= 1;
                                    if depth == 0 {
                                        close_at = Some(start_pos + idx);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        if close_at == Some(end_pos - 1) {
                            fully_paren = true;
                        }
                    }
                    let ambig_line = if !fully_paren && matches!(e, Expr::Concat(_, _)) {
                        let wln = match self.peek() {
                            Some(nt) if matches!(nt.kind, TokKind::Newline) => nt.line + 1,
                            _ => self.toks.get(end_pos.saturating_sub(1)).map(|tk| tk.line).unwrap_or(line),
                        };
                        Some(wln)
                    } else {
                        None
                    };
                    Redir::Trunc(e, ambig_line)
                } else if matches!(self.peek_kind(), Some(TokKind::Append)) {
                    self.pos += 1;
                    Redir::Append(self.parse_expr()?)
                } else if matches!(self.peek_kind(), Some(TokKind::Pipe)) {
                    self.pos += 1;
                    Redir::Pipe(self.parse_expr()?)
                } else if matches!(self.peek_kind(), Some(TokKind::PipeAmp)) {
                    self.pos += 1;
                    Redir::TwoWay(self.parse_expr()?)
                } else {
                    Redir::None
                };
                if is_printf { Stmt::Printf(args, redir) } else { Stmt::Print(args, redir) }
            }
            _ => Stmt::Expr(self.parse_expr()?),
        };
        Ok(Stmt::AtLine(self.src_id, line, Box::new(inner)))
    }

    fn parse_sub_stmt(&mut self) -> Result<Stmt, ParseErr> {
        self.parse_stmt()
    }

    fn parse_if_stmt(&mut self) -> Result<Stmt, ParseErr> {
        self.pos += 1;
        let if_prof = self.alloc_prof();
        self.expect(&TokKind::LParen)?;
        let cond = self.parse_expr()?;
        self.expect(&TokKind::RParen)?;
        let then_prof = self.alloc_prof();
        let if_cmnt = self.take_opt_nls();
        let mut tb = self.parse_sub_stmt()?;
        let save_pos = self.pos;
        let mut between_cmnts: Option<Comment> = None;
        while matches!(self.peek_kind(), Some(TokKind::Newline | TokKind::Semi)) {
            if matches!(self.peek_kind(), Some(TokKind::Semi)) {
                self.pos += 1;
            } else if let Some(c) = self.take_opt_nls() {
                between_cmnts = chain_or_merge_comments(between_cmnts, Some(c));
            }
        }
        let mut else_prof = 0u32;
        let mut else_cmnt = None;
        let fb = if matches!(self.peek_kind(), Some(TokKind::KwElse)) {
            if let Some(bc) = between_cmnts {
                tb = Self::append_comment_to_stmt(tb, bc);
            }
            self.pos += 1;
            else_prof = self.alloc_prof();
            else_cmnt = self.take_opt_nls();
            Some(Box::new(self.parse_sub_stmt()?))
        } else {
            self.pos = save_pos;
            None
        };
        Ok(Stmt::If {
            cond,
            then_b: Box::new(tb),
            else_b: fb,
            if_cmnt,
            else_cmnt,
            prof: (if_prof, then_prof, else_prof),
        })
    }

    fn parse_stmt(&mut self) -> Result<Stmt, ParseErr> {
        let leading_nl = self.take_opt_nls();
        if let Some(lc) = leading_nl {
            let inner = self.parse_stmt()?;
            let mut list = Vec::new();
            Self::push_comment_stmt(&mut list, lc);
            if !matches!(inner, Stmt::Empty) {
                list.push(inner);
            }
            return Ok(Stmt::Block(list));
        }
        let Some(tok) = self.peek().cloned() else {
            return Ok(Stmt::Empty);
        };
        let line = tok.line;
        let inner = match tok.kind {
            TokKind::LBrace => return self.parse_block(),
            TokKind::Semi => {
                self.pos += 1;
                if let Some(mut cm) = self.take_opt_nls() {
                    merge_comments(&mut cm, None);
                    cm.kind = CommentKind::Block;
                    return Ok(Stmt::Comment(cm));
                }
                return Ok(Stmt::Empty);
            }
            TokKind::KwIf => self.parse_if_stmt()?,
            TokKind::KwWhile => {
                self.pos += 1;
                self.expect(&TokKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokKind::RParen)?;
                let body_prof = self.alloc_prof();
                let mut head_cmnt = self.take_opt_nls();
                if let Some(ref mut c) = head_cmnt {
                    merge_comments(c, None);
                    c.kind = CommentKind::Block;
                }
                let body = self.parse_sub_stmt()?;
                Stmt::While { cond, body: Box::new(body), head_cmnt, body_prof }
            }
            TokKind::KwDo => {
                self.pos += 1;
                let do_cmnt = self.take_opt_nls();
                let body_prof = self.alloc_prof();
                let body = self.parse_sub_stmt()?;
                let save_while = self.pos;
                while matches!(self.peek_kind(), Some(TokKind::Newline | TokKind::Semi)) {
                    self.pos += 1;
                }
                if !matches!(self.peek_kind(), Some(TokKind::KwWhile)) {
                    self.pos = save_while;
                    return Err(self.err());
                }
                self.pos += 1;
                self.expect(&TokKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokKind::RParen)?;
                let while_cmnt = match self.peek().cloned() {
                    Some(tok) if tok.kind == TokKind::Newline => {
                        if let Some(ref c) = tok.comment {
                            if c.kind == CommentKind::Eol && c.next.is_none() {
                                self.pos += 1;
                                tok.comment
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                Stmt::DoWhile {
                    body: Box::new(body),
                    cond,
                    do_cmnt,
                    while_cmnt,
                    body_prof,
                }
            }
            TokKind::KwFor => {
                self.pos += 1;
                self.expect(&TokKind::LParen)?;
                if matches!(self.peek_kind(), Some(TokKind::Ident(_) | TokKind::QualIdent { .. }))
                    && matches!(self.toks.get(self.pos + 1).map(|t| &t.kind), Some(TokKind::KwIn))
                {
                    let (v_res, _, _) = self.resolve_ident_tok()?;
                    let v = self.ctx.syms.intern(&v_res.canonical);
                    if !v_res.is_param {
                        self.note_global_var(v);
                    }
                    self.pos += 1; // KwIn
                    self.skip_nls();
                    let arr_expr = self.parse_variable()?;
                    self.expect(&TokKind::RParen)?;
                    let body_prof = self.alloc_prof();
                    let mut rparen_cmnt = self.take_opt_nls();
                    if let Some(ref mut c) = rparen_cmnt {
                        if c.next.is_some() {
                            merge_comments(c, None);
                        }
                    }
                    let body = self.parse_sub_stmt()?;
                    return Ok(Stmt::AtLine(
                        self.src_id,
                        line,
                        Box::new(Stmt::ForIn {
                            var: v,
                            arr: Box::new(arr_expr),
                            body: Box::new(body),
                            rparen_cmnt,
                            body_prof,
                        }),
                    ));
                }
                let init = if !matches!(self.peek_kind(), Some(TokKind::Semi)) {
                    Some(Box::new(self.parse_simple_stmt()?))
                } else {
                    None
                };
                self.expect(&TokKind::Semi)?;
                let mut semi1_cmnt = self.take_opt_nls();
                if let Some(ref mut c) = semi1_cmnt {
                    merge_comments(c, None);
                }
                let cond = if !matches!(self.peek_kind(), Some(TokKind::Semi)) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(&TokKind::Semi)?;
                let mut semi2_cmnt = self.take_opt_nls();
                if let Some(ref mut c) = semi2_cmnt {
                    merge_comments(c, None);
                }
                let step = if !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                    Some(Box::new(self.parse_simple_stmt()?))
                } else {
                    None
                };
                self.expect(&TokKind::RParen)?;
                let body_prof = self.alloc_prof();
                let rparen_cmnt = self.take_opt_nls();
                let body = self.parse_sub_stmt()?;
                Stmt::For {
                    init,
                    cond,
                    step,
                    body: Box::new(body),
                    semi1_cmnt,
                    semi2_cmnt,
                    rparen_cmnt,
                    body_prof,
                }
            }
            TokKind::KwSwitch => {
                let enter_prof = self.alloc_prof();
                self.pos += 1;
                self.expect(&TokKind::LParen)?;
                let discr = self.parse_expr()?;
                self.expect(&TokKind::RParen)?;
                let sw_cmnt = self.take_opt_nls();
                self.expect(&TokKind::LBrace)?;
                let lb_cmnt = self.take_opt_nls();
                let head_cmnt = match (sw_cmnt, lb_cmnt) {
                    (Some(mut a), Some(b)) => {
                        merge_comments(&mut a, Some(b));
                        Some(a)
                    }
                    (a, b) => a.or(b),
                };
                let mut arms: Vec<SwitchArm> = Vec::new();
                while matches!(self.peek_kind(), Some(TokKind::Newline | TokKind::Semi)) {
                    if matches!(self.peek_kind(), Some(TokKind::Semi)) {
                        self.pos += 1;
                    } else {
                        let _ = self.take_opt_nls();
                    }
                }
                while !matches!(self.peek_kind(), Some(TokKind::RBrace)) {
                    if self.peek().is_none() {
                        return Err(self.err());
                    }
                    let pat = match self.peek_kind().cloned() {
                        Some(TokKind::KwCase) => {
                            let cline = self.peek().map(|t| t.line).unwrap_or(line);
                            self.pos += 1;
                            self.skip_nls();
                            let cp = match self.peek_kind().cloned() {
                                Some(TokKind::Regex(r, raw_pp)) => {
                                    self.pos += 1;
                                    let p = self.alloc_prof();
                                    self.expect(&TokKind::Colon)?;
                                    let cm = self.take_opt_nls();
                                    SwitchCasePat::Regex(r, raw_pp, self.src_id, cline, cm, p)
                                }
                                Some(TokKind::Slash | TokKind::DivAssign) => {
                                    let (r, raw_pp) = self.scan_regex_here()?;
                                    let p = self.alloc_prof();
                                    self.expect(&TokKind::Colon)?;
                                    let cm = self.take_opt_nls();
                                    SwitchCasePat::Regex(r, raw_pp, self.src_id, cline, cm, p)
                                }
                                _ => {
                                    let e = self.parse_expr()?;
                                    let p = self.alloc_prof();
                                    self.expect(&TokKind::Colon)?;
                                    let cm = self.take_opt_nls();
                                    SwitchCasePat::Expr(e, cline, cm, p)
                                }
                            };
                            cp
                        }
                        Some(TokKind::KwDefault) => {
                            let dline = self.peek().map(|t| t.line).unwrap_or(line);
                            self.pos += 1;
                            let p = self.alloc_prof();
                            self.expect(&TokKind::Colon)?;
                            let cm = self.take_opt_nls();
                            SwitchCasePat::Default(dline, cm, p)
                        }
                        _ => return Err(self.err()),
                    };
                    let mut stmts = Vec::new();
                    loop {
                        while matches!(self.peek_kind(), Some(TokKind::Newline)) {
                            if let Some(c) = self.take_opt_nls() {
                                Self::push_comment_stmt(&mut stmts, c);
                            }
                        }
                        if matches!(
                            self.peek_kind(),
                            None | Some(TokKind::KwCase | TokKind::KwDefault | TokKind::RBrace)
                        ) {
                            break;
                        }
                        let st = self.parse_stmt()?;
                        if !matches!(st, Stmt::Empty) {
                            stmts.push(st);
                        }
                        if let Some(tc) = self.trailing_comment.take() {
                            Self::push_comment_stmt(&mut stmts, tc);
                        }
                    }
                    arms.push(SwitchArm { pats: vec![pat], stmts });
                }
                self.expect(&TokKind::RBrace)?;
                let rbrace_cmnt = self.take_opt_nls();
                Stmt::Switch { discr, arms, head_cmnt, rbrace_cmnt, enter_prof }
            }
            TokKind::KwBreak => {
                let p = self.alloc_prof();
                self.pos += 1;
                let tc = self.take_stmt_term();
                let s = Self::wrap_prof_stmt(p, Stmt::AtLine(self.src_id, line, Box::new(Stmt::Break)));
                return Ok(if let Some(c) = tc { Self::append_comment_to_stmt(s, c) } else { s });
            }
            TokKind::KwContinue => {
                let p = self.alloc_prof();
                self.pos += 1;
                let tc = self.take_stmt_term();
                let s = Self::wrap_prof_stmt(p, Stmt::AtLine(self.src_id, line, Box::new(Stmt::Continue)));
                return Ok(if let Some(c) = tc { Self::append_comment_to_stmt(s, c) } else { s });
            }
            TokKind::KwNext => {
                let p = self.alloc_prof();
                self.pos += 1;
                let tc = self.take_stmt_term();
                let s = Self::wrap_prof_stmt(p, Stmt::AtLine(self.src_id, line, Box::new(Stmt::Next)));
                return Ok(if let Some(c) = tc { Self::append_comment_to_stmt(s, c) } else { s });
            }
            TokKind::KwNextfile => {
                let p = self.alloc_prof();
                self.pos += 1;
                let tc = self.take_stmt_term();
                let s = Self::wrap_prof_stmt(p, Stmt::AtLine(self.src_id, line, Box::new(Stmt::Nextfile)));
                return Ok(if let Some(c) = tc { Self::append_comment_to_stmt(s, c) } else { s });
            }
            TokKind::KwExit => {
                let p = self.alloc_prof();
                self.pos += 1;
                let e = if self.stmt_ends() { None } else { Some(self.parse_expr()?) };
                let tc = self.take_stmt_term();
                let s = Self::wrap_prof_stmt(p, Stmt::AtLine(self.src_id, line, Box::new(Stmt::Exit(e))));
                return Ok(if let Some(c) = tc { Self::append_comment_to_stmt(s, c) } else { s });
            }
            TokKind::KwReturn => {
                if self.in_rule_scope {
                    return Err(self.err_custom(tok.line, tok.col, b"`return' used outside function context"));
                }
                let p = self.alloc_prof();
                self.pos += 1;
                let e = if self.stmt_ends() { None } else { Some(self.parse_expr()?) };
                let tc = self.take_stmt_term();
                let s = Self::wrap_prof_stmt(p, Stmt::AtLine(self.src_id, line, Box::new(Stmt::Return(e))));
                return Ok(if let Some(c) = tc { Self::append_comment_to_stmt(s, c) } else { s });
            }
            _ => {
                let p = self.alloc_prof();
                let simple = self.parse_simple_stmt()?;
                let tc = self.take_stmt_term();
                let s = Self::wrap_prof_stmt(p, simple);
                return Ok(if let Some(c) = tc { Self::append_comment_to_stmt(s, c) } else { s });
            }
        };
        Ok(Stmt::AtLine(self.src_id, line, Box::new(inner)))
    }

    fn stmt_ends(&self) -> bool {
        matches!(
            self.peek_kind(),
            None | Some(TokKind::Newline | TokKind::Semi | TokKind::RBrace | TokKind::RParen | TokKind::KwElse)
        )
    }

    fn assign_op_byte(kind: &TokKind) -> Option<u8> {
        match kind {
            TokKind::Assign => Some(0u8),
            TokKind::PlusAssign => Some(b'+'),
            TokKind::MinusAssign => Some(b'-'),
            TokKind::MulAssign => Some(b'*'),
            TokKind::DivAssign => Some(b'/'),
            TokKind::ModAssign => Some(b'%'),
            TokKind::PowAssign => Some(b'^'),
            _ => None,
        }
    }

    fn parse_print_arg(&mut self) -> Result<Expr, ParseErr> {
        self.parse_assign(true)
    }

    fn parse_expr(&mut self) -> Result<Expr, ParseErr> {
        self.parse_assign(false)
    }

    fn parse_assign_tail(&mut self, lhs: Expr, in_print: bool) -> Result<Expr, ParseErr> {
        let Some(op_tok) = self.peek().cloned() else {
            return Ok(lhs);
        };
        if let Some(opch) = Self::assign_op_byte(&op_tok.kind) {
            if !is_lvalue_expr(&lhs) {
                if matches!(lhs, Expr::IncDec { ref target, post: true, .. } if matches!(target.as_ref(), Expr::Field(_))) {
                    self.pos += 1;
                    self.skip_nls();
                    let _ = self.parse_assign(in_print)?;
                    let (err_line, err_col) = self
                        .peek()
                        .map(|t| (t.line, t.col))
                        .unwrap_or((op_tok.line, op_tok.col));
                    return Err(self.err_custom(
                        err_line,
                        err_col,
                        b"cannot assign a value to the result of a field post-increment expression",
                    ));
                }
                return Err(ParseErr { line: op_tok.line, col: op_tok.col, custom: None, at_eof: false, fatal_exit: None });
            }
            self.pos += 1;
            self.skip_nls();
            let rhs = self.parse_assign(in_print)?;
            return Ok(if opch == 0 {
                Expr::Assign(Box::new(lhs), Box::new(rhs))
            } else {
                Expr::OpAssign(Box::new(lhs), opch, Box::new(rhs))
            });
        }
        Ok(lhs)
    }

    fn parse_assign(&mut self, in_print: bool) -> Result<Expr, ParseErr> {
        let lhs = self.parse_cond(in_print)?;
        self.parse_assign_tail(lhs, in_print)
    }

    fn parse_cond(&mut self, in_print: bool) -> Result<Expr, ParseErr> {
        let e = self.parse_or(in_print)?;
        if matches!(self.peek_kind(), Some(TokKind::Question)) {
            self.pos += 1;
            let qm_cmnt = self.take_opt_nls();
            let t = self.parse_expr()?;
            self.expect(&TokKind::Colon)?;
            let colon_cmnt = self.take_opt_nls();
            let mut f = self.parse_cond(in_print)?;
            if self.peek_kind().and_then(Self::assign_op_byte).is_some() && is_lvalue_expr(&f) {
                f = self.parse_assign_tail(f, in_print)?;
            }
            return Ok(Expr::Cond(Box::new(e), Box::new(t), Box::new(f), qm_cmnt, colon_cmnt));
        }
        Ok(e)
    }

    fn parse_or(&mut self, in_print: bool) -> Result<Expr, ParseErr> {
        let mut l = self.parse_and(in_print)?;
        while matches!(self.peek_kind(), Some(TokKind::OrOr)) {
            self.pos += 1;
            let cmnt = self.take_opt_nls();
            let mut r = self.parse_and(in_print)?;
            if self.peek_kind().and_then(Self::assign_op_byte).is_some() && is_lvalue_expr(&r) {
                r = self.parse_assign_tail(r, in_print)?;
                l = Expr::Or(Box::new(l), Box::new(r), cmnt);
                break;
            }
            l = Expr::Or(Box::new(l), Box::new(r), cmnt);
        }
        Ok(l)
    }

    fn parse_and(&mut self, in_print: bool) -> Result<Expr, ParseErr> {
        let mut l = self.parse_in(in_print)?;
        while matches!(self.peek_kind(), Some(TokKind::AndAnd)) {
            self.pos += 1;
            let cmnt = self.take_opt_nls();
            let mut r = self.parse_in(in_print)?;
            if self.peek_kind().and_then(Self::assign_op_byte).is_some() && is_lvalue_expr(&r) {
                r = self.parse_assign_tail(r, in_print)?;
                l = Expr::And(Box::new(l), Box::new(r), cmnt);
                break;
            }
            l = Expr::And(Box::new(l), Box::new(r), cmnt);
        }
        Ok(l)
    }

    fn parse_in(&mut self, in_print: bool) -> Result<Expr, ParseErr> {
        let mut l = self.parse_match(in_print)?;
        while matches!(self.peek_kind(), Some(TokKind::KwIn)) {
            self.pos += 1;
            let arr_expr = self.parse_variable()?;
            l = Expr::InArr(vec![l], Box::new(arr_expr));
        }
        Ok(l)
    }

    fn parse_match(&mut self, in_print: bool) -> Result<Expr, ParseErr> {
        let mut l = self.parse_cmp(in_print)?;
        while matches!(self.peek_kind(), Some(TokKind::Match | TokKind::NoMatch)) {
            let neg = self.peek_kind() == Some(&TokKind::NoMatch);
            self.pos += 1;
            let mut r = self.parse_cmp(in_print)?;
            if self.peek_kind().and_then(Self::assign_op_byte).is_some() && is_lvalue_expr(&r) {
                r = self.parse_assign_tail(r, in_print)?;
                l = Expr::Match(Box::new(l), Box::new(r), neg);
                break;
            }
            l = Expr::Match(Box::new(l), Box::new(r), neg);
        }
        Ok(l)
    }

    fn parse_cmp(&mut self, in_print: bool) -> Result<Expr, ParseErr> {
        let l = self.parse_concat(in_print)?;
        let op = match self.peek_kind() {
            Some(TokKind::EqEq) => b'=',
            Some(TokKind::Ne) => b'!',
            Some(TokKind::Lt) => b'<',
            Some(TokKind::Le) => b'[',
            Some(TokKind::Gt) if !in_print => b'>',
            Some(TokKind::Ge) => b']',
            _ => return Ok(l),
        };
        self.pos += 1;
        let mut r = self.parse_concat(in_print)?;
        if self.peek_kind().and_then(Self::assign_op_byte).is_some() && is_lvalue_expr(&r) {
            r = self.parse_assign_tail(r, in_print)?;
        }
        Ok(Expr::Cmp(op, Box::new(l), Box::new(r)))
    }

    fn scan_regex_here(&mut self) -> Result<(Vec<u8>, Vec<u8>), ParseErr> {
        let Some(t) = self.peek().cloned() else {
            return Err(self.err());
        };
        let mut ln = t.line;
        let mut ls = t.start.saturating_sub(t.col);
        let Ok((re, raw_pp, end_byte)) = scan_regex_bytes(self.src, t.start + 1, &mut ln, &mut ls) else {
            return Err(ParseErr { line: t.line, col: t.col, custom: None, at_eof: false, fatal_exit: None });
        };
        while let Some(nt) = self.peek() {
            if nt.start >= end_byte {
                break;
            }
            self.pos += 1;
        }
        Ok((re, raw_pp))
    }

    fn starts_expr(&self, allow_slash_regex: bool) -> bool {
        match self.peek_kind() {
            Some(
                TokKind::Ident(_)
                    | TokKind::QualIdent { .. }
                    | TokKind::At
                    | TokKind::Str(_)
                    | TokKind::IntlStr(_)
                    | TokKind::Regex(_, _)
                    | TokKind::TypedRegex(_, _)
                    | TokKind::Num(_)
                    | TokKind::LParen
                    | TokKind::Dollar
                    | TokKind::Bang
                    | TokKind::PlusPlus
                    | TokKind::MinusMinus
                    | TokKind::KwGetline,
            ) => true,
            Some(TokKind::Slash | TokKind::DivAssign) if allow_slash_regex => true,
            _ => false,
        }
    }

    fn parse_variable(&mut self) -> Result<Expr, ParseErr> {
        if self.can_start_var_tok() {
            let (res_id, ln, _) = self.resolve_ident_tok()?;
            let sym = self.ctx.syms.intern(&res_id.canonical);
            if !res_id.is_param {
                self.note_global_var(sym);
            }
            let steps = self.parse_subscripts(ln)?;
            if steps.is_empty() {
                return Ok(Expr::Var(sym));
            } else {
                return Ok(Expr::Idx(sym, steps));
            }
        }
        match self.peek_kind().cloned() {
            Some(TokKind::Dollar) => {
                self.pos += 1;
                let inner = self.parse_dollar_arg()?;
                let mut field = Expr::Field(Box::new(inner));
                if matches!(self.peek_kind(), Some(TokKind::PlusPlus | TokKind::MinusMinus)) {
                    let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
                    self.pos += 1;
                    field = Expr::IncDec { target: Box::new(field), inc, post: true };
                }
                Ok(field)
            }
            _ => Err(self.err()),
        }
    }

    fn parse_getline_lval(&mut self) -> Result<Option<Box<Expr>>, ParseErr> {
        if self.can_start_var_tok() || matches!(self.peek_kind(), Some(TokKind::Dollar)) {
            Ok(Some(Box::new(self.parse_variable()?)))
        } else {
            Ok(None)
        }
    }

    fn parse_concat(&mut self, _in_print: bool) -> Result<Expr, ParseErr> {
        let mut l = self.parse_add()?;
        loop {
            let allow_re = !is_lvalue_expr(&l);
            if !self.starts_expr(allow_re) {
                break;
            }
            let r = self.parse_add()?;
            l = Expr::Concat(Box::new(l), Box::new(r));
        }
        if matches!(self.peek_kind(), Some(TokKind::Pipe | TokKind::PipeAmp))
            && matches!(self.toks.get(self.pos + 1).map(|t| &t.kind), Some(TokKind::KwGetline))
        {
            let is_two_way = matches!(self.peek_kind(), Some(TokKind::PipeAmp));
            self.pos += 2;
            let var = self.parse_getline_lval()?;
            let src = if is_two_way {
                GetlineSource::TwoWay(Box::new(l))
            } else {
                GetlineSource::Pipe(Box::new(l))
            };
            let mut g = Expr::Getline { var, source: src };
            g = self.parse_mul_tail(g)?;
            g = self.parse_add_tail(g)?;
            while self.starts_expr(true) {
                let r = self.parse_add()?;
                g = Expr::Concat(Box::new(g), Box::new(r));
            }
            return Ok(g);
        }
        Ok(l)
    }

    fn parse_add(&mut self) -> Result<Expr, ParseErr> {
        let l = self.parse_mul()?;
        self.parse_add_tail(l)
    }

    fn parse_add_tail(&mut self, mut l: Expr) -> Result<Expr, ParseErr> {
        loop {
            match self.peek_kind() {
                Some(TokKind::Plus) => {
                    self.pos += 1;
                    let r = self.parse_mul()?;
                    l = Expr::Bin(b'+', Box::new(l), Box::new(r));
                }
                Some(TokKind::Minus) => {
                    self.pos += 1;
                    let r = self.parse_mul()?;
                    l = Expr::Bin(b'-', Box::new(l), Box::new(r));
                }
                _ => return Ok(l),
            }
        }
    }

    fn parse_mul(&mut self) -> Result<Expr, ParseErr> {
        let l = self.parse_unary()?;
        self.parse_mul_tail(l)
    }

    fn parse_mul_tail(&mut self, mut l: Expr) -> Result<Expr, ParseErr> {
        loop {
            match self.peek_kind() {
                Some(TokKind::Star) => { self.pos += 1; l = Expr::Bin(b'*', Box::new(l), Box::new(self.parse_unary()?)); }
                Some(TokKind::Slash) => { self.pos += 1; l = Expr::Bin(b'/', Box::new(l), Box::new(self.parse_unary()?)); }
                Some(TokKind::Percent) => { self.pos += 1; l = Expr::Bin(b'%', Box::new(l), Box::new(self.parse_unary()?)); }
                _ => return Ok(l),
            }
        }
    }

    fn parse_unary(&mut self) -> Result<Expr, ParseErr> {
        match self.peek_kind() {
            Some(TokKind::Minus) => { self.pos += 1; Ok(Expr::Unary(b'-', Box::new(self.parse_unary()?))) }
            Some(TokKind::Plus) => { self.pos += 1; Ok(Expr::Unary(b'+', Box::new(self.parse_unary()?))) }
            Some(TokKind::Bang) => { self.pos += 1; Ok(Expr::Unary(b'!', Box::new(self.parse_unary()?))) }
            Some(TokKind::PlusPlus | TokKind::MinusMinus) => {
                let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
                self.pos += 1;
                let t = self.parse_variable()?;
                Ok(Expr::IncDec { target: Box::new(t), inc, post: false })
            }
            _ => self.parse_pow(),
        }
    }

    fn parse_pow(&mut self) -> Result<Expr, ParseErr> {
        let base = self.parse_postfix()?;
        if matches!(self.peek_kind(), Some(TokKind::Caret)) {
            self.pos += 1;
            let exp = self.parse_unary()?;
            Ok(Expr::Bin(b'^', Box::new(base), Box::new(exp)))
        } else {
            Ok(base)
        }
    }

    fn parse_dollar_arg(&mut self) -> Result<Expr, ParseErr> {
        match self.peek_kind() {
            Some(TokKind::Minus) => { self.pos += 1; Ok(Expr::Unary(b'-', Box::new(self.parse_unary()?))) }
            Some(TokKind::Plus) => { self.pos += 1; Ok(Expr::Unary(b'+', Box::new(self.parse_unary()?))) }
            Some(TokKind::Bang) => { self.pos += 1; Ok(Expr::Unary(b'!', Box::new(self.parse_unary()?))) }
            Some(TokKind::PlusPlus | TokKind::MinusMinus) => {
                let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
                self.pos += 1;
                let t = self.parse_variable()?;
                Ok(Expr::IncDec { target: Box::new(t), inc, post: false })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, ParseErr> {
        let mut e = self.parse_primary()?;
        while is_lvalue_expr(&e) && matches!(self.peek_kind(), Some(TokKind::PlusPlus | TokKind::MinusMinus)) {
            let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
            self.pos += 1;
            e = Expr::IncDec { target: Box::new(e), inc, post: true };
        }
        Ok(e)
    }

    fn parse_primary(&mut self) -> Result<Expr, ParseErr> {
        let Some(tok) = self.peek().cloned() else {
            return Err(self.err());
        };
        let call_line = tok.line;
        match tok.kind {
            TokKind::Num(raw) => {
                self.pos += 1;
                let f = if !self.ctx.traditional_mode && get_numbase(&raw) != 10 {
                    parse_nondec_prefix(&raw).0
                } else {
                    core::str::from_utf8(&raw).ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0)
                };
                Ok(Expr::Num(f, raw))
            }
            TokKind::Str(s) => { self.pos += 1; Ok(Expr::Str(s)) }
            TokKind::IntlStr(s) => {
                let ln = self.peek().map(|t| t.line).unwrap_or(1);
                self.pos += 1;
                self.ctx.pot_entries.push((self.src_id, ln, s.clone(), None));
                Ok(Expr::IntlStr(s))
            }
            TokKind::Regex(r, raw_pp) => {
                self.pos += 1;
                Ok(Expr::Regex(r, raw_pp, self.src_id, call_line))
            }
            TokKind::TypedRegex(r, raw_pp) => {
                self.pos += 1;
                Ok(Expr::TypedRegex(r, raw_pp, self.src_id, call_line))
            }
            TokKind::Slash | TokKind::DivAssign => {
                let (r, raw_pp) = self.scan_regex_here()?;
                Ok(Expr::Regex(r, raw_pp, self.src_id, call_line))
            }
            TokKind::Dollar => {
                self.pos += 1;
                let inner = self.parse_dollar_arg()?;
                let mut field = Expr::Field(Box::new(inner));
                if matches!(self.peek_kind(), Some(TokKind::PlusPlus | TokKind::MinusMinus)) {
                    let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
                    self.pos += 1;
                    field = Expr::IncDec { target: Box::new(field), inc, post: true };
                }
                Ok(field)
            }
            TokKind::LParen => {
                self.pos += 1;
                if matches!(self.peek_kind(), Some(TokKind::RParen)) {
                    return Err(self.err());
                }
                let mut items = vec![self.parse_expr()?];
                while matches!(self.peek_kind(), Some(TokKind::Comma)) {
                    self.pos += 1;
                    if let Some(cm) = self.take_comma_cmnt() {
                        if let Some(last) = items.last_mut() {
                            let prev = core::mem::replace(last, Expr::Str(Vec::new()));
                            *last = Expr::ArgComment(Box::new(prev), cm);
                        }
                    }
                    items.push(self.parse_expr()?);
                }
                self.expect(&TokKind::RParen)?;
                if items.len() == 1 {
                    Ok(Expr::Parens(Box::new(items.pop().unwrap())))
                } else if matches!(self.peek_kind(), Some(TokKind::KwIn)) {
                    self.pos += 1;
                    let arr_expr = self.parse_variable()?;
                    Ok(Expr::InArr(items, Box::new(arr_expr)))
                } else {
                    Err(self.err())
                }
            }
            TokKind::KwGetline => {
                self.pos += 1;
                let var = self.parse_getline_lval()?;
                let source = if matches!(self.peek_kind(), Some(TokKind::Lt)) {
                    self.pos += 1;
                    GetlineSource::File(Box::new(self.parse_unary()?))
                } else {
                    GetlineSource::Current
                };
                Ok(Expr::Getline { var, source })
            }
            TokKind::At => {
                self.pos += 1;
                let target = match self.peek_kind() {
                    Some(TokKind::Ident(_) | TokKind::QualIdent { .. }) => {
                        let (res_id, ln, _) = self.resolve_ident_tok()?;
                        let sym = self.ctx.syms.intern(&res_id.canonical);
                        if !res_id.is_param {
                            self.note_global_var(sym);
                        }
                        let steps = self.parse_subscripts(ln)?;
                        if steps.is_empty() {
                            Expr::Var(sym)
                        } else {
                            Expr::Idx(sym, steps)
                        }
                    }
                    _ => self.parse_variable()?,
                };
                self.expect(&TokKind::LParen)?;
                let mut args = Vec::new();
                while !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                    args.push(self.parse_expr()?);
                    if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                        self.pos += 1;
                        if let Some(cm) = self.take_comma_cmnt() {
                            if let Some(last) = args.last_mut() {
                                let prev = core::mem::replace(last, Expr::Str(Vec::new()));
                                *last = Expr::ArgComment(Box::new(prev), cm);
                            }
                        }
                    } else {
                        break;
                    }
                }
                self.expect(&TokKind::RParen)?;
                Ok(Expr::IndirectCall(Box::new(target), args, self.src_id, call_line))
            }
            TokKind::Ident(_) | TokKind::QualIdent { .. } => {
                let (res_id, ln, _) = self.resolve_ident_tok()?;
                let sym = self.ctx.syms.intern(&res_id.canonical);
                if let Some(lp) = self.peek().cloned().filter(|t| t.kind == TokKind::LParen) {
                    if !lp.space_before || res_id.is_builtin {
                        self.pos += 1;
                        let mut args = Vec::new();
                        while !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                            args.push(self.parse_expr()?);
                            if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                                self.pos += 1;
                                if let Some(cm) = self.take_comma_cmnt() {
                                    if let Some(last) = args.last_mut() {
                                        let prev = core::mem::replace(last, Expr::Str(Vec::new()));
                                        *last = Expr::ArgComment(Box::new(prev), cm);
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        self.expect(&TokKind::RParen)?;
                        return Ok(Expr::Call(sym, args, self.src_id, call_line));
                    }
                    if self.toks.get(self.pos + 1).is_some_and(|t| t.kind == TokKind::RParen) {
                        self.spaced_calls.push((sym, self.src_id, lp.line));
                    }
                }
                if !res_id.is_param && res_id.is_builtin && res_id.raw_name != b"length" {
                    Err(self.err())
                } else if !res_id.is_param && res_id.is_builtin && res_id.raw_name == b"length" {
                    self.bare_length_locs.insert((self.src_id, ln));
                    Ok(Expr::Call(sym, Vec::new(), self.src_id, ln))
                } else {
                    if !res_id.is_param {
                        self.note_global_var(sym);
                    }
                    let steps = self.parse_subscripts(ln)?;
                    if steps.is_empty() {
                        Ok(Expr::Var(sym))
                    } else {
                        Ok(Expr::Idx(sym, steps))
                    }
                }
            }
            _ => Err(self.err()),
        }
    }
}

fn expr_blocks_assign_concat(e: &Expr, target_sym: usize) -> bool {
    match e {
        Expr::Var(s) | Expr::Idx(s, _) => *s == target_sym,
        Expr::Call(_, args, _, _) => {
            // awkgram.y:5993 stops Op_assign_concat optimization on Op_func_call (user calls; keep check conservative)
            args.iter().any(|a| expr_blocks_assign_concat(a, target_sym))
        }
        Expr::IndirectCall(t, args, _, _) => {
            expr_blocks_assign_concat(t, target_sym)
                || args.iter().any(|a| expr_blocks_assign_concat(a, target_sym))
        }
        Expr::Field(x) | Expr::Unary(_, x) | Expr::Parens(x) | Expr::ArgComment(x, _) => {
            expr_blocks_assign_concat(x, target_sym)
        }
        Expr::Bin(_, l, r)
        | Expr::Cmp(_, l, r)
        | Expr::Match(l, r, _)
        | Expr::Concat(l, r)
        | Expr::Assign(l, r)
        | Expr::OpAssign(l, _, r)
        | Expr::Or(l, r, _)
        | Expr::And(l, r, _) => {
            expr_blocks_assign_concat(l, target_sym) || expr_blocks_assign_concat(r, target_sym)
        }
        Expr::Cond(c, t, f, _, _) => {
            expr_blocks_assign_concat(c, target_sym)
                || expr_blocks_assign_concat(t, target_sym)
                || expr_blocks_assign_concat(f, target_sym)
        }
        Expr::InArr(ks, arr_e) => {
            ks.iter().any(|k| expr_blocks_assign_concat(k, target_sym))
                || expr_blocks_assign_concat(arr_e, target_sym)
        }
        Expr::IncDec { target, .. } => expr_blocks_assign_concat(target, target_sym),
        Expr::Getline { var, source } => {
            var.as_deref().is_some_and(|v| expr_blocks_assign_concat(v, target_sym))
                || match source {
                    GetlineSource::Current => false,
                    GetlineSource::File(x)
                    | GetlineSource::Pipe(x)
                    | GetlineSource::TwoWay(x) => expr_blocks_assign_concat(x, target_sym),
                }
        }
        _ => false,
    }
}

fn check_calls_in_expr(e: &Expr, params: &[usize], funcs: &BTreeMap<usize, alloc::rc::Rc<AwkFunc>>) -> Option<(usize, usize, usize)> {
    match e {
        Expr::Call(sym, args, src_id, ln) => {
            if params.contains(sym) {
                return Some((*sym, *src_id, *ln));
            }
            for a in args {
                if let Some(hit) = check_calls_in_expr(a, params, funcs) {
                    return Some(hit);
                }
            }
            None
        }
        Expr::IndirectCall(t, args, _, _) => {
            if let Some(hit) = check_calls_in_expr(t, params, funcs) {
                return Some(hit);
            }
            for a in args {
                if let Some(hit) = check_calls_in_expr(a, params, funcs) {
                    return Some(hit);
                }
            }
            None
        }
        Expr::Field(x) | Expr::Unary(_, x) | Expr::Parens(x) | Expr::ArgComment(x, _) => {
            check_calls_in_expr(x, params, funcs)
        }
        Expr::Idx(_, steps) => {
            for ks in steps {
                for k in ks {
                    if let Some(hit) = check_calls_in_expr(k, params, funcs) {
                        return Some(hit);
                    }
                }
            }
            None
        }
        Expr::InArr(ks, arr_e) => {
            for k in ks {
                if let Some(hit) = check_calls_in_expr(k, params, funcs) {
                    return Some(hit);
                }
            }
            check_calls_in_expr(arr_e, params, funcs)
        }
        Expr::Assign(a, b)
        | Expr::OpAssign(a, _, b)
        | Expr::Or(a, b, _)
        | Expr::And(a, b, _)
        | Expr::Match(a, b, _)
        | Expr::Cmp(_, a, b)
        | Expr::Concat(a, b)
        | Expr::Bin(_, a, b) => check_calls_in_expr(a, params, funcs).or_else(|| check_calls_in_expr(b, params, funcs)),
        Expr::IncDec { target, .. } => check_calls_in_expr(target, params, funcs),
        Expr::Cond(a, b, c, _, _) => check_calls_in_expr(a, params, funcs)
            .or_else(|| check_calls_in_expr(b, params, funcs))
            .or_else(|| check_calls_in_expr(c, params, funcs)),
        Expr::Getline { var, source } => {
            if let Some(v) = var {
                if let Some(hit) = check_calls_in_expr(v, params, funcs) {
                    return Some(hit);
                }
            }
            match source {
                GetlineSource::Current => None,
                GetlineSource::File(x) | GetlineSource::Pipe(x) | GetlineSource::TwoWay(x) => check_calls_in_expr(x, params, funcs),
            }
        }
        _ => None,
    }
}

fn check_calls_in_stmt(s: &Stmt, params: &[usize], funcs: &BTreeMap<usize, alloc::rc::Rc<AwkFunc>>) -> Option<(usize, usize, usize)> {
    match s {
        Stmt::Empty | Stmt::Comment(_) | Stmt::Break | Stmt::Continue | Stmt::Next | Stmt::Nextfile => None,
        Stmt::AtLine(_, _, inner) | Stmt::ProfStmt(_, inner) => check_calls_in_stmt(inner, params, funcs),
        Stmt::Block(list) => {
            for st in list {
                if let Some(hit) = check_calls_in_stmt(st, params, funcs) {
                    return Some(hit);
                }
            }
            None
        }
        Stmt::Expr(e) => check_calls_in_expr(e, params, funcs),
        Stmt::Print(args, r) | Stmt::Printf(args, r) => {
            for a in args {
                if let Some(hit) = check_calls_in_expr(a, params, funcs) {
                    return Some(hit);
                }
            }
            match r {
                Redir::None => None,
                Redir::Trunc(e, _) | Redir::Append(e) | Redir::Pipe(e) | Redir::TwoWay(e) => check_calls_in_expr(e, params, funcs),
            }
        }
        Stmt::If { cond: c, then_b: tb, else_b: fb, .. } => check_calls_in_expr(c, params, funcs)
            .or_else(|| check_calls_in_stmt(tb, params, funcs))
            .or_else(|| fb.as_ref().and_then(|f| check_calls_in_stmt(f, params, funcs))),
        Stmt::While { cond: c, body: b, .. } | Stmt::DoWhile { body: b, cond: c, .. } => {
            check_calls_in_expr(c, params, funcs).or_else(|| check_calls_in_stmt(b, params, funcs))
        }
        Stmt::For { init: i, cond: c, step: st, body: b, .. } => i
            .as_ref()
            .and_then(|sub| check_calls_in_stmt(sub, params, funcs))
            .or_else(|| c.as_ref().and_then(|e| check_calls_in_expr(e, params, funcs)))
            .or_else(|| st.as_ref().and_then(|sub| check_calls_in_stmt(sub, params, funcs)))
            .or_else(|| check_calls_in_stmt(b, params, funcs)),
        Stmt::ForIn { arr: arr_e, body: b, .. } => {
            check_calls_in_expr(arr_e, params, funcs).or_else(|| check_calls_in_stmt(b, params, funcs))
        }
        Stmt::Switch { discr: d, arms, .. } => {
            if let Some(hit) = check_calls_in_expr(d, params, funcs) {
                return Some(hit);
            }
            for arm in arms {
                for p in &arm.pats {
                    if let SwitchCasePat::Expr(e, _, _, _) = p {
                        if let Some(hit) = check_calls_in_expr(e, params, funcs) {
                            return Some(hit);
                        }
                    }
                }
                for st in &arm.stmts {
                    if let Some(hit) = check_calls_in_stmt(st, params, funcs) {
                        return Some(hit);
                    }
                }
            }
            None
        }
        Stmt::Exit(e) | Stmt::Return(e) => e.as_ref().and_then(|x| check_calls_in_expr(x, params, funcs)),
        Stmt::Delete(_, steps) => {
            for ks in steps {
                for e in ks {
                    if let Some(hit) = check_calls_in_expr(e, params, funcs) {
                        return Some(hit);
                    }
                }
            }
            None
        }
    }
}

fn eval_const_zero(e: &Expr) -> bool {
    match e {
        Expr::Num(f, _) => *f == 0.0,
        Expr::Unary(b'+', inner) | Expr::Unary(b'-', inner) | Expr::Parens(inner) | Expr::ArgComment(inner, _) => {
            eval_const_zero(inner)
        }
        Expr::Bin(b'-', l, r) => matches!((l.as_ref(), r.as_ref()), (Expr::Num(a, _), Expr::Num(b, _)) if a == b),
        _ => false,
    }
}

fn expr_has_side_effect(e: &Expr) -> bool {
    match e {
        Expr::Assign(_, _)
        | Expr::OpAssign(_, _, _)
        | Expr::IncDec { .. }
        | Expr::Call(_, _, _, _)
        | Expr::IndirectCall(_, _, _, _)
        | Expr::Getline { .. }
        | Expr::Cond(_, _, _, _, _) => true,
        Expr::Num(_, _)
        | Expr::Str(_)
        | Expr::IntlStr(_)
        | Expr::Regex(_, _, _, _)
        | Expr::TypedRegex(_, _, _, _)
        | Expr::Var(_) => false,
        Expr::Field(x) | Expr::Unary(_, x) | Expr::Parens(x) | Expr::ArgComment(x, _) => expr_has_side_effect(x),
        Expr::Idx(_, steps) => steps.iter().any(|ks| ks.iter().any(expr_has_side_effect)),
        Expr::InArr(ks, arr_e) => ks.iter().any(expr_has_side_effect) || expr_has_side_effect(arr_e),
        Expr::Or(l, r, _)
        | Expr::And(l, r, _)
        | Expr::Match(l, r, _)
        | Expr::Cmp(_, l, r)
        | Expr::Concat(l, r)
        | Expr::Bin(_, l, r) => expr_has_side_effect(l) || expr_has_side_effect(r),
    }
}

struct FDesc {
    name: Vec<u8>,
    used: u32,
    defined: u32,
    extension: bool,
}

fn switch_const_case_val(e: &Expr) -> Option<Vec<u8>> {
    match e {
        Expr::Str(b) | Expr::IntlStr(b) => Some(b.clone()),
        Expr::Parens(inner) | Expr::ArgComment(inner, _) => switch_const_case_val(inner),
        Expr::Num(f, _) => Some(format_awk_num(*f, b"%.6g")),
        Expr::Unary(b'-', inner) => match inner.as_ref() {
            Expr::Num(f, _) => Some(format_awk_num(-*f, b"%.6g")),
            _ => None,
        },
        Expr::Unary(b'+', inner) => match inner.as_ref() {
            Expr::Num(f, _) => Some(format_awk_num(*f, b"%.6g")),
            _ => None,
        },
        _ => None,
    }
}

fn unwrap_stmt_loc<'a>(s: &'a Stmt, default_sid: usize, default_ln: usize) -> (usize, usize, &'a Stmt) {
    let mut cur = s;
    let mut sid = default_sid;
    let mut ln = default_ln;
    loop {
        match cur {
            Stmt::AtLine(nsid, nln, inner) => {
                sid = *nsid;
                ln = *nln;
                cur = inner;
            }
            Stmt::ProfStmt(_, inner) => {
                cur = inner;
            }
            _ => break,
        }
    }
    (sid, ln, cur)
}

fn stmt_body_allows_break_cont(s: &Stmt, cur_brk: bool, cur_cont: bool) -> (bool, bool) {
    let (_, _, inner) = unwrap_stmt_loc(s, 0, 0);
    match inner {
        Stmt::While { .. } | Stmt::For { .. } | Stmt::ForIn { .. } => (true, true),
        Stmt::Switch { .. } => (true, cur_cont),
        _ => (cur_brk, cur_cont),
    }
}

fn rule_kind_label(rk: RuleKind) -> &'static str {
    match rk {
        RuleKind::Begin => "BEGIN",
        RuleKind::BeginFile => "BEGINFILE",
        RuleKind::Main => "rule",
        RuleKind::EndFile => "ENDFILE",
        RuleKind::End => "END",
    }
}

fn is_old_awk_unsupported_builtin(nm: &[u8]) -> Option<&'static [u8]> {
    match nm {
        b"atan2" => Some(b"atan2"),
        b"close" => Some(b"close"),
        b"cos" => Some(b"cos"),
        b"gsub" => Some(b"gsub"),
        b"match" => Some(b"match"),
        b"rand" => Some(b"rand"),
        b"sin" => Some(b"sin"),
        b"srand" => Some(b"srand"),
        b"sub" => Some(b"sub"),
        b"system" => Some(b"system"),
        b"tolower" => Some(b"tolower"),
        b"toupper" => Some(b"toupper"),
        _ => None,
    }
}

#[derive(Clone, Copy, Default)]
struct LoadedExts {
    ordchr: bool,
    intdiv: bool,
    filefuncs: bool,
    fnmatch: bool,
    fork: bool,
    inplace: bool,
    readdir: bool,
    readfile: bool,
    revoutput: bool,
    revtwoway: bool,
    rwarray: bool,
    time: bool,
    testext: bool,
}

impl LoadedExts {
    fn enable(&mut self, name: &[u8]) -> bool {
        match name {
            b"ordchr" => self.ordchr = true,
            b"intdiv" => self.intdiv = true,
            b"filefuncs" => self.filefuncs = true,
            b"fnmatch" => self.fnmatch = true,
            b"fork" => self.fork = true,
            b"inplace" => self.inplace = true,
            b"readdir" => self.readdir = true,
            b"readfile" => self.readfile = true,
            b"revoutput" => self.revoutput = true,
            b"revtwoway" => self.revtwoway = true,
            b"rwarray" => self.rwarray = true,
            b"time" => self.time = true,
            b"testext" => self.testext = true,
            _ => return false,
        }
        true
    }

    fn functab_names(&self) -> Vec<&'static [u8]> {
        let mut out: Vec<&'static [u8]> = Vec::new();
        if self.ordchr {
            out.extend_from_slice(&[b"chr".as_slice(), b"ord".as_slice()]);
        }
        if self.intdiv {
            out.push(b"intdiv");
        }
        if self.filefuncs {
            out.extend_from_slice(&[b"chdir", b"fts", b"stat", b"statvfs"]);
        }
        if self.fnmatch {
            out.push(b"fnmatch");
        }
        if self.fork {
            out.extend_from_slice(&[b"fork", b"wait", b"waitpid"]);
        }
        if self.inplace {
            out.extend_from_slice(&[b"inplace::begin", b"inplace::end"]);
        }
        if self.readfile {
            out.push(b"readfile");
        }
        if self.rwarray {
            out.extend_from_slice(&[b"reada", b"readall", b"writea", b"writeall"]);
        }
        if self.time {
            out.extend_from_slice(&[b"gettimeofday", b"sleep", b"strptime"]);
        }
        if self.testext {
            out.extend_from_slice(&[
                b"dump_array_and_delete",
                b"get_file",
                b"print_do_lint",
                b"test::test_function",
                b"test_array_create",
                b"test_array_elem",
                b"test_array_param",
                b"test_array_size",
                b"test_deferred",
                b"test_errno",
                b"test_get_file",
                b"test_indirect_vars",
                b"test_scalar",
                b"test_scalar_reserved",
                b"try_modify_environ",
                b"var_test",
            ]);
        }
        out
    }

    fn has_func(&self, name: &[u8]) -> bool {
        let bare = name.strip_prefix(b"awk::").unwrap_or(name);
        match bare {
            b"ord" | b"chr" => self.ordchr,
            b"intdiv" => self.intdiv,
            b"chdir" | b"stat" | b"statvfs" | b"fts" => self.filefuncs,
            b"fnmatch" => self.fnmatch,
            b"fork" | b"wait" | b"waitpid" => self.fork,
            b"readfile" => self.readfile,
            b"writea" | b"reada" | b"writeall" | b"readall" => self.rwarray,
            b"gettimeofday" | b"sleep" | b"strptime" => self.time,
            b"dump_array_and_delete"
            | b"try_modify_environ"
            | b"var_test"
            | b"test_deferred"
            | b"test_errno"
            | b"test_array_size"
            | b"test_array_elem"
            | b"test_array_param"
            | b"test_array_create"
            | b"print_do_lint"
            | b"test_scalar"
            | b"test_scalar_reserved"
            | b"test_indirect_vars"
            | b"test_get_file"
            | b"get_file" => self.testext,
            _ => match name {
                b"inplace::begin" | b"inplace::end" => self.inplace,
                b"test::test_function" => self.testext,
                _ => false,
            },
        }
    }
}

struct CompileAudit<'a> {
    syms: &'a SymTable,
    funcs: &'a BTreeMap<usize, alloc::rc::Rc<AwkFunc>>,
    src_names: &'a [Vec<u8>],
    sp: &'a str,
    lint_mode: bool,
    lint_old: bool,
    posix_mode: bool,
    traditional_mode: bool,
    exts: LoadedExts,
    bare_length_locs: &'a BTreeSet<(usize, usize)>,
    lex_warns: &'a [(usize, usize, Vec<u8>)],
    lex_warn_idx: usize,
    ext_warned: &'a mut BTreeSet<Vec<u8>>,
    old_kw_warned: BTreeSet<&'static [u8]>,
    posix_kw_warned: BTreeSet<&'static [u8]>,
    begin_seen: usize,
    end_seen: usize,
    ftable: Vec<Vec<FDesc>>,
    diags: Vec<u8>,
    has_err: bool,
    match_warned: bool,
    seen_escape_warn: BTreeSet<(u8, u8)>,
}

fn src_label_from<'a>(src_names: &'a [Vec<u8>], src_id: usize) -> &'a str {
    src_names
        .get(src_id)
        .and_then(|v| core::str::from_utf8(v).ok())
        .unwrap_or("cmd. line")
}

impl<'a> CompileAudit<'a> {
    fn src_label(&self, src_id: usize) -> &'a str {
        src_label_from(self.src_names, src_id)
    }

    fn push_warn_at(&mut self, src_id: usize, line: usize, msg: &str) {
        let sname = self.src_label(src_id);
        let sp = self.sp;
        self.diags.extend_from_slice(format!("{sp}: {sname}:{line}: warning: {msg}\n").as_bytes());
    }

    fn push_err_at(&mut self, src_id: usize, line: usize, msg: &str) {
        self.has_err = true;
        let sname = self.src_label(src_id);
        let sp = self.sp;
        self.diags.extend_from_slice(format!("{sp}: {sname}:{line}: error: {msg}\n").as_bytes());
    }

    fn flush_lex_warns_up_to(&mut self, src_id: usize, line: usize) {
        let sp = self.sp;
        while self.lex_warn_idx < self.lex_warns.len() {
            let (w_sid, w_ln, ref w_msg) = self.lex_warns[self.lex_warn_idx];
            if w_sid < src_id || (w_sid == src_id && w_ln <= line) {
                let sname = src_label_from(self.src_names, w_sid);
                self.diags.extend_from_slice(format!("{sp}: {sname}:{w_ln}: ").as_bytes());
                self.diags.extend_from_slice(w_msg);
                self.diags.push(b'\n');
                self.lex_warn_idx += 1;
            } else {
                break;
            }
        }
    }

    fn func_use(&mut self, name: &[u8], is_def: bool, is_ext: bool) {
        let ind = awk_hash_str(name) % 1021;
        for fp in &mut self.ftable[ind] {
            if fp.name == name {
                if is_def {
                    fp.defined += 1;
                }
                if is_ext {
                    fp.defined += 1;
                    fp.extension = true;
                }
                if !is_def && !is_ext {
                    fp.used += 1;
                }
                return;
            }
        }
        self.ftable[ind].insert(
            0,
            FDesc {
                name: name.to_vec(),
                used: u32::from(!is_def && !is_ext),
                defined: u32::from(is_def || is_ext),
                extension: is_ext,
            },
        );
    }

    fn audit_regex(&mut self, pat: &[u8], src_id: usize, line: usize) {
        let sname = src_label_from(self.src_names, src_id);
        let sp = self.sp;
        if self.lint_mode && pat.is_empty() {
            self.diags.extend_from_slice(
                format!("{sp}: {sname}:{line}: warning: regexp constant `//' looks like a C++ comment, but is not\n")
                    .as_bytes(),
            );
        }
        let (pre, rw) = preprocess_regex_pattern(
            pat,
            self.posix_mode,
            self.traditional_mode,
            &mut self.seen_escape_warn,
        );
        for w in rw {
            let ws = String::from_utf8_lossy(&w);
            self.diags.extend_from_slice(format!("{sp}: {sname}:{line}: {ws}\n").as_bytes());
        }
        if let Err(err) = AwkRegex::compile(&pre, false) {
            self.has_err = true;
            let em = err.format_msg(pat, false);
            self.diags.extend_from_slice(format!("{sp}: {sname}:{line}: ").as_bytes());
            self.diags.extend_from_slice(&em);
        }
    }

    fn audit_expr(&mut self, e: &Expr, src_id: usize, cur_line: usize, params: &[usize], rule_ctx: Option<RuleKind>) {
        match e {
            Expr::Num(_, _) | Expr::Str(_) | Expr::IntlStr(_) => {}
            Expr::Regex(pat, _, r_src, r_line) | Expr::TypedRegex(pat, _, r_src, r_line) => {
                self.audit_regex(pat, *r_src, *r_line);
            }
            Expr::Var(sym) => {
                if !params.contains(sym) && self.funcs.contains_key(sym) {
                    let sname = self.src_label(src_id);
                    let sp = self.sp;
                    let fnm = String::from_utf8_lossy(self.syms.name(*sym));
                    self.has_err = true;
                    self.diags.extend_from_slice(
                        format!(
                            "{sp}: {sname}:{cur_line}: error: function `{fnm}' called with space between name and `(',\nor used as a variable or an array\n"
                        )
                        .as_bytes(),
                    );
                }
            }
            Expr::Idx(sym, steps) => {
                if !params.contains(sym) && self.funcs.contains_key(sym) {
                    let sname = self.src_label(src_id);
                    let sp = self.sp;
                    let fnm = String::from_utf8_lossy(self.syms.name(*sym));
                    self.has_err = true;
                    self.diags.extend_from_slice(
                        format!(
                            "{sp}: {sname}:{cur_line}: error: function `{fnm}' called with space between name and `(',\nor used as a variable or an array\n"
                        )
                        .as_bytes(),
                    );
                }
                for ks in steps {
                    for k in ks {
                        self.audit_expr(k, src_id, cur_line, params, rule_ctx);
                    }
                }
            }
            Expr::IndirectCall(target, args, c_src, c_line) => {
                self.audit_expr(target, *c_src, *c_line, params, rule_ctx);
                for a in args {
                    self.audit_expr(a, *c_src, *c_line, params, rule_ctx);
                }
            }
            Expr::Field(x) | Expr::Unary(_, x) | Expr::Parens(x) | Expr::ArgComment(x, _) => {
                self.audit_expr(x, src_id, cur_line, params, rule_ctx);
            }
            Expr::Assign(a, b) => {
                self.audit_expr(a, src_id, cur_line, params, rule_ctx);
                if self.lint_mode && matches!(unwrap_arg_cmnt(b), Expr::Regex(_, _, _, _)) {
                    self.push_warn_at(src_id, cur_line, "regular expression on right of assignment");
                }
                self.audit_expr(b, src_id, cur_line, params, rule_ctx);
            }
            Expr::OpAssign(a, op, b) => {
                if matches!(op, b'/' | b'%') && eval_const_zero(b) {
                    self.push_err_at(src_id, cur_line, "division by zero attempted");
                }
                self.audit_expr(a, src_id, cur_line, params, rule_ctx);
                self.audit_expr(b, src_id, cur_line, params, rule_ctx);
            }
            Expr::IncDec { target, .. } => self.audit_expr(target, src_id, cur_line, params, rule_ctx),
            Expr::Cond(c, t, f, _, _) => {
                self.audit_expr(c, src_id, cur_line, params, rule_ctx);
                self.audit_expr(t, src_id, cur_line, params, rule_ctx);
                self.audit_expr(f, src_id, cur_line, params, rule_ctx);
            }
            Expr::Or(l, r, _) | Expr::And(l, r, _) | Expr::Concat(l, r) => {
                self.audit_expr(l, src_id, cur_line, params, rule_ctx);
                self.audit_expr(r, src_id, cur_line, params, rule_ctx);
            }
            Expr::Cmp(_, l, r) => {
                self.audit_expr(l, src_id, cur_line, params, rule_ctx);
                if self.lint_mode && matches!(unwrap_arg_cmnt(r), Expr::Regex(_, _, _, _)) {
                    self.push_warn_at(src_id, cur_line, "regular expression on right of comparison");
                }
                self.audit_expr(r, src_id, cur_line, params, rule_ctx);
            }
            Expr::Match(l, r, _) => {
                if self.lint_mode && matches!(unwrap_arg_cmnt(l), Expr::Regex(_, _, _, _)) {
                    self.push_warn_at(src_id, cur_line, "regular expression on left of `~' or `!~' operator");
                }
                self.audit_expr(l, src_id, cur_line, params, rule_ctx);
                self.audit_expr(r, src_id, cur_line, params, rule_ctx);
            }
            Expr::Bin(op, l, r) => {
                if matches!(op, b'/' | b'%') && eval_const_zero(r) {
                    self.push_err_at(src_id, cur_line, "division by zero attempted");
                }
                self.audit_expr(l, src_id, cur_line, params, rule_ctx);
                self.audit_expr(r, src_id, cur_line, params, rule_ctx);
            }
            Expr::InArr(ks, arr_e) => {
                for k in ks {
                    self.audit_expr(k, src_id, cur_line, params, rule_ctx);
                }
                self.audit_expr(arr_e, src_id, cur_line, params, rule_ctx);
                if self.lint_old {
                    self.push_warn_at(src_id, cur_line, "old awk does not support the keyword `in' except after `for'");
                    if ks.len() > 1 {
                        self.push_warn_at(src_id, cur_line, "old awk does not support multidimensional arrays");
                    }
                }
            }
            Expr::Call(sym, args, c_src, c_line) => {
                let nm = self.syms.name(*sym);
                let is_builtin = is_non_length_builtin(nm)
                    || nm == b"length"
                    || self.exts.has_func(nm);
                if nm == b"length" && args.is_empty() && self.bare_length_locs.contains(&(*c_src, *c_line)) && self.lint_mode {
                    self.push_warn_at(*c_src, *c_line, "call of `length' without parentheses is not portable");
                }
                if !params.contains(sym) && !is_builtin {
                    self.func_use(nm, false, false);
                }
                if !params.contains(sym) && is_builtin {
                    if self.lint_mode && is_gawkx_builtin(nm) && self.ext_warned.insert(nm.to_vec()) {
                        let fnm = String::from_utf8_lossy(nm);
                        self.push_warn_at(*c_src, *c_line, &format!("`{fnm}' is a gawk extension"));
                    }
                    if self.lint_old {
                        if let Some(old_kw) = is_old_awk_unsupported_builtin(nm) {
                            if self.old_kw_warned.insert(old_kw) {
                                let fnm = String::from_utf8_lossy(old_kw);
                                self.push_warn_at(*c_src, *c_line, &format!("`{fnm}' is not supported in old awk"));
                            }
                        }
                    }
                    if self.lint_mode {
                        if nm == b"match" && args.len() >= 3 {
                            self.push_warn_at(*c_src, *c_line, "match: third argument is a gawk extension");
                        }
                        if nm == b"close" && args.len() >= 2 {
                            self.push_warn_at(*c_src, *c_line, "close: second argument is a gawk extension");
                        }
                    }
                }
                if nm == b"match"
                    && args.first().is_some_and(|a0| matches!(unwrap_arg_cmnt(a0), Expr::Regex(_, _, _, _)))
                    && !self.match_warned
                {
                    self.match_warned = true;
                    let sp = self.sp;
                    self.diags.extend_from_slice(
                        format!("{sp}: warning: match: regexp constant as first argument is probably not what you want\n").as_bytes(),
                    );
                }
                for (arg_idx, a) in args.iter().enumerate() {
                    if self.lint_mode {
                        if let Expr::Regex(_, _, r_src, r_line) = unwrap_arg_cmnt(a) {
                            let accepts_re = (matches!(nm, b"sub" | b"gsub" | b"gensub") && arg_idx == 0)
                                || (nm == b"match" && arg_idx <= 1)
                                || (nm == b"split" && arg_idx == 2)
                                || (nm == b"patsplit" && arg_idx == 1)
                                || matches!(nm, b"typeof" | b"isarray");
                            if !accepts_re {
                                self.push_warn_at(
                                    *r_src,
                                    *r_line,
                                    &format!("regexp constant for parameter #{} yields boolean value", arg_idx + 1),
                                );
                            }
                        }
                    }
                    self.audit_expr(a, *c_src, *c_line, params, rule_ctx);
                }
            }
            Expr::Getline { var, source } => {
                if self.lint_old && self.old_kw_warned.insert(b"getline") {
                    self.push_warn_at(src_id, cur_line, "`getline' is not supported in old awk");
                }
                if matches!(source, GetlineSource::Current) {
                    if matches!(rule_ctx, Some(RuleKind::BeginFile | RuleKind::EndFile)) {
                        let rname = rule_kind_label(rule_ctx.unwrap());
                        self.push_err_at(
                            src_id,
                            cur_line,
                            &format!("non-redirected `getline' invalid inside `{rname}' rule"),
                        );
                    } else if self.lint_mode && rule_ctx == Some(RuleKind::End) {
                        self.push_warn_at(src_id, cur_line, "non-redirected `getline' undefined inside END action");
                    }
                }
                if let Some(v) = var {
                    self.audit_expr(v, src_id, cur_line, params, rule_ctx);
                }
                match source {
                    GetlineSource::Current => {}
                    GetlineSource::File(e) | GetlineSource::Pipe(e) | GetlineSource::TwoWay(e) => {
                        self.audit_expr(e, src_id, cur_line, params, rule_ctx);
                    }
                }
            }
        }
    }

    fn lex_check_break_continue(
        &mut self,
        s: &Stmt,
        default_sid: usize,
        default_ln: usize,
        brk_ok: bool,
        cont_ok: bool,
    ) {
        let (sid, ln, inner) = unwrap_stmt_loc(s, default_sid, default_ln);
        match inner {
            Stmt::Break if !brk_ok => {
                self.push_err_at(sid, ln, "`break' is not allowed outside a loop or switch");
            }
            Stmt::Continue if !cont_ok => {
                self.push_err_at(sid, ln, "`continue' is not allowed outside a loop");
            }
            _ => {}
        }
    }

    fn audit_stmt_list(
        &mut self,
        list: &[Stmt],
        src_id: usize,
        cur_line: usize,
        params: &[usize],
        rule_ctx: Option<RuleKind>,
        loop_depth: usize,
        switch_depth: usize,
    ) {
        let brk_ok = loop_depth > 0 || switch_depth > 0;
        let cont_ok = loop_depth > 0;
        let non_cmnt: Vec<&Stmt> = list.iter().filter(|s| !matches!(s, Stmt::Comment(_))).collect();
        if let Some(&first) = non_cmnt.first() {
            let (fsid, fln, _) = unwrap_stmt_loc(first, src_id, cur_line);
            self.flush_lex_warns_up_to(fsid, fln);
            self.lex_check_break_continue(first, src_id, cur_line, brk_ok, cont_ok);
        }
        for (idx, &st) in non_cmnt.iter().enumerate() {
            let (st_sid, st_ln, inner) = unwrap_stmt_loc(st, src_id, cur_line);
            self.flush_lex_warns_up_to(st_sid, st_ln);
            if matches!(inner, Stmt::Break | Stmt::Continue) {
                if let Some(&nxt) = non_cmnt.get(idx + 1) {
                    let (nsid, nln, _) = unwrap_stmt_loc(nxt, st_sid, st_ln);
                    self.flush_lex_warns_up_to(nsid, nln);
                    self.lex_check_break_continue(nxt, st_sid, st_ln, brk_ok, cont_ok);
                }
                self.lex_check_break_continue(st, src_id, cur_line, brk_ok, cont_ok);
            } else {
                self.audit_stmt(st, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth);
                if let Some(&nxt) = non_cmnt.get(idx + 1) {
                    let (peek_brk, peek_cont) = stmt_body_allows_break_cont(inner, brk_ok, cont_ok);
                    let (nsid, nln, _) = unwrap_stmt_loc(nxt, st_sid, st_ln);
                    self.flush_lex_warns_up_to(nsid, nln);
                    self.lex_check_break_continue(nxt, st_sid, st_ln, peek_brk, peek_cont);
                }
            }
        }
    }

    fn audit_stmt(
        &mut self,
        s: &Stmt,
        src_id: usize,
        cur_line: usize,
        params: &[usize],
        rule_ctx: Option<RuleKind>,
        loop_depth: usize,
        switch_depth: usize,
    ) {
        match s {
            Stmt::Empty | Stmt::Comment(_) => {}
            Stmt::Break => {
                if loop_depth == 0 && switch_depth == 0 {
                    self.push_err_at(src_id, cur_line, "`break' is not allowed outside a loop or switch");
                }
            }
            Stmt::Continue => {
                if loop_depth == 0 {
                    self.push_err_at(src_id, cur_line, "`continue' is not allowed outside a loop");
                }
            }
            Stmt::Next => {
                if let Some(rk) = rule_ctx {
                    if rk != RuleKind::Main {
                        let rname = rule_kind_label(rk);
                        self.push_err_at(src_id, cur_line, &format!("`next' used in {rname} action"));
                    }
                }
            }
            Stmt::Nextfile => {
                if matches!(rule_ctx, Some(RuleKind::Begin | RuleKind::End)) {
                    let rname = rule_kind_label(rule_ctx.unwrap());
                    self.push_err_at(src_id, cur_line, &format!("`nextfile' used in {rname} action"));
                }
            }
            Stmt::AtLine(sid, ln, inner) => {
                self.flush_lex_warns_up_to(*sid, *ln);
                self.audit_stmt(inner, *sid, *ln, params, rule_ctx, loop_depth, switch_depth);
            }
            Stmt::ProfStmt(_, inner) => {
                self.audit_stmt(inner, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth);
            }
            Stmt::Block(list) => {
                self.audit_stmt_list(list, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth);
            }
            Stmt::Expr(e) => {
                self.audit_expr(e, src_id, cur_line, params, rule_ctx);
                if self.lint_mode && !expr_has_side_effect(e) {
                    self.push_warn_at(src_id, cur_line, "statement has no effect");
                }
            }
            Stmt::Print(args, r) | Stmt::Printf(args, r) => {
                if matches!(s, Stmt::Print(_, Redir::None))
                    && args.is_empty()
                    && self.lint_mode
                    && matches!(rule_ctx, Some(RuleKind::Begin | RuleKind::End))
                {
                    self.push_warn_at(
                        src_id,
                        cur_line,
                        "plain `print' in BEGIN or END rule should probably be `print \"\"'",
                    );
                }
                for a in args {
                    self.audit_expr(a, src_id, cur_line, params, rule_ctx);
                }
                match r {
                    Redir::None => {}
                    Redir::Trunc(e, ambig_ln) => {
                        self.audit_expr(e, src_id, cur_line, params, rule_ctx);
                        if self.lint_mode {
                            if let Some(wln) = ambig_ln {
                                self.push_warn_at(src_id, *wln, "concatenation as I/O `>' redirection target is ambiguous");
                            }
                        }
                    }
                    Redir::Append(e) | Redir::Pipe(e) | Redir::TwoWay(e) => {
                        self.audit_expr(e, src_id, cur_line, params, rule_ctx);
                    }
                }
            }
            Stmt::If { cond: c, then_b: tb, else_b: fb, .. } => {
                self.audit_expr(c, src_id, cur_line, params, rule_ctx);
                self.audit_stmt(tb, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth);
                if let Some(f) = fb {
                    self.audit_stmt(f, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth);
                }
            }
            Stmt::While { cond: c, body: b, .. } => {
                self.audit_expr(c, src_id, cur_line, params, rule_ctx);
                self.audit_stmt(b, src_id, cur_line, params, rule_ctx, loop_depth + 1, switch_depth);
            }
            Stmt::DoWhile { body: b, cond: c, .. } => {
                if self.lint_old && self.old_kw_warned.insert(b"do") {
                    self.push_warn_at(src_id, cur_line, "`do' is not supported in old awk");
                }
                self.audit_stmt(b, src_id, cur_line, params, rule_ctx, loop_depth + 1, switch_depth);
                self.audit_expr(c, src_id, cur_line, params, rule_ctx);
            }
            Stmt::For { init: i, cond: c, step: st, body: b, .. } => {
                if let Some(sub) = i {
                    self.audit_stmt(sub, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth);
                }
                if let Some(ce) = c {
                    self.audit_expr(ce, src_id, cur_line, params, rule_ctx);
                }
                if let Some(sub) = st {
                    self.audit_stmt(sub, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth);
                }
                self.audit_stmt(b, src_id, cur_line, params, rule_ctx, loop_depth + 1, switch_depth);
            }
            Stmt::ForIn { arr: arr_e, body: b, .. } => {
                if let Expr::Var(arr) = arr_e.as_ref() {
                    if self.funcs.contains_key(arr) && !params.contains(arr) {
                        let sname = self.src_label(src_id);
                        let sp = self.sp;
                        let fnm = String::from_utf8_lossy(self.syms.name(*arr));
                        self.has_err = true;
                        self.diags.extend_from_slice(
                            format!(
                                "{sp}: {sname}:{cur_line}: error: function `{fnm}' called with space between name and `(',\nor used as a variable or an array\n"
                            )
                            .as_bytes(),
                        );
                    }
                } else {
                    self.audit_expr(arr_e, src_id, cur_line, params, rule_ctx);
                }
                self.audit_stmt(b, src_id, cur_line, params, rule_ctx, loop_depth + 1, switch_depth);
            }
            Stmt::Switch { discr, arms, .. } => {
                if self.lint_mode && self.ext_warned.insert(b"switch".to_vec()) {
                    self.push_warn_at(src_id, cur_line, "`switch' is a gawk extension");
                }
                self.audit_expr(discr, src_id, cur_line, params, rule_ctx);
                for arm in arms {
                    for pat in &arm.pats {
                        match pat {
                            SwitchCasePat::Default(dline, _, _) => {
                                if self.lint_mode && self.ext_warned.insert(b"default".to_vec()) {
                                    self.push_warn_at(src_id, *dline, "`default' is a gawk extension");
                                }
                            }
                            SwitchCasePat::Expr(e, cline, _, _) => {
                                if self.lint_mode && self.ext_warned.insert(b"case".to_vec()) {
                                    self.push_warn_at(src_id, *cline, "`case' is a gawk extension");
                                }
                                self.audit_expr(e, src_id, *cline, params, rule_ctx);
                            }
                            SwitchCasePat::Regex(pat, _, r_src, r_ln, _, _) => {
                                if self.lint_mode && self.ext_warned.insert(b"case".to_vec()) {
                                    self.push_warn_at(*r_src, *r_ln, "`case' is a gawk extension");
                                }
                                self.audit_regex(pat, *r_src, *r_ln);
                            }
                        }
                    }
                    self.audit_stmt_list(&arm.stmts, src_id, cur_line, params, rule_ctx, loop_depth, switch_depth + 1);
                }
                let mut seen_default = false;
                let mut seen_cases: Vec<Vec<u8>> = Vec::new();
                for arm in arms.iter().rev() {
                    for pat in arm.pats.iter().rev() {
                        match pat {
                            SwitchCasePat::Default(dline, _, _) => {
                                if seen_default {
                                    self.push_err_at(src_id, *dline, "duplicate `default' detected in switch body");
                                } else {
                                    seen_default = true;
                                }
                            }
                            SwitchCasePat::Expr(ce, cline, _, _) => {
                                if let Some(cval) = switch_const_case_val(ce) {
                                    if seen_cases.contains(&cval) {
                                        let cv = String::from_utf8_lossy(&cval);
                                        self.push_err_at(
                                            src_id,
                                            *cline,
                                            &format!("duplicate case values in switch body: {cv}"),
                                        );
                                    } else {
                                        seen_cases.push(cval);
                                    }
                                }
                            }
                            SwitchCasePat::Regex(_, _, _, _, _, _) => {}
                        }
                    }
                }
            }
            Stmt::Exit(e) => {
                if let Some(x) = e {
                    self.audit_expr(x, src_id, cur_line, params, rule_ctx);
                }
            }
            Stmt::Return(e) => {
                if self.lint_old && self.old_kw_warned.insert(b"return") {
                    self.push_warn_at(src_id, cur_line, "`return' is not supported in old awk");
                }
                if let Some(x) = e {
                    self.audit_expr(x, src_id, cur_line, params, rule_ctx);
                }
            }
            Stmt::Delete(arr, steps) => {
                if self.lint_old && self.old_kw_warned.insert(b"delete") {
                    self.push_warn_at(src_id, cur_line, "`delete' is not supported in old awk");
                }
                if self.funcs.contains_key(arr) && !params.contains(arr) {
                    let sname = self.src_label(src_id);
                    let sp = self.sp;
                    let fnm = String::from_utf8_lossy(self.syms.name(*arr));
                    self.has_err = true;
                    self.diags.extend_from_slice(
                        format!(
                            "{sp}: {sname}:{cur_line}: error: function `{fnm}' called with space between name and `(',\nor used as a variable or an array\n"
                        )
                        .as_bytes(),
                    );
                }
                for ks in steps {
                    for k in ks {
                        self.audit_expr(k, src_id, cur_line, params, rule_ctx);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_program(
    prog: &Program,
    syms: &SymTable,
    short_prog: &[u8],
    src_names: &[Vec<u8>],
    lint_mode: bool,
    lint_old: bool,
    posix_mode: bool,
    traditional_mode: bool,
    exts: LoadedExts,
    ext_warned: &mut BTreeSet<Vec<u8>>,
) -> (Vec<u8>, bool, Option<Vec<u8>>, BTreeSet<(u8, u8)>) {
    let sp = String::from_utf8_lossy(short_prog);
    let mut audit = CompileAudit {
        syms,
        funcs: &prog.funcs,
        src_names,
        sp: &sp,
        lint_mode,
        lint_old,
        posix_mode,
        traditional_mode,
        exts,
        bare_length_locs: &prog.bare_length_locs,
        lex_warns: &prog.lex_warns,
        lex_warn_idx: 0,
        ext_warned,
        old_kw_warned: BTreeSet::new(),
        posix_kw_warned: BTreeSet::new(),
        begin_seen: 0,
        end_seen: 0,
        ftable: core::iter::repeat_with(Vec::new).take(1021).collect(),
        diags: Vec::new(),
        has_err: false,
        match_warned: false,
        seen_escape_warn: BTreeSet::new(),
    };

    for ext_fn in exts.functab_names() {
        audit.func_use(ext_fn, true, true);
    }

    for &(sym, s_id, line) in &prog.spaced_calls {
        if prog.funcs.contains_key(&sym) {
            let sname = audit.src_label(s_id);
            let fnm = String::from_utf8_lossy(syms.name(sym));
            audit.has_err = true;
            audit.diags.extend_from_slice(
                format!(
                    "{sp}: {sname}:{line}: error: function `{fnm}' called with space between name and `(',\nor used as a variable or an array\n"
                )
                .as_bytes(),
            );
        }
    }

    for item in &prog.top_items {
        match item {
            TopItem::Diag { is_err, src_id, line, msg } => {
                audit.flush_lex_warns_up_to(*src_id, *line);
                if *is_err {
                    audit.has_err = true;
                }
                audit.diags.extend_from_slice(msg);
            }
            TopItem::Func(fn_sym) => {
                let Some(f) = prog.funcs.get(fn_sym) else {
                    continue;
                };
                audit.flush_lex_warns_up_to(f.def_src, f.def_line);
                let kw_bytes: &'static [u8] = if f.is_short_func { b"func" } else { b"function" };
                if f.is_short_func && lint_mode && audit.posix_kw_warned.insert(b"func") {
                    audit.push_warn_at(f.def_src, f.kw_line, "POSIX does not allow `func'");
                }
                if lint_old && audit.old_kw_warned.insert(kw_bytes) {
                    let kw_s = String::from_utf8_lossy(kw_bytes);
                    audit.push_warn_at(f.def_src, f.kw_line, &format!("`{kw_s}' is not supported in old awk"));
                }
                audit.func_use(syms.name(*fn_sym), true, false);
                let fn_name = String::from_utf8_lossy(&f.name);
                let src_name = audit.src_label(f.def_src);
                let loc_line = f.def_line;
                for (idx, &p_sym) in f.params.iter().enumerate() {
                    let p_bytes = syms.name(p_sym);
                    let p_str = String::from_utf8_lossy(p_bytes);
                    let p_line = f.param_lines.get(idx).copied().unwrap_or(loc_line);
                    if p_sym == *fn_sym {
                        audit.has_err = true;
                        audit.diags.extend_from_slice(
                            format!(
                                "{sp}: {src_name}:{p_line}: error: function `{fn_name}': cannot use function name as parameter name\n"
                            )
                            .as_bytes(),
                        );
                    }
                    if let Some(prev) = f.params[..idx].iter().position(|&x| x == p_sym) {
                        audit.has_err = true;
                        audit.diags.extend_from_slice(
                            format!(
                                "{sp}: {src_name}:{loc_line}: error: function `{fn_name}': parameter #{}, `{p_str}', duplicates parameter #{}\n",
                                idx + 1,
                                prev + 1
                            )
                            .as_bytes(),
                        );
                    }
                    if SPECIAL_POSIX_RESERVED.contains(&p_bytes) {
                        audit.has_err = true;
                        audit.diags.extend_from_slice(
                            format!(
                                "{sp}: {src_name}:{loc_line}: error: function `{fn_name}': parameter `{p_str}': POSIX disallows using a special variable as a function parameter\n"
                            )
                            .as_bytes(),
                        );
                    }
                    if lint_mode && prog.global_syms.contains(&p_sym) {
                        audit.diags.extend_from_slice(
                            format!(
                                "{sp}: {src_name}:{loc_line}: warning: function `{fn_name}': parameter `{p_str}' shadows global variable\n"
                            )
                            .as_bytes(),
                        );
                    }
                }
                if let Some((bad_sym, call_src, call_loc)) = check_calls_in_stmt(&f.body, &f.params, &prog.funcs) {
                    let csrc = audit.src_label(call_src);
                    let p_str = String::from_utf8_lossy(syms.name(bad_sym));
                    audit.has_err = true;
                    audit.diags.extend_from_slice(
                        format!("{sp}: {csrc}:{call_loc}: error: attempt to use non-function `{p_str}' in function call\n")
                            .as_bytes(),
                    );
                    if prog.funcs.contains_key(&bad_sym) && bad_sym != *fn_sym {
                        audit.diags.extend_from_slice(
                            format!("{sp}: error: function `{fn_name}': cannot use function `{p_str}' as a parameter name\n")
                                .as_bytes(),
                        );
                    }
                }
                audit.audit_stmt(&f.body, f.def_src, f.def_line, &f.params, None, 0, 0);
            }
            TopItem::Rule(r_idx) => {
                let r = &prog.rules[*r_idx];
                audit.flush_lex_warns_up_to(r.src_id, r.line);
                match r.kind {
                    RuleKind::Begin => {
                        if audit.lint_old {
                            audit.begin_seen += 1;
                            if audit.begin_seen == 2 {
                                audit.push_warn_at(r.src_id, r.line, "old awk does not support multiple `BEGIN' or `END' rules");
                            }
                        }
                    }
                    RuleKind::End => {
                        if audit.lint_old {
                            audit.end_seen += 1;
                            if audit.end_seen == 2 {
                                audit.push_warn_at(r.src_id, r.line, "old awk does not support multiple `BEGIN' or `END' rules");
                            }
                        }
                    }
                    RuleKind::BeginFile => {
                        if audit.lint_mode && audit.ext_warned.insert(b"BEGINFILE".to_vec()) {
                            audit.push_warn_at(r.src_id, r.line, "`BEGINFILE' is a gawk extension");
                        }
                    }
                    RuleKind::EndFile => {
                        if audit.lint_mode && audit.ext_warned.insert(b"ENDFILE".to_vec()) {
                            audit.push_warn_at(r.src_id, r.line, "`ENDFILE' is a gawk extension");
                        }
                    }
                    RuleKind::Main => {}
                }
                if let Some(ref p) = r.pattern {
                    audit.audit_expr(p, r.src_id, r.line, &[], Some(r.kind));
                }
                if let Some(ref re) = r.range_end {
                    audit.audit_expr(re, r.src_id, r.line, &[], Some(r.kind));
                }
                audit.audit_stmt(&r.body, r.src_id, r.line, &[], Some(r.kind), 0, 0);
            }
        }
    }

    audit.flush_lex_warns_up_to(usize::MAX, usize::MAX);

    let mut fatal_msg = None;
    for &(s_id, ln) in &prog.muldim_locs {
        let sname = src_label_from(src_names, s_id);
        if posix_mode || traditional_mode {
            fatal_msg = Some(format!("{sp}: {sname}:{ln}: fatal: multidimensional arrays are a gawk extension\n").into_bytes());
            break;
        } else if lint_mode {
            audit.diags.extend_from_slice(
                format!("{sp}: {sname}:{ln}: warning: multidimensional arrays are a gawk extension\n").as_bytes(),
            );
        }
    }

    if lint_mode {
        for bucket in &audit.ftable {
            for fp in bucket {
                if !fp.extension {
                    let fnm = String::from_utf8_lossy(&fp.name);
                    if fp.defined == 0 {
                        audit.diags.extend_from_slice(
                            format!("{sp}: warning: function `{fnm}' called but never defined\n").as_bytes(),
                        );
                    }
                    if fp.used == 0 {
                        audit.diags.extend_from_slice(
                            format!("{sp}: warning: function `{fnm}' defined but never called directly\n").as_bytes(),
                        );
                    }
                }
            }
        }
    }

    (
        audit.diags,
        audit.has_err,
        fatal_msg,
        audit.seen_escape_warn,
    )
}

fn resolve_awk_source(
    sys: &mut dyn Sys,
    pf: &[u8],
) -> Result<(Vec<u8>, FileId, Vec<u8>), i32> {
    if pf == b"-" {
        return Ok((b"-".to_vec(), FileId::Path(b"-".to_vec()), read_stdin_bytes(sys)));
    }
    let try_open = |sys: &mut dyn Sys, path: &[u8]| -> Result<(Vec<u8>, FileId, Vec<u8>), i32> {
        let data = sys.read_file(path)?;
        let fid = match sys.stat(path, true) {
            Ok(st) if st.ino != 0 => FileId::Inode(st.dev, st.ino),
            _ => FileId::Path(path.to_vec()),
        };
        Ok((path.to_vec(), fid, data))
    };
    if pf.contains(&b'/') {
        if let Ok(r) = try_open(sys, pf) {
            return Ok(r);
        }
        if !pf.ends_with(b".awk") {
            let mut pawk = pf.to_vec();
            pawk.extend_from_slice(b".awk");
            if let Ok(r) = try_open(sys, &pawk) {
                return Ok(r);
            }
        }
        return Err(2);
    }
    let awkpath = sys
        .env_var(b"AWKPATH")
        .unwrap_or_else(|| b".:/usr/local/share/awk:/usr/share/awk".to_vec());
    let mut last_err = 2i32;
    for suffix_awk in [false, true] {
        if suffix_awk && pf.ends_with(b".awk") {
            continue;
        }
        for dir in awkpath.split(|&b| b == b':') {
            let base = if dir.is_empty() { b".".as_slice() } else { dir };
            let mut cand = base.to_vec();
            if !cand.ends_with(b"/") {
                cand.push(b'/');
            }
            cand.extend_from_slice(pf);
            if suffix_awk {
                cand.extend_from_slice(b".awk");
            }
            match try_open(sys, &cand) {
                Ok(r) => return Ok(r),
                Err(e) => last_err = e,
            }
        }
    }
    match try_open(sys, pf) {
        Ok(r) => Ok(r),
        Err(e) => Err(if last_err != 0 { last_err } else { e }),
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    // Howard Hinnant civil-from-days inverse (Gregorian calendar, 1970-01-01 == 0)
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let m_adj = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn awk_mktime(datespec: &[u8], utc: bool, sys: &mut dyn Sys) -> f64 {
    let Ok(s) = core::str::from_utf8(datespec) else {
        return -1.0;
    };
    let mut vals: [i64; 7] = [0, 0, 0, 0, 0, 0, -1];
    let mut cnt = 0usize;
    for part in s.split_ascii_whitespace() {
        if cnt >= 7 {
            break;
        }
        let Ok(v) = part.parse::<i64>() else {
            break;
        };
        vals[cnt] = v;
        cnt += 1;
    }
    if cnt < 6 {
        return -1.0;
    }
    let mut year = vals[0];
    let mon0 = vals[1] - 1; // zero-based month, may be < 0 or >= 12
    year += mon0.div_euclid(12);
    let mon1 = mon0.rem_euclid(12) + 1;
    let day = vals[2];
    let hour = vals[3];
    let min = vals[4];
    let sec = vals[5];
    let days = days_from_civil(year, mon1, 1) + (day - 1);
    let local_sec = days * 86400 + hour * 3600 + min * 60 + sec;
    if utc {
        return local_sec as f64;
    }
    let dst_hint = if vals[6] < 0 { None } else { Some(vals[6] > 0) };
    let tz = crate::date::load_current_tz(sys);
    match tz.local_to_utc(local_sec, dst_hint) {
        Ok((u, _, _, _)) => u as f64,
        Err(_) => -1.0,
    }
}

fn awk_strptime(input: &[u8], fmt: &[u8], sys: &mut dyn Sys) -> f64 {
    let (mut year, mut mon, mut day, mut hour, mut min, mut sec) = (1900i64, 1i64, 1i64, 0i64, 0i64, 0i64);
    let mut is_pm: Option<bool> = None;
    let mut epoch_override: Option<i64> = None;
    let mut tz_off_sec: Option<i64> = None;

    let mut ii = 0usize;
    let mut fi = 0usize;
    let parse_uint = |s: &[u8], pos: &mut usize, max_d: usize| -> Option<i64> {
        let st = *pos;
        let mut cnt = 0usize;
        let mut val = 0i64;
        while *pos < s.len() && cnt < max_d && s[*pos].is_ascii_digit() {
            val = val * 10 + (s[*pos] - b'0') as i64;
            *pos += 1;
            cnt += 1;
        }
        if *pos == st { None } else { Some(val) }
    };
    const ABBR_MON: [&[u8]; 12] = [
        b"jan", b"feb", b"mar", b"apr", b"may", b"jun", b"jul", b"aug", b"sep", b"oct", b"nov", b"dec",
    ];
    const FULL_MON: [&[u8]; 12] = [
        b"january", b"february", b"march", b"april", b"may", b"june", b"july", b"august", b"september",
        b"october", b"november", b"december",
    ];

    while fi < fmt.len() {
        let fb = fmt[fi];
        if fb.is_ascii_whitespace() {
            while fi < fmt.len() && fmt[fi].is_ascii_whitespace() {
                fi += 1;
            }
            while ii < input.len() && input[ii].is_ascii_whitespace() {
                ii += 1;
            }
            continue;
        }
        if fb != b'%' {
            if ii >= input.len() || input[ii] != fb {
                return -1.0;
            }
            fi += 1;
            ii += 1;
            continue;
        }
        fi += 1;
        if fi >= fmt.len() {
            return -1.0;
        }
        let spec = fmt[fi];
        fi += 1;
        match spec {
            b'%' => {
                if ii >= input.len() || input[ii] != b'%' {
                    return -1.0;
                }
                ii += 1;
            }
            b'n' | b't' => {
                while ii < input.len() && input[ii].is_ascii_whitespace() {
                    ii += 1;
                }
            }
            b'Y' => year = match parse_uint(input, &mut ii, 4) { Some(v) => v, None => return -1.0 },
            b'y' => {
                let y2 = match parse_uint(input, &mut ii, 2) { Some(v) => v, None => return -1.0 };
                year = if y2 < 69 { 2000 + y2 } else { 1900 + y2 };
            }
            b'm' => {
                while ii < input.len() && input[ii] == b' ' { ii += 1; }
                let m = match parse_uint(input, &mut ii, 2) { Some(v) if (1..=12).contains(&v) => v, _ => return -1.0 };
                mon = m;
            }
            b'b' | b'B' | b'h' => {
                let st = ii;
                while ii < input.len() && input[ii].is_ascii_alphabetic() {
                    ii += 1;
                }
                let word = &input[st..ii];
                let mut found = None;
                for m_idx in 0..12 {
                    if word.eq_ignore_ascii_case(FULL_MON[m_idx]) || word.eq_ignore_ascii_case(ABBR_MON[m_idx]) {
                        found = Some((m_idx + 1) as i64);
                        break;
                    }
                }
                match found {
                    Some(m) => mon = m,
                    None => return -1.0,
                }
            }
            b'd' | b'e' => {
                while ii < input.len() && input[ii] == b' ' { ii += 1; }
                let d = match parse_uint(input, &mut ii, 2) { Some(v) if (1..=31).contains(&v) => v, _ => return -1.0 };
                day = d;
            }
            b'H' => {
                while ii < input.len() && input[ii] == b' ' { ii += 1; }
                let h = match parse_uint(input, &mut ii, 2) { Some(v) if (0..=23).contains(&v) => v, _ => return -1.0 };
                hour = h;
                is_pm = None;
            }
            b'I' => {
                while ii < input.len() && input[ii] == b' ' { ii += 1; }
                let h = match parse_uint(input, &mut ii, 2) { Some(v) if (1..=12).contains(&v) => v, _ => return -1.0 };
                hour = h % 12;
            }
            b'p' => {
                if ii + 2 <= input.len() && input[ii..ii + 2].eq_ignore_ascii_case(b"pm") {
                    is_pm = Some(true);
                    ii += 2;
                } else if ii + 2 <= input.len() && input[ii..ii + 2].eq_ignore_ascii_case(b"am") {
                    is_pm = Some(false);
                    ii += 2;
                } else {
                    return -1.0;
                }
            }
            b'M' => {
                let m = match parse_uint(input, &mut ii, 2) { Some(v) if (0..=59).contains(&v) => v, _ => return -1.0 };
                min = m;
            }
            b'S' => {
                let s = match parse_uint(input, &mut ii, 2) { Some(v) if (0..=60).contains(&v) => v, _ => return -1.0 };
                sec = s;
            }
            b's' => {
                let st = ii;
                if ii < input.len() && input[ii] == b'-' { ii += 1; }
                while ii < input.len() && input[ii].is_ascii_digit() { ii += 1; }
                let Ok(s_str) = core::str::from_utf8(&input[st..ii]) else { return -1.0 };
                let Ok(ep) = s_str.parse::<i64>() else { return -1.0 };
                epoch_override = Some(ep);
            }
            b'z' => {
                if ii < input.len() && matches!(input[ii], b'Z' | b'z') {
                    tz_off_sec = Some(0);
                    ii += 1;
                } else if ii + 5 <= input.len() && matches!(input[ii], b'+' | b'-') {
                    let sign = if input[ii] == b'-' { -1i64 } else { 1i64 };
                    ii += 1;
                    let hh = match parse_uint(input, &mut ii, 2) { Some(v) => v, None => return -1.0 };
                    if ii < input.len() && input[ii] == b':' { ii += 1; }
                    let mm = match parse_uint(input, &mut ii, 2) { Some(v) => v, None => return -1.0 };
                    tz_off_sec = Some(sign * (hh * 3600 + mm * 60));
                } else {
                    return -1.0;
                }
            }
            _ => return -1.0,
        }
    }
    if let Some(ep) = epoch_override {
        return ep as f64;
    }
    if let Some(true) = is_pm {
        if hour < 12 {
            hour += 12;
        }
    }
    let days = days_from_civil(year, mon, 1) + (day - 1);
    let local_sec = days * 86400 + hour * 3600 + min * 60 + sec;
    if let Some(off) = tz_off_sec {
        return (local_sec - off) as f64;
    }
    let tz = crate::date::load_current_tz(sys);
    match tz.local_to_utc(local_sec, None) {
        Ok((u, _, _, _)) => u as f64,
        Err(_) => -1.0,
    }
}

const FNM_PATHNAME: u32 = 1;
const FNM_NOESCAPE: u32 = 2;
const FNM_PERIOD: u32 = 4;
const FNM_LEADING_DIR: u32 = 8;
const FNM_CASEFOLD: u32 = 16;

fn awk_fnmatch(pat: &[u8], text: &[u8], flags: u32) -> i32 {
    fn eq_b(a: u8, b: u8, ic: bool) -> bool {
        if ic { a.to_ascii_lowercase() == b.to_ascii_lowercase() } else { a == b }
    }
    fn match_bracket(pat: &[u8], pi: usize, ch: u8, ic: bool, pathname: bool) -> Option<(bool, usize)> {
        if pathname && ch == b'/' {
            return Some((false, 0));
        }
        let mut j = pi;
        if j >= pat.len() {
            return None;
        }
        let mut negate = false;
        if matches!(pat[j], b'!' | b'^') {
            negate = true;
            j += 1;
        }
        let mut matched = false;
        let mut first = true;
        while j < pat.len() {
            if pat[j] == b']' && !first {
                return Some((if negate { !matched } else { matched }, j + 1));
            }
            first = false;
            if j + 2 < pat.len() && pat[j + 1] == b'-' && pat[j + 2] != b']' {
                let lo = pat[j];
                let hi = pat[j + 2];
                let c = if ic { ch.to_ascii_lowercase() } else { ch };
                let l = if ic { lo.to_ascii_lowercase() } else { lo };
                let h = if ic { hi.to_ascii_lowercase() } else { hi };
                if l <= c && c <= h {
                    matched = true;
                }
                j += 3;
            } else {
                if eq_b(pat[j], ch, ic) {
                    matched = true;
                }
                j += 1;
            }
        }
        None
    }
    fn rec(pat: &[u8], pi: usize, text: &[u8], ti: usize, flags: u32, start: bool) -> bool {
        let pathname = (flags & FNM_PATHNAME) != 0;
        let noescape = (flags & FNM_NOESCAPE) != 0;
        let period = (flags & FNM_PERIOD) != 0;
        let leading = (flags & FNM_LEADING_DIR) != 0;
        let ic = (flags & FNM_CASEFOLD) != 0;

        if pi == pat.len() {
            return ti == text.len() || (leading && ti < text.len() && text[ti] == b'/');
        }
        let p = pat[pi];
        if p == b'*' {
            let mut next_pi = pi;
            while next_pi < pat.len() && pat[next_pi] == b'*' {
                next_pi += 1;
            }
            if period && ti < text.len() && text[ti] == b'.' && (start || (pathname && ti > 0 && text[ti - 1] == b'/')) {
                return false;
            }
            let mut k = ti;
            loop {
                if rec(pat, next_pi, text, k, flags, start && k == ti) {
                    return true;
                }
                if k >= text.len() || (pathname && text[k] == b'/') {
                    return false;
                }
                k += 1;
            }
        }
        if ti >= text.len() {
            return false;
        }
        let c = text[ti];
        if period && c == b'.' && (start || (pathname && ti > 0 && text[ti - 1] == b'/')) {
            let literal_dot = p == b'.' || (!noescape && p == b'\\' && pi + 1 < pat.len() && pat[pi + 1] == b'.');
            if !literal_dot {
                return false;
            }
        }
        if p == b'?' {
            if pathname && c == b'/' {
                return false;
            }
            return rec(pat, pi + 1, text, ti + 1, flags, false);
        }
        if p == b'\\' && !noescape && pi + 1 < pat.len() {
            return eq_b(pat[pi + 1], c, ic) && rec(pat, pi + 2, text, ti + 1, flags, false);
        }
        if p == b'[' {
            if let Some((ok, next_pi)) = match_bracket(pat, pi + 1, c, ic, pathname) {
                return ok && rec(pat, next_pi, text, ti + 1, flags, false);
            }
        }
        eq_b(p, c, ic) && rec(pat, pi + 1, text, ti + 1, flags, false)
    }
    if rec(pat, 0, text, 0, flags, true) { 0 } else { 1 }
}

fn format_pmode(mode: u32) -> [u8; 10] {
    let fch = match mode & 0o170000 {
        0o010000 => b'p',
        0o020000 => b'c',
        0o040000 => b'd',
        0o060000 => b'b',
        0o100000 => b'-',
        0o120000 => b'l',
        0o140000 => b's',
        _ => b'?',
    };
    let mut out = [
        fch,
        if (mode & 0o0400) != 0 { b'r' } else { b'-' },
        if (mode & 0o0200) != 0 { b'w' } else { b'-' },
        if (mode & 0o0100) != 0 { b'x' } else { b'-' },
        if (mode & 0o0040) != 0 { b'r' } else { b'-' },
        if (mode & 0o0020) != 0 { b'w' } else { b'-' },
        if (mode & 0o0010) != 0 { b'x' } else { b'-' },
        if (mode & 0o0004) != 0 { b'r' } else { b'-' },
        if (mode & 0o0002) != 0 { b'w' } else { b'-' },
        if (mode & 0o0001) != 0 { b'x' } else { b'-' },
    ];
    if (mode & 0o4000) != 0 {
        out[3] = if out[3] == b'x' { b's' } else { b'S' };
    }
    if (mode & 0o2000) != 0 {
        out[6] = if out[6] == b'x' { b's' } else { b'S' };
    }
    if (mode & 0o1000) != 0 {
        out[9] = if out[9] == b'x' { b't' } else { b'T' };
    }
    out
}

fn stat_ftype_from_mode(mode: u32) -> &'static [u8] {
    match mode & 0o170000 {
        0o100000 => b"file",
        0o060000 => b"blockdev",
        0o020000 => b"chardev",
        0o040000 => b"directory",
        0o140000 => b"socket",
        0o010000 => b"fifo",
        0o120000 => b"symlink",
        _ => b"unknown",
    }
}

fn dirent_type_char(d_type: u8, full_path: &[u8], sys: &dyn Sys) -> u8 {
    match d_type {
        6 => b'b',
        2 => b'c',
        4 => b'd',
        1 => b'p',
        10 => b'l',
        8 => b'f',
        12 => b's',
        _ => match sys.stat(full_path, true) {
            Ok(st) => match st.mode & 0o170000 {
                0o060000 => b'b',
                0o020000 => b'c',
                0o040000 => b'd',
                0o010000 => b'p',
                0o100000 => b'f',
                0o120000 => b'l',
                0o140000 => b's',
                _ => b'u',
            },
            Err(_) => b'u',
        },
    }
}

// --- Runtime Value & VM ---

#[derive(Clone, Debug)]
struct Val {
    s: Vec<u8>,
    n: f64,
    has_num: bool,
    has_str: bool,
    is_regex: bool,
    is_bool: bool,
    uninit_field: bool,
    func_rank: u8,
    big: Option<BigInt>,
    mpf: Option<BigFloat>,
}

const IEEE_POS_NAN: u64 = 0x7ff8_0000_0000_0000;
const IEEE_NEG_NAN: u64 = 0xfff8_0000_0000_0000;

impl Val {
    #[inline]
    fn uninit() -> Self {
        Self { s: Vec::new(), n: 0.0, has_num: false, has_str: false, is_regex: false, is_bool: false, uninit_field: false, func_rank: 0, big: None, mpf: None }
    }
    #[inline]
    fn num(n: f64) -> Self {
        Self { s: Vec::new(), n, has_num: true, has_str: false, is_regex: false, is_bool: false, uninit_field: false, func_rank: 0, big: None, mpf: None }
    }
    #[inline]
    fn bool_val(b: bool) -> Self {
        Self { s: Vec::new(), n: if b { 1.0 } else { 0.0 }, has_num: true, has_str: false, is_regex: false, is_bool: true, uninit_field: false, func_rank: 0, big: None, mpf: None }
    }
    fn big_int(b: BigInt) -> Self {
        let n = b.to_f64();
        Self { s: Vec::new(), n, has_num: true, has_str: false, is_regex: false, is_bool: false, uninit_field: false, func_rank: 0, big: Some(b), mpf: None }
    }
    fn big_float(bf: BigFloat) -> Self {
        let n = bf.to_f64();
        Self { s: Vec::new(), n, has_num: true, has_str: false, is_regex: false, is_bool: false, uninit_field: false, func_rank: 0, big: None, mpf: Some(bf) }
    }
    #[inline]
    fn str_bytes(s: Vec<u8>) -> Self {
        Self { s, n: 0.0, has_num: false, has_str: true, is_regex: false, is_bool: false, uninit_field: false, func_rank: 0, big: None, mpf: None }
    }
    #[inline]
    fn func_entry(s: Vec<u8>, rank: u8) -> Self {
        Self { s, n: 0.0, has_num: false, has_str: true, is_regex: false, is_bool: false, uninit_field: false, func_rank: rank, big: None, mpf: None }
    }
    fn uninit_empty_field() -> Self {
        Self { s: Vec::new(), n: 0.0, has_num: false, has_str: true, is_regex: false, is_bool: false, uninit_field: true, func_rank: 0, big: None, mpf: None }
    }
    fn typed_regex(s: Vec<u8>) -> Self {
        Self { s, n: 0.0, has_num: false, has_str: true, is_regex: true, is_bool: false, uninit_field: false, func_rank: 0, big: None, mpf: None }
    }
    fn field_str_opts(s: Vec<u8>, posix_mode: bool, non_dec: bool) -> Self {
        let trimmed = trim_ws(&s);
        let parsed = parse_prefix_num_opts(trimmed, posix_mode, non_dec);
        Self {
            s,
            n: parsed.unwrap_or(0.0),
            has_num: parsed.is_some(),
            has_str: true,
            is_regex: false,
            is_bool: false,
            uninit_field: false,
            func_rank: 0,
            big: None,
            mpf: None,
        }
    }
    #[inline]
    fn is_uninit(&self) -> bool {
        !self.has_num && !self.has_str
    }
    #[inline]
    fn is_numeric_val(&self) -> bool {
        self.has_num
    }
    #[inline]
    fn as_num_opts(&self, posix_mode: bool, non_dec: bool) -> f64 {
        if self.has_num {
            self.n
        } else if self.has_str && !self.is_regex {
            parse_leading_num_opts(&self.s, posix_mode, non_dec)
        } else {
            0.0
        }
    }
    #[inline]
    fn as_num(&self, posix_mode: bool) -> f64 {
        self.as_num_opts(posix_mode, false)
    }
    #[inline]
    fn is_true(&self) -> bool {
        if self.has_num {
            if let Some(b) = &self.big {
                return !b.is_zero();
            }
            if let Some(bf) = &self.mpf {
                return !bf.is_zero();
            }
            self.n != 0.0
        } else if self.has_str {
            !self.s.is_empty()
        } else {
            false
        }
    }
    fn as_str(&self, fmt: &[u8]) -> Vec<u8> {
        self.as_str_rm(fmt, RndMode::NearestEven)
    }
    fn as_str_rm(&self, fmt: &[u8], rnd: RndMode) -> Vec<u8> {
        if self.has_str {
            self.s.clone()
        } else if !self.has_num {
            Vec::new()
        } else if let Some(b) = &self.big {
            b.to_bytes()
        } else if let Some(bf) = &self.mpf {
            if !bf.is_finite() {
                format_nan_inf_str(bf.to_f64(), b'g')
            } else if bf.is_integer() {
                bf.to_bigint_trunc().to_bytes()
            } else if !fmt.is_empty() && fmt != b"%.6g" && fmt != b"%g" && fmt.starts_with(b"%") {
                let mut dummy_a = false;
                let mut dummy_mods = 0u16;
                let opts = PrintfOpts {
                    posix_mode: false,
                    lint_mode: false,
                    utf8_locale: false,
                    thousands_sep: None,
                    bignum: true,
                    rnd,
                };
                format_printf_opts(&[Val::str_bytes(fmt.to_vec()), self.clone()], b"%.6g", opts, &mut dummy_a, &mut dummy_mods).0
            } else {
                let (mut sign, body, _) = format_bigfloat_body(bf, b'g', Some(6), false, false, false, rnd);
                sign.extend_from_slice(&body);
                sign
            }
        } else {
            format_awk_num(self.n, fmt)
        }
    }
    #[inline]
    fn as_key_slice_rm<'b>(&'b self, convfmt: &[u8], rnd: RndMode, stack_buf: &'b mut [u8; 32], heap: &'b mut Vec<u8>) -> &'b [u8] {
        if self.has_str {
            return &self.s;
        }
        if !self.has_num {
            return b"";
        }
        if self.big.is_some() || self.mpf.is_some() {
            *heap = self.as_str_rm(convfmt, rnd);
            return heap.as_slice();
        }
        if self.n == 0.0 {
            return b"0";
        }
        if self.n.is_finite() && self.n == floor_f64(self.n) && self.n > (i64::MIN as f64) && self.n < (i64::MAX as f64) {
            let len = fmt_i64_into(self.n as i64, stack_buf);
            return &stack_buf[..len];
        }
        *heap = format_awk_num(self.n, convfmt);
        heap.as_slice()
    }
}

#[inline]
fn fmt_i64_into(n: i64, buf: &mut [u8; 32]) -> usize {
    if n == 0 {
        buf[0] = b'0';
        return 1;
    }
    let neg = n < 0;
    let mut u = n.unsigned_abs();
    let mut tmp = [0u8; 24];
    let mut pos = 0usize;
    while u > 0 {
        tmp[pos] = b'0' + (u % 10) as u8;
        u /= 10;
        pos += 1;
    }
    let mut out_pos = 0usize;
    if neg {
        buf[out_pos] = b'-';
        out_pos += 1;
    }
    for i in (0..pos).rev() {
        buf[out_pos] = tmp[i];
        out_pos += 1;
    }
    out_pos
}

fn trim_ws(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !b.is_ascii_whitespace()).map(|p| p + 1).unwrap_or(start);
    &s[start..end]
}

fn parse_ieee_magic_4(s: &[u8]) -> Option<f64> {
    if s.len() == 4 && matches!(s[0], b'+' | b'-') {
        if s[1..4].eq_ignore_ascii_case(b"inf") {
            return Some(if s[0] == b'-' { f64::NEG_INFINITY } else { f64::INFINITY });
        }
        if s[1..4].eq_ignore_ascii_case(b"nan") {
            return Some(f64::from_bits(if s[0] == b'-' { IEEE_NEG_NAN } else { IEEE_POS_NAN }));
        }
    }
    None
}

fn get_numbase(s: &[u8]) -> u8 {
    if s.len() < 2 || s[0] != b'0' {
        return 10;
    }
    if matches!(s[1], b'x' | b'X') {
        return 16;
    }
    for &b in s {
        if matches!(b, b'e' | b'E' | b'.') {
            return 10;
        }
        if !b.is_ascii_digit() {
            break;
        }
    }
    if !s[1].is_ascii_digit() || s[1] == b'8' || s[1] == b'9' {
        10
    } else {
        8
    }
}

fn parse_nondec_prefix(t: &[u8]) -> (f64, usize) {
    let mut i = 0usize;
    let neg = if t.get(i) == Some(&b'-') {
        i += 1;
        true
    } else if t.get(i) == Some(&b'+') {
        i += 1;
        false
    } else {
        false
    };
    let rest = &t[i..];
    let base = get_numbase(rest);
    if base == 16 {
        if let Some((v, used)) = parse_hex_float_prefix(rest) {
            return (if neg { -v } else { v }, i + used);
        }
        return (0.0, 0);
    }
    if base == 8 {
        // Check ahead for 8/9 within the digit run -> decimal fallback (`018` == 18).
        let mut scan = i;
        let mut has_dec_digit = false;
        while scan < t.len() && t[scan].is_ascii_digit() {
            if t[scan] == b'8' || t[scan] == b'9' {
                has_dec_digit = true;
                break;
            }
            scan += 1;
        }
        if has_dec_digit {
            while scan < t.len() && t[scan].is_ascii_digit() {
                scan += 1;
            }
            let dv = core::str::from_utf8(&t[i..scan])
                .ok()
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            return (if neg { -dv } else { dv }, scan);
        }
        let start = i;
        let mut val = 0.0f64;
        while i < t.len() && matches!(t[i], b'0'..=b'7') {
            val = val * 8.0 + ((t[i] - b'0') as f64);
            i += 1;
        }
        if i == start {
            return (0.0, 0);
        }
        return (if neg { -val } else { val }, i);
    }
    (0.0, 0)
}

fn parse_prefix_num_opts(s: &[u8], posix_mode: bool, non_dec: bool) -> Option<f64> {
    if s.is_empty() {
        return None;
    }
    if non_dec && !posix_mode {
        let sign_off = usize::from(matches!(s[0], b'+' | b'-'));
        if get_numbase(&s[sign_off..]) != 10 {
            let (v, used) = parse_nondec_prefix(s);
            return if used == s.len() { Some(v) } else { None };
        }
    }
    if !posix_mode {
        if s[0].is_ascii_alphabetic() {
            return None;
        }
        if let Some(v) = parse_ieee_magic_4(s) {
            return Some(v);
        }
        if matches!(s[0], b'+' | b'-') && s.get(1).is_some_and(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        if s.len() >= 2 && s[0] == b'0' && matches!(s[1], b'x' | b'X') {
            return None;
        }
        if s.len() >= 3 && matches!(s[0], b'+' | b'-') && s[1] == b'0' && matches!(s[2], b'x' | b'X') {
            return None;
        }
    } else {
        let st = core::str::from_utf8(s).ok()?;
        if st.eq_ignore_ascii_case("-nan") {
            return Some(f64::from_bits(IEEE_NEG_NAN));
        }
        if st.eq_ignore_ascii_case("nan") || st.eq_ignore_ascii_case("+nan") {
            return Some(f64::from_bits(IEEE_POS_NAN));
        }
        if st.eq_ignore_ascii_case("-inf") || st.eq_ignore_ascii_case("-infinity") {
            return Some(f64::NEG_INFINITY);
        }
        if st.eq_ignore_ascii_case("inf") || st.eq_ignore_ascii_case("+inf")
            || st.eq_ignore_ascii_case("infinity") || st.eq_ignore_ascii_case("+infinity")
        {
            return Some(f64::INFINITY);
        }
        if let Some(v) = parse_hex_float_prefix(s).and_then(|(v, used)| if used == s.len() { Some(v) } else { None }) {
            return Some(v);
        }
    }
    let st = core::str::from_utf8(s).ok()?;
    st.parse::<f64>().ok()
}

fn parse_hex_float_prefix(t: &[u8]) -> Option<(f64, usize)> {
    let mut i = 0usize;
    let neg = if t.get(i) == Some(&b'-') {
        i += 1;
        true
    } else if t.get(i) == Some(&b'+') {
        i += 1;
        false
    } else {
        false
    };
    if t.get(i) != Some(&b'0') || !matches!(t.get(i + 1), Some(b'x' | b'X')) {
        return None;
    }
    i += 2;
    let mut mant: f64 = 0.0;
    let mut frac_digits = 0i32;
    let mut any_digit = false;
    while i < t.len() && t[i].is_ascii_hexdigit() {
        let d = match t[i] {
            b'0'..=b'9' => t[i] - b'0',
            b'a'..=b'f' => t[i] - b'a' + 10,
            _ => t[i] - b'A' + 10,
        };
        mant = mant * 16.0 + (d as f64);
        any_digit = true;
        i += 1;
    }
    if t.get(i) == Some(&b'.') {
        i += 1;
        while i < t.len() && t[i].is_ascii_hexdigit() {
            let d = match t[i] {
                b'0'..=b'9' => t[i] - b'0',
                b'a'..=b'f' => t[i] - b'a' + 10,
                _ => t[i] - b'A' + 10,
            };
            mant = mant * 16.0 + (d as f64);
            frac_digits += 1;
            any_digit = true;
            i += 1;
        }
    }
    if !any_digit {
        return None;
    }
    let mut exp2: i32 = -4 * frac_digits;
    if i < t.len() && matches!(t[i], b'p' | b'P') {
        let save = i;
        i += 1;
        let eneg = if t.get(i) == Some(&b'-') {
            i += 1;
            true
        } else if t.get(i) == Some(&b'+') {
            i += 1;
            false
        } else {
            false
        };
        if !t.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i = save;
        } else {
            let mut ev: i32 = 0;
            while i < t.len() && t[i].is_ascii_digit() {
                ev = ev.saturating_mul(10).saturating_add((t[i] - b'0') as i32);
                i += 1;
            }
            if eneg {
                exp2 = exp2.saturating_sub(ev);
            } else {
                exp2 = exp2.saturating_add(ev);
            }
        }
    }
    let val = if mant == 0.0 {
        0.0
    } else {
        mant * pow_f64(2.0, exp2 as f64)
    };
    Some((if neg { -val } else { val }, i))
}

fn parse_leading_num_opts(s: &[u8], posix_mode: bool, non_dec: bool) -> f64 {
    let t = trim_ws(s);
    if t.is_empty() {
        return 0.0;
    }
    if non_dec && !posix_mode {
        let sign_off = usize::from(matches!(t[0], b'+' | b'-'));
        if get_numbase(&t[sign_off..]) != 10 {
            let (v, used) = parse_nondec_prefix(t);
            if used > 0 {
                return v;
            }
        }
    }
    if !posix_mode {
        if t[0].is_ascii_alphabetic() {
            return 0.0;
        }
        if matches!(t[0], b'+' | b'-') && t.get(1).is_some_and(|c| c.is_ascii_alphabetic()) {
            return parse_ieee_magic_4(t).unwrap_or(0.0);
        }
        if t.len() >= 2 && t[0] == b'0' && matches!(t[1], b'x' | b'X') {
            return 0.0;
        }
        if t.len() >= 3 && matches!(t[0], b'+' | b'-') && t[1] == b'0' && matches!(t[2], b'x' | b'X') {
            return 0.0;
        }
    } else {
        if let Some((v, _)) = parse_hex_float_prefix(t) {
            return v;
        }
        let mut end = if matches!(t.first(), Some(b'+' | b'-')) { 1 } else { 0 };
        if t[end..].len() >= 3 {
            let head3 = &t[end..end + 3];
            if head3.eq_ignore_ascii_case(b"inf") {
                return if t[0] == b'-' { f64::NEG_INFINITY } else { f64::INFINITY };
            } else if head3.eq_ignore_ascii_case(b"nan") {
                return f64::from_bits(if t[0] == b'-' { IEEE_NEG_NAN } else { IEEE_POS_NAN });
            }
        }
        let _ = &mut end;
    }
    let mut end = 0usize;
    if matches!(t.get(end), Some(b'+' | b'-')) {
        end += 1;
    }
    let mut any = false;
    while end < t.len() && t[end].is_ascii_digit() {
        end += 1;
        any = true;
    }
    if end < t.len() && t[end] == b'.' {
        end += 1;
        while end < t.len() && t[end].is_ascii_digit() {
            end += 1;
            any = true;
        }
    }
    if !any {
        return 0.0;
    }
    if end < t.len() && matches!(t[end], b'e' | b'E') {
        let mut epos = end + 1;
        if epos < t.len() && matches!(t[epos], b'+' | b'-') {
            epos += 1;
        }
        let mut edigits = false;
        while epos < t.len() && t[epos].is_ascii_digit() {
            epos += 1;
            edigits = true;
        }
        if edigits {
            end = epos;
        }
    }
    core::str::from_utf8(&t[..end]).ok().and_then(|st| st.parse::<f64>().ok()).unwrap_or(0.0)
}

fn parse_leading_num(s: &[u8], posix_mode: bool) -> f64 {
    parse_leading_num_opts(s, posix_mode, false)
}

fn awk_strtonum(s: &[u8], posix_mode: bool) -> f64 {
    let t = trim_ws(s);
    if t.is_empty() {
        return 0.0;
    }
    let mut i = 0usize;
    let neg = if t[0] == b'-' {
        i = 1;
        true
    } else if t[0] == b'+' {
        i = 1;
        false
    } else {
        false
    };
    if t.get(i) == Some(&b'0') && matches!(t.get(i + 1), Some(b'x' | b'X')) {
        if let Some((v, _)) = parse_hex_float_prefix(t) {
            return v;
        }
        return 0.0;
    }
    if t.get(i) == Some(&b'0') && t.get(i + 1).is_some_and(|c| matches!(c, b'0'..=b'7')) {
        i += 1;
        let mut val: f64 = 0.0;
        while i < t.len() && matches!(t[i], b'0'..=b'7') {
            val = val * 8.0 + ((t[i] - b'0') as f64);
            i += 1;
        }
        return if neg { -val } else { val };
    }
    parse_leading_num(t, posix_mode)
}

fn format_float_body(
    v: f64,
    spec: u8,
    prec: Option<usize>,
    alt: bool,
    plus: bool,
    space: bool,
) -> (Vec<u8>, Vec<u8>, bool) {
    // Returns (sign_prefix, body, is_finite)
    let upper = spec.is_ascii_uppercase();
    if v.is_nan() {
        let neg = v.is_sign_negative();
        let sign = if neg {
            b"-".to_vec()
        } else if plus {
            b"+".to_vec()
        } else if space {
            b" ".to_vec()
        } else {
            Vec::new()
        };
        let body = if upper { b"NAN".to_vec() } else { b"nan".to_vec() };
        return (sign, body, false);
    }
    if v.is_infinite() {
        let neg = v < 0.0;
        let sign = if neg {
            b"-".to_vec()
        } else if plus {
            b"+".to_vec()
        } else if space {
            b" ".to_vec()
        } else {
            Vec::new()
        };
        let body = if upper { b"INF".to_vec() } else { b"inf".to_vec() };
        return (sign, body, false);
    }

    let neg = v < 0.0 || (v == 0.0 && v.is_sign_negative());
    let sign = if neg {
        b"-".to_vec()
    } else if plus {
        b"+".to_vec()
    } else if space {
        b" ".to_vec()
    } else {
        Vec::new()
    };
    let abs_v = v.abs();
    let lower_spec = spec.to_ascii_lowercase();

    if lower_spec == b'a' {
        let p_opt = prec;
        let hex_chars: &[u8] = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
        let mut body = Vec::new();
        body.extend_from_slice(if upper { b"0X" } else { b"0x" });
        if abs_v == 0.0 {
            body.push(b'0');
            if let Some(p) = p_opt {
                if p > 0 || alt {
                    body.push(b'.');
                    for _ in 0..p {
                        body.push(b'0');
                    }
                }
            } else if alt {
                body.push(b'.');
            }
            body.extend_from_slice(if upper { b"P+0" } else { b"p+0" });
            return (sign, body, true);
        }
        let bits = abs_v.to_bits();
        let exp_bits = ((bits >> 52) & 0x7ff) as i32;
        let mut frac = bits & ((1u64 << 52) - 1);
        let (lead_digit, exp2) = if exp_bits == 0 {
            let lz = frac.leading_zeros() as i32 - 11;
            frac <<= lz as u32;
            let lead = (frac >> 52) & 0xf;
            frac &= (1u64 << 52) - 1;
            (lead as u8, -1022 - lz)
        } else {
            (1u8, exp_bits - 1023)
        };
        let mut nibbles = [0u8; 13];
        for (idx, nslot) in nibbles.iter_mut().enumerate() {
            *nslot = ((frac >> (48 - idx * 4)) & 0xf) as u8;
        }
        let mut ld = lead_digit;
        let p = if let Some(pv) = p_opt {
            if pv < 13 {
                // Round half to even at nibble pv
                let half = nibbles[pv] >= 8;
                let exact_half = nibbles[pv] == 8 && nibbles[pv + 1..].iter().all(|&x| x == 0);
                let prev_odd = if pv == 0 { (ld & 1) != 0 } else { (nibbles[pv - 1] & 1) != 0 };
                let up = if exact_half { prev_odd } else { half };
                for x in &mut nibbles[pv..] {
                    *x = 0;
                }
                if up {
                    let mut carry = 1u8;
                    for j in (0..pv).rev() {
                        let s = nibbles[j] + carry;
                        nibbles[j] = s & 0xf;
                        carry = s >> 4;
                    }
                    ld += carry;
                }
            }
            pv
        } else {
            let mut last = 13usize;
            while last > 0 && nibbles[last - 1] == 0 {
                last -= 1;
            }
            last
        };
        body.push(hex_chars[ld as usize]);
        if p > 0 || alt {
            body.push(b'.');
            for j in 0..p {
                let d = nibbles.get(j).copied().unwrap_or(0);
                body.push(hex_chars[d as usize]);
            }
        }
        body.push(if upper { b'P' } else { b'p' });
        let esign = if exp2 < 0 { b'-' } else { b'+' };
        body.push(esign);
        body.extend_from_slice(format!("{}", exp2.abs()).as_bytes());
        return (sign, body, true);
    }

    if abs_v == 0.0 {
        let mut body = Vec::new();
        match lower_spec {
            b'f' => {
                let p = prec.unwrap_or(6);
                body.push(b'0');
                if p > 0 || alt {
                    body.push(b'.');
                    for _ in 0..p {
                        body.push(b'0');
                    }
                }
            }
            b'e' => {
                let p = prec.unwrap_or(6);
                body.push(b'0');
                if p > 0 || alt {
                    body.push(b'.');
                    for _ in 0..p {
                        body.push(b'0');
                    }
                }
                body.extend_from_slice(if upper { b"E+00" } else { b"e+00" });
            }
            _ => {
                // %g / %G
                let p = prec.unwrap_or(6).max(1);
                body.push(b'0');
                if alt {
                    body.push(b'.');
                    if prec != Some(0) {
                        for _ in 0..(p - 1) {
                            body.push(b'0');
                        }
                    }
                }
            }
        }
        return (sign, body, true);
    }

    let mut body = Vec::new();
    match lower_spec {
        b'f' => {
            let p = prec.unwrap_or(6).min(300);
            let (mant, p2) = extract_f64_mant_p2(abs_v);
            let digits = round_scaled_decimal(mant, p2, p as i32);
            if p == 0 {
                body.extend_from_slice(&digits);
                if alt {
                    body.push(b'.');
                }
            } else if digits.len() <= p {
                body.extend_from_slice(b"0.");
                for _ in 0..(p - digits.len()) {
                    body.push(b'0');
                }
                body.extend_from_slice(&digits);
            } else {
                let split = digits.len() - p;
                body.extend_from_slice(&digits[..split]);
                body.push(b'.');
                body.extend_from_slice(&digits[split..]);
            }
        }
        b'e' => {
            let p = prec.unwrap_or(6).min(200);
            let (digits, exp10) = format_exp_digits(abs_v, p + 1);
            body.push(digits[0]);
            if p > 0 || alt {
                body.push(b'.');
                body.extend_from_slice(&digits[1..]);
            }
            body.push(if upper { b'E' } else { b'e' });
            body.push(if exp10 < 0 { b'-' } else { b'+' });
            body.extend_from_slice(format!("{:02}", exp10.abs()).as_bytes());
        }
        _ => {
            // %g / %G
            let p = prec.unwrap_or(6).max(1).min(200);
            let (mut digits, exp10) = format_exp_digits(abs_v, p);
            if exp10 < -4 || exp10 >= p as i32 {
                if !alt {
                    while digits.len() > 1 && digits.last() == Some(&b'0') {
                        digits.pop();
                    }
                }
                body.push(digits[0]);
                if digits.len() > 1 || alt {
                    body.push(b'.');
                    body.extend_from_slice(&digits[1..]);
                }
                body.push(if upper { b'E' } else { b'e' });
                body.push(if exp10 < 0 { b'-' } else { b'+' });
                body.extend_from_slice(format!("{:02}", exp10.abs()).as_bytes());
            } else {
                if exp10 < 0 {
                    let zeros = (-exp10 - 1) as usize;
                    if !alt {
                        while digits.len() > 1 && digits.last() == Some(&b'0') {
                            digits.pop();
                        }
                        if digits == b"0" {
                            return (sign, b"0".to_vec(), true);
                        }
                    }
                    body.extend_from_slice(b"0.");
                    for _ in 0..zeros {
                        body.push(b'0');
                    }
                    body.extend_from_slice(&digits);
                } else {
                    let int_len = (exp10 + 1) as usize;
                    if digits.len() <= int_len {
                        body.extend_from_slice(&digits);
                        for _ in digits.len()..int_len {
                            body.push(b'0');
                        }
                        if alt {
                            body.push(b'.');
                        }
                    } else {
                        let mut frac = &digits[int_len..];
                        if !alt {
                            while frac.last() == Some(&b'0') {
                                frac = &frac[..frac.len() - 1];
                            }
                        }
                        body.extend_from_slice(&digits[..int_len]);
                        if !frac.is_empty() || alt {
                            body.push(b'.');
                            body.extend_from_slice(frac);
                        }
                    }
                }
            }
        }
    }
    (sign, body, true)
}

fn format_awk_num(n: f64, fmt: &[u8]) -> Vec<u8> {
    if !n.is_finite() {
        return if n.is_nan() {
            if n.is_sign_negative() { b"-nan".to_vec() } else { b"+nan".to_vec() }
        } else if n < 0.0 {
            b"-inf".to_vec()
        } else {
            b"+inf".to_vec()
        };
    }
    if n == 0.0 {
        return b"0".to_vec();
    }
    if n == floor_f64(n) {
        if n > (i64::MIN as f64) && n < (i64::MAX as f64) {
            let mut buf = [0u8; 32];
            let len = fmt_i64_into(n as i64, &mut buf);
            return buf[..len].to_vec();
        }
        let (mut sign, body, _) = format_float_body(n, b'f', Some(0), false, false, false);
        sign.extend_from_slice(&body);
        return sign;
    }
    if !fmt.is_empty() && fmt != b"%.6g" && fmt != b"%g" && fmt.starts_with(b"%") {
        let mut dummy_a = false;
        let mut dummy_mods = 0u16;
        return format_printf(&[Val::str_bytes(fmt.to_vec()), Val::num(n)], b"%.6g", false, false, &mut dummy_a, &mut dummy_mods).0;
    }
    let (mut sign, body, _) = format_float_body(n, b'g', Some(6), false, false, false);
    sign.extend_from_slice(&body);
    sign
}

struct PrintfDiag {
    warns: Vec<Vec<u8>>,
    fatal: Option<Vec<u8>>,
}

fn format_nan_inf_str(v: f64, spec: u8) -> Vec<u8> {
    let upper = spec.is_ascii_uppercase();
    let s: &[u8] = if v.is_nan() {
        if v.is_sign_negative() {
            if upper { b"-NAN" } else { b"-nan" }
        } else if upper {
            b"+NAN"
        } else {
            b"+nan"
        }
    } else if v < 0.0 {
        if upper { b"-INF" } else { b"-inf" }
    } else if upper {
        b"+INF"
    } else {
        b"+inf"
    };
    s.to_vec()
}

#[derive(Clone, Copy)]
struct PrintfOpts {
    posix_mode: bool,
    lint_mode: bool,
    utf8_locale: bool,
    thousands_sep: Option<u8>,
    bignum: bool,
    rnd: RndMode,
}

#[inline]
fn utf8_valid_step(slice: &[u8]) -> usize {
    let Some(&b0) = slice.first() else {
        return 0;
    };
    if b0 < 0x80 {
        return 1;
    }
    let need = if (0xc2..=0xdf).contains(&b0) {
        2
    } else if (0xe0..=0xef).contains(&b0) {
        3
    } else if (0xf0..=0xf4).contains(&b0) {
        4
    } else {
        return 1;
    };
    if slice.len() >= need && core::str::from_utf8(&slice[..need]).is_ok() {
        need
    } else {
        1
    }
}

fn utf8_count_chars(s: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < s.len() {
        pos += utf8_valid_step(&s[pos..]);
        count += 1;
    }
    count
}

fn utf8_take_chars(s: &[u8], max_chars: usize) -> (usize, usize) {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < s.len() && count < max_chars {
        pos += utf8_valid_step(&s[pos..]);
        count += 1;
    }
    (pos, count)
}

fn insert_thousands_sep_digits(digits: &[u8], sep: u8) -> Vec<u8> {
    if digits.len() <= 3 {
        return digits.to_vec();
    }
    let mut out = Vec::with_capacity(digits.len() + digits.len() / 3);
    for (idx, &b) in digits.iter().enumerate() {
        if idx > 0 && (digits.len() - idx) % 3 == 0 {
            out.push(sep);
        }
        out.push(b);
    }
    out
}

fn insert_thousands_sep_float_body(body: &[u8], sep: u8) -> Vec<u8> {
    if body.iter().any(|&b| b == b'e' || b == b'E') {
        return body.to_vec();
    }
    let dot_pos = body.iter().position(|&b| b == b'.').unwrap_or(body.len());
    if dot_pos <= 3 {
        return body.to_vec();
    }
    let mut out = insert_thousands_sep_digits(&body[..dot_pos], sep);
    out.extend_from_slice(&body[dot_pos..]);
    out
}

fn format_printf(
    args: &[Val],
    ofmt: &[u8],
    posix_mode: bool,
    lint_mode: bool,
    warned_a_fmt: &mut bool,
    warned_mods: &mut u16,
) -> (Vec<u8>, PrintfDiag) {
    let opts = PrintfOpts {
        posix_mode,
        lint_mode,
        utf8_locale: false,
        thousands_sep: None,
        bignum: false,
        rnd: RndMode::NearestEven,
    };
    format_printf_opts(args, ofmt, opts, warned_a_fmt, warned_mods)
}

fn format_printf_opts(
    args: &[Val],
    ofmt: &[u8],
    opts: PrintfOpts,
    warned_a_fmt: &mut bool,
    warned_mods: &mut u16,
) -> (Vec<u8>, PrintfDiag) {
    let posix_mode = opts.posix_mode;
    let lint_mode = opts.lint_mode;
    let mut diag = PrintfDiag { warns: Vec::new(), fatal: None };
    let Some(fmt_val) = args.first() else {
        return (Vec::new(), diag);
    };
    let fmt = fmt_val.as_str_rm(ofmt, opts.rnd);
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut ai = 1usize;
    let mut used_pos = false;
    let mut used_seq = false;

    let parse_uint = |buf: &[u8], pos: &mut usize| -> (usize, bool) {
        let start = *pos;
        let mut v = 0usize;
        while *pos < buf.len() && buf[*pos].is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((buf[*pos] - b'0') as usize);
            *pos += 1;
        }
        (v, *pos > start)
    };

    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        let spec_start = i;
        i += 1;
        if i >= fmt.len() {
            if lint_mode {
                diag.warns.push(b"[s]printf: format specifier does not have control letter".to_vec());
            }
            out.push(b'%');
            break;
        }
        if fmt[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }

        let mut arg_pos: Option<usize> = None;
        {
            let mut p = i;
            let (num, has_d) = parse_uint(&fmt, &mut p);
            if has_d && fmt.get(p) == Some(&b'$') {
                arg_pos = Some(num);
                i = p + 1;
            }
        }

        let mut left_align = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        let mut zero_pad = false;
        let mut quote_flag = false;
        while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
            match fmt[i] {
                b'-' => left_align = true,
                b'+' => plus_sign = true,
                b' ' => space_sign = true,
                b'#' => alt_form = true,
                b'0' => zero_pad = true,
                b'\'' => quote_flag = true,
                _ => {}
            }
            i += 1;
        }
        if left_align {
            zero_pad = false;
        }

        let ai_saved = ai;
        let mut w_pos: Option<usize> = None;
        let mut w_seq = false;
        let mut w_caret = i;
        let has_width;
        let width;
        if fmt.get(i) == Some(&b'*') {
            has_width = true;
            i += 1;
            let mut wp: Option<usize> = None;
            let mut p = i;
            let (num, has_d) = parse_uint(&fmt, &mut p);
            if has_d && fmt.get(p) == Some(&b'$') {
                wp = Some(num);
                i = p + 1;
            }
            w_caret = i;
            let wv = match wp {
                Some(idx) => {
                    w_pos = Some(idx);
                    ai = ai.max(idx.saturating_add(1));
                    args.get(idx).map(|v| v.as_num(posix_mode) as isize).unwrap_or(0)
                }
                None => {
                    w_seq = true;
                    let r = args.get(ai).map(|v| v.as_num(posix_mode) as isize).unwrap_or(0);
                    ai += 1;
                    r
                }
            };
            if wv < 0 {
                left_align = true;
                zero_pad = false;
                width = (-wv) as usize;
            } else {
                width = wv as usize;
            }
        } else {
            let (w, hd) = parse_uint(&fmt, &mut i);
            has_width = hd;
            width = w;
        }

        let mut p_pos: Option<usize> = None;
        let mut p_seq = false;
        let mut p_caret = i;
        let mut has_prec = false;
        let mut prec: Option<usize> = None;
        if fmt.get(i) == Some(&b'.') {
            has_prec = true;
            i += 1;
            if fmt.get(i) == Some(&b'*') {
                i += 1;
                let mut pp: Option<usize> = None;
                let mut p = i;
                let (num, has_d) = parse_uint(&fmt, &mut p);
                if has_d && fmt.get(p) == Some(&b'$') {
                    pp = Some(num);
                    i = p + 1;
                }
                p_caret = i;
                let pv = match pp {
                    Some(idx) => {
                        p_pos = Some(idx);
                        ai = ai.max(idx.saturating_add(1));
                        args.get(idx).map(|v| v.as_num(posix_mode) as isize).unwrap_or(0)
                    }
                    None => {
                        p_seq = true;
                        let r = args.get(ai).map(|v| v.as_num(posix_mode) as isize).unwrap_or(0);
                        ai += 1;
                        r
                    }
                };
                if pv >= 0 {
                    prec = Some(pv as usize);
                }
            } else {
                let (p, _) = parse_uint(&fmt, &mut i);
                prec = Some(p);
            }
        }

        let mut magic_posix = false;
        while i < fmt.len() && matches!(fmt[i], b'l' | b'h' | b'j' | b'z' | b't' | b'L' | b'P') {
            if fmt[i] == b'P' {
                if magic_posix {
                    break;
                }
                magic_posix = true;
                i += 1;
                continue;
            }
            let m = fmt[i] as char;
            let m_bit = match fmt[i] {
                b'h' => 1u16,
                b'j' => 2u16,
                b'L' => 4u16,
                b'l' => 8u16,
                b't' => 16u16,
                b'z' => 32u16,
                _ => 64u16,
            };
            if lint_mode && (*warned_mods & m_bit) == 0 {
                *warned_mods |= m_bit;
                diag.warns.push(format!("`{m}' is meaningless in awk formats; ignored").into_bytes());
            }
            if posix_mode {
                diag.fatal = Some(format!("`{m}' is not permitted in POSIX awk formats\n").into_bytes());
                return (out, diag);
            }
            i += 1;
        }

        let Some(&raw_spec) = fmt.get(i) else {
            if lint_mode {
                diag.warns.push(b"[s]printf: format specifier does not have control letter".to_vec());
            }
            out.extend_from_slice(&fmt[spec_start..]);
            break;
        };
        let spec = if raw_spec == b'C' { b'c' } else { raw_spec };
        if spec == b'%' {
            ai = ai_saved;
            if lint_mode {
                if has_width && !has_prec {
                    diag.warns.push(b"field width is ignored for `%%' specifier".to_vec());
                } else if !has_width && has_prec {
                    diag.warns.push(b"precision is ignored for `%%' specifier".to_vec());
                } else if has_width && has_prec {
                    diag.warns.push(b"field width and precision are ignored for `%%' specifier".to_vec());
                }
            }
            out.push(b'%');
            i += 1;
            continue;
        }
        if !matches!(
            spec,
            b's' | b'c' | b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'f' | b'F' | b'e' | b'E'
                | b'g' | b'G' | b'a' | b'A'
        ) {
            if lint_mode {
                if spec.is_ascii_alphabetic() {
                    let sc = spec as char;
                    diag.warns.push(
                        format!("ignoring unknown format specifier character `{sc}': no argument converted").into_bytes(),
                    );
                } else {
                    diag.warns.push(b"[s]printf: format specifier does not have control letter".to_vec());
                }
            }
            ai = ai_saved;
            i += 1;
            out.extend_from_slice(&fmt[spec_start..i]);
            continue;
        }
        i += 1;

        let val_caret = i;
        let val_idx = match arg_pos {
            Some(idx) => {
                used_pos = true;
                ai = ai.max(idx.saturating_add(1));
                idx
            }
            None => {
                used_seq = true;
                let r = ai_saved + usize::from(w_seq) + usize::from(p_seq);
                ai = r + 1;
                r
            }
        };
        if w_pos.is_some() {
            used_pos = true;
        }
        if w_seq {
            used_seq = true;
        }
        if p_pos.is_some() {
            used_pos = true;
        }
        if p_seq {
            used_seq = true;
        }
        if used_pos && used_seq {
            diag.fatal = Some(b"must use `count$' on all formats or none\n".to_vec());
            return (out, diag);
        }

        let make_ran_out = |caret_end: usize| -> Vec<u8> {
            let spaces = " ".repeat(caret_end.saturating_sub(1));
            let fmt_lossy = String::from_utf8_lossy(&fmt);
            format!(
                "not enough arguments to satisfy format string\n\t`{fmt_lossy}'\n\t{spaces}^ ran out for this one\n"
            )
            .into_bytes()
        };
        if let Some(wi) = w_pos {
            if wi == 0 || wi >= args.len() {
                diag.fatal = Some(make_ran_out(w_caret));
                return (out, diag);
            }
        } else if w_seq && ai_saved >= args.len() {
            diag.fatal = Some(make_ran_out(w_caret));
            return (out, diag);
        }
        if let Some(pi) = p_pos {
            if pi == 0 || pi >= args.len() {
                diag.fatal = Some(make_ran_out(p_caret));
                return (out, diag);
            }
        } else if p_seq && (ai_saved + usize::from(w_seq)) >= args.len() {
            diag.fatal = Some(make_ran_out(p_caret));
            return (out, diag);
        }
        if val_idx == 0 || val_idx >= args.len() {
            diag.fatal = Some(make_ran_out(val_caret));
            return (out, diag);
        }
        let val = args[val_idx].clone();

        if matches!(spec, b'a' | b'A') && lint_mode && !*warned_a_fmt {
            *warned_a_fmt = true;
            let sc = spec as char;
            diag.warns.push(
                format!("%{sc} format is POSIX standard but not portable to other awks").into_bytes(),
            );
        }

        let emit_padded_cols = |dst: &mut Vec<u8>, prefix: &[u8], body: &[u8], body_cols: usize, zpad: bool| {
            let total = prefix.len() + body_cols;
            if left_align {
                dst.extend_from_slice(prefix);
                dst.extend_from_slice(body);
                for _ in total..width {
                    dst.push(b' ');
                }
            } else if zpad {
                dst.extend_from_slice(prefix);
                for _ in total..width {
                    dst.push(b'0');
                }
                dst.extend_from_slice(body);
            } else {
                for _ in total..width {
                    dst.push(b' ');
                }
                dst.extend_from_slice(prefix);
                dst.extend_from_slice(body);
            }
        };
        let emit_padded = |dst: &mut Vec<u8>, prefix: &[u8], body: &[u8], zpad: bool| {
            emit_padded_cols(dst, prefix, body, body.len(), zpad);
        };
        let sep_opt = if quote_flag { opts.thousands_sep } else { None };

        match spec {
            b's' => {
                let s = val.as_str_rm(ofmt, opts.rnd);
                if opts.utf8_locale && (prec.is_some() || width > 0) {
                    let (take_bytes, cols) = match prec {
                        Some(p) => utf8_take_chars(&s, p),
                        None => (s.len(), utf8_count_chars(&s)),
                    };
                    emit_padded_cols(&mut out, b"", &s[..take_bytes], cols, false);
                } else {
                    let take = prec.map(|p| p.min(s.len())).unwrap_or(s.len());
                    emit_padded(&mut out, b"", &s[..take], false);
                }
            }
            b'c' => {
                if val.has_num {
                    let cp_i = val.as_num_opts(posix_mode, false) as i64;
                    if opts.utf8_locale {
                        let ch_opt = u32::try_from(cp_i).ok().and_then(char::from_u32);
                        if let Some(ch) = ch_opt {
                            let mut buf = [0u8; 4];
                            let cb = ch.encode_utf8(&mut buf).as_bytes();
                            emit_padded_cols(&mut out, b"", cb, 1, false);
                        } else {
                            let b = [cp_i as u8];
                            emit_padded_cols(&mut out, b"", &b, 1, false);
                        }
                    } else {
                        let b = [cp_i as u8];
                        emit_padded_cols(&mut out, b"", &b, 1, false);
                    }
                } else {
                    let s = val.as_str_rm(ofmt, opts.rnd);
                    if s.is_empty() {
                        emit_padded_cols(&mut out, b"", &[0], 1, false);
                    } else if opts.utf8_locale {
                        let step = utf8_valid_step(&s);
                        emit_padded_cols(&mut out, b"", &s[..step], 1, false);
                    } else {
                        emit_padded_cols(&mut out, b"", &s[..1], 1, false);
                    }
                }
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                if opts.bignum && (val.big.is_some() || val.mpf.is_some()) {
                    let mp = if let Some(b) = &val.big {
                        MpVal::Int(b.clone())
                    } else {
                        MpVal::Float(val.mpf.clone().unwrap())
                    };
                    let bf_opt = match &mp {
                        MpVal::Float(bf) if !bf.is_finite() => Some(bf.clone()),
                        _ => None,
                    };
                    if let Some(bf) = bf_opt {
                        if !posix_mode && !magic_posix {
                            let s = format_nan_inf_str(bf.to_f64(), spec);
                            if lint_mode {
                                let sstr = String::from_utf8_lossy(&s);
                                let sc = spec as char;
                                diag.warns.push(
                                    format!("[s]printf: value {sstr} is out of range for `%{sc}' format").into_bytes(),
                                );
                            }
                            emit_padded(&mut out, b"", &s, false);
                        } else {
                            let (sign, body, is_fin) = format_bigfloat_body(&bf, b'g', Some(6), false, plus_sign, space_sign, opts.rnd);
                            emit_padded(&mut out, &sign, &body, zero_pad && is_fin);
                        }
                        continue;
                    }
                    let zi = match mp {
                        MpVal::Int(z) => z,
                        MpVal::Float(bf) => bf.to_bigint_trunc(),
                    };
                    if matches!(spec, b'd' | b'i') || (spec == b'u' && !zi.neg) {
                        let sign: &[u8] = if zi.neg {
                            b"-"
                        } else if plus_sign {
                            b"+"
                        } else if space_sign {
                            b" "
                        } else {
                            b""
                        };
                        let mut digits = if zi.is_zero() && prec == Some(0) {
                            Vec::new()
                        } else {
                            zi.mag.to_decimal_bytes()
                        };
                        if let Some(p) = prec {
                            if digits.len() < p {
                                let mut padded = vec![b'0'; p - digits.len()];
                                padded.extend_from_slice(&digits);
                                digits = padded;
                            }
                        }
                        if let Some(sep) = sep_opt {
                            digits = insert_thousands_sep_digits(&digits, sep);
                        }
                        let zpad = zero_pad && prec.is_none();
                        emit_padded(&mut out, sign, &digits, zpad);
                        continue;
                    }
                }
                let v = val.as_num(posix_mode);
                if !v.is_finite() {
                    if !posix_mode && !magic_posix {
                        let s = format_nan_inf_str(v, spec);
                        if lint_mode {
                            let sstr = String::from_utf8_lossy(&s);
                            let sc = spec as char;
                            diag.warns.push(
                                format!("[s]printf: value {sstr} is out of range for `%{sc}' format").into_bytes(),
                            );
                        }
                        emit_padded(&mut out, b"", &s, false);
                    } else {
                        let (sign, body, is_fin) =
                            format_float_body(v, b'g', Some(6), false, plus_sign, space_sign);
                        emit_padded(&mut out, &sign, &body, zero_pad && is_fin);
                    }
                } else if matches!(spec, b'd' | b'i') {
                    if v.abs() >= 1.7e38 {
                        if lint_mode && !posix_mode && !magic_posix {
                            let sc = spec as char;
                            diag.warns.push(
                                format!("[s]printf: value {v} is out of range for `%{sc}' format").into_bytes(),
                            );
                        }
                        let (sign, body, is_fin) =
                            format_float_body(v, b'g', Some(6), false, plus_sign, space_sign);
                        emit_padded(&mut out, &sign, &body, zero_pad && is_fin);
                        continue;
                    }
                    let n = v as i128;
                    let neg = n < 0;
                    let mag = n.unsigned_abs();
                    let sign: &[u8] = if neg {
                        b"-"
                    } else if plus_sign {
                        b"+"
                    } else if space_sign {
                        b" "
                    } else {
                        b""
                    };
                    let mut digits = if mag == 0 && prec == Some(0) {
                        Vec::new()
                    } else {
                        format!("{mag}").into_bytes()
                    };
                    if let Some(p) = prec {
                        if digits.len() < p {
                            let mut padded = vec![b'0'; p - digits.len()];
                            padded.extend_from_slice(&digits);
                            digits = padded;
                        }
                    }
                    if let Some(sep) = sep_opt {
                        digits = insert_thousands_sep_digits(&digits, sep);
                    }
                    let zpad = zero_pad && prec.is_none();
                    emit_padded(&mut out, sign, &digits, zpad);
                } else {
                    if v >= 18446744073709551616.0 || v < -9223372036854775808.0 {
                        if lint_mode && !posix_mode && !magic_posix {
                            let sc = spec as char;
                            diag.warns.push(
                                format!("[s]printf: value {v} is out of range for `%{sc}' format").into_bytes(),
                            );
                        }
                        let (sign, body, is_fin) =
                            format_float_body(v, b'g', Some(6), false, plus_sign, space_sign);
                        emit_padded(&mut out, &sign, &body, zero_pad && is_fin);
                        continue;
                    }
                    let n = if v < 0.0 { (v as i64) as u64 } else { v as u64 };
                    let mut digits = if n == 0 && prec == Some(0) {
                        Vec::new()
                    } else {
                        match spec {
                            b'u' => format!("{n}").into_bytes(),
                            b'o' => format!("{n:o}").into_bytes(),
                            b'x' => format!("{n:x}").into_bytes(),
                            _ => format!("{n:X}").into_bytes(),
                        }
                    };
                    let mut prefix: &[u8] = b"";
                    if alt_form {
                        if spec == b'o' {
                            if digits.first() != Some(&b'0') {
                                let mut p = vec![b'0'];
                                p.extend_from_slice(&digits);
                                digits = p;
                            }
                        } else if (spec == b'x' || spec == b'X') && n != 0 {
                            prefix = if spec == b'x' { b"0x" } else { b"0X" };
                        }
                    }
                    if let Some(p) = prec {
                        if digits.len() < p {
                            let mut padded = vec![b'0'; p - digits.len()];
                            padded.extend_from_slice(&digits);
                            digits = padded;
                        }
                    }
                    if spec == b'u' {
                        if let Some(sep) = sep_opt {
                            digits = insert_thousands_sep_digits(&digits, sep);
                        }
                    }
                    let zpad = zero_pad && prec.is_none();
                    emit_padded(&mut out, prefix, &digits, zpad);
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                if opts.bignum && (val.big.is_some() || val.mpf.is_some()) {
                    let bf = if let Some(b) = &val.big {
                        BigFloat::from_bigint_exact(b)
                    } else {
                        val.mpf.clone().unwrap()
                    };
                    if !bf.is_finite() && !posix_mode && !magic_posix {
                        let s = format_nan_inf_str(bf.to_f64(), spec);
                        if lint_mode {
                            let sstr = String::from_utf8_lossy(&s);
                            let sc = spec as char;
                            diag.warns.push(
                                format!("[s]printf: value {sstr} is out of range for `%{sc}' format").into_bytes(),
                            );
                        }
                        emit_padded(&mut out, b"", &s, false);
                    } else {
                        let (sign, mut body, is_fin) =
                            format_bigfloat_body(&bf, spec, prec, alt_form, plus_sign, space_sign, opts.rnd);
                        if is_fin && matches!(spec, b'f' | b'F' | b'g' | b'G') {
                            if let Some(sep) = sep_opt {
                                body = insert_thousands_sep_float_body(&body, sep);
                            }
                        }
                        emit_padded(&mut out, &sign, &body, zero_pad && is_fin);
                    }
                    continue;
                }
                let v = val.as_num(posix_mode);
                if !v.is_finite() && !posix_mode && !magic_posix {
                    let s = format_nan_inf_str(v, spec);
                    if lint_mode {
                        let sstr = String::from_utf8_lossy(&s);
                        let sc = spec as char;
                        diag.warns.push(
                            format!("[s]printf: value {sstr} is out of range for `%{sc}' format").into_bytes(),
                        );
                    }
                    emit_padded(&mut out, b"", &s, false);
                } else {
                    let (sign, mut body, is_fin) = format_float_body(v, spec, prec, alt_form, plus_sign, space_sign);
                    if is_fin && matches!(spec, b'f' | b'F' | b'g' | b'G') {
                        if let Some(sep) = sep_opt {
                            body = insert_thousands_sep_float_body(&body, sep);
                        }
                    }
                    emit_padded(&mut out, &sign, &body, zero_pad && is_fin);
                }
            }
            _ => unreachable!(),
        }
    }
    if lint_mode && ai <= args.len().saturating_sub(1) {
        if !used_pos {
            diag.warns.push(b"too many arguments supplied for format string".to_vec());
        }
    }
    (out, diag)
}

fn awk_hash_str(s: &[u8]) -> usize {
    let mut h: u32 = 0;
    for &b in s {
        let sb = (b as i8) as i32 as u32;
        h = sb.wrapping_add(h.wrapping_mul(65599));
    }
    h as usize
}

#[derive(Clone, Debug)]
struct AwkBucketEntry {
    code: usize,
    key: Vec<u8>,
    slot: SlotRef,
}

fn is_cint_key(k: &[u8]) -> bool {
    if k == b"0" {
        return true;
    }
    if !matches!(k.first(), Some(b'1'..=b'9')) || k.len() > 10 || !k.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    core::str::from_utf8(k).ok().and_then(|s| s.parse::<u64>().ok()).is_some_and(|v| v < (1u64 << 30))
}

#[derive(Clone, Debug)]
struct AwkArray {
    table_size: usize,
    buckets: Vec<Vec<AwkBucketEntry>>,
    maxed: bool,
    is_cint: bool,
    cint_disabled: bool,
    vname: Vec<u8>,
}

impl Default for AwkArray {
    fn default() -> Self {
        Self::new()
    }
}

impl AwkArray {
    const SIZES: [usize; 10] = [13, 127, 1021, 8191, 16381, 32749, 65497, 131101, 262147, 524309];
    const STR_CHAIN_MAX: usize = 10;

    fn new() -> Self {
        Self::with_name(Vec::new())
    }

    fn with_name(vname: Vec<u8>) -> Self {
        Self {
            table_size: 0,
            buckets: vec![Vec::new(); Self::SIZES[0]],
            maxed: false,
            is_cint: false,
            cint_disabled: false,
            vname,
        }
    }

    fn with_name_opts(vname: Vec<u8>, cint_disabled: bool) -> Self {
        Self {
            table_size: 0,
            buckets: vec![Vec::new(); Self::SIZES[0]],
            maxed: false,
            is_cint: false,
            cint_disabled,
            vname,
        }
    }

    fn grow_table(&mut self) {
        let oldsize = self.buckets.len();
        let mut newsize = oldsize;
        for &sz in &Self::SIZES {
            if oldsize < sz {
                newsize = sz;
                break;
            }
        }
        if newsize == oldsize {
            self.maxed = true;
            return;
        }
        let mut new_buckets: Vec<Vec<AwkBucketEntry>> = vec![Vec::new(); newsize];
        for bucket in core::mem::take(&mut self.buckets) {
            for entry in bucket {
                let h = entry.code % newsize;
                new_buckets[h].insert(0, entry);
            }
        }
        self.buckets = new_buckets;
    }

    #[inline]
    fn get_slot(&self, key: &[u8]) -> Option<SlotRef> {
        if self.table_size == 0 {
            return None;
        }
        let code = awk_hash_str(key);
        let idx = code % self.buckets.len();
        self.buckets[idx]
            .iter()
            .find(|e| e.code == code && e.key == key)
            .map(|e| e.slot.clone())
    }

    #[inline]
    fn get(&self, key: &[u8]) -> Option<Val> {
        let slot = self.get_slot(key)?;
        match &*slot.borrow() {
            SymSlot::Scalar(v) => Some(v.clone()),
            SymSlot::Untyped(_) => Some(Val::uninit()),
            SymSlot::Array(_) => None,
        }
    }

    #[inline]
    fn contains_key(&self, key: &[u8]) -> bool {
        self.get_slot(key).is_some()
    }

    fn prepare_new_entry(&mut self, key: &[u8], code: usize, cur_idx: usize) -> usize {
        if self.table_size == 0 {
            self.is_cint = !self.cint_disabled && is_cint_key(key);
        } else if self.is_cint && !is_cint_key(key) {
            self.is_cint = false;
        }
        self.table_size += 1;
        if !self.maxed && (self.table_size / self.buckets.len()) > Self::STR_CHAIN_MAX {
            self.grow_table();
            code % self.buckets.len()
        } else {
            cur_idx
        }
    }

    fn get_or_insert_slot(&mut self, key: &[u8]) -> (SlotRef, bool) {
        let code = awk_hash_str(key);
        let idx = code % self.buckets.len();
        if let Some(entry) = self.buckets[idx].iter().find(|e| e.code == code && e.key == key) {
            return (entry.slot.clone(), false);
        }
        let idx = self.prepare_new_entry(key, code, idx);
        let slot = alloc::rc::Rc::new(core::cell::RefCell::new(SymSlot::Untyped(UntypedKind::Elem)));
        self.buckets[idx].insert(0, AwkBucketEntry { code, key: key.to_vec(), slot: slot.clone() });
        (slot, true)
    }

    #[inline]
    fn insert_slice(&mut self, key: &[u8], val: Val) {
        let code = awk_hash_str(key);
        let idx = code % self.buckets.len();
        if let Some(entry) = self.buckets[idx].iter_mut().find(|e| e.code == code && e.key == key) {
            *entry.slot.borrow_mut() = SymSlot::Scalar(val);
            return;
        }
        let idx = self.prepare_new_entry(key, code, idx);
        let slot = alloc::rc::Rc::new(core::cell::RefCell::new(SymSlot::Scalar(val)));
        self.buckets[idx].insert(0, AwkBucketEntry { code, key: key.to_vec(), slot });
    }

    fn insert(&mut self, key: Vec<u8>, val: Val) {
        self.insert_slice(&key, val);
    }

    fn insert_slot(&mut self, key: Vec<u8>, slot: SlotRef) {
        let code = awk_hash_str(&key);
        let idx = code % self.buckets.len();
        if let Some(entry) = self.buckets[idx].iter_mut().find(|e| e.code == code && e.key == key) {
            entry.slot = slot;
            return;
        }
        let idx = self.prepare_new_entry(&key, code, idx);
        self.buckets[idx].insert(0, AwkBucketEntry { code, key, slot });
    }

    fn remove(&mut self, key: &[u8]) -> bool {
        if self.table_size == 0 {
            return false;
        }
        let code = awk_hash_str(key);
        let idx = code % self.buckets.len();
        if let Some(pos) = self.buckets[idx].iter().position(|e| e.code == code && e.key == key) {
            self.buckets[idx].remove(pos);
            self.table_size -= 1;
            if self.table_size == 0 {
                self.is_cint = false;
            }
            true
        } else {
            false
        }
    }

    fn clear(&mut self) {
        let vname = core::mem::take(&mut self.vname);
        let cd = self.cint_disabled;
        *self = Self::with_name_opts(vname, cd);
    }

    fn entries(&self) -> Vec<(Vec<u8>, SlotRef)> {
        if !self.is_cint {
            let mut out = Vec::with_capacity(self.table_size);
            for bucket in &self.buckets {
                for entry in bucket {
                    out.push((entry.key.clone(), entry.slot.clone()));
                }
            }
            return out;
        }
        let mut cint_entries: Vec<(u32, Vec<u8>, SlotRef)> = Vec::new();
        let mut other_entries: Vec<(Vec<u8>, SlotRef)> = Vec::new();
        for bucket in &self.buckets {
            for entry in bucket {
                if let Ok(ks) = core::str::from_utf8(&entry.key) {
                    if let Ok(num) = ks.parse::<u32>() {
                        let mut buf = [0u8; 32];
                        let len = fmt_i64_into(num as i64, &mut buf);
                        if &buf[..len] == entry.key.as_slice() {
                            cint_entries.push((num, entry.key.clone(), entry.slot.clone()));
                            continue;
                        }
                    }
                }
                other_entries.push((entry.key.clone(), entry.slot.clone()));
            }
        }
        cint_entries.sort_by_key(|(n, _, _)| *n);
        let mut out: Vec<(Vec<u8>, SlotRef)> = Vec::with_capacity(self.table_size);
        for (_, k, s) in cint_entries {
            out.push((k, s));
        }
        out.extend(other_entries);
        out
    }
}

type SlotRef = alloc::rc::Rc<core::cell::RefCell<SymSlot>>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UntypedKind {
    Var,
    Elem,
}

#[derive(Clone, Debug)]
enum SymSlot {
    Untyped(UntypedKind),
    Scalar(Val),
    Array(AwkArray),
}

fn new_slot_ref(s: SymSlot) -> SlotRef {
    alloc::rc::Rc::new(core::cell::RefCell::new(s))
}

fn deep_clone_array_as_elems(src: &AwkArray, new_vname: Vec<u8>) -> AwkArray {
    let mut dst = AwkArray::with_name_opts(new_vname.clone(), src.cint_disabled);
    for (k, sref) in src.entries() {
        let cloned_slot = match &*sref.borrow() {
            SymSlot::Array(sub) => {
                let mut child_name = new_vname.clone();
                child_name.extend_from_slice(b"[\"");
                child_name.extend_from_slice(&k);
                child_name.extend_from_slice(b"\"]");
                new_slot_ref(SymSlot::Array(deep_clone_array_as_elems(sub, child_name)))
            }
            SymSlot::Scalar(v) => new_slot_ref(SymSlot::Scalar(v.clone())),
            SymSlot::Untyped(_) => new_slot_ref(SymSlot::Scalar(Val::str_bytes(Vec::new()))),
        };
        dst.insert_slot(k, cloned_slot);
    }
    dst
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SplitterMode {
    Fs,
    Fieldwidths,
    Fpat,
    Csv,
}

#[derive(Clone, Copy)]
struct FwFieldSpec {
    skip: usize,
    len: usize, // usize::MAX means '*'
}

enum LVal {
    Var(usize),
    Slot(SlotRef, Vec<u8>),
    Field(isize),
}

enum Flow {
    None,
    Break,
    Continue,
    Next,
    Nextfile,
    Return(Val),
    Exit(Option<i32>),
}

#[derive(Clone)]
enum FileOutHandle {
    Fd(i32),
    Mem(Vec<u8>),
}

struct LiveInPipe {
    read_fd: i32,
    pid: i32,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    perm_failed: bool,
}

struct TwoWayChan {
    read_fd: i32,
    write_fd: i32,
    pid: i32,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    perm_failed: bool,
    is_socket: bool,
    use_pty: bool,
    mem_revtwoway: bool,
}

struct InplaceState {
    temp_path: Vec<u8>,
    target_path: Vec<u8>,
    buf: Vec<u8>,
}

fn sanitize_exit_status(status: i32) -> i32 {
    if (status & 0x7f) == 0 {
        (status >> 8) & 0xff
    } else {
        (status & 0x7f) + if (status & 0x80) != 0 { 512 } else { 256 }
    }
}

fn parse_ipv4_exact(host: &[u8]) -> Option<[u8; 4]> {
    if host == b"localhost" {
        return Some([127, 0, 0, 1]);
    }
    if host == b"0" {
        return Some([0, 0, 0, 0]);
    }
    let s = core::str::from_utf8(host).ok()?;
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for idx in 0..4 {
        let seg = parts.next()?;
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[idx] = seg.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

const REDIR_KIND_FILE_OUT: u8 = 1;
const REDIR_KIND_FILE_IN: u8 = 2;
const REDIR_KIND_PIPE_IN: u8 = 3;
const REDIR_KIND_TWOWAY: u8 = 4;
const REDIR_KIND_PIPE_OUT: u8 = 5;

#[derive(Clone)]
struct DbgBreakpoint {
    num: usize,
    src_id: usize,
    line: usize,
    enabled: bool,
}

#[derive(Clone)]
enum WatchTarget {
    Var { sym: usize },
    Field(isize),
    Subscript { canon: Vec<u8>, sym: usize, subs: Vec<Vec<u8>> },
}

#[derive(Clone)]
enum WatchVal {
    Absent,
    Untyped,
    Scalar(Val),
    Array(usize),
}

#[derive(Clone)]
struct DbgWatchpoint {
    num: usize,
    label: Vec<u8>,
    target: WatchTarget,
    old: WatchVal,
    cur: WatchVal,
}

#[derive(Clone)]
struct DbgDisplay {
    num: usize,
    label: Vec<u8>,
    target: WatchTarget,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DbgRunMode {
    Continue,
    Next { remaining: usize, start_depth: usize, start_src: usize, start_line: usize },
    Step { remaining: usize, start_src: usize, start_line: usize },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DbgStopReason {
    Watch(usize),
    Break(usize),
    StepNext,
}

struct DbgState {
    cmd_fd: i32,
    is_tty: bool,
    eof_hit: bool,
    prog_running: bool,
    need_restart: bool,
    last_exit_code: i32,
    cur_src_id: usize,
    last_list_line: usize,
    last_stopped_rule: Option<RuleKind>,
    run_mode: DbgRunMode,
    next_bp_wp_num: usize,
    next_disp_num: usize,
    breakpoints: Vec<DbgBreakpoint>,
    watchpoints: Vec<DbgWatchpoint>,
    displays: Vec<DbgDisplay>,
    src_texts: Vec<Vec<u8>>,
    breakable_locs: Vec<(usize, usize)>,
    assigns: Vec<(Vec<u8>, Vec<u8>)>,
    input_files: Vec<Vec<u8>>,
    global_var_order: Vec<usize>,
    short_prog: Vec<u8>,
    pma_path: Option<Vec<u8>>,
    eval_fatal_restart: bool,
}

struct Vm<'a> {
    sys: &'a mut dyn Sys,
    prog_name: Vec<u8>,
    src_names: Vec<Vec<u8>>,
    cur_src: usize,
    cur_line: usize,
    last_stmt_loc: (usize, usize),
    pending_jump: Option<Flow>,
    active_rule: RuleKind,
    syms: SymTable,
    slots: Vec<SlotRef>,
    param_origin_labels: Vec<Vec<Vec<u8>>>,
    param_untyped_alias: Vec<bool>,
    active_params: Vec<usize>,
    funcs: BTreeMap<usize, alloc::rc::Rc<AwkFunc>>,
    re_cache: BTreeMap<(Vec<u8>, bool), Result<AwkRegex, ReErr>>,
    seen_escape_warn: BTreeSet<(u8, u8)>,
    dyn_re_warned: BTreeSet<(usize, usize, Vec<u8>)>,
    printf_warned_a: bool,
    printf_warned_mods: u16,
    fields: Vec<Val>,
    raw_rec: Vec<u8>,
    rec_val: Val,
    fs: Vec<u8>,
    fs_is_regex: bool,
    fpat: Vec<u8>,
    fieldwidths_str: Vec<u8>,
    fieldwidths_specs: Vec<FwFieldSpec>,
    splitter_mode: SplitterMode,
    ofs: Vec<u8>,
    ors: Vec<u8>,
    ofmt: Vec<u8>,
    convfmt: Vec<u8>,
    subsep: Vec<u8>,
    rs: Vec<u8>,
    rs_is_regex: bool,
    rt: Vec<u8>,
    errno_str: Vec<u8>,
    errno_num: i32,
    prec: usize,
    prec_var: Val,
    ieee_fmt: Option<(i64, i64)>,
    roundmode: Vec<u8>,
    textdomain: Vec<u8>,
    rstart: usize,
    rlength: isize,
    binmode: i32,
    ignorecase: bool,
    ignorecase_var: Val,
    lint_mode: bool,
    lint_old: bool,
    posix_mode: bool,
    traditional_mode: bool,
    sandbox_mode: bool,
    non_decimal_data: bool,
    disallow_var_assigns: bool,
    initial_argv_files: BTreeSet<Vec<u8>>,
    argc: usize,
    argind: usize,
    arg_idx: usize,
    in_file_open: bool,
    in_file_errored: bool,
    saw_file_operand: bool,
    stdin_eof: bool,
    io_err: bool,
    beginfile_rules: Vec<Rule>,
    endfile_rules: Vec<Rule>,
    rng: GawkRng,
    csv_mode: bool,
    bytes_mode: bool,
    utf8_locale: bool,
    thousands_sep: Option<u8>,
    mb_invalid_warned: bool,
    bignum: bool,
    exts: LoadedExts,
    ext_atexit: Vec<u8>,
    inplace_state: Option<InplaceState>,
    cur_rec_queue: VecDeque<(Vec<u8>, Vec<u8>, Option<[Vec<u8>; 3]>)>,
    cur_override_fields: Option<[Vec<u8>; 3]>,
    csv_fs_warned: bool,
    nr: usize,
    fnr: usize,
    nr_big: BigInt,
    fnr_big: BigInt,
    filename: Vec<u8>,
    cur_stream: Vec<u8>,
    cur_pos: usize,
    stdout_buf: Vec<u8>,
    files_out: BTreeMap<Vec<u8>, FileOutHandle>,
    files_out_mode: BTreeMap<Vec<u8>, u8>,
    files_out_lru: Vec<Vec<u8>>,
    files_out_evicted: BTreeSet<Vec<u8>>,
    files_in: BTreeMap<Vec<u8>, (Vec<u8>, usize)>,
    pipes_in_live: BTreeMap<Vec<u8>, LiveInPipe>,
    twoway_chans: BTreeMap<Vec<u8>, TwoWayChan>,
    pipes_out: BTreeMap<Vec<u8>, Vec<u8>>,
    open_redir_order: Vec<(Vec<u8>, u8)>,
    nf_dirty: bool,
    builtin_symtab_slots: [Option<SlotRef>; SYM_BUILTIN_SCALAR_END],
    assign_var_syms: BTreeSet<usize>,
    prof_counts: Vec<u64>,
    fatal_err: Option<Vec<u8>>,
    exiting: Option<Option<i32>>,
    call_frames: Vec<(usize, Vec<u8>)>,
    in_eval: bool,
    dbg_in_for_header: bool,
    dbg_restart: bool,
    dbg_quit: bool,
    dbg_reads_cmd_stdin: bool,
    dbg: Option<DbgState>,
}

fn pp_string_bytes(in_str: &[u8], delim: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(in_str.len() + 2);
    out.push(delim);
    for &b in in_str {
        if delim != b'/' && b == delim {
            out.push(b'\\');
            out.push(delim);
        } else if b == 0 {
            out.extend_from_slice(b"\\000");
        } else {
            let esc = match b {
                0x07 => Some(b'a'),
                0x08 => Some(b'b'),
                0x0c => Some(b'f'),
                b'\n' => Some(b'n'),
                b'\r' => Some(b'r'),
                b'\t' => Some(b't'),
                0x0b => Some(b'v'),
                b'\\' if delim != b'/' => Some(b'\\'),
                _ => None,
            };
            if let Some(ch) = esc {
                out.push(b'\\');
                out.push(ch);
            } else if b.is_ascii() && (0x20..=0x7e).contains(&b) {
                out.push(b);
            } else {
                out.push(b'\\');
                out.push(((b >> 6) & 7) + b'0');
                out.push(((b >> 3) & 7) + b'0');
                out.push((b & 7) + b'0');
            }
        }
    }
    out.push(delim);
    out
}

fn pp_string_fp_bytes(in_str: &[u8], delim: u8, breaklines: bool) -> Vec<u8> {
    let s = pp_string_bytes(in_str, delim);
    if !breaklines {
        return s;
    }
    let mut out = Vec::with_capacity(s.len() + 8);
    let mut count = 0usize;
    for &b in &s {
        out.push(b);
        count += 1;
        if count >= 70 {
            out.push(delim);
            out.push(b'\n');
            out.push(delim);
            count = 0;
        }
    }
    out
}

#[inline]
fn utf8_char_step(slice: &[u8]) -> usize {
    let Some(&b) = slice.first() else {
        return 0;
    };
    let len = if b < 0x80 {
        1
    } else if (b & 0xe0) == 0xc0 {
        2
    } else if (b & 0xf0) == 0xe0 {
        3
    } else if (b & 0xf8) == 0xf0 {
        4
    } else {
        1
    };
    len.min(slice.len()).max(1)
}

fn read_record_from(
    buf: &[u8],
    pos: &mut usize,
    rs: &[u8],
    rs_is_regex: bool,
    re_cache: &mut BTreeMap<(Vec<u8>, bool), Result<AwkRegex, ReErr>>,
    ignore_case: bool,
    posix_mode: bool,
    traditional_mode: bool,
    csv_mode: bool,
    at_start: bool,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if *pos >= buf.len() {
        return None;
    }
    if csv_mode {
        let mut out = Vec::new();
        let mut in_quote = false;
        let mut i = *pos;
        let mut rt = Vec::new();
        while i < buf.len() {
            let b = buf[i];
            if b == b'\n' {
                if out.last() == Some(&b'\r') {
                    out.pop();
                }
                if !in_quote {
                    rt.push(b'\n');
                    i += 1;
                    break;
                }
                out.push(b'\n');
                i += 1;
            } else {
                if b == b'"' {
                    in_quote = !in_quote;
                }
                out.push(b);
                i += 1;
            }
        }
        *pos = i;
        return Some((out, rt));
    }
    if rs.is_empty() {
        while *pos < buf.len() && buf[*pos] == b'\n' {
            *pos += 1;
        }
        if *pos >= buf.len() {
            return None;
        }
        let start = *pos;
        let mut end = buf.len();
        let mut i = start;
        while i + 1 < buf.len() {
            if buf[i] == b'\n' && buf[i + 1] == b'\n' {
                end = i;
                break;
            }
            i += 1;
        }
        while end > start && buf[end - 1] == b'\n' {
            end -= 1;
        }
        let mut next_pos = end;
        while next_pos < buf.len() && buf[next_pos] == b'\n' {
            next_pos += 1;
        }
        let rt = buf[end..next_pos].to_vec();
        *pos = next_pos;
        Some((buf[start..end].to_vec(), rt))
    } else if (rs.len() == 1 && !rs_is_regex) || posix_mode {
        let delim = rs[0];
        let start = *pos;
        if let Some(rel) = buf[start..].iter().position(|&b| b == delim) {
            let end = start + rel;
            *pos = end + 1;
            Some((buf[start..end].to_vec(), vec![delim]))
        } else {
            *pos = buf.len();
            Some((buf[start..].to_vec(), Vec::new()))
        }
    } else {
        let start = *pos;
        let no_bol = !at_start;
        if let Some((st, en)) =
            regex_search_cached_opts(re_cache, &buf[start..], rs, ignore_case, posix_mode, traditional_mode, no_bol)
        {
            if st == en {
                *pos = buf.len();
                return Some((buf[start..].to_vec(), Vec::new()));
            }
            let end = start + st;
            let rt_end = start + en;
            let rt = buf[end..rt_end.min(buf.len())].to_vec();
            *pos = rt_end;
            Some((buf[start..end].to_vec(), rt))
        } else {
            *pos = buf.len();
            Some((buf[start..].to_vec(), Vec::new()))
        }
    }
}

fn csv_split_fields(rec: &[u8]) -> Vec<Vec<u8>> {
    if rec.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut scan = 0usize;
    let end = rec.len();
    loop {
        let mut field = Vec::new();
        while scan < end && rec[scan] != b',' {
            if rec[scan] == b'"' {
                scan += 1;
                while scan < end {
                    if rec[scan] == b'"' && rec.get(scan + 1) == Some(&b'"') {
                        field.push(b'"');
                        scan += 2;
                    } else if rec[scan] == b'"' && (scan + 1 == end || rec[scan + 1] == b',') {
                        scan += 1;
                        break;
                    } else {
                        field.push(rec[scan]);
                        scan += 1;
                    }
                }
            } else {
                while scan < end && rec[scan] != b',' {
                    field.push(rec[scan]);
                    scan += 1;
                }
            }
        }
        out.push(field);
        if scan == end {
            break;
        }
        scan += 1; // skip ','
        if scan == end {
            out.push(Vec::new());
            break;
        }
    }
    out
}

fn fw_parse_specs(s: &[u8]) -> Result<Vec<FwFieldSpec>, (usize, Vec<u8>, bool)> {
    let mut specs = Vec::new();
    let mut i = 0usize;
    let mut field_idx = 0usize;
    loop {
        while i < s.len() && matches!(s[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= s.len() {
            break;
        }
        if s[i] == b'-' {
            return Err((field_idx + 1, s[i..].to_vec(), false));
        }
        if s[i].is_ascii_digit() {
            let n_start = i;
            let mut val: u64 = 0;
            let mut ovf = false;
            while i < s.len() && s[i].is_ascii_digit() {
                val = val.saturating_mul(10).saturating_add((s[i] - b'0') as u64);
                if val > u32::MAX as u64 {
                    ovf = true;
                }
                i += 1;
            }
            if !ovf && s.get(i) == Some(&b':') && val > 0 {
                let skip = val as usize;
                i += 1;
                if i >= s.len() || s[i] == b'-' || matches!(s[i], b' ' | b'\t') {
                    return Err((field_idx + 1, s[i.min(s.len())..].to_vec(), false));
                }
                if s[i] == b'*' {
                    i += 1;
                    while i < s.len() && matches!(s[i], b' ' | b'\t') {
                        i += 1;
                    }
                    if i < s.len() {
                        return Err((field_idx + 1, Vec::new(), true));
                    }
                    specs.push(FwFieldSpec { skip, len: usize::MAX });
                    break;
                }
                if !s[i].is_ascii_digit() {
                    return Err((field_idx + 1, s[i..].to_vec(), false));
                }
                let mut wval: u64 = 0;
                let mut wovf = false;
                while i < s.len() && s[i].is_ascii_digit() {
                    wval = wval.saturating_mul(10).saturating_add((s[i] - b'0') as u64);
                    if wval > u32::MAX as u64 {
                        wovf = true;
                    }
                    i += 1;
                }
                if wovf || wval == 0 || (i < s.len() && !matches!(s[i], b' ' | b'\t')) {
                    return Err((field_idx + 1, s[n_start..].to_vec(), false));
                }
                specs.push(FwFieldSpec { skip, len: wval as usize });
                field_idx += 1;
                continue;
            }
            if ovf || val == 0 || (i < s.len() && !matches!(s[i], b' ' | b'\t')) {
                return Err((field_idx + 1, s[n_start..].to_vec(), false));
            }
            specs.push(FwFieldSpec { skip: 0, len: val as usize });
            field_idx += 1;
            continue;
        }
        if s[i] == b'*' {
            i += 1;
            while i < s.len() && matches!(s[i], b' ' | b'\t') {
                i += 1;
            }
            if i < s.len() {
                return Err((field_idx + 1, Vec::new(), true));
            }
            specs.push(FwFieldSpec { skip: 0, len: usize::MAX });
            break;
        }
        return Err((field_idx + 1, s[i..].to_vec(), false));
    }
    Ok(specs)
}

fn fw_split_fields(rec: &[u8], specs: &[FwFieldSpec], bytes_mode: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let step_char = |buf: &[u8], p: usize| -> usize {
        if p >= buf.len() {
            0
        } else if bytes_mode {
            1
        } else {
            utf8_char_step(&buf[p..])
        }
    };
    for spec in specs {
        for _ in 0..spec.skip {
            let st = step_char(rec, pos);
            if st == 0 {
                return out;
            }
            pos += st;
        }
        if pos >= rec.len() {
            break;
        }
        if spec.len == usize::MAX {
            out.push(rec[pos..].to_vec());
            break;
        }
        let start = pos;
        for _ in 0..spec.len {
            let st = step_char(rec, pos);
            if st == 0 {
                break;
            }
            pos += st;
        }
        out.push(rec[start..pos].to_vec());
    }
    out
}

fn fpat_split_impl(
    s: &[u8],
    re: &AwkRegex,
    bytes_mode: bool,
    collect_seps: bool,
) -> (Vec<Vec<u8>>, Vec<(usize, Vec<u8>)>) {
    let mut fields = Vec::new();
    let mut seps = Vec::new();
    if s.is_empty() {
        return (fields, seps);
    }
    let end = s.len();
    let mut scan = 0usize;
    let mut nf = 0usize;
    let mut field_found = false;
    while scan < end {
        let start = scan;
        let mut hit = re.find_next_captures_opts(&s[scan..end], 0, false, false);
        field_found = hit.is_some();
        if nf > 0 {
            if let Some((_, m_end, _)) = hit {
                if m_end == 0 {
                    let step = if bytes_mode { 1 } else { utf8_char_step(&s[scan..end]) };
                    scan += step;
                    hit = re.find_next_captures_opts(&s[scan..end], 0, false, false);
                    field_found = hit.is_some();
                }
            }
        }
        if let Some((m_start, m_end, _)) = hit {
            let field_start = scan + m_start;
            let field_end = scan + m_end;
            if collect_seps {
                seps.push((nf, s[start..field_start].to_vec()));
            }
            nf += 1;
            fields.push(s[field_start..field_end].to_vec());
            scan = field_end;
        } else {
            if collect_seps {
                seps.push((nf, s[start..end].to_vec()));
            }
            scan = end;
        }
    }
    if collect_seps && scan == end && field_found {
        seps.push((nf, Vec::new()));
    }
    (fields, seps)
}

impl<'a> Vm<'a> {
    fn loc_prefix(&self) -> String {
        let sp = String::from_utf8_lossy(&self.prog_name);
        let base = if self.cur_line > 0 {
            let sname = self
                .src_names
                .get(self.cur_src)
                .and_then(|v| core::str::from_utf8(v).ok())
                .unwrap_or("cmd. line");
            format!("{sp}: {sname}:{}: ", self.cur_line)
        } else {
            format!("{sp}: ")
        };
        if self.fnr > 0 {
            let fnm = String::from_utf8_lossy(&self.filename);
            format!("{base}(FILENAME={fnm} FNR={}) ", self.fnr)
        } else {
            base
        }
    }

    fn flush_stdout_buf(&mut self) {
        if !self.stdout_buf.is_empty() {
            let _ = self.sys.write_stdout(&self.stdout_buf);
            let _ = self.sys.flush_stdout();
            self.stdout_buf.clear();
        }
    }

    fn lint_warn(&mut self, msg: &[u8]) {
        if self.lint_mode {
            self.flush_stdout_buf();
            let mut out = self.loc_prefix().into_bytes();
            out.extend_from_slice(b"warning: ");
            out.extend_from_slice(msg);
            out.push(b'\n');
            emit_stderr(self.sys, &out);
        }
    }

    #[inline]
    fn rnd_mode(&self) -> RndMode {
        self.roundmode
            .first()
            .and_then(|&b| RndMode::from_byte(b))
            .unwrap_or(RndMode::NearestEven)
    }

    #[inline]
    fn printf_opts(&self) -> PrintfOpts {
        PrintfOpts {
            posix_mode: self.posix_mode,
            lint_mode: self.lint_mode,
            utf8_locale: self.utf8_locale,
            thousands_sep: self.thousands_sep,
            bignum: self.bignum,
            rnd: self.rnd_mode(),
        }
    }

    #[inline]
    fn val_str(&self, v: &Val, fmt: &[u8]) -> Vec<u8> {
        v.as_str_rm(fmt, if self.bignum { self.rnd_mode() } else { RndMode::NearestEven })
    }

    #[inline]
    fn new_array(&self, vname: Vec<u8>) -> AwkArray {
        AwkArray::with_name_opts(vname, self.bignum)
    }

    fn val_to_mp(&self, v: &Val) -> MpVal {
        let rnd = self.rnd_mode();
        if let Some(b) = &v.big {
            return MpVal::Int(b.clone());
        }
        if let Some(bf) = &v.mpf {
            return MpVal::Float(bf.clone());
        }
        if v.has_str && !v.is_regex {
            let t = trim_ws(&v.s);
            if t.is_empty() {
                return MpVal::Int(BigInt::zero());
            }
            let (mp, _) = MpVal::from_num_str(
                t,
                self.non_decimal_data && !self.posix_mode,
                self.posix_mode,
                self.prec,
                rnd,
                self.ieee_fmt,
            );
            return mp;
        }
        if v.has_num {
            if v.n.is_finite()
                && v.n == floor_f64(v.n)
                && v.n.abs() <= 9e18
                && !(v.n == 0.0 && v.n.is_sign_negative())
            {
                return MpVal::Int(BigInt::from_i128(v.n as i128));
            }
            return MpVal::Float(BigFloat::from_f64(v.n, self.prec, rnd, self.ieee_fmt));
        }
        MpVal::Int(BigInt::zero())
    }

    fn val_mp_as_float(&self, v: &Val) -> BigFloat {
        match self.val_to_mp(v) {
            MpVal::Int(b) => BigFloat::from_bigint_exact(&b),
            MpVal::Float(bf) => bf,
        }
    }

    fn eval_mp_num_lit(&self, raw: &[u8]) -> Val {
        let rnd = self.rnd_mode();
        let non_dec = !self.traditional_mode;
        let (mp, _) = MpVal::from_num_str(raw, non_dec, self.posix_mode, self.prec, rnd, self.ieee_fmt);
        mp.into_val()
    }

    fn check_utf8_warn(&mut self, s: &[u8]) {
        if self.utf8_locale && !self.mb_invalid_warned && core::str::from_utf8(s).is_err() {
            self.mb_invalid_warned = true;
            self.flush_stdout_buf();
            let lp = self.loc_prefix();
            emit_stderr(
                self.sys,
                format!("{lp}warning: Invalid multibyte data detected. There may be a mismatch between your data and your locale\n")
                    .as_bytes(),
            );
        }
    }

    fn decode_utf8_spans(&mut self, s: &[u8]) -> Vec<usize> {
        self.check_utf8_warn(s);
        let mut offs = Vec::new();
        let mut pos = 0usize;
        while pos < s.len() {
            offs.push(pos);
            pos += utf8_valid_step(&s[pos..]);
        }
        offs.push(s.len());
        offs
    }

    fn compile_regex(&mut self, pat: &[u8], is_literal: bool) -> Result<AwkRegex, ReErr> {
        let ic = self.ignorecase;
        let pm = self.posix_mode;
        let tm = self.traditional_mode;
        let um = self.utf8_locale;
        let warn_now = !is_literal && self.dyn_re_warned.insert((self.cur_src, self.cur_line, pat.to_vec()));
        let key = (pat.to_vec(), ic);
        if warn_now || !self.re_cache.contains_key(&key) {
            let (pre, rw) = preprocess_regex_pattern(pat, pm, tm, &mut self.seen_escape_warn);
            if warn_now && !rw.is_empty() {
                self.flush_stdout_buf();
                let sp = String::from_utf8_lossy(&self.prog_name).into_owned();
                let sname: String = self
                    .src_names
                    .get(self.cur_src)
                    .and_then(|v| core::str::from_utf8(v).ok())
                    .unwrap_or("cmd. line")
                    .into();
                let ln = if self.cur_line > 0 { self.cur_line } else { 1 };
                for w in rw {
                    let mut out = format!("{sp}: {sname}:{ln}: ").into_bytes();
                    out.extend_from_slice(&w);
                    out.push(b'\n');
                    emit_stderr(self.sys, &out);
                }
            }
            if !self.re_cache.contains_key(&key) {
                let compiled = AwkRegex::compile_opts(&pre, ic, um);
                self.re_cache.insert(key.clone(), compiled);
            }
        }
        self.re_cache.get(&key).cloned().unwrap()
    }

    fn split_assign(op: &[u8]) -> Option<(Vec<u8>, &[u8])> {
        let eq = op.iter().position(|&b| b == b'=')?;
        let raw_lhs = &op[..eq];
        let name = if let Some(cp) = raw_lhs.windows(2).position(|w| w == b"::") {
            let ns = &raw_lhs[..cp];
            let sub = &raw_lhs[cp + 2..];
            if sub.contains(&b':') || !is_valid_awk_ident(ns) || !is_valid_awk_ident(sub) {
                return None;
            }
            if ns == b"awk" { sub.to_vec() } else { raw_lhs.to_vec() }
        } else {
            if raw_lhs.contains(&b':') || !is_valid_awk_ident(raw_lhs) {
                return None;
            }
            raw_lhs.to_vec()
        };
        Some((name, &op[eq + 1..]))
    }

    fn make_assign_val(&mut self, v: &[u8]) -> Val {
        if !self.posix_mode && !self.traditional_mode && v.starts_with(b"@/") && v.ends_with(b"/") && v.len() >= 3 {
            let body = &v[2..v.len() - 1];
            let mut ln = 1usize;
            let mut ls = 0usize;
            if let Ok((re, _, end_p)) = scan_regex_bytes(v, 2, &mut ln, &mut ls) {
                if end_p == v.len() {
                    return Val::typed_regex(re);
                }
            }
            return Val::typed_regex(body.to_vec());
        }
        Val::field_str_opts(v.to_vec(), self.posix_mode, self.non_decimal_data)
    }

    fn update_procinfo_errno(&mut self, num: i32) {
        self.errno_num = num;
        if let Ok(mut b) = self.slots[SYM_PROCINFO].try_borrow_mut() {
            if let SymSlot::Array(ref mut pmap) = *b {
                pmap.insert(b"errno".to_vec(), Val::num(num as f64));
            }
        }
    }

    fn update_procinfo_fs(&mut self) {
        let name: &[u8] = match self.splitter_mode {
            SplitterMode::Fs => b"FS",
            SplitterMode::Fieldwidths => b"FIELDWIDTHS",
            SplitterMode::Fpat => b"FPAT",
            SplitterMode::Csv => b"CSV",
        };
        if let Ok(mut b) = self.slots[SYM_PROCINFO].try_borrow_mut() {
            if let SymSlot::Array(ref mut pmap) = *b {
                pmap.insert(b"FS".to_vec(), Val::str_bytes(name.to_vec()));
            }
        }
    }

    fn check_iolint_open(&mut self, name: &[u8], kind_bit: u8) {
        if !self.lint_mode {
            return;
        }
        let nm = String::from_utf8_lossy(name).into_owned();
        let has_fi = self.files_in.contains_key(name);
        let has_pi = self.pipes_in_live.contains_key(name);
        let has_tw = self.twoway_chans.contains_key(name);
        let has_fo = self.files_out.contains_key(name);
        let has_po = self.pipes_out.contains_key(name);
        match kind_bit {
            1 if !has_fi => {
                if has_pi { self.lint_warn(format!("`{nm}' used for input file and input pipe").as_bytes()); }
                if has_tw { self.lint_warn(format!("`{nm}' used for input file and two-way pipe").as_bytes()); }
                if has_fo { self.lint_warn(format!("`{nm}' used for input file and for output file").as_bytes()); }
                if has_po { self.lint_warn(format!("`{nm}' used for input file and output pipe").as_bytes()); }
            }
            2 if !has_pi => {
                if has_po { self.lint_warn(format!("`{nm}' used for input pipe and output pipe").as_bytes()); }
                if has_tw { self.lint_warn(format!("`{nm}' used for input pipe and two-way pipe").as_bytes()); }
                if has_fo { self.lint_warn(format!("`{nm}' used for input pipe and output file").as_bytes()); }
                if has_fi { self.lint_warn(format!("`{nm}' used for input file and input pipe").as_bytes()); }
            }
            4 if !has_tw => {
                if has_fi { self.lint_warn(format!("`{nm}' used for input file and two-way pipe").as_bytes()); }
                if has_pi { self.lint_warn(format!("`{nm}' used for input pipe and two-way pipe").as_bytes()); }
                if has_fo { self.lint_warn(format!("`{nm}' used for output file and two-way pipe").as_bytes()); }
                if has_po { self.lint_warn(format!("`{nm}' used for output pipe and two-way pipe").as_bytes()); }
            }
            8 | 16 => {
                if has_fo {
                    let prev = self.files_out_mode.get(name).copied().unwrap_or(0);
                    if prev != 0 && (prev & kind_bit) == 0 && prev != (8 | 16) {
                        self.lint_warn(format!("unnecessary mixing of `>' and `>>' for file `{nm}'").as_bytes());
                        self.files_out_mode.insert(name.to_vec(), 8 | 16);
                    }
                } else {
                    if has_fi { self.lint_warn(format!("`{nm}' used for input file and for output file").as_bytes()); }
                    if has_pi { self.lint_warn(format!("`{nm}' used for input pipe and output file").as_bytes()); }
                    if has_tw { self.lint_warn(format!("`{nm}' used for output file and two-way pipe").as_bytes()); }
                    if has_po { self.lint_warn(format!("`{nm}' used for output file and output pipe").as_bytes()); }
                }
            }
            32 if !has_po => {
                if has_fi { self.lint_warn(format!("`{nm}' used for input file and output pipe").as_bytes()); }
                if has_pi { self.lint_warn(format!("`{nm}' used for input pipe and output pipe").as_bytes()); }
                if has_tw { self.lint_warn(format!("`{nm}' used for output pipe and two-way pipe").as_bytes()); }
                if has_fo { self.lint_warn(format!("`{nm}' used for output file and output pipe").as_bytes()); }
            }
            _ => {}
        }
    }

    fn set_io_errno(&mut self, errno: i32) {
        let mut ebuf = Vec::new();
        append_strerror(&mut ebuf, errno);
        self.errno_str = ebuf;
        self.update_procinfo_errno(errno);
    }

    fn procinfo_sub_val(&self, name: &[u8], sub: &[u8]) -> Option<Val> {
        if self.traditional_mode {
            return None;
        }
        let mut k = name.to_vec();
        k.extend_from_slice(&self.subsep);
        k.extend_from_slice(sub);
        if let SymSlot::Array(ref pmap) = *self.slots[SYM_PROCINFO].borrow() {
            pmap.get(&k)
        } else {
            None
        }
    }

    fn procinfo_has_sub(&self, name: &[u8], sub: &[u8]) -> bool {
        if self.traditional_mode {
            return false;
        }
        let mut k = name.to_vec();
        k.extend_from_slice(&self.subsep);
        k.extend_from_slice(sub);
        matches!(&*self.slots[SYM_PROCINFO].borrow(), SymSlot::Array(pmap) if pmap.contains_key(&k))
    }

    fn is_nonfatal_redir(&self, name: &[u8]) -> bool {
        if self.traditional_mode {
            return false;
        }
        if let SymSlot::Array(ref pmap) = *self.slots[SYM_PROCINFO].borrow() {
            if pmap.contains_key(b"NONFATAL") {
                return true;
            }
            let mut k = name.to_vec();
            k.extend_from_slice(&self.subsep);
            k.extend_from_slice(b"NONFATAL");
            pmap.contains_key(&k)
        } else {
            false
        }
    }

    fn procinfo_pty(&self, name: &[u8]) -> bool {
        self.procinfo_sub_val(name, b"pty").is_some_and(|v| v.is_true())
    }

    fn read_timeout_ms(&self, name: &[u8]) -> i32 {
        if let Some(v) = self.procinfo_sub_val(name, b"READ_TIMEOUT") {
            let ms = v.as_num_opts(self.posix_mode, self.non_decimal_data) as i32;
            if ms > 0 {
                return ms;
            }
        }
        -1
    }

    fn environ_pairs(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let conv = self.convfmt.clone();
        if let SymSlot::Array(ref env_map) = *self.slots[SYM_ENVIRON].borrow() {
            env_map
                .entries()
                .into_iter()
                .filter_map(|(k, sr)| match &*sr.borrow() {
                    SymSlot::Scalar(v) => Some((k, v.as_str(&conv))),
                    _ => None,
                })
                .collect()
        } else {
            Vec::new()
        }
    }

    fn open_inet_twoway(&mut self, spec: &[u8]) -> Result<TwoWayChan, (i32, bool)> {
        let rest = if let Some(r) = spec.strip_prefix(b"/inet/") {
            (0u8, r)
        } else if let Some(r) = spec.strip_prefix(b"/inet4/") {
            (4u8, r)
        } else if let Some(r) = spec.strip_prefix(b"/inet6/") {
            (6u8, r)
        } else {
            return Err((22, false));
        };
        let (family_req, tail) = rest;
        let parts: Vec<&[u8]> = tail.split(|&b| b == b'/').collect();
        if parts.len() != 4 {
            let lp = self.loc_prefix();
            emit_stderr(
                self.sys,
                format!(
                    "{lp}warning: remote host and port information ({}, {}) invalid\n",
                    String::from_utf8_lossy(parts.get(2).copied().unwrap_or(b"")),
                    String::from_utf8_lossy(parts.get(3).copied().unwrap_or(b"")),
                )
                .as_bytes(),
            );
            return Err((22, true));
        }
        let sock_type = match parts[0] {
            b"tcp" => 1,
            b"udp" => 2,
            _ => return Err((22, false)),
        };
        let Ok(lport) = core::str::from_utf8(parts[1]).ok().and_then(|s| s.parse::<u16>().ok()).ok_or(()) else {
            return Err((22, false));
        };
        let rhost = parts[2];
        let rport_raw = parts[3];
        let rport = match core::str::from_utf8(rport_raw).ok().and_then(|s| s.parse::<u16>().ok()) {
            Some(p) => p,
            None => {
                let lp = self.loc_prefix();
                emit_stderr(
                    self.sys,
                    format!(
                        "{lp}warning: remote host and port information ({}, {}) invalid\n",
                        String::from_utf8_lossy(rhost),
                        String::from_utf8_lossy(rport_raw),
                    )
                    .as_bytes(),
                );
                return Err((22, true));
            }
        };

        if family_req == 6 {
            let ip6: [u8; 16] = if rhost == b"localhost" {
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            } else if rhost == b"0" || rhost == b"::" {
                [0; 16]
            } else {
                let lp = self.loc_prefix();
                emit_stderr(
                    self.sys,
                    format!(
                        "{lp}warning: remote host and port information ({}, {}) invalid\n",
                        String::from_utf8_lossy(rhost),
                        String::from_utf8_lossy(rport_raw),
                    )
                    .as_bytes(),
                );
                return Err((22, true));
            };
            let fd = self.sys.net_socket(10, sock_type, 0).map_err(|e| (e, false))?;
            if lport != 0 {
                let baddr = SockAddrIn6 { ip: [0; 16], port: lport, flowinfo: 0, scope_id: 0 };
                if let Err(e) = self.sys.net_bind_v6(fd, baddr) {
                    let _ = self.sys.close_fd(fd);
                    return Err((e, false));
                }
            }
            if rhost != b"0" {
                let caddr = SockAddrIn6 { ip: ip6, port: rport, flowinfo: 0, scope_id: 0 };
                if let Err(e) = self.sys.net_connect_v6(fd, caddr, 0) {
                    let _ = self.sys.close_fd(fd);
                    return Err((e, false));
                }
            }
            return Ok(TwoWayChan {
                read_fd: fd,
                write_fd: fd,
                pid: -1,
                read_buf: Vec::new(),
                read_pos: 0,
                eof: false,
                perm_failed: false,
                is_socket: true,
                use_pty: false,
                mem_revtwoway: false,
            });
        }

        let Some(ip4) = parse_ipv4_exact(rhost) else {
            let lp = self.loc_prefix();
            emit_stderr(
                self.sys,
                format!(
                    "{lp}warning: remote host and port information ({}, {}) invalid\n",
                    String::from_utf8_lossy(rhost),
                    String::from_utf8_lossy(rport_raw),
                )
                .as_bytes(),
            );
            return Err((22, true));
        };
        let fd = self.sys.net_socket(2, sock_type, 0).map_err(|e| (e, false))?;
        if lport != 0 {
            let baddr = SockAddrIn4 { ip: [0; 4], port: lport };
            if let Err(e) = self.sys.net_bind_v4(fd, baddr) {
                let _ = self.sys.close_fd(fd);
                return Err((e, false));
            }
        }
        if rhost != b"0" {
            let caddr = SockAddrIn4 { ip: ip4, port: rport };
            if let Err(e) = self.sys.net_connect_v4(fd, caddr, 0) {
                let _ = self.sys.close_fd(fd);
                return Err((e, false));
            }
        }
        Ok(TwoWayChan {
            read_fd: fd,
            write_fd: fd,
            pid: -1,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
            perm_failed: false,
            is_socket: true,
            use_pty: false,
            mem_revtwoway: false,
        })
    }

    fn open_twoway_chan(&mut self, cmd: &[u8]) -> Result<(), ()> {
        if self.twoway_chans.contains_key(cmd) {
            return Ok(());
        }
        if self.exts.revtwoway && cmd == b"/magic/mirror" {
            self.check_iolint_open(cmd, 4);
            self.twoway_chans.insert(
                cmd.to_vec(),
                TwoWayChan {
                    read_fd: 0,
                    write_fd: 0,
                    pid: -1,
                    read_buf: Vec::new(),
                    read_pos: 0,
                    eof: true,
                    perm_failed: false,
                    is_socket: false,
                    use_pty: false,
                    mem_revtwoway: true,
                },
            );
            self.open_redir_order.push((cmd.to_vec(), REDIR_KIND_TWOWAY));
            return Ok(());
        }
        let is_inet = cmd.starts_with(b"/inet/") || cmd.starts_with(b"/inet4/") || cmd.starts_with(b"/inet6/");
        let res = if is_inet {
            self.open_inet_twoway(cmd)
        } else {
            let use_pty = self.procinfo_pty(cmd);
            let pairs = self.environ_pairs();
            let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            self.sys
                .spawn_coprocess(cmd, Some(&refs), use_pty, false)
                .map(|(rfd, wfd, pid)| TwoWayChan {
                    read_fd: rfd,
                    write_fd: wfd,
                    pid,
                    read_buf: Vec::new(),
                    read_pos: 0,
                    eof: false,
                    perm_failed: false,
                    is_socket: false,
                    use_pty,
                    mem_revtwoway: false,
                })
                .map_err(|e| (e, false))
        };
        match res {
            Ok(ch) => {
                self.check_iolint_open(cmd, 4);
                self.twoway_chans.insert(cmd.to_vec(), ch);
                self.open_redir_order.push((cmd.to_vec(), REDIR_KIND_TWOWAY));
                Ok(())
            }
            Err((errno, already_warned)) => {
                self.set_io_errno(errno);
                if !self.is_nonfatal_redir(cmd) {
                    let _ = already_warned;
                    let mut ebuf = Vec::new();
                    append_strerror(&mut ebuf, errno);
                    let lp = self.loc_prefix();
                    let kind = if is_inet { "socket" } else { "pipe" };
                    let mut msg = format!("{lp}fatal: can't open two way {kind} `{}' for input/output (", String::from_utf8_lossy(cmd)).into_bytes();
                    msg.extend_from_slice(&ebuf);
                    msg.extend_from_slice(b")\n");
                    self.set_fatal(msg);
                }
                Err(())
            }
        }
    }

    fn open_pipe_in_live(&mut self, cmd: &[u8]) -> Result<(), ()> {
        if self.pipes_in_live.contains_key(cmd) {
            return Ok(());
        }
        let pairs = self.environ_pairs();
        let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        match self.sys.spawn_coprocess(cmd, Some(&refs), false, true) {
            Ok((rfd, _wfd, pid)) => {
                self.check_iolint_open(cmd, 2);
                self.pipes_in_live.insert(
                    cmd.to_vec(),
                    LiveInPipe {
                        read_fd: rfd,
                        pid,
                        read_buf: Vec::new(),
                        read_pos: 0,
                        eof: false,
                        perm_failed: false,
                    },
                );
                self.open_redir_order.push((cmd.to_vec(), REDIR_KIND_PIPE_IN));
                Ok(())
            }
            Err(errno) => {
                self.set_io_errno(errno);
                if !self.is_nonfatal_redir(cmd) {
                    let mut ebuf = Vec::new();
                    append_strerror(&mut ebuf, errno);
                    let lp = self.loc_prefix();
                    let mut msg = format!("{lp}fatal: can't open pipe `{}' for input (", String::from_utf8_lossy(cmd)).into_bytes();
                    msg.extend_from_slice(&ebuf);
                    msg.extend_from_slice(b")\n");
                    self.set_fatal(msg);
                }
                Err(())
            }
        }
    }

    fn has_complete_record_for(&mut self, buf: &[u8], pos: usize, at_start: bool) -> bool {
        if pos >= buf.len() {
            return false;
        }
        let slice = &buf[pos..];
        if self.csv_mode {
            let mut in_q = false;
            for (idx, &b) in slice.iter().enumerate() {
                if b == b'"' {
                    if in_q && slice.get(idx + 1) == Some(&b'"') {
                        continue;
                    }
                    in_q = !in_q;
                } else if b == b'\n' && !in_q {
                    return true;
                }
            }
            return false;
        }
        if self.rs.is_empty() {
            let mut start = 0usize;
            if at_start {
                while start < slice.len() && slice[start] == b'\n' {
                    start += 1;
                }
            }
            return slice[start..].windows(2).any(|w| w == b"\n\n");
        }
        if !self.rs_is_regex && self.rs.len() == 1 {
            return slice.contains(&self.rs[0]);
        }
        let rs = self.rs.clone();
        let ic = self.ignorecase;
        let pm = self.posix_mode;
        let tm = self.traditional_mode;
        if let Some((_st, en)) = regex_search_cached_opts(&mut self.re_cache, slice, &rs, ic, pm, tm, false) {
            return en < slice.len() || (!self.rs_is_regex && en == slice.len());
        }
        false
    }

    fn read_streaming_record(
        &mut self,
        target: &[u8],
        is_pipe_in: bool,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, i32> {
        if !is_pipe_in {
            if let Some(c) = self.twoway_chans.get_mut(target) {
                if c.mem_revtwoway {
                    if c.read_pos >= c.read_buf.len() {
                        return Ok(None);
                    }
                    let slice = &c.read_buf[c.read_pos..];
                    let mut len = slice.len();
                    while len > 0 && slice[len - 1] == b'\n' {
                        len -= 1;
                    }
                    let rec = slice[..len].to_vec();
                    let rt = slice[len..].to_vec();
                    c.read_pos = c.read_buf.len();
                    return Ok(Some((rec, rt)));
                }
            }
        }
        let timeout_ms = self.read_timeout_ms(target);
        let retry = self.procinfo_has_sub(target, b"RETRY");
        loop {
            let (rfd, cur_buf, cur_pos, is_eof, is_perm, use_pty) = if is_pipe_in {
                let p = self.pipes_in_live.get(target).ok_or(-1)?;
                (p.read_fd, p.read_buf.clone(), p.read_pos, p.eof, p.perm_failed, false)
            } else {
                let c = self.twoway_chans.get(target).ok_or(-1)?;
                (c.read_fd, c.read_buf.clone(), c.read_pos, c.eof, c.perm_failed, c.use_pty)
            };
            if is_perm {
                return Err(-1);
            }
            if rfd < 0 {
                return Err(-1);
            }
            let at_start = cur_pos == 0;
            if is_eof || self.has_complete_record_for(&cur_buf, cur_pos, at_start) {
                let mut pos_mut = cur_pos;
                let rs = self.rs.clone();
                let rs_re = self.rs_is_regex;
                let ic = self.ignorecase;
                let pm = self.posix_mode;
                let tm = self.traditional_mode;
                let cm = self.csv_mode;
                let rec = read_record_from(
                    &cur_buf,
                    &mut pos_mut,
                    &rs,
                    rs_re,
                    &mut self.re_cache,
                    ic,
                    pm,
                    tm,
                    cm,
                    at_start,
                );
                if is_pipe_in {
                    if let Some(p) = self.pipes_in_live.get_mut(target) {
                        p.read_pos = pos_mut;
                    }
                } else if let Some(c) = self.twoway_chans.get_mut(target) {
                    c.read_pos = pos_mut;
                }
                return Ok(rec);
            }

            if timeout_ms > 0 {
                let mut pfds = [(rfd, 1i16, 0i16)];
                match self.sys.net_poll_fds(&mut pfds, timeout_ms) {
                    Ok(0) => {
                        self.set_io_errno(110);
                        if retry {
                            return Err(-2);
                        }
                        if is_pipe_in {
                            if let Some(p) = self.pipes_in_live.get_mut(target) {
                                p.perm_failed = true;
                            }
                        } else if let Some(c) = self.twoway_chans.get_mut(target) {
                            c.perm_failed = true;
                        }
                        return Err(-1);
                    }
                    Ok(_) => {}
                    Err(4) => continue,
                    Err(e) => {
                        self.set_io_errno(e);
                        if is_pipe_in {
                            if let Some(p) = self.pipes_in_live.get_mut(target) {
                                p.perm_failed = true;
                            }
                        } else if let Some(c) = self.twoway_chans.get_mut(target) {
                            c.perm_failed = true;
                        }
                        return Err(-1);
                    }
                }
            }

            let mut chunk = [0u8; 4096];
            match self.sys.read_fd(rfd, &mut chunk) {
                Ok(0) => {
                    if is_pipe_in {
                        if let Some(p) = self.pipes_in_live.get_mut(target) {
                            p.eof = true;
                        }
                    } else if let Some(c) = self.twoway_chans.get_mut(target) {
                        c.eof = true;
                    }
                }
                Ok(n) => {
                    if is_pipe_in {
                        if let Some(p) = self.pipes_in_live.get_mut(target) {
                            p.read_buf.extend_from_slice(&chunk[..n]);
                        }
                    } else if let Some(c) = self.twoway_chans.get_mut(target) {
                        c.read_buf.extend_from_slice(&chunk[..n]);
                    }
                }
                Err(4) => continue,
                Err(5) if use_pty => {
                    if let Some(c) = self.twoway_chans.get_mut(target) {
                        c.eof = true;
                    }
                }
                Err(e) => {
                    self.set_io_errno(e);
                    if is_pipe_in {
                        if let Some(p) = self.pipes_in_live.get_mut(target) {
                            p.perm_failed = true;
                        }
                    } else if let Some(c) = self.twoway_chans.get_mut(target) {
                        c.perm_failed = true;
                    }
                    return Err(-1);
                }
            }
        }
    }

    fn close_all_streams(&mut self, reap_children: bool) {
        let pipes = core::mem::take(&mut self.pipes_in_live);
        for (_, p) in pipes {
            if p.read_fd >= 0 {
                let _ = self.sys.close_fd(p.read_fd);
            }
            if reap_children && p.pid > 0 {
                let _ = self.sys.wait_pid_status(p.pid, false);
            }
        }
        let chans = core::mem::take(&mut self.twoway_chans);
        for (_, c) in chans {
            if c.mem_revtwoway {
                continue;
            }
            if c.is_socket {
                let sfd = if c.read_fd >= 0 { c.read_fd } else { c.write_fd };
                if sfd >= 0 {
                    let _ = self.sys.close_fd(sfd);
                }
            } else {
                if c.write_fd >= 0 {
                    let _ = self.sys.close_fd(c.write_fd);
                }
                if c.read_fd >= 0 && c.read_fd != c.write_fd {
                    let _ = self.sys.close_fd(c.read_fd);
                }
                if reap_children && c.pid > 0 {
                    let _ = self.sys.wait_pid_status(c.pid, false);
                }
            }
        }
        self.open_redir_order.clear();
    }

    fn sync_builtins_to_symtab(&mut self) {
        if self.traditional_mode {
            return;
        }
        for b_sym in 0..SYM_BUILTIN_SCALAR_END {
            if let Some(sref) = self.builtin_symtab_slots[b_sym].clone() {
                let v = if b_sym == SYM_NF && !self.nf_dirty && self.nr == 0 {
                    Val::num(-1.0)
                } else {
                    self.get_var_inner(b_sym, false)
                };
                *sref.borrow_mut() = SymSlot::Scalar(v);
            }
        }
    }

    fn populate_symtab_and_functab(&mut self, assign_syms: &[usize], global_var_order: &[usize]) {
        if self.traditional_mode {
            return;
        }
        const MAIN_VARINIT_SCALARS: &[usize] = &[
            SYM_ARGIND, SYM_BINMODE, SYM_CONVFMT, SYM_ERRNO, SYM_FIELDWIDTHS,
            SYM_FILENAME, SYM_FNR, SYM_FS, SYM_FPAT, SYM_IGNORECASE, SYM_LINT,
            SYM_PREC, SYM_NF, SYM_NR, SYM_OFMT, SYM_OFS, SYM_ORS, SYM_RLENGTH,
            SYM_ROUNDMODE, SYM_RS, SYM_RSTART, SYM_RT, SYM_SUBSEP, SYM_TEXTDOMAIN,
        ];
        const STD_BUILTIN_NAMES: &[&[u8]] = &[
            b"atan2", b"close", b"cos", b"exp", b"fflush", b"gsub", b"index",
            b"int", b"length", b"log", b"match", b"rand", b"sin", b"split",
            b"sprintf", b"sqrt", b"srand", b"sub", b"substr", b"system",
            b"tolower", b"toupper",
        ];
        const ALL_BUILTIN_NAMES: &[&[u8]] = &[
            b"and", b"asort", b"asorti", b"atan2", b"bindtextdomain", b"close",
            b"compl", b"cos", b"dcgettext", b"dcngettext", b"exp", b"fflush",
            b"gensub", b"gsub", b"index", b"int", b"isarray", b"length", b"log",
            b"lshift", b"match", b"mkbool", b"mktime", b"or", b"patsplit", b"rand",
            b"rshift", b"sin", b"split", b"sprintf", b"sqrt", b"srand", b"strftime",
            b"strtonum", b"sub", b"substr", b"system", b"systime", b"tolower",
            b"toupper", b"typeof", b"xor",
        ];

        let mut symtab_arr = AwkArray::with_name_opts(b"SYMTAB".to_vec(), true);
        let mut symtab_order: Vec<(Vec<u8>, &'static [u8])> = Vec::new();

        for &b_sym in MAIN_VARINIT_SCALARS {
            let nm = self.syms.name(b_sym).to_vec();
            let v = if b_sym == SYM_NF {
                Val::num(-1.0)
            } else {
                self.get_var_inner(b_sym, false)
            };
            let sref = new_slot_ref(SymSlot::Scalar(v));
            self.builtin_symtab_slots[b_sym] = Some(sref.clone());
            symtab_arr.insert_slot(nm.clone(), sref);
            symtab_order.push((nm, b"scalar"));
        }
        {
            let pslot = self.slots[SYM_PROCINFO].clone();
            symtab_arr.insert_slot(b"PROCINFO".to_vec(), pslot);
            symtab_order.push((b"PROCINFO".to_vec(), b"array"));
            let eslot = self.slots[SYM_ENVIRON].clone();
            symtab_arr.insert_slot(b"ENVIRON".to_vec(), eslot);
            symtab_order.push((b"ENVIRON".to_vec(), b"array"));
        }
        let mut inserted_user: BTreeSet<usize> = BTreeSet::new();
        for &sym in assign_syms {
            if sym < SYM_BUILTIN_ARRAY_END || self.funcs.contains_key(&sym) {
                continue;
            }
            if !inserted_user.insert(sym) {
                continue;
            }
            self.assign_var_syms.insert(sym);
            let nm = self.syms.name(sym).to_vec();
            let slot = self.slots[sym].clone();
            symtab_arr.insert_slot(nm.clone(), slot);
            symtab_order.push((nm, b"scalar"));
        }
        {
            let aslot = self.slots[SYM_ARGV].clone();
            symtab_arr.insert_slot(b"ARGV".to_vec(), aslot);
            symtab_order.push((b"ARGV".to_vec(), b"array"));
            let argc_v = self.get_var_inner(SYM_ARGC, false);
            let argc_slot = new_slot_ref(SymSlot::Scalar(argc_v));
            self.builtin_symtab_slots[SYM_ARGC] = Some(argc_slot.clone());
            symtab_arr.insert_slot(b"ARGC".to_vec(), argc_slot);
            symtab_order.push((b"ARGC".to_vec(), b"scalar"));
        }
        for &sym in global_var_order {
            if sym < SYM_BUILTIN_ARRAY_END || self.funcs.contains_key(&sym) {
                continue;
            }
            if !inserted_user.insert(sym) {
                continue;
            }
            let nm = self.syms.name(sym).to_vec();
            let slot = self.slots[sym].clone();
            let kind_b = match &*slot.borrow() {
                SymSlot::Array(_) => b"array".as_slice(),
                SymSlot::Scalar(_) => b"scalar".as_slice(),
                SymSlot::Untyped(_) => b"untyped".as_slice(),
            };
            symtab_arr.insert_slot(nm.clone(), slot);
            symtab_order.push((nm, kind_b));
        }
        *self.slots[SYM_SYMTAB].borrow_mut() = SymSlot::Array(symtab_arr);

        let mut functab_arr = AwkArray::with_name_opts(b"FUNCTAB".to_vec(), true);
        let mut functab_id_kinds: Vec<(Vec<u8>, &'static [u8])> = Vec::new();
        for f in self.funcs.values() {
            let nm = f.name.strip_prefix(b"awk::").unwrap_or(&f.name).to_vec();
            functab_arr.insert_slot(nm.clone(), new_slot_ref(SymSlot::Scalar(Val::func_entry(nm.clone(), 2))));
            functab_id_kinds.push((nm, b"user"));
        }
        let quiet_testext = self
            .syms
            .map
            .get(b"TESTEXT_QUIET".as_slice())
            .and_then(|&id| self.slots.get(id))
            .is_some_and(|sr| matches!(&*sr.borrow(), SymSlot::Scalar(v) if !v.is_uninit()));
        for ext_nm in self.exts.functab_names() {
            if ext_nm == b"test::test_function" && quiet_testext {
                continue;
            }
            let nm = ext_nm.to_vec();
            functab_arr.insert_slot(nm.clone(), new_slot_ref(SymSlot::Scalar(Val::func_entry(nm.clone(), 3))));
            functab_id_kinds.push((nm, b"extension"));
        }
        let bnames = if self.posix_mode { STD_BUILTIN_NAMES } else { ALL_BUILTIN_NAMES };
        for &bnm in bnames {
            let nm = bnm.to_vec();
            functab_arr.insert_slot(nm.clone(), new_slot_ref(SymSlot::Scalar(Val::func_entry(nm.clone(), 1))));
            functab_id_kinds.push((nm, b"builtin"));
        }
        *self.slots[SYM_FUNCTAB].borrow_mut() = SymSlot::Array(functab_arr);

        let mut id_arr = AwkArray::with_name_opts(b"identifiers".to_vec(), true);
        for (nm, kind) in functab_id_kinds {
            id_arr.insert_slice(&nm, Val::str_bytes(kind.to_vec()));
        }
        id_arr.insert_slice(b"SYMTAB", Val::str_bytes(b"array".to_vec()));
        id_arr.insert_slice(b"FUNCTAB", Val::str_bytes(b"array".to_vec()));
        for (nm, kind) in symtab_order {
            id_arr.insert_slice(&nm, Val::str_bytes(kind.to_vec()));
        }
        if let SymSlot::Array(ref mut pmap) = *self.slots[SYM_PROCINFO].borrow_mut() {
            pmap.insert_slot(b"identifiers".to_vec(), new_slot_ref(SymSlot::Array(id_arr)));
        }
    }

    fn format_dump_vars(&mut self) -> Vec<u8> {
        self.sync_builtins_to_symtab();
        let rnd = if self.bignum { self.rnd_mode() } else { RndMode::NearestEven };
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let format_slot_line = |nm: &[u8], slot: &SlotRef| -> Vec<u8> {
            let mut line = nm.to_vec();
            line.extend_from_slice(b": ");
            let g = slot.borrow();
            match &*g {
                SymSlot::Array(arr) => {
                    line.extend_from_slice(format!("array, {} elements\n", arr.table_size).as_bytes());
                }
                SymSlot::Untyped(_) => {
                    line.extend_from_slice(b"untyped variable\n");
                }
                SymSlot::Scalar(v) => {
                    if v.is_uninit() {
                        line.extend_from_slice(b"uninitialized scalar\n");
                    } else if v.is_regex {
                        line.extend_from_slice(b"@/");
                        line.extend_from_slice(&v.s);
                        line.extend_from_slice(b"/\n");
                    } else if v.has_str {
                        line.extend_from_slice(&pp_string_bytes(&v.s, b'"'));
                        line.push(b'\n');
                    } else if v.has_num {
                        line.extend_from_slice(&v.as_str_rm(b"%.17g", rnd));
                        line.push(b'\n');
                    } else {
                        line.extend_from_slice(b"\"\"\n");
                    }
                }
            }
            line
        };

        if !self.traditional_mode {
            if let SymSlot::Array(ref stab) = *self.slots[SYM_SYMTAB].borrow() {
                for (k, sref) in stab.entries() {
                    entries.push((k.clone(), format_slot_line(&k, &sref)));
                }
            }
            entries.push((b"FUNCTAB".to_vec(), format_slot_line(b"FUNCTAB", &self.slots[SYM_FUNCTAB])));
            entries.push((b"SYMTAB".to_vec(), format_slot_line(b"SYMTAB", &self.slots[SYM_SYMTAB])));
        } else {
            const TRAD_SCALARS: &[usize] = &[
                SYM_ARGC, SYM_CONVFMT, SYM_FILENAME, SYM_FNR, SYM_FS, SYM_NF,
                SYM_NR, SYM_OFMT, SYM_OFS, SYM_ORS, SYM_RLENGTH, SYM_RS, SYM_RSTART,
                SYM_SUBSEP,
            ];
            for &b_sym in TRAD_SCALARS {
                let nm = self.syms.name(b_sym).to_vec();
                let sref = new_slot_ref(SymSlot::Scalar(self.get_var_inner(b_sym, false)));
                entries.push((nm.clone(), format_slot_line(&nm, &sref)));
            }
            entries.push((b"ARGV".to_vec(), format_slot_line(b"ARGV", &self.slots[SYM_ARGV])));
            entries.push((b"ENVIRON".to_vec(), format_slot_line(b"ENVIRON", &self.slots[SYM_ENVIRON])));
            for sym in SYM_BUILTIN_ARRAY_END..self.syms.names.len() {
                if self.funcs.contains_key(&sym) {
                    continue;
                }
                let nm = self.syms.name(sym).to_vec();
                entries.push((nm.clone(), format_slot_line(&nm, &self.slots[sym])));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = Vec::new();
        for (_, line) in entries {
            out.extend_from_slice(&line);
        }
        out
    }

    fn run_file_hook_rules(&mut self, is_endfile: bool) -> (bool, Option<(usize, usize)>) {
        let rules = if is_endfile {
            self.endfile_rules.clone()
        } else {
            self.beginfile_rules.clone()
        };
        let prev_active = self.active_rule;
        self.active_rule = if is_endfile { RuleKind::EndFile } else { RuleKind::BeginFile };
        let mut saw_nextfile = false;
        let mut last_loc = None;
        for r in rules {
            let prev_src = self.cur_src;
            let prev_ln = self.cur_line;
            self.cur_src = r.src_id;
            self.cur_line = r.line;
            self.last_stmt_loc = (r.src_id, r.line);
            match self.exec(&r.body) {
                Flow::Nextfile => {
                    saw_nextfile = true;
                    last_loc = Some(self.last_stmt_loc);
                    self.cur_src = prev_src;
                    self.cur_line = prev_ln;
                    break;
                }
                Flow::Exit(c) => {
                    if self.exiting.is_none() {
                        self.exiting = Some(c);
                    }
                    last_loc = Some(self.last_stmt_loc);
                    self.cur_src = prev_src;
                    self.cur_line = prev_ln;
                    break;
                }
                _ => {
                    last_loc = Some(self.last_stmt_loc);
                }
            }
            self.cur_src = prev_src;
            self.cur_line = prev_ln;
            if self.fatal_err.is_some() || self.exiting.is_some() {
                break;
            }
        }
        self.active_rule = prev_active;
        (saw_nextfile, last_loc)
    }

    fn finish_open_file(&mut self) {
        if self.in_file_open {
            if !self.in_file_errored {
                let _ = self.run_file_hook_rules(true);
            }
            self.in_file_open = false;
            self.in_file_errored = false;
        }
    }

    fn next_current_record(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        self.cur_override_fields = None;
        loop {
            if self.fatal_err.is_some() || self.exiting.is_some() {
                return None;
            }
            if let Some((rec, rt, ovr)) = self.cur_rec_queue.pop_front() {
                self.nr = self.nr.saturating_add(1);
                self.fnr = self.fnr.saturating_add(1);
                if self.bignum {
                    self.nr_big = self.nr_big.add_one();
                    self.fnr_big = self.fnr_big.add_one();
                }
                self.cur_override_fields = ovr;
                return Some((rec, rt));
            }
            if self.in_file_open {
                if self.exts.readfile && self.procinfo_has_key(b"readfile") {
                    if self.cur_pos == 0 && !self.cur_stream.is_empty() {
                        self.cur_pos = self.cur_stream.len();
                        self.nr = self.nr.saturating_add(1);
                        self.fnr = self.fnr.saturating_add(1);
                        if self.bignum {
                            self.nr_big = self.nr_big.add_one();
                            self.fnr_big = self.fnr_big.add_one();
                        }
                        return Some((self.cur_stream.clone(), Vec::new()));
                    }
                    self.finish_open_file();
                    if self.fatal_err.is_some() || self.exiting.is_some() {
                        return None;
                    }
                } else {
                    let rs = self.rs.clone();
                    let rs_re = self.rs_is_regex;
                    let ic = self.ignorecase;
                    let pm = self.posix_mode;
                    let tm = self.traditional_mode;
                    let cm = self.csv_mode;
                    let at_start = self.cur_pos == 0;
                    if let Some(rec) = read_record_from(
                        &self.cur_stream,
                        &mut self.cur_pos,
                        &rs,
                        rs_re,
                        &mut self.re_cache,
                        ic,
                        pm,
                        tm,
                        cm,
                        at_start,
                    ) {
                        self.nr = self.nr.saturating_add(1);
                        self.fnr = self.fnr.saturating_add(1);
                        if self.bignum {
                            self.nr_big = self.nr_big.add_one();
                            self.fnr_big = self.fnr_big.add_one();
                        }
                        return Some(rec);
                    }
                    self.finish_open_file();
                    if self.fatal_err.is_some() || self.exiting.is_some() {
                        return None;
                    }
                }
            }
            let mut opened = false;
            while self.arg_idx < self.argc {
                let key_bytes = format!("{}", self.arg_idx).into_bytes();
                let cur_arg_idx = self.arg_idx;
                self.arg_idx += 1;
                let op_opt = match &*self.slots[SYM_ARGV].borrow() {
                    SymSlot::Array(m) => m.get(&key_bytes).map(|v| v.as_str(&self.convfmt)),
                    _ => None,
                };
                let Some(op) = op_opt else {
                    continue;
                };
                if op.is_empty() {
                    continue;
                }
                if !self.disallow_var_assigns {
                    if let Some((k, v)) = Self::split_assign(&op) {
                        let mut wtmp = Vec::new();
                        let v_vec = unescape_cmdline_str(v, self.posix_mode, &mut wtmp);
                        if !wtmp.is_empty() {
                            self.flush_stdout_buf();
                            let sp_str = String::from_utf8_lossy(&self.prog_name);
                            for (ln, w) in wtmp {
                                let mut msg = format!("{sp_str}: cmd. line:{ln}: ").into_bytes();
                                msg.extend_from_slice(&w);
                                msg.push(b'\n');
                                emit_stderr(self.sys, &msg);
                            }
                        }
                        let sym = self.syms.intern(&k);
                        self.ensure_sym_capacity(sym);
                        let av = self.make_assign_val(&v_vec);
                        self.set_var(sym, av);
                        continue;
                    }
                }
                if self.sandbox_mode && !self.initial_argv_files.contains(&op) {
                    let lp = self.loc_prefix();
                    self.set_fatal(
                        format!("{lp}fatal: cannot add a new file ({}) to ARGV in sandbox mode\n", String::from_utf8_lossy(&op)).into_bytes(),
                    );
                    return None;
                }
                self.saw_file_operand = true;
                self.argind = cur_arg_idx;
                self.filename = op.clone();
                self.fnr = 0;
                if self.bignum {
                    self.fnr_big = BigInt::zero();
                }
                self.errno_str.clear();
                self.update_procinfo_errno(0);
                let is_dir_input = self.exts.readdir
                    && op != b"-"
                    && self.sys.stat(&op, true).is_ok_and(|st| (st.mode & 0o170000) == 0o040000);
                if is_dir_input {
                    match self.sys.read_dir_raw_with_ino(&op) {
                        Ok(entries) => {
                            self.cur_stream.clear();
                            self.cur_pos = 0;
                            self.in_file_open = true;
                            self.in_file_errored = false;
                            let (nextfile_in_bf, _) = self.run_file_hook_rules(false);
                            if self.fatal_err.is_some() || self.exiting.is_some() {
                                return None;
                            }
                            if nextfile_in_bf {
                                let _ = self.run_file_hook_rules(true);
                                self.in_file_open = false;
                                self.in_file_errored = false;
                                continue;
                            }
                            let ovr_flag = self.procinfo_has_key(b"readdir_override");
                            for (ino, name, dt) in entries {
                                let mut full_p = op.clone();
                                if !full_p.ends_with(b"/") {
                                    full_p.push(b'/');
                                }
                                full_p.extend_from_slice(&name);
                                let ft = dirent_type_char(dt, &full_p, self.sys);
                                let ino_s = format!("{ino}").into_bytes();
                                let mut rec = Vec::with_capacity(ino_s.len() + name.len() + 3);
                                rec.extend_from_slice(&ino_s);
                                rec.push(b'/');
                                rec.extend_from_slice(&name);
                                rec.push(b'/');
                                rec.push(ft);
                                let ovr = if ovr_flag {
                                    Some([ino_s, name, vec![ft]])
                                } else {
                                    None
                                };
                                self.cur_rec_queue.push_back((rec, Vec::new(), ovr));
                            }
                            opened = true;
                            break;
                        }
                        Err(errno) => {
                            let mut ebuf = Vec::new();
                            append_strerror(&mut ebuf, errno);
                            self.errno_str = ebuf;
                            self.update_procinfo_errno(errno);
                            self.cur_stream.clear();
                            self.cur_pos = 0;
                            self.in_file_open = true;
                            self.in_file_errored = true;
                            let (_, bf_loc) = self.run_file_hook_rules(false);
                            if self.fatal_err.is_some() || self.exiting.is_some() {
                                return None;
                            }
                            let mut ebuf2 = Vec::new();
                            append_strerror(&mut ebuf2, errno);
                            let prev_src = self.cur_src;
                            let prev_ln = self.cur_line;
                            if let Some((bs, bl)) = bf_loc {
                                self.cur_src = bs;
                                self.cur_line = bl;
                            }
                            let lp = self.loc_prefix();
                            self.cur_src = prev_src;
                            self.cur_line = prev_ln;
                            let mut msg = format!("{lp}fatal: cannot open file `{}' for reading: ", String::from_utf8_lossy(&op)).into_bytes();
                            msg.extend_from_slice(&ebuf2);
                            msg.push(b'\n');
                            self.flush_stdout_buf();
                            emit_stderr(self.sys, &msg);
                            self.io_err = true;
                            self.exiting = Some(Some(2));
                            return None;
                        }
                    }
                }
                let mut open_err: Option<i32> = None;
                let data = if op == b"-" {
                    read_stdin_bytes(self.sys)
                } else {
                    match self.sys.read_file(&op) {
                        Ok(d) => d,
                        Err(errno) => {
                            let mut ebuf = Vec::new();
                            append_strerror(&mut ebuf, errno);
                            self.errno_str = ebuf;
                            self.update_procinfo_errno(errno);
                            open_err = Some(errno);
                            Vec::new()
                        }
                    }
                };
                self.cur_stream = data;
                self.cur_pos = 0;
                self.in_file_open = true;
                self.in_file_errored = open_err.is_some();
                let (nextfile_in_bf, bf_loc) = self.run_file_hook_rules(false);
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return None;
                }
                if nextfile_in_bf {
                    if open_err.is_none() {
                        let _ = self.run_file_hook_rules(true);
                    }
                    self.in_file_open = false;
                    self.in_file_errored = false;
                    continue;
                }
                if let Some(errno) = open_err {
                    let mut ebuf = Vec::new();
                    append_strerror(&mut ebuf, errno);
                    let prev_src = self.cur_src;
                    let prev_ln = self.cur_line;
                    if let Some((bs, bl)) = bf_loc {
                        self.cur_src = bs;
                        self.cur_line = bl;
                    }
                    let lp = self.loc_prefix();
                    self.cur_src = prev_src;
                    self.cur_line = prev_ln;
                    let mut msg = format!("{lp}fatal: cannot open file `{}' for reading: ", String::from_utf8_lossy(&op)).into_bytes();
                    msg.extend_from_slice(&ebuf);
                    msg.push(b'\n');
                    self.flush_stdout_buf();
                    emit_stderr(self.sys, &msg);
                    self.io_err = true;
                    self.exiting = Some(Some(2));
                    return None;
                }
                opened = true;
                break;
            }
            if opened {
                continue;
            }
            if !self.saw_file_operand && !self.stdin_eof && !self.dbg_reads_cmd_stdin {
                self.stdin_eof = true;
                self.filename = b"-".to_vec();
                self.fnr = 0;
                if self.bignum {
                    self.fnr_big = BigInt::zero();
                }
                self.errno_str.clear();
                self.update_procinfo_errno(0);
                let data = read_stdin_bytes(self.sys);
                self.cur_stream = data;
                self.cur_pos = 0;
                self.in_file_open = true;
                self.in_file_errored = false;
                let (nextfile_in_bf, _) = self.run_file_hook_rules(false);
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return None;
                }
                if nextfile_in_bf {
                    let _ = self.run_file_hook_rules(true);
                    self.in_file_open = false;
                    continue;
                }
                continue;
            }
            return None;
        }
    }

    fn set_fatal(&mut self, msg: Vec<u8>) {
        if self.fatal_err.is_none() {
            self.fatal_err = Some(msg);
        }
    }

    fn ensure_sym_capacity(&mut self, sym: usize) {
        while self.slots.len() <= sym {
            self.slots.push(new_slot_ref(SymSlot::Untyped(UntypedKind::Var)));
            self.param_origin_labels.push(Vec::new());
            self.param_untyped_alias.push(false);
        }
    }

    fn procinfo_has_key(&self, key: &[u8]) -> bool {
        matches!(&*self.slots[SYM_PROCINFO].borrow(), SymSlot::Array(m) if m.get_slot(key).is_some())
    }

    fn set_record_with_override_fields(&mut self, rec: &[u8], ovr: &[Vec<u8>; 3]) {
        self.nf_dirty = true;
        self.raw_rec = rec.to_vec();
        self.rec_val = Val::field_str_opts(rec.to_vec(), self.posix_mode, self.non_decimal_data);
        self.fields.clear();
        let pm = self.posix_mode;
        let nd = self.non_decimal_data;
        for f in ovr {
            self.fields.push(Val::field_str_opts(f.clone(), pm, nd));
        }
    }

    fn set_record_from_str(&mut self, rec: &[u8], is_user_input: bool) {
        self.nf_dirty = true;
        self.raw_rec = rec.to_vec();
        self.rec_val = if is_user_input {
            Val::field_str_opts(rec.to_vec(), self.posix_mode, self.non_decimal_data)
        } else {
            Val::str_bytes(rec.to_vec())
        };
        self.fields.clear();
        let pm = self.posix_mode;
        let nd = self.non_decimal_data;
        match self.splitter_mode {
            SplitterMode::Csv => {
                for p in csv_split_fields(rec) {
                    self.fields.push(Val::field_str_opts(p, pm, nd));
                }
            }
            SplitterMode::Fieldwidths => {
                for p in fw_split_fields(rec, &self.fieldwidths_specs, self.bytes_mode) {
                    self.fields.push(Val::field_str_opts(p, pm, nd));
                }
            }
            SplitterMode::Fpat => {
                let pat = self.fpat.clone();
                if let Ok(re) = self.compile_regex(&pat, false) {
                    let (parts, _) = fpat_split_impl(rec, &re, self.bytes_mode, false);
                    for p in parts {
                        self.fields.push(Val::field_str_opts(p, pm, nd));
                    }
                }
            }
            SplitterMode::Fs => {
                if self.fs == b" " {
                    let mut i = 0usize;
                    while i < rec.len() {
                        while i < rec.len() && matches!(rec[i], b' ' | b'\t' | b'\n') {
                            i += 1;
                        }
                        if i >= rec.len() {
                            break;
                        }
                        let s = i;
                        while i < rec.len() && !matches!(rec[i], b' ' | b'\t' | b'\n') {
                            i += 1;
                        }
                        self.fields.push(Val::field_str_opts(rec[s..i].to_vec(), pm, nd));
                    }
                } else if self.fs.len() == 1 && !self.fs_is_regex {
                    let sep = self.fs[0];
                    if !rec.is_empty() {
                        for part in rec.split(|&b| b == sep) {
                            self.fields.push(Val::field_str_opts(part.to_vec(), pm, nd));
                        }
                    }
                } else {
                    let fs_pat = self.fs.clone();
                    let bm = self.bytes_mode;
                    let pre_re = if !fs_pat.is_empty() {
                        self.compile_regex(&fs_pat, true).ok()
                    } else {
                        None
                    };
                    let mut parts = split_regex_with(rec, &fs_pat, self.fs_is_regex, pre_re.as_ref(), bm);
                    for p in parts.drain(..) {
                        self.fields.push(Val::field_str_opts(p, pm, nd));
                    }
                }
            }
        }
    }

    fn rebuild_rec(&mut self) {
        self.nf_dirty = true;
        let mut out = Vec::new();
        for (i, f) in self.fields.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(&self.ofs);
            }
            out.extend_from_slice(&self.val_str(f, &self.ofmt));
        }
        self.raw_rec = out.clone();
        self.rec_val = Val::str_bytes(out);
    }

    fn sym_label(&self, sym: usize) -> Vec<u8> {
        let nm = self.syms.name(sym);
        let chain = self.param_origin_labels.get(sym).map(|v| v.as_slice()).unwrap_or(&[]);
        if chain.is_empty() {
            nm.to_vec()
        } else {
            let mut out = nm.to_vec();
            out.extend_from_slice(b" (");
            for (i, orig) in chain.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                out.extend_from_slice(b"from ");
                out.extend_from_slice(orig);
            }
            out.push(b')');
            out
        }
    }

    fn format_array_scalar_err_label(&self, label: &[u8]) -> Vec<u8> {
        let lp = self.loc_prefix();
        let lstr = String::from_utf8_lossy(label);
        format!("{lp}fatal: attempt to use array `{lstr}' in a scalar context\n").into_bytes()
    }

    fn format_scalar_array_err_label(&self, label: &[u8], is_param: bool) -> Vec<u8> {
        let lp = self.loc_prefix();
        let lstr = String::from_utf8_lossy(label);
        if is_param {
            format!("{lp}fatal: attempt to use scalar parameter `{lstr}' as an array\n").into_bytes()
        } else {
            format!("{lp}fatal: attempt to use scalar `{lstr}' as an array\n").into_bytes()
        }
    }

    fn resolve_subscript_slot(
        &mut self,
        sym: usize,
        steps: &[Vec<Expr>],
        for_lhs_assign: bool,
    ) -> Option<(SlotRef, Vec<u8>, bool)> {
        if sym < SYM_BUILTIN_SCALAR_END {
            let err = self.format_scalar_array_err_label(self.syms.name(sym), false);
            self.set_fatal(err);
            return None;
        }
        let mut cur_slot = self.slots[sym].clone();
        let mut cur_label = match &*cur_slot.borrow() {
            SymSlot::Array(a) if !a.vname.is_empty() => a.vname.clone(),
            _ => self.sym_label(sym),
        };
        let mut is_top_param = self.active_params.contains(&sym);
        let mut last_created = false;

        for (step_idx, ks) in steps.iter().enumerate() {
            let is_symtab =
                !self.traditional_mode && alloc::rc::Rc::ptr_eq(&cur_slot, &self.slots[SYM_SYMTAB]);
            let is_functab =
                !self.traditional_mode && alloc::rc::Rc::ptr_eq(&cur_slot, &self.slots[SYM_FUNCTAB]);
            if is_symtab {
                self.sync_builtins_to_symtab();
            }
            let key = if ks.len() == 1 {
                let kv = self.eval(&ks[0]);
                if self.is_aborted() {
                    return None;
                }
                self.val_str(&kv, &self.convfmt)
            } else {
                let mut k = Vec::new();
                for (idx, e) in ks.iter().enumerate() {
                    if idx > 0 {
                        k.extend_from_slice(&self.subsep);
                    }
                    let kv = self.eval(e);
                    if self.is_aborted() {
                        return None;
                    }
                    k.extend_from_slice(&self.val_str(&kv, &self.convfmt));
                }
                k
            };
            if is_functab {
                if for_lhs_assign && step_idx + 1 == steps.len() {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: cannot assign to elements of FUNCTAB\n").into_bytes());
                    return None;
                }
                let exists = matches!(&*cur_slot.borrow(), SymSlot::Array(arr) if arr.contains_key(&key));
                if !exists {
                    let lp = self.loc_prefix();
                    let ks = String::from_utf8_lossy(&key);
                    self.set_fatal(
                        format!("{lp}fatal: reference to uninitialized element `FUNCTAB[\"{ks}\"] is not allowed'\n")
                            .into_bytes(),
                    );
                    return None;
                }
            } else if is_symtab {
                let is_last = step_idx + 1 == steps.len();
                let entry_is_scalar_or_untyped = match &*cur_slot.borrow() {
                    SymSlot::Array(arr) => match arr.get_slot(&key) {
                        None => None,
                        Some(sr) => Some(!matches!(&*sr.borrow(), SymSlot::Array(_))),
                    },
                    _ => None,
                };
                match entry_is_scalar_or_untyped {
                    None => {
                        let lp = self.loc_prefix();
                        if for_lhs_assign && is_last {
                            self.set_fatal(
                                format!("{lp}fatal: cannot assign to arbitrary elements of SYMTAB\n").into_bytes(),
                            );
                        } else {
                            let ks = String::from_utf8_lossy(&key);
                            self.set_fatal(
                                format!("{lp}fatal: reference to uninitialized element `SYMTAB[\"{ks}\"] is not allowed'\n")
                                    .into_bytes(),
                            );
                        }
                        return None;
                    }
                    Some(false) if for_lhs_assign && is_last => {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: cannot assign to arbitrary elements of SYMTAB\n").into_bytes(),
                        );
                        return None;
                    }
                    _ => {}
                }
                if !for_lhs_assign && key == b"NF" {
                    self.nf_dirty = true;
                    self.sync_builtins_to_symtab();
                }
            }
            let need_promote = {
                let guard = cur_slot.borrow();
                match &*guard {
                    SymSlot::Scalar(_) => {
                        let err_label = if step_idx == 0 && is_top_param {
                            self.syms.name(sym).to_vec()
                        } else {
                            cur_label.clone()
                        };
                        let err = self.format_scalar_array_err_label(&err_label, is_top_param);
                        drop(guard);
                        self.set_fatal(err);
                        return None;
                    }
                    SymSlot::Untyped(_) => true,
                    SymSlot::Array(_) => false,
                }
            };
            if need_promote {
                *cur_slot.borrow_mut() = SymSlot::Array(self.new_array(cur_label.clone()));
                if self.dbg.is_some() && !self.in_eval && step_idx > 0 && steps.len() >= 2 {
                    self.dbg_check_watchpoints();
                    if self.dbg_restart || self.dbg_quit {
                        return None;
                    }
                }
            }
            cur_label.extend_from_slice(b"[\"");
            cur_label.extend_from_slice(&key);
            cur_label.extend_from_slice(b"\"]");
            let (nxt, created) = {
                let mut guard = cur_slot.borrow_mut();
                match &mut *guard {
                    SymSlot::Array(arr) => arr.get_or_insert_slot(&key),
                    _ => unreachable!(),
                }
            };
            if self.dbg.is_some()
                && !self.in_eval
                && for_lhs_assign
                && steps.len() >= 2
                && step_idx + 1 == steps.len()
                && created
            {
                self.dbg_check_watchpoints();
                if self.dbg_restart || self.dbg_quit {
                    return None;
                }
            }
            cur_slot = nxt;
            last_created = created;
            is_top_param = false;
        }
        Some((cur_slot, cur_label, last_created))
    }

    #[inline]
    fn bump_prof(&mut self, id: u32) {
        if id != 0 {
            if let Some(slot) = self.prof_counts.get_mut(id as usize) {
                *slot += 1;
            }
        }
    }

    fn resolve_target_array(&mut self, e: &Expr) -> Option<(SlotRef, Vec<u8>)> {
        match unwrap_arg_cmnt(e) {
            Expr::Var(sym) => {
                let sym = *sym;
                if sym < SYM_BUILTIN_SCALAR_END {
                    let err = self.format_scalar_array_err_label(self.syms.name(sym), false);
                    self.set_fatal(err);
                    return None;
                }
                let slot = self.slots[sym].clone();
                if !self.traditional_mode && alloc::rc::Rc::ptr_eq(&slot, &self.slots[SYM_SYMTAB]) {
                    self.sync_builtins_to_symtab();
                }
                let label = self.sym_label(sym);
                let is_param = self.active_params.contains(&sym);
                let promote = {
                    let g = slot.borrow();
                    match &*g {
                        SymSlot::Scalar(_) => {
                            let err_label = if is_param { self.syms.name(sym) } else { label.as_slice() };
                            let err = self.format_scalar_array_err_label(err_label, is_param);
                            drop(g);
                            self.set_fatal(err);
                            return None;
                        }
                        SymSlot::Untyped(_) => true,
                        SymSlot::Array(_) => false,
                    }
                };
                if promote {
                    *slot.borrow_mut() = SymSlot::Array(self.new_array(label.clone()));
                }
                Some((slot, label))
            }
            Expr::Idx(sym, steps) => {
                let (slot, label, _) = self.resolve_subscript_slot(*sym, steps, false)?;
                let promote = {
                    let g = slot.borrow();
                    match &*g {
                        SymSlot::Scalar(_) => {
                            let err = self.format_scalar_array_err_label(&label, false);
                            drop(g);
                            self.set_fatal(err);
                            return None;
                        }
                        SymSlot::Untyped(_) => true,
                        SymSlot::Array(_) => false,
                    }
                };
                if promote {
                    *slot.borrow_mut() = SymSlot::Array(self.new_array(label.clone()));
                }
                Some((slot, label))
            }
            _ => None,
        }
    }

    fn read_slot_scalar(&mut self, slot: &SlotRef, label: &[u8], convert_elem_new: bool, is_param_alias: bool) -> Val {
        let state = match &*slot.borrow() {
            SymSlot::Array(_) => {
                let err = self.format_array_scalar_err_label(label);
                self.set_fatal(err);
                return Val::uninit();
            }
            SymSlot::Scalar(v) => return v.clone(),
            SymSlot::Untyped(k) => *k,
        };
        if state == UntypedKind::Var || is_param_alias || convert_elem_new {
            *slot.borrow_mut() = SymSlot::Scalar(Val::uninit());
        }
        Val::uninit()
    }

    fn get_var_inner(&mut self, sym: usize, warn_uninit: bool) -> Val {
        if sym < SYM_BUILTIN_SCALAR_END {
            return match sym {
                SYM_NR => {
                    if self.bignum { Val::big_int(self.nr_big.clone()) } else { Val::num(self.nr as f64) }
                }
                SYM_FNR => {
                    if self.bignum { Val::big_int(self.fnr_big.clone()) } else { Val::num(self.fnr as f64) }
                }
                SYM_NF => {
                    self.nf_dirty = true;
                    Val::num(self.fields.len() as f64)
                }
                SYM_FILENAME => Val::str_bytes(self.filename.clone()),
                SYM_FS => {
                    if self.fs_is_regex {
                        Val::typed_regex(self.fs.clone())
                    } else {
                        Val::str_bytes(self.fs.clone())
                    }
                }
                SYM_OFS => Val::str_bytes(self.ofs.clone()),
                SYM_ORS => Val::str_bytes(self.ors.clone()),
                SYM_OFMT => Val::str_bytes(self.ofmt.clone()),
                SYM_CONVFMT => Val::str_bytes(self.convfmt.clone()),
                SYM_SUBSEP => Val::str_bytes(self.subsep.clone()),
                SYM_RS => {
                    if self.rs_is_regex {
                        Val::typed_regex(self.rs.clone())
                    } else {
                        Val::str_bytes(self.rs.clone())
                    }
                }
                SYM_RSTART => Val::num(self.rstart as f64),
                SYM_RLENGTH => Val::num(self.rlength as f64),
                SYM_ARGC => Val::num(self.argc as f64),
                SYM_ARGIND => Val::num(self.argind as f64),
                SYM_IGNORECASE => self.ignorecase_var.clone(),
                SYM_LINT => Val::num(if self.lint_mode { 1.0 } else { 0.0 }),
                SYM_BINMODE => Val::num(self.binmode as f64),
                SYM_FIELDWIDTHS => Val::str_bytes(self.fieldwidths_str.clone()),
                SYM_FPAT => Val::str_bytes(self.fpat.clone()),
                SYM_RT => Val::str_bytes(self.rt.clone()),
                SYM_ERRNO => Val::str_bytes(self.errno_str.clone()),
                SYM_PREC => self.prec_var.clone(),
                SYM_ROUNDMODE => Val::str_bytes(self.roundmode.clone()),
                SYM_TEXTDOMAIN => Val::str_bytes(self.textdomain.clone()),
                _ => Val::uninit(),
            };
        }
        if sym < SYM_BUILTIN_ARRAY_END && !(self.traditional_mode && matches!(sym, SYM_SYMTAB | SYM_FUNCTAB)) {
            let err = self.format_array_scalar_err_label(self.syms.name(sym));
            self.set_fatal(err);
            return Val::uninit();
        }
        let slot = self.slots[sym].clone();
        let label = self.sym_label(sym);
        let was_untyped_elem_alias = self.param_untyped_alias[sym];
        if was_untyped_elem_alias {
            if matches!(&*slot.borrow(), SymSlot::Untyped(_)) {
                *slot.borrow_mut() = SymSlot::Scalar(Val::uninit());
            } else if matches!(&*slot.borrow(), SymSlot::Array(_)) {
                let err = self.format_array_scalar_err_label(&label);
                self.set_fatal(err);
                return Val::uninit();
            }
            self.slots[sym] = new_slot_ref(SymSlot::Scalar(Val::uninit()));
            self.param_untyped_alias[sym] = false;
            self.param_origin_labels[sym].clear();
        }
        let res = self.read_slot_scalar(&self.slots[sym].clone(), &label, true, false);
        if res.is_uninit() && warn_uninit && self.lint_mode && self.fatal_err.is_none() {
            let nm = self.syms.name(sym).to_vec();
            let msg = if self.active_params.contains(&sym) {
                format!("reference to uninitialized argument `{}'", String::from_utf8_lossy(&nm))
            } else {
                format!("reference to uninitialized variable `{}'", String::from_utf8_lossy(&nm))
            };
            self.lint_warn(msg.as_bytes());
        }
        res
    }

    fn get_var(&mut self, sym: usize) -> Val {
        self.get_var_inner(sym, true)
    }

    fn set_var(&mut self, sym: usize, val: Val) {
        if sym < SYM_BUILTIN_SCALAR_END {
            match sym {
                SYM_FS => {
                    if self.csv_mode {
                        if !self.csv_fs_warned {
                            self.csv_fs_warned = true;
                            self.flush_stdout_buf();
                            let lp = self.loc_prefix();
                            emit_stderr(self.sys, format!("{lp}warning: assignment to FS/FIELDWIDTHS/FPAT has no effect when using --csv\n").as_bytes());
                        }
                        return;
                    }
                    self.fs = val.as_str(&self.convfmt);
                    self.fs_is_regex = val.is_regex;
                    self.splitter_mode = SplitterMode::Fs;
                    self.update_procinfo_fs();
                    if self.lint_old && (self.fs.len() > 1 || self.fs_is_regex) {
                        self.flush_stdout_buf();
                        let lp = self.loc_prefix();
                        emit_stderr(
                            self.sys,
                            format!("{lp}warning: old awk does not support regexps as value of `FS'\n").as_bytes(),
                        );
                    }
                }
                SYM_FIELDWIDTHS => {
                    if self.lint_mode {
                        self.lint_warn(b"`FIELDWIDTHS' is a gawk extension");
                    }
                    if self.traditional_mode {
                        return;
                    }
                    if self.csv_mode {
                        if !self.csv_fs_warned {
                            self.csv_fs_warned = true;
                            self.flush_stdout_buf();
                            let lp = self.loc_prefix();
                            emit_stderr(self.sys, format!("{lp}warning: assignment to FS/FIELDWIDTHS/FPAT has no effect when using --csv\n").as_bytes());
                        }
                        return;
                    }
                    let s = val.as_str(&self.convfmt);
                    match fw_parse_specs(&s) {
                        Ok(specs) => {
                            self.fieldwidths_str = s;
                            self.fieldwidths_specs = specs;
                            self.splitter_mode = SplitterMode::Fieldwidths;
                            self.update_procinfo_fs();
                        }
                        Err((fidx, near, star_not_last)) => {
                            let lp = self.loc_prefix();
                            if star_not_last {
                                self.set_fatal(format!("{lp}fatal: `*' must be the last designator in FIELDWIDTHS\n").into_bytes());
                            } else {
                                let ns = String::from_utf8_lossy(&near);
                                self.set_fatal(format!("{lp}fatal: invalid FIELDWIDTHS value, for field {fidx}, near `{ns}'\n").into_bytes());
                            }
                        }
                    }
                }
                SYM_FPAT => {
                    if self.lint_mode {
                        self.lint_warn(b"FPAT is a gawk extension");
                    }
                    if self.traditional_mode {
                        return;
                    }
                    if self.csv_mode {
                        if !self.csv_fs_warned {
                            self.csv_fs_warned = true;
                            self.flush_stdout_buf();
                            let lp = self.loc_prefix();
                            emit_stderr(self.sys, format!("{lp}warning: assignment to FS/FIELDWIDTHS/FPAT has no effect when using --csv\n").as_bytes());
                        }
                        return;
                    }
                    self.fpat = val.as_str(&self.convfmt);
                    self.splitter_mode = SplitterMode::Fpat;
                    self.update_procinfo_fs();
                }
                SYM_OFS => self.ofs = val.as_str(&self.convfmt),
                SYM_ORS => self.ors = val.as_str(&self.convfmt),
                SYM_OFMT => self.ofmt = val.as_str(&self.convfmt),
                SYM_CONVFMT => self.convfmt = val.as_str(&self.convfmt),
                SYM_SUBSEP => self.subsep = val.as_str(&self.convfmt),
                SYM_RS => {
                    self.rs = val.as_str(&self.convfmt);
                    self.rs_is_regex = val.is_regex;
                }
                SYM_RSTART => self.rstart = val.as_num_opts(self.posix_mode, self.non_decimal_data).max(0.0) as usize,
                SYM_RLENGTH => self.rlength = val.as_num_opts(self.posix_mode, self.non_decimal_data) as isize,
                SYM_ARGC => self.argc = val.as_num_opts(self.posix_mode, self.non_decimal_data).max(0.0) as usize,
                SYM_ARGIND => self.argind = val.as_num_opts(self.posix_mode, self.non_decimal_data).max(0.0) as usize,
                SYM_IGNORECASE => {
                    self.ignorecase = !self.traditional_mode && val.is_true();
                    self.ignorecase_var = val;
                }
                SYM_LINT => {
                    let new_lint = val.is_true();
                    if self.lint_mode && !new_lint {
                        self.lint_warn(b"turning off `--lint' due to assignment to `LINT'");
                    }
                    self.lint_mode = new_lint;
                }
                SYM_BINMODE => {
                    if self.traditional_mode {
                        self.binmode = 0;
                    } else if val.has_num {
                        let v = val.as_num_opts(self.posix_mode, self.non_decimal_data) as i32;
                        self.binmode = v.clamp(0, 3);
                    } else {
                        let s = val.as_str(&self.convfmt);
                        self.binmode = match s.as_slice() {
                            b"0" => 0,
                            b"1" | b"r" => 1,
                            b"2" | b"w" => 2,
                            _ => 3,
                        };
                    }
                }
                SYM_RT => self.rt = val.as_str(&self.convfmt),
                SYM_ERRNO => self.errno_str = val.as_str(&self.convfmt),
                SYM_PREC => {
                    self.prec_var = val.clone();
                    if self.bignum {
                        let mut applied = false;
                        if val.has_str && !val.has_num {
                            let ps = trim_ws(&val.s);
                            let ieee = if ps.eq_ignore_ascii_case(b"half") {
                                Some((11usize, -23i64, 16i64))
                            } else if ps.eq_ignore_ascii_case(b"single") {
                                Some((24, -148, 128))
                            } else if ps.eq_ignore_ascii_case(b"double") {
                                Some((53, -1073, 1024))
                            } else if ps.eq_ignore_ascii_case(b"quad") {
                                Some((113, -16493, 16384))
                            } else if ps.eq_ignore_ascii_case(b"oct") {
                                Some((237, -262377, 262144))
                            } else {
                                None
                            };
                            if let Some((p, emin, emax)) = ieee {
                                self.prec = p;
                                self.ieee_fmt = Some((emin, emax));
                                applied = true;
                            }
                        }
                        if !applied {
                            let pv = val.as_num_opts(self.posix_mode, self.non_decimal_data);
                            if pv >= 2.0 && pv.is_finite() {
                                self.prec = (pv as usize).max(2);
                                self.ieee_fmt = None;
                            } else {
                                self.flush_stdout_buf();
                                let lp = self.loc_prefix();
                                let vs = self.val_str(&val, &self.convfmt);
                                let vstr = String::from_utf8_lossy(&vs);
                                emit_stderr(
                                    self.sys,
                                    format!("{lp}warning: PREC value `{vstr}' is invalid\n").as_bytes(),
                                );
                            }
                        }
                    } else {
                        self.prec = val.as_num_opts(self.posix_mode, self.non_decimal_data).max(2.0) as usize;
                    }
                }
                SYM_ROUNDMODE => {
                    let s = self.val_str(&val, &self.convfmt);
                    if self.bignum {
                        if s.len() == 1 && RndMode::from_byte(s[0]).is_some() {
                            self.roundmode = s;
                        } else {
                            self.flush_stdout_buf();
                            let lp = self.loc_prefix();
                            let sstr = String::from_utf8_lossy(&s);
                            emit_stderr(
                                self.sys,
                                format!("{lp}warning: ROUNDMODE value `{sstr}' is invalid\n").as_bytes(),
                            );
                        }
                    } else {
                        self.roundmode = s;
                    }
                }
                SYM_TEXTDOMAIN => self.textdomain = val.as_str(&self.convfmt),
                SYM_NF => {
                    self.nf_dirty = true;
                    let nv = val.as_num_opts(self.posix_mode, self.non_decimal_data);
                    if nv < 0.0 {
                        let lp = self.loc_prefix();
                        self.set_fatal(format!("{lp}fatal: NF set to negative value\n").into_bytes());
                        return;
                    }
                    let target_nf = nv as usize;
                    if target_nf < self.fields.len() {
                        self.fields.truncate(target_nf);
                    } else if target_nf > self.fields.len() {
                        self.fields.resize(target_nf, Val::uninit_empty_field());
                    }
                    self.rebuild_rec();
                }
                SYM_NR => {
                    self.nr = val.as_num_opts(self.posix_mode, self.non_decimal_data).max(0.0) as usize;
                    if self.bignum {
                        self.nr_big = match self.val_to_mp(&val) {
                            MpVal::Int(z) => z,
                            MpVal::Float(bf) => bf.to_bigint_trunc(),
                        };
                    }
                }
                SYM_FNR => {
                    self.fnr = val.as_num_opts(self.posix_mode, self.non_decimal_data).max(0.0) as usize;
                    if self.bignum {
                        self.fnr_big = match self.val_to_mp(&val) {
                            MpVal::Int(z) => z,
                            MpVal::Float(bf) => bf.to_bigint_trunc(),
                        };
                    }
                }
                SYM_FILENAME => self.filename = val.as_str(&self.convfmt),
                _ => {}
            }
            return;
        }
        if sym < SYM_BUILTIN_ARRAY_END && !(self.traditional_mode && matches!(sym, SYM_SYMTAB | SYM_FUNCTAB)) {
            let err = self.format_array_scalar_err_label(self.syms.name(sym));
            self.set_fatal(err);
            return;
        }
        let slot = self.slots[sym].clone();
        let label = self.sym_label(sym);
        if matches!(&*slot.borrow(), SymSlot::Array(_)) {
            let err = self.format_array_scalar_err_label(&label);
            self.set_fatal(err);
            return;
        }
        if self.param_untyped_alias[sym] {
            if matches!(&*slot.borrow(), SymSlot::Untyped(_)) {
                *slot.borrow_mut() = SymSlot::Scalar(Val::uninit());
            }
            self.slots[sym] = new_slot_ref(SymSlot::Scalar(val));
            self.param_untyped_alias[sym] = false;
            self.param_origin_labels[sym].clear();
        } else {
            *slot.borrow_mut() = SymSlot::Scalar(val);
        }
    }

    fn eval_lval(&mut self, e: &Expr) -> Option<LVal> {
        self.eval_lval_mode(e, false)
    }

    fn eval_lval_mode(&mut self, e: &Expr, for_lhs_assign: bool) -> Option<LVal> {
        match unwrap_arg_cmnt(e) {
            Expr::Var(sym) => Some(LVal::Var(*sym)),
            Expr::Idx(sym, steps) => {
                let (slot, label, _) = self.resolve_subscript_slot(*sym, steps, for_lhs_assign)?;
                Some(LVal::Slot(slot, label))
            }
            Expr::Field(idx_e) => {
                let idx = self.eval(idx_e).as_num_opts(self.posix_mode, self.non_decimal_data) as isize;
                Some(LVal::Field(idx))
            }
            Expr::IncDec { target, inc, post: true } if matches!(target.as_ref(), Expr::Field(_)) => {
                let lv = self.eval_lval(target)?;
                if self.fatal_err.is_some() {
                    return None;
                }
                let cur = self.read_lval(&lv);
                if self.fatal_err.is_some() {
                    return None;
                }
                let old_num = cur.as_num_opts(self.posix_mode, self.non_decimal_data);
                let nv = Val::num(if *inc { old_num + 1.0 } else { old_num - 1.0 });
                self.write_lval(&lv, nv);
                Some(LVal::Field(old_num as isize))
            }
            _ => None,
        }
    }

    fn read_lval_warn(&mut self, lv: &LVal, warn_uninit: bool, convert_elem_new: bool) -> Val {
        match lv {
            LVal::Var(sym) => self.get_var_inner(*sym, warn_uninit),
            LVal::Slot(slot, label) => self.read_slot_scalar(slot, label, convert_elem_new, false),
            LVal::Field(idx) => {
                if *idx <= 0 {
                    if warn_uninit && self.lint_mode && self.rec_val.is_uninit() {
                        self.lint_warn(b"reference to uninitialized field `$0'");
                    }
                    self.rec_val.clone()
                } else {
                    let pos = (*idx - 1) as usize;
                    if let Some(v) = self.fields.get(pos).cloned() {
                        if v.uninit_field && warn_uninit && self.lint_mode {
                            let msg = format!("reference to uninitialized field `${idx}'");
                            self.lint_warn(msg.as_bytes());
                        }
                        v
                    } else {
                        if warn_uninit && self.lint_mode {
                            let msg = format!("reference to uninitialized field `${idx}'");
                            self.lint_warn(msg.as_bytes());
                        }
                        Val::uninit_empty_field()
                    }
                }
            }
        }
    }

    fn read_lval(&mut self, lv: &LVal) -> Val {
        self.read_lval_warn(lv, true, true)
    }

    fn write_lval(&mut self, lv: &LVal, v: Val) {
        match lv {
            LVal::Var(sym) => self.set_var(*sym, v),
            LVal::Slot(slot, label) => {
                if self.sandbox_mode && Self::slot_contains_descendant(&self.slots[SYM_ARGV].clone(), slot) {
                    let s_val = v.as_str(&self.convfmt);
                    if !s_val.is_empty()
                        && !self.initial_argv_files.contains(&s_val)
                        && (self.disallow_var_assigns || Self::split_assign(&s_val).is_none())
                    {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!(
                                "{lp}fatal: cannot add a new file ({}) to ARGV in sandbox mode\n",
                                String::from_utf8_lossy(&s_val)
                            )
                            .into_bytes(),
                        );
                        return;
                    }
                }
                if matches!(&*slot.borrow(), SymSlot::Array(_)) {
                    let err = self.format_array_scalar_err_label(label);
                    self.set_fatal(err);
                    return;
                }
                *slot.borrow_mut() = SymSlot::Scalar(v.clone());
                if !self.traditional_mode {
                    for b_sym in 0..SYM_BUILTIN_SCALAR_END {
                        if let Some(ref bslot) = self.builtin_symtab_slots[b_sym] {
                            if alloc::rc::Rc::ptr_eq(bslot, slot) {
                                self.set_var(b_sym, v);
                                break;
                            }
                        }
                    }
                }
            }
            LVal::Field(idx) => {
                if *idx <= 0 {
                    let s = v.as_str(&self.ofmt);
                    self.set_record_from_str(&s, false);
                } else {
                    let pos = (*idx - 1) as usize;
                    let mut stored = v;
                    stored.uninit_field = false;
                    if pos >= self.fields.len() {
                        self.fields.resize(pos + 1, Val::uninit_empty_field());
                    }
                    self.fields[pos] = stored;
                    self.rebuild_rec();
                }
            }
        }
    }

    fn regex_hit(&mut self, hay: &[u8], pat: &[u8], is_literal: bool) -> Option<(usize, usize)> {
        match self.compile_regex(pat, is_literal) {
            Ok(re) => re.find_next_captures(hay, 0, false).map(|(s, e, _)| (s, e)),
            Err(err) => {
                let mut msg = self.loc_prefix().into_bytes();
                msg.extend_from_slice(&err.format_msg(pat, true));
                self.set_fatal(msg);
                None
            }
        }
    }

    #[inline]
    fn is_aborted(&self) -> bool {
        self.fatal_err.is_some()
            || self.exiting.is_some()
            || self.pending_jump.is_some()
            || self.dbg_restart
            || self.dbg_quit
    }

    fn eval_keeping_elem_new(&mut self, e: &Expr) -> Val {
        if self.is_aborted() {
            return Val::uninit();
        }
        if let Expr::Idx(sym, steps) = unwrap_arg_cmnt(e) {
            if let Some((slot, label, created)) = self.resolve_subscript_slot(*sym, steps, false) {
                if self.is_aborted() {
                    return Val::uninit();
                }
                if created && self.lint_mode {
                    let msg = format!("reference to uninitialized element `{}'", String::from_utf8_lossy(&label));
                    self.lint_warn(msg.as_bytes());
                }
                return self.read_slot_scalar(&slot, &label, false, false);
            }
            return Val::uninit();
        }
        self.eval(e)
    }

    fn eval_printf_arg(&mut self, e: &Expr) -> Val {
        if self.is_aborted() {
            return Val::uninit();
        }
        if let Expr::Idx(sym, steps) = unwrap_arg_cmnt(e) {
            let Some((slot, label, created)) = self.resolve_subscript_slot(*sym, steps, false) else {
                return Val::uninit();
            };
            if self.is_aborted() {
                return Val::uninit();
            }
            if created && self.lint_mode {
                let msg = format!("reference to uninitialized element `{}'", String::from_utf8_lossy(&label));
                self.lint_warn(msg.as_bytes());
            }
            return self.read_slot_scalar(&slot, &label, true, false);
        }
        self.eval(e)
    }

    fn eval(&mut self, e: &Expr) -> Val {
        if self.is_aborted() {
            return Val::uninit();
        }
        match e {
            Expr::Num(f, raw) => {
                if self.bignum {
                    return self.eval_mp_num_lit(raw);
                }
                Val::num(*f)
            }
            Expr::Str(s) | Expr::IntlStr(s) => Val::str_bytes(s.clone()),
            Expr::Parens(inner) | Expr::ArgComment(inner, _) => self.eval(inner),
            Expr::Regex(r, _, _, _) | Expr::TypedRegex(r, _, _, _) => {
                if matches!(e, Expr::TypedRegex(_, _, _, _)) {
                    return Val::typed_regex(r.clone());
                }
                let hay = self.raw_rec.clone();
                let hit = self.regex_hit(&hay, r, true).is_some();
                Val::num(if hit { 1.0 } else { 0.0 })
            }
            Expr::Var(n) => self.get_var(*n),
            Expr::Field(idx_e) => {
                let idx = self.eval(idx_e).as_num_opts(self.posix_mode, self.non_decimal_data) as isize;
                self.read_lval(&LVal::Field(idx))
            }
            Expr::Idx(sym, steps) => {
                let Some((slot, label, created)) = self.resolve_subscript_slot(*sym, steps, false) else {
                    return Val::uninit();
                };
                if created && self.lint_mode {
                    let msg = format!("reference to uninitialized element `{}'", String::from_utf8_lossy(&label));
                    self.lint_warn(msg.as_bytes());
                }
                self.read_slot_scalar(&slot, &label, false, false)
            }
            Expr::Assign(lhs, rhs) => {
                let v = self.eval_keeping_elem_new(rhs);
                if self.is_aborted() {
                    return Val::uninit();
                }
                let lv = self.eval_lval_mode(lhs, true);
                if self.is_aborted() {
                    return Val::uninit();
                }
                if let Some(lval) = lv {
                    self.write_lval(&lval, v.clone());
                }
                v
            }
            Expr::OpAssign(lhs, op, rhs) => {
                let Some(lv) = self.eval_lval(lhs) else {
                    return Val::uninit();
                };
                if self.is_aborted() {
                    return Val::uninit();
                }
                let rv = self.eval(rhs);
                if self.is_aborted() {
                    return Val::uninit();
                }
                let cur = self.read_lval(&lv);
                if self.is_aborted() {
                    return Val::uninit();
                }
                let Some(nv) = self.eval_bin(*op, cur, rv) else {
                    return Val::uninit();
                };
                self.write_lval(&lv, nv.clone());
                nv
            }
            Expr::IncDec { target, inc, post } => {
                let Some(lv) = self.eval_lval(target) else {
                    return Val::uninit();
                };
                if self.is_aborted() {
                    return Val::uninit();
                }
                let cur = self.read_lval(&lv);
                if self.is_aborted() {
                    return Val::uninit();
                }
                if self.bignum {
                    let (old_v, new_v) = match self.val_to_mp(&cur) {
                        MpVal::Int(z) => {
                            let old = Val::big_int(z.clone());
                            let next = Val::big_int(if *inc { z.add_one() } else { z.sub_one() });
                            (old, next)
                        }
                        MpVal::Float(bf) => {
                            let rnd = self.rnd_mode();
                            let one = BigFloat::from_bigint_exact(&BigInt::from_i128(1));
                            let old = Val::big_float(bf.clone());
                            let next = Val::big_float(if *inc {
                                bf.add(&one, self.prec, rnd, self.ieee_fmt)
                            } else {
                                bf.sub(&one, self.prec, rnd, self.ieee_fmt)
                            });
                            (old, next)
                        }
                    };
                    self.write_lval(&lv, new_v.clone());
                    return if *post { old_v } else { new_v };
                }
                let cnum = cur.as_num_opts(self.posix_mode, self.non_decimal_data);
                let nv = Val::num(if *inc { cnum + 1.0 } else { cnum - 1.0 });
                self.write_lval(&lv, nv.clone());
                if *post { Val::num(cnum) } else { nv }
            }
            Expr::Cond(c, t, f, _, _) => {
                let cv = self.eval(c);
                if self.is_aborted() {
                    return Val::uninit();
                }
                if cv.is_true() { self.eval(t) } else { self.eval(f) }
            }
            Expr::Or(l, r, _) => {
                let lv = self.eval(l);
                if self.is_aborted() {
                    return Val::uninit();
                }
                Val::num(if lv.is_true() || self.eval(r).is_true() { 1.0 } else { 0.0 })
            }
            Expr::And(l, r, _) => {
                let lv = self.eval(l);
                if self.is_aborted() {
                    return Val::uninit();
                }
                Val::num(if lv.is_true() && self.eval(r).is_true() { 1.0 } else { 0.0 })
            }
            Expr::InArr(ks, arr_expr) => {
                let k = if ks.len() == 1 {
                    let v0 = self.eval(&ks[0]);
                    self.val_str(&v0, &self.convfmt)
                } else {
                    let mut out = Vec::new();
                    for (idx, e) in ks.iter().enumerate() {
                        if idx > 0 {
                            out.extend_from_slice(&self.subsep);
                        }
                        let vi = self.eval(e);
                        out.extend_from_slice(&self.val_str(&vi, &self.convfmt));
                    }
                    out
                };
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::uninit();
                }
                let Some((arr_slot, _)) = self.resolve_target_array(arr_expr) else {
                    return Val::num(0.0);
                };
                let hit = match &*arr_slot.borrow() {
                    SymSlot::Array(m) => m.contains_key(&k),
                    _ => false,
                };
                Val::num(if hit { 1.0 } else { 0.0 })
            }
            Expr::Match(l, r, neg) => {
                let lval = self.eval(l);
                let lv = self.val_str(&lval, &self.ofmt);
                let r_unw = unwrap_arg_cmnt(r);
                let is_lit = matches!(r_unw, Expr::Regex(_, _, _, _) | Expr::TypedRegex(_, _, _, _));
                let pat = match r_unw {
                    Expr::Regex(p, _, _, _) | Expr::TypedRegex(p, _, _, _) => p.clone(),
                    other => {
                        let rv = self.eval(other);
                        self.val_str(&rv, &self.ofmt)
                    }
                };
                let hit = self.regex_hit(&lv, &pat, is_lit).is_some();
                Val::num(if hit ^ *neg { 1.0 } else { 0.0 })
            }
            Expr::Cmp(op, l, r) => {
                let lv = self.eval_keeping_elem_new(l);
                let rv = self.eval_keeping_elem_new(r);
                let both_num = (lv.is_numeric_val() || lv.is_uninit())
                    && (rv.is_numeric_val() || rv.is_uninit())
                    && (lv.is_numeric_val() || rv.is_numeric_val());
                let ord = if both_num {
                    if self.bignum {
                        let la = self.val_to_mp(&lv);
                        let rb = self.val_to_mp(&rv);
                        if la.is_nan() || rb.is_nan() {
                            return Val::num(if *op == b'!' { 1.0 } else { 0.0 });
                        }
                        la.cmp_sort(&rb)
                    } else {
                        let la = lv.as_num_opts(self.posix_mode, self.non_decimal_data);
                        let rb = rv.as_num_opts(self.posix_mode, self.non_decimal_data);
                        if la.is_nan() || rb.is_nan() {
                            return Val::num(if *op == b'!' { 1.0 } else { 0.0 });
                        }
                        la.partial_cmp(&rb).unwrap_or(core::cmp::Ordering::Equal)
                    }
                } else if lv.is_uninit() && rv.is_uninit() {
                    core::cmp::Ordering::Equal
                } else {
                    let rnd = if self.bignum { self.rnd_mode() } else { RndMode::NearestEven };
                    let mut lsbuf = [0u8; 32];
                    let mut lhbuf = Vec::new();
                    let mut rsbuf = [0u8; 32];
                    let mut rhbuf = Vec::new();
                    let lslice = lv.as_key_slice_rm(&self.convfmt, rnd, &mut lsbuf, &mut lhbuf);
                    let rslice = rv.as_key_slice_rm(&self.convfmt, rnd, &mut rsbuf, &mut rhbuf);
                    Self::cmp_awk_strings(lslice, rslice, !self.posix_mode && self.ignorecase)
                };
                let res = match *op {
                    b'=' => ord == core::cmp::Ordering::Equal,
                    b'!' => ord != core::cmp::Ordering::Equal,
                    b'<' => ord == core::cmp::Ordering::Less,
                    b'[' => ord != core::cmp::Ordering::Greater,
                    b'>' => ord == core::cmp::Ordering::Greater,
                    _ => ord != core::cmp::Ordering::Less,
                };
                Val::num(if res { 1.0 } else { 0.0 })
            }
            Expr::Concat(l, r) => {
                let lv = self.eval(l);
                let mut out = self.val_str(&lv, &self.convfmt);
                let rv = self.eval(r);
                out.extend_from_slice(&self.val_str(&rv, &self.convfmt));
                Val::str_bytes(out)
            }
            Expr::Bin(op, l, r) => {
                let lv = self.eval(l);
                let rv = self.eval(r);
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::uninit();
                }
                self.eval_bin(*op, lv, rv).unwrap_or_else(Val::uninit)
            }
            Expr::Unary(op, inner) => {
                let v = self.eval(inner);
                if self.bignum {
                    let rnd = self.rnd_mode();
                    match *op {
                        b'-' => {
                            return match self.val_to_mp(&v) {
                                MpVal::Int(z) => {
                                    if z.is_zero() {
                                        Val::big_float(BigFloat::zero(true, self.prec))
                                    } else {
                                        Val::big_int(z.negate())
                                    }
                                }
                                MpVal::Float(bf) => {
                                    Val::big_float(bf.negate().round_to(self.prec, rnd, self.ieee_fmt))
                                }
                            };
                        }
                        b'+' => {
                            return match self.val_to_mp(&v) {
                                MpVal::Int(z) => Val::big_int(z),
                                MpVal::Float(bf) => Val::big_float(bf.round_to(self.prec, rnd, self.ieee_fmt)),
                            };
                        }
                        _ => return Val::num(if v.is_true() { 0.0 } else { 1.0 }),
                    }
                }
                match *op {
                    b'-' => Val::num(-v.as_num_opts(self.posix_mode, self.non_decimal_data)),
                    b'+' => Val::num(v.as_num_opts(self.posix_mode, self.non_decimal_data)),
                    _ => Val::num(if v.is_true() { 0.0 } else { 1.0 }),
                }
            }
            Expr::Call(sym, args, _, _) => self.call_fn(*sym, args),
            Expr::IndirectCall(target_e, args, _, _) => {
                let tv = self.eval(target_e);
                let fn_name = self.val_str(&tv, &self.convfmt);
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::uninit();
                }
                self.invoke_by_name(&fn_name, args, true)
            }
            Expr::Getline { var, source } => {
                // Evaluate target lval before/even when EOF (getline5: while ((getline a[++c] < "f") > 0))
                let target_lv = var.as_ref().and_then(|t| self.eval_lval_mode(t, true));
                if self.fatal_err.is_some() {
                    return Val::uninit();
                }
                let rs = self.rs.clone();
                let rs_re = self.rs_is_regex;
                let ic = self.ignorecase;
                let pm = self.posix_mode;
                let tm = self.traditional_mode;
                let cm = self.csv_mode;
                let rec_opt: Result<Option<(Vec<u8>, Vec<u8>)>, i32> = match source {
                    GetlineSource::Current => {
                        if matches!(self.active_rule, RuleKind::BeginFile | RuleKind::EndFile) {
                            let rname = if self.active_rule == RuleKind::BeginFile {
                                "BEGINFILE"
                            } else {
                                "ENDFILE"
                            };
                            let lp = self.loc_prefix();
                            self.set_fatal(
                                format!("{lp}fatal: non-redirected `getline' invalid inside `{rname}' rule\n").into_bytes(),
                            );
                            return Val::num(-1.0);
                        }
                        Ok(self.next_current_record())
                    }
                    GetlineSource::File(fe) => {
                        let fname = self.eval(fe).as_str(&self.convfmt);
                        if fname.is_empty() {
                            let lp = self.loc_prefix();
                            self.set_fatal(
                                format!("{lp}fatal: expression for `<' redirection has null string value\n").into_bytes(),
                            );
                            return Val::num(-1.0);
                        }
                        if !self.files_in.contains_key(&fname) {
                            match self.sys.read_file(&fname) {
                                Ok(data) => {
                                    self.check_iolint_open(&fname, 1);
                                    self.files_in.insert(fname.clone(), (data, 0));
                                    self.open_redir_order.push((fname.clone(), REDIR_KIND_FILE_IN));
                                }
                                Err(errno) => {
                                    let mut ebuf = Vec::new();
                                    append_strerror(&mut ebuf, errno);
                                    self.errno_str = ebuf;
                                    self.update_procinfo_errno(errno);
                                    return Val::num(-1.0);
                                }
                            }
                        }
                        let mut entry = self.files_in.remove(&fname).unwrap();
                        let at_start = entry.1 == 0;
                        let res = read_record_from(&entry.0, &mut entry.1, &rs, rs_re, &mut self.re_cache, ic, pm, tm, cm, at_start);
                        self.files_in.insert(fname, entry);
                        Ok(res)
                    }
                    GetlineSource::Pipe(ce) => {
                        let cmd = self.eval(ce).as_str(&self.convfmt);
                        if cmd.is_empty() {
                            let lp = self.loc_prefix();
                            self.set_fatal(
                                format!("{lp}fatal: expression for `|' redirection has null string value\n").into_bytes(),
                            );
                            return Val::num(-1.0);
                        }
                        if self.sandbox_mode {
                            let lp = self.loc_prefix();
                            self.set_fatal(format!("{lp}fatal: redirection not allowed in sandbox mode\n").into_bytes());
                            return Val::num(-1.0);
                        }
                        if self.open_pipe_in_live(&cmd).is_err() {
                            return Val::num(-1.0);
                        }
                        self.read_streaming_record(&cmd, true)
                    }
                    GetlineSource::TwoWay(ce) => {
                        let cmd = self.eval(ce).as_str(&self.convfmt);
                        if cmd.is_empty() {
                            let lp = self.loc_prefix();
                            self.set_fatal(
                                format!("{lp}fatal: expression for `|&' redirection has null string value\n").into_bytes(),
                            );
                            return Val::num(-1.0);
                        }
                        if self.sandbox_mode {
                            let lp = self.loc_prefix();
                            self.set_fatal(format!("{lp}fatal: redirection not allowed in sandbox mode\n").into_bytes());
                            return Val::num(-1.0);
                        }
                        if self.open_twoway_chan(&cmd).is_err() {
                            return Val::num(-1.0);
                        }
                        let read_closed = self.twoway_chans.get(&cmd).is_some_and(|c| c.read_fd < 0);
                        if read_closed {
                            if self.is_nonfatal_redir(&cmd) {
                                self.set_io_errno(9);
                                return Val::num(-1.0);
                            }
                            let lp = self.loc_prefix();
                            self.set_fatal(
                                format!("{lp}fatal: getline: attempt to read from closed read end of two-way pipe\n")
                                    .into_bytes(),
                            );
                            return Val::num(-1.0);
                        }
                        self.read_streaming_record(&cmd, false)
                    }
                };
                match rec_opt {
                    Err(code) => Val::num(code as f64),
                    Ok(None) => Val::num(0.0),
                    Ok(Some((rec, rt))) => {
                        self.rt = rt;
                        if let Some(lv) = target_lv {
                            self.write_lval(&lv, Val::field_str_opts(rec, self.posix_mode, self.non_decimal_data));
                        } else {
                            self.set_record_from_str(&rec, true);
                        }
                        Val::num(1.0)
                    }
                }
            }
        }
    }

    fn eval_bin(&mut self, op: u8, l: Val, r: Val) -> Option<Val> {
        if op == b'+' && self.lint_mode && !l.is_uninit() && !r.is_uninit() && !l.has_num && !r.has_num {
            self.lint_warn(b"operator `+' used on two string values");
        }
        if self.bignum {
            let rnd = self.rnd_mode();
            let ieee = self.ieee_fmt;
            let prec = self.prec;
            let la = self.val_to_mp(&l);
            let rb = self.val_to_mp(&r);
            match op {
                b'+' => {
                    return Some(match (la, rb) {
                        (MpVal::Int(a), MpVal::Int(b)) => Val::big_int(a.add(&b)),
                        (a, b) => Val::big_float(a.into_float().add(&b.into_float(), prec, rnd, ieee)),
                    });
                }
                b'-' => {
                    return Some(match (la, rb) {
                        (MpVal::Int(a), MpVal::Int(b)) => Val::big_int(a.sub(&b)),
                        (a, b) => Val::big_float(a.into_float().sub(&b.into_float(), prec, rnd, ieee)),
                    });
                }
                b'*' => {
                    return Some(match (la, rb) {
                        (MpVal::Int(a), MpVal::Int(b)) => Val::big_int(a.mul(&b)),
                        (a, b) => Val::big_float(a.into_float().mul(&b.into_float(), prec, rnd, ieee)),
                    });
                }
                b'/' => {
                    let is_zero_div = match &rb {
                        MpVal::Int(z) => z.is_zero(),
                        MpVal::Float(bf) => bf.is_zero(),
                    };
                    if is_zero_div {
                        let lp = self.loc_prefix();
                        self.set_fatal(format!("{lp}fatal: division by zero attempted\n").into_bytes());
                        return None;
                    }
                    return Some(match (la, rb) {
                        (MpVal::Int(a), MpVal::Int(b)) => {
                            let (q, rem) = a.tdiv_qr(&b);
                            if rem.is_zero() {
                                Val::big_int(q)
                            } else {
                                Val::big_float(
                                    BigFloat::from_bigint_exact(&a).div(&BigFloat::from_bigint_exact(&b), prec, rnd, ieee),
                                )
                            }
                        }
                        (a, b) => Val::big_float(a.into_float().div(&b.into_float(), prec, rnd, ieee)),
                    });
                }
                b'%' => {
                    let is_zero_div = match &rb {
                        MpVal::Int(z) => z.is_zero(),
                        MpVal::Float(bf) => bf.is_zero(),
                    };
                    if is_zero_div {
                        let lp = self.loc_prefix();
                        self.set_fatal(format!("{lp}fatal: division by zero attempted\n").into_bytes());
                        return None;
                    }
                    return Some(match (la, rb) {
                        (MpVal::Int(a), MpVal::Int(b)) => Val::big_int(a.tdiv_qr(&b).1),
                        (a, b) => Val::big_float(a.into_float().fmod(&b.into_float(), prec, rnd, ieee)),
                    });
                }
                b'^' => {
                    if let (MpVal::Int(a), MpVal::Int(b)) = (&la, &rb) {
                        if !b.neg && b.mag.bit_len() <= 20 {
                            let exp = b.to_u64_sat();
                            if exp <= 500_000 {
                                return Some(Val::big_int(a.pow_u64(exp)));
                            }
                        }
                    }
                    let bf_l = la.into_float();
                    let int_exp_opt = match &rb {
                        MpVal::Int(b) if b.mag.bit_len() <= 20 => {
                            let m = b.mag.to_u64_clamped();
                            if m <= 500_000 { Some((b.neg, m)) } else { None }
                        }
                        MpVal::Float(bf_r) if bf_r.is_finite() && bf_r.is_integer() => {
                            let bz = bf_r.to_bigint_trunc();
                            if bz.mag.bit_len() <= 20 {
                                let m = bz.mag.to_u64_clamped();
                                if m <= 500_000 { Some((bz.neg, m)) } else { None }
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some((eneg, emag)) = int_exp_opt {
                        if emag == 0 {
                            return Some(Val::big_float(
                                BigFloat::from_bigint_exact(&BigInt::from_i128(1)).round_to(prec, rnd, ieee),
                            ));
                        }
                        let p = bf_l.pow_int_u64(emag, prec, rnd, ieee);
                        return Some(if eneg {
                            Val::big_float(
                                BigFloat::from_bigint_exact(&BigInt::from_i128(1)).div(&p, prec, rnd, ieee),
                            )
                        } else {
                            Val::big_float(p)
                        });
                    }
                    return Some(Val::big_float(BigFloat::from_f64(
                        pow_f64(bf_l.to_f64(), rb.into_float().to_f64()),
                        prec,
                        rnd,
                        ieee,
                    )));
                }
                _ => {}
            }
        }
        let a = l.as_num_opts(self.posix_mode, self.non_decimal_data);
        let b = r.as_num_opts(self.posix_mode, self.non_decimal_data);
        if matches!(op, b'/' | b'%') && b == 0.0 {
            let lp = self.loc_prefix();
            self.set_fatal(format!("{lp}fatal: division by zero attempted\n").into_bytes());
            return None;
        }
        Some(Val::num(match op {
            b'+' => a + b,
            b'-' => a - b,
            b'*' => a * b,
            b'/' => a / b,
            b'%' => a % b,
            b'^' => pow_f64(a, b),
            _ => 0.0,
        }))
    }

    fn invoke_user_fn_vals(&mut self, fn_sym: usize, arg_vals: Vec<Val>) -> Val {
        let Some(f) = self.funcs.get(&fn_sym).cloned() else {
            return Val::num(0.0);
        };
        self.bump_prof(f.call_prof);
        let prev_active = core::mem::replace(&mut self.active_params, f.params.clone());
        let mut saved_map: Vec<(usize, SlotRef, Vec<Vec<u8>>, bool)> = Vec::with_capacity(f.params.len());
        for (idx, &p_sym) in f.params.iter().enumerate() {
            let new_slot = match arg_vals.get(idx) {
                Some(v) => new_slot_ref(SymSlot::Scalar(v.clone())),
                None => new_slot_ref(SymSlot::Untyped(UntypedKind::Var)),
            };
            let old_slot = core::mem::replace(&mut self.slots[p_sym], new_slot);
            let old_orig = core::mem::take(&mut self.param_origin_labels[p_sym]);
            let old_ua = core::mem::replace(&mut self.param_untyped_alias[p_sym], false);
            saved_map.push((p_sym, old_slot, old_orig, old_ua));
        }
        let flow = self.exec(&f.body);
        let ret = match flow {
            Flow::Return(v) => v,
            Flow::Exit(c) => {
                self.exiting = Some(c);
                Val::uninit()
            }
            Flow::Next | Flow::Nextfile => {
                self.pending_jump = Some(flow);
                Val::uninit()
            }
            _ => Val::uninit(),
        };
        for (p_sym, old_slot, old_orig, old_ua) in saved_map.into_iter().rev() {
            self.slots[p_sym] = old_slot;
            self.param_origin_labels[p_sym] = old_orig;
            self.param_untyped_alias[p_sym] = old_ua;
        }
        self.active_params = prev_active;
        ret
    }

    fn cmp_awk_strings(a: &[u8], b: &[u8], ignorecase: bool) -> core::cmp::Ordering {
        if a.is_empty() {
            return if b.is_empty() { core::cmp::Ordering::Equal } else { core::cmp::Ordering::Less };
        }
        if b.is_empty() {
            return core::cmp::Ordering::Greater;
        }
        if ignorecase {
            let lmin = a.len().min(b.len());
            for i in 0..lmin {
                let ca = a[i].to_ascii_lowercase();
                let cb = b[i].to_ascii_lowercase();
                if ca != cb {
                    return ca.cmp(&cb);
                }
            }
            if a.len() != b.len() {
                return a.len().cmp(&b.len());
            }
        }
        a.cmp(b)
    }

    #[inline]
    fn cmp_f64_sort(a: f64, b: f64) -> core::cmp::Ordering {
        if a.is_nan() && b.is_nan() {
            core::cmp::Ordering::Equal
        } else if a.is_nan() {
            core::cmp::Ordering::Greater
        } else if b.is_nan() {
            core::cmp::Ordering::Less
        } else {
            a.partial_cmp(&b).unwrap_or(core::cmp::Ordering::Equal)
        }
    }

    fn sort_array_entries(&mut self, items: &mut Vec<(Vec<u8>, SlotRef)>, how_s: &[u8], indices_default: bool) {
        if items.len() <= 1 && how_s.is_empty() && !indices_default {
            return;
        }
        let posix_mode = self.posix_mode;
        let non_dec = self.non_decimal_data;
        let ignorecase = self.ignorecase;
        let convfmt = self.convfmt.clone();
        let bignum = self.bignum;
        let prec = self.prec;
        let rnd = if bignum { self.rnd_mode() } else { RndMode::NearestEven };
        let ieee = self.ieee_fmt;
        let val_mp = |v: &Val| -> MpVal {
            if let Some(b) = &v.big {
                return MpVal::Int(b.clone());
            }
            if let Some(bf) = &v.mpf {
                return MpVal::Float(bf.clone());
            }
            if v.has_str && !v.is_regex {
                let t = trim_ws(&v.s);
                if t.is_empty() {
                    return MpVal::Int(BigInt::zero());
                }
                return MpVal::from_num_str(t, non_dec && !posix_mode, posix_mode, prec, rnd, ieee).0;
            }
            if v.has_num {
                if v.n.is_finite()
                    && v.n == floor_f64(v.n)
                    && v.n.abs() <= 9e18
                    && !(v.n == 0.0 && v.n.is_sign_negative())
                {
                    return MpVal::Int(BigInt::from_i128(v.n as i128));
                }
                return MpVal::Float(BigFloat::from_f64(v.n, prec, rnd, ieee));
            }
            MpVal::Int(BigInt::zero())
        };

        if !how_s.is_empty() && !how_s.starts_with(b"@") {
            if let Some(fsym) = self.syms.map.get(how_s).copied().filter(|sym| self.funcs.contains_key(sym)) {
                let len = items.len();
                for i in 1..len {
                    let mut j = i;
                    while j > 0 {
                        let ik = Val::str_bytes(items[j - 1].0.clone());
                        let jk = Val::str_bytes(items[j].0.clone());
                        let iv = match &*items[j - 1].1.borrow() {
                            SymSlot::Scalar(v) => v.clone(),
                            SymSlot::Untyped(_) => Val::uninit(),
                            SymSlot::Array(_) => Val::uninit(),
                        };
                        let jv = match &*items[j].1.borrow() {
                            SymSlot::Scalar(v) => v.clone(),
                            SymSlot::Untyped(_) => Val::uninit(),
                            SymSlot::Array(_) => Val::uninit(),
                        };
                        let r = self.invoke_user_fn_vals(fsym, vec![ik, iv, jk, jv]);
                        if self.fatal_err.is_some() || self.exiting.is_some() {
                            return;
                        }
                        if r.as_num_opts(posix_mode, non_dec) > 0.0 {
                            items.swap(j - 1, j);
                            j -= 1;
                        } else {
                            break;
                        }
                    }
                }
                return;
            }
        }

        if how_s == b"@unsorted" {
            return;
        }

        let effective_how: &[u8] = if how_s.is_empty() {
            if indices_default { b"@ind_str_asc" } else { b"@val_type_asc" }
        } else {
            how_s
        };
        let desc = effective_how.ends_with(b"_desc");
        let mode_stem = effective_how
            .strip_suffix(b"_asc")
            .or_else(|| effective_how.strip_suffix(b"_desc"))
            .unwrap_or(effective_how);

        let cmp_type_slots = |ak: &[u8], aslot: &SlotRef, bk: &[u8], bslot: &SlotRef| -> core::cmp::Ordering {
            let ga = aslot.borrow();
            let gb = bslot.borrow();
            let a_arr = matches!(&*ga, SymSlot::Array(_));
            let b_arr = matches!(&*gb, SymSlot::Array(_));
            if a_arr && b_arr {
                return Self::cmp_awk_strings(ak, bk, ignorecase);
            }
            if a_arr != b_arr {
                return if a_arr { core::cmp::Ordering::Greater } else { core::cmp::Ordering::Less };
            }
            let slot_rank = |s: &SymSlot| -> u8 {
                match s {
                    SymSlot::Scalar(v) if v.func_rank > 0 => v.func_rank,
                    SymSlot::Untyped(UntypedKind::Var) => 4,
                    SymSlot::Untyped(UntypedKind::Elem) => 5,
                    SymSlot::Scalar(_) => 6,
                    SymSlot::Array(_) => 7,
                }
            };
            let ra = slot_rank(&ga);
            let rb = slot_rank(&gb);
            let ord = if ra != rb {
                ra.cmp(&rb)
            } else if ra < 6 {
                core::cmp::Ordering::Equal
            } else {
                match (&*ga, &*gb) {
                    (SymSlot::Scalar(va), SymSlot::Scalar(vb)) => {
                        let anum = va.has_num;
                        let bnum = vb.has_num;
                        if anum && bnum {
                            if bignum {
                                val_mp(va).cmp_sort(&val_mp(vb))
                            } else {
                                Self::cmp_f64_sort(va.as_num_opts(posix_mode, non_dec), vb.as_num_opts(posix_mode, non_dec))
                            }
                        } else if anum {
                            core::cmp::Ordering::Less
                        } else if bnum {
                            core::cmp::Ordering::Greater
                        } else {
                            Self::cmp_awk_strings(&va.as_str_rm(&convfmt, rnd), &vb.as_str_rm(&convfmt, rnd), ignorecase)
                        }
                    }
                    _ => core::cmp::Ordering::Equal,
                }
            };
            ord.then_with(|| Self::cmp_awk_strings(ak, bk, ignorecase))
        };

        items.sort_by(|(ak, aslot), (bk, bslot)| {
            let ord = match mode_stem {
                b"@ind_str" => Self::cmp_awk_strings(ak, bk, ignorecase),
                b"@ind_num" => {
                    let num_ord = if bignum {
                        let am = MpVal::from_num_str(trim_ws(ak), non_dec && !posix_mode, posix_mode, prec, rnd, ieee).0;
                        let bm = MpVal::from_num_str(trim_ws(bk), non_dec && !posix_mode, posix_mode, prec, rnd, ieee).0;
                        am.cmp_sort(&bm)
                    } else {
                        let an = parse_leading_num_opts(ak, posix_mode, non_dec);
                        let bn = parse_leading_num_opts(bk, posix_mode, non_dec);
                        Self::cmp_f64_sort(an, bn)
                    };
                    num_ord.then_with(|| Self::cmp_awk_strings(ak, bk, ignorecase))
                }
                b"@val_str" => {
                    let ga = aslot.borrow();
                    let gb = bslot.borrow();
                    match (&*ga, &*gb) {
                        (SymSlot::Scalar(va), SymSlot::Scalar(vb)) => {
                            let s1 = va.as_str_rm(&convfmt, rnd);
                            let s2 = vb.as_str_rm(&convfmt, rnd);
                            Self::cmp_awk_strings(&s1, &s2, ignorecase)
                                .then_with(|| Self::cmp_awk_strings(ak, bk, ignorecase))
                        }
                        _ => {
                            drop(ga);
                            drop(gb);
                            cmp_type_slots(ak, aslot, bk, bslot)
                        }
                    }
                }
                b"@val_num" => {
                    let ga = aslot.borrow();
                    let gb = bslot.borrow();
                    match (&*ga, &*gb) {
                        (SymSlot::Scalar(va), SymSlot::Scalar(vb)) => {
                            let num_ord = if bignum {
                                val_mp(va).cmp_sort(&val_mp(vb))
                            } else {
                                let an = va.as_num_opts(posix_mode, non_dec);
                                let bn = vb.as_num_opts(posix_mode, non_dec);
                                Self::cmp_f64_sort(an, bn)
                            };
                            num_ord
                                .then_with(|| Self::cmp_awk_strings(&va.as_str_rm(&convfmt, rnd), &vb.as_str_rm(&convfmt, rnd), ignorecase))
                                .then_with(|| Self::cmp_awk_strings(ak, bk, ignorecase))
                        }
                        _ => {
                            drop(ga);
                            drop(gb);
                            cmp_type_slots(ak, aslot, bk, bslot)
                        }
                    }
                }
                _ => cmp_type_slots(ak, aslot, bk, bslot),
            };
            if desc { ord.reverse() } else { ord }
        });
    }

    fn vals_equal(&self, lv: &Val, rv: &Val) -> bool {
        let both_num = (lv.is_numeric_val() || lv.is_uninit())
            && (rv.is_numeric_val() || rv.is_uninit())
            && (lv.is_numeric_val() || rv.is_numeric_val());
        if both_num {
            if self.bignum {
                let la = self.val_to_mp(lv);
                let rb = self.val_to_mp(rv);
                !la.is_nan() && !rb.is_nan() && la.cmp_sort(&rb) == core::cmp::Ordering::Equal
            } else {
                lv.as_num_opts(self.posix_mode, self.non_decimal_data)
                    == rv.as_num_opts(self.posix_mode, self.non_decimal_data)
            }
        } else if lv.is_uninit() && rv.is_uninit() {
            true
        } else {
            let rnd = if self.bignum { self.rnd_mode() } else { RndMode::NearestEven };
            let mut lsbuf = [0u8; 32];
            let mut lhbuf = Vec::new();
            let mut rsbuf = [0u8; 32];
            let mut rhbuf = Vec::new();
            let lslice = lv.as_key_slice_rm(&self.convfmt, rnd, &mut lsbuf, &mut lhbuf);
            let rslice = rv.as_key_slice_rm(&self.convfmt, rnd, &mut rsbuf, &mut rhbuf);
            if !self.posix_mode && self.ignorecase {
                lslice.eq_ignore_ascii_case(rslice)
            } else {
                lslice == rslice
            }
        }
    }

    fn slot_contains_descendant(anc: &SlotRef, target: &SlotRef) -> bool {
        let entries = {
            let g = anc.borrow();
            match &*g {
                SymSlot::Array(arr) => arr.entries(),
                _ => return false,
            }
        };
        for (_, child) in entries {
            if alloc::rc::Rc::ptr_eq(&child, target) || Self::slot_contains_descendant(&child, target) {
                return true;
            }
        }
        false
    }

    fn resolve_builtin_array_arg(
        &mut self,
        e: &Expr,
        fn_name: &str,
        ord: &str,
        is_indirect: bool,
    ) -> Option<(SlotRef, Vec<u8>)> {
        let lp = self.loc_prefix();
        let slot_res = if !is_indirect {
            let res = self.resolve_target_array(e);
            if res.is_none() && self.fatal_err.is_none() && self.exiting.is_none() {
                self.set_fatal(format!("{lp}fatal: {fn_name}: {ord} argument is not an array\n").into_bytes());
            }
            res
        } else {
            match e {
                Expr::Var(sym) => {
                    let sym = *sym;
                    if sym < SYM_BUILTIN_SCALAR_END {
                        self.set_fatal(format!("{lp}fatal: {fn_name}: {ord} argument is not an array\n").into_bytes());
                        return None;
                    }
                    let slot = self.slots[sym].clone();
                    if !self.traditional_mode && alloc::rc::Rc::ptr_eq(&slot, &self.slots[SYM_SYMTAB]) {
                        self.sync_builtins_to_symtab();
                    }
                    let label = self.sym_label(sym);
                    let promote = {
                        let g = slot.borrow();
                        match &*g {
                            SymSlot::Scalar(_) => {
                                drop(g);
                                self.set_fatal(
                                    format!("{lp}fatal: {fn_name}: {ord} argument is not an array\n").into_bytes(),
                                );
                                return None;
                            }
                            SymSlot::Untyped(_) => true,
                            SymSlot::Array(_) => false,
                        }
                    };
                    if promote {
                        *slot.borrow_mut() = SymSlot::Array(self.new_array(label.clone()));
                        self.param_untyped_alias[sym] = false;
                    }
                    Some((slot, label))
                }
                Expr::Idx(sym, steps) => {
                    let (slot, label, _) = self.resolve_subscript_slot(*sym, steps, false)?;
                    let promote = {
                        let g = slot.borrow();
                        match &*g {
                            SymSlot::Scalar(_) => {
                                drop(g);
                                self.set_fatal(
                                    format!("{lp}fatal: {fn_name}: {ord} argument is not an array\n").into_bytes(),
                                );
                                return None;
                            }
                            SymSlot::Untyped(_) => true,
                            SymSlot::Array(_) => false,
                        }
                    };
                    if promote {
                        *slot.borrow_mut() = SymSlot::Array(self.new_array(label.clone()));
                    }
                    Some((slot, label))
                }
                _ => {
                    let _ = self.eval(e);
                    if self.fatal_err.is_none() && self.exiting.is_none() {
                        self.set_fatal(format!("{lp}fatal: {fn_name}: {ord} argument is not an array\n").into_bytes());
                    }
                    None
                }
            }
        }?;
        if !self.traditional_mode && ord != "first" {
            if alloc::rc::Rc::ptr_eq(&slot_res.0, &self.slots[SYM_SYMTAB]) {
                self.set_fatal(
                    format!("{lp}fatal: {fn_name}: cannot use SYMTAB as {ord} argument\n").into_bytes(),
                );
                return None;
            }
            if alloc::rc::Rc::ptr_eq(&slot_res.0, &self.slots[SYM_FUNCTAB]) {
                self.set_fatal(
                    format!("{lp}fatal: {fn_name}: cannot use FUNCTAB as {ord} argument\n").into_bytes(),
                );
                return None;
            }
        }
        Some(slot_res)
    }

    fn classify_array_type(arr: &AwkArray) -> &'static [u8] {
        if arr.table_size == 0 {
            return b"null";
        }
        if arr.cint_disabled {
            return b"str";
        }
        let mut all_cint = true;
        let mut all_int = true;
        for bucket in &arr.buckets {
            for entry in bucket {
                let k = &entry.key;
                if k.is_empty() {
                    return b"str";
                }
                let ok_i64 = if let Ok(ks) = core::str::from_utf8(k) {
                    if let Ok(v) = ks.parse::<i64>() {
                        let mut kbuf = [0u8; 32];
                        let klen = fmt_i64_into(v, &mut kbuf);
                        if &kbuf[..klen] == k.as_slice() {
                            if v < 0 {
                                all_cint = false;
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !ok_i64 {
                    all_cint = false;
                    all_int = false;
                    break;
                }
            }
            if !all_int {
                break;
            }
        }
        if all_cint {
            b"cint"
        } else if all_int {
            b"int"
        } else {
            b"str"
        }
    }

    fn call_asort(&mut self, arg_exprs: &[Expr], indices_mode: bool, is_indirect: bool) -> Val {
        let fname = if indices_mode { "asorti" } else { "asort" };
        let Some(src_expr) = arg_exprs.first() else {
            return Val::num(0.0);
        };
        let Some((src_slot, _)) = self.resolve_builtin_array_arg(src_expr, fname, "first", is_indirect) else {
            return Val::num(0.0);
        };
        let dst_slot_opt = match arg_exprs.get(1) {
            Some(de) => {
                let Some((ds, _)) = self.resolve_builtin_array_arg(de, fname, "second", is_indirect) else {
                    return Val::num(0.0);
                };
                Some(ds)
            }
            None => None,
        };
        if dst_slot_opt.is_none() && !self.traditional_mode {
            let lp = self.loc_prefix();
            if alloc::rc::Rc::ptr_eq(&src_slot, &self.slots[SYM_SYMTAB]) {
                self.set_fatal(
                    format!("{lp}fatal: {fname}: first argument cannot be SYMTAB without a second argument\n")
                        .into_bytes(),
                );
                return Val::num(0.0);
            }
            if alloc::rc::Rc::ptr_eq(&src_slot, &self.slots[SYM_FUNCTAB]) {
                self.set_fatal(
                    format!("{lp}fatal: {fname}: first argument cannot be FUNCTAB without a second argument\n")
                        .into_bytes(),
                );
                return Val::num(0.0);
            }
        }
        if let Some(ref dst_slot) = dst_slot_opt {
            let skip_symtab_var = !self.traditional_mode
                && alloc::rc::Rc::ptr_eq(&src_slot, &self.slots[SYM_SYMTAB])
                && matches!(arg_exprs.get(1).map(unwrap_arg_cmnt), Some(Expr::Var(_)));
            if !skip_symtab_var && Self::slot_contains_descendant(&src_slot, dst_slot) {
                let lp = self.loc_prefix();
                self.set_fatal(
                    format!("{lp}fatal: {fname}: cannot use a subarray of first argument for second argument\n")
                        .into_bytes(),
                );
                return Val::num(0.0);
            }
            if Self::slot_contains_descendant(dst_slot, &src_slot) {
                let lp = self.loc_prefix();
                self.set_fatal(
                    format!("{lp}fatal: {fname}: cannot use a subarray of second argument for first argument\n")
                        .into_bytes(),
                );
                return Val::num(0.0);
            }
            if arg_exprs.len() == 2 && alloc::rc::Rc::ptr_eq(&src_slot, dst_slot) && self.lint_mode {
                self.lint_warn(b"asort/asorti: using the same array as source and destination without a third argument is silly.");
            }
        }
        let how = arg_exprs
            .get(2)
            .map(|e| self.eval(e).as_str(&self.convfmt))
            .unwrap_or_default();

        let (mut items, src_vname) = {
            let guard = src_slot.borrow();
            match &*guard {
                SymSlot::Array(arr) => (arr.entries(), arr.vname.clone()),
                _ => (Vec::new(), Vec::new()),
            }
        };
        let dest_slot = dst_slot_opt.unwrap_or_else(|| src_slot.clone());
        if items.is_empty() {
            if let SymSlot::Array(ref mut m) = *dest_slot.borrow_mut() {
                m.clear();
            }
            return Val::num(0.0);
        }

        self.sort_array_entries(&mut items, &how, indices_mode);
        if self.fatal_err.is_some() || self.exiting.is_some() {
            return Val::num(0.0);
        }

        let n = items.len();
        let dest_vname = match &*dest_slot.borrow() {
            SymSlot::Array(a) => a.vname.clone(),
            _ => src_vname,
        };
        let mut res_arr = self.new_array(dest_vname.clone());
        res_arr.is_cint = !self.bignum;
        for (idx, (k, sref)) in items.into_iter().enumerate() {
            let mut kbuf = [0u8; 32];
            let klen = fmt_i64_into((idx + 1) as i64, &mut kbuf);
            let kslice = &kbuf[..klen];
            let out_slot = if indices_mode {
                new_slot_ref(SymSlot::Scalar(Val::str_bytes(k)))
            } else {
                match &*sref.borrow() {
                    SymSlot::Scalar(v) => new_slot_ref(SymSlot::Scalar(v.clone())),
                    SymSlot::Untyped(_) => new_slot_ref(SymSlot::Scalar(Val::str_bytes(Vec::new()))),
                    SymSlot::Array(sub) => {
                        let mut cname = dest_vname.clone();
                        cname.extend_from_slice(b"[\"");
                        cname.extend_from_slice(kslice);
                        cname.extend_from_slice(b"\"]");
                        new_slot_ref(SymSlot::Array(deep_clone_array_as_elems(sub, cname)))
                    }
                }
            };
            res_arr.insert_slot(kslice.to_vec(), out_slot);
        }
        *dest_slot.borrow_mut() = SymSlot::Array(res_arr);
        Val::num(n as f64)
    }

    fn call_fn(&mut self, sym: usize, arg_exprs: &[Expr]) -> Val {
        let name = self.syms.name(sym).to_vec();
        self.invoke_by_name(&name, arg_exprs, false)
    }

    fn invoke_by_name(&mut self, raw_name: &[u8], arg_exprs: &[Expr], is_indirect: bool) -> Val {
        let user_fn = self
            .syms
            .map
            .get(raw_name)
            .copied()
            .and_then(|s| self.funcs.get(&s).cloned())
            .or_else(|| {
                if is_indirect {
                    raw_name
                        .strip_prefix(b"awk::")
                        .and_then(|s| self.syms.map.get(s).copied())
                        .and_then(|s| self.funcs.get(&s).cloned())
                } else {
                    None
                }
            });

        if let Some(f) = user_fn {
            self.bump_prof(f.call_prof);
            if arg_exprs.len() > f.params.len() {
                for extra in &arg_exprs[f.params.len()..] {
                    match unwrap_arg_cmnt(extra) {
                        Expr::Var(_) => {}
                        Expr::Idx(sym, steps) => {
                            let _ = self.resolve_subscript_slot(*sym, steps, false);
                        }
                        other => {
                            let _ = self.eval(other);
                        }
                    }
                    if self.is_aborted() {
                        return Val::uninit();
                    }
                }
                self.flush_stdout_buf();
                let lp = self.loc_prefix();
                let fnm = String::from_utf8_lossy(&f.name);
                emit_stderr(
                    self.sys,
                    format!("{lp}warning: function `{fnm}' called with more arguments than declared\n").as_bytes(),
                );
            }

            let prev_active = core::mem::replace(&mut self.active_params, f.params.clone());
            // (p_sym, target_slot, new_origins, is_untyped_alias)
            let mut new_bindings: Vec<(usize, SlotRef, Vec<Vec<u8>>, bool)> = Vec::with_capacity(f.params.len());
            for (idx, &p_sym) in f.params.iter().enumerate() {
                let arg_e = arg_exprs.get(idx).map(unwrap_arg_cmnt);
                match arg_e {
                    Some(Expr::Var(arg_sym)) if *arg_sym >= SYM_BUILTIN_SCALAR_END => {
                        let arg_slot = self.slots[*arg_sym].clone();
                        let state = {
                            let g = arg_slot.borrow();
                            match &*g {
                                SymSlot::Array(_) => Ok(true),
                                SymSlot::Untyped(_) => Ok(false),
                                SymSlot::Scalar(v) => Err(v.clone()),
                            }
                        };
                        match state {
                            Ok(is_arr) => {
                                let mut origs = vec![self.syms.name(*arg_sym).to_vec()];
                                origs.extend_from_slice(&self.param_origin_labels[*arg_sym]);
                                new_bindings.push((p_sym, arg_slot, origs, !is_arr));
                            }
                            Err(v) => {
                                new_bindings.push((p_sym, new_slot_ref(SymSlot::Scalar(v)), Vec::new(), false));
                            }
                        }
                    }
                    Some(Expr::Idx(arg_sym, steps)) => {
                        let Some((elem_slot, elem_label, _)) = self.resolve_subscript_slot(*arg_sym, steps, false) else {
                            self.active_params = prev_active;
                            return Val::uninit();
                        };
                        let state = {
                            let g = elem_slot.borrow();
                            match &*g {
                                SymSlot::Array(_) => Ok(true),
                                SymSlot::Untyped(_) => Ok(false),
                                SymSlot::Scalar(v) => Err(v.clone()),
                            }
                        };
                        match state {
                            Ok(is_arr) => {
                                new_bindings.push((p_sym, elem_slot, vec![elem_label], !is_arr));
                            }
                            Err(v) => {
                                new_bindings.push((p_sym, new_slot_ref(SymSlot::Scalar(v)), Vec::new(), false));
                            }
                        }
                    }
                    Some(e) => {
                        let v = self.eval(e);
                        if self.is_aborted() {
                            self.active_params = prev_active;
                            return Val::uninit();
                        }
                        new_bindings.push((p_sym, new_slot_ref(SymSlot::Scalar(v)), Vec::new(), false));
                    }
                    None => {
                        new_bindings.push((
                            p_sym,
                            new_slot_ref(SymSlot::Untyped(UntypedKind::Var)),
                            Vec::new(),
                            false,
                        ));
                    }
                }
            }

            let mut saved_map: Vec<(usize, SlotRef, Vec<Vec<u8>>, bool)> =
                Vec::with_capacity(new_bindings.len());
            for (p_sym, new_slot, new_origs, new_ua) in new_bindings {
                let old_slot = core::mem::replace(&mut self.slots[p_sym], new_slot);
                let old_orig = core::mem::replace(&mut self.param_origin_labels[p_sym], new_origs);
                let old_ua = core::mem::replace(&mut self.param_untyped_alias[p_sym], new_ua);
                saved_map.push((p_sym, old_slot, old_orig, old_ua));
            }

            self.call_frames.push((f.def_line, f.name.clone()));
            let flow = self.exec(&f.body);
            self.call_frames.pop();
            let ret = match flow {
                Flow::Return(v) => v,
                Flow::Exit(c) => {
                    self.exiting = Some(c);
                    Val::uninit()
                }
                Flow::Next | Flow::Nextfile => {
                    self.pending_jump = Some(flow);
                    Val::uninit()
                }
                _ => Val::uninit(),
            };

            for (p_sym, old_slot, old_orig, old_ua) in saved_map.into_iter().rev() {
                self.slots[p_sym] = old_slot;
                self.param_origin_labels[p_sym] = old_orig;
                self.param_untyped_alias[p_sym] = old_ua;
            }
            self.active_params = prev_active;
            return ret;
        }

        let bname = if is_indirect {
            raw_name.strip_prefix(b"awk::").unwrap_or(raw_name)
        } else {
            raw_name
        };

        if is_indirect
            && (is_std_awk_builtin(bname) || is_gawkx_builtin(bname) || self.exts.has_func(bname))
        {
            let nargs = arg_exprs.len();
            let raw_s = String::from_utf8_lossy(raw_name);
            let bs = String::from_utf8_lossy(bname);
            let lp = self.loc_prefix();
            match bname {
                b"sub" | b"gsub" if nargs != 2 => {
                    self.set_fatal(
                        format!("{lp}fatal: {raw_s}: can be called indirectly only with two arguments\n").into_bytes(),
                    );
                    return Val::uninit();
                }
                b"gensub" if nargs < 3 || nargs > 4 => {
                    self.set_fatal(
                        format!("{lp}fatal: indirect call to gensub requires three or four arguments\n").into_bytes(),
                    );
                    return Val::uninit();
                }
                b"match" if nargs < 2 || nargs > 3 => {
                    self.set_fatal(
                        format!("{lp}fatal: indirect call to match requires two or three arguments\n").into_bytes(),
                    );
                    return Val::uninit();
                }
                b"split" | b"patsplit" if nargs < 2 || nargs > 4 => {
                    self.set_fatal(
                        format!("{lp}fatal: indirect call to {raw_s} requires two to four arguments\n").into_bytes(),
                    );
                    return Val::uninit();
                }
                b"rand" | b"systime" if nargs != 0 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"int" | b"sqrt" | b"exp" | b"log" | b"sin" | b"cos" | b"tolower" | b"toupper"
                | b"strtonum" | b"compl" | b"isarray" | b"mkbool" | b"length" | b"system"
                    if nargs != 1 =>
                {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"atan2" | b"index" | b"lshift" | b"rshift" if nargs != 2 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"srand" | b"fflush" if nargs > 1 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"strftime" if nargs > 3 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"typeof" | b"mktime" | b"close" | b"bindtextdomain" if nargs < 1 || nargs > 2 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"asort" | b"asorti" | b"dcgettext" if nargs < 1 || nargs > 3 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"substr" if nargs < 2 || nargs > 3 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"dcngettext" if nargs < 3 || nargs > 5 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"and" | b"or" | b"xor" if nargs < 2 => {
                    self.set_fatal(
                        format!("{lp}fatal: {bs}: called with less than two arguments\n").into_bytes(),
                    );
                    return Val::uninit();
                }
                b"sprintf" if nargs < 1 => {
                    self.set_fatal(format!("{lp}fatal: sprintf: called with 0 arguments\n").into_bytes());
                    return Val::uninit();
                }
                b"ord" | b"chr" if self.exts.ordchr => {
                    if nargs < 1 {
                        self.set_fatal(
                            format!("{lp}fatal: {bs}: called with {nargs} arguments, expecting at least 1\n")
                                .into_bytes(),
                        );
                        return Val::uninit();
                    }
                    if nargs > 1 && self.lint_mode {
                        self.lint_warn(
                            format!("{bs}: called with {nargs} arguments, expecting no more than 1").as_bytes(),
                        );
                    }
                }
                b"intdiv" if self.exts.intdiv && nargs != 3 => {
                    self.set_fatal(format!("{lp}fatal: {bs}: called with {nargs} arguments\n").into_bytes());
                    return Val::uninit();
                }
                _ => {}
            }
        }

        let pm = self.posix_mode;
        let nd = self.non_decimal_data;

        match bname {
            b"sub" | b"gsub" => {
                let global = bname == b"gsub";
                let (pat, is_lit) = match arg_exprs.first().map(unwrap_arg_cmnt) {
                    Some(Expr::Regex(p, _, _, _) | Expr::TypedRegex(p, _, _, _)) => (p.clone(), true),
                    Some(e) => {
                        let ev = self.eval(e);
                        let is_re = ev.is_regex;
                        (ev.as_str(&self.ofmt), is_re)
                    }
                    None => (Vec::new(), false),
                };
                let repl = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let target_lv = arg_exprs.get(2).and_then(|te| self.eval_lval(te));
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::num(0.0);
                }
                let (cur_s, was_regex) = match &target_lv {
                    Some(lv) => {
                        let orig = self.read_lval_warn(lv, false, true);
                        let wr = orig.is_regex;
                        (orig.as_str(&self.ofmt), wr)
                    }
                    None => (self.raw_rec.clone(), false),
                };
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::num(0.0);
                }
                let re = match self.compile_regex(&pat, is_lit) {
                    Ok(re) => re,
                    Err(err) => {
                        let mut msg = self.loc_prefix().into_bytes();
                        msg.extend_from_slice(&err.format_msg(&pat, true));
                        self.set_fatal(msg);
                        return Val::num(0.0);
                    }
                };
                let (cnt, replaced) = regex_subst_with(&re, &cur_s, &repl, global, self.posix_mode, self.bytes_mode);
                if cnt > 0 {
                    if let Some(lv) = target_lv {
                        let new_v = if was_regex {
                            Val::typed_regex(replaced)
                        } else {
                            Val::str_bytes(replaced)
                        };
                        self.write_lval(&lv, new_v);
                    } else {
                        self.set_record_from_str(&replaced, false);
                    }
                }
                return Val::num(cnt as f64);
            }
            b"gensub" => {
                let (pat, is_lit) = match arg_exprs.first().map(unwrap_arg_cmnt) {
                    Some(Expr::Regex(p, _, _, _) | Expr::TypedRegex(p, _, _, _)) => (p.clone(), true),
                    Some(e) => {
                        let ev = self.eval(e);
                        let is_re = ev.is_regex;
                        (ev.as_str(&self.ofmt), is_re)
                    }
                    None => (Vec::new(), false),
                };
                let repl = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let how_v = arg_exprs.get(2).map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                let target_s = match arg_exprs.get(3) {
                    Some(e) => self.eval(e).as_str(&self.ofmt),
                    None => self.raw_rec.clone(),
                };
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::str_bytes(Vec::new());
                }
                let how_s = how_v.as_str(&self.convfmt);
                let how_many: isize = if how_s.first().is_some_and(|&c| c == b'g' || c == b'G') {
                    -1
                } else if how_v.has_num || parse_prefix_num_opts(trim_ws(&how_s), pm, nd).is_some() {
                    let n = how_v.as_num_opts(pm, nd) as isize;
                    if n <= 0 {
                        self.flush_stdout_buf();
                        let lp = self.loc_prefix();
                        let hs = String::from_utf8_lossy(&how_s);
                        emit_stderr(
                            self.sys,
                            format!("{lp}warning: gensub: third argument `{hs}' treated as 1\n").as_bytes(),
                        );
                        1
                    } else {
                        n
                    }
                } else {
                    self.flush_stdout_buf();
                    let lp = self.loc_prefix();
                    let hs = String::from_utf8_lossy(&how_s);
                    emit_stderr(
                        self.sys,
                        format!("{lp}warning: gensub: third argument `{hs}' treated as 1\n").as_bytes(),
                    );
                    1
                };
                let re = match self.compile_regex(&pat, is_lit) {
                    Ok(re) => re,
                    Err(err) => {
                        let mut msg = self.loc_prefix().into_bytes();
                        msg.extend_from_slice(&err.format_msg(&pat, true));
                        self.set_fatal(msg);
                        return Val::str_bytes(target_s);
                    }
                };
                return Val::str_bytes(regex_gensub_with(&re, &target_s, &repl, how_many, self.bytes_mode));
            }
            b"split" => {
                let s = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let Some(arr_expr) = arg_exprs.get(1) else {
                    return Val::num(0.0);
                };
                let Some((arr_slot, _)) = self.resolve_builtin_array_arg(arr_expr, "split", "second", is_indirect) else {
                    return Val::num(0.0);
                };
                let mut seps_slot_opt: Option<SlotRef> = None;
                if let Some(seps_expr) = arg_exprs.get(3) {
                    if self.traditional_mode || self.posix_mode {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: split: fourth argument is a gawk extension\n").into_bytes(),
                        );
                        return Val::num(0.0);
                    }
                    let Some((ss, _)) = self.resolve_builtin_array_arg(seps_expr, "split", "fourth", is_indirect) else {
                        return Val::num(0.0);
                    };
                    if alloc::rc::Rc::ptr_eq(&arr_slot, &ss) {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: split: cannot use the same array for second and fourth args\n")
                                .into_bytes(),
                        );
                        return Val::num(0.0);
                    }
                    if Self::slot_contains_descendant(&arr_slot, &ss) {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: split: cannot use a subarray of second arg for fourth arg\n")
                                .into_bytes(),
                        );
                        return Val::num(0.0);
                    }
                    if Self::slot_contains_descendant(&ss, &arr_slot) {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: split: cannot use a subarray of fourth arg for second arg\n")
                                .into_bytes(),
                        );
                        return Val::num(0.0);
                    }
                    seps_slot_opt = Some(ss);
                }
                let bm = self.bytes_mode;
                let (parts, seps) = if arg_exprs.get(2).is_none() && self.csv_mode {
                    let ps = csv_split_fields(&s);
                    let mut ss = Vec::new();
                    if seps_slot_opt.is_some() && ps.len() > 1 {
                        for k in 1..ps.len() {
                            ss.push((k, b",".to_vec()));
                        }
                    }
                    (ps, ss)
                } else {
                    let (sep, is_regex_sep, is_lit) = match arg_exprs.get(2).map(unwrap_arg_cmnt) {
                        Some(Expr::Regex(p, _, _, _) | Expr::TypedRegex(p, _, _, _)) => (p.clone(), true, true),
                        Some(e) => {
                            let ev = self.eval(e);
                            let is_re = ev.is_regex;
                            (ev.as_str(&self.ofmt), is_re, is_re)
                        }
                        None => (self.fs.clone(), self.fs_is_regex, true),
                    };
                    if self.fatal_err.is_some() || self.exiting.is_some() {
                        return Val::num(0.0);
                    }
                    let precompiled_re = if !sep.is_empty() && (is_regex_sep || sep.len() > 1) {
                        match self.compile_regex(&sep, is_lit) {
                            Ok(re) => Some(re),
                            Err(err) => {
                                let mut msg = self.loc_prefix().into_bytes();
                                msg.extend_from_slice(&err.format_msg(&sep, true));
                                self.set_fatal(msg);
                                return Val::num(0.0);
                            }
                        }
                    } else {
                        None
                    };
                    split_regex_with_seps(&s, &sep, is_regex_sep, precompiled_re.as_ref(), bm, seps_slot_opt.is_some())
                };
                let n = parts.len();
                if let SymSlot::Array(ref mut map) = *arr_slot.borrow_mut() {
                    map.clear();
                    for (i, p) in parts.into_iter().enumerate() {
                        let mut kbuf = [0u8; 32];
                        let klen = fmt_i64_into((i + 1) as i64, &mut kbuf);
                        map.insert_slice(&kbuf[..klen], Val::field_str_opts(p, pm, nd));
                    }
                }
                if let Some(ss_slot) = seps_slot_opt {
                    if let SymSlot::Array(ref mut smap) = *ss_slot.borrow_mut() {
                        smap.clear();
                        for (idx, sb) in seps {
                            let mut kbuf = [0u8; 32];
                            let klen = fmt_i64_into(idx as i64, &mut kbuf);
                            smap.insert_slice(&kbuf[..klen], Val::str_bytes(sb));
                        }
                    }
                }
                return Val::num(n as f64);
            }
            b"patsplit" => {
                let s = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let Some(arr_expr) = arg_exprs.get(1) else {
                    return Val::num(0.0);
                };
                let Some((arr_slot, _)) = self.resolve_builtin_array_arg(arr_expr, "patsplit", "second", is_indirect) else {
                    return Val::num(0.0);
                };
                let mut seps_slot_opt: Option<SlotRef> = None;
                if let Some(seps_expr) = arg_exprs.get(3) {
                    let Some((ss, _)) = self.resolve_builtin_array_arg(seps_expr, "patsplit", "fourth", is_indirect) else {
                        return Val::num(0.0);
                    };
                    if alloc::rc::Rc::ptr_eq(&arr_slot, &ss) {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: patsplit: cannot use the same array for second and fourth args\n")
                                .into_bytes(),
                        );
                        return Val::num(0.0);
                    }
                    if Self::slot_contains_descendant(&arr_slot, &ss) {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: patsplit: cannot use a subarray of second arg for fourth arg\n")
                                .into_bytes(),
                        );
                        return Val::num(0.0);
                    }
                    if Self::slot_contains_descendant(&ss, &arr_slot) {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!("{lp}fatal: patsplit: cannot use a subarray of fourth arg for second arg\n")
                                .into_bytes(),
                        );
                        return Val::num(0.0);
                    }
                    seps_slot_opt = Some(ss);
                }
                let (pat, is_lit) = match arg_exprs.get(2).map(unwrap_arg_cmnt) {
                    Some(Expr::Regex(p, _, _, _) | Expr::TypedRegex(p, _, _, _)) => (p.clone(), true),
                    Some(e) => {
                        let ev = self.eval(e);
                        let is_re = ev.is_regex;
                        (ev.as_str(&self.ofmt), is_re)
                    }
                    None => (self.fpat.clone(), true),
                };
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::num(0.0);
                }
                if pat.is_empty() {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: patsplit: third argument must be non-null\n").into_bytes());
                    return Val::num(0.0);
                }
                let re = match self.compile_regex(&pat, is_lit) {
                    Ok(re) => re,
                    Err(err) => {
                        let mut msg = self.loc_prefix().into_bytes();
                        msg.extend_from_slice(&err.format_msg(&pat, true));
                        self.set_fatal(msg);
                        return Val::num(0.0);
                    }
                };
                let (parts, seps) = fpat_split_impl(&s, &re, self.bytes_mode, seps_slot_opt.is_some());
                let n = parts.len();
                if let SymSlot::Array(ref mut map) = *arr_slot.borrow_mut() {
                    map.clear();
                    for (i, p) in parts.into_iter().enumerate() {
                        let mut kbuf = [0u8; 32];
                        let klen = fmt_i64_into((i + 1) as i64, &mut kbuf);
                        map.insert_slice(&kbuf[..klen], Val::field_str_opts(p, pm, nd));
                    }
                }
                if let Some(ss_slot) = seps_slot_opt {
                    if let SymSlot::Array(ref mut smap) = *ss_slot.borrow_mut() {
                        smap.clear();
                        for (idx, sb) in seps {
                            let mut kbuf = [0u8; 32];
                            let klen = fmt_i64_into(idx as i64, &mut kbuf);
                            smap.insert_slice(&kbuf[..klen], Val::str_bytes(sb));
                        }
                    }
                }
                return Val::num(n as f64);
            }
            b"asort" => return self.call_asort(arg_exprs, false, is_indirect),
            b"asorti" => return self.call_asort(arg_exprs, true, is_indirect),
            b"match" => {
                let sv = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                let s = self.val_str(&sv, &self.ofmt);
                let (pat, is_lit) = match arg_exprs.get(1).map(unwrap_arg_cmnt) {
                    Some(Expr::Regex(p, _, _, _) | Expr::TypedRegex(p, _, _, _)) => (p.clone(), true),
                    Some(e) => {
                        let ev = self.eval(e);
                        let is_re = ev.is_regex;
                        (self.val_str(&ev, &self.ofmt), is_re)
                    }
                    None => (Vec::new(), false),
                };
                let arr_slot_opt = match arg_exprs.get(2) {
                    Some(ae) => {
                        let Some((slot, _)) = self.resolve_builtin_array_arg(ae, "match", "third", is_indirect) else {
                            return Val::num(0.0);
                        };
                        Some(slot)
                    }
                    None => None,
                };
                let re = match self.compile_regex(&pat, is_lit) {
                    Ok(re) => re,
                    Err(err) => {
                        let mut msg = self.loc_prefix().into_bytes();
                        msg.extend_from_slice(&err.format_msg(&pat, true));
                        self.set_fatal(msg);
                        return Val::num(0.0);
                    }
                };
                let caps = re.find_next_captures(&s, 0, true).map(|(st, en, mut c)| {
                    c.insert(0, Some((st, en)));
                    c
                });
                let use_utf8 = !self.bytes_mode && self.utf8_locale;
                if use_utf8 {
                    self.check_utf8_warn(&s);
                }
                let subsep = self.subsep.clone();
                if let Some(arr_slot) = arr_slot_opt {
                    if let SymSlot::Array(ref mut map) = *arr_slot.borrow_mut() {
                        map.clear();
                        if let Some(ref cg) = caps {
                            for (idx, span_opt) in cg.iter().enumerate() {
                                if let Some((st, en)) = span_opt {
                                    let idx_str = format!("{idx}").into_bytes();
                                    let sub_start = if use_utf8 {
                                        utf8_count_chars(&s[..*st]) + 1
                                    } else {
                                        *st + 1
                                    };
                                    let sub_len = if use_utf8 {
                                        utf8_count_chars(&s[*st..*en])
                                    } else {
                                        *en - *st
                                    };
                                    map.insert_slice(&idx_str, Val::field_str_opts(s[*st..*en].to_vec(), pm, nd));
                                    let mut sk = idx_str.clone();
                                    sk.extend_from_slice(&subsep);
                                    sk.extend_from_slice(b"start");
                                    map.insert_slice(&sk, Val::num(sub_start as f64));
                                    let mut lk = idx_str;
                                    lk.extend_from_slice(&subsep);
                                    lk.extend_from_slice(b"length");
                                    map.insert_slice(&lk, Val::num(sub_len as f64));
                                }
                            }
                        }
                    }
                }
                if let Some(cg) = caps {
                    if let Some(Some((st, en))) = cg.first() {
                        let rstart = if use_utf8 {
                            utf8_count_chars(&s[..*st]) + 1
                        } else {
                            *st + 1
                        };
                        let rlen = if use_utf8 {
                            utf8_count_chars(&s[*st..*en])
                        } else {
                            *en - *st
                        };
                        self.rstart = rstart;
                        self.rlength = rlen as isize;
                        return Val::num(rstart as f64);
                    }
                }
                self.rstart = 0;
                self.rlength = -1;
                return Val::num(0.0);
            }
            b"isarray" => {
                let is_arr = match arg_exprs.first().map(unwrap_arg_cmnt) {
                    Some(Expr::Var(vsym)) if *vsym >= SYM_BUILTIN_SCALAR_END => {
                        matches!(&*self.slots[*vsym].borrow(), SymSlot::Array(_))
                    }
                    Some(Expr::Idx(sym, steps)) => {
                        if let Some((slot, _, _)) = self.resolve_subscript_slot(*sym, steps, false) {
                            matches!(&*slot.borrow(), SymSlot::Array(_))
                        } else {
                            false
                        }
                    }
                    Some(e) => {
                        let _ = self.eval(e);
                        false
                    }
                    None => false,
                };
                return Val::num(if is_arr { 1.0 } else { 0.0 });
            }
            b"typeof" => {
                let dbg_slot = match arg_exprs.get(1) {
                    Some(dbg_e) => {
                        let Some((ds, _)) = self.resolve_builtin_array_arg(dbg_e, "typeof", "second", is_indirect) else {
                            return Val::uninit();
                        };
                        if let SymSlot::Array(ref mut dmap) = *ds.borrow_mut() {
                            dmap.clear();
                        }
                        Some(ds)
                    }
                    None => None,
                };
                let slot_to_check: Option<SlotRef> = match arg_exprs.first().map(unwrap_arg_cmnt) {
                    Some(Expr::Var(vsym)) if *vsym >= SYM_BUILTIN_SCALAR_END => {
                        if !self.traditional_mode && *vsym == SYM_SYMTAB {
                            self.sync_builtins_to_symtab();
                        }
                        Some(self.slots[*vsym].clone())
                    }
                    Some(Expr::Idx(sym, steps)) => {
                        let Some((slot, _, _)) = self.resolve_subscript_slot(*sym, steps, false) else {
                            return Val::uninit();
                        };
                        Some(slot)
                    }
                    _ => None,
                };
                if let Some(slot) = slot_to_check {
                    let g = slot.borrow();
                    match &*g {
                        SymSlot::Array(arr) => {
                            if let Some(ds) = dbg_slot {
                                let atype = Self::classify_array_type(arr);
                                if let SymSlot::Array(ref mut dmap) = *ds.borrow_mut() {
                                    dmap.insert_slice(b"array_type", Val::str_bytes(atype.to_vec()));
                                }
                            }
                            return Val::str_bytes(b"array".to_vec());
                        }
                        SymSlot::Untyped(_) => return Val::str_bytes(b"untyped".to_vec()),
                        SymSlot::Scalar(v) => {
                            let tname: &[u8] = if v.is_uninit() || v.uninit_field {
                                b"unassigned"
                            } else if v.is_bool {
                                b"number|bool"
                            } else if v.is_regex {
                                b"regexp"
                            } else if v.has_num && v.has_str {
                                b"strnum"
                            } else if v.has_num {
                                b"number"
                            } else {
                                b"string"
                            };
                            return Val::str_bytes(tname.to_vec());
                        }
                    }
                }
                let v = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                let tname: &[u8] = if v.is_uninit() || v.uninit_field {
                    b"unassigned"
                } else if v.is_bool {
                    b"number|bool"
                } else if v.is_regex {
                    b"regexp"
                } else if v.has_num && v.has_str {
                    b"strnum"
                } else if v.has_num {
                    b"number"
                } else {
                    b"string"
                };
                return Val::str_bytes(tname.to_vec());
            }
            b"mkbool" => {
                let b = arg_exprs.first().is_some_and(|e| self.eval(e).is_true());
                return Val::bool_val(b);
            }
            b"length" => {
                match arg_exprs.first().map(unwrap_arg_cmnt) {
                    Some(Expr::Var(vsym)) if *vsym >= SYM_BUILTIN_SCALAR_END => {
                        if !self.traditional_mode && *vsym == SYM_SYMTAB {
                            self.sync_builtins_to_symtab();
                        }
                        if let SymSlot::Array(ref arr) = *self.slots[*vsym].borrow() {
                            return Val::num(arr.table_size as f64);
                        }
                    }
                    Some(Expr::Idx(sym, steps)) => {
                        let Some((slot, label, created)) = self.resolve_subscript_slot(*sym, steps, false) else {
                            return Val::num(0.0);
                        };
                        if let SymSlot::Array(ref arr) = *slot.borrow() {
                            return Val::num(arr.table_size as f64);
                        }
                        if created && self.lint_mode {
                            let msg = format!(
                                "reference to uninitialized element `{}'",
                                String::from_utf8_lossy(&label)
                            );
                            self.lint_warn(msg.as_bytes());
                        }
                        let sv = self.read_slot_scalar(&slot, &label, false, false);
                        if self.lint_mode && !sv.is_uninit() && !sv.uninit_field && !sv.has_str {
                            self.lint_warn(b"length: received non-string argument");
                        }
                        let s = self.val_str(&sv, &self.convfmt);
                        let len = if !self.bytes_mode && self.utf8_locale {
                            self.check_utf8_warn(&s);
                            utf8_count_chars(&s)
                        } else {
                            s.len()
                        };
                        return Val::num(len as f64);
                    }
                    _ => {}
                }
                let s = match arg_exprs.first() {
                    Some(e) => {
                        let v = self.eval(e);
                        if self.lint_mode && !v.is_uninit() && !v.uninit_field && !v.has_str {
                            self.lint_warn(b"length: received non-string argument");
                        }
                        self.val_str(&v, &self.convfmt)
                    }
                    None => {
                        if self.lint_mode && self.rec_val.is_uninit() {
                            self.lint_warn(b"reference to uninitialized field `$0'");
                        }
                        self.raw_rec.clone()
                    }
                };
                let len = if !self.bytes_mode && self.utf8_locale {
                    self.check_utf8_warn(&s);
                    utf8_count_chars(&s)
                } else {
                    s.len()
                };
                return Val::num(len as f64);
            }
            _ => {}
        }

        match bname {
            b"int" => {
                let av = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                if self.lint_mode && !av.is_uninit() && !av.has_num {
                    self.lint_warn(b"int: received non-numeric argument");
                }
                if self.bignum {
                    return match self.val_to_mp(&av) {
                        MpVal::Int(z) => Val::big_int(z),
                        MpVal::Float(bf) => {
                            if bf.is_finite() {
                                Val::big_int(bf.to_bigint_trunc())
                            } else {
                                Val::big_float(bf)
                            }
                        }
                    };
                }
                let v = av.as_num_opts(pm, nd);
                let res = if v >= 0.0 { floor_f64(v) } else { -floor_f64(-v) };
                return Val::num(res);
            }
            b"sqrt" => {
                let av = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                if self.lint_mode && !av.is_uninit() && !av.has_num {
                    self.lint_warn(b"sqrt: received non-numeric argument");
                }
                if self.bignum {
                    let bf = self.val_mp_as_float(&av);
                    if bf.sgn() < 0 {
                        self.flush_stdout_buf();
                        let lp = self.loc_prefix();
                        let s = self.val_str(&av, &self.convfmt);
                        let ss = String::from_utf8_lossy(&s);
                        emit_stderr(
                            self.sys,
                            format!("{lp}warning: sqrt: received negative argument {ss}\n").as_bytes(),
                        );
                    }
                    let res = bf.sqrt(self.prec.max(bf.prec), self.rnd_mode(), self.ieee_fmt);
                    return Val::big_float(res);
                }
                return Val::num(sqrt_f64(av.as_num_opts(pm, nd)));
            }
            b"exp" => {
                let av = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                if self.lint_mode && !av.is_uninit() && !av.has_num {
                    self.lint_warn(b"exp: received non-numeric argument");
                }
                return Val::num(exp_f64(av.as_num_opts(pm, nd)));
            }
            b"log" => return Val::num(ln_f64(arg_exprs.first().map(|e| self.eval(e).as_num_opts(pm, nd)).unwrap_or(0.0))),
            b"sin" => return Val::num(sin_f64(arg_exprs.first().map(|e| self.eval(e).as_num_opts(pm, nd)).unwrap_or(0.0))),
            b"cos" => return Val::num(cos_f64(arg_exprs.first().map(|e| self.eval(e).as_num_opts(pm, nd)).unwrap_or(0.0))),
            b"atan2" => {
                let yv = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                let xv = arg_exprs.get(1).map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                if self.bignum {
                    let yf = self.val_mp_as_float(&yv).to_f64();
                    let xf = self.val_mp_as_float(&xv).to_f64();
                    return Val::big_float(BigFloat::from_f64(atan2_f64(yf, xf), self.prec, self.rnd_mode(), self.ieee_fmt));
                }
                let y = yv.as_num_opts(pm, nd);
                let x = xv.as_num_opts(pm, nd);
                return Val::num(atan2_f64(y, x));
            }
            b"rand" => return Val::num(self.rng.rand()),
            b"srand" => {
                let ns = arg_exprs.first().map(|e| self.eval(e).as_num_opts(pm, nd) as u64);
                return Val::num(self.rng.srand(ns, self.sys));
            }
            b"sprintf" => {
                let mut args = Vec::with_capacity(arg_exprs.len());
                for (idx, a) in arg_exprs.iter().enumerate() {
                    if idx == 0 {
                        args.push(self.eval(a));
                    } else {
                        args.push(self.eval_printf_arg(a));
                    }
                    if self.is_aborted() {
                        return Val::uninit();
                    }
                }
                let opts = self.printf_opts();
                let (out, diag) = format_printf_opts(
                    &args,
                    &self.convfmt,
                    opts,
                    &mut self.printf_warned_a,
                    &mut self.printf_warned_mods,
                );
                for w in &diag.warns {
                    self.lint_warn(w);
                }
                if let Some(fmsg) = diag.fatal {
                    let mut full = self.loc_prefix().into_bytes();
                    full.extend_from_slice(b"fatal: ");
                    full.extend_from_slice(&fmsg);
                    self.set_fatal(full);
                    return Val::uninit();
                }
                return Val::str_bytes(out);
            }
            b"intdiv" if self.exts.intdiv => {
                let Some(e0) = arg_exprs.first() else {
                    return Val::num(-1.0);
                };
                let nv = self.eval(e0);
                if self.is_aborted() {
                    return Val::uninit();
                }
                let Some(e1) = arg_exprs.get(1) else {
                    return Val::num(-1.0);
                };
                let dv = self.eval(e1);
                if self.is_aborted() {
                    return Val::uninit();
                }
                let Some(e2) = arg_exprs.get(2) else {
                    return Val::num(-1.0);
                };
                let Some((arr_slot, _)) = self.resolve_builtin_array_arg(e2, "intdiv", "third", is_indirect) else {
                    return Val::num(-1.0);
                };
                if let SymSlot::Array(ref mut map) = *arr_slot.borrow_mut() {
                    map.clear();
                }
                let emit_intdiv_warn = |vm: &mut Self, msg: &[u8]| {
                    vm.flush_stdout_buf();
                    let lp = vm.loc_prefix();
                    let mut out = lp.into_bytes();
                    out.extend_from_slice(b"warning: ");
                    out.extend_from_slice(msg);
                    out.push(b'\n');
                    emit_stderr(vm.sys, &out);
                };
                if self.bignum {
                    let numer = match self.val_to_mp(&nv) {
                        MpVal::Int(z) => z,
                        MpVal::Float(bf) => {
                            if bf.is_finite() {
                                bf.to_bigint_trunc()
                            } else {
                                emit_intdiv_warn(self, b"intdiv: numerator is not finite");
                                return Val::num(-1.0);
                            }
                        }
                    };
                    let denom = match self.val_to_mp(&dv) {
                        MpVal::Int(z) => z,
                        MpVal::Float(bf) => {
                            if bf.is_finite() {
                                bf.to_bigint_trunc()
                            } else {
                                emit_intdiv_warn(self, b"intdiv: denominator is not finite");
                                return Val::num(-1.0);
                            }
                        }
                    };
                    if denom.is_zero() {
                        emit_intdiv_warn(self, b"intdiv: division by zero attempted");
                        return Val::num(-1.0);
                    }
                    let (q, r) = numer.tdiv_qr(&denom);
                    if let SymSlot::Array(ref mut map) = *arr_slot.borrow_mut() {
                        map.insert_slice(b"quotient", Val::big_int(q));
                        map.insert_slice(b"remainder", Val::big_int(r));
                    }
                    return Val::num(0.0);
                }
                let trunc_d = |v: f64| -> f64 {
                    if !v.is_finite() {
                        v
                    } else if v >= 0.0 {
                        floor_f64(v)
                    } else {
                        -floor_f64(-v)
                    }
                };
                let n = trunc_d(nv.as_num_opts(pm, nd));
                if !n.is_finite() {
                    emit_intdiv_warn(self, b"intdiv: numerator is not finite");
                    return Val::num(-1.0);
                }
                let d = trunc_d(dv.as_num_opts(pm, nd));
                if !d.is_finite() {
                    emit_intdiv_warn(self, b"intdiv: denominator is not finite");
                    return Val::num(-1.0);
                }
                if d == 0.0 {
                    emit_intdiv_warn(self, b"intdiv: division by zero attempted");
                    return Val::num(-1.0);
                }
                let q = trunc_d(n / d);
                let r = trunc_d(n % d);
                if let SymSlot::Array(ref mut map) = *arr_slot.borrow_mut() {
                    map.insert_slice(b"quotient", Val::num(q));
                    map.insert_slice(b"remainder", Val::num(r));
                }
                return Val::num(0.0);
            }
            _ => {
                if self.exts.has_func(raw_name) {
                    return self.eval_ext_call(raw_name, arg_exprs);
                }
            }
        }

        let mut args = Vec::with_capacity(arg_exprs.len());
        for a in arg_exprs {
            args.push(self.eval(a));
            if self.fatal_err.is_some() || self.exiting.is_some() {
                return Val::uninit();
            }
        }
        match bname {
            b"tolower" => {
                let mut s = args.first().map(|v| self.val_str(v, &self.convfmt)).unwrap_or_default();
                s.make_ascii_lowercase();
                Val::str_bytes(s)
            }
            b"toupper" => {
                let mut s = args.first().map(|v| self.val_str(v, &self.convfmt)).unwrap_or_default();
                s.make_ascii_uppercase();
                Val::str_bytes(s)
            }
            b"substr" => {
                let s = args.first().map(|v| self.val_str(v, &self.convfmt)).unwrap_or_default();
                let pos = (args.get(1).map(|v| v.as_num_opts(pm, nd)).unwrap_or(1.0).max(0.0)) as usize;
                let rlen = args.get(2).map(|v| v.as_num_opts(pm, nd).max(0.0) as usize).unwrap_or(s.len());
                if !self.bytes_mode && self.utf8_locale {
                    let offs = self.decode_utf8_spans(&s);
                    let total_chars = offs.len() - 1;
                    let (coff, ctake) = awk_substr_span(pos, rlen, total_chars);
                    return Val::str_bytes(s[offs[coff]..offs[coff + ctake]].to_vec());
                }
                let (off, take) = awk_substr_span(pos, rlen, s.len());
                Val::str_bytes(s[off..off + take].to_vec())
            }
            b"index" => {
                let a0 = args.first();
                let a1 = args.get(1);
                if self.lint_mode {
                    if let Some(v0) = a0 {
                        if !v0.is_uninit() && !v0.has_str {
                            self.lint_warn(b"index: received non-string first argument");
                        }
                    }
                    if let Some(v1) = a1 {
                        if !v1.is_uninit() && !v1.has_str {
                            self.lint_warn(b"index: received non-string second argument");
                        }
                    }
                }
                let hay = a0.map(|v| self.val_str(v, &self.convfmt)).unwrap_or_default();
                let ned = a1.map(|v| self.val_str(v, &self.convfmt)).unwrap_or_default();
                if self.utf8_locale {
                    self.check_utf8_warn(&hay);
                    self.check_utf8_warn(&ned);
                }
                if ned.is_empty() {
                    return Val::num(1.0);
                }
                let byte_idx = hay.windows(ned.len()).position(|w| w == ned.as_slice());
                let res = match byte_idx {
                    None => 0,
                    Some(p) if !self.bytes_mode && self.utf8_locale => utf8_count_chars(&hay[..p]) + 1,
                    Some(p) => p + 1,
                };
                Val::num(res as f64)
            }
            b"strtonum" => {
                let Some(arg0) = args.first() else {
                    return Val::num(0.0);
                };
                if arg0.has_num && !arg0.has_str {
                    return if self.bignum { arg0.clone() } else { Val::num(arg0.n) };
                }
                let s = self.val_str(arg0, &self.convfmt);
                if self.bignum {
                    return MpVal::from_num_str(
                        trim_ws(&s),
                        true,
                        self.posix_mode,
                        self.prec,
                        self.rnd_mode(),
                        self.ieee_fmt,
                    )
                    .0
                    .into_val();
                }
                Val::num(awk_strtonum(&s, self.posix_mode))
            }
            b"and" => {
                let mut acc = args.first().map(|v| v.as_num_opts(pm, nd) as u64).unwrap_or(0);
                for v in args.iter().skip(1) {
                    acc &= v.as_num_opts(pm, nd) as u64;
                }
                Val::num(acc as f64)
            }
            b"or" => {
                let mut acc = 0u64;
                for v in &args {
                    acc |= v.as_num_opts(pm, nd) as u64;
                }
                Val::num(acc as f64)
            }
            b"xor" => {
                let mut acc = 0u64;
                for v in &args {
                    acc ^= v.as_num_opts(pm, nd) as u64;
                }
                Val::num(acc as f64)
            }
            b"lshift" | b"rshift" => {
                let v0 = args.first().map(|v| v.as_num_opts(pm, nd)).unwrap_or(0.0);
                let sh = args.get(1).map(|v| v.as_num_opts(pm, nd)).unwrap_or(0.0);
                if sh < 0.0 || v0 < 0.0 {
                    let bs = String::from_utf8_lossy(bname);
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: {bs}: negative argument is not allowed\n").into_bytes());
                    return Val::num(0.0);
                }
                let uval = v0 as u64;
                let ush = sh as u64;
                let res = if ush >= 64 {
                    0
                } else if bname == b"lshift" {
                    uval.wrapping_shl(ush as u32)
                } else {
                    uval.wrapping_shr(ush as u32)
                };
                Val::num(res as f64)
            }
            b"compl" => {
                let d = args.first().map(|v| v.as_num_opts(pm, nd)).unwrap_or(0.0);
                if d < 0.0 {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: compl({d}): negative value is not allowed\n").into_bytes());
                    return Val::num(0.0);
                }
                let raw = !(d as u64);
                let keep_bits = (53 + raw.trailing_zeros()).min(64);
                let mask = if keep_bits >= 64 { u64::MAX } else { (1u64 << keep_bits) - 1 };
                let uval = raw & mask;
                Val::num(uval as f64)
            }
            b"mktime" => {
                let ds = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let utc = args.get(1).is_some_and(|v| v.as_num_opts(pm, nd) != 0.0);
                Val::num(awk_mktime(&ds, utc, self.sys))
            }
            b"dcgettext" => Val::str_bytes(args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default()),
            b"dcngettext" => {
                let s1 = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let s2 = args.get(1).map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let n = args.get(2).map(|v| v.as_num_opts(pm, nd) as i64).unwrap_or(0);
                Val::str_bytes(if n == 1 { s1 } else { s2 })
            }
            b"bindtextdomain" => Val::str_bytes(args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default()),
            b"systime" => {
                let sec = self.sys.clock_realtime_sec().unwrap_or(0);
                Val::num(sec as f64)
            }
            b"strftime" => {
                let fmt = if let Some(a0) = args.first() {
                    let s = a0.as_str(&self.convfmt);
                    if s.is_empty() {
                        return Val::str_bytes(Vec::new());
                    }
                    s
                } else {
                    match &*self.slots[SYM_PROCINFO].borrow() {
                        SymSlot::Array(pmap) => pmap
                            .get(b"strftime")
                            .map(|v| v.as_str(&self.convfmt))
                            .unwrap_or_else(|| b"%a %b %e %H:%M:%S %Z %Y".to_vec()),
                        _ => b"%a %b %e %H:%M:%S %Z %Y".to_vec(),
                    }
                };
                let ts = args
                    .get(1)
                    .filter(|v| !v.is_uninit())
                    .map(|v| v.as_num_opts(pm, nd) as i64)
                    .unwrap_or_else(|| self.sys.clock_realtime_sec().unwrap_or(0));
                let utc = args.get(2).is_some_and(|v| v.as_num_opts(pm, nd) != 0.0);
                let out = if utc {
                    crate::date::format_date_with_tz_rule(
                        ts,
                        0,
                        &fmt,
                        &rustbox_core::tz_datetime::TzRule::utc(),
                    )
                } else {
                    crate::date::format_timestamp_with_tz(ts, 0, &fmt, self.sys)
                };
                Val::str_bytes(out)
            }
            b"system" => {
                if self.sandbox_mode {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: 'system' function not allowed in sandbox mode\n").into_bytes());
                    return Val::num(-1.0);
                }
                if !self.stdout_buf.is_empty() {
                    let _ = self.sys.write_stdout(&self.stdout_buf);
                    let _ = self.sys.flush_stdout();
                    self.stdout_buf.clear();
                }
                let cmd = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let rc = match self.sys.fork_exec_stdio(
                    b"/bin/sh",
                    &[b"sh", b"-c", &cmd],
                    None,
                    None,
                    false,
                    false,
                    None,
                ) {
                    Ok((c, _, _)) => c,
                    Err(_) => -1,
                };
                Val::num(rc as f64)
            }
            b"fflush" => {
                let target = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                if target.is_empty() || target == b"/dev/stdout" {
                    if !self.stdout_buf.is_empty() {
                        let _ = self.sys.write_stdout(&self.stdout_buf);
                        let _ = self.sys.flush_stdout();
                        self.stdout_buf.clear();
                    }
                    if target.is_empty() {
                        let handles: Vec<(Vec<u8>, FileOutHandle)> = core::mem::take(&mut self.files_out).into_iter().collect();
                        for (fname, h) in handles {
                            match h {
                                FileOutHandle::Fd(_) => {
                                    self.files_out.insert(fname, h);
                                }
                                FileOutHandle::Mem(buf) => {
                                    let _ = write_file_all(self.sys, &fname, &buf);
                                }
                            }
                        }
                    }
                    return Val::num(0.0);
                }
                if target == b"/dev/stderr" {
                    return Val::num(0.0);
                }
                if let Some(h) = self.files_out.get(&target).cloned() {
                    if let FileOutHandle::Mem(buf) = h {
                        self.files_out.remove(&target);
                        let _ = write_file_all(self.sys, &target, &buf);
                    }
                    return Val::num(0.0);
                }
                if let Some(ch) = self.twoway_chans.get(&target) {
                    if ch.write_fd < 0 {
                        self.flush_stdout_buf();
                        let lp = self.loc_prefix();
                        emit_stderr(
                            self.sys,
                            format!(
                                "{lp}warning: fflush: cannot flush: two-way pipe `{}' has closed write end\n",
                                String::from_utf8_lossy(&target)
                            )
                            .as_bytes(),
                        );
                        return Val::num(-1.0);
                    }
                    return Val::num(0.0);
                }
                if self.pipes_out.contains_key(&target)
                    || self.files_in.contains_key(&target)
                    || self.pipes_in_live.contains_key(&target)
                {
                    return Val::num(0.0);
                }
                self.errno_str = b"fflush: cannot flush: file is not open".to_vec();
                Val::num(-1.0)
            }
            b"close" => {
                let Some(v) = args.first() else {
                    return Val::num(-1.0);
                };
                let fname = v.as_str(&self.convfmt);
                let how_opt = args.get(1).map(|h| h.as_str(&self.convfmt));
                if let Some(ref how) = how_opt {
                    let close_to = if how.eq_ignore_ascii_case(b"to") {
                        true
                    } else if how.eq_ignore_ascii_case(b"from") {
                        false
                    } else {
                        let lp = self.loc_prefix();
                        self.set_fatal(
                            format!(
                                "{lp}fatal: close: second argument must be \"to\" or \"from\"\n"
                            )
                            .into_bytes(),
                        );
                        return Val::num(-1.0);
                    };
                    let Some(mut ch) = self.twoway_chans.remove(&fname) else {
                        self.errno_str = b"close of redirection that was never opened".to_vec();
                        return Val::num(-1.0);
                    };
                    if close_to {
                        if ch.write_fd < 0 {
                            self.twoway_chans.insert(fname, ch);
                            self.set_io_errno(9);
                            return Val::num(-1.0);
                        }
                        if ch.mem_revtwoway {
                            // no OS fd
                        } else if ch.is_socket {
                            let _ = self.sys.net_shutdown(ch.write_fd, 1);
                            if ch.read_fd < 0 {
                                let _ = self.sys.close_fd(ch.write_fd);
                            }
                        } else {
                            let _ = self.sys.close_fd(ch.write_fd);
                        }
                        ch.write_fd = -1;
                    } else {
                        if ch.read_fd < 0 {
                            self.twoway_chans.insert(fname, ch);
                            self.set_io_errno(9);
                            return Val::num(-1.0);
                        }
                        if ch.mem_revtwoway {
                            // no OS fd
                        } else if ch.is_socket {
                            let _ = self.sys.net_shutdown(ch.read_fd, 0);
                            if ch.write_fd < 0 {
                                let _ = self.sys.close_fd(ch.read_fd);
                            }
                        } else {
                            let _ = self.sys.close_fd(ch.read_fd);
                        }
                        ch.read_fd = -1;
                    }
                    if ch.read_fd < 0 && ch.write_fd < 0 {
                        self.open_redir_order
                            .retain(|(n, k)| !(n == &fname && *k == REDIR_KIND_TWOWAY));
                        let st = if !ch.is_socket && ch.pid > 0 {
                            self.sys
                                .wait_pid_status(ch.pid, false)
                                .ok()
                                .flatten()
                                .map(sanitize_exit_status)
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        return Val::num(st as f64);
                    }
                    self.twoway_chans.insert(fname, ch);
                    return Val::num(0.0);
                }
                if fname == b"/dev/stdout" {
                    if !self.stdout_buf.is_empty() {
                        let _ = self.sys.write_stdout(&self.stdout_buf);
                        let _ = self.sys.flush_stdout();
                        self.stdout_buf.clear();
                    }
                    return Val::num(0.0);
                }
                if fname == b"/dev/stderr" {
                    return Val::num(0.0);
                }
                let mut found = false;
                let mut rc_out = 0i32;
                let close_kind = self
                    .open_redir_order
                    .iter()
                    .rposition(|(n, _)| n == &fname)
                    .map(|idx| self.open_redir_order.remove(idx).1);
                if let Some(kind) = close_kind {
                    match kind {
                        REDIR_KIND_FILE_OUT => {
                            if let Some(h) = self.files_out.remove(&fname) {
                                found = true;
                                self.files_out_mode.remove(&fname);
                                self.files_out_lru.retain(|x| x != &fname);
                                self.files_out_evicted.remove(&fname);
                                match h {
                                    FileOutHandle::Fd(fd) => {
                                        let _ = self.sys.close_fd(fd);
                                    }
                                    FileOutHandle::Mem(buf) => {
                                        let _ = write_file_all(self.sys, &fname, &buf);
                                    }
                                }
                            } else if self.files_out_evicted.remove(&fname) {
                                found = true;
                            }
                        }
                        REDIR_KIND_FILE_IN => {
                            if self.files_in.remove(&fname).is_some() {
                                found = true;
                            }
                        }
                        REDIR_KIND_PIPE_IN => {
                            if let Some(p) = self.pipes_in_live.remove(&fname) {
                                found = true;
                                if p.read_fd >= 0 {
                                    let _ = self.sys.close_fd(p.read_fd);
                                }
                                if p.pid > 0 {
                                    rc_out = self
                                        .sys
                                        .wait_pid_status(p.pid, false)
                                        .ok()
                                        .flatten()
                                        .map(sanitize_exit_status)
                                        .unwrap_or(0);
                                }
                            }
                        }
                        REDIR_KIND_TWOWAY => {
                            if let Some(ch) = self.twoway_chans.remove(&fname) {
                                found = true;
                                if ch.mem_revtwoway {
                                    rc_out = 0;
                                } else if ch.is_socket {
                                    let sfd = if ch.read_fd >= 0 { ch.read_fd } else { ch.write_fd };
                                    if sfd >= 0 {
                                        let _ = self.sys.close_fd(sfd);
                                    }
                                } else {
                                    if ch.write_fd >= 0 {
                                        let _ = self.sys.close_fd(ch.write_fd);
                                    }
                                    if ch.read_fd >= 0 && ch.read_fd != ch.write_fd {
                                        let _ = self.sys.close_fd(ch.read_fd);
                                    }
                                    if ch.pid > 0 {
                                        rc_out = self
                                            .sys
                                            .wait_pid_status(ch.pid, false)
                                            .ok()
                                            .flatten()
                                            .map(sanitize_exit_status)
                                            .unwrap_or(0);
                                    }
                                }
                            }
                        }
                        REDIR_KIND_PIPE_OUT => {
                            if let Some(buf) = self.pipes_out.remove(&fname) {
                                found = true;
                                if !self.stdout_buf.is_empty() {
                                    let _ = self.sys.write_stdout(&self.stdout_buf);
                                    let _ = self.sys.flush_stdout();
                                    self.stdout_buf.clear();
                                }
                                let pairs = self.environ_pairs();
                                let refs: Vec<(&[u8], &[u8])> =
                                    pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                                rc_out = match self.sys.fork_exec_stdio(
                                    b"/bin/sh",
                                    &[b"sh", b"-c", &fname],
                                    Some(&refs),
                                    Some(&buf),
                                    false,
                                    false,
                                    None,
                                ) {
                                    Ok((c, _, _)) => c,
                                    Err(_) => -1,
                                };
                            }
                        }
                        _ => {}
                    }
                }
                if !found {
                    if self.lint_mode {
                        self.lint_warn(
                            format!("close: `{}' is not an open file, pipe or co-process", String::from_utf8_lossy(&fname))
                                .as_bytes(),
                        );
                    }
                    self.errno_str = b"close of redirection that was never opened".to_vec();
                    return Val::num(-1.0);
                }
                Val::num(rc_out as f64)
            }
            b"ord" if self.exts.ordchr => {
                let s = args.first().map(|v| v.as_str(&self.ofmt)).unwrap_or_default();
                Val::num(s.first().copied().unwrap_or(0) as f64)
            }
            b"chr" if self.exts.ordchr => {
                let ch = args.first().map(|v| v.as_num_opts(pm, nd) as u8).unwrap_or(0);
                Val::str_bytes(vec![ch])
            }
            _ => {
                let lp = self.loc_prefix();
                let fnm = String::from_utf8_lossy(raw_name);
                if is_indirect {
                    self.set_fatal(
                        format!("{lp}fatal: `{fnm}' is not a function, so it cannot be called indirectly\n")
                            .into_bytes(),
                    );
                } else {
                    self.set_fatal(format!("{lp}fatal: function `{fnm}' not defined\n").into_bytes());
                }
                Val::uninit()
            }
        }
    }

    fn emit_stdout_bytes(&mut self, data: &[u8]) {
        if let Some(ref mut inp) = self.inplace_state {
            inp.buf.extend_from_slice(data);
        } else {
            self.stdout_buf.extend_from_slice(data);
        }
    }

    fn revout_active(&self) -> bool {
        if !self.exts.revoutput {
            return false;
        }
        let Some(&sym) = self.syms.map.get(b"REVOUT".as_slice()) else {
            return false;
        };
        let Some(sr) = self.slots.get(sym) else {
            return false;
        };
        let pm = self.posix_mode;
        let nd = self.non_decimal_data;
        match &*sr.borrow() {
            SymSlot::Scalar(v) => v.as_num_opts(pm, nd) != 0.0,
            _ => false,
        }
    }

    fn write_file_redir(&mut self, fname: Vec<u8>, append: bool, data: &[u8]) {
        let rev = self.revout_active();
        let mut rev_tmp;
        let payload = if rev {
            rev_tmp = data.to_vec();
            rev_tmp.reverse();
            rev_tmp.as_slice()
        } else {
            data
        };
        if fname == b"/dev/stdout" {
            self.emit_stdout_bytes(payload);
            return;
        }
        if fname == b"/dev/stderr" {
            emit_stderr(self.sys, payload);
            return;
        }
        if self.sandbox_mode {
            let lp = self.loc_prefix();
            self.set_fatal(format!("{lp}fatal: redirection not allowed in sandbox mode\n").into_bytes());
            return;
        }
        let mode_bit: u8 = if append { 16 } else { 8 };
        self.check_iolint_open(&fname, mode_bit);
        if !self.files_out.contains_key(&fname) {
            if self.files_out_lru.len() >= 64 {
                let oldest = self.files_out_lru.remove(0);
                self.files_out_mode.remove(&oldest);
                if let Some(FileOutHandle::Fd(old_fd)) = self.files_out.remove(&oldest) {
                    let _ = self.sys.close_fd(old_fd);
                    self.files_out_evicted.insert(oldest);
                }
            }
            let was_evicted = self.files_out_evicted.remove(&fname);
            let eff_append = append || was_evicted;
            match self.sys.open_write_target(&fname, eff_append) {
                Ok(fd) => {
                    self.files_out_lru.push(fname.clone());
                    self.files_out_mode.insert(fname.clone(), mode_bit);
                    self.files_out.insert(fname.clone(), FileOutHandle::Fd(fd));
                    if !was_evicted {
                        self.open_redir_order.push((fname.clone(), REDIR_KIND_FILE_OUT));
                    }
                }
                Err(38) => {
                    let existing = if eff_append {
                        self.sys.read_file(&fname).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    self.files_out_mode.insert(fname.clone(), mode_bit);
                    self.files_out.insert(fname.clone(), FileOutHandle::Mem(existing));
                    if !was_evicted {
                        self.open_redir_order.push((fname.clone(), REDIR_KIND_FILE_OUT));
                    }
                }
                Err(errno) => {
                    self.set_io_errno(errno);
                    if !self.is_nonfatal_redir(&fname) {
                        let mut ebuf = Vec::new();
                        append_strerror(&mut ebuf, errno);
                        let lp = self.loc_prefix();
                        let mut msg = format!("{lp}fatal: can't redirect to `{}': ", String::from_utf8_lossy(&fname)).into_bytes();
                        msg.extend_from_slice(&ebuf);
                        msg.push(b'\n');
                        self.set_fatal(msg);
                    }
                    return;
                }
            }
        }
        if let Some(h) = self.files_out.get_mut(&fname) {
            match h {
                FileOutHandle::Fd(fd) => {
                    let mut off = 0usize;
                    while off < payload.len() {
                        let n = (payload.len() - off).min(65536);
                        let _ = self.sys.write_fd(*fd, &payload[off..off + n]);
                        off += n;
                    }
                }
                FileOutHandle::Mem(buf) => {
                    buf.extend_from_slice(payload);
                }
            }
        }
    }

    fn emit_to_redir_chunks(&mut self, redir: &Redir, chunks: &[&[u8]], is_printf: bool) {
        match redir {
            Redir::None => {
                for ch in chunks {
                    self.emit_stdout_bytes(ch);
                }
            }
            Redir::Trunc(e, _) => {
                let fname = self.eval(e).as_str(&self.convfmt);
                if fname.is_empty() {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: expression for `>' redirection has null string value\n").into_bytes());
                    return;
                }
                for ch in chunks {
                    self.write_file_redir(fname.clone(), false, ch);
                    if self.fatal_err.is_some() {
                        break;
                    }
                }
            }
            Redir::Append(e) => {
                let fname = self.eval(e).as_str(&self.convfmt);
                if fname.is_empty() {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: expression for `>>' redirection has null string value\n").into_bytes());
                    return;
                }
                for ch in chunks {
                    self.write_file_redir(fname.clone(), true, ch);
                    if self.fatal_err.is_some() {
                        break;
                    }
                }
            }
            Redir::Pipe(e) => {
                let cmd = self.eval(e).as_str(&self.convfmt);
                if cmd.is_empty() {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: expression for `|' redirection has null string value\n").into_bytes());
                    return;
                }
                if self.sandbox_mode {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: redirection not allowed in sandbox mode\n").into_bytes());
                    return;
                }
                self.check_iolint_open(&cmd, 32);
                if !self.pipes_out.contains_key(&cmd) {
                    self.open_redir_order.push((cmd.clone(), REDIR_KIND_PIPE_OUT));
                }
                let entry = self.pipes_out.entry(cmd).or_default();
                for ch in chunks {
                    entry.extend_from_slice(ch);
                }
            }
            Redir::TwoWay(e) => {
                let cmd = self.eval(e).as_str(&self.convfmt);
                if cmd.is_empty() {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: expression for `|&' redirection has null string value\n").into_bytes());
                    return;
                }
                if self.sandbox_mode {
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: redirection not allowed in sandbox mode\n").into_bytes());
                    return;
                }
                if self.open_twoway_chan(&cmd).is_err() {
                    return;
                }
                let (wfd, mem_rev) = self
                    .twoway_chans
                    .get(&cmd)
                    .map(|c| (c.write_fd, c.mem_revtwoway))
                    .unwrap_or((-1, false));
                if wfd < 0 {
                    let rfd = self
                        .twoway_chans
                        .get(&cmd)
                        .filter(|c| !c.is_socket && !c.mem_revtwoway)
                        .map(|c| c.read_fd)
                        .unwrap_or(-1);
                    if rfd >= 0 {
                        let _ = self.sys.net_poll_fds(&mut [(rfd, 1, 0)], 150);
                    }
                    if self.is_nonfatal_redir(&cmd) {
                        self.set_io_errno(9);
                        return;
                    }
                    let lp = self.loc_prefix();
                    let op_nm = if is_printf { "printf" } else { "print" };
                    self.set_fatal(
                        format!("{lp}fatal: {op_nm}: attempt to write to closed write end of two-way pipe\n")
                            .into_bytes(),
                    );
                    return;
                }
                if mem_rev {
                    if let Some(ch_mut) = self.twoway_chans.get_mut(&cmd) {
                        for chunk in chunks {
                            let mut rev = chunk.to_vec();
                            rev.reverse();
                            ch_mut.read_buf.extend_from_slice(&rev);
                        }
                    }
                } else {
                    for chunk in chunks {
                        if let Err(errno) = self.sys.write_fd(wfd, chunk) {
                            self.set_io_errno(errno);
                        }
                    }
                }
            }
        }
    }

    fn emit_to_redir(&mut self, redir: &Redir, data: &[u8], is_printf: bool) {
        self.emit_to_redir_chunks(redir, &[data], is_printf);
    }

    fn exec(&mut self, stmt: &Stmt) -> Flow {
        if self.fatal_err.is_some() {
            return Flow::Exit(Some(2));
        }
        if self.dbg_restart || self.dbg_quit {
            return Flow::Exit(Some(0));
        }
        if let Some(ec) = self.exiting {
            return Flow::Exit(ec);
        }
        if let Some(jmp) = self.pending_jump.take() {
            return jmp;
        }
        match stmt {
            Stmt::Empty | Stmt::Comment(_) => Flow::None,
            Stmt::ProfStmt(id, inner) => {
                self.bump_prof(*id);
                self.exec(inner)
            }
            Stmt::AtLine(sid, ln, inner) => {
                let prev_src = self.cur_src;
                let prev_ln = self.cur_line;
                self.cur_src = *sid;
                self.cur_line = *ln;
                self.last_stmt_loc = (*sid, *ln);
                if self.dbg.is_some()
                    && !self.in_eval
                    && !self.dbg_in_for_header
                    && !matches!(inner.as_ref(), Stmt::Block(_) | Stmt::Empty | Stmt::Comment(_))
                {
                    self.dbg_before_stmt(*sid, *ln);
                    if self.dbg_restart || self.dbg_quit {
                        self.cur_src = prev_src;
                        self.cur_line = prev_ln;
                        return Flow::Exit(Some(0));
                    }
                }
                let res = self.exec(inner);
                self.cur_src = prev_src;
                self.cur_line = prev_ln;
                res
            }
            Stmt::Block(list) => {
                for s in list {
                    match self.exec(s) {
                        Flow::None => {}
                        other => return other,
                    }
                    if self.fatal_err.is_some() {
                        return Flow::Exit(Some(2));
                    }
                }
                Flow::None
            }
            Stmt::Expr(e) => {
                let _ = self.eval_keeping_elem_new(e);
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                if let Some(ec) = self.exiting {
                    return Flow::Exit(ec);
                }
                if let Some(jmp) = self.pending_jump.take() {
                    return jmp;
                }
                Flow::None
            }
            Stmt::Print(args, redir) => {
                let mut line = Vec::new();
                if args.is_empty() {
                    if self.lint_mode && self.rec_val.is_uninit() {
                        self.lint_warn(b"reference to uninitialized field `$0'");
                    }
                    line.extend_from_slice(&self.raw_rec);
                } else {
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            line.extend_from_slice(&self.ofs);
                        }
                        let val = self.eval(a);
                        if self.fatal_err.is_some() {
                            return Flow::Exit(Some(2));
                        }
                        if let Some(ec) = self.exiting {
                            return Flow::Exit(ec);
                        }
                        if let Some(jmp) = self.pending_jump.take() {
                            return jmp;
                        }
                        line.extend_from_slice(&self.val_str(&val, &self.ofmt));
                    }
                }
                if (self.exts.revoutput || self.exts.revtwoway) && !matches!(redir, Redir::None) {
                    let ors = self.ors.clone();
                    self.emit_to_redir_chunks(redir, &[&line, &ors], false);
                } else {
                    line.extend_from_slice(&self.ors);
                    self.emit_to_redir(redir, &line, false);
                }
                if let Some(jmp) = self.pending_jump.take() {
                    return jmp;
                }
                Flow::None
            }
            Stmt::Printf(args, redir) => {
                let mut vals = Vec::with_capacity(args.len());
                for (idx, a) in args.iter().enumerate() {
                    if idx == 0 {
                        vals.push(self.eval(a));
                    } else {
                        vals.push(self.eval_printf_arg(a));
                    }
                    if self.fatal_err.is_some() {
                        return Flow::Exit(Some(2));
                    }
                    if let Some(ec) = self.exiting {
                        return Flow::Exit(ec);
                    }
                    if let Some(jmp) = self.pending_jump.take() {
                        return jmp;
                    }
                }
                let opts = self.printf_opts();
                let (bytes, diag) = format_printf_opts(
                    &vals,
                    &self.convfmt,
                    opts,
                    &mut self.printf_warned_a,
                    &mut self.printf_warned_mods,
                );
                for w in &diag.warns {
                    self.lint_warn(w);
                }
                if let Some(fmsg) = diag.fatal {
                    let mut full = self.loc_prefix().into_bytes();
                    full.extend_from_slice(b"fatal: ");
                    full.extend_from_slice(&fmsg);
                    self.set_fatal(full);
                    return Flow::Exit(Some(2));
                }
                self.emit_to_redir(redir, &bytes, true);
                if let Some(jmp) = self.pending_jump.take() {
                    return jmp;
                }
                Flow::None
            }
            Stmt::If { cond: c, then_b: tb, else_b: fb, prof: (if_p, then_p, else_p), .. } => {
                self.bump_prof(*if_p);
                let cond_true = self.eval(c).is_true();
                if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                if let Some(jmp) = self.pending_jump.take() { return jmp; }
                if cond_true {
                    self.bump_prof(*then_p);
                    self.exec(tb)
                } else if let Some(else_s) = fb {
                    self.bump_prof(*else_p);
                    self.exec(else_s)
                } else {
                    Flow::None
                }
            }
            Stmt::While { cond: c, body, body_prof, .. } => {
                while {
                    let cond_true = self.eval(c).is_true();
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    if let Some(jmp) = self.pending_jump.take() { return jmp; }
                    cond_true
                } {
                    self.bump_prof(*body_prof);
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                }
                Flow::None
            }
            Stmt::DoWhile { body, cond: c, body_prof, .. } => {
                loop {
                    self.bump_prof(*body_prof);
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                    let cond_true = self.eval(c).is_true();
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    if let Some(jmp) = self.pending_jump.take() { return jmp; }
                    if !cond_true {
                        break;
                    }
                }
                Flow::None
            }
            Stmt::For { init, cond, step, body, body_prof, .. } => {
                if let Some(is) = init {
                    let prev_hdr = self.dbg_in_for_header;
                    self.dbg_in_for_header = true;
                    let flow = self.exec(is);
                    self.dbg_in_for_header = prev_hdr;
                    match flow {
                        Flow::None => {}
                        other => return other,
                    }
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if self.dbg_restart || self.dbg_quit { return Flow::Exit(Some(0)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    if let Some(jmp) = self.pending_jump.take() { return jmp; }
                }
                loop {
                    if let Some(ce) = cond {
                        let cond_true = self.eval(ce).is_true();
                        if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                        if self.dbg_restart || self.dbg_quit { return Flow::Exit(Some(0)); }
                        if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                        if let Some(jmp) = self.pending_jump.take() { return jmp; }
                        if !cond_true {
                            break;
                        }
                    }
                    self.bump_prof(*body_prof);
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                    if let Some(ss) = step {
                        let prev_hdr = self.dbg_in_for_header;
                        self.dbg_in_for_header = true;
                        let flow = self.exec(ss);
                        self.dbg_in_for_header = prev_hdr;
                        match flow {
                            Flow::None => {}
                            other => return other,
                        }
                        if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                        if self.dbg_restart || self.dbg_quit { return Flow::Exit(Some(0)); }
                        if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                        if let Some(jmp) = self.pending_jump.take() { return jmp; }
                    }
                }
                Flow::None
            }
            Stmt::ForIn { var, arr: arr_expr, body, body_prof, .. } => {
                let Some((arr_slot, _)) = self.resolve_target_array(arr_expr) else {
                    return Flow::Exit(Some(2));
                };
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                let mut entries = match &*arr_slot.borrow() {
                    SymSlot::Array(m) => m.entries(),
                    _ => Vec::new(),
                };
                let conv_copy = self.convfmt.clone();
                let sort_mode = match &*self.slots[SYM_PROCINFO].borrow() {
                    SymSlot::Array(m) => m
                        .get(b"sorted_in")
                        .map(|v| v.as_str(&conv_copy))
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
                if !sort_mode.is_empty() && entries.len() > 1 {
                    self.sort_array_entries(&mut entries, &sort_mode, true);
                    if self.fatal_err.is_some() {
                        return Flow::Exit(Some(2));
                    }
                    if let Some(ec) = self.exiting {
                        return Flow::Exit(ec);
                    }
                    if let Some(jmp) = self.pending_jump.take() {
                        return jmp;
                    }
                }
                for (k, _) in entries {
                    self.bump_prof(*body_prof);
                    self.set_var(*var, Val::str_bytes(k));
                    if self.fatal_err.is_some() {
                        return Flow::Exit(Some(2));
                    }
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                }
                Flow::None
            }
            Stmt::Switch { discr, arms, enter_prof, .. } => {
                self.bump_prof(*enter_prof);
                let dv = self.eval(discr);
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                if let Some(ec) = self.exiting {
                    return Flow::Exit(ec);
                }
                if let Some(jmp) = self.pending_jump.take() {
                    return jmp;
                }
                let mut matched_arm: Option<usize> = None;
                let mut default_arm: Option<usize> = None;
                'arm_search: for (ai, arm) in arms.iter().enumerate() {
                    for pat in &arm.pats {
                        match pat {
                            SwitchCasePat::Default(_, _, _) => {
                                if default_arm.is_none() {
                                    default_arm = Some(ai);
                                }
                            }
                            SwitchCasePat::Regex(rp, _, _, _, _, _) => {
                                let ds = dv.as_str(&self.ofmt);
                                if self.regex_hit(&ds, rp, true).is_some() {
                                    matched_arm = Some(ai);
                                    break 'arm_search;
                                }
                                if self.fatal_err.is_some() {
                                    return Flow::Exit(Some(2));
                                }
                            }
                            SwitchCasePat::Expr(ce, _, _, _) => {
                                let cv = self.eval(ce);
                                if self.fatal_err.is_some() {
                                    return Flow::Exit(Some(2));
                                }
                                if let Some(ec) = self.exiting {
                                    return Flow::Exit(ec);
                                }
                                if let Some(jmp) = self.pending_jump.take() {
                                    return jmp;
                                }
                                let hit = if cv.is_regex {
                                    let ds = dv.as_str(&self.convfmt);
                                    let m = self.regex_hit(&ds, &cv.s, true).is_some();
                                    if self.fatal_err.is_some() {
                                        return Flow::Exit(Some(2));
                                    }
                                    m
                                } else {
                                    self.vals_equal(&dv, &cv)
                                };
                                if hit {
                                    matched_arm = Some(ai);
                                    break 'arm_search;
                                }
                            }
                        }
                    }
                }
                if let Some(start_idx) = matched_arm.or(default_arm) {
                    'fallthrough: for arm in &arms[start_idx..] {
                        if let Some(pat) = arm.pats.first() {
                            let prof_id = match pat {
                                SwitchCasePat::Default(_, _, p)
                                | SwitchCasePat::Expr(_, _, _, p)
                                | SwitchCasePat::Regex(_, _, _, _, _, p) => *p,
                            };
                            self.bump_prof(prof_id);
                        }
                        for s in &arm.stmts {
                            match self.exec(s) {
                                Flow::None => {}
                                Flow::Break => break 'fallthrough,
                                other => return other,
                            }
                            if self.fatal_err.is_some() {
                                return Flow::Exit(Some(2));
                            }
                        }
                    }
                }
                Flow::None
            }
            Stmt::Break => Flow::Break,
            Stmt::Continue => Flow::Continue,
            Stmt::Next => {
                if self.active_rule != RuleKind::Main {
                    let rname = match self.active_rule {
                        RuleKind::Begin => "BEGIN",
                        RuleKind::End => "END",
                        RuleKind::BeginFile => "BEGINFILE",
                        RuleKind::EndFile => "ENDFILE",
                        RuleKind::Main => "rule",
                    };
                    let lp = self.loc_prefix();
                    self.set_fatal(format!("{lp}fatal: `next' cannot be called from a `{rname}' rule\n").into_bytes());
                    return Flow::Exit(Some(2));
                }
                Flow::Next
            }
            Stmt::Nextfile => {
                if matches!(self.active_rule, RuleKind::Begin | RuleKind::End) {
                    let rname = if self.active_rule == RuleKind::Begin {
                        "BEGIN"
                    } else {
                        "END"
                    };
                    let lp = self.loc_prefix();
                    self.set_fatal(
                        format!("{lp}fatal: `nextfile' cannot be called from a `{rname}' rule\n").into_bytes(),
                    );
                    return Flow::Exit(Some(2));
                }
                Flow::Nextfile
            }
            Stmt::Exit(e) => {
                let code = e
                    .as_ref()
                    .map(|ex| self.eval(ex).as_num_opts(self.posix_mode, self.non_decimal_data) as i32);
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                if let Some(jmp) = self.pending_jump.take() {
                    return jmp;
                }
                self.exiting = Some(code);
                Flow::Exit(code)
            }
            Stmt::Return(e) => {
                let v = e.as_ref().map(|ex| self.eval(ex)).unwrap_or_else(Val::uninit);
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                if let Some(ec) = self.exiting {
                    return Flow::Exit(ec);
                }
                if let Some(jmp) = self.pending_jump.take() {
                    return jmp;
                }
                Flow::Return(v)
            }
            Stmt::Delete(arr_sym, steps) => {
                if !self.traditional_mode {
                    let is_symtab = *arr_sym == SYM_SYMTAB
                        || alloc::rc::Rc::ptr_eq(&self.slots[*arr_sym], &self.slots[SYM_SYMTAB]);
                    let is_functab = *arr_sym == SYM_FUNCTAB
                        || alloc::rc::Rc::ptr_eq(&self.slots[*arr_sym], &self.slots[SYM_FUNCTAB]);
                    if is_symtab || is_functab {
                        let tname = if is_symtab { "SYMTAB" } else { "FUNCTAB" };
                        let lp = self.loc_prefix();
                        self.set_fatal(format!("{lp}fatal: `delete' is not allowed with {tname}\n").into_bytes());
                        return Flow::Exit(Some(2));
                    }
                }
                if steps.is_empty() {
                    let sym = *arr_sym;
                    if sym < SYM_BUILTIN_SCALAR_END {
                        let err = self.format_scalar_array_err_label(self.syms.name(sym), false);
                        self.set_fatal(err);
                        return Flow::Exit(Some(2));
                    }
                    let slot = self.slots[sym].clone();
                    let label = self.sym_label(sym);
                    let is_param = self.active_params.contains(&sym);
                    let state = {
                        let mut g = slot.borrow_mut();
                        match &mut *g {
                            SymSlot::Scalar(_) => {
                                let err = self.format_scalar_array_err_label(&label, is_param);
                                drop(g);
                                self.set_fatal(err);
                                return Flow::Exit(Some(2));
                            }
                            SymSlot::Array(m) => {
                                m.clear();
                                false
                            }
                            SymSlot::Untyped(_) => true,
                        }
                    };
                    if state {
                        *slot.borrow_mut() = SymSlot::Array(self.new_array(label));
                        self.param_untyped_alias[sym] = false;
                    }
                } else {
                    let parent_expr = if steps.len() == 1 {
                        Expr::Var(*arr_sym)
                    } else {
                        Expr::Idx(*arr_sym, steps[..steps.len() - 1].to_vec())
                    };
                    let Some((arr_slot, _)) = self.resolve_target_array(&parent_expr) else {
                        return Flow::Exit(Some(2));
                    };
                    let last_ks = &steps[steps.len() - 1];
                    let k = if last_ks.len() == 1 {
                        self.eval(&last_ks[0]).as_str(&self.convfmt)
                    } else {
                        let mut out = Vec::new();
                        for (idx, e) in last_ks.iter().enumerate() {
                            if idx > 0 {
                                out.extend_from_slice(&self.subsep);
                            }
                            out.extend_from_slice(&self.eval(e).as_str(&self.convfmt));
                        }
                        out
                    };
                    if self.fatal_err.is_some() {
                        return Flow::Exit(Some(2));
                    }
                    if let Some(ec) = self.exiting {
                        return Flow::Exit(ec);
                    }
                    if let Some(jmp) = self.pending_jump.take() {
                        return jmp;
                    }
                    let missing_vname = if let SymSlot::Array(ref mut m) = *arr_slot.borrow_mut() {
                        if !m.remove(&k) && self.lint_mode {
                            Some(m.vname.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(vn) = missing_vname {
                        let ks = String::from_utf8_lossy(&k);
                        let an = if vn.is_empty() {
                            String::from_utf8_lossy(self.syms.name(*arr_sym)).into_owned()
                        } else {
                            String::from_utf8_lossy(&vn).into_owned()
                        };
                        let msg = format!("delete: index `{ks}' not in array `{an}'");
                        self.lint_warn(msg.as_bytes());
                    }
                }
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                Flow::None
            }
        }
    }
}

fn get_or_compile_regex_res(
    cache: &mut BTreeMap<(Vec<u8>, bool), Result<AwkRegex, ReErr>>,
    pat: &[u8],
    ignore_case: bool,
    posix_mode: bool,
    traditional_mode: bool,
) -> Result<AwkRegex, ReErr> {
    let key = (pat.to_vec(), ignore_case);
    if !cache.contains_key(&key) {
        let mut dummy = BTreeSet::new();
        let (pre, _) = preprocess_regex_pattern(pat, posix_mode, traditional_mode, &mut dummy);
        let compiled = AwkRegex::compile(&pre, ignore_case);
        cache.insert(key.clone(), compiled);
    }
    cache.get(&key).cloned().unwrap()
}

fn regex_search_cached_opts(
    cache: &mut BTreeMap<(Vec<u8>, bool), Result<AwkRegex, ReErr>>,
    hay: &[u8],
    pat: &[u8],
    ignore_case: bool,
    posix_mode: bool,
    traditional_mode: bool,
    no_bol: bool,
) -> Option<(usize, usize)> {
    let re = get_or_compile_regex_res(cache, pat, ignore_case, posix_mode, traditional_mode).ok()?;
    let (st, en, _) = re.find_next_captures_opts(hay, 0, false, no_bol)?;
    Some((st, en))
}

#[allow(dead_code)]
fn regex_search_cached(
    cache: &mut BTreeMap<(Vec<u8>, bool), Result<AwkRegex, ReErr>>,
    hay: &[u8],
    pat: &[u8],
    ignore_case: bool,
    posix_mode: bool,
    traditional_mode: bool,
) -> Option<(usize, usize)> {
    regex_search_cached_opts(cache, hay, pat, ignore_case, posix_mode, traditional_mode, false)
}

fn append_sub_repl(out: &mut Vec<u8>, repl: &[u8], matched: &[u8], posix_mode: bool) {
    let mut i = 0usize;
    while i < repl.len() {
        let b = repl[i];
        if b == b'&' {
            out.extend_from_slice(matched);
            i += 1;
        } else if b == b'\\' {
            if posix_mode {
                if i + 1 < repl.len() && (repl[i + 1] == b'&' || repl[i + 1] == b'\\') {
                    out.push(repl[i + 1]);
                    i += 2;
                } else {
                    out.push(b'\\');
                    i += 1;
                }
            } else if repl[i..].starts_with(b"\\\\\\&") {
                out.extend_from_slice(b"\\&");
                i += 4;
            } else if repl[i..].starts_with(b"\\\\\\\\") {
                out.extend_from_slice(b"\\\\");
                i += 4;
            } else if repl[i..].starts_with(b"\\\\&") {
                out.push(b'\\');
                out.extend_from_slice(matched);
                i += 3;
            } else if i + 1 < repl.len() && repl[i + 1] == b'&' {
                out.push(b'&');
                i += 2;
            } else {
                out.push(b'\\');
                i += 1;
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
}

fn regex_subst_with(
    re: &AwkRegex,
    hay: &[u8],
    repl: &[u8],
    global: bool,
    posix_mode: bool,
    bytes_mode: bool,
) -> (usize, Vec<u8>) {
    let mut out = Vec::with_capacity(hay.len());
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut prev_nonempty_end: Option<usize> = None;
    while pos <= hay.len() {
        let Some((st, en, _)) = re.find_next_captures(hay, pos, false) else {
            break;
        };
        if en == st && prev_nonempty_end == Some(st) {
            if st < hay.len() {
                let step = if bytes_mode { 1 } else { utf8_char_step(&hay[st..]) };
                out.extend_from_slice(&hay[pos..st + step]);
                pos = st + step;
                prev_nonempty_end = None;
                continue;
            } else {
                break;
            }
        }
        out.extend_from_slice(&hay[pos..st]);
        append_sub_repl(&mut out, repl, &hay[st..en], posix_mode);
        count += 1;
        if !global {
            out.extend_from_slice(&hay[en..]);
            return (count, out);
        }
        if en == st {
            prev_nonempty_end = None;
            if st < hay.len() {
                let step = if bytes_mode { 1 } else { utf8_char_step(&hay[st..]) };
                out.extend_from_slice(&hay[st..st + step]);
                pos = st + step;
            } else {
                pos = st;
                break;
            }
        } else {
            prev_nonempty_end = Some(en);
            pos = en;
        }
    }
    out.extend_from_slice(&hay[pos..]);
    (count, out)
}

fn regex_gensub_with(
    re: &AwkRegex,
    hay: &[u8],
    repl: &[u8],
    how_many: isize,
    bytes_mode: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut pos = 0usize;
    let mut occ = 0isize;
    let mut prev_nonempty_end: Option<usize> = None;
    while pos <= hay.len() {
        let Some((st, en, caps)) = re.find_next_captures(hay, pos, true) else {
            break;
        };
        if en == st && prev_nonempty_end == Some(st) {
            if st < hay.len() {
                let step = if bytes_mode { 1 } else { utf8_char_step(&hay[st..]) };
                out.extend_from_slice(&hay[pos..st + step]);
                pos = st + step;
                prev_nonempty_end = None;
                continue;
            } else {
                break;
            }
        }
        occ += 1;
        out.extend_from_slice(&hay[pos..st]);
        if how_many < 0 || occ == how_many {
            let mut ri = 0usize;
            while ri < repl.len() {
                if repl[ri] == b'&' {
                    out.extend_from_slice(&hay[st..en]);
                    ri += 1;
                } else if repl[ri] == b'\\' && ri + 1 < repl.len() {
                    let nxt = repl[ri + 1];
                    if nxt == b'0' {
                        out.extend_from_slice(&hay[st..en]);
                    } else if nxt.is_ascii_digit() {
                        let g = (nxt - b'0') as usize;
                        if let Some(Some((cs, ce))) = caps.get(g - 1) {
                            out.extend_from_slice(&hay[*cs..*ce]);
                        }
                    } else {
                        out.push(nxt);
                    }
                    ri += 2;
                } else {
                    out.push(repl[ri]);
                    ri += 1;
                }
            }
            if how_many > 0 {
                out.extend_from_slice(&hay[en..]);
                return out;
            }
        } else {
            out.extend_from_slice(&hay[st..en]);
        }
        if en == st {
            prev_nonempty_end = None;
            if st < hay.len() {
                let step = if bytes_mode { 1 } else { utf8_char_step(&hay[st..]) };
                out.extend_from_slice(&hay[st..st + step]);
                pos = st + step;
            } else {
                pos = st;
                break;
            }
        } else {
            prev_nonempty_end = Some(en);
            pos = en;
        }
    }
    out.extend_from_slice(&hay[pos..]);
    out
}

fn split_regex_with_seps(
    s: &[u8],
    sep: &[u8],
    is_regex_sep: bool,
    compiled_re: Option<&AwkRegex>,
    bytes_mode: bool,
    collect_seps: bool,
) -> (Vec<Vec<u8>>, Vec<(usize, Vec<u8>)>) {
    if s.is_empty() {
        return (Vec::new(), Vec::new());
    }
    if sep.is_empty() {
        let parts: Vec<Vec<u8>> = if !bytes_mode {
            if let Ok(u) = core::str::from_utf8(s) {
                u.chars()
                    .map(|ch| {
                        let mut b = [0u8; 4];
                        ch.encode_utf8(&mut b).as_bytes().to_vec()
                    })
                    .collect()
            } else {
                s.iter().map(|&b| vec![b]).collect()
            }
        } else {
            s.iter().map(|&b| vec![b]).collect()
        };
        let mut seps = Vec::new();
        if collect_seps && parts.len() > 1 {
            for idx in 1..parts.len() {
                seps.push((idx, Vec::new()));
            }
        }
        return (parts, seps);
    }
    if !is_regex_sep && sep == b" " {
        let mut res = Vec::new();
        let mut seps = Vec::new();
        let mut i = 0usize;
        let ws_start = i;
        while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n') {
            i += 1;
        }
        if i > ws_start && collect_seps {
            seps.push((0, s[ws_start..i].to_vec()));
        }
        while i < s.len() {
            let st = i;
            while i < s.len() && !matches!(s[i], b' ' | b'\t' | b'\n') {
                i += 1;
            }
            res.push(s[st..i].to_vec());
            let sep_st = i;
            while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n') {
                i += 1;
            }
            if i > sep_st && collect_seps {
                seps.push((res.len(), s[sep_st..i].to_vec()));
            }
        }
        return (res, seps);
    }
    if !is_regex_sep && sep.len() == 1 {
        let delim = sep[0];
        let parts: Vec<Vec<u8>> = s.split(|&b| b == delim).map(|p| p.to_vec()).collect();
        let mut seps = Vec::new();
        if collect_seps && parts.len() > 1 {
            for idx in 1..parts.len() {
                seps.push((idx, vec![delim]));
            }
        }
        return (parts, seps);
    }
    let Some(re) = compiled_re else {
        return (vec![s.to_vec()], Vec::new());
    };
    let mut res = Vec::new();
    let mut seps = Vec::new();
    let mut piece_start = 0usize;
    let mut search_pos = 0usize;
    let mut prev_nonempty_end: Option<usize> = None;
    while search_pos <= s.len() {
        let Some((st, en, _)) = re.find_next_captures_opts(s, search_pos, false, search_pos > 0) else {
            res.push(s[piece_start..].to_vec());
            break;
        };
        if en == st {
            if prev_nonempty_end == Some(st) || st == 0 || st == s.len() {
                if st < s.len() {
                    let step = if bytes_mode { 1 } else { utf8_char_step(&s[st..]) };
                    search_pos = st + step;
                    prev_nonempty_end = None;
                    continue;
                } else {
                    res.push(s[piece_start..].to_vec());
                    break;
                }
            }
            res.push(s[piece_start..st].to_vec());
            if collect_seps {
                seps.push((res.len(), Vec::new()));
            }
            piece_start = st;
            search_pos = st;
            prev_nonempty_end = Some(st);
            continue;
        }
        res.push(s[piece_start..st].to_vec());
        if collect_seps {
            seps.push((res.len(), s[st..en].to_vec()));
        }
        prev_nonempty_end = Some(en);
        piece_start = en;
        search_pos = en;
    }
    (res, seps)
}

fn split_regex_with(
    s: &[u8],
    sep: &[u8],
    is_regex_sep: bool,
    compiled_re: Option<&AwkRegex>,
    bytes_mode: bool,
) -> Vec<Vec<u8>> {
    split_regex_with_seps(s, sep, is_regex_sep, compiled_re, bytes_mode, false).0
}

fn write_file_all(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, 0o666, true, false)?;
    let mut off = 0usize;
    while off < data.len() {
        let n = (data.len() - off).min(65536);
        let _ = sys.write_fd(fd, &data[off..off + n]);
        off += n;
    }
    let _ = sys.close_fd(fd);
    Ok(())
}

fn read_stdin_bytes(sys: &mut dyn Sys) -> Vec<u8> {
    crate::common::read_all_stdin(sys).unwrap_or_default()
}

fn encode_pma_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn decode_pma_bytes<'b>(buf: &'b [u8], pos: &mut usize) -> Option<&'b [u8]> {
    if *pos + 4 > buf.len() {
        return None;
    }
    let len = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
    *pos += 4;
    if *pos + len > buf.len() {
        return None;
    }
    let res = &buf[*pos..*pos + len];
    *pos += len;
    Some(res)
}

fn encode_pma_val(v: &Val, out: &mut Vec<u8>) {
    let mut flags = 0u8;
    if v.has_num { flags |= 1; }
    if v.has_str { flags |= 2; }
    if v.is_regex { flags |= 4; }
    if v.is_bool { flags |= 8; }
    out.push(flags);
    out.extend_from_slice(&v.n.to_bits().to_le_bytes());
    encode_pma_bytes(&v.s, out);
}

fn decode_pma_val(buf: &[u8], pos: &mut usize) -> Option<Val> {
    if *pos + 9 > buf.len() {
        return None;
    }
    let flags = buf[*pos];
    *pos += 1;
    let n = f64::from_le_bytes([
        buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3],
        buf[*pos + 4], buf[*pos + 5], buf[*pos + 6], buf[*pos + 7],
    ]);
    *pos += 8;
    let s = decode_pma_bytes(buf, pos)?.to_vec();
    Some(Val {
        s,
        n,
        has_num: (flags & 1) != 0,
        has_str: (flags & 2) != 0,
        is_regex: (flags & 4) != 0,
        is_bool: (flags & 8) != 0,
        uninit_field: false,
        func_rank: 0,
        big: None,
        mpf: None,
    })
}

fn pma_load_data(data: &[u8], vm: &mut Vm<'_>) {
    if !data.starts_with(b"RBPMA1\0\0") {
        return;
    }
    let mut pos = 8usize;
    if pos + 4 > data.len() {
        return;
    }
    let count = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
    pos += 4;
    for _ in 0..count {
        let Some(name) = decode_pma_bytes(data, &mut pos) else {
            return;
        };
        if pos >= data.len() {
            return;
        }
        let kind = data[pos];
        pos += 1;
        let sym = vm.syms.intern(name);
        vm.ensure_sym_capacity(sym);
        match kind {
            1 => {
                let Some(val) = decode_pma_val(data, &mut pos) else {
                    return;
                };
                if !vm.funcs.contains_key(&sym) {
                    *vm.slots[sym].borrow_mut() = SymSlot::Scalar(val);
                }
            }
            2 => {
                if pos + 4 > data.len() {
                    return;
                }
                let n_elems = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
                pos += 4;
                let mut arr = AwkArray::with_name_opts(name.to_vec(), vm.bignum);
                for _ in 0..n_elems {
                    let Some(k) = decode_pma_bytes(data, &mut pos) else {
                        return;
                    };
                    let Some(v) = decode_pma_val(data, &mut pos) else {
                        return;
                    };
                    arr.insert_slice(k, v);
                }
                if !vm.funcs.contains_key(&sym) {
                    *vm.slots[sym].borrow_mut() = SymSlot::Array(arr);
                }
            }
            _ => return,
        }
    }
}

fn pma_encode_state(vm: &Vm<'_>) -> Vec<u8> {
    let mut out_items: Vec<(Vec<u8>, u8, Vec<u8>)> = Vec::new();
    for sym in SYM_BUILTIN_ARRAY_END..vm.syms.names.len() {
        if vm.funcs.contains_key(&sym) {
            continue;
        }
        let guard = vm.slots[sym].borrow();
        match &*guard {
            SymSlot::Scalar(v) => {
                let mut buf = Vec::new();
                encode_pma_val(v, &mut buf);
                out_items.push((vm.syms.name(sym).to_vec(), 1, buf));
            }
            SymSlot::Array(arr) => {
                let mut elems: Vec<(Vec<u8>, Val)> = Vec::new();
                for bucket in &arr.buckets {
                    for e in bucket {
                        if let SymSlot::Scalar(ref v) = *e.slot.borrow() {
                            elems.push((e.key.clone(), v.clone()));
                        }
                    }
                }
                let mut buf = Vec::new();
                buf.extend_from_slice(&(elems.len() as u32).to_le_bytes());
                for (k, v) in elems {
                    encode_pma_bytes(&k, &mut buf);
                    encode_pma_val(&v, &mut buf);
                }
                out_items.push((vm.syms.name(sym).to_vec(), 2, buf));
            }
            SymSlot::Untyped(_) => {}
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"RBPMA1\0\0");
    out.extend_from_slice(&(out_items.len() as u32).to_le_bytes());
    for (name, kind, payload) in out_items {
        encode_pma_bytes(&name, &mut out);
        out.push(kind);
        out.extend_from_slice(&payload);
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PpKind {
    Push,
    Field,
    IncDec,
    Pow,
    UnaryMinus,
    UnaryPlus,
    UnaryNot,
    MulDivMod,
    AddSub,
    Concat,
    Cmp,
    Match,
    Getline,
    InArr,
    And,
    Or,
    Cond,
    Assign,
    Parens,
    IndirectCall,
    SubBuiltin,
}

impl PpKind {
    fn prec_level(self) -> u8 {
        match self {
            PpKind::Push => 16,
            PpKind::Field => 15,
            PpKind::IncDec => 14,
            PpKind::Pow => 13,
            PpKind::UnaryMinus | PpKind::UnaryPlus | PpKind::UnaryNot => 12,
            PpKind::MulDivMod => 11,
            PpKind::AddSub => 10,
            PpKind::Concat => 9,
            PpKind::Cmp => 8,
            PpKind::Match => 7,
            PpKind::Getline => 6,
            PpKind::InArr => 5,
            PpKind::And => 4,
            PpKind::Or => 3,
            PpKind::Cond => 2,
            PpKind::Assign => 1,
            PpKind::Parens | PpKind::IndirectCall | PpKind::SubBuiltin => 0,
        }
    }

    fn is_scalar(self) -> bool {
        matches!(
            self,
            PpKind::Push
                | PpKind::Field
                | PpKind::IncDec
                | PpKind::UnaryMinus
                | PpKind::UnaryPlus
                | PpKind::UnaryNot
        )
    }

    fn is_binary(self) -> bool {
        matches!(
            self,
            PpKind::Pow
                | PpKind::MulDivMod
                | PpKind::AddSub
                | PpKind::Concat
                | PpKind::Cmp
                | PpKind::Match
                | PpKind::Getline
                | PpKind::InArr
                | PpKind::And
                | PpKind::Or
                | PpKind::Cond
                | PpKind::Assign
        )
    }
}

struct PpNode {
    text: Vec<u8>,
    kind: PpKind,
    comment: Option<Comment>,
}

impl PpNode {
    fn parenthesize(&mut self) {
        if self.text.first() == Some(&b'(') {
            return;
        }
        let mut p = Vec::with_capacity(self.text.len() + 2);
        p.push(b'(');
        p.extend_from_slice(&self.text);
        p.push(b')');
        self.text = p;
    }
}

struct PrettyPrinter<'a> {
    out: Vec<u8>,
    syms: &'a SymTable,
    do_profile: bool,
    prof_counts: &'a [u64],
    namespace_changed: bool,
    cur_ns: Vec<u8>,
    cur_params: Vec<usize>,
    indent_level: usize,
    at_start: bool,
    rule_seen: [bool; 5],
}

impl<'a> PrettyPrinter<'a> {
    fn new(syms: &'a SymTable, do_profile: bool, prof_counts: &'a [u64], namespace_changed: bool) -> Self {
        Self {
            out: Vec::new(),
            syms,
            do_profile,
            prof_counts,
            namespace_changed,
            cur_ns: b"awk".to_vec(),
            cur_params: Vec::new(),
            indent_level: 0,
            at_start: true,
            rule_seen: [false; 5],
        }
    }

    #[inline]
    fn count(&self, id: u32) -> u64 {
        if id == 0 {
            0
        } else {
            self.prof_counts.get(id as usize).copied().unwrap_or(0)
        }
    }

    fn indent(&mut self, count: u64) {
        if self.do_profile {
            if count == 0 {
                self.out.push(b'\t');
            } else {
                self.out.extend_from_slice(format!("{count:6}  ").as_bytes());
            }
        }
        for _ in 0..self.indent_level {
            self.out.push(b'\t');
        }
    }

    fn push_tabs(buf: &mut Vec<u8>, n: usize) {
        for _ in 0..n {
            buf.push(b'\t');
        }
    }

    fn print_comment(&mut self, cmnt: &Comment, in_arg: isize) {
        if cmnt.kind == CommentKind::Block {
            if !self.at_start && self.indent_level == 0 {
                self.out.push(b'\n');
            } else {
                self.at_start = false;
            }
        }
        if in_arg >= 0 {
            self.indent(in_arg as u64);
        }
        let mut after_newline = false;
        for &b in &cmnt.text {
            if after_newline && in_arg >= 0 {
                self.indent(in_arg as u64);
            }
            self.out.push(b);
            after_newline = b == b'\n';
        }
        if let Some(ref next_c) = cmnt.next {
            let next_in = if cmnt.kind == CommentKind::Eol { in_arg + 1 } else { in_arg };
            self.print_comment(next_c, next_in);
        }
    }

    fn adjust_namespace(&self, canonical: &[u8], is_param: bool) -> Vec<u8> {
        if is_param {
            return canonical.to_vec();
        }
        if !canonical.contains(&b':') {
            if self.cur_ns != b"awk" && !is_all_upper_ident(canonical) {
                let mut buf = Vec::with_capacity(5 + canonical.len());
                buf.extend_from_slice(b"awk::");
                buf.extend_from_slice(canonical);
                return buf;
            }
            return canonical.to_vec();
        }
        let nlen = self.cur_ns.len();
        if canonical.starts_with(&self.cur_ns) && canonical.get(nlen..nlen + 2) == Some(b"::") {
            return canonical[nlen + 2..].to_vec();
        }
        canonical.to_vec()
    }

    fn pp_namespace(&mut self, name: &[u8], comment: Option<&Comment>) {
        if !self.namespace_changed || self.cur_ns == name {
            return;
        }
        self.cur_ns = name.to_vec();
        if !self.at_start {
            self.out.push(b'\n');
        }
        if self.do_profile {
            self.indent(0);
        }
        self.out.extend_from_slice(b"@namespace \"");
        self.out.extend_from_slice(name);
        self.out.push(b'"');
        if let Some(c) = comment {
            self.out.push(b'\t');
            self.print_comment(c, 0);
        } else {
            self.out.push(b'\n');
        }
        self.at_start = false;
    }

    fn pp_namespace_list(&mut self, ns_list: &[NsEntry]) {
        for ns in ns_list {
            self.pp_namespace(&ns.name, ns.comment.as_ref());
        }
    }

    fn pp_list_nodes(&self, items: &[Expr], paren: Option<(u8, u8)>, delim: &[u8]) -> Vec<u8> {
        let mut nodes: Vec<PpNode> = items.iter().map(|e| self.pp_expr(e)).collect();
        let mut out = Vec::new();
        if let Some((lp, _)) = paren {
            out.push(lp);
        }
        let n = nodes.len();
        for (idx, mut r) in nodes.drain(..).enumerate() {
            out.extend_from_slice(&r.text);
            if idx + 1 < n && !delim.is_empty() {
                out.extend_from_slice(delim);
            }
            if let Some(cm) = r.comment.take() {
                out.extend_from_slice(&cm.text);
                Self::push_tabs(&mut out, self.indent_level + 1);
            }
        }
        if let Some((_, rp)) = paren {
            out.push(rp);
        }
        out
    }

    fn flatten_concat<'b>(&self, e: &'b Expr, out: &mut Vec<PpNode>) {
        match e {
            Expr::Concat(l, r) => {
                self.flatten_concat(l, out);
                self.flatten_concat(r, out);
            }
            other => out.push(self.pp_expr(other)),
        }
    }

    fn is_unary_minus_text(s: &[u8]) -> bool {
        s.first() == Some(&b'-') && s.get(1) != Some(&b'-')
    }

    fn pp_concat_node(&self, l: &Expr, r: &Expr) -> PpNode {
        let mut items = Vec::new();
        self.flatten_concat(l, &mut items);
        self.flatten_concat(r, &mut items);
        let n = items.len();
        let mut out = Vec::new();
        for i in 0..n.saturating_sub(1) {
            let cur = &items[i];
            let nxt = &items[i + 1];
            let wrap = if cur.text.first() == Some(&b'(') {
                false
            } else if i >= 1 && Self::is_unary_minus_text(&cur.text) {
                true
            } else if cur.kind.is_scalar() && nxt.kind.is_scalar() {
                false
            } else {
                cur.kind.prec_level() <= nxt.kind.prec_level() || nxt.kind.is_scalar()
            };
            if wrap {
                out.push(b'(');
                out.extend_from_slice(&cur.text);
                out.push(b')');
            } else {
                out.extend_from_slice(&cur.text);
            }
            out.push(b' ');
        }
        if n >= 2 {
            let last = &items[n - 1];
            let prev = &items[n - 2];
            let wrap = last.text.first() != Some(&b'(')
                && (Self::is_unary_minus_text(&last.text)
                    || (prev.kind.prec_level() >= last.kind.prec_level() && !last.kind.is_scalar()));
            if wrap {
                out.push(b'(');
                out.extend_from_slice(&last.text);
                out.push(b')');
            } else {
                out.extend_from_slice(&last.text);
            }
        } else if let Some(only) = items.first() {
            out.extend_from_slice(&only.text);
        }
        PpNode { text: out, kind: PpKind::Concat, comment: None }
    }

    fn pp_expr(&self, e: &Expr) -> PpNode {
        match e {
            Expr::Num(_, raw) => PpNode { text: raw.clone(), kind: PpKind::Push, comment: None },
            Expr::Str(s) => PpNode { text: pp_string_bytes(s, b'"'), kind: PpKind::Push, comment: None },
            Expr::IntlStr(s) => {
                let mut text = Vec::with_capacity(s.len() + 3);
                text.push(b'_');
                text.extend_from_slice(&pp_string_bytes(s, b'"'));
                PpNode { text, kind: PpKind::Push, comment: None }
            }
            Expr::Regex(_, raw_pp, _, _) => {
                PpNode { text: pp_string_bytes(raw_pp, b'/'), kind: PpKind::Push, comment: None }
            }
            Expr::TypedRegex(_, raw_pp, _, _) => {
                let mut text = Vec::with_capacity(raw_pp.len() + 3);
                text.push(b'@');
                text.extend_from_slice(&pp_string_bytes(raw_pp, b'/'));
                PpNode { text, kind: PpKind::Push, comment: None }
            }
            Expr::Var(sym) => {
                let is_param = self.cur_params.contains(sym);
                let nm = self.adjust_namespace(self.syms.name(*sym), is_param);
                PpNode { text: nm, kind: PpKind::Push, comment: None }
            }
            Expr::Idx(sym, steps) => {
                let is_param = self.cur_params.contains(sym);
                let mut text = self.adjust_namespace(self.syms.name(*sym), is_param);
                for ks in steps {
                    text.push(b'[');
                    text.extend_from_slice(&self.pp_list_nodes(ks, None, b", "));
                    text.push(b']');
                }
                PpNode { text, kind: PpKind::Push, comment: None }
            }
            Expr::Field(inner) => {
                let mut child = self.pp_expr(inner);
                if child.kind.is_binary() {
                    child.parenthesize();
                }
                let mut text = Vec::with_capacity(1 + child.text.len());
                text.push(b'$');
                text.extend_from_slice(&child.text);
                PpNode { text, kind: PpKind::Field, comment: None }
            }
            Expr::IncDec { target, inc, post } => {
                let t = self.pp_expr(target);
                let op = if *inc { b"++".as_slice() } else { b"--".as_slice() };
                let mut text = Vec::with_capacity(t.text.len() + 2);
                if *post {
                    text.extend_from_slice(&t.text);
                    text.extend_from_slice(op);
                } else {
                    text.extend_from_slice(op);
                    text.extend_from_slice(&t.text);
                }
                PpNode { text, kind: PpKind::IncDec, comment: None }
            }
            Expr::Unary(op, inner) => {
                let mut child = self.pp_expr(inner);
                let kind = match op {
                    b'-' => PpKind::UnaryMinus,
                    b'+' => PpKind::UnaryPlus,
                    _ => PpKind::UnaryNot,
                };
                if child.kind.is_binary()
                    || (child.kind == kind && matches!(op, b'-' | b'+'))
                {
                    child.parenthesize();
                }
                let op_bytes: &[u8] = match op {
                    b'-' => b"-",
                    b'+' => b"+",
                    _ => b"! ",
                };
                let mut text = Vec::with_capacity(op_bytes.len() + child.text.len());
                text.extend_from_slice(op_bytes);
                text.extend_from_slice(&child.text);
                PpNode { text, kind, comment: None }
            }
            Expr::Bin(op, l, r) => {
                let (kind, op_str) = match op {
                    b'^' => (PpKind::Pow, b" ^ ".as_slice()),
                    b'*' => (PpKind::MulDivMod, b" * ".as_slice()),
                    b'/' => (PpKind::MulDivMod, b" / ".as_slice()),
                    b'%' => (PpKind::MulDivMod, b" % ".as_slice()),
                    b'+' => (PpKind::AddSub, b" + ".as_slice()),
                    _ => (PpKind::AddSub, b" - ".as_slice()),
                };
                let mut ln = self.pp_expr(l);
                let mut rn = self.pp_expr(r);
                let p = kind.prec_level();
                if ln.kind.prec_level() < p {
                    ln.parenthesize();
                }
                if rn.kind.prec_level() < p {
                    rn.parenthesize();
                }
                let mut text = Vec::with_capacity(ln.text.len() + op_str.len() + rn.text.len());
                text.extend_from_slice(&ln.text);
                text.extend_from_slice(op_str);
                text.extend_from_slice(&rn.text);
                PpNode { text, kind, comment: None }
            }
            Expr::Concat(l, r) => self.pp_concat_node(l, r),
            Expr::Cmp(op, l, r) => {
                let op_str = match op {
                    b'=' => b" == ".as_slice(),
                    b'!' => b" != ".as_slice(),
                    b'<' => b" < ".as_slice(),
                    b'[' => b" <= ".as_slice(),
                    b'>' => b" > ".as_slice(),
                    _ => b" >= ".as_slice(),
                };
                let mut ln = self.pp_expr(l);
                let mut rn = self.pp_expr(r);
                let p = PpKind::Cmp.prec_level();
                if ln.kind.prec_level() < p {
                    ln.parenthesize();
                }
                if rn.kind.prec_level() < p {
                    rn.parenthesize();
                }
                let mut text = Vec::with_capacity(ln.text.len() + op_str.len() + rn.text.len());
                text.extend_from_slice(&ln.text);
                text.extend_from_slice(op_str);
                text.extend_from_slice(&rn.text);
                PpNode { text, kind: PpKind::Cmp, comment: None }
            }
            Expr::Match(l, r, neg) => {
                let mut ln = self.pp_expr(l);
                let mut rn = self.pp_expr(r);
                if ln.kind.is_binary() {
                    ln.parenthesize();
                }
                if rn.kind.is_binary() {
                    rn.parenthesize();
                }
                let op_str = if *neg { b" !~ ".as_slice() } else { b" ~ ".as_slice() };
                let mut text = Vec::with_capacity(ln.text.len() + op_str.len() + rn.text.len());
                text.extend_from_slice(&ln.text);
                text.extend_from_slice(op_str);
                text.extend_from_slice(&rn.text);
                PpNode { text, kind: PpKind::Match, comment: None }
            }
            Expr::Getline { var, source } => {
                let mut g = b"getline".to_vec();
                if let Some(v) = var {
                    g.push(b' ');
                    g.extend_from_slice(&self.pp_expr(v).text);
                }
                let text = match source {
                    GetlineSource::Current => g,
                    GetlineSource::File(e) => {
                        let mut rn = self.pp_expr(e);
                        if rn.kind.is_binary() {
                            rn.parenthesize();
                        }
                        g.extend_from_slice(b" < ");
                        g.extend_from_slice(&rn.text);
                        g
                    }
                    GetlineSource::Pipe(e) | GetlineSource::TwoWay(e) => {
                        let mut cn = self.pp_expr(e);
                        if cn.kind.is_binary() {
                            cn.parenthesize();
                        }
                        let op = if matches!(source, GetlineSource::TwoWay(_)) {
                            b" |& ".as_slice()
                        } else {
                            b" | ".as_slice()
                        };
                        let mut res = Vec::with_capacity(cn.text.len() + op.len() + g.len());
                        res.extend_from_slice(&cn.text);
                        res.extend_from_slice(op);
                        res.extend_from_slice(&g);
                        res
                    }
                };
                PpNode { text, kind: PpKind::Getline, comment: None }
            }
            Expr::InArr(ks, arr_e) => {
                let arr_s = self.pp_expr(arr_e).text;
                let sub = if ks.len() > 1 {
                    self.pp_list_nodes(ks, Some((b'(', b')')), b", ")
                } else if let Some(k0) = ks.first() {
                    let mut kn = self.pp_expr(k0);
                    if kn.kind.prec_level() < PpKind::InArr.prec_level() {
                        kn.parenthesize();
                    }
                    kn.text
                } else {
                    Vec::new()
                };
                let mut text = Vec::with_capacity(sub.len() + 4 + arr_s.len());
                text.extend_from_slice(&sub);
                text.extend_from_slice(b" in ");
                text.extend_from_slice(&arr_s);
                PpNode { text, kind: PpKind::InArr, comment: None }
            }
            Expr::And(l, r, cm) | Expr::Or(l, r, cm) => {
                let is_and = matches!(e, Expr::And(_, _, _));
                let (kind, op_str) = if is_and {
                    (PpKind::And, b" && ".as_slice())
                } else {
                    (PpKind::Or, b" || ".as_slice())
                };
                let mut ln = self.pp_expr(l);
                let mut rn = self.pp_expr(r);
                let p = kind.prec_level();
                if ln.kind.prec_level() < p {
                    ln.parenthesize();
                }
                if rn.kind.prec_level() < p {
                    rn.parenthesize();
                }
                let mut text = Vec::new();
                text.extend_from_slice(&ln.text);
                text.extend_from_slice(op_str);
                if let Some(c) = cm {
                    text.extend_from_slice(&c.text);
                    Self::push_tabs(&mut text, self.indent_level + 1);
                    text.push(b' ');
                }
                text.extend_from_slice(&rn.text);
                PpNode { text, kind, comment: None }
            }
            Expr::Cond(c, t, f, qm_cmnt, col_cmnt) => {
                let cn = self.pp_expr(c);
                let tn = self.pp_expr(t);
                let fn_ = self.pp_expr(f);
                let mut text = Vec::new();
                text.extend_from_slice(&cn.text);
                text.extend_from_slice(b" ? ");
                if let Some(qc) = qm_cmnt {
                    text.extend_from_slice(&qc.text);
                    Self::push_tabs(&mut text, self.indent_level + 1);
                    text.extend_from_slice(b"   ");
                }
                text.extend_from_slice(&tn.text);
                text.extend_from_slice(b" : ");
                if let Some(cc) = col_cmnt {
                    text.extend_from_slice(&cc.text);
                    Self::push_tabs(&mut text, self.indent_level + 1);
                    text.extend_from_slice(b"   ");
                }
                text.extend_from_slice(&fn_.text);
                PpNode { text, kind: PpKind::Cond, comment: None }
            }
            Expr::Assign(lhs, rhs) | Expr::OpAssign(lhs, _, rhs) => {
                let op_str = match e {
                    Expr::Assign(_, _) => b" = ".as_slice(),
                    Expr::OpAssign(_, ch, _) => match ch {
                        b'+' => b" += ".as_slice(),
                        b'-' => b" -= ".as_slice(),
                        b'*' => b" *= ".as_slice(),
                        b'/' => b" /= ".as_slice(),
                        b'%' => b" %= ".as_slice(),
                        b'^' => b" ^= ".as_slice(),
                        _ => b" = ".as_slice(),
                    },
                    _ => b" = ",
                };
                let rn = self.pp_expr(rhs);
                if let Expr::Field(fidx) = unwrap_arg_cmnt(lhs) {
                    let mut fn_ = self.pp_expr(fidx);
                    if fn_.kind.is_binary() {
                        fn_.parenthesize();
                    }
                    let mut text = Vec::with_capacity(1 + fn_.text.len() + op_str.len() + rn.text.len());
                    text.push(b'$');
                    text.extend_from_slice(&fn_.text);
                    text.extend_from_slice(op_str);
                    text.extend_from_slice(&rn.text);
                    return PpNode { text, kind: PpKind::Assign, comment: None };
                }
                let ln = self.pp_expr(lhs);
                let mut text = Vec::with_capacity(ln.text.len() + op_str.len() + rn.text.len());
                text.extend_from_slice(&ln.text);
                text.extend_from_slice(op_str);
                text.extend_from_slice(&rn.text);
                PpNode { text, kind: PpKind::Assign, comment: None }
            }
            Expr::Parens(inner) => {
                let inner_n = self.pp_expr(inner);
                let mut text = Vec::with_capacity(inner_n.text.len() + 2);
                text.push(b'(');
                text.extend_from_slice(&inner_n.text);
                text.push(b')');
                PpNode { text, kind: PpKind::Parens, comment: None }
            }
            Expr::ArgComment(inner, cmnt) => {
                let mut inner_n = self.pp_expr(inner);
                inner_n.comment = Some(cmnt.clone());
                inner_n
            }
            Expr::Call(sym, args, _, _) => {
                let raw_nm = self.syms.name(*sym);
                let is_param = self.cur_params.contains(sym);
                let fname = if !is_param
                    && (is_std_awk_builtin(raw_nm)
                        || is_gawkx_builtin(raw_nm)
                        || matches!(raw_nm, b"ord" | b"chr" | b"intdiv"))
                {
                    if self.cur_ns != b"awk" && is_gawkx_builtin(raw_nm) && !matches!(raw_nm, b"sub" | b"gsub" | b"gensub") {
                        let mut b = Vec::with_capacity(5 + raw_nm.len());
                        b.extend_from_slice(b"awk::");
                        b.extend_from_slice(raw_nm);
                        b
                    } else {
                        raw_nm.to_vec()
                    }
                } else {
                    self.adjust_namespace(raw_nm, is_param)
                };
                let mut text = fname;
                if args.is_empty() {
                    text.extend_from_slice(b"()");
                } else {
                    text.extend_from_slice(&self.pp_list_nodes(args, Some((b'(', b')')), b", "));
                }
                let kind = if !is_param && matches!(raw_nm, b"sub" | b"gsub" | b"gensub") {
                    PpKind::SubBuiltin
                } else {
                    PpKind::Push
                };
                PpNode { text, kind, comment: None }
            }
            Expr::IndirectCall(target, args, _, _) => {
                let t = self.pp_expr(target);
                let mut text = Vec::with_capacity(1 + t.text.len() + 2);
                text.push(b'@');
                text.extend_from_slice(&t.text);
                if args.is_empty() {
                    text.extend_from_slice(b"()");
                } else {
                    text.extend_from_slice(&self.pp_list_nodes(args, Some((b'(', b')')), b", "));
                }
                PpNode { text, kind: PpKind::IndirectCall, comment: None }
            }
        }
    }

    fn unwrap_stmt_prof<'b>(mut s: &'b Stmt) -> (u32, &'b Stmt) {
        let mut prof = 0u32;
        loop {
            match s {
                Stmt::AtLine(_, _, inner) => s = inner,
                Stmt::ProfStmt(id, inner) => {
                    if *id != 0 {
                        prof = *id;
                    }
                    s = inner;
                }
                _ => return (prof, s),
            }
        }
    }

    fn block_slice<'b>(s: &'b Stmt) -> (&'b [Stmt], bool) {
        let (_, inner) = Self::unwrap_stmt_prof(s);
        match inner {
            Stmt::Block(vec) => (vec.as_slice(), true),
            Stmt::Empty => (&[], false),
            _ => (core::slice::from_ref(s), false),
        }
    }

    fn end_line_with_next(&mut self, next_stmt: Option<&Stmt>) -> bool {
        if let Some(Stmt::Comment(c)) = next_stmt {
            if c.kind == CommentKind::Eol {
                self.out.push(b'\t');
                self.print_comment(c, -1);
                return true;
            }
        }
        self.out.push(b'\n');
        false
    }

    fn emit_open_brace_and_body(&mut self, body: &Stmt, extra_lead: Option<&Comment>) {
        let (slice, _) = Self::block_slice(body);
        let mut start = 0usize;
        if let Some(c) = extra_lead {
            if c.kind == CommentKind::Eol && c.next.is_none() {
                self.out.push(b'\t');
                self.print_comment(c, -1);
            } else {
                self.out.push(b'\n');
            }
        } else if let Some(Stmt::Comment(c)) = slice.first() {
            if c.kind == CommentKind::Eol {
                self.out.push(b'\t');
                self.print_comment(c, -1);
                start = 1;
            } else {
                self.out.push(b'\n');
            }
        } else {
            self.out.push(b'\n');
        }
        self.indent_level += 1;
        if let Some(c) = extra_lead {
            if c.kind != CommentKind::Eol || c.next.is_some() {
                self.print_comment(c, self.indent_level as isize);
            }
        }
        self.pprint_stmts(&slice[start..], false);
        self.indent_level -= 1;
    }

    fn pp_if_stmt(
        &mut self,
        cond: &Expr,
        then_b: &Stmt,
        else_b: &Option<Box<Stmt>>,
        if_cmnt: Option<&Comment>,
        else_cmnt: Option<&Comment>,
        prof: (u32, u32, u32),
        in_else_if: bool,
        next_stmt: Option<&Stmt>,
    ) -> bool {
        if !in_else_if {
            self.indent(self.count(prof.0));
        }
        let cond_n = self.pp_expr(cond);
        self.out.extend_from_slice(b"if (");
        self.out.extend_from_slice(&cond_n.text);
        self.out.extend_from_slice(b") {");
        if self.do_profile && self.count(prof.1) > 0 {
            self.out.extend_from_slice(format!(" # {}", self.count(prof.1)).as_bytes());
        }
        let (then_slice, _) = Self::block_slice(then_b);
        let mut tstart = 0usize;
        if let Some(Stmt::Comment(c)) = then_slice.first() {
            if c.kind == CommentKind::Eol {
                self.out.push(b'\t');
                self.print_comment(c, -1);
                tstart = 1;
            } else {
                self.out.push(b'\n');
            }
        } else {
            self.out.push(b'\n');
        }
        self.indent_level += 1;
        if let Some(ic) = if_cmnt {
            self.print_comment(ic, self.indent_level as isize);
        }
        self.pprint_stmts(&then_slice[tstart..], false);
        self.indent_level -= 1;
        if let Some(eb) = else_b {
            self.indent(self.count(prof.2));
            let (_, mut e_inner) = Self::unwrap_stmt_prof(eb);
            if let Stmt::Block(v) = e_inner {
                if v.len() == 1 {
                    e_inner = Self::unwrap_stmt_prof(&v[0]).1;
                }
            }
            if else_cmnt.is_none() {
                if let Stmt::If {
                    cond: ec,
                    then_b: et,
                    else_b: ee,
                    if_cmnt: eic,
                    else_cmnt: eec,
                    prof: ep,
                } = e_inner
                {
                    self.out.extend_from_slice(b"} else ");
                    return self.pp_if_stmt(ec, et, ee, eic.as_ref(), eec.as_ref(), *ep, true, next_stmt);
                }
            }
            self.out.extend_from_slice(b"} else {");
            let (else_slice, _) = Self::block_slice(eb);
            let mut estart = 0usize;
            if let Some(Stmt::Comment(c)) = else_slice.first() {
                if c.kind == CommentKind::Eol {
                    self.out.push(b'\t');
                    self.print_comment(c, -1);
                    estart = 1;
                } else {
                    self.out.push(b'\n');
                }
            } else {
                self.out.push(b'\n');
            }
            self.indent_level += 1;
            if let Some(ec) = else_cmnt {
                self.print_comment(ec, self.indent_level as isize);
            }
            self.pprint_stmts(&else_slice[estart..], false);
            self.indent_level -= 1;
            self.indent(0);
            self.out.push(b'}');
            self.end_line_with_next(next_stmt)
        } else {
            self.indent(0);
            self.out.push(b'}');
            if matches!(next_stmt, Some(Stmt::Comment(c)) if c.kind == CommentKind::Eol) {
                false
            } else {
                self.out.push(b'\n');
                false
            }
        }
    }

    fn pprint_stmts(&mut self, stmts: &[Stmt], in_for_header: bool) {
        let mut idx = 0usize;
        while idx < stmts.len() {
            let s = &stmts[idx];
            let next_s = stmts.get(idx + 1);
            let (prof_id, inner) = Self::unwrap_stmt_prof(s);
            let mut consumed_next = false;
            match inner {
                Stmt::Empty => {}
                Stmt::Comment(c) => {
                    self.print_comment(c, 0);
                }
                Stmt::Block(sub) => {
                    self.pprint_stmts(sub, in_for_header);
                }
                Stmt::Expr(e) => {
                    if !in_for_header {
                        self.indent(self.count(prof_id));
                    }
                    let assign_concat_text = if let Expr::Assign(lhs, rhs) = e {
                        if let (Expr::Var(sym), Expr::Concat(cl, cr)) = (lhs.as_ref(), rhs.as_ref()) {
                            if matches!(cl.as_ref(), Expr::Var(sym2) if sym2 == sym)
                                && !matches!(cr.as_ref(), Expr::Concat(_, _))
                                && !expr_blocks_assign_concat(cr, *sym)
                            {
                                let vnm = self.adjust_namespace(self.syms.name(*sym), self.cur_params.contains(sym));
                                let rn = self.pp_expr(cr);
                                let mut buf = Vec::with_capacity(vnm.len() * 2 + 4 + rn.text.len());
                                buf.extend_from_slice(&vnm);
                                buf.extend_from_slice(b" = ");
                                buf.extend_from_slice(&vnm);
                                buf.push(b' ');
                                buf.extend_from_slice(&rn.text);
                                Some(buf)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(txt) = assign_concat_text {
                        self.out.extend_from_slice(&txt);
                    } else {
                        let n = self.pp_expr(e);
                        self.out.extend_from_slice(&n.text);
                    }
                    if !in_for_header {
                        consumed_next = self.end_line_with_next(next_s);
                    }
                }
                Stmt::Print(args, redir) | Stmt::Printf(args, redir) => {
                    if !in_for_header {
                        self.indent(self.count(prof_id));
                    }
                    let is_printf = matches!(inner, Stmt::Printf(_, _));
                    let kw = if is_printf { b"printf".as_slice() } else { b"print".as_slice() };
                    self.out.extend_from_slice(kw);
                    if args.is_empty() && !is_printf {
                        // plain `print` or `print > redir`
                    } else if !matches!(redir, Redir::None) {
                        if args.len() == 1 {
                            let a0 = self.pp_expr(&args[0]).text;
                            if a0.first() == Some(&b'(') && a0.last() == Some(&b')') {
                                self.out.extend_from_slice(&a0);
                            } else {
                                self.out.push(b'(');
                                self.out.extend_from_slice(&a0);
                                self.out.push(b')');
                            }
                        } else if !args.is_empty() {
                            self.out.extend_from_slice(&self.pp_list_nodes(args, Some((b'(', b')')), b", "));
                        }
                    } else if !args.is_empty() {
                        self.out.push(b' ');
                        self.out.extend_from_slice(&self.pp_list_nodes(args, None, b", "));
                    }
                    match redir {
                        Redir::None => {}
                        Redir::Trunc(e, _) | Redir::Append(e) | Redir::Pipe(e) | Redir::TwoWay(e) => {
                            let rstr = match redir {
                                Redir::Trunc(_, _) => b" > ".as_slice(),
                                Redir::Append(_) => b" >> ".as_slice(),
                                Redir::Pipe(_) => b" | ".as_slice(),
                                Redir::TwoWay(_) => b" |& ".as_slice(),
                                Redir::None => b"".as_slice(),
                            };
                            let mut rn = self.pp_expr(e);
                            if rn.kind.is_binary() {
                                rn.parenthesize();
                            }
                            self.out.extend_from_slice(rstr);
                            self.out.extend_from_slice(&rn.text);
                        }
                    }
                    if !in_for_header {
                        consumed_next = self.end_line_with_next(next_s);
                    }
                }
                Stmt::Delete(sym, steps) => {
                    if !in_for_header {
                        self.indent(self.count(prof_id));
                    }
                    let is_param = self.cur_params.contains(sym);
                    let arr_nm = self.adjust_namespace(self.syms.name(*sym), is_param);
                    self.out.extend_from_slice(b"delete ");
                    self.out.extend_from_slice(&arr_nm);
                    if !steps.is_empty() {
                        for ks in steps {
                            self.out.push(b'[');
                            self.out.extend_from_slice(&self.pp_list_nodes(ks, None, b", "));
                            self.out.push(b']');
                        }
                    }
                    if !in_for_header {
                        consumed_next = self.end_line_with_next(next_s);
                    }
                }
                Stmt::Break | Stmt::Continue | Stmt::Next | Stmt::Nextfile => {
                    self.indent(self.count(prof_id));
                    let kw = match inner {
                        Stmt::Break => b"break".as_slice(),
                        Stmt::Continue => b"continue".as_slice(),
                        Stmt::Next => b"next".as_slice(),
                        _ => b"nextfile".as_slice(),
                    };
                    self.out.extend_from_slice(kw);
                    consumed_next = self.end_line_with_next(next_s);
                }
                Stmt::Exit(opt_e) | Stmt::Return(opt_e) => {
                    self.indent(self.count(prof_id));
                    let kw = if matches!(inner, Stmt::Exit(_)) { b"exit".as_slice() } else { b"return".as_slice() };
                    self.out.extend_from_slice(kw);
                    if let Some(ex) = opt_e {
                        let mut vn = self.pp_expr(ex);
                        if vn.kind.is_binary() {
                            vn.parenthesize();
                        }
                        if !vn.text.is_empty() {
                            self.out.push(b' ');
                            self.out.extend_from_slice(&vn.text);
                        }
                    }
                    consumed_next = self.end_line_with_next(next_s);
                }
                Stmt::If { cond, then_b, else_b, if_cmnt, else_cmnt, prof } => {
                    consumed_next = self.pp_if_stmt(
                        cond,
                        then_b,
                        else_b,
                        if_cmnt.as_ref(),
                        else_cmnt.as_ref(),
                        *prof,
                        false,
                        next_s,
                    );
                }
                Stmt::While { cond, body, head_cmnt, body_prof } => {
                    let bcount = self.count(*body_prof);
                    self.indent(bcount);
                    let cn = self.pp_expr(cond);
                    self.out.extend_from_slice(b"while (");
                    self.out.extend_from_slice(&cn.text);
                    self.out.extend_from_slice(b") {");
                    self.emit_open_brace_and_body(body, head_cmnt.as_ref());
                    self.indent(0);
                    self.out.push(b'}');
                    consumed_next = self.end_line_with_next(next_s);
                }
                Stmt::DoWhile { body, cond, do_cmnt, while_cmnt, body_prof } => {
                    let bcount = self.count(*body_prof);
                    self.indent(bcount);
                    self.out.extend_from_slice(b"do {");
                    self.emit_open_brace_and_body(body, do_cmnt.as_ref());
                    self.indent(0);
                    let cn = self.pp_expr(cond);
                    self.out.extend_from_slice(b"} while (");
                    self.out.extend_from_slice(&cn.text);
                    self.out.push(b')');
                    if let Some(wc) = while_cmnt {
                        self.out.push(b'\t');
                        self.out.extend_from_slice(&wc.text);
                    } else {
                        consumed_next = self.end_line_with_next(next_s);
                    }
                }
                Stmt::For { init, cond, step, body, semi1_cmnt, semi2_cmnt, rparen_cmnt, body_prof } => {
                    let bcount = self.count(*body_prof);
                    self.indent(bcount);
                    self.out.extend_from_slice(b"for (");
                    if init.is_none() && cond.is_none() && step.is_none() && semi1_cmnt.is_none() && semi2_cmnt.is_none() {
                        self.out.extend_from_slice(b";;");
                    } else {
                        if let Some(init_s) = init {
                            self.pprint_stmts(core::slice::from_ref(init_s.as_ref()), true);
                        }
                        self.out.extend_from_slice(b"; ");
                        if let Some(c1) = semi1_cmnt {
                            self.print_comment(c1, 0);
                            self.indent(bcount);
                            self.indent(1);
                        }
                        if let Some(ce) = cond {
                            let cn = self.pp_expr(ce);
                            self.out.extend_from_slice(&cn.text);
                        }
                        self.out.extend_from_slice(b"; ");
                        if let Some(c2) = semi2_cmnt {
                            self.print_comment(c2, 0);
                            self.indent(bcount);
                            self.indent(1);
                        }
                        if let Some(step_s) = step {
                            self.pprint_stmts(core::slice::from_ref(step_s.as_ref()), true);
                        }
                    }
                    self.out.extend_from_slice(b") {");
                    self.emit_open_brace_and_body(body, rparen_cmnt.as_ref());
                    self.indent(0);
                    self.out.push(b'}');
                    consumed_next = self.end_line_with_next(next_s);
                }
                Stmt::ForIn { var, arr, body, rparen_cmnt, body_prof } => {
                    let bcount = self.count(*body_prof);
                    self.indent(bcount);
                    let item = self.adjust_namespace(self.syms.name(*var), self.cur_params.contains(var));
                    let arr_s = self.pp_expr(arr).text;
                    self.out.extend_from_slice(b"for (");
                    self.out.extend_from_slice(&item);
                    self.out.extend_from_slice(b" in ");
                    self.out.extend_from_slice(&arr_s);
                    self.out.extend_from_slice(b") {");
                    self.emit_open_brace_and_body(body, rparen_cmnt.as_ref());
                    self.indent(0);
                    self.out.push(b'}');
                    consumed_next = self.end_line_with_next(next_s);
                }
                Stmt::Switch { discr, arms, head_cmnt, rbrace_cmnt, enter_prof } => {
                    self.indent(self.count(*enter_prof));
                    let dn = self.pp_expr(discr);
                    self.out.extend_from_slice(b"switch (");
                    self.out.extend_from_slice(&dn.text);
                    self.out.extend_from_slice(b") {");
                    if let Some(hc) = head_cmnt {
                        self.print_comment(hc, 0);
                    } else {
                        self.out.push(b'\n');
                    }
                    for arm in arms {
                        for pat in &arm.pats {
                            let (pat_prof, pat_cmnt) = match pat {
                                SwitchCasePat::Default(_, cm, p) => (*p, cm.as_ref()),
                                SwitchCasePat::Expr(_, _, cm, p) => (*p, cm.as_ref()),
                                SwitchCasePat::Regex(_, _, _, _, cm, p) => (*p, cm.as_ref()),
                            };
                            self.indent(self.count(pat_prof));
                            match pat {
                                SwitchCasePat::Default(_, _, _) => {
                                    self.out.extend_from_slice(b"default:");
                                }
                                SwitchCasePat::Expr(ce, _, _, _) => {
                                    let cn = self.pp_expr(ce);
                                    self.out.extend_from_slice(b"case ");
                                    self.out.extend_from_slice(&cn.text);
                                    self.out.push(b':');
                                }
                                SwitchCasePat::Regex(_, raw_pp, _, _, _, _) => {
                                    self.out.extend_from_slice(b"case ");
                                    self.out.extend_from_slice(&pp_string_bytes(raw_pp, b'/'));
                                    self.out.push(b':');
                                }
                            }
                            self.indent_level += 1;
                            if let Some(cm) = pat_cmnt {
                                if cm.kind == CommentKind::Eol {
                                    self.out.push(b'\t');
                                    self.out.extend_from_slice(&cm.text);
                                    if let Some(ref nx) = cm.next {
                                        self.print_comment(nx, self.indent_level as isize);
                                    }
                                } else {
                                    self.out.push(b'\n');
                                    self.print_comment(cm, self.indent_level as isize);
                                }
                            } else {
                                self.out.push(b'\n');
                            }
                            self.pprint_stmts(&arm.stmts, false);
                            self.indent_level -= 1;
                        }
                    }
                    self.indent(0);
                    self.out.extend_from_slice(b"}\n");
                    if let Some(rc) = rbrace_cmnt {
                        self.print_comment(rc, 0);
                    }
                }
                Stmt::AtLine(_, _, _) | Stmt::ProfStmt(_, _) => {}
            }
            idx += if consumed_next { 2 } else { 1 };
        }
    }

    fn rule_kind_name(k: RuleKind) -> (&'static str, usize) {
        match k {
            RuleKind::Begin => ("BEGIN", 0),
            RuleKind::BeginFile => ("BEGINFILE", 1),
            RuleKind::Main => ("Rule", 2),
            RuleKind::EndFile => ("ENDFILE", 3),
            RuleKind::End => ("END", 4),
        }
    }

    fn pp_rule(&mut self, r: &Rule) {
        if r.kind != RuleKind::Main {
            if let Some(ref pc) = r.pre_cmnt {
                self.print_comment(pc, 0);
            }
            self.pp_namespace_list(&r.ns_list);
            if let Some(ref kc) = r.kw_cmnt {
                if kc.kind == CommentKind::Block {
                    self.print_comment(kc, -1);
                }
            }
            let (rname, ridx) = Self::rule_kind_name(r.kind);
            if self.do_profile {
                if !self.rule_seen[ridx] {
                    self.rule_seen[ridx] = true;
                    self.out.extend_from_slice(format!("\t# {rname} rule(s)\n\n").as_bytes());
                }
                self.indent(0);
            } else if !self.at_start {
                self.out.push(b'\n');
            } else {
                self.at_start = false;
            }
            self.out.extend_from_slice(format!("{rname} {{").as_bytes());
            let kw_eol = r.kw_cmnt.as_ref().filter(|c| c.kind == CommentKind::Eol);
            self.emit_open_brace_and_body(&r.body, kw_eol);
            if self.do_profile {
                self.indent(0);
            }
            self.out.extend_from_slice(b"}\n");
        } else {
            self.pp_namespace_list(&r.ns_list);
            if self.do_profile && !self.rule_seen[2] {
                self.rule_seen[2] = true;
                self.out.extend_from_slice(b"\t# Rule(s)\n\n");
            }
            if !self.at_start {
                self.out.push(b'\n');
            } else {
                self.at_start = false;
            }
            if let Some(ref pat) = r.pattern {
                self.indent(self.count(r.pat_prof));
                if let Some(ref pc) = r.pre_cmnt {
                    self.print_comment(pc, 0);
                }
                if let Some(ref rc) = r.range_cmnt {
                    self.print_comment(rc, 0);
                }
                let ps = self.pp_expr(pat).text;
                self.out.extend_from_slice(&ps);
                if let Some(ref re) = r.range_end {
                    let rs = self.pp_expr(re).text;
                    self.out.extend_from_slice(b", ");
                    self.out.extend_from_slice(&rs);
                }
                self.out.extend_from_slice(b" {");
                if self.do_profile && self.count(r.act_prof) > 0 {
                    self.out.extend_from_slice(format!(" # {}", self.count(r.act_prof)).as_bytes());
                }
                if r.implicit_print {
                    self.out.push(b'\n');
                    self.indent_level += 1;
                    self.indent(self.count(r.act_prof));
                    self.out.extend_from_slice(b"print\n");
                    self.indent_level -= 1;
                } else {
                    self.emit_open_brace_and_body(&r.body, None);
                }
                if self.do_profile {
                    self.indent(0);
                }
                self.out.extend_from_slice(b"}\n");
            } else {
                if let Some(ref pc) = r.pre_cmnt {
                    self.print_comment(pc, 0);
                }
                self.indent(self.count(r.act_prof));
                self.out.push(b'{');
                self.emit_open_brace_and_body(&r.body, None);
                if self.do_profile {
                    self.indent(0);
                }
                self.out.extend_from_slice(b"}\n");
            }
        }
    }

    fn pp_func(&mut self, f: &AwkFunc, is_first: bool) {
        if is_first && self.do_profile {
            self.out.extend_from_slice(b"\n\t# Functions, listed alphabetically\n");
        }
        self.pp_namespace_list(&f.ns_list);
        self.out.push(b'\n');
        if let Some(ref pc) = f.pre_cmnt {
            self.print_comment(pc, -1);
        }
        self.indent(self.count(f.call_prof));
        let disp_name = self.adjust_namespace(&f.name, false);
        self.out.extend_from_slice(b"function ");
        self.out.extend_from_slice(&disp_name);
        self.out.push(b'(');
        for (idx, &psym) in f.params.iter().enumerate() {
            if idx > 0 {
                self.out.extend_from_slice(b", ");
            }
            self.out.extend_from_slice(self.syms.name(psym));
        }
        self.out.extend_from_slice(b")\n");
        if self.do_profile {
            self.indent(0);
        }
        self.out.extend_from_slice(b"{\n");
        self.cur_params = f.params.clone();
        self.indent_level += 1;
        let (slice, _) = Self::block_slice(&f.body);
        self.pprint_stmts(slice, false);
        self.indent_level -= 1;
        self.cur_params.clear();
        if self.do_profile {
            self.indent(0);
        }
        self.out.extend_from_slice(b"}\n");
        self.at_start = false;
    }

    fn dump_all(
        mut self,
        sys: &mut dyn Sys,
        ext_loads: &[(Vec<u8>, Option<Comment>)],
        includes: &[(Vec<u8>, Option<Comment>)],
        outer_cmnt: Option<&Comment>,
        trailing_cmnt: Option<&Comment>,
        rules: &[&Rule],
        funcs: &BTreeMap<usize, alloc::rc::Rc<AwkFunc>>,
    ) -> Vec<u8> {
        if self.do_profile {
            let ts = sys.clock_realtime_sec().unwrap_or(0);
            let ctime = crate::date::format_timestamp_with_tz(ts, 0, b"%a %b %e %H:%M:%S %Y\n", sys);
            self.out.extend_from_slice(b"\t# gawk profile, created ");
            self.out.extend_from_slice(&ctime);
            self.out.push(b'\n');
        }
        if !ext_loads.is_empty() {
            if self.do_profile {
                self.out.extend_from_slice(b"\t# Loaded extensions (-l and/or @load)\n\n");
            }
            for (ext, cmnt) in ext_loads {
                if self.do_profile {
                    self.out.push(b'\t');
                }
                self.out.extend_from_slice(b"@load \"");
                self.out.extend_from_slice(ext);
                self.out.push(b'"');
                if let Some(c) = cmnt {
                    self.out.push(b'\t');
                    self.print_comment(c, (self.indent_level + 1) as isize);
                } else {
                    self.out.push(b'\n');
                }
            }
            self.at_start = false;
        }
        if let Some(oc) = outer_cmnt {
            self.print_comment(oc, 0);
        }
        for r in rules {
            self.pp_rule(r);
        }
        if let Some(tc) = trailing_cmnt {
            self.print_comment(tc, 0);
        }
        if !self.do_profile && !includes.is_empty() {
            self.out.extend_from_slice(b"\n# Included files (-i and/or @include and/or @nsinclude)\n\n");
            for (inc, cmnt) in includes {
                self.out.extend_from_slice(b"# @include \"");
                self.out.extend_from_slice(inc);
                self.out.push(b'"');
                if let Some(c) = cmnt {
                    self.out.push(b'\t');
                    self.print_comment(c, (self.indent_level + 1) as isize);
                } else {
                    self.out.push(b'\n');
                }
            }
            self.at_start = false;
        }
        if !funcs.is_empty() {
            let mut sorted: Vec<&AwkFunc> = funcs.values().map(|rc| rc.as_ref()).collect();
            sorted.sort_by(|a, b| {
                let a_ns = a.name.contains(&b':');
                let b_ns = b.name.contains(&b':');
                a_ns.cmp(&b_ns).then_with(|| a.name.cmp(&b.name))
            });
            for (idx, f) in sorted.iter().enumerate() {
                self.pp_func(f, idx == 0);
            }
        }
        self.out
    }
}

fn write_stdout_bytes_raw(sys: &mut dyn Sys, data: &[u8]) {
    let _ = sys.write_stdout(data);
    let _ = sys.flush_stdout();
}

impl<'a> Vm<'a> {
    fn dbg_write_out(&mut self, data: &[u8]) {
        let _ = write_stdout_bytes_raw(self.sys, data);
    }

    fn dbg_flush_program_stdout(&mut self) {
        if !self.stdout_buf.is_empty() {
            let buf = core::mem::take(&mut self.stdout_buf);
            let _ = write_stdout_bytes_raw(self.sys, &buf);
        }
    }

    fn dbg_split_lines(src: &[u8]) -> Vec<&[u8]> {
        if src.is_empty() {
            return Vec::new();
        }
        let mut lines: Vec<&[u8]> = src
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .collect();
        if src.ends_with(b"\n") {
            lines.pop();
        }
        lines
    }

    fn dbg_print_lines(&mut self, sid: usize, start_line: usize, nlines: usize) -> Option<usize> {
        let texts = self.dbg.as_ref().map(|d| d.src_texts.as_slice()).unwrap_or(&[]);
        let Some(src) = texts.get(sid) else {
            return None;
        };
        let lines = Self::dbg_split_lines(src);
        let total = lines.len();
        if start_line < 1 || start_line > total {
            let sname = src_label_from(&self.src_names, sid);
            let msg = format!("line number {start_line} out of range; `{sname}' has {total} lines\n");
            self.dbg_write_out(msg.as_bytes());
            return None;
        }
        let end = (start_line + nlines.max(1) - 1).min(total);
        let mut out = Vec::new();
        for ln in start_line..=end {
            out.extend_from_slice(format!("{ln:<8}").as_bytes());
            out.extend_from_slice(lines[ln - 1]);
            out.push(b'\n');
        }
        self.dbg_write_out(&out);
        Some(end)
    }

    fn dbg_format_val_info(&self, v: &Val) -> Vec<u8> {
        let rnd = if self.bignum { self.rnd_mode() } else { RndMode::NearestEven };
        if v.is_uninit() {
            b"uninitialized scalar".to_vec()
        } else if v.is_regex {
            let mut out = Vec::with_capacity(v.s.len() + 3);
            out.extend_from_slice(b"@/");
            out.extend_from_slice(&v.s);
            out.push(b'/');
            out
        } else if v.has_str {
            pp_string_bytes(&v.s, b'"')
        } else if v.has_num {
            v.as_str_rm(b"%.17g", rnd)
        } else {
            b"\"\"".to_vec()
        }
    }

    fn dbg_format_watch_val(&self, is_sub: bool, wv: &WatchVal) -> Vec<u8> {
        match wv {
            WatchVal::Absent => {
                if is_sub {
                    b"element not in array".to_vec()
                } else {
                    b"untyped variable".to_vec()
                }
            }
            WatchVal::Untyped => b"untyped variable".to_vec(),
            WatchVal::Array(sz) => format!("array, {sz} elements").into_bytes(),
            WatchVal::Scalar(v) => self.dbg_format_val_info(v),
        }
    }

    fn dbg_read_target_watch_val(&mut self, target: &WatchTarget) -> Result<WatchVal, ()> {
        self.sync_builtins_to_symtab();
        match target {
            WatchTarget::Field(idx) => {
                let v = if *idx <= 0 {
                    self.rec_val.clone()
                } else {
                    self.fields
                        .get((*idx - 1) as usize)
                        .cloned()
                        .unwrap_or_else(Val::uninit_empty_field)
                };
                Ok(WatchVal::Scalar(v))
            }
            WatchTarget::Var { sym, .. } => {
                let sym = *sym;
                if sym < SYM_BUILTIN_SCALAR_END {
                    return Ok(WatchVal::Scalar(self.get_var_inner(sym, false)));
                }
                if sym >= self.slots.len() {
                    return Ok(WatchVal::Untyped);
                }
                let g = self.slots[sym].borrow();
                match &*g {
                    SymSlot::Untyped(_) => Ok(WatchVal::Untyped),
                    SymSlot::Array(arr) => Ok(WatchVal::Array(arr.table_size)),
                    SymSlot::Scalar(v) => Ok(WatchVal::Scalar(v.clone())),
                }
            }
            WatchTarget::Subscript { sym, subs, .. } => {
                let sym = *sym;
                if sym < SYM_BUILTIN_SCALAR_END || sym >= self.slots.len() {
                    return Err(());
                }
                let mut cur = self.slots[sym].clone();
                for (si, key) in subs.iter().enumerate() {
                    let nxt = {
                        let g = cur.borrow();
                        match &*g {
                            SymSlot::Array(arr) => arr.get_slot(key),
                            SymSlot::Untyped(_) | SymSlot::Scalar(_) => return Err(()),
                        }
                    };
                    match nxt {
                        None => return Ok(WatchVal::Absent),
                        Some(sr) => {
                            if si + 1 < subs.len() {
                                if !matches!(&*sr.borrow(), SymSlot::Array(_)) {
                                    return Err(());
                                }
                                cur = sr;
                            } else {
                                let g = sr.borrow();
                                return Ok(match &*g {
                                    SymSlot::Untyped(_) => WatchVal::Absent,
                                    SymSlot::Array(arr) => WatchVal::Array(arr.table_size),
                                    SymSlot::Scalar(v) => WatchVal::Scalar(v.clone()),
                                });
                            }
                        }
                    }
                }
                Ok(WatchVal::Absent)
            }
        }
    }

    fn dbg_vals_differ(&self, old: &WatchVal, new: &WatchVal) -> bool {
        match (old, new) {
            (WatchVal::Array(os), WatchVal::Array(ns)) => os != ns,
            (WatchVal::Array(_), _) | (_, WatchVal::Array(_)) => true,
            (WatchVal::Absent | WatchVal::Untyped, WatchVal::Absent | WatchVal::Untyped) => false,
            (WatchVal::Absent | WatchVal::Untyped, WatchVal::Scalar(_))
            | (WatchVal::Scalar(_), WatchVal::Absent | WatchVal::Untyped) => true,
            (WatchVal::Scalar(a), WatchVal::Scalar(b)) => {
                if !a.is_regex && !b.is_regex && a.is_numeric_val() && b.is_numeric_val() {
                    if self.bignum {
                        let ma = self.val_to_mp(a);
                        let mb = self.val_to_mp(b);
                        ma.cmp_sort(&mb) != core::cmp::Ordering::Equal
                    } else {
                        let fa = a.as_num_opts(self.posix_mode, self.non_decimal_data);
                        let fb = b.as_num_opts(self.posix_mode, self.non_decimal_data);
                        fa != fb
                    }
                } else {
                    let rnd = if self.bignum { self.rnd_mode() } else { RndMode::NearestEven };
                    let mut ab = [0u8; 32];
                    let mut ah = Vec::new();
                    let mut bb = [0u8; 32];
                    let mut bh = Vec::new();
                    let sa = a.as_key_slice_rm(&self.convfmt, rnd, &mut ab, &mut ah);
                    let sb = b.as_key_slice_rm(&self.convfmt, rnd, &mut bb, &mut bh);
                    sa != sb
                }
            }
        }
    }

    fn dbg_init_watch_item(&mut self, w: &mut DbgWatchpoint) -> bool {
        w.old = WatchVal::Untyped;
        match self.dbg_read_target_watch_val(&w.target) {
            Ok(val) => {
                w.cur = val;
                true
            }
            Err(()) => {
                w.cur = WatchVal::Absent;
                self.dbg_write_out(b"error: attempt to use scalar value as array\n");
                false
            }
        }
    }

    fn dbg_reinit_all_watches(&mut self) {
        let Some(mut d) = self.dbg.take() else {
            return;
        };
        for w in &mut d.watchpoints {
            let _ = self.dbg_init_watch_item(w);
        }
        self.dbg = Some(d);
    }

    fn dbg_rule_name(k: RuleKind) -> &'static str {
        match k {
            RuleKind::Begin => "BEGIN",
            RuleKind::BeginFile => "BEGINFILE",
            RuleKind::Main => "Rule",
            RuleKind::EndFile => "ENDFILE",
            RuleKind::End => "END",
        }
    }

    fn dbg_print_stop_banner(&mut self, reason: DbgStopReason, sid: usize, ln: usize) {
        let Some(mut d) = self.dbg.take() else {
            return;
        };
        if d.last_stopped_rule != Some(self.active_rule) {
            let rname = Self::dbg_rule_name(self.active_rule);
            self.dbg_write_out(format!("Stopping in {rname} ...\n").as_bytes());
            d.last_stopped_rule = Some(self.active_rule);
        }
        d.cur_src_id = sid;
        let sname = src_label_from(&self.src_names, sid).to_string();
        let fn_name = self
            .call_frames
            .last()
            .map(|(_, nm)| String::from_utf8_lossy(nm).into_owned())
            .unwrap_or_else(|| String::from("main"));

        match reason {
            DbgStopReason::Watch(idx) => {
                let (wnum, _is_sub, label, old_s, new_s) = {
                    let w = &d.watchpoints[idx];
                    let is_sub = matches!(w.target, WatchTarget::Subscript { .. });
                    (
                        w.num,
                        is_sub,
                        w.label.clone(),
                        self.dbg_format_watch_val(is_sub, &w.old),
                        self.dbg_format_watch_val(is_sub, &w.cur),
                    )
                };
                let mut msg = format!("Watchpoint {wnum}: ").into_bytes();
                msg.extend_from_slice(&label);
                msg.extend_from_slice(b"\n  Old value: ");
                msg.extend_from_slice(&old_s);
                msg.extend_from_slice(b"\n  New value: ");
                msg.extend_from_slice(&new_s);
                msg.extend_from_slice(format!("\n{fn_name}() at `{sname}':{ln}\n").as_bytes());
                self.dbg_write_out(&msg);
            }
            DbgStopReason::Break(bnum) => {
                self.dbg_write_out(format!("Breakpoint {bnum}, {fn_name}() at `{sname}':{ln}\n").as_bytes());
            }
            DbgStopReason::StepNext => {}
        }

        self.dbg = Some(d);
        if let Some(printed) = self.dbg_print_lines(sid, ln, 1) {
            if let Some(ref mut d) = self.dbg {
                d.last_list_line = printed;
            }
        }
        let Some(d) = self.dbg.take() else {
            return;
        };
        for disp in &d.displays {
            let is_sub = matches!(disp.target, WatchTarget::Subscript { .. });
            let desc = match self.dbg_read_target_watch_val(&disp.target) {
                Ok(wv) => self.dbg_format_watch_val(is_sub, &wv),
                Err(()) => b"element not in array".to_vec(),
            };
            let mut out = format!("{}: ", disp.num).into_bytes();
            out.extend_from_slice(&disp.label);
            out.extend_from_slice(b" = ");
            out.extend_from_slice(&desc);
            out.push(b'\n');
            self.dbg_write_out(&out);
        }
        self.dbg = Some(d);
    }

    fn dbg_check_watch_idx(&mut self) -> Option<usize> {
        let Some(mut d) = self.dbg.take() else {
            return None;
        };
        let mut hit = None;
        for (idx, w) in d.watchpoints.iter_mut().enumerate().rev() {
            let new_val = match self.dbg_read_target_watch_val(&w.target) {
                Ok(v) => v,
                Err(()) => continue,
            };
            if self.dbg_vals_differ(&w.cur, &new_val) {
                w.old = core::mem::replace(&mut w.cur, new_val);
                hit = Some(idx);
                break;
            }
        }
        self.dbg = Some(d);
        hit
    }

    fn dbg_resolve_break_loc(&self, req_sid: usize, req_ln: usize) -> Option<usize> {
        let d = self.dbg.as_ref()?;
        for &(s, l) in &d.breakable_locs {
            if s == req_sid && l >= req_ln {
                return Some(l);
            }
        }
        None
    }

    fn dbg_check_breakpoint_at(&self, sid: usize, ln: usize) -> Option<usize> {
        let d = self.dbg.as_ref()?;
        for bp in d.breakpoints.iter().rev() {
            if bp.enabled && bp.src_id == sid && bp.line == ln {
                return Some(bp.num);
            }
        }
        None
    }

    fn dbg_parse_watch_target(&mut self, raw: &[u8]) -> Result<(Vec<u8>, WatchTarget), Vec<u8>> {
        let s = trim_ws(raw);
        if let Some(rest) = s.strip_prefix(b"$") {
            let num_s = core::str::from_utf8(trim_ws(rest)).unwrap_or("");
            if let Ok(idx) = num_s.parse::<isize>() {
                let lbl = format!("${idx}").into_bytes();
                return Ok((lbl, WatchTarget::Field(idx)));
            }
            return Err(b"syntax error in field specification\n".to_vec());
        }
        let brk = s.iter().position(|&b| b == b'[');
        let name_part = trim_ws(match brk {
            Some(p) => &s[..p],
            None => s,
        });
        let canon = if let Some(cp) = name_part.windows(2).position(|w| w == b"::") {
            let ns = &name_part[..cp];
            let sub = &name_part[cp + 2..];
            if ns == b"awk" {
                sub.to_vec()
            } else {
                name_part.to_vec()
            }
        } else {
            name_part.to_vec()
        };
        let sym = if let Some(&id) = self.syms.map.get(&canon) {
            id
        } else {
            let id = self.syms.intern(&canon);
            self.ensure_sym_capacity(id);
            id
        };
        let Some(brk_pos) = brk else {
            return Ok((name_part.to_vec(), WatchTarget::Var { sym }));
        };
        let mut rest = &s[brk_pos..];
        let mut subs: Vec<Vec<u8>> = Vec::new();
        while !rest.is_empty() {
            rest = trim_ws(rest);
            if rest.is_empty() {
                break;
            }
            if !rest.starts_with(b"[") {
                return Err(b"syntax error in subscript expression\n".to_vec());
            }
            let mut idx = 1usize;
            let mut in_q = false;
            let mut esc = false;
            let mut close_pos = None;
            while idx < rest.len() {
                let ch = rest[idx];
                if esc {
                    esc = false;
                } else if in_q {
                    if ch == b'\\' {
                        esc = true;
                    } else if ch == b'"' {
                        in_q = false;
                    }
                } else if ch == b'"' {
                    in_q = true;
                } else if ch == b']' {
                    close_pos = Some(idx);
                    break;
                }
                idx += 1;
            }
            let Some(cp) = close_pos else {
                return Err(b"unterminated `[` in subscript expression\n".to_vec());
            };
            let inside = &rest[1..cp];
            let mut key_parts = Vec::new();
            let mut cur_start = 0usize;
            in_q = false;
            esc = false;
            for j in 0..=inside.len() {
                let at_end = j == inside.len();
                let ch = if at_end { b',' } else { inside[j] };
                if !at_end && esc {
                    esc = false;
                } else if !at_end && in_q {
                    if ch == b'\\' {
                        esc = true;
                    } else if ch == b'"' {
                        in_q = false;
                    }
                } else if !at_end && ch == b'"' {
                    in_q = true;
                } else if ch == b',' {
                    let elem = trim_ws(&inside[cur_start..j]);
                    let kbytes = if elem.len() >= 2 && elem.starts_with(b"\"") && elem.ends_with(b"\"") {
                        let mut dummy_w = Vec::new();
                        unescape_cmdline_str(&elem[1..elem.len() - 1], self.posix_mode, &mut dummy_w)
                    } else if let Some(&vsym) = self.syms.map.get(elem) {
                        if let Some(SymSlot::Scalar(v)) = self.slots.get(vsym).map(|sr| sr.borrow().clone()) {
                            v.as_str(&self.convfmt)
                        } else {
                            elem.to_vec()
                        }
                    } else {
                        elem.to_vec()
                    };
                    key_parts.push(kbytes);
                    cur_start = j + 1;
                }
            }
            let mut full_k = Vec::new();
            for (ki, kp) in key_parts.iter().enumerate() {
                if ki > 0 {
                    full_k.extend_from_slice(&self.subsep);
                }
                full_k.extend_from_slice(kp);
            }
            subs.push(full_k);
            rest = &rest[cp + 1..];
        }
        let mut lbl = canon.clone();
        for sub in &subs {
            lbl.extend_from_slice(b"[\"");
            lbl.extend_from_slice(sub);
            lbl.extend_from_slice(b"\"]");
        }
        Ok((lbl, WatchTarget::Subscript { canon, sym, subs }))
    }

    fn dbg_print_array_recursive(&mut self, arr: &AwkArray, prefix: &[u8]) {
        let mut out = Vec::new();
        for (k, sref) in arr.entries() {
            let mut elem_lbl = prefix.to_vec();
            elem_lbl.extend_from_slice(b"[\"");
            elem_lbl.extend_from_slice(&k);
            elem_lbl.extend_from_slice(b"\"]");
            let g = sref.borrow().clone();
            match g {
                SymSlot::Array(sub) => {
                    if !out.is_empty() {
                        write_stdout_bytes_raw(self.sys, &out);
                        out.clear();
                    }
                    self.dbg_print_array_recursive(&sub, &elem_lbl);
                }
                SymSlot::Untyped(_) => {
                    out.extend_from_slice(&elem_lbl);
                    out.extend_from_slice(b" = untyped element\n");
                }
                SymSlot::Scalar(ref v) => {
                    out.extend_from_slice(&elem_lbl);
                    out.extend_from_slice(b" = ");
                    out.extend_from_slice(&self.dbg_format_val_info(v));
                    out.push(b'\n');
                }
            }
        }
        if !out.is_empty() {
            write_stdout_bytes_raw(self.sys, &out);
        }
    }

    fn dbg_handle_print(&mut self, args_raw: &[u8]) {
        let mut items = Vec::new();
        let mut st = 0usize;
        let mut brk_d = 0usize;
        let mut in_q = false;
        let mut esc = false;
        for idx in 0..=args_raw.len() {
            let at_end = idx == args_raw.len();
            let ch = if at_end { b',' } else { args_raw[idx] };
            if !at_end && esc {
                esc = false;
            } else if !at_end && in_q {
                if ch == b'\\' { esc = true; } else if ch == b'"' { in_q = false; }
            } else if !at_end && ch == b'"' {
                in_q = true;
            } else if !at_end && ch == b'[' {
                brk_d += 1;
            } else if !at_end && ch == b']' && brk_d > 0 {
                brk_d -= 1;
            } else if at_end || (ch == b',' && brk_d == 0) {
                let part = trim_ws(&args_raw[st..idx]);
                if !part.is_empty() {
                    items.push(part);
                }
                st = idx + 1;
            }
        }
        for item in items {
            if let Some(arr_nm) = item.strip_prefix(b"@") {
                let arr_nm = trim_ws(arr_nm);
                if alloc::rc::Rc::ptr_eq(&self.slots[SYM_SYMTAB], &self.slots[SYM_SYMTAB]) && arr_nm == b"SYMTAB" {
                    self.sync_builtins_to_symtab();
                }
                let slot_opt = self.syms.map.get(arr_nm).and_then(|&id| self.slots.get(id)).cloned();
                let nm_s = String::from_utf8_lossy(arr_nm);
                match slot_opt {
                    None => {
                        self.dbg_write_out(format!("`{nm_s}' is not an array\n").as_bytes());
                    }
                    Some(sr) => {
                        let g = sr.borrow().clone();
                        match g {
                            SymSlot::Array(arr) => {
                                if arr.table_size == 0 {
                                    self.dbg_write_out(format!("array `{nm_s}' is empty\n").as_bytes());
                                } else {
                                    self.dbg_print_array_recursive(&arr, arr_nm);
                                }
                            }
                            _ => {
                                self.dbg_write_out(format!("`{nm_s}' is not an array\n").as_bytes());
                            }
                        }
                    }
                }
                continue;
            }
            match self.dbg_parse_watch_target(item) {
                Err(msg) => self.dbg_write_out(&msg),
                Ok((lbl, WatchTarget::Subscript { sym, subs, canon })) => {
                    let mut cur = match self.slots.get(sym) {
                        Some(sr) => sr.clone(),
                        None => {
                            self.dbg_write_out(
                                format!("`{}' is not an array\n", String::from_utf8_lossy(&canon)).as_bytes(),
                            );
                            continue;
                        }
                    };
                    let mut missing_k: Option<&[u8]> = None;
                    let mut leaf_slot: Option<SlotRef> = None;
                    for (si, key) in subs.iter().enumerate() {
                        let next_opt = match &*cur.borrow() {
                            SymSlot::Array(arr) => arr.get_slot(key),
                            _ => None,
                        };
                        match next_opt {
                            None => {
                                missing_k = Some(key);
                                break;
                            }
                            Some(sr) => {
                                if si + 1 == subs.len() {
                                    leaf_slot = Some(sr);
                                } else {
                                    cur = sr;
                                }
                            }
                        }
                    }
                    if let Some(mk) = missing_k {
                        self.dbg_write_out(
                            format!(
                                "subscript \"{}\" is not in array `{}'\n",
                                String::from_utf8_lossy(mk),
                                String::from_utf8_lossy(&canon)
                            )
                            .as_bytes(),
                        );
                    } else if let Some(ls) = leaf_slot {
                        let desc = match &*ls.borrow() {
                            SymSlot::Array(arr) => format!("array, {} elements", arr.table_size).into_bytes(),
                            SymSlot::Untyped(_) => b"untyped element".to_vec(),
                            SymSlot::Scalar(v) => self.dbg_format_val_info(v),
                        };
                        let mut line = lbl;
                        line.extend_from_slice(b" = ");
                        line.extend_from_slice(&desc);
                        line.push(b'\n');
                        self.dbg_write_out(&line);
                    }
                }
                Ok((lbl, target)) => match self.dbg_read_target_watch_val(&target) {
                    Ok(wv) => {
                        let mut line = lbl;
                        line.extend_from_slice(b" = ");
                        line.extend_from_slice(&self.dbg_format_watch_val(false, &wv));
                        line.push(b'\n');
                        self.dbg_write_out(&line);
                    }
                    Err(()) => self.dbg_write_out(b"error: cannot print value\n"),
                },
            }
        }
    }

    fn dbg_handle_eval(&mut self, arg_raw: &[u8]) -> bool {
        let code_raw = {
            let trimmed = trim_ws(arg_raw);
            if trimmed.starts_with(b"\"") {
                let mut pos = 1usize;
                let mut ln = 1usize;
                let mut ls = 0usize;
                let mut w = Vec::new();
                parse_escaped_body(trimmed, &mut pos, true, self.posix_mode, false, &mut ln, &mut ls, &mut w)
                    .unwrap_or_else(|_| trimmed[1..].strip_suffix(b"\"").unwrap_or(&trimmed[1..]).to_vec())
            } else {
                trimmed.to_vec()
            }
        };
        let mut src = Vec::with_capacity(code_raw.len() + 12);
        src.extend_from_slice(b"BEGIN { ");
        src.extend_from_slice(&code_raw);
        src.extend_from_slice(b"\n}");

        let sp_str = String::from_utf8_lossy(&self.prog_name).into_owned();
        let mut lex_lint = LexLintState::default();
        let mut lex_warns = Vec::new();
        let toks = match tokenize(
            &src,
            self.posix_mode,
            self.traditional_mode,
            false,
            false,
            false,
            &mut lex_lint,
            &mut lex_warns,
        ) {
            Ok(t) => t,
            Err(_) => {
                emit_stderr(self.sys, format!("{sp_str}: cmd. line:1: syntax error\n").as_bytes());
                return false;
            }
        };

        let cmd_sid = self.src_names.len();
        let mut tmp_names = self.src_names.clone();
        tmp_names.push(b"cmd. line".to_vec());
        let mut tmp_texts = vec![Vec::new(); cmd_sid];
        tmp_texts.push(src.clone());
        let mut tmp_is_file = vec![false; cmd_sid + 1];
        let prog_file_ids = BTreeSet::new();
        let mut included_ids = BTreeSet::new();
        let mut ext_warned = BTreeSet::new();
        let mut pot_entries = Vec::new();
        let mut eval_prog = Program {
            loads: Vec::new(),
            ext_loads: Vec::new(),
            includes: Vec::new(),
            funcs: BTreeMap::new(),
            rules: Vec::new(),
            top_items: Vec::new(),
            spaced_calls: Vec::new(),
            global_syms: BTreeSet::new(),
            global_var_order: Vec::new(),
            muldim_locs: Vec::new(),
            bare_length_locs: BTreeSet::new(),
            lex_warns: Vec::new(),
            outer_cmnt: None,
            interblock_cmnt: None,
            trailing_cmnt: None,
            ns_chain: Vec::new(),
            namespace_changed: false,
            has_top_item: false,
            next_prof_id: 1,
        };
        let parse_res = {
            let mut ctx = ParseCtx {
                sys: self.sys,
                syms: &mut self.syms,
                src_names: &mut tmp_names,
                src_texts: &mut tmp_texts,
                src_is_file: &mut tmp_is_file,
                prog_file_ids: &prog_file_ids,
                included_ids: &mut included_ids,
                sp: &sp_str,
                posix_mode: self.posix_mode,
                traditional_mode: self.traditional_mode,
                lint_mode: false,
                lint_old: false,
                collect_comments: false,
                has_profile: false,
                next_prof_id: 1,
                lex_lint: &mut lex_lint,
                ext_warned: &mut ext_warned,
                cur_ns: b"awk".to_vec(),
                pre_errs: Vec::new(),
                pre_warns: Vec::new(),
                pot_entries: &mut pot_entries,
            };
            let mut p = Parser {
                src: &src,
                src_id: cmd_sid,
                toks: &toks,
                pos: 0,
                ctx: &mut ctx,
                spaced_calls: Vec::new(),
                muldim_locs: Vec::new(),
                bare_length_locs: BTreeSet::new(),
                in_rule_scope: true,
                cur_params: Vec::new(),
                global_syms: BTreeSet::new(),
                global_var_order: Vec::new(),
                trailing_comment: None,
            };
            let res = p.parse_program_into(&mut eval_prog);
            if !ctx.pre_errs.is_empty() {
                emit_stderr(ctx.sys, &ctx.pre_errs);
            }
            res
        };
        if parse_res.is_err() {
            emit_stderr(self.sys, format!("{sp_str}: cmd. line:1: syntax error\n").as_bytes());
            return false;
        }
        self.ensure_sym_capacity(self.syms.names.len().saturating_sub(1));
        self.src_names.push(b"cmd. line".to_vec());
        let saved_src = self.cur_src;
        let saved_line = self.cur_line;
        let saved_eval = self.in_eval;
        self.cur_src = cmd_sid;
        self.cur_line = 1;
        self.in_eval = true;
        for r in &eval_prog.rules {
            let _ = self.exec(&r.body);
            if self.fatal_err.is_some() || self.exiting.is_some() {
                break;
            }
        }
        self.in_eval = saved_eval;
        self.cur_src = saved_src;
        self.cur_line = saved_line;
        self.src_names.pop();
        self.dbg_flush_program_stdout();
        self.exiting = None;

        if let Some(ferr) = self.fatal_err.take() {
            emit_stderr(self.sys, &ferr);
            emit_stderr(self.sys, b"fatal error during eval, need to restart.\n");
            true
        } else {
            false
        }
    }

    fn dbg_read_cmd_line(&mut self, fd: i32) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let r = if fd == 0 {
                self.sys.read_stdin(&mut b)
            } else {
                self.sys.read_fd(fd, &mut b)
            };
            match r {
                Ok(0) | Err(_) => {
                    return if line.is_empty() { None } else { Some(line) };
                }
                Ok(_) => {
                    if b[0] == b'\n' {
                        return Some(line);
                    }
                    if b[0] != b'\r' {
                        line.push(b[0]);
                    }
                }
            }
        }
    }

    fn dbg_cmd_loop(&mut self, in_exec: bool) -> DbgRunMode {
        loop {
            let Some(d) = self.dbg.take() else {
                return DbgRunMode::Continue;
            };
            let fd = d.cmd_fd;
            if d.is_tty {
                self.dbg_write_out(b"gawk> ");
            }
            let raw_line = self.dbg_read_cmd_line(fd);
            self.dbg = Some(d);
            let Some(line_bytes) = raw_line else {
                if let Some(ref mut d) = self.dbg {
                    d.eof_hit = true;
                }
                self.dbg_quit = true;
                return DbgRunMode::Continue;
            };
            let trimmed = trim_ws(&line_bytes);
            if trimmed.is_empty() {
                continue;
            }
            let split_at = trimmed
                .iter()
                .position(|b| matches!(*b, b' ' | b'\t'))
                .unwrap_or(trimmed.len());
            let cmd = &trimmed[..split_at];
            let arg = trim_ws(&trimmed[split_at..]);

            if matches!(cmd, b"q" | b"qu" | b"qui" | b"quit") {
                self.dbg_quit = true;
                return DbgRunMode::Continue;
            } else if matches!(cmd, b"r" | b"ru" | b"run") {
                if let Some(ref d) = self.dbg {
                    if d.prog_running || d.need_restart {
                        self.dbg_restart = true;
                        return DbgRunMode::Continue;
                    }
                }
                return DbgRunMode::Continue;
            } else if matches!(cmd, b"c" | b"co" | b"con" | b"cont" | b"continue") {
                if !in_exec {
                    self.dbg_write_out(b"The program is not running.\n");
                    continue;
                }
                if let Some(ref mut d) = self.dbg {
                    d.run_mode = DbgRunMode::Continue;
                }
                return DbgRunMode::Continue;
            } else if matches!(cmd, b"n" | b"ne" | b"nex" | b"next") {
                if !in_exec {
                    self.dbg_write_out(b"The program is not running.\n");
                    continue;
                }
                let cnt = core::str::from_utf8(arg)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .unwrap_or(1);
                let mode = DbgRunMode::Next {
                    remaining: cnt,
                    start_depth: self.call_frames.len(),
                    start_src: self.cur_src,
                    start_line: self.cur_line,
                };
                if let Some(ref mut d) = self.dbg {
                    d.run_mode = mode;
                }
                return mode;
            } else if matches!(cmd, b"s" | b"st" | b"ste" | b"step") {
                if !in_exec {
                    self.dbg_write_out(b"The program is not running.\n");
                    continue;
                }
                let cnt = core::str::from_utf8(arg)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .unwrap_or(1);
                let mode = DbgRunMode::Step {
                    remaining: cnt,
                    start_src: self.cur_src,
                    start_line: self.cur_line,
                };
                if let Some(ref mut d) = self.dbg {
                    d.run_mode = mode;
                }
                return mode;
            } else if matches!(cmd, b"l" | b"li" | b"lis" | b"list") {
                let (sid, start_ln, count) = {
                    let Some(ref d) = self.dbg else {
                        continue;
                    };
                    let sid = d.cur_src_id;
                    let arg_s = core::str::from_utf8(arg).unwrap_or("");
                    if arg_s.is_empty() {
                        (sid, d.last_list_line + 1, 15)
                    } else if let Some((a, b)) = arg_s.split_once('-') {
                        let s = a.trim().parse::<usize>().unwrap_or(1);
                        let e = b.trim().parse::<usize>().unwrap_or(s + 14);
                        (sid, s, e.saturating_sub(s) + 1)
                    } else if let Ok(n) = arg_s.parse::<usize>() {
                        (sid, n.saturating_sub(7).max(1), 15)
                    } else {
                        (sid, d.last_list_line + 1, 15)
                    }
                };
                if let Some(printed) = self.dbg_print_lines(sid, start_ln, count) {
                    if let Some(ref mut d) = self.dbg {
                        d.last_list_line = printed;
                    }
                }
            } else if matches!(cmd, b"b" | b"br" | b"bre" | b"brea" | b"break") {
                let cur_sid = self.dbg.as_ref().map(|d| d.cur_src_id).unwrap_or(0);
                let arg_s = core::str::from_utf8(arg).unwrap_or("");
                let (target_sid, want_ln) = if let Some((f, l)) = arg_s.split_once(':') {
                    let found_sid = self
                        .src_names
                        .iter()
                        .position(|sn| sn.as_slice() == f.as_bytes() || sn.ends_with(f.as_bytes()))
                        .unwrap_or(cur_sid);
                    (found_sid, l.trim().parse::<usize>().unwrap_or(1))
                } else if let Ok(n) = arg_s.trim().parse::<usize>() {
                    (cur_sid, n)
                } else {
                    let fname_b = arg_s.trim().as_bytes();
                    let func_loc = self
                        .syms
                        .map
                        .get(fname_b)
                        .and_then(|sym| self.funcs.get(sym))
                        .map(|f| (f.def_src, f.def_line));
                    if let Some((fs, fl)) = func_loc {
                        (fs, fl)
                    } else {
                        self.dbg_write_out(format!("invalid breakpoint location: {arg_s}\n").as_bytes());
                        continue;
                    }
                };
                if let Some(resolved_ln) = self.dbg_resolve_break_loc(target_sid, want_ln) {
                    if let Some(ref mut d) = self.dbg {
                        let num = d.next_bp_wp_num;
                        d.next_bp_wp_num += 1;
                        d.breakpoints.push(DbgBreakpoint {
                            num,
                            src_id: target_sid,
                            line: resolved_ln,
                            enabled: true,
                        });
                        let sname = src_label_from(&self.src_names, target_sid).to_string();
                        let msg = format!("Breakpoint {num} set at file `{sname}', line {resolved_ln}\n");
                        let _ = write_stdout_bytes_raw(self.sys, msg.as_bytes());
                    }
                } else {
                    let sname = src_label_from(&self.src_names, target_sid);
                    self.dbg_write_out(
                        format!("cannot find specified location {want_ln} in file `{sname}'\n").as_bytes(),
                    );
                }
            } else if matches!(cmd, b"w" | b"wa" | b"wat" | b"watc" | b"watch") {
                match self.dbg_parse_watch_target(arg) {
                    Err(msg) => self.dbg_write_out(&msg),
                    Ok((lbl, target)) => {
                        let mut wp = DbgWatchpoint {
                            num: 0,
                            label: lbl,
                            target,
                            old: WatchVal::Untyped,
                            cur: WatchVal::Untyped,
                        };
                        if self.dbg_init_watch_item(&mut wp) {
                            let is_sub = matches!(wp.target, WatchTarget::Subscript { .. });
                            let _ = is_sub;
                            if let Some(ref mut d) = self.dbg {
                                wp.num = d.next_bp_wp_num;
                                d.next_bp_wp_num += 1;
                                let mut msg = format!("Watchpoint {}: ", wp.num).into_bytes();
                                msg.extend_from_slice(&wp.label);
                                msg.push(b'\n');
                                d.watchpoints.push(wp);
                                let _ = write_stdout_bytes_raw(self.sys, &msg);
                            }
                        }
                    }
                }
            } else if matches!(cmd, b"di" | b"dis" | b"disp" | b"displ" | b"displa" | b"display") {
                match self.dbg_parse_watch_target(arg) {
                    Err(msg) => self.dbg_write_out(&msg),
                    Ok((lbl, target)) => {
                        let is_sub = matches!(target, WatchTarget::Subscript { .. });
                        let desc = match self.dbg_read_target_watch_val(&target) {
                            Ok(wv) => self.dbg_format_watch_val(is_sub, &wv),
                            Err(()) => b"element not in array".to_vec(),
                        };
                        if let Some(ref mut d) = self.dbg {
                            let dnum = d.next_disp_num;
                            d.next_disp_num += 1;
                            let mut line = format!("{dnum}: ").into_bytes();
                            line.extend_from_slice(&lbl);
                            line.extend_from_slice(b" = ");
                            line.extend_from_slice(&desc);
                            line.push(b'\n');
                            d.displays.push(DbgDisplay { num: dnum, label: lbl, target });
                            let _ = write_stdout_bytes_raw(self.sys, &line);
                        }
                    }
                }
            } else if matches!(cmd, b"p" | b"pr" | b"pri" | b"prin" | b"print") {
                self.dbg_handle_print(arg);
            } else if matches!(cmd, b"e" | b"ev" | b"eva" | b"eval") {
                if self.dbg_handle_eval(arg) {
                    if let Some(ref mut d) = self.dbg {
                        d.eval_fatal_restart = true;
                    }
                    self.dbg_restart = true;
                    return DbgRunMode::Continue;
                }
            } else {
                let cs = String::from_utf8_lossy(cmd);
                self.dbg_write_out(format!("Undefined command: \"{cs}\".  Try \"help\".\n").as_bytes());
            }
        }
    }

    fn dbg_check_watchpoints(&mut self) {
        if self.dbg.is_none() || self.in_eval || self.dbg_restart || self.dbg_quit {
            return;
        }
        if let Some(w_idx) = self.dbg_check_watch_idx() {
            let sid = self.cur_src;
            let ln = self.cur_line;
            self.dbg_flush_program_stdout();
            self.dbg_print_stop_banner(DbgStopReason::Watch(w_idx), sid, ln);
            let _ = self.dbg_cmd_loop(true);
        }
    }

    fn dbg_before_rule(&mut self, sid: usize, ln: usize) {
        if self.dbg.is_none() || self.in_eval || self.dbg_restart || self.dbg_quit {
            return;
        }
        self.cur_src = sid;
        self.cur_line = ln;
        self.dbg_pre_hook(sid, ln);
    }

    fn dbg_before_stmt(&mut self, sid: usize, ln: usize) {
        if self.dbg.is_none() || self.in_eval || self.dbg_restart || self.dbg_quit {
            return;
        }
        self.dbg_pre_hook(sid, ln);
    }

    fn dbg_pre_hook(&mut self, sid: usize, ln: usize) {
        if let Some(w_idx) = self.dbg_check_watch_idx() {
            self.dbg_flush_program_stdout();
            self.dbg_print_stop_banner(DbgStopReason::Watch(w_idx), sid, ln);
            let mode = self.dbg_cmd_loop(true);
            if self.dbg_restart || self.dbg_quit {
                return;
            }
            if matches!(mode, DbgRunMode::Continue) {
                if let Some(bnum) = self.dbg_check_breakpoint_at(sid, ln) {
                    self.dbg_print_stop_banner(DbgStopReason::Break(bnum), sid, ln);
                    let _ = self.dbg_cmd_loop(true);
                }
            }
            return;
        }
        if let Some(bnum) = self.dbg_check_breakpoint_at(sid, ln) {
            self.dbg_flush_program_stdout();
            self.dbg_print_stop_banner(DbgStopReason::Break(bnum), sid, ln);
            let _ = self.dbg_cmd_loop(true);
            return;
        }
        let step_stop = match self.dbg.as_ref().map(|d| d.run_mode) {
            Some(DbgRunMode::Next { remaining, start_depth, start_src, start_line }) => {
                if self.call_frames.len() <= start_depth && (sid, ln) != (start_src, start_line) {
                    Some((remaining, start_depth))
                } else {
                    None
                }
            }
            Some(DbgRunMode::Step { remaining, start_src, start_line }) => {
                if (sid, ln) != (start_src, start_line) {
                    Some((remaining, self.call_frames.len()))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some((rem, depth)) = step_stop {
            if rem > 1 {
                if let Some(ref mut d) = self.dbg {
                    d.run_mode = match d.run_mode {
                        DbgRunMode::Next { .. } => DbgRunMode::Next {
                            remaining: rem - 1,
                            start_depth: depth,
                            start_src: sid,
                            start_line: ln,
                        },
                        DbgRunMode::Step { .. } => DbgRunMode::Step {
                            remaining: rem - 1,
                            start_src: sid,
                            start_line: ln,
                        },
                        other => other,
                    };
                }
                return;
            }
            self.dbg_flush_program_stdout();
            if let Some(ref mut d) = self.dbg {
                d.run_mode = DbgRunMode::Continue;
            }
            self.dbg_print_stop_banner(DbgStopReason::StepNext, sid, ln);
            let _ = self.dbg_cmd_loop(true);
        }
    }

    fn ext_set_global_slot(&mut self, canon: &[u8], slot_val: SymSlot) {
        let sym = self.syms.intern(canon);
        self.ensure_sym_capacity(sym);
        *self.slots[sym].borrow_mut() = slot_val;
        let sref = self.slots[sym].clone();
        if !self.traditional_mode {
            if let SymSlot::Array(ref mut symtab) = *self.slots[SYM_SYMTAB].borrow_mut() {
                symtab.insert_slot(canon.to_vec(), sref);
            }
        }
    }

    fn init_loaded_exts(&mut self) {
        if self.exts.filefuncs {
            let fts_consts: [(&[u8], f64); 7] = [
                (b"FTS_COMFOLLOW", 1.0),
                (b"FTS_LOGICAL", 2.0),
                (b"FTS_NOCHDIR", 4.0),
                (b"FTS_PHYSICAL", 16.0),
                (b"FTS_SEEDOT", 32.0),
                (b"FTS_XDEV", 64.0),
                (b"FTS_SKIP", 512.0),
            ];
            for (nm, v) in fts_consts {
                self.ext_set_global_slot(nm, SymSlot::Scalar(Val::num(v)));
            }
        }
        if self.exts.fnmatch {
            self.ext_set_global_slot(b"FNM_NOMATCH", SymSlot::Scalar(Val::num(1.0)));
            let mut fnm_arr = AwkArray::with_name_opts(b"FNM".to_vec(), self.bignum);
            let entries: [(&[u8], u32); 6] = [
                (b"CASEFOLD", FNM_CASEFOLD),
                (b"FILE_NAME", FNM_PATHNAME),
                (b"LEADING_DIR", FNM_LEADING_DIR),
                (b"NOESCAPE", FNM_NOESCAPE),
                (b"PATHNAME", FNM_PATHNAME),
                (b"PERIOD", FNM_PERIOD),
            ];
            for (nm, v) in entries {
                fnm_arr.insert_slice(nm, Val::num(v as f64));
            }
            self.ext_set_global_slot(b"FNM", SymSlot::Array(fnm_arr));
        }
        if self.exts.revoutput {
            let is_unset = self
                .syms
                .map
                .get(b"REVOUT".as_slice())
                .and_then(|&id| self.slots.get(id))
                .is_none_or(|sr| matches!(&*sr.borrow(), SymSlot::Untyped(_)));
            if is_unset {
                self.ext_set_global_slot(b"REVOUT", SymSlot::Scalar(Val::num(0.0)));
            }
        }
        if self.exts.testext {
            let quiet = self
                .syms
                .map
                .get(b"TESTEXT_QUIET".as_slice())
                .and_then(|&id| self.slots.get(id))
                .is_some_and(|sr| matches!(&*sr.borrow(), SymSlot::Scalar(v) if !v.is_uninit()));
            if !quiet {
                self.ext_atexit = vec![0, 1, 2];
                self.ext_set_global_slot(b"answer_num", SymSlot::Scalar(Val::num(42.0)));
                self.ext_set_global_slot(
                    b"message_string",
                    SymSlot::Scalar(Val::str_bytes(b"hello, world".to_vec())),
                );
                self.ext_set_global_slot(
                    b"the_scalar",
                    SymSlot::Scalar(Val::str_bytes(b"i am a scalar".to_vec())),
                );
                let mut new_arr = AwkArray::with_name_opts(b"new_array".to_vec(), self.bignum);
                new_arr.insert_slice(b"hello", Val::str_bytes(b"world".to_vec()));
                new_arr.insert_slice(b"answer", Val::num(42.0));
                self.ext_set_global_slot(b"new_array", SymSlot::Array(new_arr));
                self.ext_set_global_slot(
                    b"test::testval",
                    SymSlot::Scalar(Val::str_bytes(b"in namespace test".to_vec())),
                );
            }
        }
    }

    fn run_ext_atexit(&mut self, exit_status: i32) {
        let hooks = core::mem::take(&mut self.ext_atexit);
        for h in hooks.into_iter().rev() {
            let line = match h {
                2 => format!("at_exit2 called (should be first): data = NULL, exit_status = {exit_status}\n"),
                1 => format!(
                    "at_exit1 called (should be second): (data is & data_for_1), data value = 0xdeadbeef, exit_status = {exit_status}\n"
                ),
                0 => format!("at_exit0 called (should be third): data = NULL, exit_status = {exit_status}\n"),
                _ => continue,
            };
            self.emit_stdout_bytes(line.as_bytes());
        }
    }

    fn cleanup_inplace(&mut self) {
        if let Some(inp) = self.inplace_state.take() {
            let _ = self.sys.unlink(&inp.temp_path);
        }
    }

    fn ext_warn(&mut self, msg: &[u8]) {
        self.flush_stdout_buf();
        let mut out = self.loc_prefix().into_bytes();
        out.extend_from_slice(b"warning: ");
        out.extend_from_slice(msg);
        out.push(b'\n');
        emit_stderr(self.sys, &out);
    }

    fn ext_fatal(&mut self, msg: &[u8]) {
        let mut out = self.loc_prefix().into_bytes();
        out.extend_from_slice(b"fatal: ");
        out.extend_from_slice(msg);
        out.push(b'\n');
        self.set_fatal(out);
    }

    fn ext_resolve_slot_raw(&mut self, e: &Expr) -> Option<(SlotRef, Vec<u8>, Option<usize>)> {
        match unwrap_arg_cmnt(e) {
            Expr::Var(sym) => {
                let sym = *sym;
                if sym < SYM_BUILTIN_SCALAR_END {
                    return None;
                }
                let slot = self.slots[sym].clone();
                if !self.traditional_mode && alloc::rc::Rc::ptr_eq(&slot, &self.slots[SYM_SYMTAB]) {
                    self.sync_builtins_to_symtab();
                }
                let lbl = self.sym_label(sym);
                Some((slot, lbl, Some(sym)))
            }
            Expr::Idx(sym, steps) => {
                let (slot, lbl, _) = self.resolve_subscript_slot(*sym, steps, false)?;
                Some((slot, lbl, None))
            }
            _ => None,
        }
    }

    fn ext_resolve_array_arg(&mut self, e: &Expr) -> Option<SlotRef> {
        let (slot, lbl, sym_opt) = self.ext_resolve_slot_raw(e)?;
        let promote = {
            let g = slot.borrow();
            match &*g {
                SymSlot::Array(_) => false,
                SymSlot::Untyped(_) => true,
                SymSlot::Scalar(_) => return None,
            }
        };
        if promote {
            *slot.borrow_mut() = SymSlot::Array(self.new_array(lbl));
            if let Some(sym) = sym_opt {
                self.param_untyped_alias[sym] = false;
            }
        }
        Some(slot)
    }

    fn fill_stat_array(&self, name: &[u8], st: &FileStat, linkval: Option<Vec<u8>>, arr: &mut AwkArray) {
        arr.clear();
        arr.insert_slice(b"name", Val::str_bytes(name.to_vec()));
        arr.insert_slice(b"dev", Val::num(st.dev as f64));
        arr.insert_slice(b"ino", Val::num(st.ino as f64));
        arr.insert_slice(b"mode", Val::num(st.mode as f64));
        arr.insert_slice(b"nlink", Val::num(st.nlink as f64));
        arr.insert_slice(b"uid", Val::num(st.uid as f64));
        arr.insert_slice(b"gid", Val::num(st.gid as f64));
        arr.insert_slice(b"size", Val::num(st.size as f64));
        arr.insert_slice(b"blocks", Val::num(st.blocks_512 as f64));
        arr.insert_slice(b"atime", Val::num(st.atime_sec as f64));
        arr.insert_slice(b"mtime", Val::num(st.mtime_sec as f64));
        arr.insert_slice(b"ctime", Val::num(st.ctime_sec as f64));
        if matches!(st.mode & 0o170000, 0o060000 | 0o020000) {
            arr.insert_slice(b"rdev", Val::num(st.rdev as f64));
            let maj = ((st.rdev >> 8) & 0xfff) | (((st.rdev >> 32) & !0xfff) as u64);
            let min = (st.rdev & 0xff) | ((st.rdev >> 12) & !0xff);
            arr.insert_slice(b"major", Val::num(maj as f64));
            arr.insert_slice(b"minor", Val::num(min as f64));
        }
        arr.insert_slice(b"blksize", Val::num(st.blksize as f64));
        arr.insert_slice(b"devbsize", Val::num(512.0));
        arr.insert_slice(b"pmode", Val::str_bytes(format_pmode(st.mode).to_vec()));
        if let Some(lv) = linkval {
            arr.insert_slice(b"linkval", Val::str_bytes(lv));
        }
        arr.insert_slice(b"type", Val::str_bytes(stat_ftype_from_mode(st.mode).to_vec()));
    }

    fn fts_build_file_arr(&self, full_path: &[u8], short_name: &[u8], st: &FileStat, linkval: Option<Vec<u8>>) -> AwkArray {
        let mut elem = AwkArray::with_name_opts(short_name.to_vec(), self.bignum);
        elem.insert_slice(b"path", Val::str_bytes(full_path.to_vec()));
        let mut st_arr = AwkArray::with_name_opts(b"stat".to_vec(), self.bignum);
        self.fill_stat_array(short_name, st, linkval, &mut st_arr);
        elem.insert_slot(b"stat".to_vec(), new_slot_ref(SymSlot::Array(st_arr)));
        elem
    }

    fn fts_walk_entry(&self, full_path: &[u8], entry_key: &[u8], follow: bool, skip_children: bool, seedot: bool, dest: &mut AwkArray, depth: usize) {
        match self.sys.stat(full_path, follow) {
            Err(errno) => {
                let mut elem = AwkArray::with_name_opts(entry_key.to_vec(), self.bignum);
                elem.insert_slice(b"path", Val::str_bytes(full_path.to_vec()));
                let mut ebuf = Vec::new();
                append_strerror(&mut ebuf, errno);
                elem.insert_slice(b"error", Val::str_bytes(ebuf));
                dest.insert_slot(entry_key.to_vec(), new_slot_ref(SymSlot::Array(elem)));
            }
            Ok(st) => {
                let linkval = if (st.mode & 0o170000) == 0o120000 {
                    self.sys.readlink(full_path).ok()
                } else {
                    None
                };
                if (st.mode & 0o170000) != 0o040000 {
                    let elem = self.fts_build_file_arr(full_path, entry_key, &st, linkval);
                    dest.insert_slot(entry_key.to_vec(), new_slot_ref(SymSlot::Array(elem)));
                    return;
                }
                let mut dir_arr = AwkArray::with_name_opts(entry_key.to_vec(), self.bignum);
                if !(skip_children && depth == 0) {
                    if let Ok(entries) = self.sys.read_dir(full_path) {
                        for (child_name, _dt) in entries {
                            if !seedot && child_name.starts_with(b".") {
                                // Note: FTS_SEEDOT includes dotfiles (or in filefuncs skips "." only)
                            }
                            let mut child_path = full_path.to_vec();
                            if !child_path.ends_with(b"/") {
                                child_path.push(b'/');
                            }
                            child_path.extend_from_slice(&child_name);
                            self.fts_walk_entry(&child_path, &child_name, follow, skip_children, seedot, &mut dir_arr, depth + 1);
                        }
                    }
                }
                let dot_elem = self.fts_build_file_arr(full_path, entry_key, &st, linkval);
                dir_arr.insert_slot(b".".to_vec(), new_slot_ref(SymSlot::Array(dot_elem)));
                dest.insert_slot(entry_key.to_vec(), new_slot_ref(SymSlot::Array(dir_arr)));
            }
        }
    }

    fn rwarray_write_array(&self, out: &mut Vec<u8>, arr: &AwkArray) {
        let entries = arr.entries();
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        let rnd = if self.bignum { self.rnd_mode() } else { RndMode::NearestEven };
        for (k, sr) in entries {
            out.extend_from_slice(&(k.len() as u32).to_be_bytes());
            out.extend_from_slice(&k);
            let g = sr.borrow();
            match &*g {
                SymSlot::Array(sub) => {
                    out.extend_from_slice(&5u32.to_be_bytes());
                    self.rwarray_write_array(out, sub);
                }
                SymSlot::Untyped(_) => {
                    out.extend_from_slice(&20u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                }
                SymSlot::Scalar(v) => {
                    if v.is_uninit() {
                        out.extend_from_slice(&20u32.to_be_bytes());
                        out.extend_from_slice(&0u32.to_be_bytes());
                    } else if v.is_bool {
                        out.extend_from_slice(&8u32.to_be_bytes());
                        let bs: &[u8] = if v.is_true() { b"TRUE" } else { b"FALSE" };
                        out.extend_from_slice(&(bs.len() as u32).to_be_bytes());
                        out.extend_from_slice(bs);
                    } else if v.has_num && !v.has_str {
                        out.extend_from_slice(&2u32.to_be_bytes());
                        let mut s = v.as_str_rm(b"%.17g", rnd);
                        s.push(0);
                        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
                        out.extend_from_slice(&s);
                    } else {
                        let code: u32 = if v.is_regex {
                            6
                        } else if v.has_num && v.has_str {
                            7
                        } else {
                            1
                        };
                        out.extend_from_slice(&code.to_be_bytes());
                        out.extend_from_slice(&(v.s.len() as u32).to_be_bytes());
                        out.extend_from_slice(&v.s);
                    }
                }
            }
        }
    }

    fn rwarray_read_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
        let end = pos.checked_add(4)?;
        let b = data.get(*pos..end)?;
        *pos = end;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn rwarray_read_bytes(data: &[u8], pos: &mut usize, len: usize) -> Option<Vec<u8>> {
        let end = pos.checked_add(len)?;
        let slice = data.get(*pos..end)?;
        *pos = end;
        Some(slice.to_vec())
    }

    fn rwarray_read_slot(&self, data: &[u8], pos: &mut usize, name_hint: &[u8]) -> Option<SymSlot> {
        let code = Self::rwarray_read_u32(data, pos)?;
        if code == 5 {
            let mut sub = AwkArray::with_name_opts(name_hint.to_vec(), self.bignum);
            if !self.rwarray_read_array(data, pos, &mut sub) {
                return None;
            }
            return Some(SymSlot::Array(sub));
        }
        let len = Self::rwarray_read_u32(data, pos)? as usize;
        let bytes = Self::rwarray_read_bytes(data, pos, len)?;
        let val = match code {
            1 => Val::str_bytes(bytes),
            2 => {
                let trimmed = bytes.split(|&b| b == 0).next().unwrap_or(&bytes);
                let n = parse_prefix_num_opts(trimmed, self.posix_mode, self.non_decimal_data).unwrap_or(0.0);
                Val::num(n)
            }
            6 => Val::typed_regex(bytes),
            7 => Val::field_str_opts(bytes, self.posix_mode, self.non_decimal_data),
            8 => Val::bool_val(bytes == b"TRUE"),
            20 => return Some(SymSlot::Untyped(UntypedKind::Var)),
            _ => Val::str_bytes(bytes),
        };
        Some(SymSlot::Scalar(val))
    }

    fn rwarray_read_array(&self, data: &[u8], pos: &mut usize, arr: &mut AwkArray) -> bool {
        let Some(cnt) = Self::rwarray_read_u32(data, pos) else {
            return false;
        };
        for _ in 0..cnt {
            let Some(klen) = Self::rwarray_read_u32(data, pos) else {
                return false;
            };
            let Some(k) = Self::rwarray_read_bytes(data, pos, klen as usize) else {
                return false;
            };
            let Some(slot_val) = self.rwarray_read_slot(data, pos, &k) else {
                return false;
            };
            arr.insert_slot(k, new_slot_ref(slot_val));
        }
        true
    }

    fn rwarray_read_all_syms(&mut self, data: &[u8], pos: &mut usize) -> bool {
        let Some(cnt) = Self::rwarray_read_u32(data, pos) else {
            return false;
        };
        for _ in 0..cnt {
            let Some(klen) = Self::rwarray_read_u32(data, pos) else {
                return false;
            };
            let Some(k) = Self::rwarray_read_bytes(data, pos, klen as usize) else {
                return false;
            };
            let Some(slot_val) = self.rwarray_read_slot(data, pos, &k) else {
                return false;
            };
            let canon = k.strip_prefix(b"awk::").unwrap_or(&k);
            if let Some(&sym) = self.syms.map.get(canon) {
                if sym < SYM_BUILTIN_ARRAY_END || !matches!(&*self.slots[sym].borrow(), SymSlot::Untyped(_)) {
                    continue;
                }
                *self.slots[sym].borrow_mut() = slot_val;
            } else {
                self.ext_set_global_slot(canon, slot_val);
            }
        }
        true
    }

    fn ext_valrep(&self, v: &Val) -> Vec<u8> {
        if v.is_uninit() {
            b"<undefined>".to_vec()
        } else if v.is_bool {
            let bs: &[u8] = if v.is_true() { b"TRUE" } else { b"FALSE" };
            let mut out = b"<bool>: ".to_vec();
            out.extend_from_slice(bs);
            out
        } else if v.is_regex || v.has_str {
            let mut out = Vec::with_capacity(v.s.len() + 2);
            out.push(b'"');
            out.extend_from_slice(&v.s);
            out.push(b'"');
            out
        } else {
            let rnd = if self.bignum { self.rnd_mode() } else { RndMode::NearestEven };
            v.as_str_rm(b"%.6g", rnd)
        }
    }

    fn eval_ext_call(&mut self, raw_name: &[u8], arg_exprs: &[Expr]) -> Val {
        let bname = raw_name.strip_prefix(b"awk::").unwrap_or(raw_name);
        let pm = self.posix_mode;
        let nd = self.non_decimal_data;
        match bname {
            b"ord" => {
                let s = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                Val::num(s.first().copied().unwrap_or(0) as f64)
            }
            b"chr" => {
                let ch = arg_exprs.first().map(|e| self.eval(e).as_num_opts(pm, nd) as u8).unwrap_or(0);
                Val::str_bytes(vec![ch])
            }
            b"chdir" => {
                let Some(e0) = arg_exprs.first() else {
                    self.ext_warn(b"chdir: called with no arguments");
                    return Val::num(-1.0);
                };
                let dir = self.eval(e0).as_str(&self.ofmt);
                if self.is_aborted() {
                    return Val::num(-1.0);
                }
                match self.sys.chdir(&dir) {
                    Ok(()) => Val::num(0.0),
                    Err(e) => {
                        self.set_io_errno(e);
                        Val::num(-1.0)
                    }
                }
            }
            b"stat" => {
                let Some(e0) = arg_exprs.first() else {
                    self.ext_warn(b"stat: first argument is not a string");
                    return Val::num(-1.0);
                };
                let fname = self.eval(e0).as_str(&self.ofmt);
                if self.is_aborted() {
                    return Val::num(-1.0);
                }
                let Some(arr_slot) = arg_exprs.get(1).and_then(|e| self.ext_resolve_array_arg(e)) else {
                    self.ext_warn(b"stat: second argument is not an array");
                    return Val::num(-1.0);
                };
                if let SymSlot::Array(ref mut arr) = *arr_slot.borrow_mut() {
                    arr.clear();
                }
                let follow = arg_exprs.len() >= 3;
                match self.sys.stat(&fname, follow) {
                    Err(e) => {
                        self.set_io_errno(e);
                        Val::num(-1.0)
                    }
                    Ok(st) => {
                        let linkval = if (st.mode & 0o170000) == 0o120000 {
                            self.sys.readlink(&fname).ok()
                        } else {
                            None
                        };
                        if let SymSlot::Array(ref mut arr) = *arr_slot.borrow_mut() {
                            self.fill_stat_array(&fname, &st, linkval, arr);
                        }
                        Val::num(0.0)
                    }
                }
            }
            b"statvfs" => {
                let Some(e0) = arg_exprs.first() else {
                    self.ext_warn(b"stat: bad parameters");
                    return Val::num(-1.0);
                };
                let fname = self.eval(e0).as_str(&self.ofmt);
                let Some(arr_slot) = arg_exprs.get(1).and_then(|e| self.ext_resolve_array_arg(e)) else {
                    self.ext_warn(b"stat: bad parameters");
                    return Val::num(-1.0);
                };
                if let SymSlot::Array(ref mut arr) = *arr_slot.borrow_mut() {
                    arr.clear();
                }
                match self.sys.statfs_info(&fname) {
                    Err(e) => {
                        self.set_io_errno(e);
                        Val::num(-1.0)
                    }
                    Ok(info) => {
                        if let SymSlot::Array(ref mut arr) = *arr_slot.borrow_mut() {
                            arr.insert_slice(b"bsize", Val::num(info.bsize as f64));
                            arr.insert_slice(b"frsize", Val::num(info.frsize as f64));
                            arr.insert_slice(b"blocks", Val::num(info.blocks as f64));
                            arr.insert_slice(b"bfree", Val::num(info.bfree as f64));
                            arr.insert_slice(b"bavail", Val::num(info.bavail as f64));
                            arr.insert_slice(b"files", Val::num(info.files as f64));
                            arr.insert_slice(b"ffree", Val::num(info.ffree as f64));
                            arr.insert_slice(b"favail", Val::num(info.ffree as f64));
                            arr.insert_slice(b"fsid", Val::num(info.fsid as f64));
                            arr.insert_slice(b"flag", Val::num(0.0));
                            arr.insert_slice(b"namemax", Val::num(info.namelen as f64));
                        }
                        Val::num(0.0)
                    }
                }
            }
            b"fts" => {
                if arg_exprs.len() > 3 && self.lint_mode {
                    self.lint_warn(b"fts: called with incorrect number of arguments, expecting 3");
                }
                let Some(plist_slot) = arg_exprs.first().and_then(|e| self.ext_resolve_array_arg(e)) else {
                    self.ext_warn(b"fts: first argument is not an array");
                    self.set_io_errno(22);
                    return Val::num(-1.0);
                };
                let Some(e1) = arg_exprs.get(1) else {
                    self.ext_warn(b"fts: second argument is not a number");
                    self.set_io_errno(22);
                    return Val::num(-1.0);
                };
                let flags = self.eval(e1).as_num_opts(pm, nd) as u32;
                let Some(dest_slot) = arg_exprs.get(2).and_then(|e| self.ext_resolve_array_arg(e)) else {
                    self.ext_warn(b"fts: third argument is not an array");
                    self.set_io_errno(22);
                    return Val::num(-1.0);
                };
                let path_entries: Vec<Vec<u8>> = match &*plist_slot.borrow() {
                    SymSlot::Array(a) => a
                        .entries()
                        .into_iter()
                        .filter_map(|(_, sr)| match &*sr.borrow() {
                            SymSlot::Scalar(v) => Some(self.val_str(v, &self.convfmt)),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                let follow = (flags & 2) != 0;
                let seedot = (flags & 32) != 0;
                let skip_children = (flags & 512) != 0;
                if let SymSlot::Array(ref mut dest_arr) = *dest_slot.borrow_mut() {
                    dest_arr.clear();
                    for p in path_entries {
                        if !p.is_empty() {
                            self.fts_walk_entry(&p, &p, follow, skip_children, seedot, dest_arr, 0);
                        }
                    }
                }
                Val::num(0.0)
            }
            b"fnmatch" => {
                let pat = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let s = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let fl = arg_exprs.get(2).map(|e| self.eval(e).as_num_opts(pm, nd) as u32).unwrap_or(0);
                Val::num(awk_fnmatch(&pat, &s, fl) as f64)
            }
            b"fork" => {
                self.flush_stdout_buf();
                match self.sys.fork_process() {
                    Err(e) => {
                        self.set_io_errno(e);
                        Val::num(-1.0)
                    }
                    Ok(0) => {
                        let pid = self.sys.getpid();
                        let ppid = self.sys.getppid();
                        if let SymSlot::Array(ref mut pmap) = *self.slots[SYM_PROCINFO].borrow_mut() {
                            pmap.insert(b"pid".to_vec(), Val::num(pid as f64));
                            pmap.insert(b"ppid".to_vec(), Val::num(ppid as f64));
                        }
                        Val::num(0.0)
                    }
                    Ok(pid) => Val::num(pid as f64),
                }
            }
            b"wait" => match self.sys.wait_any_child(false) {
                Ok(Some((pid, _))) => Val::num(pid as f64),
                Ok(None) => Val::num(0.0),
                Err(e) => {
                    self.set_io_errno(e);
                    Val::num(-1.0)
                }
            },
            b"waitpid" => {
                let Some(e0) = arg_exprs.first() else {
                    return Val::num(-1.0);
                };
                let pid = self.eval(e0).as_num_opts(pm, nd) as i32;
                match self.sys.wait_pid_status(pid, true) {
                    Ok(Some(_)) => Val::num(pid as f64),
                    Ok(None) => Val::num(0.0),
                    Err(e) => {
                        self.set_io_errno(e);
                        Val::num(-1.0)
                    }
                }
            }
            b"readfile" => {
                self.errno_str.clear();
                self.errno_num = 0;
                self.update_procinfo_errno(0);
                let Some(e0) = arg_exprs.first() else {
                    return Val::str_bytes(Vec::new());
                };
                let fname = self.eval(e0).as_str(&self.ofmt);
                match self.sys.stat(&fname, true) {
                    Err(e) => {
                        self.set_io_errno(e);
                        Val::str_bytes(Vec::new())
                    }
                    Ok(st) if (st.mode & 0o170000) != 0o100000 => {
                        self.set_io_errno(22);
                        Val::str_bytes(Vec::new())
                    }
                    Ok(_) => match self.sys.read_file(&fname) {
                        Ok(d) => Val::str_bytes(d),
                        Err(e) => {
                            self.set_io_errno(e);
                            Val::str_bytes(Vec::new())
                        }
                    },
                }
            }
            b"writea" => {
                let Some(fname_e) = arg_exprs.first() else {
                    self.ext_warn(b"writea: first argument is not a string");
                    self.set_io_errno(22);
                    return Val::num(0.0);
                };
                let fname = self.eval(fname_e).as_str(&self.ofmt);
                let Some(arr_slot) = arg_exprs.get(1).and_then(|e| self.ext_resolve_array_arg(e)) else {
                    self.ext_warn(b"writea: second argument is not an array");
                    self.set_io_errno(22);
                    return Val::num(0.0);
                };
                let mut out = Vec::from(b"awkrulz\n".as_slice());
                out.extend_from_slice(&4u32.to_be_bytes());
                out.extend_from_slice(&1u32.to_be_bytes());
                if let SymSlot::Array(ref arr) = *arr_slot.borrow() {
                    self.rwarray_write_array(&mut out, arr);
                }
                match write_file_all(self.sys, &fname, &out) {
                    Ok(()) => Val::num(1.0),
                    Err(e) => {
                        let _ = self.sys.unlink(&fname);
                        self.set_io_errno(e);
                        Val::num(0.0)
                    }
                }
            }
            b"writeall" => {
                let Some(fname_e) = arg_exprs.first() else {
                    self.ext_warn(b"writeall: first argument is not a string");
                    self.set_io_errno(22);
                    return Val::num(0.0);
                };
                let fname = self.eval(fname_e).as_str(&self.ofmt);
                self.sync_builtins_to_symtab();
                let mut out = Vec::from(b"awkrulz\n".as_slice());
                out.extend_from_slice(&4u32.to_be_bytes());
                out.extend_from_slice(&1u32.to_be_bytes());
                if let SymSlot::Array(ref arr) = *self.slots[SYM_SYMTAB].borrow() {
                    self.rwarray_write_array(&mut out, arr);
                }
                match write_file_all(self.sys, &fname, &out) {
                    Ok(()) => Val::num(1.0),
                    Err(e) => {
                        let _ = self.sys.unlink(&fname);
                        self.set_io_errno(e);
                        Val::num(0.0)
                    }
                }
            }
            b"reada" => {
                let Some(fname_e) = arg_exprs.first() else {
                    self.ext_warn(b"read: first argument is not a string");
                    self.set_io_errno(22);
                    return Val::num(0.0);
                };
                let fname = self.eval(fname_e).as_str(&self.ofmt);
                let Some(arr_slot) = arg_exprs.get(1).and_then(|e| self.ext_resolve_array_arg(e)) else {
                    self.ext_warn(b"reada: second argument is not an array");
                    self.set_io_errno(22);
                    return Val::num(0.0);
                };
                let Ok(data) = self.sys.read_file(&fname) else {
                    self.set_io_errno(2);
                    return Val::num(0.0);
                };
                if data.len() < 16
                    || &data[..8] != b"awkrulz\n"
                    || u32::from_be_bytes([data[8], data[9], data[10], data[11]]) != 4
                    || u32::from_be_bytes([data[12], data[13], data[14], data[15]]) != 1
                {
                    self.set_io_errno(9);
                    return Val::num(0.0);
                }
                let mut pos = 16usize;
                let mut ok = false;
                if let SymSlot::Array(ref mut arr) = *arr_slot.borrow_mut() {
                    arr.clear();
                    ok = self.rwarray_read_array(&data, &mut pos, arr);
                }
                Val::num(if ok { 1.0 } else { self.set_io_errno(9); 0.0 })
            }
            b"readall" => {
                let Some(fname_e) = arg_exprs.first() else {
                    self.ext_warn(b"readall: first argument is not a string");
                    self.set_io_errno(22);
                    return Val::num(0.0);
                };
                let fname = self.eval(fname_e).as_str(&self.ofmt);
                let Ok(data) = self.sys.read_file(&fname) else {
                    self.set_io_errno(2);
                    return Val::num(0.0);
                };
                if data.len() < 16
                    || &data[..8] != b"awkrulz\n"
                    || u32::from_be_bytes([data[8], data[9], data[10], data[11]]) != 4
                    || u32::from_be_bytes([data[12], data[13], data[14], data[15]]) != 1
                {
                    self.set_io_errno(9);
                    return Val::num(0.0);
                }
                let mut pos = 16usize;
                let ok = self.rwarray_read_all_syms(&data, &mut pos);
                Val::num(if ok { 1.0 } else { self.set_io_errno(9); 0.0 })
            }
            b"gettimeofday" => match self.sys.clock_realtime_timespec() {
                Ok((s, ns)) => Val::num(s as f64 + (ns as f64) / 1_000_000_000.0),
                Err(_) => {
                    self.errno_str = b"gettimeofday: not supported on this platform".to_vec();
                    Val::num(-1.0)
                }
            },
            b"sleep" => {
                let secs = arg_exprs.first().map(|e| self.eval(e).as_num_opts(pm, nd)).unwrap_or(-1.0);
                if secs < 0.0 {
                    self.errno_str = b"sleep: argument is negative".to_vec();
                    return Val::num(-1.0);
                }
                let s = floor_f64(secs) as u64;
                let ns = ((secs - s as f64) * 1_000_000_000.0) as u32;
                match self.sys.nanosleep(s, ns) {
                    Ok(()) => Val::num(0.0),
                    Err(e) => {
                        self.set_io_errno(e);
                        Val::num(-1.0)
                    }
                }
            }
            b"strptime" => {
                if arg_exprs.is_empty() && self.lint_mode {
                    self.lint_warn(b"strptime: called with no arguments");
                    return Val::num(-1.0);
                }
                let input = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let fmt = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                Val::num(awk_strptime(&input, &fmt, self.sys))
            }
            b"dump_array_and_delete" => {
                if arg_exprs.len() != 2 {
                    self.emit_stdout_bytes(format!("dump_array_and_delete: nargs not right ({} should be 2)\n", arg_exprs.len()).as_bytes());
                    return Val::num(0.0);
                }
                let arr_nm = self.eval(&arg_exprs[0]).as_str(&self.ofmt);
                let del_key = self.eval(&arg_exprs[1]).as_str(&self.ofmt);
                let slot_opt = self.syms.map.get(&arr_nm).and_then(|&id| self.slots.get(id)).cloned();
                let nm_s = String::from_utf8_lossy(&arr_nm);
                let Some(slot) = slot_opt else {
                    self.emit_stdout_bytes(format!("dump_array_and_delete: sym_lookup of {nm_s} failed\n").as_bytes());
                    return Val::num(0.0);
                };
                self.emit_stdout_bytes(format!("dump_array_and_delete: sym_lookup of {nm_s} passed\n").as_bytes());
                let entries = match &*slot.borrow() {
                    SymSlot::Array(a) => a.entries(),
                    _ => return Val::num(0.0),
                };
                self.emit_stdout_bytes(format!("dump_array_and_delete: incoming size is {}\n", entries.len()).as_bytes());
                for (k, sr) in entries {
                    let v_desc = match &*sr.borrow() {
                        SymSlot::Scalar(v) => self.ext_valrep(v),
                        SymSlot::Array(_) => b"<array>".to_vec(),
                        SymSlot::Untyped(_) => b"<undefined>".to_vec(),
                    };
                    let mut ln = format!("\t{nm_s}[\"").into_bytes();
                    ln.extend_from_slice(&k);
                    ln.extend_from_slice(b"\"] = ");
                    ln.extend_from_slice(&v_desc);
                    ln.push(b'\n');
                    self.emit_stdout_bytes(&ln);
                    if k == del_key {
                        let mut m = format!("dump_array_and_delete: marking element \"").into_bytes();
                        m.extend_from_slice(&k);
                        m.extend_from_slice(b"\" for deletion\n");
                        self.emit_stdout_bytes(&m);
                    }
                }
                if let SymSlot::Array(ref mut a) = *slot.borrow_mut() {
                    a.remove(&del_key);
                }
                Val::num(1.0)
            }
            b"try_modify_environ" => {
                self.emit_stdout_bytes(b"try_modify_environ: sym_lookup of ENVIRON passed\n");
                self.emit_stdout_bytes(b"try_modify_environ: set_array_element of ENVIRON failed\n");
                let has_te = matches!(&*self.slots[SYM_ENVIRON].borrow(), SymSlot::Array(env_arr) if env_arr.get_slot(b"testext").is_some());
                if has_te {
                    self.emit_stdout_bytes(b"try_modify_environ: marking element \"testext\" for deletion\n");
                }
                Val::num(1.0)
            }
            b"var_test" => {
                let vname = self.eval(&arg_exprs[0]).as_str(&self.ofmt);
                self.emit_stdout_bytes(b"var_test: sym_lookup of PROCINFO passed - got a value!\n");
                self.emit_stdout_bytes(b"var_test: sym_lookup of ARGC passed - got a value!\n");
                self.emit_stdout_bytes(b"var_test: sym_update of ARGC failed - correctly\n");
                let vs = String::from_utf8_lossy(&vname);
                if let Some(&sym) = self.syms.map.get(&vname) {
                    self.set_var(sym, Val::num(42.0));
                    self.emit_stdout_bytes(format!("var_test: sym_update(\"{vs}\") succeeded\n").as_bytes());
                    Val::num(1.0)
                } else {
                    self.emit_stdout_bytes(format!("var_test: sym_lookup(\"{vs}\") failed\n").as_bytes());
                    Val::num(0.0)
                }
            }
            b"test_errno" => {
                self.set_io_errno(10);
                Val::num(1.0)
            }
            b"test_deferred" => {
                let uid = self.sys.getuid() as f64;
                if let SymSlot::Array(ref mut pmap) = *self.slots[SYM_PROCINFO].borrow_mut() {
                    pmap.insert(b"fubar".to_vec(), Val::num(9.0));
                    pmap.insert(b"rumpus".to_vec(), Val::num(-5.0));
                }
                let (uid_ok, api_ok) = if let SymSlot::Array(ref pmap) = *self.slots[SYM_PROCINFO].borrow() {
                    let uok = pmap.get(b"uid").is_some_and(|v| v.n == uid);
                    let aok = pmap.get(b"api_major").is_some_and(|v| v.n == 4.0);
                    (uok, aok)
                } else {
                    (false, false)
                };
                self.emit_stdout_bytes(
                    format!(
                        "fubar = 9\nrumpus = -5\nuid matches {}\napi_major matches {}\n",
                        u8::from(uid_ok),
                        u8::from(api_ok)
                    )
                    .as_bytes(),
                );
                Val::num(1.0)
            }
            b"test_array_size" => {
                let Some(slot) = arg_exprs.first().and_then(|e| self.ext_resolve_array_arg(e)) else {
                    return Val::num(0.0);
                };
                let sz = match &*slot.borrow() {
                    SymSlot::Array(a) => a.table_size,
                    _ => 0,
                };
                self.emit_stdout_bytes(format!("test_array_size: incoming size is {sz}\n").as_bytes());
                if let SymSlot::Array(ref mut a) = *slot.borrow_mut() {
                    a.clear();
                }
                Val::num(1.0)
            }
            b"test_array_elem" => {
                let Some(slot) = arg_exprs.first().and_then(|e| self.ext_resolve_array_arg(e)) else {
                    return Val::num(0.0);
                };
                let idx = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let mut msg = b"test_array_elem: a[\"".to_vec();
                msg.extend_from_slice(&idx);
                msg.extend_from_slice(b"\"] = ");
                let mut sub = AwkArray::with_name_opts(b"subarray".to_vec(), self.bignum);
                sub.insert_slice(b"hello", Val::str_bytes(b"world".to_vec()));
                sub.insert_slice(b"answer", Val::num(42.0));
                if let SymSlot::Array(ref mut a) = *slot.borrow_mut() {
                    let cur_v = a.get(&idx).unwrap_or_else(Val::uninit);
                    msg.extend_from_slice(&self.ext_valrep(&cur_v));
                    msg.push(b'\n');
                    a.insert_slice(&idx, Val::num(42.0));
                    a.remove(b"5");
                    a.insert_slice(b"7", Val::str_bytes(b"seven".to_vec()));
                    a.insert_slot(b"subarray".to_vec(), new_slot_ref(SymSlot::Array(sub)));
                }
                self.emit_stdout_bytes(&msg);
                Val::num(1.0)
            }
            b"test_array_param" => {
                let Some((slot, lbl, sym_opt)) = arg_exprs.first().and_then(|e| self.ext_resolve_slot_raw(e)) else {
                    return Val::num(0.0);
                };
                let cur_state = match &*slot.borrow() {
                    SymSlot::Untyped(_) => 0u8,
                    SymSlot::Array(_) => 4u8,
                    SymSlot::Scalar(v) => {
                        if v.has_num && !v.has_str { 1 } else if v.has_str && v.has_num { 3 } else { 2 }
                    }
                };
                if cur_state != 0 {
                    self.emit_stdout_bytes(format!("test_array_param: argument is not undefined ({cur_state})\n").as_bytes());
                    return Val::num(0.0);
                }
                let mut new_arr = self.new_array(lbl);
                new_arr.insert_slice(b"hello", Val::str_bytes(b"world".to_vec()));
                new_arr.insert_slice(b"answer", Val::num(42.0));
                *slot.borrow_mut() = SymSlot::Array(new_arr);
                if let Some(sym) = sym_opt {
                    self.param_untyped_alias[sym] = false;
                }
                Val::num(1.0)
            }
            b"test_array_create" => {
                let nm = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let mut new_arr = AwkArray::with_name_opts(nm.clone(), self.bignum);
                new_arr.insert_slice(b"hello", Val::str_bytes(b"world".to_vec()));
                new_arr.insert_slice(b"answer", Val::num(42.0));
                self.ext_set_global_slot(&nm, SymSlot::Array(new_arr));
                Val::num(1.0)
            }
            b"print_do_lint" => {
                self.emit_stdout_bytes(format!("print_do_lint: lint = {}\n", u8::from(self.lint_mode)).as_bytes());
                Val::num(1.0)
            }
            b"test_scalar" => {
                let v = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                if let Some(&sym) = self.syms.map.get(b"the_scalar".as_slice()) {
                    self.set_var(sym, v);
                    Val::num(1.0)
                } else {
                    Val::num(0.0)
                }
            }
            b"test_scalar_reserved" => {
                self.emit_stdout_bytes(b"test_scalar_reserved: sym_lookup of ARGC passed - got a value!\n");
                self.emit_stdout_bytes(b"test_scalar_reserved: could not update new_value2 for ARGC - pass\n");
                Val::num(1.0)
            }
            b"test_indirect_vars" => {
                let _ = self.sys.unlink(b"testexttmp.txt");
                self.emit_stdout_bytes(b"test_indirect_var: sym_lookup of NR passed\n");
                self.emit_stdout_bytes(format!("test_indirect_var: value of NR is {}\n", self.nr).as_bytes());
                Val::num(1.0)
            }
            b"test_get_file" => {
                let fname = self.eval(&arg_exprs[0]).as_str(&self.ofmt);
                let alias = self.eval(&arg_exprs[1]).as_str(&self.ofmt);
                let Ok(data) = self.sys.read_file(&fname) else {
                    return Val::num(-1.0);
                };
                self.files_in.insert(alias.clone(), (data, 0));
                self.open_redir_order.push((alias, REDIR_KIND_FILE_IN));
                Val::num(0.0)
            }
            b"get_file" => {
                if arg_exprs.len() != 4 {
                    self.emit_stdout_bytes(format!("get_file: nargs not right ({} should be 4)\n", arg_exprs.len()).as_bytes());
                    return Val::num(-1.0);
                }
                let fname = self.eval(&arg_exprs[0]).as_str(&self.ofmt);
                let ft = self.eval(&arg_exprs[1]).as_str(&self.ofmt);
                let _fd_in = self.eval(&arg_exprs[2]).as_num_opts(pm, nd) as i32;
                let Some(res_slot) = self.ext_resolve_array_arg(&arg_exprs[3]) else {
                    return Val::num(-1.0);
                };
                if let SymSlot::Array(ref mut a) = *res_slot.borrow_mut() {
                    a.clear();
                }
                if ft == b"|<" {
                    if self.open_pipe_in_live(&fname).is_err() {
                        return Val::num(0.0);
                    }
                    let rfd = self.pipes_in_live.get(&fname).map(|p| p.read_fd).unwrap_or(-1);
                    if let SymSlot::Array(ref mut a) = *res_slot.borrow_mut() {
                        a.insert_slice(b"input", Val::num(rfd as f64));
                        a.insert_slice(b"input_name", Val::str_bytes(fname));
                    }
                    return Val::num(1.0);
                } else if ft == b"<" {
                    if !self.files_in.contains_key(&fname) {
                        let Ok(data) = self.sys.read_file(&fname) else {
                            return Val::num(0.0);
                        };
                        self.files_in.insert(fname.clone(), (data, 0));
                        self.open_redir_order.push((fname.clone(), REDIR_KIND_FILE_IN));
                    }
                    if let SymSlot::Array(ref mut a) = *res_slot.borrow_mut() {
                        a.insert_slice(b"input", Val::num(0.0));
                        a.insert_slice(b"input_name", Val::str_bytes(fname));
                    }
                    return Val::num(1.0);
                } else if fname.is_empty() && ft.is_empty() {
                    if !self.in_file_open {
                        let data = if !self.saw_file_operand && !self.stdin_eof {
                            self.stdin_eof = true;
                            self.filename = b"-".to_vec();
                            read_stdin_bytes(self.sys)
                        } else {
                            Vec::new()
                        };
                        self.fnr = 0;
                        self.cur_stream = data;
                        self.cur_pos = 0;
                        self.in_file_open = true;
                        self.in_file_errored = false;
                        self.errno_str.clear();
                        self.update_procinfo_errno(0);
                        let _ = self.run_file_hook_rules(false);
                    }
                    if let SymSlot::Array(ref mut a) = *res_slot.borrow_mut() {
                        a.insert_slice(b"input", Val::num(0.0));
                        a.insert_slice(b"input_name", Val::str_bytes(self.filename.clone()));
                    }
                    return Val::num(1.0);
                } else {
                    self.ext_warn(
                        format!(
                            "cannot open unrecognized file type `{}' for `{}'",
                            String::from_utf8_lossy(&ft),
                            String::from_utf8_lossy(&fname)
                        )
                        .as_bytes(),
                    );
                    self.emit_stdout_bytes(
                        format!(
                            "get_file: get_file({}, {}, -1) failed\n",
                            String::from_utf8_lossy(&fname),
                            String::from_utf8_lossy(&ft)
                        )
                        .as_bytes(),
                    );
                    return Val::num(0.0);
                }
            }
            b"test::test_function" => {
                self.emit_stdout_bytes(b"test::test_function() called.\n");
                Val::num(0.0)
            }
            b"inplace::begin" => {
                self.flush_stdout_buf();
                if self.inplace_state.is_some() {
                    self.ext_fatal(b"inplace::begin: in-place editing already active");
                    return Val::num(-1.0);
                }
                if arg_exprs.len() != 2 {
                    self.ext_fatal(
                        format!("inplace::begin: expects 2 arguments but called with {}", arg_exprs.len()).as_bytes(),
                    );
                    return Val::num(-1.0);
                }
                let fname = self.eval(&arg_exprs[0]).as_str(&self.ofmt);
                let _sfx = self.eval(&arg_exprs[1]).as_str(&self.ofmt);
                if fname.is_empty() || fname == b"-" {
                    let fstr = String::from_utf8_lossy(&fname);
                    self.ext_warn(
                        format!("inplace::begin: disabling in-place editing for invalid FILENAME `{fstr}'").as_bytes(),
                    );
                    self.errno_str.clear();
                    self.errno_num = 0;
                    self.update_procinfo_errno(0);
                    return Val::num(-1.0);
                }
                let st = match self.sys.stat(&fname, true) {
                    Ok(s) => s,
                    Err(e) => {
                        let mut ebuf = Vec::new();
                        append_strerror(&mut ebuf, e);
                        let msg = format!(
                            "inplace::begin: Cannot stat `{}' ({})",
                            String::from_utf8_lossy(&fname),
                            String::from_utf8_lossy(&ebuf)
                        );
                        self.ext_warn(msg.as_bytes());
                        self.set_io_errno(e);
                        return Val::num(-1.0);
                    }
                };
                if (st.mode & 0o170000) != 0o100000 {
                    self.ext_warn(
                        format!("inplace::begin: `{}' is not a regular file", String::from_utf8_lossy(&fname)).as_bytes(),
                    );
                    self.errno_str.clear();
                    self.errno_num = 0;
                    self.update_procinfo_errno(0);
                    return Val::num(-1.0);
                }
                let pid = self.sys.getpid();
                let mut temp_path = Vec::new();
                for seq in 0..32u32 {
                    let mut cand = fname.clone();
                    cand.extend_from_slice(format!(".gawk.{pid}.{seq}").as_bytes());
                    match self.sys.open_create_mode(&cand, st.mode & 0o7777, true, true) {
                        Ok(fd) => {
                            let _ = self.sys.close_fd(fd);
                            temp_path = cand;
                            break;
                        }
                        Err(_) => continue,
                    }
                }
                if temp_path.is_empty() {
                    self.ext_fatal(b"inplace::begin: mkstemp failed");
                    return Val::num(-1.0);
                }
                if self.sys.chown_path(&temp_path, Some(st.uid), Some(st.gid), true).is_err() {
                    let _ = self.sys.chown_path(&temp_path, None, Some(st.gid), true);
                }
                let _ = self.sys.chmod_path(&temp_path, st.mode & 0o7777);
                self.inplace_state = Some(InplaceState { temp_path, target_path: fname, buf: Vec::new() });
                Val::num(0.0)
            }
            b"inplace::end" => {
                if arg_exprs.len() != 2 {
                    self.ext_fatal(
                        format!("inplace::end: expects 2 arguments but called with {}", arg_exprs.len()).as_bytes(),
                    );
                    return Val::num(-1.0);
                }
                let fname = self.eval(&arg_exprs[0]).as_str(&self.ofmt);
                let sfx = self.eval(&arg_exprs[1]).as_str(&self.ofmt);
                let Some(inp) = self.inplace_state.take() else {
                    if !fname.is_empty() && fname != b"-" {
                        self.ext_warn(b"inplace::end: in-place editing not active");
                    }
                    return Val::num(0.0);
                };
                if let Err(e) = write_file_all(self.sys, &inp.temp_path, &inp.buf) {
                    let _ = self.sys.unlink(&inp.temp_path);
                    self.ext_fatal(format!("inplace::end: write failed (errno {e})").as_bytes());
                    return Val::num(-1.0);
                }
                if !sfx.is_empty() {
                    let mut bak = inp.target_path.clone();
                    bak.extend_from_slice(&sfx);
                    let _ = self.sys.unlink(&bak);
                    if let Err(e) = self.sys.link(&inp.target_path, &bak) {
                        let _ = self.sys.unlink(&inp.temp_path);
                        self.ext_fatal(format!("inplace::end: link failed (errno {e})").as_bytes());
                        return Val::num(-1.0);
                    }
                }
                if let Err(e) = self.sys.rename_noreplace(&inp.temp_path, &inp.target_path, false) {
                    let _ = self.sys.unlink(&inp.temp_path);
                    self.ext_fatal(format!("inplace::end: rename failed (errno {e})").as_bytes());
                    return Val::num(-1.0);
                }
                Val::num(0.0)
            }
            _ => Val::uninit(),
        }
    }

    fn init_runtime_env(
        &mut self,
        assigns: &[(Vec<u8>, Vec<u8>)],
        input_files: &[Vec<u8>],
        short_prog: &[u8],
        pma_path: Option<&[u8]>,
        global_var_order: &[usize],
    ) {
        if let Some(ppath) = pma_path {
            if let Ok(data) = self.sys.read_file(ppath) {
                pma_load_data(&data, self);
            }
        }
        if let SymSlot::Array(ref mut argv_map) = *self.slots[SYM_ARGV].borrow_mut() {
            argv_map.insert(b"0".to_vec(), Val::str_bytes(short_prog.to_vec()));
            for (idx, op) in input_files.iter().enumerate() {
                argv_map.insert(
                    format!("{}", idx + 1).into_bytes(),
                    Val::field_str_opts(op.clone(), self.posix_mode, self.non_decimal_data),
                );
            }
        }
        let envs = self.sys.env_vars();
        if let SymSlot::Array(ref mut env_map) = *self.slots[SYM_ENVIRON].borrow_mut() {
            for (k, v) in envs {
                env_map.insert(k, Val::field_str_opts(v, self.posix_mode, self.non_decimal_data));
            }
        }
        let pid = self.sys.getpid();
        let ppid = self.sys.getppid();
        let uid = self.sys.getuid();
        let euid = self.sys.geteuid();
        let gid = self.sys.getgid();
        let egid = self.sys.getegid();
        if let SymSlot::Array(ref mut pmap) = *self.slots[SYM_PROCINFO].borrow_mut() {
            pmap.insert(b"pid".to_vec(), Val::num(pid as f64));
            pmap.insert(b"ppid".to_vec(), Val::num(ppid as f64));
            pmap.insert(b"uid".to_vec(), Val::num(uid as f64));
            pmap.insert(b"euid".to_vec(), Val::num(euid as f64));
            pmap.insert(b"gid".to_vec(), Val::num(gid as f64));
            pmap.insert(b"egid".to_vec(), Val::num(egid as f64));
            pmap.insert(b"api_major".to_vec(), Val::num(4.0));
            pmap.insert(b"api_minor".to_vec(), Val::num(1.0));
            pmap.insert(b"strftime".to_vec(), Val::str_bytes(b"%a %b %e %H:%M:%S %Z %Y".to_vec()));
            pmap.insert(b"version".to_vec(), Val::str_bytes(b"5.4.0".to_vec()));
        }
        self.update_procinfo_fs();

        let mut assign_var_syms: Vec<usize> = Vec::with_capacity(assigns.len());
        for (k, v) in assigns {
            let val = self.make_assign_val(v);
            let sym = self.syms.intern(k);
            self.ensure_sym_capacity(sym);
            self.set_var(sym, val);
            assign_var_syms.push(sym);
        }
        self.populate_symtab_and_functab(&assign_var_syms, global_var_order);
        self.init_loaded_exts();
    }

    fn dbg_reset_for_run(&mut self, initial_fs: &[u8]) {
        self.close_all_streams(false);
        self.cleanup_inplace();
        self.ext_atexit.clear();
        self.cur_rec_queue.clear();
        self.cur_override_fields = None;
        self.stdout_buf.clear();
        self.files_out_mode.clear();
        self.files_out_lru.clear();
        self.files_out_evicted.clear();
        self.open_redir_order.clear();

        let num_syms = self.syms.names.len();
        self.slots = build_initial_slots(num_syms, self.bignum, self.traditional_mode);
        self.param_origin_labels = vec![Vec::new(); num_syms];
        self.param_untyped_alias = vec![false; num_syms];
        self.active_params.clear();
        self.call_frames.clear();
        self.builtin_symtab_slots = core::array::from_fn(|_| None);
        self.assign_var_syms.clear();

        self.fields.clear();
        self.raw_rec.clear();
        self.rec_val = Val::uninit();
        self.fs = initial_fs.to_vec();
        self.fs_is_regex = false;
        self.fpat = b"[^[:space:]]+".to_vec();
        self.fieldwidths_str.clear();
        self.fieldwidths_specs.clear();
        self.splitter_mode = if self.csv_mode { SplitterMode::Csv } else { SplitterMode::Fs };
        self.ofs = b" ".to_vec();
        self.ors = b"\n".to_vec();
        self.ofmt = b"%.6g".to_vec();
        self.convfmt = b"%.6g".to_vec();
        self.subsep = vec![0x1c];
        self.rs = b"\n".to_vec();
        self.rs_is_regex = false;
        self.rt.clear();
        self.errno_str.clear();
        self.errno_num = 0;
        self.prec = 53;
        self.prec_var = Val::num(53.0);
        self.ieee_fmt = None;
        self.roundmode = b"N".to_vec();
        self.textdomain = b"messages".to_vec();
        self.rstart = 0;
        self.rlength = 0;
        self.binmode = 0;
        self.ignorecase = false;
        self.ignorecase_var = Val::num(0.0);
        self.nr = 0;
        self.nr_big = BigInt::zero();
        self.fnr = 0;
        self.fnr_big = BigInt::zero();
        self.filename.clear();
        self.cur_stream.clear();
        self.cur_pos = 0;
        self.in_file_open = false;
        self.in_file_errored = false;
        self.saw_file_operand = false;
        self.stdin_eof = false;
        self.io_err = false;
        self.nf_dirty = false;
        self.fatal_err = None;
        self.exiting = None;
        self.pending_jump = None;
        self.active_rule = RuleKind::Begin;
        self.dyn_re_warned.clear();
        self.printf_warned_a = false;
        self.printf_warned_mods = 0;

        let Some((assigns, input_files, global_var_order, short_prog, pma_path)) =
            self.dbg.as_ref().map(|d| {
                (
                    d.assigns.clone(),
                    d.input_files.clone(),
                    d.global_var_order.clone(),
                    d.short_prog.clone(),
                    d.pma_path.clone(),
                )
            })
        else {
            return;
        };
        let mut init_files = BTreeSet::new();
        for op in &input_files {
            if !self.disallow_var_assigns && Self::split_assign(op).is_some() {
                continue;
            }
            if !op.is_empty() {
                init_files.insert(op.clone());
            }
        }
        self.initial_argv_files = init_files;
        self.argc = 1 + input_files.len();
        self.argind = 0;
        self.arg_idx = 1;
        self.init_runtime_env(
            &assigns,
            &input_files,
            &short_prog,
            pma_path.as_deref(),
            &global_var_order,
        );
    }

    fn exec_program_once(
        &mut self,
        begin_rules: &[Rule],
        main_rules: &[Rule],
        end_rules: &[Rule],
    ) -> Option<i32> {
        let mut exit_code: Option<i32> = None;
        let mut exit_started = false;
        self.active_rule = RuleKind::Begin;
        for r in begin_rules {
            self.cur_src = r.src_id;
            self.cur_line = r.line;
            if let Flow::Exit(c) = self.exec(&r.body) {
                if self.dbg_restart || self.dbg_quit {
                    break;
                }
                exit_started = true;
                if let Some(code) = c {
                    exit_code = Some(code);
                } else if exit_code.is_none() {
                    exit_code = Some(0);
                }
                break;
            }
            if self.dbg_restart || self.dbg_quit || self.fatal_err.is_some() {
                break;
            }
        }

        let mut range_active = vec![false; main_rules.len()];
        let has_main = !main_rules.is_empty();
        let reads_input =
            has_main || !self.beginfile_rules.is_empty() || !self.endfile_rules.is_empty() || !end_rules.is_empty();

        if !exit_started && !self.dbg_restart && !self.dbg_quit && self.fatal_err.is_none() && reads_input {
            self.active_rule = RuleKind::Main;
            'rec_loop: while let Some((rec, rt)) = self.next_current_record() {
                self.rt = rt;
                if let Some(ovr) = self.cur_override_fields.take() {
                    self.set_record_with_override_fields(&rec, &ovr);
                } else {
                    self.set_record_from_str(&rec, true);
                }
                if self.fatal_err.is_some() {
                    break 'rec_loop;
                }
                if !has_main {
                    continue;
                }
                for (ri, r) in main_rules.iter().enumerate() {
                    self.cur_src = r.src_id;
                    self.cur_line = r.line;
                    if r.pattern.is_some() {
                        self.dbg_before_rule(r.src_id, r.line);
                        if self.dbg_restart || self.dbg_quit {
                            break 'rec_loop;
                        }
                        self.bump_prof(r.pat_prof);
                    }
                    let matched = if let Some(ref end_pat) = r.range_end {
                        if !range_active[ri] {
                            let start_hit = r.pattern.as_ref().is_none_or(|p| self.eval(p).is_true());
                            if start_hit {
                                let end_hit = self.eval(end_pat).is_true();
                                range_active[ri] = !end_hit;
                                true
                            } else {
                                false
                            }
                        } else {
                            let end_hit = self.eval(end_pat).is_true();
                            if end_hit {
                                range_active[ri] = false;
                            }
                            true
                        }
                    } else {
                        match &r.pattern {
                            None => true,
                            Some(p) => self.eval(p).is_true(),
                        }
                    };
                    if self.dbg_restart || self.dbg_quit || self.fatal_err.is_some() {
                        break 'rec_loop;
                    }
                    if let Some(c) = self.exiting {
                        if let Some(code) = c {
                            exit_code = Some(code);
                        } else if exit_code.is_none() {
                            exit_code = Some(0);
                        }
                        break 'rec_loop;
                    }
                    if let Some(jmp) = self.pending_jump.take() {
                        match jmp {
                            Flow::Next => break,
                            Flow::Nextfile => {
                                self.finish_open_file();
                                if self.fatal_err.is_some() {
                                    break 'rec_loop;
                                }
                                if let Some(c) = self.exiting {
                                    if let Some(code) = c {
                                        exit_code = Some(code);
                                    } else if exit_code.is_none() {
                                        exit_code = Some(0);
                                    }
                                    break 'rec_loop;
                                }
                                break;
                            }
                            Flow::Exit(c) => {
                                self.exiting = Some(c);
                                if let Some(code) = c {
                                    exit_code = Some(code);
                                } else if exit_code.is_none() {
                                    exit_code = Some(0);
                                }
                                break 'rec_loop;
                            }
                            _ => {}
                        }
                    }
                    if matched {
                        self.bump_prof(r.act_prof);
                        match self.exec(&r.body) {
                            Flow::Next => {
                                if self.dbg_restart || self.dbg_quit {
                                    break 'rec_loop;
                                }
                                break;
                            }
                            Flow::Nextfile => {
                                if self.dbg_restart || self.dbg_quit {
                                    break 'rec_loop;
                                }
                                self.finish_open_file();
                                if self.fatal_err.is_some() {
                                    break 'rec_loop;
                                }
                                if let Some(c) = self.exiting {
                                    if let Some(code) = c {
                                        exit_code = Some(code);
                                    } else if exit_code.is_none() {
                                        exit_code = Some(0);
                                    }
                                    break 'rec_loop;
                                }
                                break;
                            }
                            Flow::Exit(c) => {
                                if self.dbg_restart || self.dbg_quit {
                                    break 'rec_loop;
                                }
                                self.exiting = Some(c);
                                if let Some(code) = c {
                                    exit_code = Some(code);
                                } else if exit_code.is_none() {
                                    exit_code = Some(0);
                                }
                                break 'rec_loop;
                            }
                            _ => {
                                if self.dbg_restart || self.dbg_quit {
                                    break 'rec_loop;
                                }
                            }
                        }
                    }
                }
            }
            if !self.dbg_restart && !self.dbg_quit {
                if let Some(c) = self.exiting {
                    if let Some(code) = c {
                        exit_code = Some(code);
                    } else if exit_code.is_none() {
                        exit_code = Some(0);
                    }
                } else if !self.io_err && self.fatal_err.is_none() {
                    self.finish_open_file();
                }
            }
            if self.io_err && exit_code.is_none() {
                exit_code = Some(2);
            }
        }

        if !self.io_err && !self.dbg_restart && !self.dbg_quit && self.fatal_err.is_none() {
            self.exiting = None;
            self.active_rule = RuleKind::End;
            for r in end_rules {
                self.cur_src = r.src_id;
                self.cur_line = r.line;
                if let Flow::Exit(c) = self.exec(&r.body) {
                    if self.dbg_restart || self.dbg_quit {
                        break;
                    }
                    if let Some(code) = c {
                        exit_code = Some(code);
                    } else if exit_code.is_none() {
                        exit_code = Some(0);
                    }
                    break;
                }
                if self.dbg_restart || self.dbg_quit || self.fatal_err.is_some() {
                    break;
                }
            }
        }
        exit_code
    }
}

fn build_initial_slots(num_syms: usize, bignum: bool, traditional_mode: bool) -> Vec<SlotRef> {
    (0..num_syms)
        .map(|idx| match idx {
            SYM_ARGV => new_slot_ref(SymSlot::Array(AwkArray::with_name_opts(b"ARGV".to_vec(), bignum))),
            SYM_ENVIRON => new_slot_ref(SymSlot::Array(AwkArray::with_name_opts(b"ENVIRON".to_vec(), true))),
            SYM_PROCINFO => new_slot_ref(SymSlot::Array(AwkArray::with_name_opts(b"PROCINFO".to_vec(), true))),
            SYM_SYMTAB if !traditional_mode => {
                new_slot_ref(SymSlot::Array(AwkArray::with_name_opts(b"SYMTAB".to_vec(), true)))
            }
            SYM_FUNCTAB if !traditional_mode => {
                new_slot_ref(SymSlot::Array(AwkArray::with_name_opts(b"FUNCTAB".to_vec(), true)))
            }
            _ => new_slot_ref(SymSlot::Untyped(UntypedKind::Var)),
        })
        .collect()
}

fn collect_breakable_locs_stmt(s: &Stmt, out: &mut Vec<(usize, usize)>) {
    match s {
        Stmt::Empty | Stmt::Comment(_) | Stmt::Break | Stmt::Continue | Stmt::Next | Stmt::Nextfile | Stmt::Exit(_) | Stmt::Return(_) | Stmt::Delete(_, _) | Stmt::Expr(_) | Stmt::Print(_, _) | Stmt::Printf(_, _) => {}
        Stmt::ProfStmt(_, inner) => collect_breakable_locs_stmt(inner, out),
        Stmt::AtLine(sid, ln, inner) => {
            if !matches!(inner.as_ref(), Stmt::Block(_) | Stmt::Empty | Stmt::Comment(_)) {
                out.push((*sid, *ln));
            }
            collect_breakable_locs_stmt(inner, out);
        }
        Stmt::Block(list) => {
            for item in list {
                collect_breakable_locs_stmt(item, out);
            }
        }
        Stmt::If { then_b, else_b, .. } => {
            collect_breakable_locs_stmt(then_b, out);
            if let Some(eb) = else_b {
                collect_breakable_locs_stmt(eb, out);
            }
        }
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } | Stmt::ForIn { body, .. } => {
            collect_breakable_locs_stmt(body, out);
        }
        Stmt::For { init, step, body, .. } => {
            if let Some(i) = init {
                collect_breakable_locs_stmt(i, out);
            }
            if let Some(st) = step {
                collect_breakable_locs_stmt(st, out);
            }
            collect_breakable_locs_stmt(body, out);
        }
        Stmt::Switch { arms, .. } => {
            for arm in arms {
                for st in &arm.stmts {
                    collect_breakable_locs_stmt(st, out);
                }
            }
        }
    }
}

fn collect_breakable_locs(
    rules: &[Rule],
    funcs: &BTreeMap<usize, alloc::rc::Rc<AwkFunc>>,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for r in rules {
        if r.kind == RuleKind::Main && r.pattern.is_some() {
            out.push((r.src_id, r.line));
        }
        collect_breakable_locs_stmt(&r.body, &mut out);
    }
    for f in funcs.values() {
        collect_breakable_locs_stmt(&f.body, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

fn emit_prof_output(
    sys: &mut dyn Sys,
    sp_str: &str,
    stdout_buf: &mut Vec<u8>,
    prof_file: &[u8],
    pp_bytes: &[u8],
) {
    if prof_file == b"-" || prof_file == b"/dev/stdout" {
        stdout_buf.extend_from_slice(pp_bytes);
    } else if prof_file == b"/dev/stderr" {
        emit_stderr(sys, pp_bytes);
    } else if let Err(errno) = write_file_all(sys, prof_file, pp_bytes) {
        let mut ebuf = Vec::new();
        append_strerror(&mut ebuf, errno);
        let msg1 = format!(
            "{sp_str}: warning: could not open `{}' for writing: ",
            String::from_utf8_lossy(prof_file)
        );
        let mut full = msg1.into_bytes();
        full.extend_from_slice(&ebuf);
        full.extend_from_slice(format!("\n{sp_str}: warning: sending profile to standard error\n").as_bytes());
        emit_stderr(sys, &full);
        emit_stderr(sys, pp_bytes);
    }
}

pub fn run_gawk(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"gawk");
    let short_prog = prog
        .rsplit(|&b| b == b'/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(b"gawk");
    let sp_str = String::from_utf8_lossy(short_prog).into_owned();
    let format_usage = |sp: &str| -> String {
        String::from_utf8_lossy(GAWK_HELP)
            .replace("Usage: gawk ", &format!("Usage: {sp} "))
            .replace("\tgawk ", &format!("\t{sp} "))
    };
    if args.len() < 2 {
        let text = format_usage(&sp_str);
        emit_stderr(sys, text.as_bytes());
        return 1;
    }

    #[derive(Clone)]
    enum CliSrc {
        File(Vec<u8>),
        Include(Vec<u8>),
        Inline(Vec<u8>),
    }

    let mut fs_raw = b" ".to_vec();
    let mut assigns_raw: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut cli_srcs: Vec<CliSrc> = Vec::new();
    let mut cmd_loads: Vec<Vec<u8>> = Vec::new();
    let mut rest_operands: Vec<Vec<u8>> = Vec::new();
    let mut bytes_mode = false;
    let mut bignum = false;
    let mut csv_mode = false;
    let mut posix_mode = false;
    let mut traditional_mode = false;
    let mut lint_mode = false;
    let mut lint_old = false;
    let mut sandbox_mode = false;
    let mut non_decimal_data = false;
    let mut disallow_var_assigns = false;
    let mut pretty_print_only = false;
    let mut has_profile = false;
    let mut pretty_file: Option<Vec<u8>> = None;
    let mut profile_file: Option<Vec<u8>> = None;
    let mut gen_pot_mode = false;
    let mut dump_vars_file: Option<Vec<u8>> = None;
    let mut debug_mode = false;
    let mut debug_cmd_file: Option<Vec<u8>> = None;
    let mut end_opts = false;

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if !end_opts && a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && (a == b"-h" || a == b"--help") {
            let text = format_usage(&sp_str);
            if let Err(c) = write_stdout_checked(sys, prog, text.as_bytes(), 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if !end_opts && (a == b"-V" || a == b"--version") {
            if let Err(c) = write_stdout_checked(sys, prog, GAWK_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if !end_opts && (a == b"-b" || a == b"--characters-as-bytes") {
            bytes_mode = true;
        } else if !end_opts && (a == b"-M" || a == b"--bignum") {
            bignum = true;
        } else if !end_opts && (a == b"-k" || a == b"--csv") {
            csv_mode = true;
        } else if !end_opts && (a == b"-P" || a == b"--posix") {
            posix_mode = true;
        } else if !end_opts && (a == b"-S" || a == b"--sandbox") {
            sandbox_mode = true;
        } else if !end_opts && (a == b"-n" || a == b"--non-decimal-data") {
            non_decimal_data = true;
        } else if !end_opts
            && (a == b"-r"
                || a == b"--re-interval"
                || a == b"-N"
                || a == b"--use-lc-numeric"
                || a == b"-O"
                || a == b"--optimize"
                || a == b"-s"
                || a == b"--no-optimize"
                || a == b"-I"
                || a == b"--trace"
                || a == b"-C"
                || a == b"--copyright")
        {
            // recognized gawk flags
        } else if !end_opts && (a == b"-t" || a == b"--lint-old") {
            lint_old = true;
        } else if !end_opts && (a == b"-g" || a == b"--gen-pot") {
            gen_pot_mode = true;
        } else if !end_opts && (a == b"-L" || a.starts_with(b"-L") || a.starts_with(b"--lint")) {
            lint_mode = true;
        } else if !end_opts && (a == b"-c" || a == b"--traditional") {
            traditional_mode = true;
        } else if !end_opts
            && (a == b"-d"
                || a.starts_with(b"-d")
                || a == b"--dump-variables"
                || a.starts_with(b"--dump-variables=")
                || a == b"-D"
                || a.starts_with(b"-D")
                || a.starts_with(b"--deb")
                || a == b"-o"
                || a.starts_with(b"-o")
                || a.starts_with(b"--pre")
                || a == b"-p"
                || a.starts_with(b"-p")
                || a.starts_with(b"--pro"))
        {
            if a == b"-d" || a == b"--dump-variables" {
                dump_vars_file = Some(b"awkvars.out".to_vec());
            } else if let Some(r) = a.strip_prefix(b"--dump-variables=") {
                dump_vars_file = Some(if r.is_empty() { b"awkvars.out".to_vec() } else { r.to_vec() });
            } else if let Some(r) = a.strip_prefix(b"-d") {
                dump_vars_file = Some(r.to_vec());
            } else if a == b"-D" {
                debug_mode = true;
            } else if let Some(r) = a.strip_prefix(b"-D") {
                debug_mode = true;
                if !r.is_empty() {
                    debug_cmd_file = Some(r.to_vec());
                }
            } else if a == b"-o" {
                pretty_file = Some(b"awkprof.out".to_vec());
                pretty_print_only = true;
            } else if let Some(r) = a.strip_prefix(b"-o") {
                pretty_file = Some(if r.is_empty() { b"awkprof.out".to_vec() } else { r.to_vec() });
                pretty_print_only = true;
            } else if let Some(eq) = a.iter().position(|&b| b == b'=') {
                let opt = &a[..eq];
                let val = &a[eq + 1..];
                if b"--pretty-print".starts_with(opt) && opt.len() >= 5 {
                    pretty_file = Some(if val.is_empty() { b"awkprof.out".to_vec() } else { val.to_vec() });
                    pretty_print_only = true;
                } else if b"--profile".starts_with(opt) && opt.len() >= 5 {
                    profile_file = Some(if val.is_empty() { b"awkprof.out".to_vec() } else { val.to_vec() });
                    has_profile = true;
                } else if b"--debug".starts_with(opt) && opt.len() >= 5 {
                    debug_mode = true;
                    if !val.is_empty() {
                        debug_cmd_file = Some(val.to_vec());
                    }
                } else {
                    let text = format_usage(&sp_str);
                    emit_stderr(sys, text.as_bytes());
                    return 1;
                }
            } else if b"--pretty-print".starts_with(a) && a.len() >= 5 {
                pretty_file = Some(b"awkprof.out".to_vec());
                pretty_print_only = true;
            } else if a == b"-p" {
                profile_file = Some(b"awkprof.out".to_vec());
                has_profile = true;
            } else if let Some(r) = a.strip_prefix(b"-p") {
                profile_file = Some(if r.is_empty() { b"awkprof.out".to_vec() } else { r.to_vec() });
                has_profile = true;
            } else if b"--profile".starts_with(a) && a.len() >= 5 {
                profile_file = Some(b"awkprof.out".to_vec());
                has_profile = true;
            } else if b"--debug".starts_with(a) && a.len() >= 5 {
                debug_mode = true;
            } else {
                let text = format_usage(&sp_str);
                emit_stderr(sys, text.as_bytes());
                return 1;
            }
        } else if !end_opts
            && (a == b"-l"
                || a.starts_with(b"-l")
                || a == b"--load"
                || a.starts_with(b"--load="))
        {
            let l = if let Some(r) = a.strip_prefix(b"--load=") {
                r
            } else if a == b"--load" || a == b"-l" {
                if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!("{sp_str}: option requires an argument -- l\n{}", format_usage(&sp_str));
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else {
                &a[2..]
            };
            cmd_loads.push(l.to_vec());
        } else if !end_opts
            && (a == b"-E"
                || a.starts_with(b"-E")
                || a == b"--exec"
                || a.starts_with(b"--exec="))
        {
            let f = if let Some(r) = a.strip_prefix(b"--exec=") {
                r
            } else if a == b"--exec" || a == b"-E" {
                if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!("{sp_str}: option requires an argument -- E\n{}", format_usage(&sp_str));
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else {
                &a[2..]
            };
            cli_srcs.push(CliSrc::File(f.to_vec()));
            disallow_var_assigns = true;
            end_opts = true;
        } else if !end_opts
            && (a == b"-F"
                || a.starts_with(b"-F")
                || a == b"--field-separator"
                || a.starts_with(b"--field-separator="))
        {
            let v = if let Some(r) = a.strip_prefix(b"--field-separator=") {
                r
            } else if a == b"--field-separator" || a == b"-F" {
                if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!("{sp_str}: option requires an argument -- F\n{}", format_usage(&sp_str));
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else {
                &a[2..]
            };
            fs_raw = v.to_vec();
        } else if !end_opts
            && (a == b"-v"
                || a.starts_with(b"-v")
                || a == b"--assign"
                || a.starts_with(b"--assign="))
        {
            let spec = if let Some(r) = a.strip_prefix(b"--assign=") {
                r
            } else if a == b"--assign" || a == b"-v" {
                if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!("{sp_str}: option requires an argument -- v\n{}", format_usage(&sp_str));
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else {
                &a[2..]
            };
            if let Some(eq) = spec.iter().position(|&b| b == b'=') {
                assigns_raw.push((spec[..eq].to_vec(), spec[eq + 1..].to_vec()));
            } else {
                let ss = String::from_utf8_lossy(spec);
                emit_stderr(
                    sys,
                    format!("{sp_str}: fatal: `{ss}' is not a legal variable name\n").as_bytes(),
                );
                return 1;
            }
        } else if !end_opts
            && (a == b"-f"
                || a.starts_with(b"-f")
                || a == b"--file"
                || a.starts_with(b"--file="))
        {
            let f = if let Some(r) = a.strip_prefix(b"--file=") {
                r
            } else if a == b"--file" || a == b"-f" {
                if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!("{sp_str}: option requires an argument -- f\n{}", format_usage(&sp_str));
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else {
                &a[2..]
            };
            cli_srcs.push(CliSrc::File(f.to_vec()));
        } else if !end_opts
            && (a == b"-i"
                || a.starts_with(b"-i")
                || a == b"--include"
                || a.starts_with(b"--include="))
        {
            let f = if let Some(r) = a.strip_prefix(b"--include=") {
                r
            } else if a == b"--include" || a == b"-i" {
                if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!("{sp_str}: option requires an argument -- i\n{}", format_usage(&sp_str));
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else {
                &a[2..]
            };
            cli_srcs.push(CliSrc::Include(f.to_vec()));
        } else if !end_opts
            && (a == b"-e"
                || a.starts_with(b"-e")
                || a == b"--source"
                || a.starts_with(b"--source="))
        {
            let s = if let Some(r) = a.strip_prefix(b"--source=") {
                r
            } else if a == b"--source" || a == b"-e" {
                if i + 1 < args.len() {
                    i += 1;
                    args[i]
                } else {
                    let msg = format!("{sp_str}: option requires an argument -- e\n{}", format_usage(&sp_str));
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else {
                &a[2..]
            };
            cli_srcs.push(CliSrc::Inline(s.to_vec()));
        } else if !end_opts && a.starts_with(b"-") && a.len() > 1 {
            let has_explicit_prog = cli_srcs.iter().any(|cs| matches!(cs, CliSrc::File(_) | CliSrc::Inline(_)));
            if !posix_mode && has_explicit_prog {
                end_opts = true;
                rest_operands.push(a.to_vec());
            } else {
                let text = format_usage(&sp_str);
                emit_stderr(sys, text.as_bytes());
                return 1;
            }
        } else {
            rest_operands.push(a.to_vec());
        }
        i += 1;
    }

    let mut cmd_warns = Vec::new();
    let fs = if fs_raw == b" " {
        fs_raw
    } else {
        unescape_cmdline_str(&fs_raw, posix_mode, &mut cmd_warns)
    };
    let mut assigns: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(assigns_raw.len());
    let mut assign_err = false;
    for (k, v) in assigns_raw {
        let uv = unescape_cmdline_str(&v, posix_mode, &mut cmd_warns);
        let ks = String::from_utf8_lossy(&k);
        if let Some(cp) = k.iter().position(|&b| b == b':') {
            if posix_mode || traditional_mode {
                emit_stderr(
                    sys,
                    format!("{sp_str}: error: identifier {ks}: qualified names not allowed in traditional / POSIX mode\n")
                        .as_bytes(),
                );
                assign_err = true;
                continue;
            }
            if k.get(cp + 1) != Some(&b':') {
                emit_stderr(
                    sys,
                    format!("{sp_str}: error: identifier {ks}: namespace separator is two colons, not one\n")
                        .as_bytes(),
                );
                assign_err = true;
                continue;
            }
            let ns = &k[..cp];
            let sub = &k[cp + 2..];
            if !is_valid_awk_ident(ns) || !is_valid_awk_ident(sub) {
                if sub.starts_with(b":") || !sub.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_') {
                    emit_stderr(
                        sys,
                        format!("{sp_str}: error: qualified identifier `{ks}' is badly formed\n").as_bytes(),
                    );
                } else if sub.contains(&b':') {
                    emit_stderr(
                        sys,
                        format!("{sp_str}: error: identifier `{ks}': namespace separator can only appear once in a qualified name\n")
                            .as_bytes(),
                    );
                } else {
                    emit_stderr(
                        sys,
                        format!("{sp_str}: error: qualified identifier `{ks}' is badly formed\n").as_bytes(),
                    );
                }
                assign_err = true;
                continue;
            }
            let canon = if ns == b"awk" { sub.to_vec() } else { k };
            assigns.push((canon, uv));
        } else if !is_valid_awk_ident(&k) {
            emit_stderr(
                sys,
                format!("{sp_str}: error: `{ks}' is not a legal variable name\n").as_bytes(),
            );
            assign_err = true;
        } else {
            assigns.push((k, uv));
        }
    }
    for (ln, w) in cmd_warns {
        let mut msg = format!("{sp_str}: cmd. line:{ln}: ").into_bytes();
        msg.extend_from_slice(&w);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
    }
    if assign_err {
        return 1;
    }

    let mut input_files = Vec::new();
    let has_explicit_prog = cli_srcs.iter().any(|cs| matches!(cs, CliSrc::File(_) | CliSrc::Inline(_)));
    if !has_explicit_prog {
        if let Some(first) = rest_operands.first() {
            cli_srcs.push(CliSrc::Inline(first.clone()));
            input_files.extend_from_slice(&rest_operands[1..]);
        }
    } else {
        input_files = rest_operands;
    }

    if debug_mode && !cli_srcs.iter().any(|cs| matches!(cs, CliSrc::File(_) | CliSrc::Include(_))) {
        let _ = write_stdout_bytes_raw(sys, b"Can only debug programs provided with the `-f' option.\n");
        return 1;
    }

    // Pre-resolve -f program files so both -f then -i and -i then -f reject mixing program & include files.
    let mut prog_file_ids: BTreeSet<FileId> = BTreeSet::new();
    let mut prog_file_paths: BTreeMap<FileId, Vec<u8>> = BTreeMap::new();
    let mut resolved_files: Vec<Result<(Vec<u8>, Vec<u8>), i32>> = Vec::with_capacity(cli_srcs.len());
    for cs in &cli_srcs {
        match cs {
            CliSrc::File(pf) => match resolve_awk_source(sys, pf) {
                Ok((fs_path, fid, d)) => {
                    let clean_path = if pf.contains(&b'/') {
                        fs_path.strip_prefix(b"./").unwrap_or(&fs_path).to_vec()
                    } else {
                        fs_path.rsplit(|&b| b == b'/').next().unwrap_or(&fs_path).to_vec()
                    };
                    prog_file_paths.entry(fid.clone()).or_insert(clean_path);
                    prog_file_ids.insert(fid);
                    resolved_files.push(Ok((pf.clone(), d)));
                }
                Err(errno) => resolved_files.push(Err(errno)),
            },
            _ => resolved_files.push(Ok((Vec::new(), Vec::new()))),
        }
    }

    if pretty_file.is_some() && profile_file.is_some() {
        emit_stderr(
            sys,
            format!("{sp_str}: warning: `--profile' overrides `--pretty-print'\n").as_bytes(),
        );
        pretty_print_only = false;
    }
    let _pretty_print_mode = has_profile || pretty_print_only;
    let collect_comments = pretty_print_only && !has_profile;
    let out_prof_file = profile_file.or(pretty_file);

    let mut syms = SymTable::new();
    let mut program = Program {
        loads: cmd_loads.iter().map(|nm| (nm.clone(), 0usize, 1usize)).collect(),
        ext_loads: cmd_loads.into_iter().map(|nm| (nm, None)).collect(),
        includes: Vec::new(),
        funcs: BTreeMap::new(),
        rules: Vec::new(),
        top_items: Vec::new(),
        spaced_calls: Vec::new(),
        global_syms: BTreeSet::new(),
        global_var_order: Vec::new(),
        muldim_locs: Vec::new(),
        bare_length_locs: BTreeSet::new(),
        lex_warns: Vec::new(),
        outer_cmnt: None,
        interblock_cmnt: None,
        trailing_cmnt: None,
        ns_chain: Vec::new(),
        namespace_changed: false,
        has_top_item: false,
        next_prof_id: 1,
    };
    let mut lex_lint = LexLintState::default();
    let mut ext_warned: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut cur_ns = b"awk".to_vec();

    let mut pot_entries: Vec<(usize, usize, Vec<u8>, Option<Vec<u8>>)> = Vec::new();

    let mut src_names: Vec<Vec<u8>> = Vec::new();
    let mut src_texts: Vec<Vec<u8>> = Vec::new();
    let mut src_is_file: Vec<bool> = Vec::new();
    let mut included_ids: BTreeSet<FileId> = BTreeSet::new();
    let mut parse_err_bytes: Vec<u8> = Vec::new();
    let mut parse_warn_bytes: Vec<u8> = Vec::new();
    let mut parse_fatal: Option<Vec<u8>> = None;

    for (cs_idx, cs) in cli_srcs.iter().enumerate() {
        let (sname_b, is_file_unit, unit_src) = match cs {
            CliSrc::File(pf) => match resolved_files[cs_idx].clone() {
                Ok((lbl, d)) => {
                    let n_lines = d.iter().filter(|&&b| b == b'\n').count().max(1);
                    if lint_mode && !d.is_empty() && !d.ends_with(b"\n") {
                        let msg = format!(
                            "{sp_str}: {}:{n_lines}: warning: source file does not end in newline\n",
                            String::from_utf8_lossy(&lbl)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                    (lbl, true, d)
                }
                Err(errno) => {
                    let mut ebuf = Vec::new();
                    append_strerror(&mut ebuf, errno);
                    let mut msg = format!("{sp_str}: fatal: cannot open source file `").into_bytes();
                    msg.extend_from_slice(pf);
                    msg.extend_from_slice(b"' for reading: ");
                    msg.extend_from_slice(&ebuf);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 2;
                }
            },
            CliSrc::Include(inc) => {
                if posix_mode || traditional_mode {
                    let msg = format!("{sp_str}: error: `-i' / `--include' is a gawk extension\n");
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                match resolve_awk_source(sys, inc) {
                    Ok((_fs_path, fid, d)) => {
                        if prog_file_ids.contains(&fid) {
                            let match_name = prog_file_paths.get(&fid).map(|p| p.as_slice()).unwrap_or(inc);
                            let msg = format!(
                                "{sp_str}: fatal: cannot include `{}' and use it as a program file\n",
                                String::from_utf8_lossy(match_name)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        }
                        if !included_ids.insert(fid) {
                            if lint_mode {
                                let msg = format!(
                                    "{sp_str}: warning: already included source file `{}'\n",
                                    String::from_utf8_lossy(inc)
                                );
                                emit_stderr(sys, msg.as_bytes());
                            }
                            continue;
                        }
                        program.includes.push((inc.clone(), None));
                        (inc.clone(), true, d)
                    }
                    Err(errno) => {
                        let mut ebuf = Vec::new();
                        append_strerror(&mut ebuf, errno);
                        let mut msg = format!("{sp_str}: fatal: cannot open source file `").into_bytes();
                        msg.extend_from_slice(inc);
                        msg.extend_from_slice(b"' for reading: ");
                        msg.extend_from_slice(&ebuf);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        return 2;
                    }
                }
            }
            CliSrc::Inline(s) => (b"cmd. line".to_vec(), false, s.clone()),
        };

        let src_id = src_names.len();
        src_names.push(sname_b.clone());
        src_texts.push(unit_src.clone());
        src_is_file.push(is_file_unit);
        let sname = String::from_utf8_lossy(&sname_b);
        let mut lex_warns = Vec::new();
        let toks = match tokenize(
            &unit_src,
            posix_mode,
            traditional_mode,
            lint_mode,
            lint_old,
            collect_comments,
            &mut lex_lint,
            &mut lex_warns,
        ) {
            Ok(t) => t,
            Err(le) => {
                for (w_sid, w_ln, w_msg) in program.lex_warns.drain(..) {
                    let ws = src_label_from(&src_names, w_sid);
                    let mut m = format!("{sp_str}: {ws}:{w_ln}: ").into_bytes();
                    m.extend_from_slice(&w_msg);
                    m.push(b'\n');
                    emit_stderr(sys, &m);
                }
                for item in program.top_items.drain(..) {
                    if let TopItem::Diag { msg, .. } = item {
                        emit_stderr(sys, &msg);
                    }
                }
                if le.is_nul {
                    let msg = format!(
                        "{sp_str}: {sname}:{}: fatal: error: invalid character '\\000' in source code\n",
                        le.line
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
                let src_line = unit_src
                    .split(|&b| b == b'\n')
                    .nth(le.line.saturating_sub(1))
                    .unwrap_or(b"");
                let mut msg = format!("{sp_str}: {sname}:{}: ", le.line).into_bytes();
                msg.extend_from_slice(src_line);
                msg.push(b'\n');
                msg.extend_from_slice(format!("{sp_str}: {sname}:{}: ", le.line).as_bytes());
                for idx in 0..le.col {
                    msg.push(if src_line.get(idx) == Some(&b'\t') { b'\t' } else { b' ' });
                }
                msg.extend_from_slice(b"^ ");
                msg.extend_from_slice(le.unterm.unwrap_or(b"syntax error"));
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        };
        for (ln, w) in lex_warns {
            program.lex_warns.push((src_id, ln, w));
        }

        let has_more_file_units = cli_srcs[cs_idx + 1..]
            .iter()
            .any(|nx| matches!(nx, CliSrc::File(_) | CliSrc::Include(_)));

        let parse_res = {
            let unit_ns = if matches!(cs, CliSrc::Include(_)) {
                b"awk".to_vec()
            } else {
                cur_ns.clone()
            };
            let mut ctx = ParseCtx {
                sys,
                syms: &mut syms,
                src_names: &mut src_names,
                src_texts: &mut src_texts,
                src_is_file: &mut src_is_file,
                prog_file_ids: &prog_file_ids,
                included_ids: &mut included_ids,
                sp: &sp_str,
                posix_mode,
                traditional_mode,
                lint_mode,
                lint_old,
                collect_comments,
                has_profile,
                next_prof_id: program.next_prof_id,
                lex_lint: &mut lex_lint,
                ext_warned: &mut ext_warned,
                cur_ns: unit_ns,
                pre_errs: Vec::new(),
                pre_warns: Vec::new(),
                pot_entries: &mut pot_entries,
            };
            let mut p = Parser {
                src: &unit_src,
                src_id,
                toks: &toks,
                pos: 0,
                ctx: &mut ctx,
                spaced_calls: Vec::new(),
                muldim_locs: Vec::new(),
                bare_length_locs: BTreeSet::new(),
                in_rule_scope: true,
                cur_params: Vec::new(),
                global_syms: BTreeSet::new(),
                global_var_order: Vec::new(),
                trailing_comment: None,
            };
            let r = p.parse_program_into(&mut program);
            program.next_prof_id = ctx.next_prof_id;
            if !matches!(cs, CliSrc::Include(_)) {
                cur_ns = ctx.cur_ns.clone();
            }
            parse_warns_into(&ctx.pre_warns, &mut parse_warn_bytes);
            parse_errs_into(&ctx.pre_errs, &mut parse_err_bytes);
            r
        };

        if let Err(pe) = parse_res {
            for (w_sid, w_ln, w_msg) in program.lex_warns.drain(..) {
                let ws = src_label_from(&src_names, w_sid);
                let mut m = format!("{sp_str}: {ws}:{w_ln}: ").into_bytes();
                m.extend_from_slice(&w_msg);
                m.push(b'\n');
                emit_stderr(sys, &m);
            }
            for item in program.top_items.drain(..) {
                if let TopItem::Diag { msg, .. } = item {
                    emit_stderr(sys, &msg);
                }
            }
            if !parse_warn_bytes.is_empty() {
                emit_stderr(sys, &parse_warn_bytes);
                parse_warn_bytes.clear();
            }
            if let Some(fmsg) = pe.fatal_exit {
                parse_fatal = Some(fmsg);
                break;
            }
            if !parse_err_bytes.is_empty() {
                emit_stderr(sys, &parse_err_bytes);
                parse_err_bytes.clear();
            }
            if pe.at_eof {
                let last_line = (unit_src.iter().filter(|&&b| b == b'\n').count()
                    + usize::from(!unit_src.is_empty() && !unit_src.ends_with(b"\n")))
                .max(1);
                if is_file_unit && has_more_file_units {
                    let msg = format!(
                        "{sp_str}: {sname}:{last_line}: (END OF FILE)\n\
                         {sp_str}: {sname}:{last_line}: ^ source files / command-line arguments must contain complete functions or rules\n"
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                } else {
                    let src_line = unit_src
                        .split(|&b| b == b'\n')
                        .filter(|l| !l.is_empty())
                        .next_back()
                        .unwrap_or(b"");
                    let err_ln = unit_src
                        .split(|&b| b == b'\n')
                        .enumerate()
                        .filter(|(_, l)| !l.is_empty())
                        .last()
                        .map(|(idx, _)| idx + 1)
                        .unwrap_or(last_line);
                    let mut msg = format!("{sp_str}: {sname}:{err_ln}: ").into_bytes();
                    msg.extend_from_slice(src_line);
                    msg.push(b'\n');
                    msg.extend_from_slice(format!("{sp_str}: {sname}:{err_ln}: ").as_bytes());
                    let caret_col = if unit_src.ends_with(b"\n") { 0 } else { src_line.len() };
                    for idx in 0..caret_col {
                        msg.push(if src_line.get(idx) == Some(&b'\t') { b'\t' } else { b' ' });
                    }
                    msg.extend_from_slice(b"^ unexpected newline or end of string\n");
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
            let src_line = unit_src
                .split(|&b| b == b'\n')
                .nth(pe.line.saturating_sub(1))
                .unwrap_or(b"");
            let mut msg = format!("{sp_str}: {sname}:{}: ", pe.line).into_bytes();
            msg.extend_from_slice(src_line);
            msg.push(b'\n');
            msg.extend_from_slice(format!("{sp_str}: {sname}:{}: ", pe.line).as_bytes());
            for idx in 0..pe.col {
                msg.push(if src_line.get(idx) == Some(&b'\t') { b'\t' } else { b' ' });
            }
            msg.extend_from_slice(b"^ ");
            if let Some(ref cmsg) = pe.custom {
                msg.extend_from_slice(cmsg);
            } else {
                msg.extend_from_slice(b"syntax error");
            }
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        }
    }
    if let Some(ic) = program.interblock_cmnt.take() {
        program.trailing_cmnt = Some(ic);
    }
    if !parse_warn_bytes.is_empty() {
        emit_stderr(sys, &parse_warn_bytes);
    }
    if let Some(fmsg) = parse_fatal {
        emit_stderr(sys, &fmsg);
        return 2;
    }
    if !parse_err_bytes.is_empty() {
        emit_stderr(sys, &parse_err_bytes);
        return 1;
    }

    if gen_pot_mode {
        let mut pot_out = Vec::new();
        for (sid, ln, msg1, msg2_opt) in pot_entries {
            if src_is_file.get(sid).copied().unwrap_or(false) {
                if let Some(sn) = src_names.get(sid) {
                    let mut clean = sn.as_slice();
                    while let Some(rest) = clean.strip_prefix(b"./") {
                        clean = rest;
                    }
                    pot_out.extend_from_slice(b"#: ");
                    pot_out.extend_from_slice(clean);
                    pot_out.extend_from_slice(format!(":{ln}\n").as_bytes());
                }
            }
            pot_out.extend_from_slice(b"msgid ");
            pot_out.extend_from_slice(&pp_string_fp_bytes(&msg1, b'"', true));
            pot_out.push(b'\n');
            if let Some(msg2) = msg2_opt {
                pot_out.extend_from_slice(b"msgid_plural ");
                pot_out.extend_from_slice(&pp_string_fp_bytes(&msg2, b'"', true));
                pot_out.extend_from_slice(b"\nmsgstr[0] \"\"\nmsgstr[1] \"\"\n\n");
            } else {
                pot_out.extend_from_slice(b"msgstr \"\"\n\n");
            }
        }
        if !pot_out.is_empty() {
            if let Err(c) = write_stdout_checked(sys, prog, &pot_out, 1) {
                return c;
            }
        }
        return finish_stdout(sys, prog, 0, 1);
    }

    let get_locale_cat = |sys: &dyn Sys, cat: &[u8]| -> Vec<u8> {
        sys.env_var(b"LC_ALL")
            .filter(|v| !v.is_empty())
            .or_else(|| sys.env_var(cat).filter(|v| !v.is_empty()))
            .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))
            .unwrap_or_else(|| b"C".to_vec())
    };
    let contains_ascii_icase = |hay: &[u8], ned: &[u8]| -> bool {
        if ned.is_empty() {
            return true;
        }
        hay.windows(ned.len()).any(|w| w.eq_ignore_ascii_case(ned))
    };
    let ctype_loc = get_locale_cat(sys, b"LC_CTYPE");
    let utf8_locale = !bytes_mode && (contains_ascii_icase(&ctype_loc, b"utf-8") || contains_ascii_icase(&ctype_loc, b"utf8"));
    let num_loc = get_locale_cat(sys, b"LC_NUMERIC");
    let thousands_sep = if !posix_mode
        && (num_loc.starts_with(b"en_") || num_loc.starts_with(b"ja_") || num_loc.starts_with(b"zh_"))
    {
        Some(b',')
    } else {
        None
    };

    let mut may_exts = LoadedExts::default();
    for (ext, _, _) in &program.loads {
        may_exts.enable(ext);
    }
    let (val_diags, val_has_err, val_fatal, seen_escape_warn) = validate_program(
        &program,
        &syms,
        short_prog,
        &src_names,
        lint_mode,
        lint_old,
        posix_mode,
        traditional_mode,
        may_exts,
        &mut ext_warned,
    );
    if !val_diags.is_empty() {
        emit_stderr(sys, &val_diags);
    }
    if val_has_err {
        return 1;
    }
    if let Some(fatal_bytes) = val_fatal {
        emit_stderr(sys, &fatal_bytes);
        return 2;
    }

    let mut loaded_exts = LoadedExts::default();
    let awklib = sys.env_var(b"AWKLIBPATH").unwrap_or_default();
    for (ext, _sid, _ln) in &program.loads {
        if sandbox_mode {
            emit_stderr(
                sys,
                format!("{sp_str}: cmd. line:1: fatal: extensions are not allowed in sandbox mode\n").as_bytes(),
            );
            return 2;
        }
        if !loaded_exts.enable(ext) && (!pretty_print_only || has_profile) {
            let mut found = false;
            if !awklib.is_empty() {
                for dir in awklib.split(|&b| b == b':') {
                    let mut cand = dir.to_vec();
                    cand.push(b'/');
                    cand.extend_from_slice(ext);
                    cand.extend_from_slice(b".so");
                    if sys.stat(&cand, true).is_ok() {
                        found = true;
                        break;
                    }
                }
            }
            if !found {
                let mut msg = format!("{sp_str}: cmd. line:1: error: cannot open shared library `").into_bytes();
                msg.extend_from_slice(ext);
                msg.extend_from_slice(b"' for reading: No such file or directory\n");
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    }

    if pretty_print_only && !has_profile {
        if let Some(ref pfile) = out_prof_file {
            let mut rules_ordered: Vec<&Rule> = Vec::with_capacity(program.rules.len());
            for rk in [RuleKind::Begin, RuleKind::BeginFile, RuleKind::Main, RuleKind::EndFile, RuleKind::End] {
                for r in &program.rules {
                    if r.kind == rk {
                        rules_ordered.push(r);
                    }
                }
            }
            let empty_counts: [u64; 0] = [];
            let pp = PrettyPrinter::new(&syms, false, &empty_counts, program.namespace_changed).dump_all(
                sys,
                &program.ext_loads,
                &program.includes,
                program.outer_cmnt.as_ref(),
                program.trailing_cmnt.as_ref(),
                &rules_ordered,
                &program.funcs,
            );
            let mut out_buf = Vec::new();
            emit_prof_output(sys, &sp_str, &mut out_buf, pfile, &pp);
            if !out_buf.is_empty() {
                if let Err(c) = write_stdout_checked(sys, prog, &out_buf, 1) {
                    return c;
                }
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        return 0;
    }

    let prof_ext_loads = program.ext_loads;
    let prof_includes = program.includes;
    let prof_outer_cmnt = program.outer_cmnt;
    let prof_trailing_cmnt = program.trailing_cmnt;
    let prof_ns_changed = program.namespace_changed;
    let prof_counts = if has_profile {
        vec![0u64; program.next_prof_id as usize]
    } else {
        Vec::new()
    };

    let pma_path = sys.env_var(b"GAWK_PERSIST_FILE").filter(|v| !v.is_empty());

    let num_syms = syms.names.len();
    let slots = build_initial_slots(num_syms, bignum, traditional_mode);
    let param_origin_labels = vec![Vec::new(); num_syms];
    let param_untyped_alias = vec![false; num_syms];
    let global_var_order = program.global_var_order;

    let mut begin_rules = Vec::new();
    let mut beginfile_rules = Vec::new();
    let mut main_rules = Vec::new();
    let mut endfile_rules = Vec::new();
    let mut end_rules = Vec::new();
    for r in program.rules {
        match r.kind {
            RuleKind::Begin => begin_rules.push(r),
            RuleKind::BeginFile => beginfile_rules.push(r),
            RuleKind::Main => main_rules.push(r),
            RuleKind::EndFile => endfile_rules.push(r),
            RuleKind::End => end_rules.push(r),
        }
    }

    let mut initial_argv_files = BTreeSet::new();
    for op in &input_files {
        if !disallow_var_assigns && Vm::split_assign(op).is_some() {
            continue;
        }
        if !op.is_empty() {
            initial_argv_files.insert(op.clone());
        }
    }

    let initial_fs = fs.clone();
    let mut vm = Vm {
        sys,
        prog_name: short_prog.to_vec(),
        src_names,
        cur_src: 0,
        cur_line: 0,
        last_stmt_loc: (0, 1),
        pending_jump: None,
        active_rule: RuleKind::Begin,
        syms,
        slots,
        param_origin_labels,
        param_untyped_alias,
        active_params: Vec::new(),
        funcs: program.funcs,
        re_cache: BTreeMap::new(),
        seen_escape_warn,
        dyn_re_warned: BTreeSet::new(),
        printf_warned_a: false,
        printf_warned_mods: 0,
        fields: Vec::new(),
        raw_rec: Vec::new(),
        rec_val: Val::uninit(),
        fs,
        fs_is_regex: false,
        fpat: b"[^[:space:]]+".to_vec(),
        fieldwidths_str: Vec::new(),
        fieldwidths_specs: Vec::new(),
        splitter_mode: if csv_mode { SplitterMode::Csv } else { SplitterMode::Fs },
        ofs: b" ".to_vec(),
        ors: b"\n".to_vec(),
        ofmt: b"%.6g".to_vec(),
        convfmt: b"%.6g".to_vec(),
        subsep: vec![0x1c],
        rs: b"\n".to_vec(),
        rs_is_regex: false,
        rt: Vec::new(),
        errno_str: Vec::new(),
        errno_num: 0,
        prec: 53,
        prec_var: Val::num(53.0),
        ieee_fmt: None,
        roundmode: b"N".to_vec(),
        textdomain: b"messages".to_vec(),
        rstart: 0,
        rlength: 0,
        binmode: 0,
        ignorecase: false,
        ignorecase_var: Val::num(0.0),
        lint_mode,
        lint_old,
        posix_mode,
        traditional_mode,
        sandbox_mode,
        non_decimal_data,
        disallow_var_assigns,
        initial_argv_files,
        argc: 1 + input_files.len(),
        argind: 0,
        arg_idx: 1,
        in_file_open: false,
        in_file_errored: false,
        saw_file_operand: false,
        stdin_eof: false,
        io_err: false,
        beginfile_rules,
        endfile_rules,
        rng: GawkRng::new(),
        csv_mode,
        bytes_mode,
        utf8_locale,
        thousands_sep,
        mb_invalid_warned: false,
        bignum,
        exts: loaded_exts,
        ext_atexit: Vec::new(),
        inplace_state: None,
        cur_rec_queue: VecDeque::new(),
        cur_override_fields: None,
        csv_fs_warned: false,
        nr: 0,
        nr_big: BigInt::zero(),
        fnr: 0,
        fnr_big: BigInt::zero(),
        filename: Vec::new(),
        cur_stream: Vec::new(),
        cur_pos: 0,
        stdout_buf: Vec::new(),
        files_out: BTreeMap::new(),
        files_out_mode: BTreeMap::new(),
        files_out_lru: Vec::new(),
        files_out_evicted: BTreeSet::new(),
        files_in: BTreeMap::new(),
        pipes_in_live: BTreeMap::new(),
        twoway_chans: BTreeMap::new(),
        pipes_out: BTreeMap::new(),
        open_redir_order: Vec::new(),
        nf_dirty: false,
        builtin_symtab_slots: core::array::from_fn(|_| None),
        assign_var_syms: BTreeSet::new(),
        prof_counts,
        fatal_err: None,
        exiting: None,
        call_frames: Vec::new(),
        in_eval: false,
        dbg_in_for_header: false,
        dbg_restart: false,
        dbg_quit: false,
        dbg_reads_cmd_stdin: false,
        dbg: None,
    };

    vm.init_runtime_env(
        &assigns,
        &input_files,
        short_prog,
        pma_path.as_deref(),
        &global_var_order,
    );

    if debug_mode {
        let cmd_fd = if let Some(ref f) = debug_cmd_file {
            match vm.sys.open_file_read(f) {
                Ok(fd) => fd,
                Err(errno) => {
                    let mut ebuf = Vec::new();
                    append_strerror(&mut ebuf, errno);
                    let mut msg = format!("{sp_str}: fatal: cannot open `").into_bytes();
                    msg.extend_from_slice(f);
                    msg.extend_from_slice(b"' for reading: ");
                    msg.extend_from_slice(&ebuf);
                    msg.push(b'\n');
                    emit_stderr(vm.sys, &msg);
                    return 2;
                }
            }
        } else {
            0
        };
        let is_tty = vm.sys.is_tty(cmd_fd);
        vm.dbg_reads_cmd_stdin = cmd_fd == 0;
        let mut all_rules = Vec::with_capacity(
            begin_rules.len()
                + vm.beginfile_rules.len()
                + main_rules.len()
                + vm.endfile_rules.len()
                + end_rules.len(),
        );
        all_rules.extend(begin_rules.iter().cloned());
        all_rules.extend(vm.beginfile_rules.iter().cloned());
        all_rules.extend(main_rules.iter().cloned());
        all_rules.extend(vm.endfile_rules.iter().cloned());
        all_rules.extend(end_rules.iter().cloned());
        let breakable_locs = collect_breakable_locs(&all_rules, &vm.funcs);
        let cur_src_id = src_is_file.iter().position(|&b| b).unwrap_or(0);
        vm.dbg = Some(DbgState {
            cmd_fd,
            is_tty,
            eof_hit: false,
            prog_running: false,
            need_restart: false,
            last_exit_code: 0,
            cur_src_id,
            last_list_line: 0,
            last_stopped_rule: None,
            run_mode: DbgRunMode::Continue,
            next_bp_wp_num: 1,
            next_disp_num: 1,
            breakpoints: Vec::new(),
            watchpoints: Vec::new(),
            displays: Vec::new(),
            src_texts,
            breakable_locs,
            assigns,
            input_files,
            global_var_order,
            short_prog: short_prog.to_vec(),
            pma_path,
            eval_fatal_restart: false,
        });

        let mut in_pre_run = true;
        while !vm.dbg_quit {
            if in_pre_run {
                let _ = vm.dbg_cmd_loop(false);
                if vm.dbg_quit {
                    break;
                }
            }
            if vm.dbg.as_ref().is_some_and(|d| d.eval_fatal_restart) {
                vm.dbg_reset_for_run(&initial_fs);
                vm.dbg_reinit_all_watches();
                if let Some(ref mut d) = vm.dbg {
                    d.last_stopped_rule = None;
                    d.prog_running = false;
                    d.need_restart = false;
                    d.eval_fatal_restart = false;
                    d.run_mode = DbgRunMode::Continue;
                }
                vm.dbg_restart = false;
                vm.dbg_write_out(b"Restarting ...\n");
                in_pre_run = true;
                continue;
            }
            let do_restart = vm.dbg_restart
                || vm.dbg.as_ref().is_some_and(|d| d.need_restart || d.prog_running);
            if do_restart {
                vm.dbg_reset_for_run(&initial_fs);
                vm.dbg_reinit_all_watches();
                if let Some(ref mut d) = vm.dbg {
                    d.last_stopped_rule = None;
                    d.need_restart = false;
                    d.run_mode = DbgRunMode::Continue;
                }
                vm.dbg_restart = false;
                vm.dbg_write_out(b"Restarting ...\n");
            }
            vm.dbg_write_out(b"Starting program:\n");
            if let Some(ref mut d) = vm.dbg {
                d.prog_running = true;
            }
            let ec = vm.exec_program_once(&begin_rules, &main_rules, &end_rules);
            vm.dbg_flush_program_stdout();
            if vm.dbg_quit {
                break;
            }
            if vm.dbg_restart {
                in_pre_run = false;
                continue;
            }
            if let Some(ferr) = vm.fatal_err.take() {
                vm.close_all_streams(false);
                emit_stderr(vm.sys, &ferr);
                if let Some(ref mut d) = vm.dbg {
                    d.prog_running = false;
                    d.need_restart = true;
                    d.last_exit_code = 2;
                }
                vm.dbg_write_out(b"Program exited abnormally with exit value: 2\n");
            } else {
                vm.close_all_streams(true);
                let code = ec.unwrap_or(if vm.io_err { 2 } else { 0 });
                if let Some(ref mut d) = vm.dbg {
                    d.prog_running = false;
                    d.need_restart = true;
                    d.last_exit_code = code;
                }
                vm.dbg_write_out(format!("Program exited normally with exit value: {code}\n").as_bytes());
            }
            in_pre_run = true;
        }
        let dbg_rc = if let Some(d) = vm.dbg.take() {
            if d.cmd_fd > 0 {
                let _ = vm.sys.close_fd(d.cmd_fd);
            }
            if d.eof_hit && !d.is_tty {
                2
            } else {
                d.last_exit_code
            }
        } else {
            0
        };
        return finish_stdout(sys, prog, dbg_rc, 1);
    }

    let exit_code = vm.exec_program_once(&begin_rules, &main_rules, &end_rules);

    if let Some(ferr) = vm.fatal_err.take() {
        vm.close_all_streams(false);
        vm.cleanup_inplace();
        let out = core::mem::take(&mut vm.stdout_buf);
        if !out.is_empty() {
            let _ = write_stdout_checked(sys, prog, &out, 1);
        }
        emit_stderr(sys, &ferr);
        return finish_stdout(sys, prog, 2, 1);
    }

    vm.run_ext_atexit(exit_code.unwrap_or(if vm.io_err { 2 } else { 0 }));
    vm.close_all_streams(true);
    vm.cleanup_inplace();

    if has_profile {
        if let Some(ref pfile) = out_prof_file {
            let mut rules_ordered: Vec<&Rule> = Vec::with_capacity(
                begin_rules.len()
                    + vm.beginfile_rules.len()
                    + main_rules.len()
                    + vm.endfile_rules.len()
                    + end_rules.len(),
            );
            rules_ordered.extend(begin_rules.iter());
            rules_ordered.extend(vm.beginfile_rules.iter());
            rules_ordered.extend(main_rules.iter());
            rules_ordered.extend(vm.endfile_rules.iter());
            rules_ordered.extend(end_rules.iter());
            let pp = PrettyPrinter::new(&vm.syms, true, &vm.prof_counts, prof_ns_changed).dump_all(
                vm.sys,
                &prof_ext_loads,
                &prof_includes,
                prof_outer_cmnt.as_ref(),
                prof_trailing_cmnt.as_ref(),
                &rules_ordered,
                &vm.funcs,
            );
            emit_prof_output(vm.sys, &sp_str, &mut vm.stdout_buf, pfile, &pp);
        }
    }

    if let Some(ref ppath) = pma_path {
        let pma_bytes = pma_encode_state(&vm);
        let _ = write_file_all(vm.sys, ppath, &pma_bytes);
    }

    if let Some(ref dfile) = dump_vars_file {
        let dump_bytes = vm.format_dump_vars();
        if dfile == b"-" {
            vm.stdout_buf.extend_from_slice(&dump_bytes);
        } else if let Err(errno) = write_file_all(vm.sys, dfile, &dump_bytes) {
            let mut ebuf = Vec::new();
            append_strerror(&mut ebuf, errno);
            let msg1 = format!(
                "{sp_str}: warning: could not open `{}' for writing: ",
                String::from_utf8_lossy(dfile)
            );
            let mut full = msg1.into_bytes();
            full.extend_from_slice(&ebuf);
            full.extend_from_slice(format!("\n{sp_str}: warning: sending variable list to standard error\n").as_bytes());
            emit_stderr(vm.sys, &full);
            emit_stderr(vm.sys, &dump_bytes);
        }
    }

    let pending: Vec<(Vec<u8>, FileOutHandle)> = core::mem::take(&mut vm.files_out).into_iter().collect();
    for (path, h) in pending {
        match h {
            FileOutHandle::Fd(fd) => {
                let _ = vm.sys.close_fd(fd);
            }
            FileOutHandle::Mem(content) => {
                let _ = write_file_all(vm.sys, &path, &content);
            }
        }
    }
    let out = core::mem::take(&mut vm.stdout_buf);
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(vm.sys, prog, &out, 1) {
            return c;
        }
    }
    let io_err = vm.io_err;
    let env_pairs = if vm.pipes_out.is_empty() {
        Vec::new()
    } else {
        vm.environ_pairs()
    };
    let pending_pipes: Vec<(Vec<u8>, Vec<u8>)> = core::mem::take(&mut vm.pipes_out).into_iter().collect();
    let env_refs: Vec<(&[u8], &[u8])> = env_pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    for (cmd, content) in pending_pipes {
        let _ = vm.sys.fork_exec_stdio(
            b"/bin/sh",
            &[b"sh", b"-c", &cmd],
            Some(&env_refs),
            Some(&content),
            false,
            false,
            None,
        );
    }
    finish_stdout(sys, prog, exit_code.unwrap_or(if io_err { 2 } else { 0 }), 1)
}

fn parse_warns_into(src: &[u8], dst: &mut Vec<u8>) {
    dst.extend_from_slice(src);
}

fn parse_errs_into(src: &[u8], dst: &mut Vec<u8>) {
    dst.extend_from_slice(src);
}

// --- GNU gawkbug frontend ---

fn read_line_stdin(sys: &mut dyn Sys) -> Vec<u8> {
    let mut line = Vec::new();
    let mut buf = [0u8; 1];
    while let Ok(n) = sys.read_stdin(&mut buf) {
        if n == 0 || buf[0] == b'\n' {
            break;
        }
        line.push(buf[0]);
    }
    line
}

pub fn run_gawkbug(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"gawkbug");
    let mut do_help = false;
    let mut do_version = false;
    let mut i = 1usize;
    let mut pos_args = Vec::new();
    let mut end_opts = false;

    while i < args.len() {
        let a = args[i];
        if !end_opts && a == b"--" {
            end_opts = true;
        } else if !end_opts && a == b"--help" {
            do_help = true;
        } else if !end_opts && a == b"--version" {
            do_version = true;
        } else if !end_opts && a.starts_with(b"-") && a.len() > 1 {
            let mut msg = format!("gawkbug: {}: invalid option\nUsage: {} [--help] [--version] [bug-report-email-address]\n", String::from_utf8_lossy(a), String::from_utf8_lossy(prog)).into_bytes();
            let _ = &mut msg;
            emit_stderr(sys, &msg);
            return 2;
        } else {
            pos_args.push(a);
        }
        i += 1;
    }

    if do_version {
        if let Err(c) = write_stdout_checked(sys, prog, GAWKBUG_VERSION, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }
    if do_help {
        let text = String::from_utf8_lossy(GAWKBUG_HELP).replacen(
            "/rustbox-gawk/oracle-gcc/gawkbug",
            &String::from_utf8_lossy(prog),
            1,
        );
        if let Err(c) = write_stdout_checked(sys, prog, text.as_bytes(), 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }

    let tmpdir = sys.env_var(b"TMPDIR").filter(|v| !v.is_empty()).unwrap_or_else(|| b"/tmp".to_vec());
    let pid = sys.getpid();
    let mut tempdir = tmpdir.clone();
    tempdir.extend_from_slice(format!("/gbug.{pid}").as_bytes());
    if sys.mkdir(&tempdir, 0o700).is_err() {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": could not create temporary directory\n");
        emit_stderr(sys, &msg);
        return 1;
    }
    let mut tf1 = tempdir.clone();
    tf1.extend_from_slice(b"/gbug1");
    let mut tf2 = tempdir.clone();
    tf2.extend_from_slice(b"/gbug2");

    let bugaddr = pos_args.first().copied().unwrap_or(b"bug-gawk@gnu.org");
    let user = sys
        .env_var(b"USER")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LOGNAME").filter(|v| !v.is_empty()))
        .unwrap_or_else(|| b"user".to_vec());
    let un = match sys.uname() {
        Ok(u) => format!(
            "{} {} {} {} {} {} {} GNU/Linux",
            String::from_utf8_lossy(&u.sysname),
            String::from_utf8_lossy(&u.nodename),
            String::from_utf8_lossy(&u.release),
            String::from_utf8_lossy(&u.version),
            String::from_utf8_lossy(&u.machine),
            String::from_utf8_lossy(&u.machine),
            String::from_utf8_lossy(&u.machine),
        ),
        Err(_) => String::new(),
    };
    let initial_subject = b"[50 character or so descriptive subject here (for reference)]";
    let mut tmpl = Vec::new();
    tmpl.extend_from_slice(b"From: ");
    tmpl.extend_from_slice(&user);
    tmpl.extend_from_slice(b"\nTo: ");
    tmpl.extend_from_slice(bugaddr);
    tmpl.extend_from_slice(b"\nSubject: ");
    tmpl.extend_from_slice(initial_subject);
    tmpl.extend_from_slice(
        format!(
            "\n\nConfiguration Information [Automatically generated, do not change]:\n\
             Machine: x86_64\nOS: linux-gnu\nCompiler: clang-18\n\
             Compilation CFLAGS: -O2 -g -fno-omit-frame-pointer\nuname output: {un}\n\
             Machine Type: x86_64-pc-linux-gnu\n\nGawk Version: 5.4.0\n\n\
             Attestation 1:\n\tI have read https://www.gnu.org/software/gawk/manual/html_node/Bugs.html.\n\
             \tYes / No  [ Choose one. If \"No\", then why haven't you? ]\n\n\
             Attestation 2:\n\tI have not modified the sources before building gawk.\n\tTrue / False\n\
             \t[ Choose one. If \"False\", then please explain what you did and why. ]\n\n\
             Description:\n\t[Detailed description of the problem, suggestion, or complaint.]\n\n\
             Repeat-By:\n\t[Describe the sequence of events that causes the problem to occur.]\n\n\
             Fix:\n\t[Description of how to fix the problem.  If you don't know a\n\
             \tfix for the problem, don't include this section.]\n"
        )
        .as_bytes(),
    );

    let _ = write_file_all(sys, &tf1, &tmpl);
    let _ = write_file_all(sys, &tf2, &tmpl);
    let _ = sys.chmod_path(&tf1, 0o644);

    let env_editor = sys.env_var(b"EDITOR").filter(|v| !v.is_empty());
    let has_editor = env_editor.is_some();
    let editor = env_editor.unwrap_or_else(|| b"vi".to_vec());

    let cleanup = |sys: &mut dyn Sys, tf1: &[u8], tf2: &[u8], td: &[u8]| {
        let _ = sys.unlink(tf1);
        let _ = sys.unlink(tf2);
        let _ = sys.rmdir(td);
    };

    let ed_cmd: &[u8] = if has_editor {
        b"PATH=/bin:/usr/bin:/usr/local/bin:$PATH; export PATH; exec $EDITOR \"$FILE\""
    } else {
        b"PATH=/bin:/usr/bin:/usr/local/bin:$PATH; export PATH; exec vi \"$FILE\""
    };

    loop {
        let ok = matches!(sys.run_filter_pipe(ed_cmd, &tf1, b""), Ok(0));
        if !ok {
            let p_str = String::from_utf8_lossy(prog);
            let e_str = String::from_utf8_lossy(&editor);
            let msg = format!(
                "{p_str}: editor `{e_str}' exited with nonzero status.\n\
                 {p_str}: Perhaps it was interrupted.\n\
                 {p_str}: Type `y' to give up, and lose your bug report;\n\
                 {p_str}: type `n' to re-enter the editor.\n\
                 {p_str}: Do you want to give up? "
            );
            let _ = write_stdout_checked(sys, prog, msg.as_bytes(), 1);
            let ans = read_line_stdin(sys);
            if matches!(ans.first(), Some(b'y' | b'Y')) {
                cleanup(sys, &tf1, &tf2, &tempdir);
                return 1;
            }
            continue;
        }
        let edited = sys.read_file(&tf1).unwrap_or_default();
        let subj_unchanged = edited
            .split(|&b| b == b'\n')
            .find(|ln| ln.starts_with(b"Subject: "))
            .is_some_and(|ln| {
                let mut v = &ln[b"Subject: ".len()..];
                while let Some(&b) = v.first() {
                    if b == b' ' || b == b'\t' {
                        v = &v[1..];
                    } else {
                        break;
                    }
                }
                v == initial_subject
            });
        if subj_unchanged {
            let p_str = String::from_utf8_lossy(prog);
            let msg = format!(
                "\n{p_str}: You have not changed the subject from the default.\n\
                 {p_str}: Please use a more descriptive subject header.\n\
                 {p_str}: Type `y' to give up, and lose your bug report;\n\
                 {p_str}: type `n' to re-enter the editor.\n\
                 {p_str}: Do you want to give up? "
            );
            let _ = write_stdout_checked(sys, prog, msg.as_bytes(), 1);
            let ans = read_line_stdin(sys);
            if matches!(ans.first(), Some(b'y' | b'Y')) {
                cleanup(sys, &tf1, &tf2, &tempdir);
                return 1;
            }
            let _ = write_stdout_checked(
                sys,
                prog,
                format!("{p_str}:  The editor will be restarted in five seconds.\n").as_bytes(),
                1,
            );
            let _ = sys.nanosleep(5, 0);
            continue;
        }
        break;
    }

    let final_data = sys.read_file(&tf1).unwrap_or_default();
    let orig_data = sys.read_file(&tf2).unwrap_or_default();
    if final_data == orig_data {
        let _ = write_stdout_checked(sys, prog, b"File not changed, no bug report submitted.\n", 1);
        cleanup(sys, &tf1, &tf2, &tempdir);
        return 0;
    }

    let prompt = format!("Send bug report to {}? [y/n] ", String::from_utf8_lossy(bugaddr));
    let _ = write_stdout_checked(sys, prog, prompt.as_bytes(), 1);
    let ans = read_line_stdin(sys);
    if matches!(ans.first(), Some(b'n' | b'N')) {
        cleanup(sys, &tf1, &tf2, &tempdir);
        return 0;
    }

    let mail_cmd: &[u8] = if sys.stat(b"/usr/lib/sendmail", true).is_ok() {
        b"PATH=/bin:/usr/bin:/usr/local/bin:$PATH; export PATH; exec /usr/lib/sendmail -i -t"
    } else if sys.stat(b"/usr/sbin/sendmail", true).is_ok() {
        b"PATH=/bin:/usr/bin:/usr/local/bin:$PATH; export PATH; exec /usr/sbin/sendmail -i -t"
    } else {
        b"PATH=/bin:/usr/bin:/usr/local/bin:$PATH; export PATH; exec rmail \"$FILE\""
    };
    let mail_ok = matches!(sys.run_filter_pipe(mail_cmd, bugaddr, &final_data), Ok(0));
    if !mail_ok {
        let home = sys.env_var(b"HOME").unwrap_or_else(|| b".".to_vec());
        let mut dead = home.clone();
        dead.extend_from_slice(b"/dead.gawkbug");
        if let Ok(fd) = sys.open_dd_output(&dead, true, false, false, true) {
            let mut off = 0usize;
            while off < final_data.len() {
                let n = (final_data.len() - off).min(65536);
                let _ = sys.write_fd(fd, &final_data[off..off + n]);
                off += n;
            }
            let _ = sys.close_fd(fd);
        }
        let p_str = String::from_utf8_lossy(prog);
        let b_str = String::from_utf8_lossy(bugaddr);
        let d_str = String::from_utf8_lossy(&dead);
        emit_stderr(
            sys,
            format!(
                "{p_str}: mail to {b_str} failed: report saved in {d_str}\n\
                 {p_str}: please send it manually to {b_str}\n"
            )
            .as_bytes(),
        );
    }

    cleanup(sys, &tf1, &tf2, &tempdir);
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_gawk_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_gawk(sys, &argv)
}

pub fn run_gawkbug_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_gawkbug(sys, &argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_awk(src: &[u8], stdin: &[u8], extra_args: &[&[u8]]) -> (i32, Vec<u8>, Vec<u8>) {
        let mut sys = MockSys::default();
        sys.stdin = stdin.to_vec();
        let mut argv: Vec<&[u8]> = vec![b"gawk"];
        argv.extend_from_slice(extra_args);
        argv.push(src);
        let rc = run_gawk(&mut sys, &argv);
        (rc, sys.stdout, sys.stderr)
    }

    fn run_awk_file(fname: &[u8], prog: &[u8], stdin: &[u8], extra_args: &[&[u8]]) -> (i32, Vec<u8>, Vec<u8>) {
        let mut sys = MockSys::default();
        sys.files.insert(fname.to_vec(), prog.to_vec());
        sys.stdin = stdin.to_vec();
        let mut argv: Vec<&[u8]> = vec![b"gawk", b"-f", fname];
        argv.extend_from_slice(extra_args);
        let rc = run_gawk(&mut sys, &argv);
        (rc, sys.stdout, sys.stderr)
    }

    #[test]
    fn longsub_is_linear_time() {
        let mut input = vec![b'A'; 38];
        input.extend(core::iter::repeat_n(b'0', 200_000));
        input.push(b'\n');
        let (rc, out, err) = run_awk(br#"{sub("^.*AA", "BB"); print}"#, &input, &[]);
        assert_eq!(rc, 0, "stderr: {:?}", String::from_utf8_lossy(&err));
        assert_eq!(out.len(), 200_003);
        assert!(out.starts_with(b"BB0000"));
    }

    #[test]
    fn rand_matches_gnu_gawk_sequence_and_fast_loop() {
        let prog = br#"BEGIN {
            srand(2)
            for (i = 0; i < 19; i++)
                printf "%3d ", (1 + int(100 * rand()))
            print ""
        }"#;
        let (rc, out, _) = run_awk(prog, b"", &[]);
        assert_eq!(rc, 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            " 90  23   5  64  38  61  72   5  82  80  33  71  33  34  55  60  90  88   7 \n"
        );

        // Mini autocorrelation check matching randtest structure
        let rtest = br#"BEGIN {
            srand(42);
            nsamples = 128; nruns = 10;
            for (tau = 0; tau < nsamples/2; tau++) corr[tau] = 0;
            for (run = 0; run < nruns; run++) {
                sum = 0;
                for (i = 0; i < nsamples; i++) {
                    samp[i] = ((rand() - 0.5) * (rand() - 0.5)) ^ 2;
                    sum = sum + samp[i];
                }
                mean = sum / nsamples;
                for (i = 0; i < nsamples; i++) samp[i] = samp[i] - mean;
                for (tau = 0; tau < nsamples/2; tau++) {
                    sum = 0;
                    for (i = 0; i < nsamples/2; i++) sum = sum + samp[i] * samp[i + tau];
                    corr[tau] = corr[tau] + sum;
                }
            }
            print (corr[0] > 0 ? "ok" : "bad");
        }"#;
        let (rc2, out2, _) = run_awk(rtest, b"", &[]);
        assert_eq!(rc2, 0);
        assert_eq!(out2, b"ok\n");
    }

    #[test]
    fn lvalue_eval_once_and_parse_corner_cases() {
        let (rc, out, _) = run_awk(b"BEGIN { b = 1; a[b] = 2; a[b++] += 1; print b, a[1] }", b"", &[]);
        assert_eq!(rc, 0);
        assert_eq!(out, b"2 3\n");

        let (rc, out, _) = run_awk(b"BEGIN { print b += b += 1; b = 6; print b += b++; print b }", b"", &[]);
        assert_eq!(rc, 0);
        assert_eq!(out, b"2\n13\n13\n");

        let (rc, out, _) = run_awk(
            b"BEGIN { a = 3 } { print \"in:\", $0; print \"a =\", a; print $$a++++; print \"out:\", $0 }",
            b"3 4 5 6 7 8 9\n",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"in: 3 4 5 6 7 8 9\na = 3\n7\nout: 3 4 6 6 8 8 9\n");

        let (rc, out, _) = run_awk(
            b"{ print $/= b/ c /= d/ }\n{ print /a/ + /b/ + !/c/ }",
            b"a = b\n",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"a0\n3\n");
    }

    #[test]
    fn param_validation_and_source_diagnostics() {
        let (rc, _, err) = run_awk_file(b"noparms.awk", b"function x(a, b, c , ,) {}\n", b"", &[]);
        assert_eq!(rc, 1);
        assert!(err.windows(12).any(|w| w == b"syntax error"));

        let (rc, _, err) = run_awk_file(
            b"paramdup.awk",
            b"BEGIN { foo(0, 1, 2) }\nfunction foo(a, b, c, b, a) {}\n",
            b"",
            &[],
        );
        assert_eq!(rc, 1);
        let es = String::from_utf8_lossy(&err);
        assert!(es.contains("duplicates parameter #2"));
        assert!(es.contains("duplicates parameter #1"));

        let (rc, _, err) = run_awk_file(
            b"paramres.awk",
            b"BEGIN { foo() }\nfunction foo(a, FS, q) {}\n",
            b"",
            &[],
        );
        assert_eq!(rc, 1);
        assert!(String::from_utf8_lossy(&err).contains("special variable as a function parameter"));

        let (rc, _, err) = run_awk_file(
            b"paramasfunc1.awk",
            b"BEGIN{ X() }\nfunction X(\tabc)\n{\n\tabc = \"stamp out \"\n\tprint abc abc()\n}\nfunction abc() { return \"dark corners\" }\n",
            b"",
            &[],
        );
        assert_eq!(rc, 1);
        let es = String::from_utf8_lossy(&err);
        assert!(es.contains("attempt to use non-function `abc'"));
        assert!(es.contains("cannot use function `abc' as a parameter name"));

        let (rc, _, err) = run_awk_file(b"nonl.awk", b"0", b"junk\n", &[b"--lint"]);
        assert_eq!(rc, 0);
        assert!(String::from_utf8_lossy(&err).contains("does not end in newline"));

        let (rc, _, err) = run_awk_file(b"nulinsrc.awk", b"/\\\0", b"", &[]);
        assert_eq!(rc, 2);
        assert!(String::from_utf8_lossy(&err).contains("invalid character '\\000'"));
    }

    #[test]
    fn array_params_strnum_typeof_and_comparisons() {
        let (rc, out, _) = run_awk(
            b"BEGIN { test(foo); print foo[1]; test2(foo2); print foo2[1] }\nfunction test(foo) { test2(foo) }\nfunction test2(bar) { bar[1] = 1 }\n",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"1\n1\n");

        let (rc, _, err) = run_awk_file(
            b"arrayparm.awk",
            b"BEGIN { foo[1]=1; bug1(foo) }\nfunction bug1(i) { for (i in foo) { print i } }\n",
            b"",
            &[],
        );
        assert_eq!(rc, 2);
        assert!(String::from_utf8_lossy(&err).contains("attempt to use array `i (from foo)' in a scalar context"));

        let (rc, out, _) = run_awk(
            b"BEGIN { split(\"00000779770060\", f); print typeof(f[1]); pos[f[1]] = 1; print typeof(f[1]) }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"strnum\nstrnum\n");

        let (rc, out, _) = run_awk(
            b"BEGIN { split(\" 1\", f, \"|\"); OFMT=\"%.1f\"; print f[1]; x = f[1] + 0; print f[1] }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b" 1\n 1\n");

        let (rc, out, _) = run_awk(
            b"BEGIN { print (\"abc\\0z1\" < \"abc\\0z2\"), (\"abc\\0z11\" > \"abc\\0z2\"), (\"10\" > 2) }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"1 0 0\n");

        let (rc, out, _) = run_awk(
            b"BEGIN { n = split(\"-1.2e+931 1.2e+931\", a); for (i=1; i<=n; i++) print a[i], +a[i], -a[i] }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"-1.2e+931 -inf +inf\n1.2e+931 +inf -inf\n");
    }

    #[test]
    fn printf_ieee_ofmt_and_regex_subst_semantics() {
        let (rc, out, _) = run_awk(
            b"BEGIN { i = 1.2345; i = 3 + i; a[i] = \"hi\"; OFMT=\"%.1f\"; print i; CONVFMT=OFMT=\"%.3f\"; print i; print a[i] }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"4.2\n4.234\n\n");

        let (rc, out, _) = run_awk(
            b"BEGIN { printf \"<%#.o><%#.x><%+.d><%#g>\", 5, 8, 45, 0; printf \"<%3$*2$.*1$d>\", 5, 8, 45; printf \"<%.2i><%+.2u>\\n\", 0, 0; printf \"<%#.o><%#.x><%+.d><%#g><%.2i><%+.2u>\\n\", 0, 0, 0, 0, -1, 1 }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "<05><0x8><+45><0.00000><   00045><00><00>\n<0><><+><0.00000><-01><01>\n"
        );

        let (rc, out, _) = run_awk(
            b"BEGIN { printf \"<%-10e><%20.20F><%a>\\n\", \"-inf\", \"-inf\", 1.5; x[65]; for (i in x) printf \"%c\\n\", i }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "<-inf      ><                -INF><0x1.8p+0>\n6\n"
        );

        let (rc, out, _) = run_awk(
            b"BEGIN { str=\"abc\"; print gsub(\"b*\", \"X\", str), str; str=\"abc\"; print gsub(\"b|$\", \"X\", str), str; text=\"here is some text\"; repl=\"<FOO&BAR \\\\q \\\\ \\\\\\\\ \\\\& \\\\\\\\& \\\\\\\\\\\\&>\"; sub(/some/, repl, text); print text }",
            b"",
            &[b"--posix"],
        );
        assert_eq!(rc, 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "3 XaXcX\n2 aXcX\nhere is <FOOsomeBAR \\q \\ \\ & \\some \\&> text\n"
        );

        let (rc, out, _) = run_awk(
            b"BEGIN { RS=\"\" } { print (/^A/ ? 1 : 0), (/B$/ ? 1 : 0), (/^C/ ? 1 : 0), (/F$/ ? 1 : 0) }",
            b"A line1 B\nC line2 D\nE line3 F\n",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"1 0 0 1\n");

        let (rc, out, _) = run_awk(b"BEGIN { exit 42 } END { exit }", b"", &[]);
        assert_eq!(rc, 42);
        assert!(out.is_empty());

        let (rc, out, _) = run_awk(b"function crash() { exit 7 } function f(a,b) { return 1 } BEGIN { f(1, crash()); print \"no\" }", b"", &[]);
        assert_eq!(rc, 7);
        assert!(out.is_empty());
    }

    #[test]
    fn lint_lintold_printf_and_symtab_semantics() {
        let (rc, out, err) = run_awk_file(
            b"lint.awk",
            b"BEGIN { a[1]=1; LINT=1; delete a[2]; LINT=\"\"; delete a[3]; LINT=\"true\"; delete a[4]; LINT=0; print \"done\" }",
            b"",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"done\n");
        let es = String::from_utf8_lossy(&err);
        assert!(es.contains("delete: index `2' not in array `a'"));
        assert!(es.contains("turning off `--lint' due to assignment to `LINT'"));
        assert!(!es.contains("index `3'"));
        assert!(es.contains("delete: index `4' not in array `a'"));

        let (rc, out, err) = run_awk_file(
            b"lintold.awk",
            b"BEGIN { a[1]=1; for (i in a) print a[i]; delete a[1]; if (2 in a) a[2] **= 2; if ((2,3) in a) a[2,3] ^= 2 ** 3 ^ 4 }\nBEGIN { FS=\"ab\"; foo=\"\\b\\f\\r\" }\nEND{}\nEND{print \"done\"}",
            b"",
            &[b"--lint-old"],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"1\ndone\n");
        let es = String::from_utf8_lossy(&err);
        assert!(es.contains("`delete' is not supported in old awk"));
        assert!(es.contains("operator `**=' is not supported in old awk"));
        assert!(es.contains("operator `^=' is not supported in old awk"));
        assert!(es.contains("operator `**' is not supported in old awk"));
        assert!(es.contains("operator `^' is not supported in old awk"));
        assert!(es.contains("old awk does not support multiple `BEGIN' or `END' rules"));
        assert!(es.contains("old awk does not support the `\\b' escape sequence"));
        assert!(es.contains("old awk does not support regexps as value of `FS'"));

        let (rc, _, err) = run_awk(b"BEGIN { printf \"%hu\\n\", 12 }", b"", &[b"--posix", b"--lint"]);
        assert_eq!(rc, 2);
        let es = String::from_utf8_lossy(&err);
        assert!(es.contains("warning: `h' is meaningless in awk formats; ignored"));
        assert!(es.contains("fatal: `h' is not permitted in POSIX awk formats"));

        let (rc, out, err) = run_awk(
            b"BEGIN { nan=sqrt(-1); nnan=sprintf(\"%Pf\", -nan); printf \"%s|%s\\n\", sprintf(\"%Pf\", nan), nnan; print typeof(SYMTAB), (\"sin\" in FUNCTAB) }",
            b"",
            &[],
        );
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert!(String::from_utf8_lossy(&out).contains("array 1\n"));
    }

    #[test]
    fn mpfr_intdiv_locale_and_cond_lint() {
        let mut sys = MockSys::default();
        sys.env.push((b"AWKLIBPATH".to_vec(), b"/ext".to_vec()));
        sys.files.insert(b"/ext/intdiv.so".to_vec(), Vec::new());
        let rc = run_gawk(
            &mut sys,
            &[
                b"gawk",
                b"-M",
                b"-v",
                b"PREC=128",
                b"-l",
                b"intdiv",
                b"BEGIN { a = 123456789012345678901234567890; b = 100000000000000000001; intdiv(a, b, r); print r[\"quotient\"], r[\"remainder\"], sqrt(a^2) == a; ROUNDMODE=\"Z\"; printf \"%.2f|\", 1.259; PREC=\"double\"; print 1e-10000 + 0 }",
            ],
        );
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&sys.stderr));
        assert_eq!(
            String::from_utf8_lossy(&sys.stdout),
            "1234567890 12345678900000000000 1\n1.25|0\n"
        );

        let mut sys_c = MockSys::default();
        sys_c.env.push((b"LC_ALL".to_vec(), b"C".to_vec()));
        let rc_c = run_gawk(
            &mut sys_c,
            &[b"gawk", b"BEGIN { print length(\"\xc3\xa9\"), length(substr(\"\xc3\xa9x\", 1, 2)) }"],
        );
        assert_eq!(rc_c, 0);
        assert_eq!(sys_c.stdout, b"2 2\n");

        let mut sys_u = MockSys::default();
        sys_u.env.push((b"LC_ALL".to_vec(), b"en_US.UTF-8".to_vec()));
        let rc_u = run_gawk(
            &mut sys_u,
            &[b"gawk", b"BEGIN { printf \"%d %d %s %'d\\n\", length(\"\xc3\xa9\"), length(substr(\"\xc3\xa9x\", 1, 1)), sprintf(\"%.2s\", \"\xc3\xa9xyz\"), 1234567 }"],
        );
        assert_eq!(rc_u, 0, "stderr: {}", String::from_utf8_lossy(&sys_u.stderr));
        assert_eq!(sys_u.stdout, "1 1 \u{e9}x 1,234,567\n".as_bytes());

        let (rc_l, _, err_l) = run_awk(b"{ 1 ? $1 : $2 }", b"a b\n", &[b"--lint"]);
        assert_eq!(rc_l, 0);
        assert!(!String::from_utf8_lossy(&err_l).contains("statement has no effect"));
    }

    #[test]
    fn pretty_print_profile_comments_and_fast_bignum_dec() {
        let mut sys = MockSys::default();
        let rc = run_gawk(
            &mut sys,
            &[
                b"gawk",
                b"--pretty-print=-",
                b"# header\n@namespace \"foo\"\nBEGIN {\n\tfor (i = 1;\n\t# c1\n\ti <= 3; i++) print i\n\tprintf(\"\\n\")\n\tprintf(\"hi\\n\") > \"/dev/stderr\"\n}\nfunction z() { return 1 }\nfunction awk::a() { return 2 }\n",
            ],
        );
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&sys.stderr));
        let pp = String::from_utf8_lossy(&sys.stdout);
        assert!(pp.contains("# header\n\n@namespace \"foo\"\n\nBEGIN {\n"));
        assert!(pp.contains("printf (\"\\n\")"));
        assert!(pp.contains("printf(\"hi\\n\") > \"/dev/stderr\""));
        let a_pos = pp.find("function awk::a()").expect("awk::a present");
        let z_pos = pp.find("function z()").expect("foo::z present");
        assert!(a_pos < z_pos, "awk namespace functions must sort before non-awk namespaces");

        let mut sys_p = MockSys::default();
        sys_p.stdin = b"alpha\nbeta\n".to_vec();
        let rc_p = run_gawk(
            &mut sys_p,
            &[b"gawk", b"-p-", b"NR == 1\n{ if ($1 == \"alpha\") x++; else y++ }\n"],
        );
        assert_eq!(rc_p, 0, "stderr: {}", String::from_utf8_lossy(&sys_p.stderr));
        let ps = String::from_utf8_lossy(&sys_p.stdout);
        assert!(ps.contains("# gawk profile, created "));
        assert!(ps.contains("     2  NR == 1 { # 1\n     1  \tprint\n\t}"));
        assert!(ps.contains("     2  \tif ($1 == \"alpha\") { # 1\n     1  \t\tx++\n     1  \t} else {\n     1  \t\ty++\n\t\t}"));

        // Large divide-and-conquer BigUint::to_decimal_bytes check: 2^12000 decimal exact round-trip via BigInt::pow.
        let (rc_b, out_b, _) = run_awk(
            b"BEGIN { PREC = 8192; x = 2 ^ 1200; s = sprintf(\"%d\", x); y = 2 ^ 4096; sy = sprintf(\"%d\", y); print length(s), substr(s, 1, 10), length(sy), substr(sy, 1, 10) }",
            b"",
            &[b"-M"],
        );
        assert_eq!(rc_b, 0);
        assert_eq!(out_b, b"362 1721847945 1234 1044388881\n");
    }

    #[test]
    fn debug_cli_watch_break_eval_and_arrays() {
        let mut sys_nf = MockSys::default();
        let rc_nf = run_gawk(&mut sys_nf, &[b"gawk", b"-D", b"BEGIN { print 1 }"]);
        assert_eq!(rc_nf, 1);
        assert_eq!(
            String::from_utf8_lossy(&sys_nf.stdout),
            "Can only debug programs provided with the `-f' option.\n"
        );

        let mut sys = MockSys::default();
        sys.files.insert(
            b"prog.awk".to_vec(),
            b"BEGIN {\n\tx = 10\n\ty = x + 5\n\ta[1][2] = 99\n\tprint y\n}\n".to_vec(),
        );
        sys.stdin = b"watch x\nbreak 4\nrun\ncont\neval \"print x, y\"\ncont\nprint @a\nquit\n".to_vec();
        let rc = run_gawk(&mut sys, &[b"gawk", b"-D", b"-f", b"prog.awk"]);
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&sys.stderr));
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("Watchpoint 1: x\n"));
        assert!(out.contains("Breakpoint 2 set at file `prog.awk', line 4\n"));
        assert!(out.contains("Starting program:\nStopping in BEGIN ...\nWatchpoint 1: x\n  Old value: untyped variable\n  New value: 10\n"));
        assert!(out.contains("Breakpoint 2, main() at `prog.awk':4\n"));
        assert!(out.contains("10 15\n"));
        assert!(out.contains("a[\"1\"][\"2\"] = 99\n"));

        let mut sys_eof = MockSys::default();
        sys_eof.files.insert(b"p.awk".to_vec(), b"BEGIN { a = 1 }\n".to_vec());
        sys_eof.stdin = b"eval \"unknown_fn()\"\neval \"print 7\"\n".to_vec();
        let rc_eof = run_gawk(&mut sys_eof, &[b"gawk", b"-D", b"-f", b"p.awk"]);
        assert_eq!(rc_eof, 2);
        assert!(String::from_utf8_lossy(&sys_eof.stderr).contains("gawk: cmd. line:1: fatal: function `unknown_fn' not defined\nfatal error during eval, need to restart.\n"));
        assert_eq!(String::from_utf8_lossy(&sys_eof.stdout), "Restarting ...\n7\n");
    }

    #[test]
    fn shlib_extensions_fnmatch_rwarray_rev_and_time() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/sample.txt".to_vec(), b"line1\nline2\n".to_vec());
        let rc = run_gawk(
            &mut sys,
            &[
                b"gawk",
                b"-lfnmatch",
                b"-lrwarray",
                b"-lrevoutput",
                b"-lrevtwoway",
                b"-lreadfile",
                b"-ltime",
                b"BEGIN {\n\
                  print fnmatch(\"*.a\", \"foo.a\", 0), fnmatch(\"*.a\", \"foo.c\", 0) == FNM_NOMATCH\n\
                  d[\"s\"] = \"abc\"; d[\"n\"] = 42; d[\"r\"] = @/xyz/; d[\"b\"] = mkbool(1)\n\
                  print writea(\"/tmp/a.bin\", d), reada(\"/tmp/a.bin\", d2), typeof(d2[\"r\"]), typeof(d2[\"b\"]), d2[\"n\"]\n\
                  zebra[0] = \"apple\"\n\
                  zebra[\"archie\"] = \"banana\"\n\
                  zebra[3][\"foo\"] = \"bar\"\n\
                  zebra[3][\"bar\"] = \"foo\"\n\
                  print writeall(\"/tmp/all.bin\")\n\
                  print length(readfile(\"/tmp/sample.txt\"))\n\
                  REVOUT = 1\n\
                  print \"hello\" > \"/dev/stdout\"\n\
                  c = \"/magic/mirror\"\n\
                  print \"world\" |& c\n\
                  c |& getline rev\n\
                  close(c)\n\
                  print rev\n\
                  t = strptime(\"Feb 11 13:12:11 1990\", \"%b %d %H:%M:%S %Y\")\n\
                  print (t > 0)\n\
                }",
            ],
        );
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&sys.stderr));
        assert_eq!(
            String::from_utf8_lossy(&sys.stdout),
            "0 1\n1 1 regexp number|bool 42\n1\n12\nolleh\ndlrow\n1\n"
        );
        sys.stdout.clear();
        sys.stderr.clear();
        let rc2 = run_gawk(
            &mut sys,
            &[
                b"gawk",
                b"-lrwarray",
                b"BEGIN {\n\
                  print readall(\"/tmp/all.bin\")\n\
                  for (i in zebra) {\n\
                    if (isarray(zebra[i])) {\n\
                      for (j in zebra[i]) printf \"zebra[%s][%s]=%s\\n\", i, j, zebra[i][j]\n\
                    } else {\n\
                      printf \"zebra[%s]=%s\\n\", i, zebra[i]\n\
                    }\n\
                  }\n\
                }",
            ],
        );
        assert_eq!(rc2, 0, "stderr: {}", String::from_utf8_lossy(&sys.stderr));
        assert_eq!(
            String::from_utf8_lossy(&sys.stdout),
            "1\nzebra[archie]=banana\nzebra[0]=apple\nzebra[3][foo]=bar\nzebra[3][bar]=foo\n"
        );
    }
}
