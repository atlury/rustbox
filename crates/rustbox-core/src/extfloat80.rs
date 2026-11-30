// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Widen IEEE bfloat16 bits into IEEE binary32 top 16 bits (`Proof: RustboxCore.ExtFloat.bf16ToF32Bits`).
#[inline]
pub const fn bf16_to_f32_bits(bits: u16) -> u32 {
    (bits as u32) << 16
}

/// Convert IEEE bfloat16 raw bits to `f32`.
#[inline]
pub fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits(bf16_to_f32_bits(bits))
}

/// Convert IEEE binary16 (half-precision float) raw bits to `f32`.
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 0x1f);
    let frac = u32::from(bits & 0x03ff);
    let f32_bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            let mut m = frac;
            let mut e = 127i32 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            let mant = (m & 0x03ff) << 13;
            sign | ((e as u32) << 23) | mant
        }
    } else if exp == 31 {
        if frac == 0 {
            sign | 0x7f80_0000
        } else {
            sign | 0x7fc0_0000 | (frac << 13)
        }
    } else {
        sign | ((exp + (127 - 15)) << 23) | (frac << 13)
    };
    f32::from_bits(f32_bits)
}

/// Exact column pad calculation matching GNU `od` (`Proof: RustboxCore.ExtFloat.odPadAt`).
#[inline]
pub const fn od_pad_at(fields: usize, i: usize, pad: usize) -> usize {
    if fields == 0 { 0 } else { (i * pad) / fields }
}

/// Arbitrary-precision unsigned integer in base `2^32` (little-endian limbs).
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn from_u64(v: u64) -> Self {
        let mut out = Self {
            limbs: vec![v as u32, (v >> 32) as u32],
        };
        out.trim();
        out
    }

    fn trim(&mut self) {
        while matches!(self.limbs.last(), Some(&0)) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn bit_at(&self, idx: usize) -> bool {
        let w = idx / 32;
        if w >= self.limbs.len() {
            false
        } else {
            ((self.limbs[w] >> (idx % 32)) & 1) != 0
        }
    }

    fn set_bit(&mut self, idx: usize) {
        let w = idx / 32;
        if w >= self.limbs.len() {
            self.limbs.resize(w + 1, 0);
        }
        self.limbs[w] |= 1u32 << (idx % 32);
    }

    fn cmp_val(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            if a != b {
                return a.cmp(&b);
            }
        }
        Ordering::Equal
    }

    fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut res = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = u64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u64::from(*other.limbs.get(i).unwrap_or(&0));
            let sum = a + b + carry;
            res.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            res.push(carry as u32);
        }
        let mut out = Self { limbs: res };
        out.trim();
        out
    }

    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(self.limbs[i]);
            let b = i64::from(*other.limbs.get(i).unwrap_or(&0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = diff as u32;
        }
        self.trim();
    }

    fn mul_u32(&self, m: u32) -> Self {
        if m == 0 || self.is_zero() {
            return Self::zero();
        }
        let mut res = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u64;
        for &a in &self.limbs {
            let prod = u64::from(a) * u64::from(m) + carry;
            res.push(prod as u32);
            carry = prod >> 32;
        }
        if carry != 0 {
            res.push(carry as u32);
        }
        let mut out = Self { limbs: res };
        out.trim();
        out
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut res = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let cur = u64::from(res[i + j]) + u64::from(a) * u64::from(b) + carry;
                res[i + j] = cur as u32;
                carry = cur >> 32;
            }
            res[i + other.limbs.len()] = (u64::from(res[i + other.limbs.len()]) + carry) as u32;
        }
        let mut out = Self { limbs: res };
        out.trim();
        out
    }

    fn pow5(mut exp: u32) -> Self {
        let mut base = Self { limbs: vec![5] };
        let mut acc = Self::one();
        while exp > 0 {
            if (exp & 1) != 0 {
                acc = acc.mul(&base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(&base);
            }
        }
        acc
    }

    fn shl(&self, bits: usize) -> Self {
        if bits == 0 || self.is_zero() {
            return self.clone();
        }
        let words = bits / 32;
        let rem = (bits % 32) as u32;
        let mut res = vec![0u32; words + self.limbs.len() + usize::from(rem != 0)];
        if rem == 0 {
            res[words..words + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u32;
            for (i, &a) in self.limbs.iter().enumerate() {
                res[words + i] = (a << rem) | carry;
                carry = a >> (32 - rem);
            }
            res[words + self.limbs.len()] = carry;
        }
        let mut out = Self { limbs: res };
        out.trim();
        out
    }

    fn shr1_assign(&mut self) {
        let mut carry = 0u32;
        for w in self.limbs.iter_mut().rev() {
            let next = (*w & 1) << 31;
            *w = (*w >> 1) | carry;
            carry = next;
        }
        self.trim();
    }

    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        let cmp = self.cmp_val(divisor);
        if cmp == Ordering::Less {
            return (Self::zero(), self.clone());
        }
        if cmp == Ordering::Equal {
            return (Self::one(), Self::zero());
        }
        let shift = self.bit_len() - divisor.bit_len();
        let mut d = divisor.shl(shift);
        let mut r = self.clone();
        let mut q = Self::zero();
        for bit in (0..=shift).rev() {
            if r.cmp_val(&d) != Ordering::Less {
                r.sub_assign(&d);
                q.set_bit(bit);
            }
            if bit > 0 {
                d.shr1_assign();
            }
        }
        q.trim();
        r.trim();
        (q, r)
    }

    fn to_u64_saturated(&self) -> u64 {
        let lo = u64::from(*self.limbs.first().unwrap_or(&0));
        let hi = u64::from(*self.limbs.get(1).unwrap_or(&0));
        lo | (hi << 32)
    }
}

/// Exact IEEE-754 / x87 80-bit extended-precision floating-point number.
///
/// Finite invariant: `sig` has bit 63 set (`sig & (1 << 63) != 0`), `-16445 <= exp2 <= 16383`,
/// representing mathematical value `(-1)^neg * sig * 2^(exp2 - 63)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtFloat80 {
    Zero { neg: bool },
    Inf { neg: bool },
    Nan { neg: bool },
    Finite { neg: bool, exp2: i32, sig: u64 },
}

impl ExtFloat80 {
    #[inline]
    pub const fn is_neg(self) -> bool {
        match self {
            Self::Zero { neg }
            | Self::Inf { neg }
            | Self::Nan { neg }
            | Self::Finite { neg, .. } => neg,
        }
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        matches!(self, Self::Zero { .. })
    }

    #[inline]
    pub const fn is_nan(self) -> bool {
        matches!(self, Self::Nan { .. })
    }

    #[inline]
    pub const fn is_finite(self) -> bool {
        matches!(self, Self::Zero { .. } | Self::Finite { .. })
    }

    #[inline]
    pub const fn negate(self) -> Self {
        match self {
            Self::Zero { neg } => Self::Zero { neg: !neg },
            Self::Inf { neg } => Self::Inf { neg: !neg },
            Self::Nan { neg } => Self::Nan { neg: !neg },
            Self::Finite { neg, exp2, sig } => Self::Finite { neg: !neg, exp2, sig },
        }
    }

    #[inline]
    pub const fn abs(self) -> Self {
        match self {
            Self::Zero { .. } => Self::Zero { neg: false },
            Self::Inf { .. } => Self::Inf { neg: false },
            Self::Nan { .. } => Self::Nan { neg: false },
            Self::Finite { exp2, sig, .. } => Self::Finite { neg: false, exp2, sig },
        }
    }

    pub const fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::Zero { neg: false }
        } else {
            let lz = v.leading_zeros();
            Self::Finite {
                neg: false,
                exp2: 63 - (lz as i32),
                sig: v << lz,
            }
        }
    }

    pub fn from_x87_bytes10_le(b: [u8; 10]) -> Self {
        let sig = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let se = u16::from_le_bytes(b[8..10].try_into().unwrap());
        let neg = (se & 0x8000) != 0;
        let exp_raw = (se & 0x7fff) as i32;
        if exp_raw == 0 {
            if sig == 0 {
                Self::Zero { neg }
            } else {
                let lz = sig.leading_zeros();
                Self::Finite {
                    neg,
                    exp2: -16382 - (lz as i32),
                    sig: sig << lz,
                }
            }
        } else if exp_raw == 0x7fff {
            if sig == (1u64 << 63) {
                Self::Inf { neg }
            } else {
                Self::Nan { neg }
            }
        } else if (sig >> 63) == 0 {
            // x87 unnormal encoding: glibc treats this as NaN.
            Self::Nan { neg }
        } else {
            Self::Finite {
                neg,
                exp2: exp_raw - 16383,
                sig,
            }
        }
    }

    pub fn to_x87_bytes10_le(self) -> [u8; 10] {
        let mut out = [0u8; 10];
        let (sig, se): (u64, u16) = match self {
            Self::Zero { neg } => (0, if neg { 0x8000 } else { 0 }),
            Self::Inf { neg } => (1u64 << 63, 0x7fff | if neg { 0x8000 } else { 0 }),
            Self::Nan { neg } => ((3u64 << 62), 0x7fff | if neg { 0x8000 } else { 0 }),
            Self::Finite { neg, exp2, sig } => {
                let sbit = if neg { 0x8000u16 } else { 0 };
                if exp2 < -16382 {
                    let shift = (-16382 - exp2) as u32;
                    let sub_sig = if shift >= 64 { 0 } else { sig >> shift };
                    (sub_sig, sbit)
                } else {
                    (sig, ((exp2 + 16383) as u16) | sbit)
                }
            }
        };
        out[0..8].copy_from_slice(&sig.to_le_bytes());
        out[8..10].copy_from_slice(&se.to_le_bytes());
        out
    }

    pub fn from_f64(x: f64) -> Self {
        let bits = x.to_bits();
        let neg = (bits >> 63) != 0;
        let exp = ((bits >> 52) & 0x7ff) as i32;
        let frac = bits & ((1u64 << 52) - 1);
        if exp == 0 {
            if frac == 0 {
                Self::Zero { neg }
            } else {
                let lz = frac.leading_zeros();
                Self::Finite {
                    neg,
                    exp2: -1022 - ((lz as i32) - 11),
                    sig: frac << lz,
                }
            }
        } else if exp == 0x7ff {
            if frac == 0 {
                Self::Inf { neg }
            } else {
                Self::Nan { neg }
            }
        } else {
            Self::Finite {
                neg,
                exp2: exp - 1023,
                sig: (1u64 << 63) | (frac << 11),
            }
        }
    }

    pub fn from_f32(x: f32) -> Self {
        let bits = x.to_bits();
        let neg = (bits >> 31) != 0;
        let exp = ((bits >> 23) & 0xff) as i32;
        let frac = u64::from(bits & 0x007f_ffff);
        if exp == 0 {
            if frac == 0 {
                Self::Zero { neg }
            } else {
                let lz = frac.leading_zeros();
                Self::Finite {
                    neg,
                    exp2: -126 - ((lz as i32) - 40),
                    sig: frac << lz,
                }
            }
        } else if exp == 0xff {
            if frac == 0 {
                Self::Inf { neg }
            } else {
                Self::Nan { neg }
            }
        } else {
            Self::Finite {
                neg,
                exp2: exp - 127,
                sig: (1u64 << 63) | (frac << 40),
            }
        }
    }

    pub fn to_f64(self) -> f64 {
        let sign = if self.is_neg() { 1u64 << 63 } else { 0 };
        let bits = match self {
            Self::Zero { .. } => sign,
            Self::Inf { .. } => sign | 0x7ff0_0000_0000_0000,
            Self::Nan { .. } => sign | 0x7ff8_0000_0000_0000,
            Self::Finite { neg, exp2, sig } => {
                let val = (u128::from(sig)) << 64;
                match round_u128_to_target(neg, exp2, val, false, 53, -1022, 1023) {
                    Self::Zero { .. } => sign,
                    Self::Inf { .. } => sign | 0x7ff0_0000_0000_0000,
                    Self::Nan { .. } => sign | 0x7ff8_0000_0000_0000,
                    Self::Finite { exp2: e, sig: s, .. } => {
                        if e < -1022 {
                            let shift = (-1022 - e) as u32;
                            let mant = (s >> (11 + shift)) & ((1u64 << 52) - 1);
                            sign | mant
                        } else {
                            let biased = (e + 1023) as u64;
                            let mant = (s >> 11) & ((1u64 << 52) - 1);
                            sign | (biased << 52) | mant
                        }
                    }
                }
            }
        };
        f64::from_bits(bits)
    }

    pub fn to_f32(self) -> f32 {
        let sign = if self.is_neg() { 1u32 << 31 } else { 0 };
        let bits = match self {
            Self::Zero { .. } => sign,
            Self::Inf { .. } => sign | 0x7f80_0000,
            Self::Nan { .. } => sign | 0x7fc0_0000,
            Self::Finite { neg, exp2, sig } => {
                let val = (u128::from(sig)) << 64;
                match round_u128_to_target(neg, exp2, val, false, 24, -126, 127) {
                    Self::Zero { .. } => sign,
                    Self::Inf { .. } => sign | 0x7f80_0000,
                    Self::Nan { .. } => sign | 0x7fc0_0000,
                    Self::Finite { exp2: e, sig: s, .. } => {
                        if e < -126 {
                            let shift = (-126 - e) as u32;
                            let mant = ((s >> (40 + shift)) as u32) & 0x007f_ffff;
                            sign | mant
                        } else {
                            let biased = (e + 127) as u32;
                            let mant = ((s >> 40) as u32) & 0x007f_ffff;
                            sign | (biased << 23) | mant
                        }
                    }
                }
            }
        };
        f32::from_bits(bits)
    }

    /// IEEE numerical equality (`-0.0 == +0.0`, `NaN != NaN`).
    pub fn ieee_eq(self, other: Self) -> bool {
        match (self, other) {
            (Self::Nan { .. }, _) | (_, Self::Nan { .. }) => false,
            (Self::Zero { .. }, Self::Zero { .. }) => true,
            (Self::Inf { neg: a }, Self::Inf { neg: b }) => a == b,
            (
                Self::Finite { neg: na, exp2: ea, sig: sa },
                Self::Finite { neg: nb, exp2: eb, sig: sb },
            ) => na == nb && ea == eb && sa == sb,
            _ => false,
        }
    }

    /// GNU `sort -g` total order: `NaN < -Inf < finite < +Inf` with `-0 == +0`.
    pub fn sort_general_cmp(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Nan { .. }, Self::Nan { .. }) => Ordering::Equal,
            (Self::Nan { .. }, _) => Ordering::Less,
            (_, Self::Nan { .. }) => Ordering::Greater,
            (Self::Inf { neg: true }, Self::Inf { neg: true }) => Ordering::Equal,
            (Self::Inf { neg: true }, _) => Ordering::Less,
            (_, Self::Inf { neg: true }) => Ordering::Greater,
            (Self::Inf { neg: false }, Self::Inf { neg: false }) => Ordering::Equal,
            (Self::Inf { neg: false }, _) => Ordering::Greater,
            (_, Self::Inf { neg: false }) => Ordering::Less,
            (Self::Zero { .. }, Self::Zero { .. }) => Ordering::Equal,
            (Self::Zero { .. }, Self::Finite { neg, .. }) => {
                if neg { Ordering::Greater } else { Ordering::Less }
            }
            (Self::Finite { neg, .. }, Self::Zero { .. }) => {
                if neg { Ordering::Less } else { Ordering::Greater }
            }
            (
                Self::Finite { neg: na, exp2: ea, sig: sa },
                Self::Finite { neg: nb, exp2: eb, sig: sb },
            ) => {
                if na != nb {
                    return if na { Ordering::Less } else { Ordering::Greater };
                }
                let mag = ea.cmp(&eb).then_with(|| sa.cmp(&sb));
                if na { mag.reverse() } else { mag }
            }
        }
    }

    pub fn partial_cmp_ieee(self, other: Self) -> Option<Ordering> {
        if self.is_nan() || other.is_nan() {
            None
        } else {
            Some(self.sort_general_cmp(other))
        }
    }

    pub fn lt_ieee(self, other: Self) -> bool {
        self.partial_cmp_ieee(other) == Some(Ordering::Less)
    }

    pub fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Nan { .. }, _) | (_, Self::Nan { .. }) => Self::Nan { neg: false },
            (Self::Inf { neg: a }, Self::Inf { neg: b }) => {
                if a == b { Self::Inf { neg: a } } else { Self::Nan { neg: false } }
            }
            (Self::Inf { neg }, _) | (_, Self::Inf { neg }) => Self::Inf { neg },
            (Self::Zero { neg: a }, Self::Zero { neg: b }) => Self::Zero { neg: a && b },
            (Self::Zero { .. }, x) | (x, Self::Zero { .. }) => x,
            (
                Self::Finite { neg: na, exp2: ea, sig: sa },
                Self::Finite { neg: nb, exp2: eb, sig: sb },
            ) => {
                let mag_cmp = ea.cmp(&eb).then_with(|| sa.cmp(&sb));
                if na != nb && mag_cmp == Ordering::Equal {
                    return Self::Zero { neg: false };
                }
                let ((n_big, e_big, s_big), (_, e_small, s_small)) = if mag_cmp != Ordering::Less {
                    ((na, ea, sa), (nb, eb, sb))
                } else {
                    ((nb, eb, sb), (na, ea, sa))
                };
                let diff = e_big - e_small;
                if diff >= 126 {
                    return Self::Finite {
                        neg: n_big,
                        exp2: e_big,
                        sig: s_big,
                    };
                }
                let a128 = u128::from(s_big) << 62;
                let (b128, sticky) = if diff == 0 {
                    (u128::from(s_small) << 62, false)
                } else {
                    let b_full = u128::from(s_small) << 62;
                    let d = diff as u32;
                    let mask = if d >= 128 { u128::MAX } else { (1u128 << d) - 1 };
                    (b_full >> d, (b_full & mask) != 0)
                };
                let (sum128, sticky_out) = if na == nb {
                    (a128 + b128, sticky)
                } else if sticky {
                    (a128 - b128 - 1, true)
                } else {
                    (a128 - b128, false)
                };
                if sum128 == 0 && !sticky_out {
                    return Self::Zero { neg: false };
                }
                let lz = sum128.leading_zeros();
                let norm128 = sum128 << lz;
                let exp_top = e_big + (2 - (lz as i32));
                round_u128_to_target(n_big, exp_top, norm128, sticky_out, 64, -16382, 16383)
            }
        }
    }

    pub fn sub(self, other: Self) -> Self {
        self.add(other.negate())
    }

    pub fn mul(self, other: Self) -> Self {
        let neg = self.is_neg() ^ other.is_neg();
        match (self, other) {
            (Self::Nan { .. }, _) | (_, Self::Nan { .. }) => Self::Nan { neg: false },
            (Self::Zero { .. }, Self::Inf { .. }) | (Self::Inf { .. }, Self::Zero { .. }) => {
                Self::Nan { neg: false }
            }
            (Self::Inf { .. }, _) | (_, Self::Inf { .. }) => Self::Inf { neg },
            (Self::Zero { .. }, _) | (_, Self::Zero { .. }) => Self::Zero { neg },
            (
                Self::Finite { exp2: ea, sig: sa, .. },
                Self::Finite { exp2: eb, sig: sb, .. },
            ) => {
                let prod = u128::from(sa) * u128::from(sb);
                let (norm, exp2) = if (prod >> 127) != 0 {
                    (prod, ea + eb + 1)
                } else {
                    (prod << 1, ea + eb)
                };
                round_u128_to_target(neg, exp2, norm, false, 64, -16382, 16383)
            }
        }
    }
}

/// Round a 128-bit normalized value (MSB 1 at bit 127, value `val * 2^(exp2 - 127)` plus `sticky`)
/// into IEEE binary `(prec_bits, emin, emax)`.
fn round_u128_to_target(
    neg: bool,
    mut exp2: i32,
    val: u128,
    mut sticky: bool,
    prec: u32,
    emin: i32,
    emax: i32,
) -> ExtFloat80 {
    if val == 0 && !sticky {
        return ExtFloat80::Zero { neg };
    }
    if exp2 < emin - (prec as i32) {
        return ExtFloat80::Zero { neg };
    }
    let extra_sub = if exp2 < emin { (emin - exp2) as u32 } else { 0 };
    let rshift = (128 - prec) + extra_sub;
    let (mut kept, round_bit) = if rshift >= 128 {
        sticky |= val != 0;
        (0u64, false)
    } else {
        let low = val & ((1u128 << rshift) - 1);
        let half = 1u128 << (rshift - 1);
        let rb = (low & half) != 0;
        sticky |= (low & (half - 1)) != 0;
        ((val >> rshift) as u64, rb)
    };
    if round_bit && (sticky || (kept & 1) == 1) {
        let next_k = u128::from(kept) + 1;
        if extra_sub == 0 {
            if next_k == (1u128 << prec) {
                kept = (next_k >> 1) as u64;
                exp2 += 1;
            } else {
                kept = next_k as u64;
            }
        } else {
            kept = next_k as u64;
            let eff_prec = prec.saturating_sub(extra_sub);
            if eff_prec < 64 && next_k == (1u128 << eff_prec) {
                exp2 += 1;
            }
        }
    }
    if exp2 > emax {
        return ExtFloat80::Inf { neg };
    }
    if kept == 0 {
        return ExtFloat80::Zero { neg };
    }
    let lz = kept.leading_zeros();
    let bottom_exp = if extra_sub == 0 {
        exp2 - (prec as i32 - 1)
    } else {
        emin - (prec as i32 - 1)
    };
    let final_exp = bottom_exp + (63 - (lz as i32));
    if final_exp > emax {
        ExtFloat80::Inf { neg }
    } else {
        ExtFloat80::Finite {
            neg,
            exp2: final_exp,
            sig: kept << lz,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ParsedFloat {
    pub value: ExtFloat80,
    pub consumed: usize,
    pub range_error: bool,
}

fn parse_float_with_target(input: &[u8], dec_pt: u8, prec: u32, emin: i32, emax: i32) -> Option<ParsedFloat> {
    let mut i = 0usize;
    while i < input.len() && matches!(input[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        i += 1;
    }
    let mut neg = false;
    if i < input.len() && (input[i] == b'+' || input[i] == b'-') {
        neg = input[i] == b'-';
        i += 1;
    }
    let rem = &input[i..];
    if rem.len() >= 3 && rem[..3].eq_ignore_ascii_case(b"inf") {
        let consumed = if rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"infinity") {
            i + 8
        } else {
            i + 3
        };
        return Some(ParsedFloat {
            value: ExtFloat80::Inf { neg },
            consumed,
            range_error: false,
        });
    }
    if rem.len() >= 3 && rem[..3].eq_ignore_ascii_case(b"nan") {
        let mut consumed = i + 3;
        if input.get(consumed) == Some(&b'(') {
            let mut j = consumed + 1;
            while j < input.len() && (input[j].is_ascii_alphanumeric() || input[j] == b'_') {
                j += 1;
            }
            if input.get(j) == Some(&b')') {
                consumed = j + 1;
            }
        }
        return Some(ParsedFloat {
            value: ExtFloat80::Nan { neg },
            consumed,
            range_error: false,
        });
    }

    let is_hex = rem.len() >= 2
        && rem[0] == b'0'
        && (rem[1] == b'x' || rem[1] == b'X')
        && (rem.get(2).is_some_and(|c| c.is_ascii_hexdigit())
            || (rem.get(2) == Some(&dec_pt) && rem.get(3).is_some_and(|c| c.is_ascii_hexdigit())));

    if is_hex {
        i += 2;
        let mut digits = Vec::new();
        let mut frac_digits = 0i64;
        let mut seen_dot = false;
        let mut any_nonzero = false;
        while i < input.len() {
            let b = input[i];
            if b.is_ascii_hexdigit() {
                let d = match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    _ => b - b'A' + 10,
                };
                if d != 0 || !digits.is_empty() {
                    if d != 0 {
                        any_nonzero = true;
                    }
                    digits.push(d);
                }
                if seen_dot {
                    frac_digits += 1;
                }
                i += 1;
            } else if !seen_dot && b == dec_pt {
                seen_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        let mut exp2_adj = -frac_digits * 4;
        if i < input.len() && (input[i] == b'p' || input[i] == b'P') {
            let saved = i;
            i += 1;
            let exp_neg = if i < input.len() && (input[i] == b'+' || input[i] == b'-') {
                let n = input[i] == b'-';
                i += 1;
                n
            } else {
                false
            };
            if i < input.len() && input[i].is_ascii_digit() {
                let mut e_val: i64 = 0;
                while i < input.len() && input[i].is_ascii_digit() {
                    e_val = e_val.saturating_mul(10).saturating_add(i64::from(input[i] - b'0'));
                    if e_val > 1_000_000 {
                        e_val = 1_000_000;
                    }
                    i += 1;
                }
                exp2_adj += if exp_neg { -e_val } else { e_val };
            } else {
                i = saved;
            }
        }
        if !any_nonzero {
            return Some(ParsedFloat {
                value: ExtFloat80::Zero { neg },
                consumed: i,
                range_error: false,
            });
        }
        let mut m = BigUint::zero();
        for &d in &digits {
            m = m.mul_u32(16);
            if d != 0 {
                m = m.add(&BigUint::from_u64(u64::from(d)));
            }
        }
        let (val, range_error) = round_ratio_to_target(neg, m, BigUint::one(), exp2_adj, prec, emin, emax);
        return Some(ParsedFloat {
            value: val,
            consumed: i,
            range_error,
        });
    }

    let mut digits = Vec::new();
    let mut saw_digit = false;
    let mut seen_dot = false;
    let mut frac_digits = 0i64;
    let mut trailing_sticky = false;
    while i < input.len() {
        let b = input[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            let d = b - b'0';
            if d != 0 || !digits.is_empty() {
                if digits.len() < 1200 {
                    digits.push(d);
                } else {
                    if d != 0 {
                        trailing_sticky = true;
                    }
                    if !seen_dot {
                        frac_digits -= 1;
                    }
                    i += 1;
                    continue;
                }
            }
            if seen_dot {
                frac_digits += 1;
            }
            i += 1;
        } else if !seen_dot && b == dec_pt {
            seen_dot = true;
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return None;
    }

    let mut exp10: i64 = -frac_digits;
    if i < input.len() && (input[i] == b'e' || input[i] == b'E') {
        let saved = i;
        i += 1;
        let exp_neg = if i < input.len() && (input[i] == b'+' || input[i] == b'-') {
            let n = input[i] == b'-';
            i += 1;
            n
        } else {
            false
        };
        if i < input.len() && input[i].is_ascii_digit() {
            let mut e_val: i64 = 0;
            while i < input.len() && input[i].is_ascii_digit() {
                e_val = e_val.saturating_mul(10).saturating_add(i64::from(input[i] - b'0'));
                if e_val > 1_000_000 {
                    e_val = 1_000_000;
                }
                i += 1;
            }
            exp10 += if exp_neg { -e_val } else { e_val };
        } else {
            i = saved;
        }
    }

    while matches!(digits.last(), Some(&0)) {
        digits.pop();
        exp10 += 1;
    }
    if digits.is_empty() {
        return Some(ParsedFloat {
            value: ExtFloat80::Zero { neg },
            consumed: i,
            range_error: false,
        });
    }
    if exp10 > 6000 {
        return Some(ParsedFloat {
            value: ExtFloat80::Inf { neg },
            consumed: i,
            range_error: true,
        });
    }
    if exp10 < -6000 {
        return Some(ParsedFloat {
            value: ExtFloat80::Zero { neg },
            consumed: i,
            range_error: true,
        });
    }

    let mut m = BigUint::zero();
    for &d in &digits {
        m = m.mul_u32(10);
        if d != 0 {
            m = m.add(&BigUint::from_u64(u64::from(d)));
        }
    }
    if trailing_sticky {
        m = m.mul_u32(10).add(&BigUint::from_u64(1));
        exp10 -= 1;
    }

    let (num, den) = if exp10 >= 0 {
        (m.mul(&BigUint::pow5(exp10 as u32)), BigUint::one())
    } else {
        (m, BigUint::pow5((-exp10) as u32))
    };
    let (val, range_error) = round_ratio_to_target(neg, num, den, exp10, prec, emin, emax);
    Some(ParsedFloat {
        value: val,
        consumed: i,
        range_error,
    })
}

fn round_ratio_to_target(
    neg: bool,
    num: BigUint,
    den: BigUint,
    e2_offset: i64,
    prec: u32,
    emin: i32,
    emax: i32,
) -> (ExtFloat80, bool) {
    let s = (num.bit_len() as i64) - (den.bit_len() as i64);
    let cmp_norm = if s >= 0 {
        num.cmp_val(&den.shl(s as usize))
    } else {
        num.shl((-s) as usize).cmp_val(&den)
    };
    let mut e2 = e2_offset + s - i64::from(cmp_norm == Ordering::Less);
    if e2 > i64::from(emax) {
        return (ExtFloat80::Inf { neg }, true);
    }
    if e2 < i64::from(emin) - i64::from(prec) {
        return (ExtFloat80::Zero { neg }, true);
    }
    let e2_i32 = e2 as i32;
    let is_sub = e2_i32 < emin;
    let eff_prec = if is_sub {
        (prec as i32 - (emin - e2_i32)) as u32
    } else {
        prec
    };
    let mut bottom_exp2 = if is_sub {
        emin - (prec as i32 - 1)
    } else {
        e2_i32 - (prec as i32 - 1)
    };
    let shift = e2_offset - i64::from(bottom_exp2);
    let (num_sc, den_sc) = if shift >= 0 {
        (num.shl(shift as usize), den)
    } else {
        (num, den.shl((-shift) as usize))
    };
    let (mut q, r) = num_sc.div_rem(&den_sc);
    let twice_r = r.shl(1);
    match twice_r.cmp_val(&den_sc) {
        Ordering::Greater => {
            q = q.add(&BigUint::one());
        }
        Ordering::Equal if q.bit_at(0) => {
            q = q.add(&BigUint::one());
        }
        _ => {}
    }
    if !is_sub && q.bit_len() > (eff_prec as usize) {
        let mut q2 = q;
        q2.shr1_assign();
        q = q2;
        bottom_exp2 += 1;
        e2 += 1;
        if e2 > i64::from(emax) {
            return (ExtFloat80::Inf { neg }, true);
        }
    }
    if q.is_zero() {
        return (ExtFloat80::Zero { neg }, is_sub);
    }
    let bl = q.bit_len();
    let q_u64 = q.to_u64_saturated();
    let lz = q_u64.leading_zeros();
    let final_exp = bottom_exp2 + (bl as i32 - 1);
    if final_exp > emax {
        (ExtFloat80::Inf { neg }, true)
    } else {
        (
            ExtFloat80::Finite {
                neg,
                exp2: final_exp,
                sig: q_u64 << lz,
            },
            is_sub && final_exp < emin,
        )
    }
}

/// Parse a floating-point literal matching C `strtold` / `cl_strtold`.
pub fn parse_f80(input: &[u8], dec_pt: u8) -> Option<ParsedFloat> {
    parse_float_with_target(input, dec_pt, 64, -16382, 16383)
}

/// Parse a floating-point literal as `f64` matching C `strtod`.
pub fn parse_f64(input: &[u8], dec_pt: u8) -> Option<ParsedFloat> {
    parse_float_with_target(input, dec_pt, 53, -1022, 1023)
}

/// Parse a floating-point literal as `f32` matching C `strtof`.
pub fn parse_f32(input: &[u8], dec_pt: u8) -> Option<ParsedFloat> {
    parse_float_with_target(input, dec_pt, 24, -126, 127)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatConv {
    F,
    E,
    G,
    A,
}

#[derive(Clone, Copy, Debug)]
pub struct FloatFormatSpec {
    pub conv: FloatConv,
    pub upper: bool,
    pub left_justify: bool,
    pub plus: bool,
    pub space: bool,
    pub alt_form: bool,
    pub zero_pad: bool,
    pub width: Option<usize>,
    pub prec: Option<usize>,
    pub dec_pt: u8,
}

/// Compute decimal digits `(digits_ascii, exp10)` such that the magnitude equals
/// `0.<digits> * 10^(exp10 + 1)` (i.e., `d[0].d[1]... * 10^exp10`).
fn extract_decimal_digits(sig: u64, exp2: i32, sig_digits: usize, is_fixed_mode: bool) -> (Vec<u8>, i32) {
    let p2 = exp2 - 63;
    // log10(2) ≈ 0.3010299956639812
    let mut exp10 = ((i64::from(exp2) * 30103) / 100000) as i32;
    if exp2 < 0 && (i64::from(exp2) * 30103) % 100000 != 0 {
        exp10 -= 1;
    }

    let s_pow2 = p2 - exp10;
    let (mut num, mut den) = {
        let mut n = BigUint::from_u64(sig);
        let mut d = BigUint::one();
        if exp10 >= 0 {
            d = d.mul(&BigUint::pow5(exp10 as u32));
        } else {
            n = n.mul(&BigUint::pow5((-exp10) as u32));
        }
        if s_pow2 >= 0 {
            n = n.shl(s_pow2 as usize);
        } else {
            d = d.shl((-s_pow2) as usize);
        }
        (n, d)
    };

    while num.cmp_val(&den) == Ordering::Less {
        num = num.mul_u32(10);
        exp10 -= 1;
    }
    loop {
        let ten_den = den.mul_u32(10);
        if num.cmp_val(&ten_den) != Ordering::Less {
            den = ten_den;
            exp10 += 1;
        } else {
            break;
        }
    }

    let n_digits = if is_fixed_mode {
        // sig_digits holds precision after decimal point in fixed mode
        let total = (exp10 + 1) + (sig_digits as i32);
        if total < 0 {
            return (vec![b'0'], exp10);
        }
        if total == 0 {
            let five_den = den.mul_u32(5);
            return if num.cmp_val(&five_den) != Ordering::Less {
                (vec![b'1'], exp10 + 1)
            } else {
                (vec![b'0'], exp10)
            };
        }
        total as usize
    } else {
        sig_digits.max(1)
    };

    let mut digits = Vec::with_capacity(n_digits);
    for _ in 0..n_digits {
        let (q, r) = num.div_rem(&den);
        digits.push(b'0' + (q.to_u64_saturated() as u8));
        num = r.mul_u32(10);
    }

    let ten_den = den.mul_u32(10);
    let half_cmp = num.mul_u32(2).cmp_val(&ten_den);
    let round_up = match half_cmp {
        Ordering::Greater => true,
        Ordering::Equal => (digits.last().copied().unwrap_or(b'0') - b'0') % 2 == 1,
        Ordering::Less => false,
    };

    if round_up {
        let mut idx = digits.len();
        while idx > 0 {
            idx -= 1;
            if digits[idx] < b'9' {
                digits[idx] += 1;
                return (digits, exp10);
            }
            digits[idx] = b'0';
        }
        if is_fixed_mode {
            digits.insert(0, b'1');
        } else {
            digits[0] = b'1';
        }
        exp10 += 1;
    }
    (digits, exp10)
}

fn format_signed_exponent(out: &mut Vec<u8>, e_char: u8, exp: i32, min_digits: usize) {
    out.push(e_char);
    if exp < 0 {
        out.push(b'-');
    } else {
        out.push(b'+');
    }
    let abs_e = exp.unsigned_abs();
    let s = format!("{abs_e}");
    if s.len() < min_digits {
        out.resize(out.len() + (min_digits - s.len()), b'0');
    }
    out.extend_from_slice(s.as_bytes());
}

fn format_hex_float(out: &mut Vec<u8>, val: ExtFloat80, spec: &FloatFormatSpec) {
    let hex_digits = if spec.upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    let p_char = if spec.upper { b'P' } else { b'p' };
    out.push(b'0');
    out.push(if spec.upper { b'X' } else { b'x' });
    match val {
        ExtFloat80::Zero { .. } => {
            out.push(b'0');
            if let Some(p) = spec.prec {
                if p > 0 || spec.alt_form {
                    out.push(spec.dec_pt);
                    out.resize(out.len() + p, b'0');
                }
            } else if spec.alt_form {
                out.push(spec.dec_pt);
            }
            out.push(p_char);
            out.extend_from_slice(b"+0");
        }
        ExtFloat80::Finite { exp2, sig, .. } => {
            let mut nibs = [0u8; 16];
            for (k, slot) in nibs.iter_mut().enumerate() {
                *slot = ((sig >> (60 - k * 4)) & 0xf) as u8;
            }
            let exp_p = exp2 - 3;
            let last_nz = nibs[1..].iter().rposition(|&d| d != 0).map(|x| x + 1).unwrap_or(0);
            let frac_len = spec.prec.unwrap_or(last_nz);
            if let Some(p) = spec.prec {
                if p < 15 && p < last_nz {
                    // Round at nibble p + 1
                    let cut = p + 1;
                    let half = nibs[cut].cmp(&8);
                    let mut round_up = half == Ordering::Greater
                        || (half == Ordering::Equal
                            && (nibs[cut + 1..].iter().any(|&x| x != 0) || (nibs[cut - 1] & 1) == 1));
                    if round_up {
                        let mut k = cut;
                        while k > 0 && round_up {
                            k -= 1;
                            if nibs[k] < 15 {
                                nibs[k] += 1;
                                round_up = false;
                            } else {
                                nibs[k] = 0;
                            }
                        }
                    }
                }
            }
            out.push(hex_digits[usize::from(nibs[0])]);
            if frac_len > 0 || spec.alt_form {
                out.push(spec.dec_pt);
                for k in 1..=frac_len {
                    let d = *nibs.get(k).unwrap_or(&0);
                    out.push(hex_digits[usize::from(d)]);
                }
            }
            out.push(p_char);
            if exp_p < 0 {
                out.push(b'-');
            } else {
                out.push(b'+');
            }
            let abs_e = exp_p.unsigned_abs();
            out.extend_from_slice(format!("{abs_e}").as_bytes());
        }
        _ => unreachable!(),
    }
}

/// Format an `ExtFloat80` using full C `printf` semantics.
pub fn format_extfloat(val: ExtFloat80, spec: &FloatFormatSpec) -> Vec<u8> {
    let neg = val.is_neg();
    let sign_byte = if neg {
        Some(b'-')
    } else if spec.plus {
        Some(b'+')
    } else if spec.space {
        Some(b' ')
    } else {
        None
    };

    match val {
        ExtFloat80::Inf { .. } => {
            let txt = if spec.upper { b"INF" } else { b"inf" };
            return pad_float(sign_byte, txt, spec, true);
        }
        ExtFloat80::Nan { .. } => {
            let txt = if spec.upper { b"NAN" } else { b"nan" };
            return pad_float(sign_byte, txt, spec, true);
        }
        _ => {}
    }

    let mut body = Vec::new();
    match spec.conv {
        FloatConv::A => format_hex_float(&mut body, val, spec),
        FloatConv::E => {
            let prec = spec.prec.unwrap_or(6);
            let e_char = if spec.upper { b'E' } else { b'e' };
            match val {
                ExtFloat80::Zero { .. } => {
                    body.push(b'0');
                    if prec > 0 || spec.alt_form {
                        body.push(spec.dec_pt);
                        body.resize(body.len() + prec, b'0');
                    }
                    body.push(e_char);
                    body.extend_from_slice(b"+00");
                }
                ExtFloat80::Finite { exp2, sig, .. } => {
                    let (digits, exp10) = extract_decimal_digits(sig, exp2, 1 + prec, false);
                    body.push(digits[0]);
                    if prec > 0 || spec.alt_form {
                        body.push(spec.dec_pt);
                        body.extend_from_slice(&digits[1..=prec]);
                    }
                    format_signed_exponent(&mut body, e_char, exp10, 2);
                }
                _ => unreachable!(),
            }
        }
        FloatConv::F => {
            let prec = spec.prec.unwrap_or(6);
            match val {
                ExtFloat80::Zero { .. } => {
                    body.push(b'0');
                    if prec > 0 || spec.alt_form {
                        body.push(spec.dec_pt);
                        body.resize(body.len() + prec, b'0');
                    }
                }
                ExtFloat80::Finite { exp2, sig, .. } => {
                    let (digits, exp10) = extract_decimal_digits(sig, exp2, prec, true);
                    if exp10 < 0 {
                        body.push(b'0');
                        if prec > 0 || spec.alt_form {
                            body.push(spec.dec_pt);
                            let zeros = ((-exp10 - 1) as usize).min(prec);
                            body.resize(body.len() + zeros, b'0');
                            let rem_frac = prec - zeros;
                            for i in 0..rem_frac {
                                body.push(*digits.get(i).unwrap_or(&b'0'));
                            }
                        }
                    } else {
                        let int_len = (exp10 + 1) as usize;
                        for i in 0..int_len {
                            body.push(*digits.get(i).unwrap_or(&b'0'));
                        }
                        if prec > 0 || spec.alt_form {
                            body.push(spec.dec_pt);
                            for i in 0..prec {
                                body.push(*digits.get(int_len + i).unwrap_or(&b'0'));
                            }
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
        FloatConv::G => {
            let p = spec.prec.unwrap_or(6).max(1);
            let e_char = if spec.upper { b'E' } else { b'e' };
            match val {
                ExtFloat80::Zero { .. } => {
                    body.push(b'0');
                    if spec.alt_form && p > 1 {
                        body.push(spec.dec_pt);
                        body.resize(body.len() + (p - 1), b'0');
                    } else if spec.alt_form {
                        body.push(spec.dec_pt);
                    }
                }
                ExtFloat80::Finite { exp2, sig, .. } => {
                    let (mut digits, exp10) = extract_decimal_digits(sig, exp2, p, false);
                    if exp10 < -4 || exp10 >= (p as i32) {
                        if !spec.alt_form {
                            while digits.len() > 1 && digits.last() == Some(&b'0') {
                                digits.pop();
                            }
                        }
                        body.push(digits[0]);
                        if digits.len() > 1 || spec.alt_form {
                            body.push(spec.dec_pt);
                            body.extend_from_slice(&digits[1..]);
                        }
                        format_signed_exponent(&mut body, e_char, exp10, 2);
                    } else {
                        let int_len = (exp10 + 1) as isize;
                        if int_len <= 0 {
                            let zeros = (-int_len) as usize;
                            if !spec.alt_form {
                                while !digits.is_empty() && digits.last() == Some(&b'0') {
                                    digits.pop();
                                }
                            }
                            body.push(b'0');
                            if !digits.is_empty() || spec.alt_form {
                                body.push(spec.dec_pt);
                                body.resize(body.len() + zeros, b'0');
                                body.extend_from_slice(&digits);
                            }
                        } else {
                            let il = int_len as usize;
                            while digits.len() < il {
                                digits.push(b'0');
                            }
                            if !spec.alt_form {
                                while digits.len() > il && digits.last() == Some(&b'0') {
                                    digits.pop();
                                }
                            }
                            body.extend_from_slice(&digits[..il]);
                            if digits.len() > il || spec.alt_form {
                                body.push(spec.dec_pt);
                                body.extend_from_slice(&digits[il..]);
                            }
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    pad_float(sign_byte, &body, spec, false)
}

fn pad_float(sign_byte: Option<u8>, body: &[u8], spec: &FloatFormatSpec, is_nonfinite: bool) -> Vec<u8> {
    let total_len = usize::from(sign_byte.is_some()) + body.len();
    let width = spec.width.unwrap_or(0);
    let pad = width.saturating_sub(total_len);
    let mut out = Vec::with_capacity(width.max(total_len));
    if spec.left_justify {
        if let Some(s) = sign_byte {
            out.push(s);
        }
        out.extend_from_slice(body);
        out.resize(out.len() + pad, b' ');
    } else if spec.zero_pad && !is_nonfinite {
        if let Some(s) = sign_byte {
            out.push(s);
        }
        out.resize(out.len() + pad, b'0');
        out.extend_from_slice(body);
    } else {
        out.resize(out.len() + pad, b' ');
        if let Some(s) = sign_byte {
            out.push(s);
        }
        out.extend_from_slice(body);
    }
    out
}

fn ftoastr_common<F>(
    val: ExtFloat80,
    abs_lt_min: bool,
    dig: usize,
    prec_bound: usize,
    dec_pt: u8,
    mut roundtrips: F,
) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    if !val.is_finite() {
        return format_extfloat(
            val,
            &FloatFormatSpec {
                conv: FloatConv::G,
                upper: false,
                left_justify: false,
                plus: false,
                space: false,
                alt_form: false,
                zero_pad: false,
                width: None,
                prec: Some(1),
                dec_pt,
            },
        );
    }
    let start = if abs_lt_min { 1 } else { dig };
    for prec in start..=prec_bound {
        let c_txt = format_extfloat(
            val,
            &FloatFormatSpec {
                conv: FloatConv::G,
                upper: false,
                left_justify: false,
                plus: false,
                space: false,
                alt_form: false,
                zero_pad: false,
                width: None,
                prec: Some(prec),
                dec_pt: b'.',
            },
        );
        if prec == prec_bound || roundtrips(&c_txt) {
            if dec_pt == b'.' {
                return c_txt;
            }
            return c_txt
                .into_iter()
                .map(|b| if b == b'.' { dec_pt } else { b })
                .collect();
        }
    }
    unreachable!()
}

/// GNU `ftoastr` for `f32`.
pub fn ftoastr(x: f32, dec_pt: u8) -> Vec<u8> {
    if x.is_nan() {
        return if x.is_sign_negative() { b"-nan".to_vec() } else { b"nan".to_vec() };
    }
    let abs_lt_min = !x.is_infinite() && x.abs() < f32::MIN_POSITIVE;
    ftoastr_common(ExtFloat80::from_f32(x), abs_lt_min, 6, 9, dec_pt, |txt| {
        parse_f32(txt, b'.').is_some_and(|p| p.value.to_f32() == x)
    })
}

/// GNU `dtoastr` for `f64`.
pub fn dtoastr(x: f64, dec_pt: u8) -> Vec<u8> {
    if x.is_nan() {
        return if x.is_sign_negative() { b"-nan".to_vec() } else { b"nan".to_vec() };
    }
    let abs_lt_min = !x.is_infinite() && x.abs() < f64::MIN_POSITIVE;
    ftoastr_common(ExtFloat80::from_f64(x), abs_lt_min, 15, 17, dec_pt, |txt| {
        parse_f64(txt, b'.').is_some_and(|p| p.value.to_f64() == x)
    })
}

/// GNU `ldtoastr` for `ExtFloat80`.
pub fn ldtoastr(x: ExtFloat80, dec_pt: u8) -> Vec<u8> {
    let abs_lt_min = match x {
        ExtFloat80::Zero { .. } => true,
        ExtFloat80::Finite { exp2, .. } => exp2 < -16382,
        _ => false,
    };
    ftoastr_common(x, abs_lt_min, 18, 21, dec_pt, |txt| {
        parse_f80(txt, b'.').is_some_and(|p| p.value.ieee_eq(x))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extfloat_matches_gnu_printf_seq_od_vectors() {
        let pi = parse_f80(b"3.1415926535897932384626", b'.').unwrap().value;
        let out_pi = format_extfloat(
            pi,
            &FloatFormatSpec {
                conv: FloatConv::G,
                upper: false,
                left_justify: false,
                plus: false,
                space: false,
                alt_form: false,
                zero_pad: false,
                width: None,
                prec: Some(18),
                dec_pt: b'.',
            },
        );
        assert_eq!(out_pi, b"3.14159265358979324");

        let six = parse_f80(b"0x1.8p+2", b'.').unwrap().value;
        let out_hex = format_extfloat(
            six,
            &FloatFormatSpec {
                conv: FloatConv::A,
                upper: false,
                left_justify: false,
                plus: false,
                space: false,
                alt_form: false,
                zero_pad: false,
                width: None,
                prec: None,
                dec_pt: b'.',
            },
        );
        assert_eq!(out_hex, b"0xcp-1");

        // seq 1.000000000000000001 0.000000000000000001 1.000000000000000005
        let first = parse_f80(b"1.000000000000000001", b'.').unwrap().value;
        let step = parse_f80(b"0.000000000000000001", b'.').unwrap().value;
        let x4 = first.add(ExtFloat80::from_u64(4).mul(step));
        let out_x4 = format_extfloat(
            x4,
            &FloatFormatSpec {
                conv: FloatConv::F,
                upper: false,
                left_justify: false,
                plus: false,
                space: false,
                alt_form: false,
                zero_pad: false,
                width: None,
                prec: Some(18),
                dec_pt: b'.',
            },
        );
        assert_eq!(out_x4, b"1.000000000000000005");

        // od -tfH / -tfB on 0x0100 (LE bytes [0, 1])
        assert_eq!(ftoastr(f16_to_f32(0x0100), b'.'), b"1.5258789e-05");
        assert_eq!(ftoastr(bf16_to_f32(0x0100), b'.'), b"2.3509887e-38");

        // od -tfL on 0..16 bytes -> x87 unnormal -> nan
        let raw10: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(ldtoastr(ExtFloat80::from_x87_bytes10_le(raw10), b'.'), b"nan");
    }
}
