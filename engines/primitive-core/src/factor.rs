// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

const KARATSUBA_THRESHOLD: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Self { limbs: vec![1] }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self { limbs: vec![v] }
        }
    }

    pub fn from_u128(v: u128) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let lo = v as u64;
        let hi = (v >> 64) as u64;
        if hi == 0 {
            Self { limbs: vec![lo] }
        } else {
            Self {
                limbs: vec![lo, hi],
            }
        }
    }

    pub fn to_u64(&self) -> Option<u64> {
        match self.limbs.len() {
            0 => Some(0),
            1 => Some(self.limbs[0]),
            _ => None,
        }
    }

    pub fn to_u128(&self) -> Option<u128> {
        match self.limbs.len() {
            0 => Some(0),
            1 => Some(u128::from(self.limbs[0])),
            2 => Some(u128::from(self.limbs[0]) | (u128::from(self.limbs[1]) << 64)),
            _ => None,
        }
    }

    fn trim(&mut self) {
        while matches!(self.limbs.last(), Some(&0)) {
            self.limbs.pop();
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn byte_len(&self) -> usize {
        self.limbs.len().saturating_mul(8)
    }

    /// Extract big-endian bytes without leading zero bytes (`[0]` when `self == 0`) in O(L).
    pub fn to_be_bytes_trimmed(&self) -> Vec<u8> {
        let Some(&top) = self.limbs.last() else {
            return vec![0];
        };
        let skip = (top.leading_zeros() / 8) as usize;
        let rem = self.limbs.len() - 1;
        let mut out = Vec::with_capacity((8 - skip) + rem * 8);
        out.extend_from_slice(&top.to_be_bytes()[skip..]);
        for &w in self.limbs[..rem].iter().rev() {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn cmp_num(&self, other: &Self) -> Ordering {
        cmp_slices(&self.limbs, &other.limbs)
    }

    fn cmp_num_slice(&self, other: &[u64]) -> Ordering {
        cmp_slices(&self.limbs, other)
    }

    pub fn add(&self, other: &Self) -> Self {
        let mut out = add_slices(&self.limbs, &other.limbs);
        trim_vec(&mut out);
        Self { limbs: out }
    }

    pub fn sub(&self, other: &Self) -> Self {
        debug_assert!(self.cmp_num(other) != Ordering::Less);
        let mut out = sub_slices(&self.limbs, &other.limbs);
        trim_vec(&mut out);
        Self { limbs: out }
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = mul_slices(&self.limbs, &other.limbs);
        trim_vec(&mut out);
        Self { limbs: out }
    }

    pub fn mul_add_u64(&mut self, mul: u64, add: u64) {
        if self.limbs.is_empty() {
            if add != 0 {
                self.limbs.push(add);
            }
            return;
        }
        if mul == 0 {
            self.limbs.clear();
            if add != 0 {
                self.limbs.push(add);
            }
            return;
        }
        let mut carry = u128::from(add);
        for limb in &mut self.limbs {
            let p = u128::from(*limb) * u128::from(mul) + carry;
            *limb = p as u64;
            carry = p >> 64;
        }
        if carry != 0 {
            self.limbs.push(carry as u64);
        }
        self.trim();
    }

    pub fn div_rem_u64(&self, d: u64) -> (Self, u64) {
        let mut q = vec![0u64; self.limbs.len()];
        let mut rem = 0u128;
        let d128 = u128::from(d);
        let mut i = self.limbs.len();
        while i > 0 {
            i -= 1;
            let cur = (rem << 64) | u128::from(self.limbs[i]);
            q[i] = (cur / d128) as u64;
            rem = cur % d128;
        }
        let mut quot = Self { limbs: q };
        quot.trim();
        (quot, rem as u64)
    }

    pub fn shl_bits(&self, bits: usize) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        let mut out = vec![0u64; self.limbs.len() + word_shift + usize::from(bit_shift != 0)];
        if bit_shift == 0 {
            out[word_shift..word_shift + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u64;
            for (i, &w) in self.limbs.iter().enumerate() {
                out[word_shift + i] = (w << bit_shift) | carry;
                carry = w >> (64 - bit_shift);
            }
            if carry != 0 {
                out[word_shift + self.limbs.len()] = carry;
            }
        }
        trim_vec(&mut out);
        Self { limbs: out }
    }

    pub fn shr_bits(&self, bits: usize) -> Self {
        let word_shift = bits / 64;
        if word_shift >= self.limbs.len() {
            return Self::zero();
        }
        let bit_shift = bits % 64;
        let rem_len = self.limbs.len() - word_shift;
        let mut out = vec![0u64; rem_len];
        if bit_shift == 0 {
            out.copy_from_slice(&self.limbs[word_shift..]);
        } else {
            let mut carry = 0u64;
            for i in (0..rem_len).rev() {
                let w = self.limbs[word_shift + i];
                out[i] = (w >> bit_shift) | carry;
                carry = w << (64 - bit_shift);
            }
        }
        trim_vec(&mut out);
        Self { limbs: out }
    }

    /// Compute `10^exp` via O(1) `u128` for `exp <= 38`, and `5^exp << exp` above 38.
    pub fn pow10(exp: usize) -> Self {
        if exp <= 38 {
            return Self::from_u128(10u128.pow(exp as u32));
        }
        let mut e = exp;
        let mut base = Self::from_u64(5);
        let mut res = Self::one();
        while e > 0 {
            if (e & 1) != 0 {
                res = res.mul(&base);
            }
            e >>= 1;
            if e > 0 {
                base = base.mul(&base);
            }
        }
        res.shl_bits(exp)
    }

    pub fn shr1(&self) -> Self {
        self.shr_bits(1)
    }

    pub fn isqrt(&self) -> Self {
        if let Some(v) = self.to_u128() {
            return Self::from_u128(isqrt_u128(v));
        }
        let bits = self.bit_len();
        let shift = (bits - 127) & !1;
        let top128 = self.shr_bits(shift).to_u128().unwrap_or(1);
        let seed = isqrt_u128(top128).saturating_add(1);
        let mut x = Self::from_u128(seed).shl_bits(shift / 2);
        loop {
            let (q, _) = self.div_rem(&x);
            let y = x.add(&q).shr1();
            if y.cmp_num(&x) != Ordering::Less {
                return x;
            }
            x = y;
        }
    }

    pub fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    pub fn bit(&self, idx: usize) -> bool {
        let w = idx / 64;
        w < self.limbs.len() && ((self.limbs[w] >> (idx % 64)) & 1) != 0
    }

    /// Knuth Algorithm D (TAOCP Vol. 2, §4.3.1) in native base 2^64 over little-endian `u64` limbs.
    pub fn div_rem(&self, d: &Self) -> (Self, Self) {
        assert!(!d.is_zero(), "division by zero");
        match self.cmp_num(d) {
            Ordering::Less => return (Self::zero(), self.clone()),
            Ordering::Equal => return (Self::one(), Self::zero()),
            Ordering::Greater => {}
        }
        if let Some(d64) = d.to_u64() {
            let (q, r) = self.div_rem_u64(d64);
            return (q, Self::from_u64(r));
        }
        if let (Some(u128_v), Some(d128_v)) = (self.to_u128(), d.to_u128()) {
            return (
                Self::from_u128(u128_v / d128_v),
                Self::from_u128(u128_v % d128_v),
            );
        }

        let n = d.limbs.len();
        debug_assert!(n >= 2);
        let m = self.limbs.len() - n;

        // D1. Normalize so v[n - 1] >= 2^63.
        let shift = d.limbs[n - 1].leading_zeros();
        let mut v = vec![0u64; n];
        let mut u = vec![0u64; self.limbs.len() + 1];
        if shift == 0 {
            v.copy_from_slice(&d.limbs);
            u[..self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u64;
            for i in 0..n {
                v[i] = (d.limbs[i] << shift) | carry;
                carry = d.limbs[i] >> (64 - shift);
            }
            carry = 0;
            for i in 0..self.limbs.len() {
                u[i] = (self.limbs[i] << shift) | carry;
                carry = self.limbs[i] >> (64 - shift);
            }
            u[self.limbs.len()] = carry;
        }

        let mut q = vec![0u64; m + 1];
        let v1 = u128::from(v[n - 1]);
        let v2 = u128::from(v[n - 2]);

        for j in (0..=m).rev() {
            let u_hi = u128::from(u[j + n]);
            let u_lo = u128::from(u[j + n - 1]);
            let u_2 = u128::from(u[j + n - 2]);
            let (mut qhat, mut rhat) = if u_hi >= v1 {
                (u128::from(u64::MAX), u_lo + v1)
            } else {
                let num = (u_hi << 64) | u_lo;
                (num / v1, num % v1)
            };
            while rhat < (1u128 << 64) && qhat * v2 > ((rhat << 64) | u_2) {
                qhat -= 1;
                rhat += v1;
            }

            // D4. Multiply and subtract qhat * v from u[j..=j + n].
            let mut borrow = 0u128;
            for i in 0..n {
                let p = qhat * u128::from(v[i]) + borrow;
                let (diff, under) = u[j + i].overflowing_sub(p as u64);
                u[j + i] = diff;
                borrow = (p >> 64) + u128::from(under);
            }
            let (top_diff, under_top) = u[j + n].overflowing_sub(borrow as u64);
            u[j + n] = top_diff;

            // D5 & D6. Add back on negative remainder.
            q[j] = if under_top || (borrow >> 64) != 0 {
                let mut c = 0u128;
                for i in 0..n {
                    let s = u128::from(u[j + i]) + u128::from(v[i]) + c;
                    u[j + i] = s as u64;
                    c = s >> 64;
                }
                u[j + n] = u[j + n].wrapping_add(c as u64);
                (qhat - 1) as u64
            } else {
                qhat as u64
            };
        }

        // D8. Unnormalize remainder u[0..n] >> shift.
        u.truncate(n);
        if shift != 0 {
            let mut carry = 0u64;
            for i in (0..n).rev() {
                let cur = u[i];
                u[i] = (cur >> shift) | carry;
                carry = cur << (64 - shift);
            }
        }
        trim_vec(&mut q);
        trim_vec(&mut u);
        (Self { limbs: q }, Self { limbs: u })
    }

    pub fn from_decimal(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let mut out = Self::zero();
        // Process 19 decimal digits at a time (`10^19 < 2^64`).
        let mut chunk_val = 0u64;
        let mut chunk_mul = 1u64;
        let mut count = 0u32;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            chunk_val = chunk_val * 10 + u64::from(b - b'0');
            chunk_mul *= 10;
            count += 1;
            if count == 19 {
                out.mul_add_u64(chunk_mul, chunk_val);
                chunk_val = 0;
                chunk_mul = 1;
                count = 0;
            }
        }
        if count > 0 {
            out.mul_add_u64(chunk_mul, chunk_val);
        }
        Some(out)
    }

    pub fn append_decimal(&self, out: &mut Vec<u8>) {
        if let Some(v) = self.to_u128() {
            append_u128(v, out);
            return;
        }
        let mut cur = self.clone();
        let mut chunks = Vec::new();
        while !cur.is_zero() {
            let (q, rem) = cur.div_rem_u64(10_000_000_000_000_000_000);
            chunks.push(rem);
            cur = q;
        }
        if let Some(&top) = chunks.last() {
            append_u128(u128::from(top), out);
        }
        let mut i = chunks.len().saturating_sub(1);
        while i > 0 {
            i -= 1;
            let mut val = chunks[i];
            let mut buf = [b'0'; 19];
            for j in (0..19).rev() {
                buf[j] = b'0' + (val % 10) as u8;
                val /= 10;
            }
            out.extend_from_slice(&buf);
        }
    }
}

#[inline]
fn trim_vec(v: &mut Vec<u64>) {
    while matches!(v.last(), Some(&0)) {
        v.pop();
    }
}

fn cmp_slices(a: &[u64], b: &[u64]) -> Ordering {
    let mut al = a.len();
    while al > 0 && a[al - 1] == 0 {
        al -= 1;
    }
    let mut bl = b.len();
    while bl > 0 && b[bl - 1] == 0 {
        bl -= 1;
    }
    if al != bl {
        return al.cmp(&bl);
    }
    for i in (0..al).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

fn add_slices(a: &[u64], b: &[u64]) -> Vec<u64> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n + 1);
    let mut carry = 0u128;
    for i in 0..n {
        let av = u128::from(*a.get(i).unwrap_or(&0));
        let bv = u128::from(*b.get(i).unwrap_or(&0));
        let s = av + bv + carry;
        out.push(s as u64);
        carry = s >> 64;
    }
    if carry != 0 {
        out.push(carry as u64);
    }
    out
}

fn sub_slices(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0u128;
    for i in 0..a.len() {
        let av = u128::from(a[i]);
        let bv = u128::from(*b.get(i).unwrap_or(&0)) + borrow;
        if av >= bv {
            out.push((av - bv) as u64);
            borrow = 0;
        } else {
            out.push(((1u128 << 64) + av - bv) as u64);
            borrow = 1;
        }
    }
    out
}

fn sub_in_place(dst: &mut [u64], src: &[u64]) {
    let mut borrow = 0u128;
    for (i, d) in dst.iter_mut().enumerate() {
        let s = u128::from(*src.get(i).unwrap_or(&0)) + borrow;
        if s == 0 && i >= src.len() {
            break;
        }
        let av = u128::from(*d);
        if av >= s {
            *d = (av - s) as u64;
            borrow = 0;
        } else {
            *d = ((1u128 << 64) + av - s) as u64;
            borrow = 1;
        }
    }
}

fn add_at_offset(dst: &mut Vec<u64>, src: &[u64], offset: usize) {
    let mut last = src.len();
    while last > 0 && src[last - 1] == 0 {
        last -= 1;
    }
    if last == 0 {
        return;
    }
    if dst.len() < offset + last + 1 {
        dst.resize(offset + last + 1, 0);
    }
    let mut carry = 0u128;
    for i in 0..last {
        let s = u128::from(dst[offset + i]) + u128::from(src[i]) + carry;
        dst[offset + i] = s as u64;
        carry = s >> 64;
    }
    let mut idx = offset + last;
    while carry != 0 {
        if idx >= dst.len() {
            dst.push(carry as u64);
            break;
        }
        let s = u128::from(dst[idx]) + carry;
        dst[idx] = s as u64;
        carry = s >> 64;
        idx += 1;
    }
}

fn mul_schoolbook(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len()];
    for (i, &av) in a.iter().enumerate() {
        if av == 0 {
            continue;
        }
        let mut carry = 0u128;
        for (j, &bv) in b.iter().enumerate() {
            let prod = u128::from(av) * u128::from(bv) + u128::from(out[i + j]) + carry;
            out[i + j] = prod as u64;
            carry = prod >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
    out
}

fn mul_slices<'a>(mut a: &'a [u64], mut b: &'a [u64]) -> Vec<u64> {
    while a.last() == Some(&0) {
        a = &a[..a.len() - 1];
    }
    while b.last() == Some(&0) {
        b = &b[..b.len() - 1];
    }
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    if a.len() < b.len() {
        core::mem::swap(&mut a, &mut b);
    }
    if b.len() < KARATSUBA_THRESHOLD {
        return mul_schoolbook(a, b);
    }
    // If `a` is much longer than `b`, slice `a` into `b.len()`-sized blocks.
    if a.len() >= b.len() * 2 {
        let mut out = vec![0u64; a.len() + b.len()];
        let step = b.len();
        let mut off = 0;
        while off < a.len() {
            let end = (off + step).min(a.len());
            let prod = mul_slices(&a[off..end], b);
            add_at_offset(&mut out, &prod, off);
            off = end;
        }
        return out;
    }
    let k = a.len() / 2;
    let (a0, a1) = a.split_at(k);
    let (b0, b1) = if b.len() > k { b.split_at(k) } else { (b, &[][..]) };
    let z0 = mul_slices(a0, b0);
    let z2 = mul_slices(a1, b1);
    let a_sum = add_slices(a0, a1);
    let b_sum = add_slices(b0, b1);
    let mut z1 = mul_slices(&a_sum, &b_sum);
    sub_in_place(&mut z1, &z0);
    sub_in_place(&mut z1, &z2);

    let mut out = vec![0u64; a.len() + b.len() + 1];
    add_at_offset(&mut out, &z0, 0);
    add_at_offset(&mut out, &z1, k);
    add_at_offset(&mut out, &z2, 2 * k);
    out
}

fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1u128 << shift;
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x;
        }
        x = y;
    }
}

fn append_u128(mut v: u128, out: &mut Vec<u8>) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 40];
    let mut idx = 40;
    while v > 0 {
        idx -= 1;
        buf[idx] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    out.extend_from_slice(&buf[idx..]);
}

// ---------------------------------------------------------------------------
// Zero-allocation 64-bit Montgomery Primality (Sinclair 7-base MR) & Brent Rho
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Mont64 {
    n: u64,
    n_inv: u64,
    r2: u64,
    one: u64,
}

impl Mont64 {
    #[inline]
    fn new(n: u64) -> Self {
        debug_assert!(n & 1 == 1 && n > 1);
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n.wrapping_mul(inv)));
        }
        let n_inv = inv.wrapping_neg();
        let n128 = u128::from(n);
        let one128 = (1u128 << 64) % n128;
        let r2 = ((one128 * one128) % n128) as u64;
        Self {
            n,
            n_inv,
            r2,
            one: one128 as u64,
        }
    }

    #[inline]
    fn redc(&self, t: u128) -> u64 {
        let m = (t as u64).wrapping_mul(self.n_inv);
        let (u, carry) = t.overflowing_add(u128::from(m) * u128::from(self.n));
        let hi = (u >> 64) as u64;
        if carry {
            hi.wrapping_sub(self.n)
        } else if hi >= self.n {
            hi - self.n
        } else {
            hi
        }
    }

    #[inline]
    fn to_mont(&self, x: u64) -> u64 {
        self.redc(u128::from(x % self.n) * u128::from(self.r2))
    }

    #[inline]
    fn mul(&self, a: u64, b: u64) -> u64 {
        self.redc(u128::from(a) * u128::from(b))
    }

    #[inline]
    fn add(&self, a: u64, b: u64) -> u64 {
        let (s, carry) = a.overflowing_add(b);
        if carry {
            s.wrapping_sub(self.n)
        } else if s >= self.n {
            s - self.n
        } else {
            s
        }
    }

    #[inline]
    fn sub_abs(&self, a: u64, b: u64) -> u64 {
        a.abs_diff(b)
    }

    #[inline]
    fn pow(&self, mut base: u64, mut exp: u64) -> u64 {
        let mut res = self.one;
        while exp > 0 {
            if exp & 1 != 0 {
                res = self.mul(res, base);
            }
            exp >>= 1;
            if exp > 0 {
                base = self.mul(base, base);
            }
        }
        res
    }
}

#[inline]
fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    if a == 0 {
        return b;
    }
    if b == 0 {
        return a;
    }
    let shift = (a | b).trailing_zeros();
    a >>= a.trailing_zeros();
    loop {
        b >>= b.trailing_zeros();
        if a > b {
            core::mem::swap(&mut a, &mut b);
        }
        b -= a;
        if b == 0 {
            return a << shift;
        }
    }
}

/// Tiered deterministic Miller-Rabin primality test for all `n < 2^64`
/// (Pomerance-Selfridge-Wagstaff 1980; Jaeschke 1993 `< 4.75e9`; Sinclair 2011 `< 2^64`).
fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n == p {
            return true;
        }
        if n % p == 0 {
            return false;
        }
    }
    if n < 41 * 41 {
        return true;
    }
    let mont = Mont64::new(n);
    let d_all = n - 1;
    let twos = d_all.trailing_zeros();
    let odd = d_all >> twos;
    let minus_one = mont.n - mont.one;

    let bases: &[u64] = if n < 2_047 {
        &[2]
    } else if n < 1_373_653 {
        &[2, 3]
    } else if n < 4_759_123_141 {
        &[2, 7, 61]
    } else if n < 2_152_302_898_747 {
        &[2, 3, 5, 7, 11]
    } else {
        &[2, 325, 9375, 28178, 450775, 9780504, 1_795_265_022]
    };

    for &a in bases {
        let a_rem = a % n;
        if a_rem == 0 {
            continue;
        }
        let mut x = mont.pow(mont.to_mont(a_rem), odd);
        if x == mont.one || x == minus_one {
            continue;
        }
        let mut composite = true;
        for _ in 1..twos {
            x = mont.mul(x, x);
            if x == minus_one {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

/// Richard Brent's cycle-finding Pollard-rho with Montgomery batched GCD (`m = 128`).
fn pollard_brent_u64(n: u64) -> u64 {
    if n & 1 == 0 {
        return 2;
    }
    let mont = Mont64::new(n);
    let mut c_raw = 1u64;
    loop {
        let c = mont.to_mont(c_raw);
        let mut y = mont.to_mont(2);
        let mut r = 1u64;
        let mut q = mont.one;
        let mut g = 1u64;
        let mut ys = y;
        let mut x = y;
        while g == 1 {
            x = y;
            for _ in 0..r {
                y = mont.add(mont.mul(y, y), c);
            }
            let mut k = 0u64;
            while k < r && g == 1 {
                ys = y;
                let batch = 128u64.min(r - k);
                for _ in 0..batch {
                    y = mont.add(mont.mul(y, y), c);
                    q = mont.mul(q, mont.sub_abs(x, y));
                }
                g = gcd_u64(q, n);
                k += batch;
            }
            r <<= 1;
        }
        if g == n {
            loop {
                ys = mont.add(mont.mul(ys, ys), c);
                g = gcd_u64(mont.sub_abs(x, ys), n);
                if g > 1 {
                    break;
                }
            }
        }
        if g > 1 && g < n {
            return g;
        }
        c_raw = c_raw.wrapping_add(1);
        if c_raw == n {
            c_raw = 1;
        }
    }
}

fn factor_u64(n: u64, out: &mut Vec<u64>) {
    if n <= 1 {
        return;
    }
    let mut stack = [0u64; 64];
    let mut sp = 1usize;
    stack[0] = n;
    while sp > 0 {
        sp -= 1;
        let cur = stack[sp];
        if cur <= 1 {
            continue;
        }
        if is_prime_u64(cur) {
            out.push(cur);
            continue;
        }
        let d = pollard_brent_u64(cur);
        stack[sp] = cur / d;
        sp += 1;
        stack[sp] = d;
        sp += 1;
    }
}

// ---------------------------------------------------------------------------
// Arbitrary-precision (> 2^64) fallback with Knuth-D, Brent Rho & Pocklington
// ---------------------------------------------------------------------------

struct MontBig<'a> {
    m: &'a [u64],
    n0i: u64,
    one: Vec<u64>,
    r2: Vec<u64>,
}

impl<'a> MontBig<'a> {
    fn new(n: &'a BigUint) -> Self {
        let m = &n.limbs;
        let k = m.len();
        let n0i = crate::montgomery::n0_inv(m[0]);
        let mut one = vec![0u64; k];
        let mut r2 = vec![0u64; k];
        crate::montgomery::mont_r_and_r2(&mut one, &mut r2, m);
        Self { m, n0i, one, r2 }
    }

    fn to_mont(&self, x: &BigUint, scratch: &mut [u64]) -> Vec<u64> {
        let r = if x.cmp_num_slice(self.m).is_lt() {
            x.clone()
        } else {
            x.div_rem(&BigUint {
                limbs: self.m.to_vec(),
            })
            .1
        };
        let mut padded = vec![0u64; self.m.len()];
        padded[..r.limbs.len()].copy_from_slice(&r.limbs);
        let mut out = vec![0u64; self.m.len()];
        crate::montgomery::mont_mul(&mut out, &padded, &self.r2, self.m, self.n0i, scratch);
        out
    }

    fn from_mont(&self, xm: &[u64], scratch: &mut [u64]) -> BigUint {
        let mut out = vec![0u64; self.m.len()];
        crate::montgomery::mont_from(&mut out, xm, self.m, self.n0i, scratch);
        trim_vec(&mut out);
        BigUint { limbs: out }
    }

    fn pow_mont(&self, base_mont: &[u64], exp: &BigUint, scratch: &mut [u64]) -> Vec<u64> {
        let k = self.m.len();
        let mut res = self.one.clone();
        let mut tmp = vec![0u64; k];
        for bit in (0..exp.bit_len()).rev() {
            crate::montgomery::mont_mul(&mut tmp, &res, &res, self.m, self.n0i, scratch);
            res.copy_from_slice(&tmp);
            if exp.bit(bit) {
                crate::montgomery::mont_mul(&mut tmp, &res, base_mont, self.m, self.n0i, scratch);
                res.copy_from_slice(&tmp);
            }
        }
        res
    }
}

fn gcd_big(mut a: BigUint, mut b: BigUint) -> BigUint {
    while !b.is_zero() {
        if let (Some(av), Some(bv)) = (a.to_u64(), b.to_u64()) {
            return BigUint::from_u64(gcd_u64(av, bv));
        }
        let r = a.div_rem(&b).1;
        a = b;
        b = r;
    }
    a
}

fn prime_big(n: &BigUint) -> bool {
    if let Some(v) = n.to_u64() {
        return is_prime_u64(v);
    }
    if !n.bit(0) {
        return false;
    }
    let one = BigUint::one();
    let minus = n.sub(&one);
    let mut twos = 0usize;
    while !minus.bit(twos) {
        twos += 1;
    }
    let odd = minus.shr_bits(twos);

    let ctx = MontBig::new(n);
    let k = ctx.m.len();
    let mut scratch = vec![0u64; k + 2];
    let mut tmp = vec![0u64; k];
    // `-1 mod N` in Montgomery space is `N - (R mod N)` (since `1_mont = R mod N != 0`).
    let mut minus_mont = vec![0u64; k];
    let mut borrow = 0u64;
    for i in 0..k {
        let (d1, b1) = ctx.m[i].overflowing_sub(ctx.one[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        minus_mont[i] = d2;
        borrow = u64::from(b1 | b2);
    }

    // 12-prime Miller-Rabin pre-filter in Montgomery space rejects >99.999999999999% of composites.
    for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let a_big = BigUint::from_u64(a);
        if a_big.cmp_num(n).is_ge() {
            continue;
        }
        let a_mont = ctx.to_mont(&a_big, &mut scratch);
        let mut x = ctx.pow_mont(&a_mont, &odd, &mut scratch);
        if x == ctx.one || x == minus_mont {
            continue;
        }
        let mut comp = true;
        for _ in 1..twos {
            crate::montgomery::mont_mul(&mut tmp, &x, &x, ctx.m, ctx.n0i, &mut scratch);
            x.copy_from_slice(&tmp);
            if x == minus_mont {
                comp = false;
                break;
            }
        }
        if comp {
            return false;
        }
    }

    // Exact Pocklington primality certificate via complete factorization of n - 1.
    let mut divisors = factorize(&minus);
    divisors.dedup();
    for q in divisors {
        let exp = minus.div_rem(&q).0;
        let mut a = BigUint::from_u64(2);
        loop {
            let a_mont = ctx.to_mont(&a, &mut scratch);
            if ctx.pow_mont(&a_mont, &minus, &mut scratch) != ctx.one {
                return false;
            }
            let x_mont = ctx.pow_mont(&a_mont, &exp, &mut scratch);
            let x = ctx.from_mont(&x_mont, &mut scratch);
            if !x.is_zero() && gcd_big(x.sub(&one), n.clone()) == one {
                break;
            }
            a = a.add(&one);
            if &a == n {
                return false;
            }
        }
    }
    true
}

fn divisor_big(n: &BigUint) -> BigUint {
    if let Some(v) = n.to_u64() {
        return BigUint::from_u64(pollard_brent_u64(v));
    }
    let one = BigUint::one();
    let ctx = MontBig::new(n);
    let k = ctx.m.len();
    let mut scratch = vec![0u64; k + 2];
    let mut tmp = vec![0u64; k];
    let mut diff = vec![0u64; k];
    let mut c_mont = ctx.one.clone();
    let two_mont = ctx.to_mont(&BigUint::from_u64(2), &mut scratch);

    loop {
        let step_mont = |v: &mut [u64], tmp: &mut [u64], scratch: &mut [u64]| {
            crate::montgomery::mont_mul(tmp, v, v, ctx.m, ctx.n0i, scratch);
            crate::montgomery::mont_add(v, tmp, &c_mont, ctx.m);
        };
        let mut y = two_mont.clone();
        let mut r = 1usize;
        let mut q = ctx.one.clone();
        let mut g = one.clone();
        let mut ys = y.clone();
        let mut x = y.clone();
        while g == one {
            x.copy_from_slice(&y);
            for _ in 0..r {
                step_mont(&mut y, &mut tmp, &mut scratch);
            }
            let mut idx = 0usize;
            while idx < r && g == one {
                ys.copy_from_slice(&y);
                let batch = 32usize.min(r - idx);
                for _ in 0..batch {
                    step_mont(&mut y, &mut tmp, &mut scratch);
                    crate::montgomery::limbs_abs_diff(&mut diff, &x, &y);
                    crate::montgomery::mont_mul(&mut tmp, &q, &diff, ctx.m, ctx.n0i, &mut scratch);
                    q.copy_from_slice(&tmp);
                }
                let mut q_limbs = q.clone();
                trim_vec(&mut q_limbs);
                g = gcd_big(BigUint { limbs: q_limbs }, n.clone());
                idx += batch;
            }
            r <<= 1;
        }
        if &g == n {
            loop {
                step_mont(&mut ys, &mut tmp, &mut scratch);
                crate::montgomery::limbs_abs_diff(&mut diff, &x, &ys);
                let mut d_limbs = diff.clone();
                trim_vec(&mut d_limbs);
                g = gcd_big(BigUint { limbs: d_limbs }, n.clone());
                if g != one {
                    break;
                }
            }
        }
        if g != one && &g != n {
            return g;
        }
        crate::montgomery::mont_add(&mut tmp, &c_mont, &ctx.one, ctx.m);
        if tmp.iter().all(|&w| w == 0) {
            c_mont.copy_from_slice(&ctx.one);
        } else {
            c_mont.copy_from_slice(&tmp);
        }
    }
}

const SMALL_PRIMES: [u64; 25] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

/// Factor zero and one as empty products in the GNU command's notation.
pub fn factorize(n: &BigUint) -> Vec<BigUint> {
    let mut out = Vec::new();
    if n.is_zero() {
        return out;
    }
    let mut n = n.clone();
    let mut small_u64 = Vec::new();
    for p in SMALL_PRIMES {
        loop {
            let (q, r) = n.div_rem_u64(p);
            if r != 0 {
                break;
            }
            small_u64.push(p);
            n = q;
        }
    }
    if let Some(v) = n.to_u64() {
        factor_u64(v, &mut small_u64);
        small_u64.sort_unstable();
        out.reserve(small_u64.len());
        for p in small_u64 {
            out.push(BigUint::from_u64(p));
        }
        return out;
    }

    for p in small_u64 {
        out.push(BigUint::from_u64(p));
    }
    let mut work = vec![n];
    while let Some(cur) = work.pop() {
        if let Some(v) = cur.to_u64() {
            let mut sub = Vec::new();
            factor_u64(v, &mut sub);
            for p in sub {
                out.push(BigUint::from_u64(p));
            }
            continue;
        }
        if prime_big(&cur) {
            out.push(cur);
            continue;
        }
        let d = divisor_big(&cur);
        work.push(cur.div_rem(&d).0);
        work.push(d);
    }
    out.sort_unstable_by(BigUint::cmp_num);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knuth_div_karatsuba_pow10_and_isqrt_exact() {
        // Test multi-limb Knuth Algorithm D division (including D3 qhat add-back boundary cases)
        let a = BigUint::pow10(250).add(&BigUint::from_u128(987_654_321_123_456_789));
        let b = BigUint::pow10(95).add(&BigUint::from_u128(314_159_265_358_979_323));
        let (q, r) = a.div_rem(&b);
        assert!(r.cmp_num(&b) == Ordering::Less);
        assert_eq!(q.mul(&b).add(&r), a);

        // Karatsuba threshold (>32 u64 limbs = >616 decimal digits)
        let k1 = BigUint::pow10(800).sub(&BigUint::from_u64(7));
        let k2 = BigUint::pow10(750).add(&BigUint::from_u64(13));
        let prod = k1.mul(&k2);
        let (q_back, r_back) = prod.div_rem(&k2);
        assert_eq!(q_back, k1);
        assert!(r_back.is_zero());

        // Large isqrt exact floor verification: s^2 <= n < (s + 1)^2
        let n_sq = BigUint::pow10(300).add(&BigUint::pow10(150)).add(&BigUint::from_u64(42));
        let s = n_sq.isqrt();
        let s_plus_1 = s.add(&BigUint::one());
        assert!(s.mul(&s).cmp_num(&n_sq) != Ordering::Greater);
        assert!(s_plus_1.mul(&s_plus_1).cmp_num(&n_sq) == Ordering::Greater);
    }

    #[test]
    fn mont64_and_big_factorize() {
        // Zero and one -> empty factor list
        assert!(factorize(&BigUint::zero()).is_empty());
        assert!(factorize(&BigUint::one()).is_empty());

        // Large 64-bit prime near 2^64 - 59 (18446744073709551557)
        let p64 = BigUint::from_u64(18_446_744_073_709_551_557);
        assert_eq!(factorize(&p64), vec![p64]);

        // Semiprime 64-bit product of two ~32-bit primes: 4294967291 * 4294967279
        let semi64 = BigUint::from_u64(4_294_967_291u64 * 4_294_967_279u64);
        assert_eq!(
            factorize(&semi64),
            vec![
                BigUint::from_u64(4_294_967_279),
                BigUint::from_u64(4_294_967_291)
            ]
        );

        // > 2^64 composite: (2^61 - 1) * 1_000_003
        let m61 = (1u64 << 61) - 1;
        let big = BigUint::from_u128(u128::from(m61) * 1_000_003u128);
        assert_eq!(
            factorize(&big),
            vec![BigUint::from_u64(1_000_003), BigUint::from_u64(m61)]
        );
    }
}
