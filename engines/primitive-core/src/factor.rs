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

    pub fn cmp_num(&self, other: &Self) -> Ordering {
        cmp_slices(&self.limbs, &other.limbs)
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

    /// Knuth Algorithm D (TAOCP Vol. 2, §4.3.1) in base 2^32 over little-endian `u64` limbs.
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

        let u_raw = limbs_to_u32(&self.limbs);
        let v_raw = limbs_to_u32(&d.limbs);
        let n = v_raw.len();
        debug_assert!(n >= 2);
        let m = u_raw.len() - n;

        // D1. Normalize so v[n - 1] >= 2^31.
        let shift = v_raw[n - 1].leading_zeros();
        let mut v = vec![0u32; n];
        let mut u = vec![0u32; u_raw.len() + 1];
        if shift == 0 {
            v.copy_from_slice(&v_raw);
            u[..u_raw.len()].copy_from_slice(&u_raw);
        } else {
            let mut carry = 0u32;
            for i in 0..n {
                v[i] = (v_raw[i] << shift) | carry;
                carry = v_raw[i] >> (32 - shift);
            }
            carry = 0;
            for i in 0..u_raw.len() {
                u[i] = (u_raw[i] << shift) | carry;
                carry = u_raw[i] >> (32 - shift);
            }
            u[u_raw.len()] = carry;
        }

        let mut q = vec![0u32; m + 1];
        let v1 = u64::from(v[n - 1]);
        let v2 = u64::from(v[n - 2]);

        for j in (0..=m).rev() {
            let u_hi = u64::from(u[j + n]);
            let u_lo = u64::from(u[j + n - 1]);
            let u_2 = u64::from(u[j + n - 2]);
            let num = (u_hi << 32) | u_lo;
            let (mut qhat, mut rhat) = if u_hi >= v1 {
                ((1u64 << 32) - 1, u_lo + v1)
            } else {
                (num / v1, num % v1)
            };
            while rhat < (1u64 << 32) && qhat * v2 > (rhat << 32) + u_2 {
                qhat -= 1;
                rhat += v1;
            }

            // D4. Multiply and subtract qhat * v from u[j..=j + n].
            let mut k_carry = 0i128;
            for i in 0..n {
                let p = i128::from(qhat) * i128::from(v[i]);
                let t = i128::from(u[j + i]) - (p & 0xffff_ffff) - k_carry;
                u[j + i] = t as u32;
                k_carry = (p >> 32) - (t >> 32);
            }
            let t = i128::from(u[j + n]) - k_carry;
            u[j + n] = t as u32;

            // D5 & D6. Add back on negative remainder.
            q[j] = if t < 0 {
                let mut c = 0u64;
                for i in 0..n {
                    let s = u64::from(u[j + i]) + u64::from(v[i]) + c;
                    u[j + i] = s as u32;
                    c = s >> 32;
                }
                u[j + n] = u[j + n].wrapping_add(c as u32);
                (qhat - 1) as u32
            } else {
                qhat as u32
            };
        }

        // D8. Unnormalize remainder u[0..n] >> shift.
        if shift != 0 {
            let mut carry = 0u32;
            for i in (0..n).rev() {
                let cur = u[i];
                u[i] = (cur >> shift) | carry;
                carry = cur << (32 - shift);
            }
        }
        (u32_to_biguint(&q), u32_to_biguint(&u[..n]))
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

fn limbs_to_u32(limbs: &[u64]) -> Vec<u32> {
    let mut out = Vec::with_capacity(limbs.len() * 2);
    for &w in limbs {
        out.push(w as u32);
        out.push((w >> 32) as u32);
    }
    while matches!(out.last(), Some(&0)) {
        out.pop();
    }
    out
}

fn u32_to_biguint(digits: &[u32]) -> BigUint {
    let mut limbs = Vec::with_capacity(digits.len().div_ceil(2));
    let mut i = 0;
    while i < digits.len() {
        let lo = u64::from(digits[i]);
        let hi = if i + 1 < digits.len() {
            u64::from(digits[i + 1])
        } else {
            0
        };
        limbs.push(lo | (hi << 32));
        i += 2;
    }
    trim_vec(&mut limbs);
    BigUint { limbs }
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

/// Deterministic 7-base Sinclair (2011) Miller-Rabin primality test for all `n < 2^64`.
fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n == 2 || n == 3 || n == 5 || n == 7 {
        return true;
    }
    if n % 2 == 0 || n % 3 == 0 || n % 5 == 0 || n % 7 == 0 {
        return false;
    }
    if n < 121 {
        return true;
    }
    let mont = Mont64::new(n);
    let d_all = n - 1;
    let twos = d_all.trailing_zeros();
    let odd = d_all >> twos;
    let minus_one = mont.n - mont.one;

    for a in [2u64, 325, 9375, 28178, 450775, 9780504, 1_795_265_022] {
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

fn product_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    if let (Some(av), Some(bv), Some(mv)) = (a.to_u128(), b.to_u128(), n.to_u128())
        && let Some(p) = av.checked_mul(bv)
    {
        return BigUint::from_u128(p % mv);
    }
    a.mul(b).div_rem(n).1
}

fn pow_mod(base: &BigUint, exp: &BigUint, n: &BigUint) -> BigUint {
    let mut a = base.div_rem(n).1;
    let mut result = BigUint::one();
    for bit in 0..exp.bit_len() {
        if exp.bit(bit) {
            result = product_mod(&result, &a, n);
        }
        a = product_mod(&a, &a, n);
    }
    result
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
    let one = BigUint::one();
    let minus = n.sub(&one);
    let mut twos = 0usize;
    while !minus.bit(twos) {
        twos += 1;
    }
    let odd = minus.shr_bits(twos);

    // 12-prime Miller-Rabin pre-filter rejects >99.999999999999% of composites before Pocklington.
    for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let a_big = BigUint::from_u64(a).div_rem(n).1;
        if a_big.is_zero() {
            continue;
        }
        let mut x = pow_mod(&a_big, &odd, n);
        if x == one || x == minus {
            continue;
        }
        let mut comp = true;
        for _ in 1..twos {
            x = product_mod(&x, &x, n);
            if x == minus {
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
            if pow_mod(&a, &minus, n) != one {
                return false;
            }
            let x = pow_mod(&a, &exp, n);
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
    let mut constant = one.clone();
    loop {
        let step = |x: &BigUint| {
            let r = product_mod(x, x, n).add(&constant);
            if r.cmp_num(n).is_lt() { r } else { r.sub(n) }
        };
        let mut y = BigUint::from_u64(2);
        let mut r = 1usize;
        let mut q = one.clone();
        let mut g = one.clone();
        let mut ys = y.clone();
        let mut x = y.clone();
        while g == one {
            x = y.clone();
            for _ in 0..r {
                y = step(&y);
            }
            let mut k = 0usize;
            while k < r && g == one {
                ys = y.clone();
                let batch = 32usize.min(r - k);
                for _ in 0..batch {
                    y = step(&y);
                    let diff = if x.cmp_num(&y).is_lt() {
                        y.sub(&x)
                    } else {
                        x.sub(&y)
                    };
                    q = product_mod(&q, &diff, n);
                }
                g = gcd_big(q.clone(), n.clone());
                k += batch;
            }
            r <<= 1;
        }
        if &g == n {
            loop {
                ys = step(&ys);
                let diff = if x.cmp_num(&ys).is_lt() {
                    ys.sub(&x)
                } else {
                    x.sub(&ys)
                };
                g = gcd_big(diff, n.clone());
                if g != one {
                    break;
                }
            }
        }
        if g != one && &g != n {
            return g;
        }
        constant = constant.add(&one);
        if &constant == n {
            constant = one.clone();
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
