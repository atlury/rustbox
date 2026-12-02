// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::archive_net_awk::awk_substr_span;
use rustbox_sys::Sys;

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

fn sin_f64(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    let two_pi = 2.0 * core::f64::consts::PI;
    let mut r = x - floor_f64(x / two_pi) * two_pi;
    if r > core::f64::consts::PI {
        r -= two_pi;
    }
    let r2 = r * r;
    let mut term = r;
    let mut sum = r;
    for n in 1..20 {
        term *= -r2 / (((2 * n) * (2 * n + 1)) as f64);
        sum += term;
        if term.abs() < 1e-17 {
            break;
        }
    }
    sum
}

fn cos_f64(x: f64) -> f64 {
    sin_f64(x + core::f64::consts::FRAC_PI_2)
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
    if x > 0.0 {
        atan_f64(y / x)
    } else if x < 0.0 {
        if y >= 0.0 {
            atan_f64(y / x) + core::f64::consts::PI
        } else {
            atan_f64(y / x) - core::f64::consts::PI
        }
    } else if y > 0.0 {
        core::f64::consts::FRAC_PI_2
    } else if y < 0.0 {
        -core::f64::consts::FRAC_PI_2
    } else {
        0.0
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

// --- Arbitrary-precision exact integer (base 10 digits LSB-first) for `-M` ---

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigInt {
    neg: bool,
    digits: Vec<u8>,
}

impl BigInt {
    fn from_i128(v: i128) -> Self {
        if v == 0 {
            return Self { neg: false, digits: vec![0] };
        }
        let neg = v < 0;
        let mut x = v.unsigned_abs();
        let mut digits = Vec::new();
        while x > 0 {
            digits.push((x % 10) as u8);
            x /= 10;
        }
        Self { neg, digits }
    }

    fn trim(&mut self) {
        while self.digits.len() > 1 && *self.digits.last().unwrap() == 0 {
            self.digits.pop();
        }
        if self.digits.len() == 1 && self.digits[0] == 0 {
            self.neg = false;
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.digits.len() + 1);
        if self.neg && !(self.digits.len() == 1 && self.digits[0] == 0) {
            out.push(b'-');
        }
        for &d in self.digits.iter().rev() {
            out.push(b'0' + d);
        }
        out
    }

    fn to_f64(&self) -> f64 {
        let mut acc = 0.0f64;
        for &d in self.digits.iter().rev() {
            acc = acc * 10.0 + d as f64;
        }
        if self.neg { -acc } else { acc }
    }

    fn cmp_abs(&self, other: &Self) -> core::cmp::Ordering {
        if self.digits.len() != other.digits.len() {
            return self.digits.len().cmp(&other.digits.len());
        }
        for (&a, &b) in self.digits.iter().rev().zip(other.digits.iter().rev()) {
            if a != b {
                return a.cmp(&b);
            }
        }
        core::cmp::Ordering::Equal
    }

    fn add_abs(a: &[u8], b: &[u8]) -> Vec<u8> {
        let len = a.len().max(b.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry = 0u8;
        for i in 0..len {
            let s = a.get(i).copied().unwrap_or(0) + b.get(i).copied().unwrap_or(0) + carry;
            out.push(s % 10);
            carry = s / 10;
        }
        if carry > 0 {
            out.push(carry);
        }
        out
    }

    fn sub_abs(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(a.len());
        let mut borrow = 0i8;
        for i in 0..a.len() {
            let av = a[i] as i8 - borrow;
            let bv = b.get(i).copied().unwrap_or(0) as i8;
            if av < bv {
                out.push((av + 10 - bv) as u8);
                borrow = 1;
            } else {
                out.push((av - bv) as u8);
                borrow = 0;
            }
        }
        out
    }

    fn add(&self, rhs: &Self) -> Self {
        let mut res = if self.neg == rhs.neg {
            Self { neg: self.neg, digits: Self::add_abs(&self.digits, &rhs.digits) }
        } else {
            match self.cmp_abs(rhs) {
                core::cmp::Ordering::Greater => {
                    Self { neg: self.neg, digits: Self::sub_abs(&self.digits, &rhs.digits) }
                }
                core::cmp::Ordering::Less => {
                    Self { neg: rhs.neg, digits: Self::sub_abs(&rhs.digits, &self.digits) }
                }
                core::cmp::Ordering::Equal => Self::from_i128(0),
            }
        };
        res.trim();
        res
    }

    fn sub(&self, rhs: &Self) -> Self {
        let mut neg_rhs = rhs.clone();
        neg_rhs.neg = !neg_rhs.neg;
        neg_rhs.trim();
        self.add(&neg_rhs)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let mut acc = vec![0u16; self.digits.len() + rhs.digits.len()];
        for (i, &a) in self.digits.iter().enumerate() {
            let mut carry = 0u16;
            for (j, &b) in rhs.digits.iter().enumerate() {
                let v = acc[i + j] + (a as u16) * (b as u16) + carry;
                acc[i + j] = v % 10;
                carry = v / 10;
            }
            if carry > 0 {
                acc[i + rhs.digits.len()] += carry;
            }
        }
        let mut res = Self {
            neg: self.neg ^ rhs.neg,
            digits: acc.into_iter().map(|d| d as u8).collect(),
        };
        res.trim();
        res
    }

    fn pow_u32(&self, mut exp: u32) -> Self {
        let mut base = self.clone();
        let mut res = Self::from_i128(1);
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
    Match,
}

#[derive(Clone)]
enum ReAst {
    Empty,
    Byte(u8),
    Any,
    Class(Bitmap256),
    AnchorStart,
    AnchorEnd,
    WordStart,
    WordEnd,
    WordBound(bool),
    Seq(Vec<ReAst>),
    Alt(Vec<ReAst>),
    Group(usize, Box<ReAst>),
    Repeat { inner: Box<ReAst>, min: usize, max: Option<usize> },
}

#[derive(Clone)]
struct AwkRegex {
    insts: Vec<NfaInst>,
    start_pc: usize,
    num_groups: usize,
    anchored_start: bool,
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
}

impl<'a> ReParser<'a> {
    fn parse_alt(&mut self) -> Result<ReAst, ()> {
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

    fn parse_seq(&mut self) -> Result<ReAst, ()> {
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

    fn parse_quantifiers(&mut self, mut atom: ReAst) -> Result<ReAst, ()> {
        loop {
            match self.pat.get(self.pos) {
                Some(&b'*') => {
                    self.pos += 1;
                    atom = ReAst::Repeat { inner: Box::new(atom), min: 0, max: None };
                }
                Some(&b'+') => {
                    self.pos += 1;
                    atom = ReAst::Repeat { inner: Box::new(atom), min: 1, max: None };
                }
                Some(&b'?') => {
                    self.pos += 1;
                    atom = ReAst::Repeat { inner: Box::new(atom), min: 0, max: Some(1) };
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
                                return Err(());
                            }
                        }
                        atom = ReAst::Repeat { inner: Box::new(atom), min, max };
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

    fn parse_escape_byte(&mut self) -> Result<ReAst, ()> {
        if self.pos >= self.pat.len() {
            return Err(());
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
            b'<' => ReAst::WordStart,
            b'>' => ReAst::WordEnd,
            b's' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"space");
                ReAst::Class(bm)
            }
            b'S' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"space");
                bm.invert();
                ReAst::Class(bm)
            }
            b'w' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"alnum");
                bm.set(b'_');
                ReAst::Class(bm)
            }
            b'W' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"alnum");
                bm.set(b'_');
                bm.invert();
                ReAst::Class(bm)
            }
            b'd' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"digit");
                ReAst::Class(bm)
            }
            b'D' => {
                let mut bm = Bitmap256::empty();
                add_posix_class(&mut bm, b"digit");
                bm.invert();
                ReAst::Class(bm)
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

    fn parse_class(&mut self) -> Result<ReAst, ()> {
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
                if neg {
                    bm.invert();
                }
                return Ok(ReAst::Class(bm));
            }
            first = false;
            if b == b'[' && self.pat.get(self.pos + 1) == Some(&b':') {
                if let Some(rel_end) = self.pat[self.pos + 2..].windows(2).position(|w| w == b":]") {
                    let cls_name = &self.pat[self.pos + 2..self.pos + 2 + rel_end];
                    if add_posix_class(&mut bm, cls_name) {
                        self.pos += 2 + rel_end + 2;
                        continue;
                    }
                }
            }
            let ch = if b == b'\\' && self.pos + 1 < self.pat.len() {
                self.pos += 1;
                let esc = self.pat[self.pos];
                self.pos += 1;
                match esc {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    b'f' => 0x0c,
                    b'v' => 0x0b,
                    b'a' => 0x07,
                    b'b' => 0x08,
                    _ => esc,
                }
            } else {
                self.pos += 1;
                b
            };
            if self.pat.get(self.pos) == Some(&b'-')
                && self.pat.get(self.pos + 1).is_some_and(|&nxt| nxt != b']')
            {
                let lo = ch;
                self.pos += 1; // consume '-'
                let hi = if self.pat[self.pos] == b'\\' && self.pos + 1 < self.pat.len() {
                    self.pos += 1;
                    let esc = self.pat[self.pos];
                    self.pos += 1;
                    match esc {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        _ => esc,
                    }
                } else {
                    let c = self.pat[self.pos];
                    self.pos += 1;
                    c
                };
                if lo > hi {
                    return Err(());
                }
                for c in lo..=hi {
                    bm.set(c);
                }
                continue;
            }
            bm.set(ch);
        }
        Err(())
    }

    fn parse_atom(&mut self) -> Result<ReAst, ()> {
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
                if self.pat.get(self.pos) != Some(&b')') {
                    return Err(());
                }
                self.pos += 1;
                Ok(ReAst::Group(gid, Box::new(inner)))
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
        ReAst::Group(_, inner) => ast_anchored_start(inner),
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
        ReAst::Class(bm) => {
            let mut bm2 = bm.clone();
            if ignore_case {
                bm2.fold_ascii_case();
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
        ReAst::Group(gid, inner) => {
            let s_end = insts.len();
            insts.push(NfaInst::Save(*gid * 2 + 1, next_pc));
            let mid = compile_ast_into(inner, insts, s_end, ignore_case);
            let s_start = insts.len();
            insts.push(NfaInst::Save(*gid * 2, mid));
            s_start
        }
        ReAst::Repeat { inner, min, max } => {
            let mut cur = next_pc;
            if let Some(mx) = max {
                for _ in (*min)..(*mx) {
                    let body = compile_ast_into(inner, insts, cur, ignore_case);
                    let sp = insts.len();
                    insts.push(NfaInst::Split(body, cur));
                    cur = sp;
                }
            } else {
                // Infinite upper bound: inner*
                let sp = insts.len();
                insts.push(NfaInst::Split(0, cur)); // patch 0 below
                let body = compile_ast_into(inner, insts, sp, ignore_case);
                if let NfaInst::Split(ref mut a, _) = insts[sp] {
                    *a = body;
                }
                cur = sp;
            }
            for _ in 0..(*min) {
                cur = compile_ast_into(inner, insts, cur, ignore_case);
            }
            cur
        }
    }
}

impl AwkRegex {
    fn compile(pat: &[u8], ignore_case: bool) -> Result<Self, ()> {
        let mut p = ReParser { pat, pos: 0, next_group: 0 };
        let ast = p.parse_alt()?;
        if p.pos != pat.len() {
            return Err(());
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
            ignore_case,
        })
    }

    fn find_next_captures(
        &self,
        hay: &[u8],
        start_from: usize,
        need_caps: bool,
    ) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
        if start_from > hay.len() {
            return None;
        }
        if self.anchored_start && start_from > 0 {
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
            slots: Vec<usize>,
        }

        let n_inst = self.insts.len();
        let mut visited_gen = vec![0u32; n_inst];
        let mut cur_gen = 1u32;
        let mut cur: Vec<Thread> = Vec::new();
        let mut nxt: Vec<Thread> = Vec::new();

        let mut best: Option<(usize, usize, Vec<usize>)> = None;

        let push_eps = |start_pc: usize,
                        start_pos: usize,
                        pos: usize,
                        slots: Vec<usize>,
                        out: &mut Vec<Thread>,
                        visited_gen: &mut [u32],
                        gen_id: u32,
                        best: &mut Option<(usize, usize, Vec<usize>)>| {
            let mut stack = vec![(start_pc, slots)];
            while let Some((pc, mut sl)) = stack.pop() {
                if visited_gen[pc] == gen_id {
                    continue;
                }
                visited_gen[pc] = gen_id;
                match &self.insts[pc] {
                    NfaInst::Split(a, b) => {
                        stack.push((*b, sl.clone()));
                        stack.push((*a, sl));
                    }
                    NfaInst::Save(slot, next) => {
                        if *slot < sl.len() {
                            sl[*slot] = pos;
                        }
                        stack.push((*next, sl));
                    }
                    NfaInst::AnchorStart(next) => {
                        if pos == 0 {
                            stack.push((*next, sl));
                        }
                    }
                    NfaInst::AnchorEnd(next) => {
                        if pos == hay.len() {
                            stack.push((*next, sl));
                        }
                    }
                    NfaInst::WordStart(next) => {
                        let prev_w = pos > 0 && is_word_byte(hay[pos - 1]);
                        let next_w = pos < hay.len() && is_word_byte(hay[pos]);
                        if !prev_w && next_w {
                            stack.push((*next, sl));
                        }
                    }
                    NfaInst::WordEnd(next) => {
                        let prev_w = pos > 0 && is_word_byte(hay[pos - 1]);
                        let next_w = pos < hay.len() && is_word_byte(hay[pos]);
                        if prev_w && !next_w {
                            stack.push((*next, sl));
                        }
                    }
                    NfaInst::WordBound(want_bound, next) => {
                        let prev_w = pos > 0 && is_word_byte(hay[pos - 1]);
                        let next_w = pos < hay.len() && is_word_byte(hay[pos]);
                        if (prev_w != next_w) == *want_bound {
                            stack.push((*next, sl));
                        }
                    }
                    NfaInst::Match => {
                        let take = match best {
                            None => true,
                            Some((bs, be, _)) => start_pos < *bs || (start_pos == *bs && pos > *be),
                        };
                        if take {
                            *best = Some((start_pos, pos, sl));
                        }
                    }
                    NfaInst::Byte(_, _) | NfaInst::Any(_) | NfaInst::Class(_, _) => {
                        out.push(Thread { pc, start: start_pos, slots: sl });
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
            let best_start = best.as_ref().map(|b| b.0);
            let mut stepped = Vec::new();
            for t in cur.drain(..) {
                if let Some(bs) = best_start {
                    if t.start > bs {
                        continue;
                    }
                }
                push_eps(t.pc, t.start, pos, t.slots, &mut stepped, &mut visited_gen, cur_gen, &mut best);
            }
            if best.is_none() && (!self.anchored_start || pos == 0) {
                let init_slots = if num_slots > 0 {
                    vec![usize::MAX; num_slots]
                } else {
                    Vec::new()
                };
                push_eps(self.start_pc, pos, pos, init_slots, &mut stepped, &mut visited_gen, cur_gen, &mut best);
            }

            if pos == max_pos || (stepped.is_empty() && (best.is_some() || self.anchored_start)) {
                break;
            }
            if pos < max_pos {
                let b = hay[pos];
                nxt.clear();
                let best_start = best.as_ref().map(|x| x.0);
                for t in stepped {
                    if let Some(bs) = best_start {
                        if t.start > bs {
                            continue;
                        }
                    }
                    match &self.insts[t.pc] {
                        NfaInst::Byte(eb, next) if *eb == b => {
                            nxt.push(Thread { pc: *next, start: t.start, slots: t.slots });
                        }
                        NfaInst::Any(next) => {
                            nxt.push(Thread { pc: *next, start: t.start, slots: t.slots });
                        }
                        NfaInst::Class(bm, next) if bm.contains(b) => {
                            nxt.push(Thread { pc: *next, start: t.start, slots: t.slots });
                        }
                        _ => {}
                    }
                }
                core::mem::swap(&mut cur, &mut nxt);
            }
        }

        best.map(|(st, en, slots)| {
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

#[derive(Clone, Debug, PartialEq)]
enum TokKind {
    Ident(Vec<u8>),
    Str(Vec<u8>),
    Num(Vec<u8>),
    AtLoad,
    KwBegin,
    KwEnd,
    KwIf,
    KwElse,
    KwWhile,
    KwDo,
    KwFor,
    KwIn,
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
    start: usize,
    #[allow(dead_code)]
    end: usize,
}

fn parse_escaped_string(src: &[u8], i: &mut usize) -> Vec<u8> {
    let mut out = Vec::new();
    while *i < src.len() {
        let b = src[*i];
        if b == b'"' {
            *i += 1;
            return out;
        }
        if b == b'\\' && *i + 1 < src.len() {
            let nxt = src[*i + 1];
            match nxt {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'v' => out.push(0x0b),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'/' => out.push(b'/'),
                b'\n' => {
                    *i += 2;
                    continue;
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
                    out.push(v);
                    continue;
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
                    continue;
                }
                _ => out.push(nxt),
            }
            *i += 2;
        } else {
            out.push(b);
            *i += 1;
        }
    }
    out
}

fn scan_regex_bytes(src: &[u8], start_after_slash: usize) -> Option<(Vec<u8>, usize)> {
    let mut i = start_after_slash;
    let mut out = Vec::new();
    let mut in_brack = 0usize;
    let mut b_index = 0usize;
    while i < src.len() {
        let b = src[i];
        if b == b'\\' && i + 1 < src.len() {
            let nxt = src[i + 1];
            if nxt == b'\r' && src.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if nxt == b'\n' {
                i += 2;
                continue;
            }
            if nxt == b'/' {
                out.push(b'/');
            } else {
                out.push(b'\\');
                out.push(nxt);
            }
            i += 2;
            continue;
        }
        if b == b'[' {
            if src.get(i + 1) == Some(&b':') || in_brack == 0 {
                in_brack += 1;
                if in_brack == 1 {
                    b_index = out.len();
                }
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b']' {
            if in_brack > 0 {
                let cur_idx = out.len();
                if !(cur_idx == b_index + 1 || (cur_idx == b_index + 2 && out.last() == Some(&b'^'))) {
                    in_brack -= 1;
                }
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && in_brack == 0 {
            return Some((out, i + 1));
        }
        if b == b'\n' {
            return None;
        }
        out.push(b);
        i += 1;
    }
    None
}

fn tokenize(src: &[u8]) -> Result<Vec<Tok>, (usize, usize, bool)> {
    let mut out: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize;

    while i < src.len() {
        let b = src[i];
        let col = i - line_start;
        if b == 0 {
            return Err((line, col, true));
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < src.len() && src[i + 1] == b'\n' {
            i += 2;
            line += 1;
            line_start = i;
            continue;
        }
        if b == b'#' {
            while i < src.len() && src[i] != b'\n' {
                if src[i] == 0 {
                    return Err((line, i - line_start, true));
                }
                i += 1;
            }
            continue;
        }
        if b == b'\n' {
            out.push(Tok { kind: TokKind::Newline, line, col, start: i, end: i + 1 });
            i += 1;
            line += 1;
            line_start = i;
            continue;
        }
        if b == b'@' && src[i..].starts_with(b"@load") {
            out.push(Tok { kind: TokKind::AtLoad, line, col, start: i, end: i + 5 });
            i += 5;
            continue;
        }
        if b == b'"' {
            let st = i;
            i += 1;
            let s = parse_escaped_string(src, &mut i);
            out.push(Tok { kind: TokKind::Str(s), line, col, start: st, end: i });
            continue;
        }
        if b.is_ascii_digit() || (b == b'.' && src.get(i + 1).is_some_and(|c| c.is_ascii_digit())) {
            let s = i;
            if b == b'0' && matches!(src.get(i + 1), Some(b'x' | b'X')) {
                i += 2;
                while i < src.len() && src[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < src.len() && (src[i].is_ascii_digit() || src[i] == b'.') {
                    i += 1;
                }
                if i < src.len() && matches!(src[i], b'e' | b'E') {
                    i += 1;
                    if i < src.len() && matches!(src[i], b'+' | b'-') {
                        i += 1;
                    }
                    while i < src.len() && src[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            out.push(Tok { kind: TokKind::Num(src[s..i].to_vec()), line, col, start: s, end: i });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let s = i;
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                i += 1;
            }
            let w = &src[s..i];
            let kind = match w {
                b"BEGIN" => TokKind::KwBegin,
                b"END" => TokKind::KwEnd,
                b"if" => TokKind::KwIf,
                b"else" => TokKind::KwElse,
                b"while" => TokKind::KwWhile,
                b"do" => TokKind::KwDo,
                b"for" => TokKind::KwFor,
                b"in" => TokKind::KwIn,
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
            out.push(Tok { kind, line, col, start: s, end: i });
            continue;
        }
        let st = i;
        let two = src.get(i..i + 2);
        let kind = match two {
            Some(b"++") => { i += 2; TokKind::PlusPlus }
            Some(b"--") => { i += 2; TokKind::MinusMinus }
            Some(b"+=") => { i += 2; TokKind::PlusAssign }
            Some(b"-=") => { i += 2; TokKind::MinusAssign }
            Some(b"*=") => { i += 2; TokKind::MulAssign }
            Some(b"/=") => { i += 2; TokKind::DivAssign }
            Some(b"%=") => { i += 2; TokKind::ModAssign }
            Some(b"^=") => { i += 2; TokKind::PowAssign }
            Some(b"||") => { i += 2; TokKind::OrOr }
            Some(b"&&") => { i += 2; TokKind::AndAnd }
            Some(b"==") => { i += 2; TokKind::EqEq }
            Some(b"!=") => { i += 2; TokKind::Ne }
            Some(b"<=") => { i += 2; TokKind::Le }
            Some(b">=") => { i += 2; TokKind::Ge }
            Some(b">>") => { i += 2; TokKind::Append }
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
                    b'^' => TokKind::Caret,
                    b'!' => TokKind::Bang,
                    other => TokKind::Unknown(other),
                }
            }
        };
        out.push(Tok { kind, line, col, start: st, end: i });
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
const SYM_IGNORECASE: usize = 14;
const SYM_LINT: usize = 15;
const SYM_BINMODE: usize = 16;
const SYM_RT: usize = 17;
const SYM_BUILTIN_SCALAR_END: usize = 18;

const SYM_ARGV: usize = 18;
const SYM_ENVIRON: usize = 19;
const SYM_PROCINFO: usize = 20;
const SYM_BUILTIN_ARRAY_END: usize = 21;

const SPECIAL_POSIX_RESERVED: &[&[u8]] = &[
    b"ARGC", b"ARGIND", b"ARGV", b"BINMODE", b"CONVFMT", b"ENVIRON", b"ERRNO",
    b"FIELDWIDTHS", b"FILENAME", b"FNR", b"FPAT", b"FS", b"FUNCTAB", b"IGNORECASE",
    b"LINT", b"NF", b"NR", b"OFMT", b"OFS", b"ORS", b"PREC", b"PROCINFO",
    b"RLENGTH", b"ROUNDMODE", b"RS", b"RSTART", b"RT", b"SUBSEP", b"SYMTAB", b"TEXTDOMAIN",
];

struct SymTable {
    map: BTreeMap<Vec<u8>, usize>,
    names: Vec<Vec<u8>>,
}

impl SymTable {
    fn new() -> Self {
        let mut t = Self { map: BTreeMap::new(), names: Vec::new() };
        let builtins: &[&[u8]] = &[
            b"NR", b"FNR", b"NF", b"FILENAME", b"FS", b"OFS", b"ORS", b"OFMT",
            b"CONVFMT", b"SUBSEP", b"RS", b"RSTART", b"RLENGTH", b"ARGC",
            b"IGNORECASE", b"LINT", b"BINMODE", b"RT",
            b"ARGV", b"ENVIRON", b"PROCINFO",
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
}

#[derive(Clone)]
enum Expr {
    Num(f64, Option<BigInt>),
    Str(Vec<u8>),
    Regex(Vec<u8>),
    Var(usize),
    Field(Box<Expr>),
    Idx(usize, Vec<Expr>),
    Assign(Box<Expr>, Box<Expr>),
    OpAssign(Box<Expr>, u8, Box<Expr>),
    IncDec { target: Box<Expr>, inc: bool, post: bool },
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    InArr(Vec<Expr>, usize),
    Match(Box<Expr>, Box<Expr>, bool),
    Cmp(u8, Box<Expr>, Box<Expr>),
    Concat(Box<Expr>, Box<Expr>),
    Bin(u8, Box<Expr>, Box<Expr>),
    Unary(u8, Box<Expr>),
    Call(usize, Vec<Expr>, usize), // (fn_sym, args, line)
    Getline { var: Option<Box<Expr>>, source: GetlineSource },
}

#[derive(Clone)]
enum Redir {
    None,
    Trunc(Expr),
    Append(Expr),
    Pipe(Expr),
}

#[derive(Clone)]
enum Stmt {
    Empty,
    Block(Vec<Stmt>),
    Expr(Expr),
    Print(Vec<Expr>, Redir),
    Printf(Vec<Expr>, Redir),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    DoWhile(Box<Stmt>, Expr),
    For(Option<Expr>, Option<Expr>, Option<Expr>, Box<Stmt>),
    ForIn(usize, usize, Box<Stmt>),
    Break,
    Continue,
    Next,
    Nextfile,
    Exit(Option<Expr>),
    Return(Option<Expr>),
    Delete(usize, Option<Vec<Expr>>),
}

struct Rule {
    is_begin: bool,
    is_end: bool,
    pattern: Option<Expr>,
    range_end: Option<Expr>,
    body: Stmt,
}

#[derive(Clone)]
struct AwkFunc {
    name: Vec<u8>,
    def_line: usize,
    params: Vec<usize>,
    body: Stmt,
}

struct Program {
    loads: Vec<(Vec<u8>, usize)>,
    funcs: BTreeMap<usize, alloc::rc::Rc<AwkFunc>>,
    rules: Vec<Rule>,
}

struct Parser<'a> {
    src: &'a [u8],
    toks: &'a [Tok],
    pos: usize,
    syms: &'a mut SymTable,
}

fn is_lvalue_expr(e: &Expr) -> bool {
    matches!(e, Expr::Var(_) | Expr::Idx(_, _) | Expr::Field(_))
}

impl<'a> Parser<'a> {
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
    fn skip_seps(&mut self) {
        while matches!(self.peek_kind(), Some(TokKind::Newline | TokKind::Semi)) {
            self.pos += 1;
        }
    }
    fn err(&self) -> (usize, usize) {
        if let Some(t) = self.peek() {
            (t.line, t.col)
        } else if let Some(t) = self.toks.last() {
            (t.line, t.col + 1)
        } else {
            (1, 0)
        }
    }
    fn expect(&mut self, want: &TokKind) -> Result<(), (usize, usize)> {
        if self.peek_kind() == Some(want) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err())
        }
    }

    fn scan_regex_here(&mut self) -> Result<Vec<u8>, (usize, usize)> {
        let Some(t) = self.peek().cloned() else {
            return Err(self.err());
        };
        let Some((re, end_byte)) = scan_regex_bytes(self.src, t.start + 1) else {
            return Err((t.line, t.col));
        };
        while let Some(nt) = self.peek() {
            if nt.start >= end_byte {
                break;
            }
            self.pos += 1;
        }
        Ok(re)
    }

    fn parse_program(&mut self) -> Result<Program, (usize, usize)> {
        let mut prog = Program {
            loads: Vec::new(),
            funcs: BTreeMap::new(),
            rules: Vec::new(),
        };
        loop {
            self.skip_seps();
            let Some(t) = self.peek().cloned() else {
                break;
            };
            match t.kind {
                TokKind::AtLoad => {
                    self.pos += 1;
                    if let Some(TokKind::Str(name)) = self.peek_kind().cloned() {
                        self.pos += 1;
                        prog.loads.push((name, t.line));
                    } else {
                        return Err(self.err());
                    }
                }
                TokKind::KwFunction => {
                    self.pos += 1;
                    let def_line = self.peek().map(|tk| tk.line).unwrap_or(t.line);
                    let name = match self.peek_kind().cloned() {
                        Some(TokKind::Ident(n)) => {
                            self.pos += 1;
                            n
                        }
                        _ => return Err(self.err()),
                    };
                    let fn_sym = self.syms.intern(&name);
                    self.expect(&TokKind::LParen)?;
                    let mut params = Vec::new();
                    while !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                        if let Some(TokKind::Ident(p)) = self.peek_kind().cloned() {
                            self.pos += 1;
                            params.push(self.syms.intern(&p));
                        } else {
                            return Err(self.err());
                        }
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            self.skip_nls();
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokKind::RParen)?;
                    self.skip_nls();
                    let body = self.parse_block()?;
                    prog.funcs.insert(
                        fn_sym,
                        alloc::rc::Rc::new(AwkFunc { name, def_line, params, body }),
                    );
                }
                TokKind::KwBegin => {
                    self.pos += 1;
                    self.skip_nls();
                    let body = self.parse_block()?;
                    prog.rules.push(Rule {
                        is_begin: true,
                        is_end: false,
                        pattern: None,
                        range_end: None,
                        body,
                    });
                }
                TokKind::KwEnd => {
                    self.pos += 1;
                    self.skip_nls();
                    let body = self.parse_block()?;
                    prog.rules.push(Rule {
                        is_begin: false,
                        is_end: true,
                        pattern: None,
                        range_end: None,
                        body,
                    });
                }
                TokKind::LBrace => {
                    let body = self.parse_block()?;
                    prog.rules.push(Rule {
                        is_begin: false,
                        is_end: false,
                        pattern: None,
                        range_end: None,
                        body,
                    });
                }
                _ => {
                    let pat = self.parse_expr()?;
                    let range_end = if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                        self.pos += 1;
                        self.skip_nls();
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    self.skip_nls();
                    let body = if matches!(self.peek_kind(), Some(TokKind::LBrace)) {
                        self.parse_block()?
                    } else {
                        Stmt::Print(Vec::new(), Redir::None)
                    };
                    prog.rules.push(Rule {
                        is_begin: false,
                        is_end: false,
                        pattern: Some(pat),
                        range_end,
                        body,
                    });
                }
            }
        }
        Ok(prog)
    }

    fn parse_block(&mut self) -> Result<Stmt, (usize, usize)> {
        self.expect(&TokKind::LBrace)?;
        self.skip_seps();
        let mut stmts = Vec::new();
        while !matches!(self.peek_kind(), Some(TokKind::RBrace)) {
            if self.peek().is_none() {
                return Err(self.err());
            }
            stmts.push(self.parse_stmt()?);
            self.skip_seps();
        }
        self.expect(&TokKind::RBrace)?;
        Ok(Stmt::Block(stmts))
    }

    fn parse_stmt(&mut self) -> Result<Stmt, (usize, usize)> {
        self.skip_nls();
        let Some(kind) = self.peek_kind().cloned() else {
            return Ok(Stmt::Empty);
        };
        match kind {
            TokKind::LBrace => self.parse_block(),
            TokKind::Semi => {
                self.pos += 1;
                Ok(Stmt::Empty)
            }
            TokKind::KwIf => {
                self.pos += 1;
                self.expect(&TokKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokKind::RParen)?;
                self.skip_nls();
                let tb = self.parse_stmt()?;
                self.skip_nls();
                let fb = if matches!(self.peek_kind(), Some(TokKind::KwElse)) {
                    self.pos += 1;
                    self.skip_nls();
                    Some(Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                Ok(Stmt::If(cond, Box::new(tb), fb))
            }
            TokKind::KwWhile => {
                self.pos += 1;
                self.expect(&TokKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokKind::RParen)?;
                self.skip_nls();
                let body = self.parse_stmt()?;
                Ok(Stmt::While(cond, Box::new(body)))
            }
            TokKind::KwDo => {
                self.pos += 1;
                self.skip_nls();
                let body = self.parse_stmt()?;
                self.skip_nls();
                self.expect(&TokKind::KwWhile)?;
                self.expect(&TokKind::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&TokKind::RParen)?;
                Ok(Stmt::DoWhile(Box::new(body), cond))
            }
            TokKind::KwFor => {
                self.pos += 1;
                self.expect(&TokKind::LParen)?;
                if let (
                    Some(TokKind::Ident(var)),
                    Some(TokKind::KwIn),
                    Some(TokKind::Ident(arr)),
                    Some(TokKind::RParen),
                ) = (
                    self.toks.get(self.pos).map(|t| &t.kind),
                    self.toks.get(self.pos + 1).map(|t| &t.kind),
                    self.toks.get(self.pos + 2).map(|t| &t.kind),
                    self.toks.get(self.pos + 3).map(|t| &t.kind),
                ) {
                    let v = self.syms.intern(var);
                    let a = self.syms.intern(arr);
                    self.pos += 4;
                    self.skip_nls();
                    let body = self.parse_stmt()?;
                    return Ok(Stmt::ForIn(v, a, Box::new(body)));
                }
                let init = if !matches!(self.peek_kind(), Some(TokKind::Semi)) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(&TokKind::Semi)?;
                let cond = if !matches!(self.peek_kind(), Some(TokKind::Semi)) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(&TokKind::Semi)?;
                let step = if !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(&TokKind::RParen)?;
                self.skip_nls();
                let body = self.parse_stmt()?;
                Ok(Stmt::For(init, cond, step, Box::new(body)))
            }
            TokKind::KwBreak => { self.pos += 1; Ok(Stmt::Break) }
            TokKind::KwContinue => { self.pos += 1; Ok(Stmt::Continue) }
            TokKind::KwNext => { self.pos += 1; Ok(Stmt::Next) }
            TokKind::KwNextfile => { self.pos += 1; Ok(Stmt::Nextfile) }
            TokKind::KwExit => {
                self.pos += 1;
                let e = if self.stmt_ends() { None } else { Some(self.parse_expr()?) };
                Ok(Stmt::Exit(e))
            }
            TokKind::KwReturn => {
                self.pos += 1;
                let e = if self.stmt_ends() { None } else { Some(self.parse_expr()?) };
                Ok(Stmt::Return(e))
            }
            TokKind::KwDelete => {
                self.pos += 1;
                let Some(TokKind::Ident(arr)) = self.peek_kind().cloned() else {
                    return Err(self.err());
                };
                let arr_sym = self.syms.intern(&arr);
                self.pos += 1;
                let idx = if matches!(self.peek_kind(), Some(TokKind::LBrack)) {
                    self.pos += 1;
                    let mut ks = Vec::new();
                    loop {
                        ks.push(self.parse_expr()?);
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            self.skip_nls();
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokKind::RBrack)?;
                    Some(ks)
                } else {
                    None
                };
                Ok(Stmt::Delete(arr_sym, idx))
            }
            TokKind::KwPrint | TokKind::KwPrintf => {
                let is_printf = kind == TokKind::KwPrintf;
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
                                Some(TokKind::Gt | TokKind::Append | TokKind::Pipe)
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
                                self.skip_nls();
                            } else {
                                break;
                            }
                        }
                        if ok_list && matches!(self.peek_kind(), Some(TokKind::RParen)) {
                            self.pos += 1;
                            if self.stmt_ends()
                                || matches!(
                                    self.peek_kind(),
                                    Some(TokKind::Gt | TokKind::Append | TokKind::Pipe)
                                )
                            {
                                paren_ok = true;
                            }
                        }
                    }
                    if paren_ok {
                        args = pargs;
                    } else {
                        self.pos = saved_pos;
                    }
                }
                if args.is_empty()
                    && !self.stmt_ends()
                    && !matches!(
                        self.peek_kind(),
                        Some(TokKind::Gt | TokKind::Append | TokKind::Pipe | TokKind::RParen)
                    )
                {
                    loop {
                        args.push(self.parse_print_arg()?);
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            self.skip_nls();
                        } else {
                            break;
                        }
                    }
                }
                let redir = if matches!(self.peek_kind(), Some(TokKind::Gt)) {
                    self.pos += 1;
                    Redir::Trunc(self.parse_expr()?)
                } else if matches!(self.peek_kind(), Some(TokKind::Append)) {
                    self.pos += 1;
                    Redir::Append(self.parse_expr()?)
                } else if matches!(self.peek_kind(), Some(TokKind::Pipe)) {
                    self.pos += 1;
                    Redir::Pipe(self.parse_expr()?)
                } else {
                    Redir::None
                };
                Ok(if is_printf { Stmt::Printf(args, redir) } else { Stmt::Print(args, redir) })
            }
            _ => Ok(Stmt::Expr(self.parse_expr()?)),
        }
    }

    fn stmt_ends(&self) -> bool {
        matches!(
            self.peek_kind(),
            None | Some(TokKind::Newline | TokKind::Semi | TokKind::RBrace | TokKind::KwElse)
        )
    }

    fn parse_print_arg(&mut self) -> Result<Expr, (usize, usize)> {
        self.parse_assign(true)
    }

    fn parse_expr(&mut self) -> Result<Expr, (usize, usize)> {
        self.parse_assign(false)
    }

    fn parse_assign(&mut self, in_print: bool) -> Result<Expr, (usize, usize)> {
        let lhs = self.parse_cond(in_print)?;
        let op = match self.peek_kind() {
            Some(TokKind::Assign) => Some(0u8),
            Some(TokKind::PlusAssign) => Some(b'+'),
            Some(TokKind::MinusAssign) => Some(b'-'),
            Some(TokKind::MulAssign) => Some(b'*'),
            Some(TokKind::DivAssign) => Some(b'/'),
            Some(TokKind::ModAssign) => Some(b'%'),
            Some(TokKind::PowAssign) => Some(b'^'),
            _ => None,
        };
        if let Some(opch) = op {
            self.pos += 1;
            let rhs = self.parse_assign(in_print)?;
            return Ok(if opch == 0 {
                Expr::Assign(Box::new(lhs), Box::new(rhs))
            } else {
                Expr::OpAssign(Box::new(lhs), opch, Box::new(rhs))
            });
        }
        Ok(lhs)
    }

    fn parse_cond(&mut self, in_print: bool) -> Result<Expr, (usize, usize)> {
        let e = self.parse_or(in_print)?;
        if matches!(self.peek_kind(), Some(TokKind::Question)) {
            self.pos += 1;
            self.skip_nls();
            let t = self.parse_expr()?;
            self.expect(&TokKind::Colon)?;
            self.skip_nls();
            let f = self.parse_cond(in_print)?;
            return Ok(Expr::Cond(Box::new(e), Box::new(t), Box::new(f)));
        }
        Ok(e)
    }

    fn parse_or(&mut self, in_print: bool) -> Result<Expr, (usize, usize)> {
        let mut l = self.parse_and(in_print)?;
        while matches!(self.peek_kind(), Some(TokKind::OrOr)) {
            self.pos += 1;
            self.skip_nls();
            let r = self.parse_and(in_print)?;
            l = Expr::Or(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn parse_and(&mut self, in_print: bool) -> Result<Expr, (usize, usize)> {
        let mut l = self.parse_in(in_print)?;
        while matches!(self.peek_kind(), Some(TokKind::AndAnd)) {
            self.pos += 1;
            self.skip_nls();
            let r = self.parse_in(in_print)?;
            l = Expr::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn parse_in(&mut self, in_print: bool) -> Result<Expr, (usize, usize)> {
        let l = self.parse_match(in_print)?;
        if matches!(self.peek_kind(), Some(TokKind::KwIn)) {
            self.pos += 1;
            if let Some(TokKind::Ident(arr)) = self.peek_kind().cloned() {
                self.pos += 1;
                let arr_sym = self.syms.intern(&arr);
                return Ok(Expr::InArr(vec![l], arr_sym));
            }
            return Err(self.err());
        }
        Ok(l)
    }

    fn parse_match(&mut self, in_print: bool) -> Result<Expr, (usize, usize)> {
        let mut l = self.parse_cmp(in_print)?;
        while matches!(self.peek_kind(), Some(TokKind::Match | TokKind::NoMatch)) {
            let neg = self.peek_kind() == Some(&TokKind::NoMatch);
            self.pos += 1;
            let r = self.parse_cmp(in_print)?;
            l = Expr::Match(Box::new(l), Box::new(r), neg);
        }
        Ok(l)
    }

    fn parse_cmp(&mut self, in_print: bool) -> Result<Expr, (usize, usize)> {
        let mut l = self.parse_concat(in_print)?;
        loop {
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
            let r = self.parse_concat(in_print)?;
            l = Expr::Cmp(op, Box::new(l), Box::new(r));
        }
    }

    fn starts_expr(&self, allow_slash_regex: bool) -> bool {
        match self.peek_kind() {
            Some(
                TokKind::Ident(_)
                    | TokKind::Str(_)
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

    fn parse_getline_lval(&mut self) -> Result<Option<Box<Expr>>, (usize, usize)> {
        match self.peek_kind().cloned() {
            Some(TokKind::Ident(name))
                if self.toks.get(self.pos + 1).map(|t| &t.kind) != Some(&TokKind::LParen) =>
            {
                self.pos += 1;
                let sym = self.syms.intern(&name);
                if matches!(self.peek_kind(), Some(TokKind::LBrack)) {
                    self.pos += 1;
                    let mut ks = Vec::new();
                    loop {
                        ks.push(self.parse_expr()?);
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            self.skip_nls();
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokKind::RBrack)?;
                    Ok(Some(Box::new(Expr::Idx(sym, ks))))
                } else {
                    Ok(Some(Box::new(Expr::Var(sym))))
                }
            }
            Some(TokKind::Dollar) => {
                self.pos += 1;
                let inner = self.parse_postfix()?;
                Ok(Some(Box::new(Expr::Field(Box::new(inner)))))
            }
            _ => Ok(None),
        }
    }

    fn parse_concat(&mut self, _in_print: bool) -> Result<Expr, (usize, usize)> {
        let mut l = self.parse_add()?;
        loop {
            let allow_re = !is_lvalue_expr(&l);
            if !self.starts_expr(allow_re) {
                break;
            }
            let r = self.parse_add()?;
            l = Expr::Concat(Box::new(l), Box::new(r));
        }
        if matches!(self.peek_kind(), Some(TokKind::Pipe))
            && matches!(self.toks.get(self.pos + 1).map(|t| &t.kind), Some(TokKind::KwGetline))
        {
            self.pos += 2;
            let var = self.parse_getline_lval()?;
            return Ok(Expr::Getline { var, source: GetlineSource::Pipe(Box::new(l)) });
        }
        Ok(l)
    }

    fn parse_add(&mut self) -> Result<Expr, (usize, usize)> {
        let mut l = self.parse_mul()?;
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

    fn parse_mul(&mut self) -> Result<Expr, (usize, usize)> {
        let mut l = self.parse_unary()?;
        loop {
            match self.peek_kind() {
                Some(TokKind::Star) => { self.pos += 1; l = Expr::Bin(b'*', Box::new(l), Box::new(self.parse_unary()?)); }
                Some(TokKind::Slash) => { self.pos += 1; l = Expr::Bin(b'/', Box::new(l), Box::new(self.parse_unary()?)); }
                Some(TokKind::Percent) => { self.pos += 1; l = Expr::Bin(b'%', Box::new(l), Box::new(self.parse_unary()?)); }
                _ => return Ok(l),
            }
        }
    }

    fn parse_unary(&mut self) -> Result<Expr, (usize, usize)> {
        match self.peek_kind() {
            Some(TokKind::Minus) => { self.pos += 1; Ok(Expr::Unary(b'-', Box::new(self.parse_unary()?))) }
            Some(TokKind::Plus) => { self.pos += 1; Ok(Expr::Unary(b'+', Box::new(self.parse_unary()?))) }
            Some(TokKind::Bang) => { self.pos += 1; Ok(Expr::Unary(b'!', Box::new(self.parse_unary()?))) }
            Some(TokKind::PlusPlus | TokKind::MinusMinus) => {
                let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
                self.pos += 1;
                let t = self.parse_unary()?;
                Ok(Expr::IncDec { target: Box::new(t), inc, post: false })
            }
            _ => self.parse_pow(),
        }
    }

    fn parse_pow(&mut self) -> Result<Expr, (usize, usize)> {
        let base = self.parse_postfix()?;
        if matches!(self.peek_kind(), Some(TokKind::Caret)) {
            self.pos += 1;
            let exp = self.parse_unary()?;
            Ok(Expr::Bin(b'^', Box::new(base), Box::new(exp)))
        } else {
            Ok(base)
        }
    }

    fn parse_dollar_arg(&mut self) -> Result<Expr, (usize, usize)> {
        match self.peek_kind() {
            Some(TokKind::Minus) => { self.pos += 1; Ok(Expr::Unary(b'-', Box::new(self.parse_dollar_arg()?))) }
            Some(TokKind::Plus) => { self.pos += 1; Ok(Expr::Unary(b'+', Box::new(self.parse_dollar_arg()?))) }
            Some(TokKind::Bang) => { self.pos += 1; Ok(Expr::Unary(b'!', Box::new(self.parse_dollar_arg()?))) }
            Some(TokKind::PlusPlus | TokKind::MinusMinus) => {
                let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
                self.pos += 1;
                let t = self.parse_dollar_arg()?;
                Ok(Expr::IncDec { target: Box::new(t), inc, post: false })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, (usize, usize)> {
        let mut e = self.parse_primary()?;
        while matches!(self.peek_kind(), Some(TokKind::PlusPlus | TokKind::MinusMinus)) {
            let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
            self.pos += 1;
            e = Expr::IncDec { target: Box::new(e), inc, post: true };
        }
        Ok(e)
    }

    fn parse_primary(&mut self) -> Result<Expr, (usize, usize)> {
        let Some(tok) = self.peek().cloned() else {
            return Err(self.err());
        };
        let call_line = tok.line;
        match tok.kind {
            TokKind::Num(raw) => {
                self.pos += 1;
                let f = if raw.starts_with(b"0x") || raw.starts_with(b"0X") {
                    core::str::from_utf8(&raw[2..])
                        .ok()
                        .and_then(|s| u64::from_str_radix(s, 16).ok())
                        .map(|v| v as f64)
                        .unwrap_or(0.0)
                } else {
                    core::str::from_utf8(&raw).ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0)
                };
                let bi = if raw.iter().all(|b| b.is_ascii_digit()) {
                    core::str::from_utf8(&raw).ok().and_then(|s| s.parse::<i128>().ok()).map(BigInt::from_i128)
                } else {
                    None
                };
                Ok(Expr::Num(f, bi))
            }
            TokKind::Str(s) => { self.pos += 1; Ok(Expr::Str(s)) }
            TokKind::Slash | TokKind::DivAssign => {
                let r = self.scan_regex_here()?;
                Ok(Expr::Regex(r))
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
                    self.skip_nls();
                    items.push(self.parse_expr()?);
                }
                self.expect(&TokKind::RParen)?;
                if items.len() == 1 {
                    Ok(items.pop().unwrap())
                } else if matches!(self.peek_kind(), Some(TokKind::KwIn)) {
                    self.pos += 1;
                    if let Some(TokKind::Ident(arr)) = self.peek_kind().cloned() {
                        self.pos += 1;
                        let arr_sym = self.syms.intern(&arr);
                        Ok(Expr::InArr(items, arr_sym))
                    } else {
                        Err(self.err())
                    }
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
            TokKind::Ident(name) => {
                self.pos += 1;
                let sym = self.syms.intern(&name);
                if matches!(self.peek_kind(), Some(TokKind::LParen)) {
                    self.pos += 1;
                    let mut args = Vec::new();
                    while !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                        args.push(self.parse_expr()?);
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            self.skip_nls();
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokKind::RParen)?;
                    Ok(Expr::Call(sym, args, call_line))
                } else if matches!(self.peek_kind(), Some(TokKind::LBrack)) {
                    self.pos += 1;
                    let mut ks = Vec::new();
                    loop {
                        ks.push(self.parse_expr()?);
                        if matches!(self.peek_kind(), Some(TokKind::Comma)) {
                            self.pos += 1;
                            self.skip_nls();
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokKind::RBrack)?;
                    Ok(Expr::Idx(sym, ks))
                } else {
                    Ok(Expr::Var(sym))
                }
            }
            _ => Err(self.err()),
        }
    }
}

fn check_calls_in_expr(e: &Expr, params: &[usize], funcs: &BTreeMap<usize, alloc::rc::Rc<AwkFunc>>) -> Option<(usize, usize)> {
    match e {
        Expr::Call(sym, args, ln) => {
            if params.contains(sym) && funcs.contains_key(sym) {
                return Some((*sym, *ln));
            }
            for a in args {
                if let Some(hit) = check_calls_in_expr(a, params, funcs) {
                    return Some(hit);
                }
            }
            None
        }
        Expr::Field(x) | Expr::Unary(_, x) => check_calls_in_expr(x, params, funcs),
        Expr::Idx(_, ks) | Expr::InArr(ks, _) => {
            for k in ks {
                if let Some(hit) = check_calls_in_expr(k, params, funcs) {
                    return Some(hit);
                }
            }
            None
        }
        Expr::Assign(a, b)
        | Expr::OpAssign(a, _, b)
        | Expr::Or(a, b)
        | Expr::And(a, b)
        | Expr::Match(a, b, _)
        | Expr::Cmp(_, a, b)
        | Expr::Concat(a, b)
        | Expr::Bin(_, a, b) => check_calls_in_expr(a, params, funcs).or_else(|| check_calls_in_expr(b, params, funcs)),
        Expr::IncDec { target, .. } => check_calls_in_expr(target, params, funcs),
        Expr::Cond(a, b, c) => check_calls_in_expr(a, params, funcs)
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
                GetlineSource::File(x) | GetlineSource::Pipe(x) => check_calls_in_expr(x, params, funcs),
            }
        }
        _ => None,
    }
}

fn check_calls_in_stmt(s: &Stmt, params: &[usize], funcs: &BTreeMap<usize, alloc::rc::Rc<AwkFunc>>) -> Option<(usize, usize)> {
    match s {
        Stmt::Empty | Stmt::Break | Stmt::Continue | Stmt::Next | Stmt::Nextfile => None,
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
                Redir::Trunc(e) | Redir::Append(e) | Redir::Pipe(e) => check_calls_in_expr(e, params, funcs),
            }
        }
        Stmt::If(c, tb, fb) => check_calls_in_expr(c, params, funcs)
            .or_else(|| check_calls_in_stmt(tb, params, funcs))
            .or_else(|| fb.as_ref().and_then(|f| check_calls_in_stmt(f, params, funcs))),
        Stmt::While(c, b) | Stmt::DoWhile(b, c) => {
            check_calls_in_expr(c, params, funcs).or_else(|| check_calls_in_stmt(b, params, funcs))
        }
        Stmt::For(i, c, st, b) => i
            .as_ref()
            .and_then(|e| check_calls_in_expr(e, params, funcs))
            .or_else(|| c.as_ref().and_then(|e| check_calls_in_expr(e, params, funcs)))
            .or_else(|| st.as_ref().and_then(|e| check_calls_in_expr(e, params, funcs)))
            .or_else(|| check_calls_in_stmt(b, params, funcs)),
        Stmt::ForIn(_, _, b) => check_calls_in_stmt(b, params, funcs),
        Stmt::Exit(e) | Stmt::Return(e) => e.as_ref().and_then(|x| check_calls_in_expr(x, params, funcs)),
        Stmt::Delete(_, ks) => ks.as_ref().and_then(|v| {
            for e in v {
                if let Some(hit) = check_calls_in_expr(e, params, funcs) {
                    return Some(hit);
                }
            }
            None
        }),
    }
}

fn validate_program(
    prog: &Program,
    syms: &SymTable,
    short_prog: &[u8],
    src_map: &[(usize, Vec<u8>, usize)], // (global_start_line, name, local_start)
) -> Option<Vec<u8>> {
    let fmt_loc = |gline: usize| -> (String, usize) {
        let mut chosen_name = "cmd. line";
        let mut local_line = gline;
        for (start_gl, nm, _) in src_map {
            if gline >= *start_gl {
                chosen_name = core::str::from_utf8(nm).unwrap_or("cmd. line");
                local_line = gline - *start_gl + 1;
            }
        }
        (String::from(chosen_name), local_line)
    };
    let sp = String::from_utf8_lossy(short_prog);
    let mut errs = Vec::new();
    for f in prog.funcs.values() {
        let fn_name = String::from_utf8_lossy(&f.name);
        let (src_name, loc_line) = fmt_loc(f.def_line);
        for (idx, &p_sym) in f.params.iter().enumerate() {
            let p_bytes = syms.name(p_sym);
            let p_str = String::from_utf8_lossy(p_bytes);
            if let Some(prev) = f.params[..idx].iter().position(|&x| x == p_sym) {
                errs.extend_from_slice(
                    format!(
                        "{sp}: {src_name}:{loc_line}: error: function `{fn_name}': parameter #{}, `{p_str}', duplicates parameter #{}\n",
                        idx + 1,
                        prev + 1
                    )
                    .as_bytes(),
                );
            }
            if SPECIAL_POSIX_RESERVED.contains(&p_bytes) {
                errs.extend_from_slice(
                    format!(
                        "{sp}: {src_name}:{loc_line}: error: function `{fn_name}': parameter `{p_str}': POSIX disallows using a special variable as a function parameter\n"
                    )
                    .as_bytes(),
                );
            }
        }
        if let Some((bad_sym, call_gline)) = check_calls_in_stmt(&f.body, &f.params, &prog.funcs) {
            let (call_src, call_loc) = fmt_loc(call_gline);
            let p_str = String::from_utf8_lossy(syms.name(bad_sym));
            errs.extend_from_slice(
                format!(
                    "{sp}: {call_src}:{call_loc}: error: attempt to use non-function `{p_str}' in function call\n\
                     {sp}: error: function `{fn_name}': cannot use function `{p_str}' as a parameter name\n"
                )
                .as_bytes(),
            );
        }
    }
    if errs.is_empty() { None } else { Some(errs) }
}

// --- Runtime Value & VM ---

#[derive(Clone, Debug)]
struct Val {
    s: Vec<u8>,
    n: f64,
    has_num: bool,
    has_str: bool,
    big: Option<BigInt>,
}

impl Val {
    #[inline]
    fn uninit() -> Self {
        Self { s: Vec::new(), n: 0.0, has_num: false, has_str: false, big: None }
    }
    #[inline]
    fn num(n: f64) -> Self {
        Self { s: Vec::new(), n, has_num: true, has_str: false, big: None }
    }
    fn big_int(b: BigInt) -> Self {
        let n = b.to_f64();
        let s = b.to_bytes();
        Self { s, n, has_num: true, has_str: false, big: Some(b) }
    }
    #[inline]
    fn str_bytes(s: Vec<u8>) -> Self {
        Self { s, n: 0.0, has_num: false, has_str: true, big: None }
    }
    fn field_str(s: Vec<u8>) -> Self {
        let trimmed = trim_ws(&s);
        let parsed = parse_prefix_num(trimmed);
        Self { s, n: parsed.unwrap_or(0.0), has_num: parsed.is_some(), has_str: true, big: None }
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
    fn as_num(&self) -> f64 {
        if self.has_num {
            self.n
        } else if self.has_str {
            parse_leading_num(&self.s)
        } else {
            0.0
        }
    }
    fn as_big(&self, bignum: bool) -> Option<BigInt> {
        if !bignum {
            return None;
        }
        if let Some(b) = &self.big {
            return Some(b.clone());
        }
        if self.has_num && self.n == floor_f64(self.n) && self.n.abs() <= 9e18 {
            return Some(BigInt::from_i128(self.n as i128));
        }
        None
    }
    #[inline]
    fn is_true(&self) -> bool {
        if self.has_num && !self.has_str {
            self.n != 0.0
        } else if self.has_str && !self.has_num {
            !self.s.is_empty()
        } else if self.has_num {
            self.n != 0.0
        } else {
            !self.s.is_empty()
        }
    }
    fn as_str(&self, fmt: &[u8]) -> Vec<u8> {
        if self.has_str {
            self.s.clone()
        } else if !self.has_num {
            Vec::new()
        } else if let Some(b) = &self.big {
            b.to_bytes()
        } else {
            format_awk_num(self.n, fmt)
        }
    }
    #[inline]
    fn as_key_slice<'b>(&'b self, convfmt: &[u8], stack_buf: &'b mut [u8; 32], heap: &'b mut Vec<u8>) -> &'b [u8] {
        if self.has_str {
            return &self.s;
        }
        if !self.has_num {
            return b"";
        }
        if let Some(b) = &self.big {
            *heap = b.to_bytes();
            return heap.as_slice();
        }
        if self.n == 0.0 {
            return b"0";
        }
        if self.n.is_finite() && self.n == floor_f64(self.n) && self.n.abs() < 1e12 {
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

fn parse_prefix_num(s: &[u8]) -> Option<f64> {
    if s.is_empty() {
        return None;
    }
    let st = core::str::from_utf8(s).ok()?;
    if st.eq_ignore_ascii_case("-nan") {
        return Some(-f64::NAN);
    }
    if st.eq_ignore_ascii_case("nan") || st.eq_ignore_ascii_case("+nan") {
        return Some(f64::NAN);
    }
    st.parse::<f64>().ok()
}

fn parse_leading_num(s: &[u8]) -> f64 {
    let t = trim_ws(s);
    if t.is_empty() {
        return 0.0;
    }
    let mut end = 0usize;
    if matches!(t.get(end), Some(b'+' | b'-')) {
        end += 1;
    }
    if t[end..].len() >= 3 {
        let head3 = &t[end..end + 3];
        if head3.eq_ignore_ascii_case(b"inf") {
            let full_end = if t[end..].len() >= 8 && t[end..end + 8].eq_ignore_ascii_case(b"infinity") {
                end + 8
            } else {
                end + 3
            };
            if let Some(v) = parse_prefix_num(&t[..full_end]) {
                return v;
            }
        } else if head3.eq_ignore_ascii_case(b"nan") {
            return if t[0] == b'-' { -f64::NAN } else { f64::NAN };
        }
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
            b"nan".to_vec()
        } else if n < 0.0 {
            b"-inf".to_vec()
        } else {
            b"+inf".to_vec()
        };
    }
    if n == 0.0 {
        return b"0".to_vec();
    }
    if n == floor_f64(n) && n.abs() < 1e12 {
        let mut buf = [0u8; 32];
        let len = fmt_i64_into(n as i64, &mut buf);
        return buf[..len].to_vec();
    }
    if !fmt.is_empty() && fmt != b"%.6g" && fmt != b"%g" && fmt.starts_with(b"%") {
        return format_printf(&[Val::str_bytes(fmt.to_vec()), Val::num(n)], b"%.6g");
    }
    let (mut sign, body, _) = format_float_body(n, b'g', Some(6), false, false, false);
    sign.extend_from_slice(&body);
    sign
}

fn format_printf(args: &[Val], ofmt: &[u8]) -> Vec<u8> {
    let Some(fmt_val) = args.first() else {
        return Vec::new();
    };
    let fmt = fmt_val.as_str(ofmt);
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut ai = 1usize;

    let parse_uint = |buf: &[u8], pos: &mut usize| -> usize {
        let mut v = 0usize;
        while *pos < buf.len() && buf[*pos].is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((buf[*pos] - b'0') as usize);
            *pos += 1;
        }
        v
    };

    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if fmt.get(i) == Some(&b'%') {
            out.push(b'%');
            i += 1;
            continue;
        }

        // Optional positional argument index: m$
        let mut arg_pos: Option<usize> = None;
        {
            let mut p = i;
            let num = parse_uint(&fmt, &mut p);
            if p > i && fmt.get(p) == Some(&b'$') {
                arg_pos = Some(num);
                i = p + 1;
            }
        }

        // Flags
        let mut left_align = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        let mut zero_pad = false;
        while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
            match fmt[i] {
                b'-' => left_align = true,
                b'+' => plus_sign = true,
                b' ' => space_sign = true,
                b'#' => alt_form = true,
                b'0' => zero_pad = true,
                _ => {}
            }
            i += 1;
        }
        if left_align {
            zero_pad = false;
        }

        // Width (constant or * / *m$)
        let width;
        if fmt.get(i) == Some(&b'*') {
            i += 1;
            let mut wp: Option<usize> = None;
            let mut p = i;
            let num = parse_uint(&fmt, &mut p);
            if p > i && fmt.get(p) == Some(&b'$') {
                wp = Some(num);
                i = p + 1;
            }
            let wv = match wp {
                Some(idx) => {
                    ai = ai.max(idx.saturating_add(1));
                    args.get(idx).map(|v| v.as_num() as isize).unwrap_or(0)
                }
                None => {
                    let r = args.get(ai).map(|v| v.as_num() as isize).unwrap_or(0);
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
            width = parse_uint(&fmt, &mut i);
        }

        // Precision
        let mut prec: Option<usize> = None;
        if fmt.get(i) == Some(&b'.') {
            i += 1;
            if fmt.get(i) == Some(&b'*') {
                i += 1;
                let mut pp: Option<usize> = None;
                let mut p = i;
                let num = parse_uint(&fmt, &mut p);
                if p > i && fmt.get(p) == Some(&b'$') {
                    pp = Some(num);
                    i = p + 1;
                }
                let pv = match pp {
                    Some(idx) => {
                        ai = ai.max(idx.saturating_add(1));
                        args.get(idx).map(|v| v.as_num() as isize).unwrap_or(0)
                    }
                    None => {
                        let r = args.get(ai).map(|v| v.as_num() as isize).unwrap_or(0);
                        ai += 1;
                        r
                    }
                };
                if pv >= 0 {
                    prec = Some(pv as usize);
                }
            } else {
                let p = parse_uint(&fmt, &mut i);
                prec = Some(p);
            }
        }

        // Optional length modifiers (ignored in awk)
        while i < fmt.len() && matches!(fmt[i], b'l' | b'h' | b'j' | b'z' | b't' | b'L') {
            i += 1;
        }

        let spec = fmt.get(i).copied().unwrap_or(b's');
        if i < fmt.len() {
            i += 1;
        }

        let val_idx = match arg_pos {
            Some(idx) => {
                ai = ai.max(idx.saturating_add(1));
                idx
            }
            None => {
                let r = ai;
                ai += 1;
                r
            }
        };
        let val = args.get(val_idx).cloned().unwrap_or_else(Val::uninit);

        let emit_padded = |dst: &mut Vec<u8>, prefix: &[u8], body: &[u8], zpad: bool| {
            let total = prefix.len() + body.len();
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

        match spec {
            b's' => {
                let s = val.as_str(ofmt);
                let take = prec.map(|p| p.min(s.len())).unwrap_or(s.len());
                emit_padded(&mut out, b"", &s[..take], false);
            }
            b'c' => {
                let ch = if val.has_num && !val.has_str {
                    val.n as i64 as u8
                } else {
                    let s = val.as_str(ofmt);
                    s.first().copied().unwrap_or(0)
                };
                emit_padded(&mut out, b"", &[ch], false);
            }
            b'd' | b'i' => {
                let v = val.as_num();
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
                let zpad = zero_pad && prec.is_none();
                emit_padded(&mut out, sign, &digits, zpad);
            }
            b'u' | b'o' | b'x' | b'X' => {
                let v = val.as_num();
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
                let zpad = zero_pad && prec.is_none();
                emit_padded(&mut out, prefix, &digits, zpad);
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                let v = val.as_num();
                let (sign, body, is_fin) = format_float_body(v, spec, prec, alt_form, plus_sign, space_sign);
                emit_padded(&mut out, &sign, &body, zero_pad && is_fin);
            }
            _ => {
                out.extend_from_slice(&val.as_str(ofmt));
            }
        }
    }
    out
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
    val: Val,
}

#[derive(Clone, Debug)]
struct AwkArray {
    table_size: usize,
    buckets: Vec<Vec<AwkBucketEntry>>,
    maxed: bool,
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
        Self {
            table_size: 0,
            buckets: vec![Vec::new(); Self::SIZES[0]],
            maxed: false,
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
    fn get(&self, key: &[u8]) -> Option<&Val> {
        if self.table_size == 0 {
            return None;
        }
        let code = awk_hash_str(key);
        let idx = code % self.buckets.len();
        self.buckets[idx]
            .iter()
            .find(|e| e.code == code && e.key == key)
            .map(|e| &e.val)
    }

    #[inline]
    fn contains_key(&self, key: &[u8]) -> bool {
        self.get(key).is_some()
    }

    #[inline]
    fn insert_slice(&mut self, key: &[u8], val: Val) {
        let code = awk_hash_str(key);
        let idx = code % self.buckets.len();
        if let Some(entry) = self.buckets[idx].iter_mut().find(|e| e.code == code && e.key == key) {
            entry.val = val;
            return;
        }
        self.table_size += 1;
        let idx = if !self.maxed && (self.table_size / self.buckets.len()) > Self::STR_CHAIN_MAX {
            self.grow_table();
            code % self.buckets.len()
        } else {
            idx
        };
        self.buckets[idx].insert(0, AwkBucketEntry { code, key: key.to_vec(), val });
    }

    fn insert(&mut self, key: Vec<u8>, val: Val) {
        let code = awk_hash_str(&key);
        let idx = code % self.buckets.len();
        if let Some(entry) = self.buckets[idx].iter_mut().find(|e| e.code == code && e.key == key) {
            entry.val = val;
            return;
        }
        self.table_size += 1;
        let idx = if !self.maxed && (self.table_size / self.buckets.len()) > Self::STR_CHAIN_MAX {
            self.grow_table();
            code % self.buckets.len()
        } else {
            idx
        };
        self.buckets[idx].insert(0, AwkBucketEntry { code, key, val });
    }

    fn remove(&mut self, key: &[u8]) {
        if self.table_size == 0 {
            return;
        }
        let code = awk_hash_str(key);
        let idx = code % self.buckets.len();
        if let Some(pos) = self.buckets[idx].iter().position(|e| e.code == code && e.key == key) {
            self.buckets[idx].remove(pos);
            self.table_size -= 1;
        }
    }

    fn clear(&mut self) {
        *self = Self::new();
    }

    fn keys(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.table_size);
        for bucket in &self.buckets {
            for entry in bucket {
                out.push(entry.key.clone());
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
enum SymSlot {
    Uninit,
    Scalar(Val),
    Array(AwkArray),
}

enum LVal {
    Var(usize),
    Idx(usize, Vec<u8>),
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

struct Vm<'a> {
    sys: &'a mut dyn Sys,
    prog_name: Vec<u8>,
    syms: SymTable,
    slots: Vec<SymSlot>,
    sym_map: Vec<usize>,
    alias_origin: Vec<Option<usize>>,
    funcs: BTreeMap<usize, alloc::rc::Rc<AwkFunc>>,
    re_cache: BTreeMap<(Vec<u8>, bool), AwkRegex>,
    fields: Vec<Val>,
    raw_rec: Vec<u8>,
    fs: Vec<u8>,
    ofs: Vec<u8>,
    ors: Vec<u8>,
    ofmt: Vec<u8>,
    convfmt: Vec<u8>,
    subsep: Vec<u8>,
    rs: Vec<u8>,
    rt: Vec<u8>,
    rstart: usize,
    rlength: isize,
    ignorecase: bool,
    lint_mode: bool,
    posix_mode: bool,
    argc: usize,
    rng: GawkRng,
    csv_mode: bool,
    bytes_mode: bool,
    bignum: bool,
    ordchr_enabled: bool,
    nr: usize,
    fnr: usize,
    filename: Vec<u8>,
    cur_stream: Vec<u8>,
    cur_pos: usize,
    stdout_buf: Vec<u8>,
    files_out: BTreeMap<Vec<u8>, Vec<u8>>,
    files_in: BTreeMap<Vec<u8>, (Vec<u8>, usize)>,
    pipes_in: BTreeMap<Vec<u8>, (Vec<u8>, usize)>,
    pipes_out: BTreeMap<Vec<u8>, Vec<u8>>,
    fatal_err: Option<Vec<u8>>,
    exiting: Option<Option<i32>>,
}

fn read_record_from(
    buf: &[u8],
    pos: &mut usize,
    rs: &[u8],
    re_cache: &mut BTreeMap<(Vec<u8>, bool), AwkRegex>,
    ignore_case: bool,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if *pos >= buf.len() {
        return None;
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
    } else if rs.len() == 1 {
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
        if let Some((st, en)) = regex_search_cached(re_cache, &buf[start..], rs, ignore_case) {
            let end = start + st;
            let rt_end = start + en.max(st + 1);
            let rt = buf[end..rt_end.min(buf.len())].to_vec();
            *pos = rt_end;
            Some((buf[start..end].to_vec(), rt))
        } else {
            *pos = buf.len();
            Some((buf[start..].to_vec(), Vec::new()))
        }
    }
}

impl<'a> Vm<'a> {
    fn set_fatal(&mut self, msg: Vec<u8>) {
        if self.fatal_err.is_none() {
            self.fatal_err = Some(msg);
        }
    }

    fn set_record(&mut self, rec: &[u8]) {
        self.raw_rec = rec.to_vec();
        self.fields.clear();
        if self.csv_mode {
            let mut i = 0usize;
            while i <= rec.len() {
                if i == rec.len() {
                    if rec.ends_with(b",") {
                        self.fields.push(Val::str_bytes(Vec::new()));
                    }
                    break;
                }
                if rec[i] == b'"' {
                    i += 1;
                    let mut v = Vec::new();
                    while i < rec.len() {
                        if rec[i] == b'"' {
                            if rec.get(i + 1) == Some(&b'"') {
                                v.push(b'"');
                                i += 2;
                                continue;
                            }
                            i += 1;
                            break;
                        }
                        v.push(rec[i]);
                        i += 1;
                    }
                    if rec.get(i) == Some(&b',') {
                        i += 1;
                    }
                    self.fields.push(Val::field_str(v));
                } else {
                    let s = i;
                    while i < rec.len() && rec[i] != b',' {
                        i += 1;
                    }
                    self.fields.push(Val::field_str(rec[s..i].to_vec()));
                    if i < rec.len() && rec[i] == b',' {
                        i += 1;
                        if i == rec.len() {
                            self.fields.push(Val::str_bytes(Vec::new()));
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
            return;
        }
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
                self.fields.push(Val::field_str(rec[s..i].to_vec()));
            }
        } else if self.fs.len() == 1 {
            let sep = self.fs[0];
            if !rec.is_empty() {
                for part in rec.split(|&b| b == sep) {
                    self.fields.push(Val::field_str(part.to_vec()));
                }
            }
        } else {
            let fs_pat = self.fs.clone();
            let ic = self.ignorecase;
            let mut parts = split_regex_bytes(&mut self.re_cache, rec, &fs_pat, false, ic);
            for p in parts.drain(..) {
                self.fields.push(Val::field_str(p));
            }
        }
    }

    fn rebuild_rec(&mut self) {
        let mut out = Vec::new();
        for (i, f) in self.fields.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(&self.ofs);
            }
            out.extend_from_slice(&f.as_str(&self.ofmt));
        }
        self.raw_rec = out;
    }

    fn format_array_scalar_err(&self, sym: usize) -> Vec<u8> {
        let sp = String::from_utf8_lossy(&self.prog_name);
        let nm = String::from_utf8_lossy(self.syms.name(sym));
        let slot = self.sym_map[sym];
        if let Some(orig_sym) = self.alias_origin.get(slot).copied().flatten() {
            let onm = String::from_utf8_lossy(self.syms.name(orig_sym));
            format!("{sp}: fatal: attempt to use array `{nm} (from {onm})' in a scalar context\n").into_bytes()
        } else {
            format!("{sp}: fatal: attempt to use array `{nm}' in a scalar context\n").into_bytes()
        }
    }

    fn format_scalar_array_err(&self, sym: usize) -> Vec<u8> {
        let sp = String::from_utf8_lossy(&self.prog_name);
        let nm = String::from_utf8_lossy(self.syms.name(sym));
        format!("{sp}: fatal: attempt to use scalar `{nm}' as an array\n").into_bytes()
    }

    fn get_var(&mut self, sym: usize) -> Val {
        if sym < SYM_BUILTIN_SCALAR_END {
            return match sym {
                SYM_NR => Val::num(self.nr as f64),
                SYM_FNR => Val::num(self.fnr as f64),
                SYM_NF => Val::num(self.fields.len() as f64),
                SYM_FILENAME => Val::str_bytes(self.filename.clone()),
                SYM_FS => Val::str_bytes(self.fs.clone()),
                SYM_OFS => Val::str_bytes(self.ofs.clone()),
                SYM_ORS => Val::str_bytes(self.ors.clone()),
                SYM_OFMT => Val::str_bytes(self.ofmt.clone()),
                SYM_CONVFMT => Val::str_bytes(self.convfmt.clone()),
                SYM_SUBSEP => Val::str_bytes(self.subsep.clone()),
                SYM_RS => Val::str_bytes(self.rs.clone()),
                SYM_RSTART => Val::num(self.rstart as f64),
                SYM_RLENGTH => Val::num(self.rlength as f64),
                SYM_ARGC => Val::num(self.argc as f64),
                SYM_IGNORECASE => Val::num(if self.ignorecase { 1.0 } else { 0.0 }),
                SYM_LINT => Val::num(if self.lint_mode { 1.0 } else { 0.0 }),
                SYM_BINMODE => Val::num(0.0),
                SYM_RT => Val::str_bytes(self.rt.clone()),
                _ => Val::uninit(),
            };
        }
        if sym < SYM_BUILTIN_ARRAY_END {
            let err = self.format_array_scalar_err(sym);
            self.set_fatal(err);
            return Val::uninit();
        }
        let slot = self.sym_map[sym];
        match &self.slots[slot] {
            SymSlot::Uninit => Val::uninit(),
            SymSlot::Scalar(v) => v.clone(),
            SymSlot::Array(_) => {
                let err = self.format_array_scalar_err(sym);
                self.set_fatal(err);
                Val::uninit()
            }
        }
    }

    fn set_var(&mut self, sym: usize, val: Val) {
        if sym < SYM_BUILTIN_SCALAR_END {
            match sym {
                SYM_FS => self.fs = val.as_str(&self.convfmt),
                SYM_OFS => self.ofs = val.as_str(&self.convfmt),
                SYM_ORS => self.ors = val.as_str(&self.convfmt),
                SYM_OFMT => self.ofmt = val.as_str(&self.convfmt),
                SYM_CONVFMT => self.convfmt = val.as_str(&self.convfmt),
                SYM_SUBSEP => self.subsep = val.as_str(&self.convfmt),
                SYM_RS => self.rs = val.as_str(&self.convfmt),
                SYM_RSTART => self.rstart = val.as_num().max(0.0) as usize,
                SYM_RLENGTH => self.rlength = val.as_num() as isize,
                SYM_ARGC => self.argc = val.as_num().max(0.0) as usize,
                SYM_IGNORECASE => self.ignorecase = val.as_num() != 0.0,
                SYM_LINT => self.lint_mode = val.as_num() != 0.0,
                SYM_RT => self.rt = val.as_str(&self.convfmt),
                SYM_NF => {
                    let target_nf = val.as_num().max(0.0) as usize;
                    if target_nf < self.fields.len() {
                        self.fields.truncate(target_nf);
                    } else if target_nf > self.fields.len() {
                        self.fields.resize(target_nf, Val::str_bytes(Vec::new()));
                    }
                    self.rebuild_rec();
                }
                SYM_NR => self.nr = val.as_num().max(0.0) as usize,
                SYM_FNR => self.fnr = val.as_num().max(0.0) as usize,
                SYM_FILENAME => self.filename = val.as_str(&self.convfmt),
                _ => {}
            }
            return;
        }
        if sym < SYM_BUILTIN_ARRAY_END {
            let err = self.format_array_scalar_err(sym);
            self.set_fatal(err);
            return;
        }
        let slot = self.sym_map[sym];
        match &self.slots[slot] {
            SymSlot::Array(_) => {
                let err = self.format_array_scalar_err(sym);
                self.set_fatal(err);
            }
            SymSlot::Uninit => {
                // If this is an alias to an uninit caller slot inside a function,
                // scalar assignment detaches into a fresh local slot (scalars are pass-by-value).
                if slot != sym {
                    let new_slot = self.slots.len();
                    self.slots.push(SymSlot::Scalar(val));
                    self.alias_origin.push(None);
                    self.sym_map[sym] = new_slot;
                } else {
                    self.slots[slot] = SymSlot::Scalar(val);
                }
            }
            SymSlot::Scalar(_) => {
                self.slots[slot] = SymSlot::Scalar(val);
            }
        }
    }

    fn get_array_mut(&mut self, sym: usize) -> Option<&mut AwkArray> {
        if sym < SYM_BUILTIN_SCALAR_END {
            let err = self.format_scalar_array_err(sym);
            self.set_fatal(err);
            return None;
        }
        let slot = self.sym_map[sym];
        match &self.slots[slot] {
            SymSlot::Scalar(_) => {
                let err = self.format_scalar_array_err(sym);
                self.set_fatal(err);
                return None;
            }
            SymSlot::Uninit => {
                self.slots[slot] = SymSlot::Array(AwkArray::new());
            }
            SymSlot::Array(_) => {}
        }
        match &mut self.slots[slot] {
            SymSlot::Array(m) => Some(m),
            _ => None,
        }
    }

    fn get_array_ref(&mut self, sym: usize) -> Option<&AwkArray> {
        if sym < SYM_BUILTIN_SCALAR_END {
            let err = self.format_scalar_array_err(sym);
            self.set_fatal(err);
            return None;
        }
        let slot = self.sym_map[sym];
        if matches!(self.slots[slot], SymSlot::Scalar(_)) {
            let err = self.format_scalar_array_err(sym);
            self.set_fatal(err);
            return None;
        }
        match &self.slots[slot] {
            SymSlot::Array(m) => Some(m),
            _ => None,
        }
    }

    fn join_keys(&mut self, exprs: &[Expr]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, e) in exprs.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(&self.subsep);
            }
            let v = self.eval(e);
            out.extend_from_slice(&v.as_str(&self.convfmt));
        }
        out
    }

    fn eval_lval(&mut self, e: &Expr) -> Option<LVal> {
        match e {
            Expr::Var(sym) => Some(LVal::Var(*sym)),
            Expr::Idx(arr, ks) => {
                let key = if ks.len() == 1 {
                    let kv = self.eval(&ks[0]);
                    kv.as_str(&self.convfmt)
                } else {
                    self.join_keys(ks)
                };
                Some(LVal::Idx(*arr, key))
            }
            Expr::Field(idx_e) => {
                let idx = self.eval(idx_e).as_num() as isize;
                Some(LVal::Field(idx))
            }
            _ => None,
        }
    }

    fn read_lval(&mut self, lv: &LVal) -> Val {
        match lv {
            LVal::Var(sym) => self.get_var(*sym),
            LVal::Idx(arr, key) => {
                if let Some(m) = self.get_array_ref(*arr) {
                    m.get(key).cloned().unwrap_or_else(Val::uninit)
                } else {
                    Val::uninit()
                }
            }
            LVal::Field(idx) => {
                if *idx <= 0 {
                    Val::field_str(self.raw_rec.clone())
                } else {
                    self.fields.get((*idx - 1) as usize).cloned().unwrap_or_else(Val::uninit)
                }
            }
        }
    }

    fn write_lval(&mut self, lv: &LVal, v: Val) {
        match lv {
            LVal::Var(sym) => self.set_var(*sym, v),
            LVal::Idx(arr, key) => {
                if let Some(m) = self.get_array_mut(*arr) {
                    m.insert_slice(key, v);
                }
            }
            LVal::Field(idx) => {
                if *idx <= 0 {
                    let s = v.as_str(&self.ofmt);
                    self.set_record(&s);
                } else {
                    let pos = (*idx - 1) as usize;
                    if pos >= self.fields.len() {
                        self.fields.resize(pos + 1, Val::str_bytes(Vec::new()));
                    }
                    self.fields[pos] = v;
                    self.rebuild_rec();
                }
            }
        }
    }

    fn eval(&mut self, e: &Expr) -> Val {
        if self.fatal_err.is_some() || self.exiting.is_some() {
            return Val::uninit();
        }
        match e {
            Expr::Num(f, bi) => {
                if self.bignum {
                    if let Some(b) = bi {
                        return Val::big_int(b.clone());
                    }
                }
                Val::num(*f)
            }
            Expr::Str(s) => Val::str_bytes(s.clone()),
            Expr::Regex(r) => {
                let ic = self.ignorecase;
                let hit = regex_search_cached(&mut self.re_cache, &self.raw_rec, r, ic).is_some();
                Val::num(if hit { 1.0 } else { 0.0 })
            }
            Expr::Var(n) => self.get_var(*n),
            Expr::Field(idx_e) => {
                let idx = self.eval(idx_e).as_num() as isize;
                if idx <= 0 {
                    Val::field_str(self.raw_rec.clone())
                } else {
                    self.fields.get((idx - 1) as usize).cloned().unwrap_or_else(Val::uninit)
                }
            }
            Expr::Idx(arr, ks) => {
                if ks.len() == 1 {
                    let kv = self.eval(&ks[0]);
                    if self.fatal_err.is_some() || self.exiting.is_some() {
                        return Val::uninit();
                    }
                    let mut sbuf = [0u8; 32];
                    let mut hbuf = Vec::new();
                    let kslice = kv.as_key_slice(&self.convfmt, &mut sbuf, &mut hbuf);
                    if let Some(m) = self.get_array_mut(*arr) {
                        if let Some(v) = m.get(kslice) {
                            return v.clone();
                        }
                        m.insert(kslice.to_vec(), Val::uninit());
                    }
                    return Val::uninit();
                }
                let key = self.join_keys(ks);
                if let Some(m) = self.get_array_mut(*arr) {
                    if let Some(v) = m.get(&key) {
                        v.clone()
                    } else {
                        m.insert(key, Val::uninit());
                        Val::uninit()
                    }
                } else {
                    Val::uninit()
                }
            }
            Expr::Assign(lhs, rhs) => {
                let lv = self.eval_lval(lhs);
                let v = self.eval(rhs);
                if self.fatal_err.is_some() || self.exiting.is_some() {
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
                let rv = self.eval(rhs);
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::uninit();
                }
                let cur = self.read_lval(&lv);
                let nv = self.eval_bin(*op, cur, rv);
                self.write_lval(&lv, nv.clone());
                nv
            }
            Expr::IncDec { target, inc, post } => {
                let Some(lv) = self.eval_lval(target) else {
                    return Val::uninit();
                };
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    return Val::uninit();
                }
                let cur = self.read_lval(&lv);
                let cnum = cur.as_num();
                let nv = Val::num(if *inc { cnum + 1.0 } else { cnum - 1.0 });
                self.write_lval(&lv, nv.clone());
                if *post { cur } else { nv }
            }
            Expr::Cond(c, t, f) => {
                if self.eval(c).is_true() { self.eval(t) } else { self.eval(f) }
            }
            Expr::Or(l, r) => Val::num(if self.eval(l).is_true() || self.eval(r).is_true() { 1.0 } else { 0.0 }),
            Expr::And(l, r) => Val::num(if self.eval(l).is_true() && self.eval(r).is_true() { 1.0 } else { 0.0 }),
            Expr::InArr(ks, arr) => {
                let k = if ks.len() == 1 {
                    let kv = self.eval(&ks[0]);
                    let mut sbuf = [0u8; 32];
                    let mut hbuf = Vec::new();
                    let kslice = kv.as_key_slice(&self.convfmt, &mut sbuf, &mut hbuf);
                    let hit = self.get_array_ref(*arr).is_some_and(|m| m.contains_key(kslice));
                    return Val::num(if hit { 1.0 } else { 0.0 });
                } else {
                    self.join_keys(ks)
                };
                let hit = self.get_array_ref(*arr).is_some_and(|m| m.contains_key(&k));
                Val::num(if hit { 1.0 } else { 0.0 })
            }
            Expr::Match(l, r, neg) => {
                let lv = self.eval(l).as_str(&self.ofmt);
                let pat = match r.as_ref() {
                    Expr::Regex(p) => p.clone(),
                    other => self.eval(other).as_str(&self.ofmt),
                };
                let ic = self.ignorecase;
                let hit = regex_search_cached(&mut self.re_cache, &lv, &pat, ic).is_some();
                Val::num(if hit ^ *neg { 1.0 } else { 0.0 })
            }
            Expr::Cmp(op, l, r) => {
                let lv = self.eval(l);
                let rv = self.eval(r);
                let both_num = (lv.is_numeric_val() || lv.is_uninit())
                    && (rv.is_numeric_val() || rv.is_uninit())
                    && (lv.is_numeric_val() || rv.is_numeric_val());
                let ord = if both_num {
                    lv.as_num().partial_cmp(&rv.as_num()).unwrap_or(core::cmp::Ordering::Equal)
                } else if lv.is_uninit() && rv.is_uninit() {
                    core::cmp::Ordering::Equal
                } else {
                    let mut lsbuf = [0u8; 32];
                    let mut lhbuf = Vec::new();
                    let mut rsbuf = [0u8; 32];
                    let mut rhbuf = Vec::new();
                    let lslice = lv.as_key_slice(&self.convfmt, &mut lsbuf, &mut lhbuf);
                    let rslice = rv.as_key_slice(&self.convfmt, &mut rsbuf, &mut rhbuf);
                    lslice.cmp(rslice)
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
                let mut out = self.eval(l).as_str(&self.convfmt);
                out.extend_from_slice(&self.eval(r).as_str(&self.convfmt));
                Val::str_bytes(out)
            }
            Expr::Bin(op, l, r) => {
                let lv = self.eval(l);
                let rv = self.eval(r);
                self.eval_bin(*op, lv, rv)
            }
            Expr::Unary(op, inner) => {
                let v = self.eval(inner);
                match *op {
                    b'-' => Val::num(-v.as_num()),
                    b'+' => Val::num(v.as_num()),
                    _ => Val::num(if v.is_true() { 0.0 } else { 1.0 }),
                }
            }
            Expr::Call(sym, args, _) => self.call_fn(*sym, args),
            Expr::Getline { var, source } => {
                let rs = self.rs.clone();
                let ic = self.ignorecase;
                let rec_opt: Result<Option<(Vec<u8>, Vec<u8>)>, ()> = match source {
                    GetlineSource::Current => {
                        let r = read_record_from(&self.cur_stream, &mut self.cur_pos, &rs, &mut self.re_cache, ic);
                        if r.is_some() {
                            self.nr += 1;
                            self.fnr += 1;
                        }
                        Ok(r)
                    }
                    GetlineSource::File(fe) => {
                        let fname = self.eval(fe).as_str(&self.convfmt);
                        if !self.files_in.contains_key(&fname) {
                            match self.sys.read_file(&fname) {
                                Ok(data) => {
                                    self.files_in.insert(fname.clone(), (data, 0));
                                }
                                Err(_) => return Val::num(-1.0),
                            }
                        }
                        let mut entry = self.files_in.remove(&fname).unwrap();
                        let res = read_record_from(&entry.0, &mut entry.1, &rs, &mut self.re_cache, ic);
                        self.files_in.insert(fname, entry);
                        Ok(res)
                    }
                    GetlineSource::Pipe(ce) => {
                        let cmd = self.eval(ce).as_str(&self.convfmt);
                        if !self.pipes_in.contains_key(&cmd) {
                            match self.sys.fork_exec_stdio(
                                b"/bin/sh",
                                &[b"sh", b"-c", &cmd],
                                None,
                                None,
                                true,
                                false,
                                None,
                            ) {
                                Ok((_, data, _)) => {
                                    self.pipes_in.insert(cmd.clone(), (data, 0));
                                }
                                Err(_) => return Val::num(-1.0),
                            }
                        }
                        let mut entry = self.pipes_in.remove(&cmd).unwrap();
                        let res = read_record_from(&entry.0, &mut entry.1, &rs, &mut self.re_cache, ic);
                        self.pipes_in.insert(cmd, entry);
                        Ok(res)
                    }
                };
                match rec_opt {
                    Err(()) => Val::num(-1.0),
                    Ok(None) => Val::num(0.0),
                    Ok(Some((rec, rt))) => {
                        self.rt = rt;
                        if let Some(target) = var {
                            if let Some(lv) = self.eval_lval(target) {
                                self.write_lval(&lv, Val::field_str(rec));
                            }
                        } else {
                            self.set_record(&rec);
                        }
                        Val::num(1.0)
                    }
                }
            }
        }
    }

    fn eval_bin(&self, op: u8, l: Val, r: Val) -> Val {
        if let (Some(lb), Some(rb)) = (l.as_big(self.bignum), r.as_big(self.bignum)) {
            match op {
                b'+' => return Val::big_int(lb.add(&rb)),
                b'-' => return Val::big_int(lb.sub(&rb)),
                b'*' => return Val::big_int(lb.mul(&rb)),
                b'^' if !rb.neg => {
                    let exp = rb.to_f64();
                    if exp <= 100000.0 {
                        return Val::big_int(lb.pow_u32(exp as u32));
                    }
                }
                _ => {}
            }
        }
        let a = l.as_num();
        let b = r.as_num();
        Val::num(match op {
            b'+' => a + b,
            b'-' => a - b,
            b'*' => a * b,
            b'/' => a / b,
            b'%' => a % b,
            b'^' => pow_f64(a, b),
            _ => 0.0,
        })
    }

    fn call_fn(&mut self, sym: usize, arg_exprs: &[Expr]) -> Val {
        let name = self.syms.name(sym).to_vec();
        match name.as_slice() {
            b"sub" | b"gsub" => {
                let global = name.as_slice() == b"gsub";
                let pat = match arg_exprs.first() {
                    Some(Expr::Regex(p)) => p.clone(),
                    Some(e) => self.eval(e).as_str(&self.ofmt),
                    None => Vec::new(),
                };
                let repl = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let target_expr = arg_exprs.get(2);
                let target_lv = target_expr.and_then(|te| self.eval_lval(te));
                let cur_s = match &target_lv {
                    Some(lv) => self.read_lval(lv).as_str(&self.ofmt),
                    None => self.raw_rec.clone(),
                };
                let ic = self.ignorecase;
                let pm = self.posix_mode;
                let (cnt, replaced) = regex_subst(&mut self.re_cache, &cur_s, &pat, &repl, global, pm, ic);
                if let Some(lv) = target_lv {
                    self.write_lval(&lv, Val::str_bytes(replaced));
                } else {
                    self.set_record(&replaced);
                }
                return Val::num(cnt as f64);
            }
            b"gensub" => {
                let pat = match arg_exprs.first() {
                    Some(Expr::Regex(p)) => p.clone(),
                    Some(e) => self.eval(e).as_str(&self.ofmt),
                    None => Vec::new(),
                };
                let repl = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let how_v = arg_exprs.get(2).map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                let target_s = match arg_exprs.get(3) {
                    Some(e) => self.eval(e).as_str(&self.ofmt),
                    None => self.raw_rec.clone(),
                };
                let how_s = how_v.as_str(&self.convfmt);
                let how_many: isize = if how_s.first().is_some_and(|&c| c == b'g' || c == b'G') {
                    -1
                } else {
                    (how_v.as_num() as isize).max(1)
                };
                let ic = self.ignorecase;
                let out = regex_gensub(&mut self.re_cache, &target_s, &pat, &repl, how_many, ic);
                return Val::str_bytes(out);
            }
            b"split" => {
                let s = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let arr_sym = match arg_exprs.get(1) {
                    Some(Expr::Var(a)) => *a,
                    _ => return Val::num(0.0),
                };
                let (sep, is_regex_sep) = match arg_exprs.get(2) {
                    Some(Expr::Regex(p)) => (p.clone(), true),
                    Some(e) => (self.eval(e).as_str(&self.ofmt), false),
                    None => (self.fs.clone(), false),
                };
                let ic = self.ignorecase;
                let parts = split_regex_bytes(&mut self.re_cache, &s, &sep, is_regex_sep, ic);
                let n = parts.len();
                let Some(map) = self.get_array_mut(arr_sym) else {
                    return Val::num(0.0);
                };
                map.clear();
                for (i, p) in parts.into_iter().enumerate() {
                    let mut kbuf = [0u8; 32];
                    let klen = fmt_i64_into((i + 1) as i64, &mut kbuf);
                    map.insert_slice(&kbuf[..klen], Val::field_str(p));
                }
                return Val::num(n as f64);
            }
            b"match" => {
                let s = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let pat = match arg_exprs.get(1) {
                    Some(Expr::Regex(p)) => p.clone(),
                    Some(e) => self.eval(e).as_str(&self.ofmt),
                    None => Vec::new(),
                };
                let ic = self.ignorecase;
                let caps = regex_search_caps(&mut self.re_cache, &s, &pat, ic);
                if let Some(Expr::Var(arr_sym)) = arg_exprs.get(2) {
                    if let Some(map) = self.get_array_mut(*arr_sym) {
                        map.clear();
                        if let Some(ref cg) = caps {
                            for (idx, span_opt) in cg.iter().enumerate() {
                                if let Some((st, en)) = span_opt {
                                    map.insert(
                                        format!("{idx}").into_bytes(),
                                        Val::str_bytes(s[*st..*en].to_vec()),
                                    );
                                }
                            }
                        }
                    }
                }
                if let Some(cg) = caps {
                    if let Some(Some((st, en))) = cg.first() {
                        let rstart = if self.bytes_mode {
                            *st + 1
                        } else {
                            core::str::from_utf8(&s[..*st]).map(|u| u.chars().count() + 1).unwrap_or(*st + 1)
                        };
                        let rlen = if self.bytes_mode {
                            *en - *st
                        } else {
                            core::str::from_utf8(&s[*st..*en]).map(|u| u.chars().count()).unwrap_or(*en - *st)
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
            b"typeof" => {
                if let Some(Expr::Var(vsym)) = arg_exprs.first() {
                    if *vsym >= SYM_BUILTIN_SCALAR_END {
                        let slot = self.sym_map[*vsym];
                        if matches!(self.slots[slot], SymSlot::Array(_)) {
                            return Val::str_bytes(b"array".to_vec());
                        }
                    }
                }
                let v = arg_exprs.first().map(|e| self.eval(e)).unwrap_or_else(Val::uninit);
                let tname: &[u8] = if v.has_num && v.has_str {
                    b"strnum"
                } else if v.has_num {
                    b"number"
                } else if v.has_str {
                    b"string"
                } else {
                    b"unassigned"
                };
                return Val::str_bytes(tname.to_vec());
            }
            b"length" => {
                if let Some(Expr::Var(vsym)) = arg_exprs.first() {
                    if *vsym >= SYM_BUILTIN_SCALAR_END {
                        let slot = self.sym_map[*vsym];
                        if let SymSlot::Array(ref arr) = self.slots[slot] {
                            return Val::num(arr.table_size as f64);
                        }
                    }
                }
                let s = arg_exprs.first().map(|e| self.eval(e).as_str(&self.convfmt)).unwrap_or_else(|| self.raw_rec.clone());
                let len = if self.bytes_mode {
                    s.len()
                } else {
                    match core::str::from_utf8(&s) {
                        Ok(u) => u.chars().count(),
                        Err(_) => s.len(),
                    }
                };
                return Val::num(len as f64);
            }
            _ => {}
        }

        match name.as_slice() {
            b"int" => {
                let v = arg_exprs.first().map(|e| self.eval(e).as_num()).unwrap_or(0.0);
                let res = if v >= 0.0 { floor_f64(v) } else { -floor_f64(-v) };
                return Val::num(res);
            }
            b"sqrt" => return Val::num(sqrt_f64(arg_exprs.first().map(|e| self.eval(e).as_num()).unwrap_or(0.0))),
            b"exp" => return Val::num(exp_f64(arg_exprs.first().map(|e| self.eval(e).as_num()).unwrap_or(0.0))),
            b"log" => return Val::num(ln_f64(arg_exprs.first().map(|e| self.eval(e).as_num()).unwrap_or(0.0))),
            b"sin" => return Val::num(sin_f64(arg_exprs.first().map(|e| self.eval(e).as_num()).unwrap_or(0.0))),
            b"cos" => return Val::num(cos_f64(arg_exprs.first().map(|e| self.eval(e).as_num()).unwrap_or(0.0))),
            b"atan2" => {
                let y = arg_exprs.first().map(|e| self.eval(e).as_num()).unwrap_or(0.0);
                let x = arg_exprs.get(1).map(|e| self.eval(e).as_num()).unwrap_or(0.0);
                return Val::num(atan2_f64(y, x));
            }
            b"rand" => return Val::num(self.rng.rand()),
            b"srand" => {
                let ns = arg_exprs.first().map(|e| self.eval(e).as_num() as u64);
                return Val::num(self.rng.srand(ns, self.sys));
            }
            _ => {}
        }

        if let Some(f) = self.funcs.get(&sym).cloned() {
            // Prepare parameter slots before binding `sym_map`
            let prev_slots_len = self.slots.len();
            let mut new_bindings: Vec<(usize, usize, Option<usize>)> = Vec::with_capacity(f.params.len());
            for (idx, &p_sym) in f.params.iter().enumerate() {
                let arg_e = arg_exprs.get(idx);
                if let Some(Expr::Var(arg_sym)) = arg_e {
                    if *arg_sym >= SYM_BUILTIN_SCALAR_END {
                        let arg_slot = self.sym_map[*arg_sym];
                        match &self.slots[arg_slot] {
                            SymSlot::Array(_) | SymSlot::Uninit => {
                                new_bindings.push((p_sym, arg_slot, Some(*arg_sym)));
                                continue;
                            }
                            SymSlot::Scalar(v) => {
                                let new_slot = self.slots.len();
                                self.slots.push(SymSlot::Scalar(v.clone()));
                                self.alias_origin.push(None);
                                new_bindings.push((p_sym, new_slot, None));
                                continue;
                            }
                        }
                    }
                }
                let val_slot = match arg_e {
                    Some(e) => SymSlot::Scalar(self.eval(e)),
                    None => SymSlot::Uninit,
                };
                if self.fatal_err.is_some() || self.exiting.is_some() {
                    self.slots.truncate(prev_slots_len);
                    self.alias_origin.truncate(prev_slots_len);
                    return Val::uninit();
                }
                let new_slot = self.slots.len();
                self.slots.push(val_slot);
                self.alias_origin.push(None);
                new_bindings.push((p_sym, new_slot, None));
            }

            let mut saved_map: Vec<(usize, usize, Option<usize>)> = Vec::with_capacity(new_bindings.len());
            for (p_sym, new_slot, orig_sym_opt) in new_bindings {
                let old_slot = self.sym_map[p_sym];
                let old_orig = self.alias_origin[new_slot];
                saved_map.push((p_sym, old_slot, old_orig));
                self.sym_map[p_sym] = new_slot;
                if orig_sym_opt.is_some() {
                    self.alias_origin[new_slot] = orig_sym_opt;
                }
            }

            let flow = self.exec(&f.body);
            let ret = match flow {
                Flow::Return(v) => v,
                Flow::Exit(c) => {
                    self.exiting = Some(c);
                    Val::uninit()
                }
                _ => Val::uninit(),
            };

            for (p_sym, old_slot, old_orig) in saved_map.into_iter().rev() {
                let cur_slot = self.sym_map[p_sym];
                if cur_slot < prev_slots_len {
                    self.alias_origin[cur_slot] = old_orig;
                }
                self.sym_map[p_sym] = old_slot;
            }
            self.slots.truncate(prev_slots_len);
            self.alias_origin.truncate(prev_slots_len);
            return ret;
        }

        let mut args = Vec::with_capacity(arg_exprs.len());
        for a in arg_exprs {
            args.push(self.eval(a));
        }
        match name.as_slice() {
            b"tolower" => {
                let mut s = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                s.make_ascii_lowercase();
                Val::str_bytes(s)
            }
            b"toupper" => {
                let mut s = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                s.make_ascii_uppercase();
                Val::str_bytes(s)
            }
            b"substr" => {
                let s = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let pos = (args.get(1).map(|v| v.as_num()).unwrap_or(1.0).max(0.0)) as usize;
                let rlen = args.get(2).map(|v| v.as_num().max(0.0) as usize).unwrap_or(s.len());
                let (off, take) = awk_substr_span(pos, rlen, s.len());
                Val::str_bytes(s[off..off + take].to_vec())
            }
            b"index" => {
                let hay = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let ned = args.get(1).map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                if ned.is_empty() {
                    return Val::num(1.0);
                }
                let idx = hay.windows(ned.len()).position(|w| w == ned.as_slice()).map(|p| p + 1).unwrap_or(0);
                Val::num(idx as f64)
            }
            b"sprintf" => Val::str_bytes(format_printf(&args, &self.convfmt)),
            b"system" => {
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
                if target.is_empty() {
                    if !self.stdout_buf.is_empty() {
                        let _ = self.sys.write_stdout(&self.stdout_buf);
                        let _ = self.sys.flush_stdout();
                        self.stdout_buf.clear();
                    }
                    let fout: Vec<(Vec<u8>, Vec<u8>)> = core::mem::take(&mut self.files_out).into_iter().collect();
                    for (fname, buf) in fout {
                        let _ = write_file_all(self.sys, &fname, &buf);
                    }
                } else if let Some(buf) = self.files_out.remove(&target) {
                    let _ = write_file_all(self.sys, &target, &buf);
                }
                Val::num(0.0)
            }
            b"close" => {
                if let Some(v) = args.first() {
                    let fname = v.as_str(&self.convfmt);
                    if let Some(buf) = self.files_out.remove(&fname) {
                        let _ = write_file_all(self.sys, &fname, &buf);
                    }
                    self.files_in.remove(&fname);
                    self.pipes_in.remove(&fname);
                    if let Some(buf) = self.pipes_out.remove(&fname) {
                        let _ = self.sys.fork_exec_stdio(
                            b"/bin/sh",
                            &[b"sh", b"-c", &fname],
                            None,
                            Some(&buf),
                            false,
                            false,
                            None,
                        );
                    }
                }
                Val::num(0.0)
            }
            b"ord" if self.ordchr_enabled => {
                let s = args.first().map(|v| v.as_str(&self.ofmt)).unwrap_or_default();
                Val::num(s.first().copied().unwrap_or(0) as f64)
            }
            b"chr" if self.ordchr_enabled => {
                let ch = args.first().map(|v| v.as_num() as u8).unwrap_or(0);
                Val::str_bytes(vec![ch])
            }
            _ => Val::uninit(),
        }
    }

    fn emit_to_redir(&mut self, redir: &Redir, data: &[u8]) {
        match redir {
            Redir::None => self.stdout_buf.extend_from_slice(data),
            Redir::Trunc(e) => {
                let fname = self.eval(e).as_str(&self.convfmt);
                self.files_out.entry(fname).or_default().extend_from_slice(data);
            }
            Redir::Append(e) => {
                let fname = self.eval(e).as_str(&self.convfmt);
                if !self.files_out.contains_key(&fname) {
                    let existing = self.sys.read_file(&fname).unwrap_or_default();
                    self.files_out.insert(fname.clone(), existing);
                }
                self.files_out.entry(fname).or_default().extend_from_slice(data);
            }
            Redir::Pipe(e) => {
                let cmd = self.eval(e).as_str(&self.convfmt);
                self.pipes_out.entry(cmd).or_default().extend_from_slice(data);
            }
        }
    }

    fn exec(&mut self, stmt: &Stmt) -> Flow {
        if self.fatal_err.is_some() {
            return Flow::Exit(Some(2));
        }
        if let Some(ec) = self.exiting {
            return Flow::Exit(ec);
        }
        match stmt {
            Stmt::Empty => Flow::None,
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
                let _ = self.eval(e);
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                if let Some(ec) = self.exiting {
                    return Flow::Exit(ec);
                }
                Flow::None
            }
            Stmt::Print(args, redir) => {
                let mut line = Vec::new();
                if args.is_empty() {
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
                        line.extend_from_slice(&val.as_str(&self.ofmt));
                    }
                }
                line.extend_from_slice(&self.ors);
                self.emit_to_redir(redir, &line);
                Flow::None
            }
            Stmt::Printf(args, redir) => {
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    vals.push(self.eval(a));
                    if self.fatal_err.is_some() {
                        return Flow::Exit(Some(2));
                    }
                    if let Some(ec) = self.exiting {
                        return Flow::Exit(ec);
                    }
                }
                let bytes = format_printf(&vals, &self.ofmt);
                self.emit_to_redir(redir, &bytes);
                Flow::None
            }
            Stmt::If(c, tb, fb) => {
                if self.eval(c).is_true() {
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    self.exec(tb)
                } else if let Some(else_s) = fb {
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    self.exec(else_s)
                } else {
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    Flow::None
                }
            }
            Stmt::While(c, body) => {
                while self.eval(c).is_true() {
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                }
                Flow::None
            }
            Stmt::DoWhile(body, c) => {
                loop {
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                    if !self.eval(c).is_true() {
                        break;
                    }
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                }
                Flow::None
            }
            Stmt::For(init, cond, step, body) => {
                if let Some(ie) = init {
                    let _ = self.eval(ie);
                    if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                    if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                }
                loop {
                    if let Some(ce) = cond {
                        if !self.eval(ce).is_true() {
                            break;
                        }
                        if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                        if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    }
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                    if let Some(se) = step {
                        let _ = self.eval(se);
                        if self.fatal_err.is_some() { return Flow::Exit(Some(2)); }
                        if let Some(ec) = self.exiting { return Flow::Exit(ec); }
                    }
                }
                Flow::None
            }
            Stmt::ForIn(var, arr, body) => {
                let mut keys: Vec<Vec<u8>> = self
                    .get_array_ref(*arr)
                    .map(|m| m.keys())
                    .unwrap_or_default();
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                let ofmt_copy = self.ofmt.clone();
                let sort_mode = self
                    .get_array_ref(SYM_PROCINFO)
                    .and_then(|m| m.get(b"sorted_in".as_slice()))
                    .map(|v| v.as_str(&ofmt_copy))
                    .unwrap_or_default();
                if sort_mode == b"@ind_str_asc" {
                    keys.sort();
                } else if sort_mode == b"@ind_str_desc" {
                    keys.sort_by(|a, b| b.cmp(a));
                }
                for k in keys {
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
            Stmt::Break => Flow::Break,
            Stmt::Continue => Flow::Continue,
            Stmt::Next => Flow::Next,
            Stmt::Nextfile => Flow::Nextfile,
            Stmt::Exit(e) => {
                let code = e.as_ref().map(|ex| self.eval(ex).as_num() as i32);
                Flow::Exit(code)
            }
            Stmt::Return(e) => {
                let v = e.as_ref().map(|ex| self.eval(ex)).unwrap_or_else(Val::uninit);
                Flow::Return(v)
            }
            Stmt::Delete(arr, idx) => {
                if let Some(ks) = idx {
                    let k = self.join_keys(ks);
                    if let Some(m) = self.get_array_mut(*arr) {
                        m.remove(&k);
                    }
                } else if let Some(m) = self.get_array_mut(*arr) {
                    m.clear();
                }
                if self.fatal_err.is_some() {
                    return Flow::Exit(Some(2));
                }
                Flow::None
            }
        }
    }
}

fn get_or_compile_regex<'a>(
    cache: &'a mut BTreeMap<(Vec<u8>, bool), AwkRegex>,
    pat: &[u8],
    ignore_case: bool,
) -> Option<&'a AwkRegex> {
    let key = (pat.to_vec(), ignore_case);
    if !cache.contains_key(&key) {
        let compiled = AwkRegex::compile(pat, ignore_case).ok()?;
        cache.insert(key.clone(), compiled);
    }
    cache.get(&key)
}

fn regex_search_cached(
    cache: &mut BTreeMap<(Vec<u8>, bool), AwkRegex>,
    hay: &[u8],
    pat: &[u8],
    ignore_case: bool,
) -> Option<(usize, usize)> {
    let re = get_or_compile_regex(cache, pat, ignore_case)?;
    let (st, en, _) = re.find_next_captures(hay, 0, false)?;
    Some((st, en))
}

fn regex_search_caps(
    cache: &mut BTreeMap<(Vec<u8>, bool), AwkRegex>,
    hay: &[u8],
    pat: &[u8],
    ignore_case: bool,
) -> Option<Vec<Option<(usize, usize)>>> {
    let re = get_or_compile_regex(cache, pat, ignore_case)?;
    let (st, en, mut caps) = re.find_next_captures(hay, 0, true)?;
    caps.insert(0, Some((st, en)));
    Some(caps)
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

fn regex_subst(
    cache: &mut BTreeMap<(Vec<u8>, bool), AwkRegex>,
    hay: &[u8],
    pat: &[u8],
    repl: &[u8],
    global: bool,
    posix_mode: bool,
    ignore_case: bool,
) -> (usize, Vec<u8>) {
    let Some(re) = get_or_compile_regex(cache, pat, ignore_case).cloned() else {
        return (0, hay.to_vec());
    };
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
                out.extend_from_slice(&hay[pos..=st]);
                pos = st + 1;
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
                out.push(hay[st]);
                pos = st + 1;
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

fn regex_gensub(
    cache: &mut BTreeMap<(Vec<u8>, bool), AwkRegex>,
    hay: &[u8],
    pat: &[u8],
    repl: &[u8],
    how_many: isize,
    ignore_case: bool,
) -> Vec<u8> {
    let Some(re) = get_or_compile_regex(cache, pat, ignore_case).cloned() else {
        return hay.to_vec();
    };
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
                out.extend_from_slice(&hay[pos..=st]);
                pos = st + 1;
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
                out.push(hay[st]);
                pos = st + 1;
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

fn split_regex_bytes(
    cache: &mut BTreeMap<(Vec<u8>, bool), AwkRegex>,
    s: &[u8],
    sep: &[u8],
    is_regex_sep: bool,
    ignore_case: bool,
) -> Vec<Vec<u8>> {
    if s.is_empty() {
        return Vec::new();
    }
    if sep.is_empty() {
        return s.iter().map(|&b| vec![b]).collect();
    }
    if !is_regex_sep && sep == b" " {
        let mut res = Vec::new();
        let mut i = 0usize;
        while i < s.len() {
            while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n') {
                i += 1;
            }
            if i >= s.len() {
                break;
            }
            let st = i;
            while i < s.len() && !matches!(s[i], b' ' | b'\t' | b'\n') {
                i += 1;
            }
            res.push(s[st..i].to_vec());
        }
        return res;
    }
    if !is_regex_sep && sep.len() == 1 {
        let delim = sep[0];
        return s.split(|&b| b == delim).map(|p| p.to_vec()).collect();
    }
    let Some(re) = get_or_compile_regex(cache, sep, ignore_case).cloned() else {
        return vec![s.to_vec()];
    };
    let mut res = Vec::new();
    let mut pos = 0usize;
    let mut prev_nonempty_end: Option<usize> = None;
    while pos <= s.len() {
        let Some((st, en, _)) = re.find_next_captures(s, pos, false) else {
            res.push(s[pos..].to_vec());
            break;
        };
        if en == st {
            if prev_nonempty_end == Some(st) || st == 0 || st == s.len() {
                if st < s.len() {
                    pos += 1;
                    prev_nonempty_end = None;
                    continue;
                } else {
                    res.push(s[pos..].to_vec());
                    break;
                }
            }
            res.push(s[pos..st].to_vec());
            pos = st;
            prev_nonempty_end = Some(st);
            continue;
        }
        res.push(s[pos..st].to_vec());
        prev_nonempty_end = Some(en);
        pos = en;
    }
    res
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

fn read_awk_prog_file(sys: &mut dyn Sys, pf: &[u8]) -> Result<Vec<u8>, i32> {
    if pf == b"-" {
        return Ok(read_stdin_bytes(sys));
    }
    if pf.contains(&b'/') {
        return sys.read_file(pf);
    }
    let awkpath = sys
        .env_var(b"AWKPATH")
        .unwrap_or_else(|| b".:/usr/local/share/awk:/usr/share/awk".to_vec());
    for dir in awkpath.split(|&b| b == b':') {
        let base = if dir.is_empty() { b".".as_slice() } else { dir };
        let mut cand = base.to_vec();
        if !cand.ends_with(b"/") {
            cand.push(b'/');
        }
        cand.extend_from_slice(pf);
        if let Ok(d) = sys.read_file(&cand) {
            return Ok(d);
        }
        if !pf.ends_with(b".awk") {
            cand.extend_from_slice(b".awk");
            if let Ok(d) = sys.read_file(&cand) {
                return Ok(d);
            }
        }
    }
    sys.read_file(pf)
}

pub fn run_gawk(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"gawk");
    let short_prog = prog
        .rsplit(|&b| b == b'/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(b"gawk");
    let mut fs = b" ".to_vec();
    let mut assigns: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut sources: Vec<Vec<u8>> = Vec::new();
    let mut prog_files: Vec<Vec<u8>> = Vec::new();
    let mut rest_operands: Vec<Vec<u8>> = Vec::new();
    let mut bytes_mode = false;
    let mut bignum = false;
    let mut csv_mode = false;
    let mut posix_mode = false;
    let mut lint_mode = false;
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
            let sp = String::from_utf8_lossy(short_prog);
            let text = String::from_utf8_lossy(GAWK_HELP)
                .replace("Usage: gawk ", &format!("Usage: {sp} "))
                .replace("\tgawk ", &format!("\t{sp} "));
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
        } else if !end_opts && (a == b"-L" || a.starts_with(b"-L") || a.starts_with(b"--lint")) {
            lint_mode = true;
            if a == b"-L" && i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                // optional lint arg only if attached in gawk, leave next arg
            }
        } else if !end_opts && (a == b"-c" || a == b"--traditional") {
            // accepted
        } else if !end_opts && (a == b"-F" || a.starts_with(b"-F") || a.starts_with(b"--field-separator=")) {
            let v = if let Some(r) = a.strip_prefix(b"--field-separator=") {
                r
            } else if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b" "
            };
            fs = v.to_vec();
        } else if !end_opts && (a == b"-v" || a.starts_with(b"-v") || a.starts_with(b"--assign=")) {
            let spec = if let Some(r) = a.strip_prefix(b"--assign=") {
                r
            } else if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            if let Some(eq) = spec.iter().position(|&b| b == b'=') {
                assigns.push((spec[..eq].to_vec(), spec[eq + 1..].to_vec()));
            }
        } else if !end_opts && (a == b"-f" || a.starts_with(b"-f") || a.starts_with(b"--file=")) {
            let f = if let Some(r) = a.strip_prefix(b"--file=") {
                r
            } else if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            prog_files.push(f.to_vec());
        } else if !end_opts && (a == b"-e" || a.starts_with(b"-e") || a.starts_with(b"--source=")) {
            let s = if let Some(r) = a.strip_prefix(b"--source=") {
                r
            } else if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            sources.push(s.to_vec());
        } else if !end_opts && a.starts_with(b"-") && a.len() > 1 {
            let sp = String::from_utf8_lossy(short_prog);
            let text = String::from_utf8_lossy(GAWK_HELP)
                .replace("Usage: gawk ", &format!("Usage: {sp} "))
                .replace("\tgawk ", &format!("\t{sp} "));
            emit_stderr(sys, text.as_bytes());
            return 1;
        } else {
            rest_operands.push(a.to_vec());
        }
        i += 1;
    }

    let mut full_src = Vec::new();
    let mut src_map: Vec<(usize, Vec<u8>, usize)> = Vec::new();
    let mut cur_global_line = 1usize;
    let sp_str = String::from_utf8_lossy(short_prog);

    for pf in prog_files {
        match read_awk_prog_file(sys, &pf) {
            Ok(d) => {
                let n_lines = d.iter().filter(|&&b| b == b'\n').count().max(1);
                if lint_mode && !d.is_empty() && !d.ends_with(b"\n") {
                    let msg = format!(
                        "{sp_str}: {}:{n_lines}: warning: source file does not end in newline\n",
                        String::from_utf8_lossy(&pf)
                    );
                    emit_stderr(sys, msg.as_bytes());
                }
                src_map.push((cur_global_line, pf, n_lines));
                full_src.extend_from_slice(&d);
                if !d.ends_with(b"\n") {
                    full_src.push(b'\n');
                }
                cur_global_line += d.iter().filter(|&&b| b == b'\n').count()
                    + usize::from(!d.ends_with(b"\n"));
            }
            Err(_) => {
                let mut msg = format!("{sp_str}: fatal: can't open source file `").into_bytes();
                msg.extend_from_slice(&pf);
                msg.extend_from_slice(b"' for reading: No such file or directory\n");
                emit_stderr(sys, &msg);
                return 2;
            }
        }
    }
    for s in sources {
        src_map.push((cur_global_line, b"cmd. line".to_vec(), 1));
        full_src.extend_from_slice(&s);
        full_src.push(b'\n');
        cur_global_line += s.iter().filter(|&&b| b == b'\n').count() + 1;
    }

    let mut input_files = Vec::new();
    if full_src.is_empty() {
        if let Some(first) = rest_operands.first() {
            src_map.push((1, b"cmd. line".to_vec(), 1));
            full_src = first.clone();
            input_files.extend_from_slice(&rest_operands[1..]);
        }
    } else {
        input_files = rest_operands;
    }

    let format_src_loc = |gline: usize| -> (String, usize) {
        let mut chosen_name = String::from("cmd. line");
        let mut local_line = gline;
        for (start_gl, nm, _) in &src_map {
            if gline >= *start_gl {
                chosen_name = String::from(core::str::from_utf8(nm).unwrap_or("cmd. line"));
                local_line = gline - *start_gl + 1;
            }
        }
        (chosen_name, local_line)
    };

    let toks = match tokenize(&full_src) {
        Ok(t) => t,
        Err((err_line, _, true)) => {
            let (sname, lline) = format_src_loc(err_line);
            let msg = format!(
                "{sp_str}: {sname}:{lline}: fatal: error: invalid character '\\000' in source code\n"
            );
            emit_stderr(sys, msg.as_bytes());
            return 2;
        }
        Err((err_line, err_col, false)) => {
            let (sname, lline) = format_src_loc(err_line);
            let src_line = full_src
                .split(|&b| b == b'\n')
                .nth(err_line.saturating_sub(1))
                .unwrap_or(b"");
            let mut msg = format!("{sp_str}: {sname}:{lline}: ").into_bytes();
            msg.extend_from_slice(src_line);
            msg.push(b'\n');
            msg.extend_from_slice(format!("{sp_str}: {sname}:{lline}: ").as_bytes());
            for _ in 0..err_col {
                msg.push(b' ');
            }
            msg.extend_from_slice(b"^ syntax error\n");
            emit_stderr(sys, &msg);
            return 1;
        }
    };

    let mut syms = SymTable::new();
    let parsed = {
        let mut p = Parser { src: &full_src, toks: &toks, pos: 0, syms: &mut syms };
        p.parse_program()
    };
    let program = match parsed {
        Ok(p) => p,
        Err((err_line, err_col)) => {
            let (sname, lline) = format_src_loc(err_line);
            let src_line = full_src
                .split(|&b| b == b'\n')
                .nth(err_line.saturating_sub(1))
                .unwrap_or(b"");
            let mut msg = format!("{sp_str}: {sname}:{lline}: ").into_bytes();
            msg.extend_from_slice(src_line);
            msg.push(b'\n');
            msg.extend_from_slice(format!("{sp_str}: {sname}:{lline}: ").as_bytes());
            for _ in 0..err_col {
                msg.push(b' ');
            }
            msg.extend_from_slice(b"^ syntax error\n");
            emit_stderr(sys, &msg);
            return 1;
        }
    };

    if let Some(err_bytes) = validate_program(&program, &syms, short_prog, &src_map) {
        emit_stderr(sys, &err_bytes);
        return 1;
    }

    let mut ordchr_enabled = false;
    let awklib = sys.env_var(b"AWKLIBPATH").unwrap_or_default();
    for (ext, _ln) in &program.loads {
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
        if ext == b"ordchr" {
            ordchr_enabled = true;
        }
    }

    let num_syms = syms.names.len();
    let mut slots = vec![SymSlot::Uninit; num_syms];
    slots[SYM_ARGV] = SymSlot::Array(AwkArray::new());
    slots[SYM_ENVIRON] = SymSlot::Array(AwkArray::new());
    slots[SYM_PROCINFO] = SymSlot::Array(AwkArray::new());
    let sym_map: Vec<usize> = (0..num_syms).collect();
    let alias_origin = vec![None; num_syms];

    let mut vm = Vm {
        sys,
        prog_name: short_prog.to_vec(),
        syms,
        slots,
        sym_map,
        alias_origin,
        funcs: program.funcs,
        re_cache: BTreeMap::new(),
        fields: Vec::new(),
        raw_rec: Vec::new(),
        fs,
        ofs: b" ".to_vec(),
        ors: b"\n".to_vec(),
        ofmt: b"%.6g".to_vec(),
        convfmt: b"%.6g".to_vec(),
        subsep: vec![0x1c],
        rs: b"\n".to_vec(),
        rt: Vec::new(),
        rstart: 0,
        rlength: -1,
        ignorecase: false,
        lint_mode,
        posix_mode,
        argc: 1 + input_files.len(),
        rng: GawkRng::new(),
        csv_mode,
        bytes_mode,
        bignum,
        ordchr_enabled,
        nr: 0,
        fnr: 0,
        filename: Vec::new(),
        cur_stream: Vec::new(),
        cur_pos: 0,
        stdout_buf: Vec::new(),
        files_out: BTreeMap::new(),
        files_in: BTreeMap::new(),
        pipes_in: BTreeMap::new(),
        pipes_out: BTreeMap::new(),
        fatal_err: None,
        exiting: None,
    };

    {
        if let SymSlot::Array(ref mut argv_map) = vm.slots[SYM_ARGV] {
            argv_map.insert(b"0".to_vec(), Val::str_bytes(short_prog.to_vec()));
            for (idx, op) in input_files.iter().enumerate() {
                argv_map.insert(format!("{}", idx + 1).into_bytes(), Val::field_str(op.clone()));
            }
        }
    }

    {
        let envs = vm.sys.env_vars();
        if let SymSlot::Array(ref mut env_map) = vm.slots[SYM_ENVIRON] {
            for (k, v) in envs {
                env_map.insert(k, Val::field_str(v));
            }
        }
    }

    for (k, v) in assigns {
        let val = Val::field_str(v);
        let sym = vm.syms.intern(&k);
        if sym >= vm.slots.len() {
            let new_idx = vm.slots.len();
            vm.slots.push(SymSlot::Uninit);
            vm.sym_map.push(new_idx);
            vm.alias_origin.push(None);
        }
        vm.set_var(sym, val);
    }

    let mut exit_code: Option<i32> = None;
    let mut exit_started = false;
    for r in program.rules.iter().filter(|r| r.is_begin) {
        if let Flow::Exit(c) = vm.exec(&r.body) {
            exit_started = true;
            if let Some(code) = c {
                exit_code = Some(code);
            } else if exit_code.is_none() {
                exit_code = Some(0);
            }
            break;
        }
    }

    fn split_assign(op: &[u8]) -> Option<(&[u8], &[u8])> {
        let eq = op.iter().position(|&b| b == b'=')?;
        let name = &op[..eq];
        if name.is_empty()
            || !(name[0].is_ascii_alphabetic() || name[0] == b'_')
            || !name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        Some((name, &op[eq + 1..]))
    }

    let main_rules: Vec<&Rule> = program.rules.iter().filter(|r| !r.is_begin && !r.is_end).collect();
    let mut range_active = vec![false; main_rules.len()];
    let has_main = !main_rules.is_empty();
    let reads_input = has_main || program.rules.iter().any(|r| r.is_end);
    let mut saw_file_operand = false;
    let mut io_err = false;

    if !exit_started && vm.fatal_err.is_none() {
        'operand_loop: for idx in 0..input_files.len() {
            // Check ARGV dynamically in case BEGIN deleted ARGV[i]
            let key_bytes = format!("{}", idx + 1).into_bytes();
            let op_opt = match &vm.slots[SYM_ARGV] {
                SymSlot::Array(m) => m.get(&key_bytes).map(|v| v.as_str(&vm.convfmt)),
                _ => None,
            };
            let Some(op) = op_opt else {
                continue;
            };
            if op.is_empty() {
                continue;
            }
            if let Some((k, v)) = split_assign(&op) {
                let k_vec = k.to_vec();
                let v_vec = v.to_vec();
                let sym = vm.syms.intern(&k_vec);
                if sym >= vm.slots.len() {
                    let new_idx = vm.slots.len();
                    vm.slots.push(SymSlot::Uninit);
                    vm.sym_map.push(new_idx);
                    vm.alias_origin.push(None);
                }
                vm.set_var(sym, Val::field_str(v_vec));
                continue;
            }
            saw_file_operand = true;
            if !reads_input {
                continue;
            }
            let data = if op == b"-" {
                read_stdin_bytes(vm.sys)
            } else {
                match vm.sys.read_file(&op) {
                    Ok(d) => d,
                    Err(_) => {
                        let msg = format!(
                            "{}: fatal: cannot open file `{}' for reading\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&op)
                        );
                        emit_stderr(vm.sys, msg.as_bytes());
                        io_err = true;
                        break 'operand_loop;
                    }
                }
            };
            vm.filename = op;
            vm.fnr = 0;
            vm.cur_stream = data;
            vm.cur_pos = 0;
            loop {
                let rs = vm.rs.clone();
                let ic = vm.ignorecase;
                let Some((rec, rt)) = read_record_from(&vm.cur_stream, &mut vm.cur_pos, &rs, &mut vm.re_cache, ic) else {
                    break;
                };
                vm.nr += 1;
                vm.fnr += 1;
                vm.rt = rt;
                vm.set_record(&rec);
                for (ri, r) in main_rules.iter().enumerate() {
                    let matched = if let Some(ref end_pat) = r.range_end {
                        if !range_active[ri] {
                            let start_hit = r.pattern.as_ref().is_none_or(|p| vm.eval(p).is_true());
                            if start_hit {
                                let end_hit = vm.eval(end_pat).is_true();
                                range_active[ri] = !end_hit;
                                true
                            } else {
                                false
                            }
                        } else {
                            let end_hit = vm.eval(end_pat).is_true();
                            if end_hit {
                                range_active[ri] = false;
                            }
                            true
                        }
                    } else {
                        match &r.pattern {
                            None => true,
                            Some(p) => vm.eval(p).is_true(),
                        }
                    };
                    if vm.fatal_err.is_some() {
                        break 'operand_loop;
                    }
                    if let Some(c) = vm.exiting {
                        exit_started = true;
                        if let Some(code) = c {
                            exit_code = Some(code);
                        } else if exit_code.is_none() {
                            exit_code = Some(0);
                        }
                        break 'operand_loop;
                    }
                    if matched {
                        match vm.exec(&r.body) {
                            Flow::Next => break,
                            Flow::Nextfile => continue 'operand_loop,
                            Flow::Exit(c) => {
                                exit_started = true;
                                if let Some(code) = c {
                                    exit_code = Some(code);
                                } else if exit_code.is_none() {
                                    exit_code = Some(0);
                                }
                                break 'operand_loop;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if reads_input && !saw_file_operand && !exit_started && vm.fatal_err.is_none() {
            let data = read_stdin_bytes(vm.sys);
            vm.filename = b"-".to_vec();
            vm.fnr = 0;
            vm.cur_stream = data;
            vm.cur_pos = 0;
            'stdin_loop: loop {
                let rs = vm.rs.clone();
                let ic = vm.ignorecase;
                let Some((rec, rt)) = read_record_from(&vm.cur_stream, &mut vm.cur_pos, &rs, &mut vm.re_cache, ic) else {
                    break;
                };
                vm.nr += 1;
                vm.fnr += 1;
                vm.rt = rt;
                vm.set_record(&rec);
                for (ri, r) in main_rules.iter().enumerate() {
                    let matched = if let Some(ref end_pat) = r.range_end {
                        if !range_active[ri] {
                            let start_hit = r.pattern.as_ref().is_none_or(|p| vm.eval(p).is_true());
                            if start_hit {
                                let end_hit = vm.eval(end_pat).is_true();
                                range_active[ri] = !end_hit;
                                true
                            } else {
                                false
                            }
                        } else {
                            let end_hit = vm.eval(end_pat).is_true();
                            if end_hit {
                                range_active[ri] = false;
                            }
                            true
                        }
                    } else {
                        match &r.pattern {
                            None => true,
                            Some(p) => vm.eval(p).is_true(),
                        }
                    };
                    if vm.fatal_err.is_some() {
                        break 'stdin_loop;
                    }
                    if let Some(c) = vm.exiting {
                        if let Some(code) = c {
                            exit_code = Some(code);
                        } else if exit_code.is_none() {
                            exit_code = Some(0);
                        }
                        break 'stdin_loop;
                    }
                    if matched {
                        match vm.exec(&r.body) {
                            Flow::Next => break,
                            Flow::Nextfile => break 'stdin_loop,
                            Flow::Exit(c) => {
                                if let Some(code) = c {
                                    exit_code = Some(code);
                                } else if exit_code.is_none() {
                                    exit_code = Some(0);
                                }
                                break 'stdin_loop;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    if !io_err && vm.fatal_err.is_none() {
        vm.exiting = None;
        for r in program.rules.iter().filter(|r| r.is_end) {
            if let Flow::Exit(c) = vm.exec(&r.body) {
                if let Some(code) = c {
                    exit_code = Some(code);
                } else if exit_code.is_none() {
                    exit_code = Some(0);
                }
                break;
            }
            if vm.fatal_err.is_some() {
                break;
            }
        }
    }

    if let Some(ferr) = vm.fatal_err {
        let out = vm.stdout_buf;
        if !out.is_empty() {
            let _ = write_stdout_checked(sys, prog, &out, 1);
        }
        emit_stderr(sys, &ferr);
        return finish_stdout(sys, prog, 2, 1);
    }

    let pending: Vec<(Vec<u8>, Vec<u8>)> = vm.files_out.into_iter().collect();
    for (path, content) in pending {
        let _ = write_file_all(vm.sys, &path, &content);
    }
    let pending_pipes: Vec<(Vec<u8>, Vec<u8>)> = vm.pipes_out.into_iter().collect();
    for (cmd, content) in pending_pipes {
        let _ = vm.sys.fork_exec_stdio(
            b"/bin/sh",
            &[b"sh", b"-c", &cmd],
            None,
            Some(&content),
            false,
            false,
            None,
        );
    }
    let out = vm.stdout_buf;
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, exit_code.unwrap_or(if io_err { 2 } else { 0 }), 1)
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
            b"BEGIN { printf \"<%#.o><%#.x><%+.d><%#g>\", 5, 8, 45, 0; printf \"<%3$*2$.*1$d><%.2i><%+.2u>\\n\", 5, 8, 45; printf \"<%#.o><%#.x><%+.d><%#g><%.2i><%+.2u>\\n\", 0, 0, 0, 0, -1, 1 }",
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
}
