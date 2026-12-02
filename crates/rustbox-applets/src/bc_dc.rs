// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::dev_text_tools::bc_mul_scale;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave27_catalog::{BC_HELP, BC_VERSION, DC_HELP, DC_VERSION};

const BASE: u64 = 1_000_000_000;
const BASE_U32: u32 = 1_000_000_000;
const LIMB_DIGITS: usize = 9;
const POW10: [u64; 10] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
];

/// Arbitrary-precision decimal number stored in base-`10^9` limbs, least-significant limb first.
/// Value is `(-1)^neg * (sum limbs[i] * 10^(9*i)) * 10^(-scale)`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigDec {
    neg: bool,
    /// `limbs[0]` is least significant base-`10^9` limb. No trailing zero limbs.
    limbs: Vec<u32>,
    scale: usize,
}

#[inline]
fn trim_limbs(limbs: &mut Vec<u32>) {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

fn u32_dec_digits(mut v: u32) -> usize {
    if v == 0 {
        return 0;
    }
    let mut d = 0usize;
    while v > 0 {
        d += 1;
        v /= 10;
    }
    d
}

fn dec_len(limbs: &[u32]) -> usize {
    if let Some(&top) = limbs.last() {
        (limbs.len() - 1) * LIMB_DIGITS + u32_dec_digits(top)
    } else {
        0
    }
}

fn shift_up_dec(limbs: &[u32], digits: usize) -> Vec<u32> {
    if limbs.is_empty() {
        return Vec::new();
    }
    if digits == 0 {
        return limbs.to_vec();
    }
    let whole = digits / LIMB_DIGITS;
    let rem = digits % LIMB_DIGITS;
    let mut out = Vec::with_capacity(limbs.len() + whole + 1);
    out.resize(whole, 0);
    if rem == 0 {
        out.extend_from_slice(limbs);
    } else {
        let mul = POW10[rem];
        let mut carry = 0u64;
        for &l in limbs {
            let v = (l as u64) * mul + carry;
            out.push((v % BASE) as u32);
            carry = v / BASE;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
    }
    trim_limbs(&mut out);
    out
}

fn shift_down_dec(limbs: &[u32], digits: usize) -> Vec<u32> {
    if digits == 0 {
        return limbs.to_vec();
    }
    let whole = digits / LIMB_DIGITS;
    let rem = digits % LIMB_DIGITS;
    if whole >= limbs.len() {
        return Vec::new();
    }
    let slice = &limbs[whole..];
    if rem == 0 {
        let mut out = slice.to_vec();
        trim_limbs(&mut out);
        return out;
    }
    let div = POW10[rem];
    let mut out = vec![0u32; slice.len()];
    let mut carry = 0u64;
    for i in (0..slice.len()).rev() {
        let cur = carry * BASE + (slice[i] as u64);
        out[i] = (cur / div) as u32;
        carry = cur % div;
    }
    trim_limbs(&mut out);
    out
}

fn cmp_limbs(a: &[u32], b: &[u32]) -> core::cmp::Ordering {
    let mut la = a.len();
    while la > 0 && a[la - 1] == 0 {
        la -= 1;
    }
    let mut lb = b.len();
    while lb > 0 && b[lb - 1] == 0 {
        lb -= 1;
    }
    match la.cmp(&lb) {
        core::cmp::Ordering::Equal => {
            for i in (0..la).rev() {
                match a[i].cmp(&b[i]) {
                    core::cmp::Ordering::Equal => {}
                    ord => return ord,
                }
            }
            core::cmp::Ordering::Equal
        }
        ord => ord,
    }
}

fn add_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n + 1);
    let mut carry = 0u64;
    for i in 0..n {
        let s = a.get(i).copied().unwrap_or(0) as u64
            + b.get(i).copied().unwrap_or(0) as u64
            + carry;
        if s >= BASE {
            out.push((s - BASE) as u32);
            carry = 1;
        } else {
            out.push(s as u32);
            carry = 0;
        }
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    trim_limbs(&mut out);
    out
}

/// Assumes `a >= b` in magnitude.
fn sub_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i64;
    for i in 0..a.len() {
        let da = a[i] as i64 - borrow;
        let db = b.get(i).copied().unwrap_or(0) as i64;
        if da < db {
            out.push((da + BASE as i64 - db) as u32);
            borrow = 1;
        } else {
            out.push((da - db) as u32);
            borrow = 0;
        }
    }
    trim_limbs(&mut out);
    out
}

fn mul_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut acc = vec![0u64; a.len() + b.len()];
    for (i, &da) in a.iter().enumerate() {
        if da == 0 {
            continue;
        }
        let da64 = da as u64;
        let mut carry = 0u64;
        for (j, &db) in b.iter().enumerate() {
            let v = acc[i + j] + da64 * (db as u64) + carry;
            acc[i + j] = v % BASE;
            carry = v / BASE;
        }
        if carry > 0 {
            acc[i + b.len()] += carry;
        }
    }
    let mut carry = 0u64;
    let mut out = Vec::with_capacity(acc.len());
    for v in acc {
        let tot = v + carry;
        out.push((tot % BASE) as u32);
        carry = tot / BASE;
    }
    while carry > 0 {
        out.push((carry % BASE) as u32);
        carry /= BASE;
    }
    trim_limbs(&mut out);
    out
}

fn mul_limbs_u32(a: &[u32], m: u32) -> Vec<u32> {
    if a.is_empty() || m == 0 {
        return Vec::new();
    }
    if m == 1 {
        return a.to_vec();
    }
    let m64 = m as u64;
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry = 0u64;
    for &l in a {
        let v = (l as u64) * m64 + carry;
        out.push((v % BASE) as u32);
        carry = v / BASE;
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    trim_limbs(&mut out);
    out
}

fn div_limbs_u32(a: &[u32], d: u32) -> (Vec<u32>, u32) {
    if a.is_empty() || d == 0 {
        return (Vec::new(), 0);
    }
    let d64 = d as u64;
    let mut rem = 0u64;
    let mut q = vec![0u32; a.len()];
    for i in (0..a.len()).rev() {
        let cur = rem * BASE + (a[i] as u64);
        q[i] = (cur / d64) as u32;
        rem = cur % d64;
    }
    trim_limbs(&mut q);
    (q, rem as u32)
}

/// Knuth Algorithm D in base `10^9`. Returns `(quotient, remainder)`.
fn divmod_limbs(num: &[u32], den: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let mut n = den.len();
    while n > 0 && den[n - 1] == 0 {
        n -= 1;
    }
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut m_num = num.len();
    while m_num > 0 && num[m_num - 1] == 0 {
        m_num -= 1;
    }
    if m_num == 0 {
        return (Vec::new(), Vec::new());
    }
    let num_t = &num[..m_num];
    let den_t = &den[..n];

    match cmp_limbs(num_t, den_t) {
        core::cmp::Ordering::Less => return (Vec::new(), num_t.to_vec()),
        core::cmp::Ordering::Equal => return (vec![1], Vec::new()),
        core::cmp::Ordering::Greater => {}
    }

    if n == 1 {
        let (q, r) = div_limbs_u32(num_t, den_t[0]);
        let rem = if r == 0 { Vec::new() } else { vec![r] };
        return (q, rem);
    }

    // Normalize so v[n-1] >= BASE / 2
    let d = (BASE / (den_t[n - 1] as u64 + 1)) as u32;
    let mut u = mul_limbs_u32(num_t, d);
    let v = mul_limbs_u32(den_t, d);
    if u.len() <= m_num {
        u.resize(m_num + 1, 0);
    }
    let m = u.len() - 1 - n;
    let mut q = vec![0u32; m + 1];
    let v_top = v[n - 1] as u128;
    let v_next = v[n - 2] as u128;
    let base128 = BASE as u128;

    for j in (0..=m).rev() {
        let u2 = (u[j + n] as u128) * base128 + (u[j + n - 1] as u128);
        let mut qhat = u2 / v_top;
        let mut rhat = u2 % v_top;
        let u_jm2 = u[j + n - 2] as u128;
        while qhat >= base128 || qhat * v_next > rhat * base128 + u_jm2 {
            qhat -= 1;
            rhat += v_top;
            if rhat >= base128 {
                break;
            }
        }

        let qhat64 = qhat as u64;
        let mut borrow = 0i64;
        for i in 0..n {
            let p = qhat64 * (v[i] as u64);
            let sub = (p % BASE) as i64 + borrow;
            let carry_p = (p / BASE) as i64;
            let cur = (u[j + i] as i64) - sub;
            if cur < 0 {
                let k = (-cur + BASE as i64 - 1) / (BASE as i64);
                u[j + i] = (cur + k * (BASE as i64)) as u32;
                borrow = carry_p + k;
            } else {
                u[j + i] = cur as u32;
                borrow = carry_p;
            }
        }
        let top = (u[j + n] as i64) - borrow;
        if top < 0 {
            // qhat was 1 too high; add back v
            qhat -= 1;
            let mut c = 0u64;
            for i in 0..n {
                let s = (u[j + i] as u64) + (v[i] as u64) + c;
                u[j + i] = (s % BASE) as u32;
                c = s / BASE;
            }
            u[j + n] = (top + c as i64) as u32;
        } else {
            u[j + n] = top as u32;
        }
        q[j] = qhat as u32;
    }

    trim_limbs(&mut q);
    let mut rem = u[..n].to_vec();
    trim_limbs(&mut rem);
    let (rem_unnorm, _) = div_limbs_u32(&rem, d);
    (q, rem_unnorm)
}

impl BigDec {
    fn zero() -> Self {
        Self {
            neg: false,
            limbs: Vec::new(),
            scale: 0,
        }
    }

    fn zero_with_scale(scale: usize) -> Self {
        Self {
            neg: false,
            limbs: Vec::new(),
            scale,
        }
    }

    fn from_i64(n: i64) -> Self {
        if n == 0 {
            return Self::zero();
        }
        let neg = n < 0;
        let mut u = n.unsigned_abs();
        let mut limbs = Vec::new();
        while u > 0 {
            limbs.push((u % BASE) as u32);
            u /= BASE;
        }
        Self {
            neg,
            limbs,
            scale: 0,
        }
    }

    fn from_u128(mut u: u128) -> Self {
        if u == 0 {
            return Self::zero();
        }
        let mut limbs = Vec::new();
        while u > 0 {
            limbs.push((u % (BASE as u128)) as u32);
            u /= BASE as u128;
        }
        Self {
            neg: false,
            limbs,
            scale: 0,
        }
    }

    fn trim_top(&mut self) {
        trim_limbs(&mut self.limbs);
        if self.limbs.is_empty() {
            self.neg = false;
        }
    }

    #[inline]
    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn abs(&self) -> Self {
        let mut r = self.clone();
        r.neg = false;
        r
    }

    fn neg(&self) -> Self {
        if self.is_zero() {
            return self.clone();
        }
        let mut r = self.clone();
        r.neg = !r.neg;
        r
    }

    fn int_digits(&self) -> usize {
        dec_len(&self.limbs).saturating_sub(self.scale)
    }

    fn rescale(&self, new_scale: usize) -> Self {
        if self.scale == new_scale {
            return self.clone();
        }
        let mut r = if self.is_zero() {
            Self::zero_with_scale(new_scale)
        } else if new_scale > self.scale {
            Self {
                neg: self.neg,
                limbs: shift_up_dec(&self.limbs, new_scale - self.scale),
                scale: new_scale,
            }
        } else {
            Self {
                neg: self.neg,
                limbs: shift_down_dec(&self.limbs, self.scale - new_scale),
                scale: new_scale,
            }
        };
        r.trim_top();
        r
    }

    fn to_i64_trunc(&self) -> i64 {
        if self.is_zero() {
            return 0;
        }
        let int_limbs = shift_down_dec(&self.limbs, self.scale);
        let mut v: i64 = 0;
        for &l in int_limbs.iter().rev() {
            v = v.saturating_mul(BASE as i64).saturating_add(l as i64);
        }
        if self.neg { -v } else { v }
    }
}

fn dec_add(a: &BigDec, b: &BigDec) -> BigDec {
    if a.is_zero() && b.is_zero() {
        return BigDec::zero_with_scale(a.scale.max(b.scale));
    }
    let scale = a.scale.max(b.scale);
    let (la_buf, lb_buf);
    let (la, lb): (&[u32], &[u32]) = if a.scale == b.scale {
        (&a.limbs, &b.limbs)
    } else if a.scale < b.scale {
        la_buf = shift_up_dec(&a.limbs, b.scale - a.scale);
        (&la_buf, &b.limbs)
    } else {
        lb_buf = shift_up_dec(&b.limbs, a.scale - b.scale);
        (&a.limbs, &lb_buf)
    };
    let mut r = if a.neg == b.neg {
        BigDec {
            neg: a.neg,
            limbs: add_limbs(la, lb),
            scale,
        }
    } else {
        match cmp_limbs(la, lb) {
            core::cmp::Ordering::Equal => BigDec::zero_with_scale(scale),
            core::cmp::Ordering::Greater => BigDec {
                neg: a.neg,
                limbs: sub_limbs(la, lb),
                scale,
            },
            core::cmp::Ordering::Less => BigDec {
                neg: b.neg,
                limbs: sub_limbs(lb, la),
                scale,
            },
        }
    };
    r.trim_top();
    r
}

fn dec_sub(a: &BigDec, b: &BigDec) -> BigDec {
    dec_add(a, &b.neg())
}

fn dec_cmp(a: &BigDec, b: &BigDec) -> core::cmp::Ordering {
    if a.is_zero() && b.is_zero() {
        return core::cmp::Ordering::Equal;
    }
    match (a.neg, b.neg) {
        (true, false) => core::cmp::Ordering::Less,
        (false, true) => core::cmp::Ordering::Greater,
        (false, false) => cmp_mag(a, b),
        (true, true) => cmp_mag(b, a),
    }
}

fn cmp_mag(a: &BigDec, b: &BigDec) -> core::cmp::Ordering {
    if a.scale == b.scale {
        return cmp_limbs(&a.limbs, &b.limbs);
    }
    let ia = a.int_digits();
    let ib = b.int_digits();
    if ia != ib {
        return ia.cmp(&ib);
    }
    if a.scale < b.scale {
        let sa = shift_up_dec(&a.limbs, b.scale - a.scale);
        cmp_limbs(&sa, &b.limbs)
    } else {
        let sb = shift_up_dec(&b.limbs, a.scale - b.scale);
        cmp_limbs(&a.limbs, &sb)
    }
}

fn dec_mul(a: &BigDec, b: &BigDec, target_scale: usize) -> BigDec {
    if a.is_zero() || b.is_zero() {
        return BigDec::zero_with_scale(target_scale);
    }
    let prod = mul_limbs(&a.limbs, &b.limbs);
    let raw_scale = a.scale + b.scale;
    let mut r = if target_scale == raw_scale {
        BigDec {
            neg: a.neg != b.neg,
            limbs: prod,
            scale: target_scale,
        }
    } else if target_scale > raw_scale {
        BigDec {
            neg: a.neg != b.neg,
            limbs: shift_up_dec(&prod, target_scale - raw_scale),
            scale: target_scale,
        }
    } else {
        BigDec {
            neg: a.neg != b.neg,
            limbs: shift_down_dec(&prod, raw_scale - target_scale),
            scale: target_scale,
        }
    };
    r.trim_top();
    r
}

fn dec_div_rem(a: &BigDec, b: &BigDec, target_scale: usize) -> Option<(BigDec, BigDec)> {
    if b.is_zero() {
        return None;
    }
    if a.is_zero() {
        return Some((
            BigDec::zero_with_scale(target_scale),
            BigDec::zero_with_scale(target_scale + b.scale),
        ));
    }
    let shift_a = target_scale + b.scale;
    let (num, den_buf);
    let den: &[u32] = if shift_a >= a.scale {
        num = shift_up_dec(&a.limbs, shift_a - a.scale);
        &b.limbs
    } else {
        num = a.limbs.clone();
        den_buf = shift_up_dec(&b.limbs, a.scale - shift_a);
        &den_buf
    };
    let (q_limbs, r_limbs) = divmod_limbs(&num, den);
    let mut q = BigDec {
        neg: a.neg != b.neg,
        limbs: q_limbs,
        scale: target_scale,
    };
    q.trim_top();
    let mut rem = BigDec {
        neg: a.neg,
        limbs: r_limbs,
        scale: shift_a.max(a.scale),
    };
    rem.trim_top();
    Some((q, rem))
}

fn dec_divmod_bc(a: &BigDec, b: &BigDec, scale: usize) -> Option<(BigDec, BigDec)> {
    let (q, _) = dec_div_rem(a, b, scale)?;
    let qb = dec_mul(&q, b, scale + b.scale);
    let mut rem = dec_sub(a, &qb);
    rem.trim_top();
    Some((q, rem))
}

fn dec_pow(a: &BigDec, exp: i64, cur_scale: usize) -> Result<BigDec, &'static [u8]> {
    if exp == 0 {
        return Ok(BigDec::from_i64(1));
    }
    if exp < 0 && a.is_zero() {
        return Err(b"Divide by zero");
    }
    let abs_e = exp.unsigned_abs();
    let final_scale = if exp > 0 {
        (a.scale.saturating_mul(abs_e as usize)).min(cur_scale.max(a.scale))
    } else {
        cur_scale
    };
    if a.is_zero() {
        return Ok(BigDec::zero_with_scale(final_scale));
    }
    let work_scale = if exp > 0 { final_scale } else { cur_scale + 4 };
    let mut base = a.clone();
    let mut res = BigDec::from_i64(1);
    let mut e = abs_e;
    while e > 0 {
        if (e & 1) == 1 {
            let next_s = bc_mul_scale(res.scale, base.scale, work_scale);
            res = dec_mul(&res, &base, next_s);
        }
        e >>= 1;
        if e > 0 {
            let next_s = bc_mul_scale(base.scale, base.scale, work_scale);
            base = dec_mul(&base, &base, next_s);
        }
    }
    if exp < 0 {
        let (q, _) = dec_div_rem(&BigDec::from_i64(1), &res, cur_scale).unwrap();
        Ok(q)
    } else {
        Ok(res.rescale(final_scale))
    }
}

fn u128_isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros() + 1) / 2);
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x;
        }
        x = y;
    }
}

fn dec_sqrt(a: &BigDec, cur_scale: usize) -> Option<BigDec> {
    if a.neg {
        return None;
    }
    let target_scale = cur_scale.max(a.scale);
    if a.is_zero() {
        return Some(BigDec::zero_with_scale(target_scale));
    }
    let work_scale = target_scale + 6;
    // Scale `a` up to at least `2 * work_scale`? No, compute a fast u128 initial guess at `target_scale`!
    // Value `a * 10^(2 * gscale)` has integer part `top_val`; its isqrt * 10^(-gscale) approximates sqrt(a).
    let a_scaled = a.rescale(target_scale * 2);
    // Take top <= 4 limbs (<= 36 digits) from a_scaled for u128 initial guess
    let n_limbs = a_scaled.limbs.len();
    let take_limbs = n_limbs.min(4);
    // Make dropped limbs even so exponent of 10^9 is even -> shift by `drop_limbs / 2` limbs
    let drop_limbs = (n_limbs - take_limbs) & !1usize;
    let used_limbs = &a_scaled.limbs[drop_limbs..];
    let mut top_u128 = 0u128;
    for &l in used_limbs.iter().rev() {
        if top_u128 > (u128::MAX / (BASE as u128)) {
            break;
        }
        top_u128 = top_u128 * (BASE as u128) + (l as u128);
    }
    // Note if used_limbs.len() > 4 (because drop_limbs rounded down by 1), fall back smoothly
    let mut x = if used_limbs.len() <= 4 && top_u128 > 0 {
        let g_u128 = u128_isqrt(top_u128);
        let mut g = BigDec::from_u128(g_u128);
        g.limbs = shift_up_dec(&g.limbs, (drop_limbs / 2) * LIMB_DIGITS);
        g.scale = target_scale;
        g.trim_top();
        if g.is_zero() {
            BigDec {
                neg: false,
                limbs: vec![1],
                scale: target_scale,
            }
        } else {
            g
        }
    } else {
        let int_digits = a.int_digits();
        let mut g = BigDec::from_i64(1);
        g.limbs = shift_up_dec(&[3], int_digits / 2);
        g
    };

    let mut prev = BigDec::zero();
    for _ in 0..32 {
        let (q, _) = dec_div_rem(a, &x, work_scale)?;
        let sum = dec_add(&x, &q);
        // sum / 2 = sum * 5 * 10^-1
        let nxt = BigDec {
            neg: false,
            limbs: shift_down_dec(&mul_limbs_u32(&sum.limbs, 5), 1),
            scale: sum.scale,
        };
        if nxt == x || nxt == prev {
            x = nxt;
            break;
        }
        prev = x;
        x = nxt;
    }

    let mut r = x.rescale(target_scale);
    let ulp = BigDec {
        neg: false,
        limbs: vec![1],
        scale: target_scale,
    };
    let r2 = dec_mul(&r, &r, target_scale * 2);
    if dec_cmp(&r2, a) == core::cmp::Ordering::Greater {
        r = dec_sub(&r, &ulp);
    } else {
        let rp1 = dec_add(&r, &ulp);
        if dec_cmp(&dec_mul(&rp1, &rp1, target_scale * 2), a) != core::cmp::Ordering::Greater {
            r = rp1;
        }
    }
    Some(r)
}

fn parse_radix_literal(tok: &[u8], ibase: u32) -> BigDec {
    let mut frac = 0usize;
    let mut seen_dot = false;
    let mut acc = BigDec::zero();
    let total_digits = tok.iter().filter(|&&b| b != b'.').count();
    let mut digits_total = 0usize;

    if ibase == 10 {
        // Fast chunked base-10 parsing (9 digits per chunk)
        let mut chunk_val = 0u64;
        let mut chunk_len = 0usize;
        for &b in tok {
            if b == b'.' {
                seen_dot = true;
                continue;
            }
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u64,
                b'A'..=b'F' => (b - b'A' + 10) as u64,
                b'a'..=b'f' => (b - b'a' + 10) as u64,
                _ => 0,
            };
            let d = if d >= 10 && total_digits > 1 { 9 } else { d };
            chunk_val = chunk_val * 10 + d;
            chunk_len += 1;
            if seen_dot {
                frac += 1;
            }
            if chunk_len == 9 {
                let mut shifted = mul_limbs_u32(&acc.limbs, BASE_U32);
                shifted = add_limbs(&shifted, &[(chunk_val % BASE) as u32]);
                if chunk_val >= BASE {
                    shifted = add_limbs(&shifted, &[0, (chunk_val / BASE) as u32]);
                }
                acc.limbs = shifted;
                chunk_val = 0;
                chunk_len = 0;
            }
        }
        if chunk_len > 0 {
            let mul = POW10[chunk_len] as u32;
            let mut shifted = mul_limbs_u32(&acc.limbs, mul);
            shifted = add_limbs(&shifted, &[(chunk_val % BASE) as u32]);
            acc.limbs = shifted;
        }
        acc.scale = frac;
        acc.trim_top();
        return acc;
    }

    for &b in tok {
        if b == b'.' {
            seen_dot = true;
            continue;
        }
        digits_total += 1;
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            _ => 0,
        };
        let d = if d >= ibase && total_digits > 1 {
            ibase - 1
        } else {
            d
        };
        acc.limbs = mul_limbs_u32(&acc.limbs, ibase);
        if d > 0 {
            acc.limbs = add_limbs(&acc.limbs, &[d]);
        }
        if seen_dot {
            frac += 1;
        }
    }
    acc.trim_top();
    if frac == 0 {
        acc
    } else {
        let mut denom = BigDec::from_i64(1);
        for _ in 0..frac {
            denom.limbs = mul_limbs_u32(&denom.limbs, ibase);
        }
        let target = frac.max(digits_total);
        let (q, _) = dec_div_rem(&acc, &denom, target).unwrap();
        q
    }
}

fn limbs_to_dec_string(limbs: &[u32]) -> Vec<u8> {
    if limbs.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(limbs.len() * LIMB_DIGITS);
    let top = *limbs.last().unwrap();
    out.extend_from_slice(format!("{top}").as_bytes());
    for &l in limbs[..limbs.len() - 1].iter().rev() {
        out.extend_from_slice(format!("{l:09}").as_bytes());
    }
    out
}

fn format_bc_dc(val: &BigDec, obase: u32, max_cols: usize) -> Vec<u8> {
    if val.is_zero() {
        return b"0".to_vec();
    }
    let mut raw = Vec::new();
    if val.neg {
        raw.push(b'-');
    }
    if obase == 10 {
        let whole = val.scale / LIMB_DIGITS;
        let rem = val.scale % LIMB_DIGITS;
        if val.scale == 0 {
            raw.extend_from_slice(&limbs_to_dec_string(&val.limbs));
        } else {
            // Split integer and fractional digits cleanly
            let int_limbs = shift_down_dec(&val.limbs, val.scale);
            if !int_limbs.is_empty() {
                raw.extend_from_slice(&limbs_to_dec_string(&int_limbs));
            }
            raw.push(b'.');
            let frac_limbs = if whole < val.limbs.len() {
                let mut f = val.limbs[..=whole].to_vec();
                if rem > 0 {
                    f[whole] %= POW10[rem] as u32;
                } else {
                    f.pop();
                }
                f
            } else {
                val.limbs.clone()
            };
            let mut frac_str = Vec::with_capacity(val.scale);
            let full_limbs = val.scale / LIMB_DIGITS;
            for idx in (0..full_limbs).rev() {
                let l = frac_limbs.get(idx).copied().unwrap_or(0);
                frac_str.extend_from_slice(format!("{l:09}").as_bytes());
            }
            if rem > 0 {
                let l = frac_limbs.get(full_limbs).copied().unwrap_or(0);
                let top_frac = format!("{l:0width$}", width = rem);
                // Top fractional digits go BEFORE lower full_limbs!
                let mut combined = top_frac.into_bytes();
                combined.extend_from_slice(&frac_str);
                raw.extend_from_slice(&combined);
            } else {
                raw.extend_from_slice(&frac_str);
            }
        }
    } else {
        let int_limbs = shift_down_dec(&val.limbs, val.scale);
        let mut int_digits = Vec::new();
        if !int_limbs.is_empty() {
            let mut cur = int_limbs.clone();
            while !cur.is_empty() {
                let (nq, r) = div_limbs_u32(&cur, obase);
                int_digits.push(r);
                cur = nq;
            }
            int_digits.reverse();
        } else if val.scale == 0 {
            int_digits.push(0);
        }
        let width = format!("{}", obase - 1).len();
        if obase <= 16 {
            for d in int_digits {
                let c = if d < 10 { b'0' + d as u8 } else { b'A' + (d - 10) as u8 };
                raw.push(c);
            }
        } else {
            for (idx, d) in int_digits.iter().enumerate() {
                if idx > 0 {
                    raw.push(b' ');
                }
                raw.extend_from_slice(format!("{:0width$}", d, width = width).as_bytes());
            }
        }
        if val.scale > 0 {
            raw.push(b'.');
            let int_shifted = shift_up_dec(&int_limbs, val.scale);
            let mut frac_int = sub_limbs(&val.limbs, &int_shifted);
            let pow_scale = shift_up_dec(&[1], val.scale);
            let mut t_num = vec![1u32];
            let mut pre_space = false;
            while cmp_limbs(&t_num, &pow_scale) == core::cmp::Ordering::Less {
                let prod = mul_limbs_u32(&frac_int, obase);
                let (fdigit_limbs, rem_limbs) = divmod_limbs(&prod, &pow_scale);
                let fdigit = fdigit_limbs.first().copied().unwrap_or(0);
                frac_int = rem_limbs;
                if obase <= 16 {
                    let c = if fdigit < 10 {
                        b'0' + fdigit as u8
                    } else {
                        b'A' + (fdigit - 10) as u8
                    };
                    raw.push(c);
                } else {
                    if pre_space {
                        raw.push(b' ');
                    }
                    raw.extend_from_slice(format!("{:0width$}", fdigit, width = width).as_bytes());
                    pre_space = true;
                }
                t_num = mul_limbs_u32(&t_num, obase);
            }
        }
    }

    if raw.len() <= max_cols {
        return raw;
    }
    let mut wrapped = Vec::with_capacity(raw.len() + 8);
    let mut col = 0usize;
    for b in raw {
        if col >= max_cols {
            wrapped.extend_from_slice(b"\\\n");
            col = 0;
        }
        wrapped.push(b);
        col += 1;
    }
    wrapped
}

// --- bc -l math library ---

fn div_two(a: &BigDec) -> BigDec {
    let mut r = BigDec {
        neg: a.neg,
        limbs: mul_limbs_u32(&a.limbs, 5),
        scale: a.scale + 1,
    };
    r.trim_top();
    r
}

fn div_bigdec_u32(a: &BigDec, d: u32) -> BigDec {
    let (q, _) = div_limbs_u32(&a.limbs, d);
    let mut r = BigDec {
        neg: a.neg,
        limbs: q,
        scale: a.scale,
    };
    r.trim_top();
    r
}

fn atan_recip(inv_x: u32, work_scale: usize) -> BigDec {
    let inv_x2 = (inv_x as u64) * (inv_x as u64);
    let one = BigDec::from_i64(1).rescale(work_scale);
    let mut term = div_bigdec_u32(&one, inv_x);
    let mut sum = term.clone();
    let mut k = 1u32;
    loop {
        if inv_x2 <= u32::MAX as u64 {
            term = div_bigdec_u32(&term, inv_x2 as u32);
        } else {
            term = div_bigdec_u32(&term, inv_x);
            term = div_bigdec_u32(&term, inv_x);
        }
        let add = div_bigdec_u32(&term, 2 * k + 1);
        if add.is_zero() {
            break;
        }
        if k % 2 == 1 {
            sum = dec_sub(&sum, &add);
        } else {
            sum = dec_add(&sum, &add);
        }
        k += 1;
    }
    sum
}

/// Machin's formula: `pi = 16 * atan(1/5) - 4 * atan(1/239)` (zero square roots).
fn compute_pi(work_scale: usize) -> BigDec {
    let ws = work_scale + 6;
    let a5 = atan_recip(5, ws);
    let a239 = atan_recip(239, ws);
    let p1 = BigDec {
        neg: false,
        limbs: mul_limbs_u32(&a5.limbs, 16),
        scale: ws,
    };
    let p2 = BigDec {
        neg: false,
        limbs: mul_limbs_u32(&a239.limbs, 4),
        scale: ws,
    };
    dec_sub(&p1, &p2).rescale(work_scale)
}

fn math_atan_core(x: &BigDec, cur_scale: usize, pi_cache: &mut BTreeMap<usize, BigDec>) -> BigDec {
    let work_scale = cur_scale + 10;
    let one = BigDec::from_i64(1);
    let mut t = x.abs();
    let mut invert = false;
    if dec_cmp(&t, &one) == core::cmp::Ordering::Greater {
        let (inv, _) = dec_div_rem(&one, &t, work_scale + 4).unwrap();
        t = inv;
        invert = true;
    }

    // Reduce t <= 0.2 using atan(t) = atan(0.2) + atan((t - 0.2)/(1 + 0.2*t))
    let pt2 = BigDec {
        neg: false,
        limbs: vec![2],
        scale: 1,
    };
    let mut count = 0u32;
    while dec_cmp(&t, &pt2) == core::cmp::Ordering::Greater {
        let num = dec_sub(&t, &pt2);
        let prod = dec_mul(&t, &pt2, work_scale + 4);
        let den = dec_add(&one, &prod);
        let (nt, _) = dec_div_rem(&num, &den, work_scale + 4).unwrap();
        t = nt;
        count += 1;
    }

    let t2 = dec_mul(&t, &t, work_scale);
    let mut term = t.clone();
    let mut sum = t;
    let mut k = 1u32;
    loop {
        term = dec_mul(&term, &t2, work_scale);
        let add = div_bigdec_u32(&term, 2 * k + 1);
        if add.is_zero() {
            break;
        }
        if k % 2 == 1 {
            sum = dec_sub(&sum, &add);
        } else {
            sum = dec_add(&sum, &add);
        }
        k += 1;
    }

    if count > 0 {
        let a_pt2 = atan_recip(5, work_scale);
        let mul = BigDec {
            neg: false,
            limbs: mul_limbs_u32(&a_pt2.limbs, count),
            scale: a_pt2.scale,
        };
        sum = dec_add(&sum, &mul);
    }

    if invert {
        let pi_ws = work_scale + 4;
        let pi = pi_cache
            .entry(pi_ws)
            .or_insert_with(|| compute_pi(pi_ws))
            .clone();
        let half_pi = BigDec {
            neg: false,
            limbs: shift_down_dec(&mul_limbs_u32(&pi.limbs, 5), 1),
            scale: pi.scale,
        };
        sum = dec_sub(&half_pi, &sum);
    }

    let res = sum.rescale(cur_scale);
    if x.neg { res.neg() } else { res }
}

fn math_sin_cos(
    x: &BigDec,
    cur_scale: usize,
    is_cos: bool,
    pi_cache: &mut BTreeMap<usize, BigDec>,
) -> BigDec {
    let extra_int = x.int_digits().max(2);
    let pi_scale = cur_scale + extra_int + 12;
    let pi = pi_cache
        .entry(pi_scale)
        .or_insert_with(|| compute_pi(pi_scale))
        .clone();
    let two_pi = BigDec {
        neg: false,
        limbs: mul_limbs_u32(&pi.limbs, 2),
        scale: pi.scale,
    };
    let (k, _) = dec_div_rem(x, &two_pi, 0).unwrap();
    let k_twopi = dec_mul(&k, &two_pi, pi_scale);
    let mut r = dec_sub(x, &k_twopi);
    if is_cos {
        let half_pi = BigDec {
            neg: false,
            limbs: shift_down_dec(&mul_limbs_u32(&pi.limbs, 5), 1),
            scale: pi.scale,
        };
        r = dec_add(&r, &half_pi);
    }
    let work_scale = cur_scale + 12;
    r = r.rescale(work_scale);
    let r2 = dec_mul(&r, &r, work_scale);
    let mut term = r.clone();
    let mut sum = r;
    let mut n = 1u64;
    loop {
        let d = (2 * n) * (2 * n + 1);
        term = dec_mul(&term, &r2, work_scale);
        term = div_bigdec_u32(&term, d as u32);
        if term.is_zero() {
            break;
        }
        if n % 2 == 1 {
            sum = dec_sub(&sum, &term);
        } else {
            sum = dec_add(&sum, &term);
        }
        n += 1;
    }
    sum.rescale(cur_scale)
}

fn math_exp(x: &BigDec, cur_scale: usize) -> BigDec {
    if x.is_zero() {
        return BigDec::from_i64(1).rescale(cur_scale);
    }
    if x.neg {
        let abs_x = x.abs();
        let x_int = abs_x.to_i64_trunc() as usize;
        // If e^(-x) > 10^(cur_scale + 2), 1 / e^(-x) rounds to 0 at cur_scale.
        if x_int > (cur_scale + 4) * 3 {
            return BigDec::zero_with_scale(cur_scale);
        }
        let pos = math_exp(&abs_x, cur_scale + 8);
        let one = BigDec::from_i64(1);
        let (q, _) = dec_div_rem(&one, &pos, cur_scale).unwrap();
        return q;
    }
    let x_int = x.to_i64_trunc().max(0) as usize;
    let mut t = x.clone();
    let mut halves = 0usize;
    let thresh = BigDec {
        neg: false,
        limbs: vec![1],
        scale: 1,
    }; // 0.1
    let est_digits = (x_int * 44) / 100;
    let work_scale = cur_scale + est_digits + 24;
    while dec_cmp(&t, &thresh) == core::cmp::Ordering::Greater && halves < 64 {
        t = div_two(&t);
        if t.scale > work_scale {
            t = t.rescale(work_scale);
        }
        halves += 1;
    }
    t = t.rescale(work_scale);
    let mut sum = BigDec::from_i64(1).rescale(work_scale);
    let mut term = sum.clone();
    let mut k = 1u32;
    loop {
        term = dec_mul(&term, &t, work_scale);
        term = div_bigdec_u32(&term, k);
        if term.is_zero() {
            break;
        }
        sum = dec_add(&sum, &term);
        k += 1;
    }
    for _ in 0..halves {
        sum = dec_mul(&sum, &sum, work_scale);
    }
    sum.rescale(cur_scale)
}

fn math_ln(
    x: &BigDec,
    cur_scale: usize,
    sqrt2_cache: &mut BTreeMap<usize, BigDec>,
    ln2_cache: &mut BTreeMap<usize, BigDec>,
) -> BigDec {
    if x.neg || x.is_zero() {
        let mut p10 = BigDec::from_i64(1);
        p10.limbs = shift_up_dec(&[1], cur_scale);
        return dec_sub(&BigDec::from_i64(1), &p10).rescale(cur_scale);
    }
    let one = BigDec::from_i64(1);
    if dec_cmp(x, &one) == core::cmp::Ordering::Equal {
        return BigDec::zero();
    }
    let work_scale = cur_scale + 16;
    let sqrt2 = sqrt2_cache
        .entry(work_scale)
        .or_insert_with(|| dec_sqrt(&BigDec::from_i64(2), work_scale).unwrap())
        .clone();
    let (inv_sqrt2, _) = dec_div_rem(&one, &sqrt2, work_scale).unwrap();
    let mut t = x.rescale(work_scale.max(x.scale));
    let mut k2: i64 = 0;
    while dec_cmp(&t, &sqrt2) == core::cmp::Ordering::Greater {
        t = div_two(&t);
        if t.scale > work_scale {
            t = t.rescale(work_scale);
        }
        k2 += 1;
    }
    while dec_cmp(&t, &inv_sqrt2) == core::cmp::Ordering::Less {
        t = BigDec {
            neg: false,
            limbs: mul_limbs_u32(&t.limbs, 2),
            scale: t.scale,
        };
        k2 -= 1;
    }
    let num = dec_sub(&t, &one);
    let den = dec_add(&t, &one);
    let (y, _) = dec_div_rem(&num, &den, work_scale).unwrap();
    let y2 = dec_mul(&y, &y, work_scale);
    let mut term = y.clone();
    let mut sum = y;
    let mut m = 1u32;
    loop {
        term = dec_mul(&term, &y2, work_scale);
        let add = div_bigdec_u32(&term, 2 * m + 1);
        if add.is_zero() {
            break;
        }
        sum = dec_add(&sum, &add);
        m += 1;
    }
    let mut res = BigDec {
        neg: sum.neg,
        limbs: mul_limbs_u32(&sum.limbs, 2),
        scale: sum.scale,
    };
    if k2 != 0 {
        let ln2 = ln2_cache
            .entry(work_scale)
            .or_insert_with(|| {
                let (y_two, _) = dec_div_rem(&one, &BigDec::from_i64(3), work_scale).unwrap();
                let y2_two = dec_mul(&y_two, &y_two, work_scale);
                let mut t2 = y_two.clone();
                let mut s2 = y_two;
                let mut m2 = 1u32;
                loop {
                    t2 = dec_mul(&t2, &y2_two, work_scale);
                    let add = div_bigdec_u32(&t2, 2 * m2 + 1);
                    if add.is_zero() {
                        break;
                    }
                    s2 = dec_add(&s2, &add);
                    m2 += 1;
                }
                BigDec {
                    neg: false,
                    limbs: mul_limbs_u32(&s2.limbs, 2),
                    scale: s2.scale,
                }
            })
            .clone();
        let add_k = dec_mul(&BigDec::from_i64(k2), &ln2, work_scale);
        res = dec_add(&res, &add_k);
    }
    res.rescale(cur_scale)
}

fn math_bessel(n: i64, x: &BigDec, cur_scale: usize) -> BigDec {
    let abs_n = n.unsigned_abs();
    let pre_scale = (cur_scale * 3) / 2 + 12;
    let mut fact = BigDec::from_i64(1);
    for i in 2..=abs_n {
        fact.limbs = mul_limbs_u32(&fact.limbs, i as u32);
    }
    let x_pow = dec_pow(x, abs_n as i64, pre_scale).unwrap_or_else(|_| BigDec::zero());
    let two_pow = dec_pow(&BigDec::from_i64(2), abs_n as i64, pre_scale).unwrap();
    let (t1, _) = dec_div_rem(&x_pow, &two_pow, pre_scale).unwrap();
    let (f, _) = dec_div_rem(&t1, &fact, pre_scale).unwrap();

    let f_int_digits = f.int_digits();
    let x_int = x.int_digits();
    let work_scale = pre_scale + f_int_digits + x_int + 16;

    let x2 = dec_mul(x, x, work_scale);
    let neg_x2_4 = BigDec {
        neg: !x2.neg,
        limbs: div_limbs_u32(&x2.limbs, 4).0,
        scale: x2.scale,
    };

    let mut term = BigDec::from_i64(1).rescale(work_scale);
    let mut sum = term.clone();
    let mut k = 1u64;
    loop {
        term = dec_mul(&term, &neg_x2_4, work_scale);
        let denom = k * (abs_n + k);
        if denom <= u32::MAX as u64 {
            term = div_bigdec_u32(&term, denom as u32);
        } else {
            let (nt, _) = dec_div_rem(&term, &BigDec::from_i64(denom as i64), work_scale).unwrap();
            term = nt;
        }
        if term.is_zero() {
            break;
        }
        sum = dec_add(&sum, &term);
        k += 1;
    }
    let mut res = dec_mul(&f, &sum, cur_scale);
    if n < 0 && (abs_n % 2 == 1) {
        res = res.neg();
    }
    res
}

// --- BC Parser & Interpreter ---

#[derive(Clone, Debug, PartialEq, Eq)]
enum BcTok {
    Num(Vec<u8>),
    Ident(Vec<u8>),
    Str(Vec<u8>),
    Newline,
    Semi,
    Comma,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBrack,
    RBrack,
    Assign,
    PlusAssign,
    MinusAssign,
    MulAssign,
    DivAssign,
    ModAssign,
    PowAssign,
    PlusPlus,
    MinusMinus,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    Bang,
    KwDefine,
    KwVoid,
    KwAuto,
    KwIf,
    KwElse,
    KwWhile,
    KwFor,
    KwBreak,
    KwContinue,
    KwReturn,
    KwPrint,
    KwQuit,
    KwHalt,
}

fn lex_bc(src: &[u8]) -> Result<Vec<(BcTok, usize)>, usize> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < src.len() {
        let b = src[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < src.len() && src[i + 1] == b'\n' {
            line += 1;
            i += 2;
            continue;
        }
        if b == b'#' {
            while i < src.len() && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < src.len() && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < src.len() && !(src[i] == b'*' && src[i + 1] == b'/') {
                if src[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(src.len());
            continue;
        }
        if b == b'\n' {
            line += 1;
            out.push((BcTok::Newline, line));
            i += 1;
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut s = Vec::new();
            while i < src.len() && src[i] != b'"' {
                if src[i] == b'\n' {
                    line += 1;
                }
                s.push(src[i]);
                i += 1;
            }
            if i < src.len() {
                i += 1;
            }
            out.push((BcTok::Str(s), line));
            continue;
        }
        if b.is_ascii_digit() || matches!(b, b'A'..=b'F') || b == b'.' {
            let s = i;
            while i < src.len()
                && (src[i].is_ascii_digit() || matches!(src[i], b'A'..=b'F') || src[i] == b'.')
            {
                i += 1;
            }
            if &src[s..i] == b"." {
                out.push((BcTok::Ident(b"last".to_vec()), line));
            } else {
                out.push((BcTok::Num(src[s..i].to_vec()), line));
            }
            continue;
        }
        if b.is_ascii_lowercase() || b == b'_' {
            let s = i;
            while i < src.len()
                && (src[i].is_ascii_lowercase() || src[i].is_ascii_digit() || src[i] == b'_')
            {
                i += 1;
            }
            let word = &src[s..i];
            let tok = match word {
                b"define" => BcTok::KwDefine,
                b"void" => BcTok::KwVoid,
                b"auto" => BcTok::KwAuto,
                b"if" => BcTok::KwIf,
                b"else" => BcTok::KwElse,
                b"while" => BcTok::KwWhile,
                b"for" => BcTok::KwFor,
                b"break" => BcTok::KwBreak,
                b"continue" => BcTok::KwContinue,
                b"return" => BcTok::KwReturn,
                b"print" => BcTok::KwPrint,
                b"quit" => BcTok::KwQuit,
                b"halt" => BcTok::KwHalt,
                _ => BcTok::Ident(word.to_vec()),
            };
            out.push((tok, line));
            continue;
        }
        let two = src.get(i..i + 2);
        let tok = match two {
            Some(b"==") => { i += 2; BcTok::Eq }
            Some(b"!=") => { i += 2; BcTok::Ne }
            Some(b"<=") => { i += 2; BcTok::Le }
            Some(b">=") => { i += 2; BcTok::Ge }
            Some(b"&&") => { i += 2; BcTok::AndAnd }
            Some(b"||") => { i += 2; BcTok::OrOr }
            Some(b"++") => { i += 2; BcTok::PlusPlus }
            Some(b"--") => { i += 2; BcTok::MinusMinus }
            Some(b"+=") => { i += 2; BcTok::PlusAssign }
            Some(b"-=") => { i += 2; BcTok::MinusAssign }
            Some(b"*=") => { i += 2; BcTok::MulAssign }
            Some(b"/=") => { i += 2; BcTok::DivAssign }
            Some(b"%=") => { i += 2; BcTok::ModAssign }
            Some(b"^=") => { i += 2; BcTok::PowAssign }
            _ => {
                i += 1;
                match b {
                    b';' => BcTok::Semi,
                    b',' => BcTok::Comma,
                    b'(' => BcTok::LParen,
                    b')' => BcTok::RParen,
                    b'{' => BcTok::LBrace,
                    b'}' => BcTok::RBrace,
                    b'[' => BcTok::LBrack,
                    b']' => BcTok::RBrack,
                    b'=' => BcTok::Assign,
                    b'+' => BcTok::Plus,
                    b'-' => BcTok::Minus,
                    b'*' => BcTok::Star,
                    b'/' => BcTok::Slash,
                    b'%' => BcTok::Percent,
                    b'^' => BcTok::Caret,
                    b'<' => BcTok::Lt,
                    b'>' => BcTok::Gt,
                    b'!' => BcTok::Bang,
                    _ => return Err(line),
                }
            }
        };
        out.push((tok, line));
    }
    Ok(out)
}

#[derive(Clone)]
enum BcCallArg {
    Expr(BcExpr),
    Array(Vec<u8>),
}

#[derive(Clone)]
enum BcExpr {
    Num(Vec<u8>),
    Var(Vec<u8>),
    Arr(Vec<u8>, Box<BcExpr>),
    Assign(Vec<u8>, Option<Box<BcExpr>>, Box<BcExpr>),
    OpAssign(Vec<u8>, Option<Box<BcExpr>>, u8, Box<BcExpr>),
    IncDec {
        name: Vec<u8>,
        idx: Option<Box<BcExpr>>,
        inc: bool,
        post: bool,
    },
    UnaryMinus(Box<BcExpr>),
    Not(Box<BcExpr>),
    Bin(u8, Box<BcExpr>, Box<BcExpr>),
    Call(Vec<u8>, Vec<BcCallArg>),
    Paren(Box<BcExpr>),
}

#[derive(Clone)]
enum BcParam {
    Scalar(Vec<u8>),
    ArrayVal(Vec<u8>),
    ArrayRef(Vec<u8>),
}

#[derive(Clone)]
enum BcAuto {
    Scalar(Vec<u8>),
    Array(Vec<u8>),
}

#[derive(Clone)]
struct BcFunc {
    params: Vec<BcParam>,
    autos: Vec<BcAuto>,
    body: BcStmt,
}

#[derive(Clone)]
enum BcStmt {
    Expr(BcExpr),
    Print(Vec<BcPrintArg>),
    Str(Vec<u8>),
    Block(Vec<BcStmt>),
    If(BcExpr, Box<BcStmt>, Option<Box<BcStmt>>),
    While(BcExpr, Box<BcStmt>),
    For(Option<BcExpr>, Option<BcExpr>, Option<BcExpr>, Box<BcStmt>),
    Return(Option<BcExpr>),
    Define(Vec<u8>, Rc<BcFunc>),
    Break,
    Continue,
    Halt,
    Empty,
}

#[derive(Clone)]
enum BcPrintArg {
    Expr(BcExpr),
    Str(Vec<u8>),
}

enum Flow {
    None,
    Break,
    Continue,
    Return(BigDec),
    Halt,
}

enum EvalArg {
    Val(BigDec),
    ArraySlot(usize),
}

struct BcVm<'a> {
    sys: &'a mut dyn Sys,
    vars: BTreeMap<Vec<u8>, BigDec>,
    array_env: BTreeMap<Vec<u8>, usize>,
    array_slots: Vec<BTreeMap<i64, BigDec>>,
    funcs: BTreeMap<Vec<u8>, Rc<BcFunc>>,
    scale: usize,
    ibase: u32,
    obase: u32,
    last: BigDec,
    mathlib: bool,
    out: Vec<u8>,
    pi_cache: BTreeMap<usize, BigDec>,
    sqrt2_cache: BTreeMap<usize, BigDec>,
    ln2_cache: BTreeMap<usize, BigDec>,
}

impl<'a> BcVm<'a> {
    fn ensure_array_slot(&mut self, name: &[u8]) -> usize {
        if let Some(&id) = self.array_env.get(name) {
            id
        } else {
            let id = self.array_slots.len();
            self.array_slots.push(BTreeMap::new());
            self.array_env.insert(name.to_vec(), id);
            id
        }
    }

    fn get_array(&self, name: &[u8], idx: i64) -> BigDec {
        if let Some(&slot) = self.array_env.get(name) {
            self.array_slots[slot]
                .get(&idx)
                .cloned()
                .unwrap_or_else(BigDec::zero)
        } else {
            BigDec::zero()
        }
    }

    fn set_array(&mut self, name: &[u8], idx: i64, val: BigDec) {
        let slot = self.ensure_array_slot(name);
        self.array_slots[slot].insert(idx, val);
    }

    fn get_var(&self, name: &[u8]) -> BigDec {
        match name {
            b"scale" => BigDec::from_i64(self.scale as i64),
            b"ibase" => BigDec::from_i64(self.ibase as i64),
            b"obase" => BigDec::from_i64(self.obase as i64),
            b"last" => self.last.clone(),
            _ => self.vars.get(name).cloned().unwrap_or_else(BigDec::zero),
        }
    }

    fn set_var(&mut self, name: &[u8], val: BigDec) {
        match name {
            b"scale" => self.scale = val.to_i64_trunc().max(0) as usize,
            b"ibase" => {
                let n = val.to_i64_trunc().clamp(2, 16) as u32;
                self.ibase = n;
            }
            b"obase" => {
                let n = val.to_i64_trunc().clamp(2, 999) as u32;
                self.obase = n;
            }
            b"last" => self.last = val,
            _ => {
                self.vars.insert(name.to_vec(), val);
            }
        }
    }

    fn eval_expr(&mut self, expr: &BcExpr) -> Result<BigDec, &'static [u8]> {
        match expr {
            BcExpr::Paren(e) => self.eval_expr(e),
            BcExpr::Num(tok) => Ok(parse_radix_literal(tok, self.ibase)),
            BcExpr::Var(name) => Ok(self.get_var(name)),
            BcExpr::Arr(name, idx_e) => {
                let idx = self.eval_expr(idx_e)?.to_i64_trunc();
                Ok(self.get_array(name, idx))
            }
            BcExpr::Assign(name, idx_opt, rhs) => {
                let val = self.eval_expr(rhs)?;
                if let Some(ie) = idx_opt {
                    let idx = self.eval_expr(ie)?.to_i64_trunc();
                    self.set_array(name, idx, val.clone());
                } else {
                    self.set_var(name, val.clone());
                }
                Ok(val)
            }
            BcExpr::OpAssign(name, idx_opt, op, rhs) => {
                let cur = if let Some(ie) = idx_opt {
                    let idx = self.eval_expr(ie)?.to_i64_trunc();
                    (Some(idx), self.get_array(name, idx))
                } else {
                    (None, self.get_var(name))
                };
                let r = self.eval_expr(rhs)?;
                let nv = self.eval_bin(*op, cur.1, r)?;
                if let Some(idx) = cur.0 {
                    self.set_array(name, idx, nv.clone());
                } else {
                    self.set_var(name, nv.clone());
                }
                Ok(nv)
            }
            BcExpr::IncDec { name, idx, inc, post } => {
                let (iopt, cur) = if let Some(ie) = idx {
                    let k = self.eval_expr(ie)?.to_i64_trunc();
                    (Some(k), self.get_array(name, k))
                } else {
                    (None, self.get_var(name))
                };
                let one = BigDec::from_i64(1);
                let nv = if *inc { dec_add(&cur, &one) } else { dec_sub(&cur, &one) };
                if let Some(k) = iopt {
                    self.set_array(name, k, nv.clone());
                } else {
                    self.set_var(name, nv.clone());
                }
                Ok(if *post { cur } else { nv })
            }
            BcExpr::UnaryMinus(e) => Ok(self.eval_expr(e)?.neg()),
            BcExpr::Not(e) => Ok(BigDec::from_i64(i64::from(self.eval_expr(e)?.is_zero()))),
            BcExpr::Bin(op, l, r) => {
                let lv = self.eval_expr(l)?;
                let rv = self.eval_expr(r)?;
                self.eval_bin(*op, lv, rv)
            }
            BcExpr::Call(name, args) => {
                let mut eval_args = Vec::with_capacity(args.len());
                for a in args {
                    match a {
                        BcCallArg::Expr(e) => eval_args.push(EvalArg::Val(self.eval_expr(e)?)),
                        BcCallArg::Array(aname) => {
                            let slot = self.ensure_array_slot(aname);
                            eval_args.push(EvalArg::ArraySlot(slot));
                        }
                    }
                }
                self.call_func(name, eval_args)
            }
        }
    }

    #[inline(never)]
    fn call_func(&mut self, name: &[u8], eval_args: Vec<EvalArg>) -> Result<BigDec, &'static [u8]> {
        if name == b"sqrt" && eval_args.len() == 1 {
            if let EvalArg::Val(ref v) = eval_args[0] {
                return dec_sqrt(v, self.scale).ok_or(b"Square root of a negative number".as_slice());
            }
        }
        if name == b"length" && eval_args.len() == 1 {
            if let EvalArg::Val(ref v) = eval_args[0] {
                let cnt = if v.is_zero() {
                    v.scale.max(1)
                } else {
                    dec_len(&v.limbs)
                };
                return Ok(BigDec::from_i64(cnt as i64));
            }
        }
        if name == b"scale" && eval_args.len() == 1 {
            if let EvalArg::Val(ref v) = eval_args[0] {
                return Ok(BigDec::from_i64(v.scale as i64));
            }
        }
        if self.mathlib && !self.funcs.contains_key(name) {
            match (name, eval_args.as_slice()) {
                (b"s", [EvalArg::Val(v)]) => {
                    return Ok(math_sin_cos(v, self.scale, false, &mut self.pi_cache));
                }
                (b"c", [EvalArg::Val(v)]) => {
                    return Ok(math_sin_cos(v, self.scale, true, &mut self.pi_cache));
                }
                (b"a", [EvalArg::Val(v)]) => {
                    return Ok(math_atan_core(v, self.scale, &mut self.pi_cache));
                }
                (b"e", [EvalArg::Val(v)]) => {
                    return Ok(math_exp(v, self.scale));
                }
                (b"l", [EvalArg::Val(v)]) => {
                    return Ok(math_ln(v, self.scale, &mut self.sqrt2_cache, &mut self.ln2_cache));
                }
                (b"j", [EvalArg::Val(n), EvalArg::Val(v)]) => {
                    return Ok(math_bessel(n.to_i64_trunc(), v, self.scale));
                }
                _ => {}
            }
        }

        let func = match self.funcs.get(name) {
            Some(f) => Rc::clone(f),
            None => return Err(b"Function not defined"),
        };
        if func.params.len() != eval_args.len() {
            return Err(b"Parameter number mismatch");
        }

        let mut saved_vars: Vec<(Vec<u8>, Option<BigDec>)> = Vec::new();
        let mut saved_arrays: Vec<(Vec<u8>, Option<usize>)> = Vec::new();
        let mut new_slots: Vec<(Vec<u8>, usize)> = Vec::new();

        for (p, arg) in func.params.iter().zip(eval_args.into_iter()) {
            match (p, arg) {
                (BcParam::Scalar(pname), EvalArg::Val(v)) => {
                    saved_vars.push((pname.clone(), self.vars.get(pname).cloned()));
                    self.vars.insert(pname.clone(), v);
                }
                (BcParam::ArrayVal(pname), EvalArg::ArraySlot(caller_slot)) => {
                    saved_arrays.push((pname.clone(), self.array_env.get(pname).copied()));
                    let cloned = self.array_slots[caller_slot].clone();
                    let new_slot = self.array_slots.len();
                    self.array_slots.push(cloned);
                    new_slots.push((pname.clone(), new_slot));
                }
                (BcParam::ArrayRef(pname), EvalArg::ArraySlot(caller_slot)) => {
                    saved_arrays.push((pname.clone(), self.array_env.get(pname).copied()));
                    new_slots.push((pname.clone(), caller_slot));
                }
                _ => return Err(b"Parameter type mismatch"),
            }
        }
        for (pname, slot) in new_slots {
            self.array_env.insert(pname, slot);
        }

        for a in &func.autos {
            match a {
                BcAuto::Scalar(aname) => {
                    saved_vars.push((aname.clone(), self.vars.get(aname).cloned()));
                    self.vars.insert(aname.clone(), BigDec::zero());
                }
                BcAuto::Array(aname) => {
                    saved_arrays.push((aname.clone(), self.array_env.get(aname).copied()));
                    let new_slot = self.array_slots.len();
                    self.array_slots.push(BTreeMap::new());
                    self.array_env.insert(aname.clone(), new_slot);
                }
            }
        }

        let exec_res = self.exec_stmt(&func.body);

        for (k, old) in saved_vars.into_iter().rev() {
            if let Some(ov) = old {
                self.vars.insert(k, ov);
            } else {
                self.vars.remove(&k);
            }
        }
        for (k, old) in saved_arrays.into_iter().rev() {
            if let Some(os) = old {
                self.array_env.insert(k, os);
            } else {
                self.array_env.remove(&k);
            }
        }

        match exec_res? {
            Flow::Return(v) => Ok(v),
            _ => Ok(BigDec::zero()),
        }
    }

    fn eval_bin(&self, op: u8, l: BigDec, r: BigDec) -> Result<BigDec, &'static [u8]> {
        match op {
            b'+' => Ok(dec_add(&l, &r)),
            b'-' => Ok(dec_sub(&l, &r)),
            b'*' => {
                let s = bc_mul_scale(l.scale, r.scale, self.scale);
                Ok(dec_mul(&l, &r, s))
            }
            b'/' => dec_div_rem(&l, &r, self.scale)
                .map(|(q, _)| q)
                .ok_or(b"Divide by zero"),
            b'%' => dec_divmod_bc(&l, &r, self.scale)
                .map(|(_, rem)| rem)
                .ok_or(b"Divide by zero"),
            b'^' => dec_pow(&l, r.to_i64_trunc(), self.scale),
            b'=' => Ok(BigDec::from_i64(i64::from(dec_cmp(&l, &r) == core::cmp::Ordering::Equal))),
            b'!' => Ok(BigDec::from_i64(i64::from(dec_cmp(&l, &r) != core::cmp::Ordering::Equal))),
            b'<' => Ok(BigDec::from_i64(i64::from(dec_cmp(&l, &r) == core::cmp::Ordering::Less))),
            b'[' => Ok(BigDec::from_i64(i64::from(dec_cmp(&l, &r) != core::cmp::Ordering::Greater))),
            b'>' => Ok(BigDec::from_i64(i64::from(dec_cmp(&l, &r) == core::cmp::Ordering::Greater))),
            b']' => Ok(BigDec::from_i64(i64::from(dec_cmp(&l, &r) != core::cmp::Ordering::Less))),
            b'&' => Ok(BigDec::from_i64(i64::from(!l.is_zero() && !r.is_zero()))),
            b'|' => Ok(BigDec::from_i64(i64::from(!l.is_zero() || !r.is_zero()))),
            _ => Ok(BigDec::zero()),
        }
    }

    fn exec_stmt(&mut self, stmt: &BcStmt) -> Result<Flow, &'static [u8]> {
        match stmt {
            BcStmt::Empty => Ok(Flow::None),
            BcStmt::Halt => Ok(Flow::Halt),
            BcStmt::Break => Ok(Flow::Break),
            BcStmt::Continue => Ok(Flow::Continue),
            BcStmt::Define(name, func) => {
                self.funcs.insert(name.clone(), Rc::clone(func));
                Ok(Flow::None)
            }
            BcStmt::Return(e) => {
                let v = if let Some(ex) = e { self.eval_expr(ex)? } else { BigDec::zero() };
                Ok(Flow::Return(v))
            }
            BcStmt::Str(s) => {
                self.out.extend_from_slice(s);
                Ok(Flow::None)
            }
            BcStmt::Print(args) => {
                for a in args {
                    match a {
                        BcPrintArg::Str(s) => self.out.extend_from_slice(&unescape_bc_str(s)),
                        BcPrintArg::Expr(e) => {
                            let v = self.eval_expr(e)?;
                            self.last = v.clone();
                            self.out.extend_from_slice(&format_bc_dc(&v, self.obase, 68));
                        }
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::Expr(e) => {
                let suppress = matches!(e, BcExpr::Assign(..) | BcExpr::OpAssign(..));
                let v = self.eval_expr(e)?;
                if !suppress {
                    self.last = v.clone();
                    self.out.extend_from_slice(&format_bc_dc(&v, self.obase, 68));
                    self.out.push(b'\n');
                }
                Ok(Flow::None)
            }
            BcStmt::Block(stmts) => {
                for s in stmts {
                    match self.exec_stmt(s)? {
                        Flow::None => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::If(cond, tbranch, fbranch) => {
                let c = self.eval_expr(cond)?;
                if !c.is_zero() {
                    self.exec_stmt(tbranch)
                } else if let Some(fb) = fbranch {
                    self.exec_stmt(fb)
                } else {
                    Ok(Flow::None)
                }
            }
            BcStmt::While(cond, body) => {
                loop {
                    if self.eval_expr(cond)?.is_zero() {
                        break;
                    }
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::For(init, cond, step, body) => {
                if let Some(ie) = init {
                    self.eval_expr(ie)?;
                }
                loop {
                    if let Some(ce) = cond {
                        if self.eval_expr(ce)?.is_zero() {
                            break;
                        }
                    }
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                    if let Some(se) = step {
                        self.eval_expr(se)?;
                    }
                }
                Ok(Flow::None)
            }
        }
    }
}

fn unescape_bc_str(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            match s[i + 1] {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'q' => out.push(b'"'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                c => {
                    out.push(b'\\');
                    out.push(c);
                }
            }
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

struct BcParser<'a> {
    toks: &'a [(BcTok, usize)],
    pos: usize,
    warn_ext: bool,
    std_err: bool,
    sys: &'a mut dyn Sys,
    saw_std_error: bool,
}

impl<'a> BcParser<'a> {
    fn peek(&self) -> Option<&BcTok> {
        self.toks.get(self.pos).map(|(t, _)| t)
    }
    fn peek_at(&self, offset: usize) -> Option<&BcTok> {
        self.toks.get(self.pos + offset).map(|(t, _)| t)
    }
    fn cur_line(&self) -> usize {
        self.toks
            .get(self.pos)
            .or_else(|| self.toks.last())
            .map(|(_, l)| *l)
            .unwrap_or(1)
    }
    fn skip_seps(&mut self) {
        while matches!(self.peek(), Some(BcTok::Newline | BcTok::Semi)) {
            self.pos += 1;
        }
    }
    fn skip_nls(&mut self) {
        while matches!(self.peek(), Some(BcTok::Newline)) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, tok: BcTok) -> Result<(), usize> {
        if self.peek() == Some(&tok) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.cur_line())
        }
    }

    fn parse_top(&mut self) -> Result<Vec<BcStmt>, usize> {
        let mut items = Vec::new();
        loop {
            self.skip_seps();
            let Some(t) = self.peek().cloned() else {
                break;
            };
            match t {
                BcTok::KwQuit => {
                    items.push(BcStmt::Halt);
                    break;
                }
                BcTok::KwDefine => {
                    let (name, func) = self.parse_func()?;
                    items.push(BcStmt::Define(name, Rc::new(func)));
                }
                _ => {
                    let st = self.parse_stmt()?;
                    let is_halt = matches!(st, BcStmt::Halt);
                    items.push(st);
                    if is_halt {
                        break;
                    }
                }
            }
        }
        Ok(items)
    }

    fn parse_func(&mut self) -> Result<(Vec<u8>, BcFunc), usize> {
        self.pos += 1;
        if self.peek() == Some(&BcTok::KwVoid) {
            self.pos += 1;
        }
        let name = match self.peek().cloned() {
            Some(BcTok::Ident(n)) => {
                self.pos += 1;
                n
            }
            _ => return Err(self.cur_line()),
        };
        self.expect(BcTok::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek(), Some(BcTok::RParen)) {
            let is_ref = matches!(self.peek(), Some(BcTok::Star | BcTok::Ident(_)) if self.peek() == Some(&BcTok::Star));
            let is_ref = is_ref || matches!(self.peek(), Some(BcTok::Star));
            if is_ref {
                self.pos += 1;
            }
            let pname = match self.peek().cloned() {
                Some(BcTok::Ident(p)) => {
                    self.pos += 1;
                    p
                }
                _ => return Err(self.cur_line()),
            };
            if self.peek() == Some(&BcTok::LBrack) {
                self.pos += 1;
                self.expect(BcTok::RBrack)?;
                if is_ref {
                    params.push(BcParam::ArrayRef(pname));
                } else {
                    params.push(BcParam::ArrayVal(pname));
                }
            } else {
                if is_ref {
                    return Err(self.cur_line());
                }
                params.push(BcParam::Scalar(pname));
            }
            if self.peek() == Some(&BcTok::Comma) {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.expect(BcTok::RParen)?;
        self.skip_nls();
        self.expect(BcTok::LBrace)?;
        self.skip_seps();
        let mut autos = Vec::new();
        while self.peek() == Some(&BcTok::KwAuto) {
            self.pos += 1;
            loop {
                let aname = match self.peek().cloned() {
                    Some(BcTok::Ident(a)) => {
                        self.pos += 1;
                        a
                    }
                    _ => return Err(self.cur_line()),
                };
                if self.peek() == Some(&BcTok::LBrack) {
                    self.pos += 1;
                    self.expect(BcTok::RBrack)?;
                    autos.push(BcAuto::Array(aname));
                } else {
                    autos.push(BcAuto::Scalar(aname));
                }
                if self.peek() == Some(&BcTok::Comma) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            self.skip_seps();
        }
        let mut stmts = Vec::new();
        while !matches!(self.peek(), Some(BcTok::RBrace)) {
            if self.peek().is_none() {
                return Err(self.cur_line());
            }
            stmts.push(self.parse_stmt()?);
            self.skip_seps();
        }
        self.expect(BcTok::RBrace)?;
        Ok((name, BcFunc { params, autos, body: BcStmt::Block(stmts) }))
    }

    fn parse_stmt(&mut self) -> Result<BcStmt, usize> {
        self.skip_nls();
        let Some(t) = self.peek().cloned() else {
            return Ok(BcStmt::Empty);
        };
        match t {
            BcTok::LBrace => {
                self.pos += 1;
                let mut stmts = Vec::new();
                self.skip_seps();
                while !matches!(self.peek(), Some(BcTok::RBrace)) {
                    if self.peek().is_none() {
                        return Err(self.cur_line());
                    }
                    stmts.push(self.parse_stmt()?);
                    self.skip_seps();
                }
                self.expect(BcTok::RBrace)?;
                Ok(BcStmt::Block(stmts))
            }
            BcTok::KwPrint => {
                let ln = self.cur_line();
                if self.std_err {
                    emit_stderr(self.sys, format!("(standard_in) {ln}: Error: print statement\n").as_bytes());
                    self.saw_std_error = true;
                } else if self.warn_ext {
                    emit_stderr(self.sys, format!("(standard_in) {ln}: (Warning) print statement\n").as_bytes());
                }
                self.pos += 1;
                let mut args = Vec::new();
                loop {
                    if let Some(BcTok::Str(s)) = self.peek().cloned() {
                        self.pos += 1;
                        args.push(BcPrintArg::Str(s));
                    } else {
                        args.push(BcPrintArg::Expr(self.parse_expr()?));
                    }
                    if self.peek() == Some(&BcTok::Comma) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(BcStmt::Print(args))
            }
            BcTok::Str(s) => {
                self.pos += 1;
                Ok(BcStmt::Str(s))
            }
            BcTok::KwIf => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                let tbranch = self.parse_stmt()?;
                let fbranch = if self.peek() == Some(&BcTok::KwElse) {
                    self.pos += 1;
                    self.skip_nls();
                    Some(Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                Ok(BcStmt::If(cond, Box::new(tbranch), fbranch))
            }
            BcTok::KwWhile => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                let body = self.parse_stmt()?;
                Ok(BcStmt::While(cond, Box::new(body)))
            }
            BcTok::KwFor => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let init = if self.peek() != Some(&BcTok::Semi) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(BcTok::Semi)?;
                let cond = if self.peek() != Some(&BcTok::Semi) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(BcTok::Semi)?;
                let step = if self.peek() != Some(&BcTok::RParen) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                let body = self.parse_stmt()?;
                Ok(BcStmt::For(init, cond, step, Box::new(body)))
            }
            BcTok::KwReturn => {
                self.pos += 1;
                if matches!(self.peek(), None | Some(BcTok::Newline | BcTok::Semi | BcTok::RBrace)) {
                    Ok(BcStmt::Return(None))
                } else if self.peek() == Some(&BcTok::LParen) && self.peek_at(1) == Some(&BcTok::RParen) {
                    self.pos += 2;
                    Ok(BcStmt::Return(None))
                } else {
                    Ok(BcStmt::Return(Some(self.parse_expr()?)))
                }
            }
            BcTok::KwBreak => {
                self.pos += 1;
                Ok(BcStmt::Break)
            }
            BcTok::KwContinue => {
                self.pos += 1;
                Ok(BcStmt::Continue)
            }
            BcTok::KwHalt | BcTok::KwQuit => {
                self.pos += 1;
                Ok(BcStmt::Halt)
            }
            _ => Ok(BcStmt::Expr(self.parse_expr()?)),
        }
    }

    fn parse_expr(&mut self) -> Result<BcExpr, usize> {
        self.parse_or()
    }
    fn parse_or(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_and()?;
        while self.peek() == Some(&BcTok::OrOr) {
            self.pos += 1;
            let r = self.parse_and()?;
            l = BcExpr::Bin(b'|', Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn parse_and(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_not()?;
        while self.peek() == Some(&BcTok::AndAnd) {
            self.pos += 1;
            let r = self.parse_not()?;
            l = BcExpr::Bin(b'&', Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn parse_not(&mut self) -> Result<BcExpr, usize> {
        if self.peek() == Some(&BcTok::Bang) {
            self.pos += 1;
            return Ok(BcExpr::Not(Box::new(self.parse_not()?)));
        }
        self.parse_rel()
    }
    fn parse_rel(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_assign()?;
        while let Some(op) = match self.peek() {
            Some(BcTok::Eq) => Some(b'='),
            Some(BcTok::Ne) => Some(b'!'),
            Some(BcTok::Lt) => Some(b'<'),
            Some(BcTok::Le) => Some(b'['),
            Some(BcTok::Gt) => Some(b'>'),
            Some(BcTok::Ge) => Some(b']'),
            _ => None,
        } {
            self.pos += 1;
            let r = self.parse_assign()?;
            l = BcExpr::Bin(op, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn parse_assign(&mut self) -> Result<BcExpr, usize> {
        let l = self.parse_add()?;
        let op = match self.peek() {
            Some(BcTok::Assign) => Some(0u8),
            Some(BcTok::PlusAssign) => Some(b'+'),
            Some(BcTok::MinusAssign) => Some(b'-'),
            Some(BcTok::MulAssign) => Some(b'*'),
            Some(BcTok::DivAssign) => Some(b'/'),
            Some(BcTok::ModAssign) => Some(b'%'),
            Some(BcTok::PowAssign) => Some(b'^'),
            _ => None,
        };
        if let Some(opch) = op {
            self.pos += 1;
            let r = self.parse_assign()?;
            return match l {
                BcExpr::Var(n) => {
                    if opch == 0 {
                        Ok(BcExpr::Assign(n, None, Box::new(r)))
                    } else {
                        Ok(BcExpr::OpAssign(n, None, opch, Box::new(r)))
                    }
                }
                BcExpr::Arr(n, idx) => {
                    if opch == 0 {
                        Ok(BcExpr::Assign(n, Some(idx), Box::new(r)))
                    } else {
                        Ok(BcExpr::OpAssign(n, Some(idx), opch, Box::new(r)))
                    }
                }
                _ => Err(self.cur_line()),
            };
        }
        Ok(l)
    }
    fn parse_add(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(BcTok::Plus) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'+', Box::new(l), Box::new(self.parse_mul()?));
                }
                Some(BcTok::Minus) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'-', Box::new(l), Box::new(self.parse_mul()?));
                }
                _ => return Ok(l),
            }
        }
    }
    fn parse_mul(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_pow()?;
        loop {
            match self.peek() {
                Some(BcTok::Star) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'*', Box::new(l), Box::new(self.parse_pow()?));
                }
                Some(BcTok::Slash) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'/', Box::new(l), Box::new(self.parse_pow()?));
                }
                Some(BcTok::Percent) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'%', Box::new(l), Box::new(self.parse_pow()?));
                }
                _ => return Ok(l),
            }
        }
    }
    fn parse_pow(&mut self) -> Result<BcExpr, usize> {
        let base = self.parse_unary()?;
        if self.peek() == Some(&BcTok::Caret) {
            self.pos += 1;
            let exp = self.parse_pow()?;
            Ok(BcExpr::Bin(b'^', Box::new(base), Box::new(exp)))
        } else {
            Ok(base)
        }
    }
    fn parse_unary(&mut self) -> Result<BcExpr, usize> {
        match self.peek() {
            Some(BcTok::Minus) => {
                self.pos += 1;
                Ok(BcExpr::UnaryMinus(Box::new(self.parse_unary()?)))
            }
            Some(BcTok::PlusPlus | BcTok::MinusMinus) => {
                let inc = self.peek() == Some(&BcTok::PlusPlus);
                self.pos += 1;
                match self.parse_primary()? {
                    BcExpr::Var(n) => Ok(BcExpr::IncDec { name: n, idx: None, inc, post: false }),
                    BcExpr::Arr(n, idx) => Ok(BcExpr::IncDec { name: n, idx: Some(idx), inc, post: false }),
                    _ => Err(self.cur_line()),
                }
            }
            _ => self.parse_primary(),
        }
    }
    fn parse_primary(&mut self) -> Result<BcExpr, usize> {
        let Some(t) = self.peek().cloned() else {
            return Err(self.cur_line());
        };
        let mut expr = match t {
            BcTok::Num(n) => {
                self.pos += 1;
                BcExpr::Num(n)
            }
            BcTok::LParen => {
                self.pos += 1;
                let e = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                BcExpr::Paren(Box::new(e))
            }
            BcTok::Ident(name) => {
                self.pos += 1;
                if self.peek() == Some(&BcTok::LParen) {
                    self.pos += 1;
                    let mut args = Vec::new();
                    while !matches!(self.peek(), Some(BcTok::RParen)) {
                        if let Some(BcTok::Ident(aname)) = self.peek().cloned() {
                            if self.peek_at(1) == Some(&BcTok::LBrack)
                                && self.peek_at(2) == Some(&BcTok::RBrack)
                            {
                                self.pos += 3;
                                args.push(BcCallArg::Array(aname));
                                if self.peek() == Some(&BcTok::Comma) {
                                    self.pos += 1;
                                    continue;
                                } else {
                                    break;
                                }
                            }
                        }
                        args.push(BcCallArg::Expr(self.parse_expr()?));
                        if self.peek() == Some(&BcTok::Comma) {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    self.expect(BcTok::RParen)?;
                    BcExpr::Call(name, args)
                } else if self.peek() == Some(&BcTok::LBrack) {
                    self.pos += 1;
                    let idx = self.parse_expr()?;
                    self.expect(BcTok::RBrack)?;
                    BcExpr::Arr(name, Box::new(idx))
                } else {
                    BcExpr::Var(name)
                }
            }
            _ => return Err(self.cur_line()),
        };
        if matches!(self.peek(), Some(BcTok::PlusPlus | BcTok::MinusMinus)) {
            let inc = self.peek() == Some(&BcTok::PlusPlus);
            self.pos += 1;
            expr = match expr {
                BcExpr::Var(n) => BcExpr::IncDec { name: n, idx: None, inc, post: true },
                BcExpr::Arr(n, idx) => BcExpr::IncDec { name: n, idx: Some(idx), inc, post: true },
                _ => return Err(self.cur_line()),
            };
        }
        Ok(expr)
    }
}

pub fn run_bc(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"bc");
    let mut mathlib = false;
    let mut warn_ext = false;
    let mut std_err = false;
    let mut files: Vec<&[u8]> = Vec::new();

    for &a in args.iter().skip(1) {
        if a == b"-h" || a == b"--help" {
            if let Err(c) = write_stdout_checked(sys, prog, BC_HELP, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-v" || a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, BC_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-q" || a == b"--quiet" || a == b"-i" || a == b"--interactive" || a == b"-c" || a == b"--compile" {
            // handled
        } else if a == b"-l" || a == b"--mathlib" {
            mathlib = true;
        } else if a == b"-w" || a == b"--warn" {
            warn_ext = true;
        } else if a == b"-s" || a == b"--standard" {
            std_err = true;
        } else if a.starts_with(b"--") {
            let _ = write_stdout_checked(sys, prog, BC_HELP, 1);
            let mut msg = b"bc: unrecognized option '".to_vec();
            msg.extend_from_slice(a);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            return 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            let mut bad = None;
            for &ch in &a[1..] {
                match ch {
                    b'q' | b'i' | b'c' => {}
                    b'l' => mathlib = true,
                    b'w' => warn_ext = true,
                    b's' => std_err = true,
                    _ => {
                        bad = Some(ch);
                        break;
                    }
                }
            }
            if let Some(ch) = bad {
                let _ = write_stdout_checked(sys, prog, BC_HELP, 1);
                let mut msg = b"bc: invalid option -- '".to_vec();
                msg.push(ch);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                return 1;
            }
        } else {
            files.push(a);
        }
    }

    let mut combined = Vec::new();
    for f in files {
        match sys.read_file(f) {
            Ok(d) => {
                combined.extend_from_slice(&d);
                combined.push(b'\n');
            }
            Err(_) => return 1,
        }
    }
    match read_all_stdin(sys) {
        Ok(d) => combined.extend_from_slice(&d),
        Err(_) => return 1,
    }

    let toks = match lex_bc(&combined) {
        Ok(t) => t,
        Err(line) => {
            emit_stderr(sys, format!("(standard_in) {line}: syntax error\n").as_bytes());
            return 0;
        }
    };
    let stmts = {
        let mut parser = BcParser {
            toks: &toks,
            pos: 0,
            warn_ext,
            std_err,
            sys,
            saw_std_error: false,
        };
        let res = parser.parse_top();
        if parser.saw_std_error {
            return 0;
        }
        match res {
            Ok(s) => s,
            Err(line) => {
                emit_stderr(sys, format!("(standard_in) {line}: syntax error\n").as_bytes());
                return 0;
            }
        }
    };

    let mut vm = BcVm {
        sys,
        vars: BTreeMap::new(),
        array_env: BTreeMap::new(),
        array_slots: Vec::new(),
        funcs: BTreeMap::new(),
        scale: if mathlib { 20 } else { 0 },
        ibase: 10,
        obase: 10,
        last: BigDec::zero(),
        mathlib,
        out: Vec::new(),
        pi_cache: BTreeMap::new(),
        sqrt2_cache: BTreeMap::new(),
        ln2_cache: BTreeMap::new(),
    };
    for st in stmts {
        match vm.exec_stmt(&st) {
            Ok(Flow::Halt) => break,
            Ok(_) => {}
            Err(err) => {
                let mut msg = b"Runtime error (func=(main), adr=3): ".to_vec();
                msg.extend_from_slice(err);
                msg.push(b'\n');
                emit_stderr(vm.sys, &msg);
                break;
            }
        }
    }
    let out = vm.out;
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

// --- DC RPN Interpreter ---
#[derive(Clone)]
enum DcVal {
    Num(BigDec),
    Str(Vec<u8>),
}

struct DcVm {
    stack: Vec<DcVal>,
    regs: BTreeMap<u8, Vec<DcVal>>,
    arrays: BTreeMap<(u8, i64), DcVal>,
    scale: usize,
    ibase: u32,
    obase: u32,
    out: Vec<u8>,
}

impl DcVm {
    fn pop_num(&mut self) -> Option<BigDec> {
        match self.stack.pop() {
            Some(DcVal::Num(n)) => Some(n),
            _ => None,
        }
    }
    fn pop_val(&mut self) -> Option<DcVal> {
        self.stack.pop()
    }

    fn exec(&mut self, sys: &mut dyn Sys, prog: &[u8], prog_bytes: &[u8]) -> i32 {
        let mut i = 0usize;
        while i < prog_bytes.len() {
            let b = prog_bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'#' {
                while i < prog_bytes.len() && prog_bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b'[' {
                i += 1;
                let mut s = Vec::new();
                let mut depth = 1usize;
                while i < prog_bytes.len() {
                    if prog_bytes[i] == b'[' {
                        depth += 1;
                    } else if prog_bytes[i] == b']' {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    s.push(prog_bytes[i]);
                    i += 1;
                }
                self.stack.push(DcVal::Str(s));
                continue;
            }
            if b == b'_' || b.is_ascii_digit() || matches!(b, b'A'..=b'F') || b == b'.' {
                let neg = b == b'_';
                if neg {
                    i += 1;
                }
                let start = i;
                while i < prog_bytes.len()
                    && (prog_bytes[i].is_ascii_digit()
                        || matches!(prog_bytes[i], b'A'..=b'F')
                        || prog_bytes[i] == b'.')
                {
                    i += 1;
                }
                if i > start {
                    let mut n = parse_radix_literal(&prog_bytes[start..i], self.ibase);
                    if neg {
                        n = n.neg();
                    }
                    self.stack.push(DcVal::Num(n));
                }
                continue;
            }
            i += 1;
            match b {
                b'+' => {
                    if let (Some(r), Some(l)) = (self.pop_num(), self.pop_num()) {
                        self.stack.push(DcVal::Num(dec_add(&l, &r)));
                    }
                }
                b'-' => {
                    if let (Some(r), Some(l)) = (self.pop_num(), self.pop_num()) {
                        self.stack.push(DcVal::Num(dec_sub(&l, &r)));
                    }
                }
                b'*' => {
                    if let (Some(r), Some(l)) = (self.pop_num(), self.pop_num()) {
                        let s = bc_mul_scale(l.scale, r.scale, self.scale);
                        self.stack.push(DcVal::Num(dec_mul(&l, &r, s)));
                    }
                }
                b'/' => {
                    if let (Some(r), Some(l)) = (self.pop_num(), self.pop_num()) {
                        if let Some((q, _)) = dec_div_rem(&l, &r, self.scale) {
                            self.stack.push(DcVal::Num(q));
                        }
                    }
                }
                b'%' => {
                    if let (Some(r), Some(l)) = (self.pop_num(), self.pop_num()) {
                        if let Some((_, rem)) = dec_divmod_bc(&l, &r, self.scale) {
                            self.stack.push(DcVal::Num(rem));
                        }
                    }
                }
                b'~' => {
                    if let (Some(r), Some(l)) = (self.pop_num(), self.pop_num()) {
                        if let Some((q, rem)) = dec_divmod_bc(&l, &r, self.scale) {
                            self.stack.push(DcVal::Num(q));
                            self.stack.push(DcVal::Num(rem));
                        }
                    }
                }
                b'^' => {
                    if let (Some(r), Some(l)) = (self.pop_num(), self.pop_num()) {
                        if let Ok(p) = dec_pow(&l, r.to_i64_trunc(), self.scale) {
                            self.stack.push(DcVal::Num(p));
                        }
                    }
                }
                b'v' => {
                    if let Some(x) = self.pop_num() {
                        if let Some(r) = dec_sqrt(&x, self.scale) {
                            self.stack.push(DcVal::Num(r));
                        }
                    }
                }
                b'p' => {
                    if let Some(top) = self.stack.last() {
                        match top {
                            DcVal::Num(n) => self.out.extend_from_slice(&format_bc_dc(n, self.obase, 69)),
                            DcVal::Str(s) => self.out.extend_from_slice(s),
                        }
                        self.out.push(b'\n');
                    }
                }
                b'n' => {
                    if let Some(top) = self.pop_val() {
                        match top {
                            DcVal::Num(n) => self.out.extend_from_slice(&format_bc_dc(&n, self.obase, 69)),
                            DcVal::Str(s) => self.out.extend_from_slice(&s),
                        }
                    }
                }
                b'P' => {
                    if let Some(top) = self.pop_val() {
                        match top {
                            DcVal::Str(s) => self.out.extend_from_slice(&s),
                            DcVal::Num(n) => {
                                let v = n.to_i64_trunc();
                                self.out.push(v as u8);
                            }
                        }
                    }
                }
                b'f' => {
                    for v in self.stack.iter().rev() {
                        match v {
                            DcVal::Num(n) => self.out.extend_from_slice(&format_bc_dc(n, self.obase, 69)),
                            DcVal::Str(s) => self.out.extend_from_slice(s),
                        }
                        self.out.push(b'\n');
                    }
                }
                b'c' => self.stack.clear(),
                b'd' => {
                    if let Some(top) = self.stack.last().cloned() {
                        self.stack.push(top);
                    }
                }
                b'r' => {
                    if self.stack.len() >= 2 {
                        let a = self.stack.pop().unwrap();
                        let b2 = self.stack.pop().unwrap();
                        self.stack.push(a);
                        self.stack.push(b2);
                    }
                }
                b'z' => self.stack.push(DcVal::Num(BigDec::from_i64(self.stack.len() as i64))),
                b'Z' => {
                    if let Some(v) = self.pop_val() {
                        let len = match v {
                            DcVal::Str(s) => s.len(),
                            DcVal::Num(n) => {
                                if n.is_zero() { n.scale.max(1) } else { dec_len(&n.limbs) }
                            }
                        };
                        self.stack.push(DcVal::Num(BigDec::from_i64(len as i64)));
                    }
                }
                b'X' => {
                    if let Some(v) = self.pop_val() {
                        let sc = match v {
                            DcVal::Num(n) => n.scale,
                            DcVal::Str(_) => 0,
                        };
                        self.stack.push(DcVal::Num(BigDec::from_i64(sc as i64)));
                    }
                }
                b'k' => {
                    if let Some(v) = self.pop_num() {
                        self.scale = v.to_i64_trunc().max(0) as usize;
                    }
                }
                b'K' => self.stack.push(DcVal::Num(BigDec::from_i64(self.scale as i64))),
                b'i' => {
                    if let Some(v) = self.pop_num() {
                        self.ibase = v.to_i64_trunc().clamp(2, 16) as u32;
                    }
                }
                b'I' => self.stack.push(DcVal::Num(BigDec::from_i64(self.ibase as i64))),
                b'o' => {
                    if let Some(v) = self.pop_num() {
                        self.obase = v.to_i64_trunc().clamp(2, 999) as u32;
                    }
                }
                b'O' => self.stack.push(DcVal::Num(BigDec::from_i64(self.obase as i64))),
                b's' | b'S' => {
                    if let Some(&reg) = prog_bytes.get(i) {
                        i += 1;
                        if let Some(val) = self.pop_val() {
                            let st = self.regs.entry(reg).or_default();
                            if b == b's' {
                                if st.is_empty() { st.push(val); } else { *st.last_mut().unwrap() = val; }
                            } else {
                                st.push(val);
                            }
                        }
                    }
                }
                b'l' | b'L' => {
                    if let Some(&reg) = prog_bytes.get(i) {
                        i += 1;
                        let st = self.regs.entry(reg).or_default();
                        let val = if b == b'l' {
                            st.last().cloned().unwrap_or_else(|| DcVal::Num(BigDec::zero()))
                        } else {
                            st.pop().unwrap_or_else(|| DcVal::Num(BigDec::zero()))
                        };
                        self.stack.push(val);
                    }
                }
                b':' => {
                    if let Some(&reg) = prog_bytes.get(i) {
                        i += 1;
                        if let (Some(idx), Some(val)) = (self.pop_num(), self.pop_val()) {
                            self.arrays.insert((reg, idx.to_i64_trunc()), val);
                        }
                    }
                }
                b';' => {
                    if let Some(&reg) = prog_bytes.get(i) {
                        i += 1;
                        if let Some(idx) = self.pop_num() {
                            let val = self
                                .arrays
                                .get(&(reg, idx.to_i64_trunc()))
                                .cloned()
                                .unwrap_or_else(|| DcVal::Num(BigDec::zero()));
                            self.stack.push(val);
                        }
                    }
                }
                b'x' => {
                    if let Some(val) = self.pop_val() {
                        match val {
                            DcVal::Str(mac) => {
                                let q = self.exec(sys, prog, &mac);
                                if q > 0 {
                                    return q - 1;
                                }
                            }
                            DcVal::Num(_) => self.stack.push(val),
                        }
                    }
                }
                b'=' | b'<' | b'>' | b'!' => {
                    let mut op = b;
                    if b == b'!' && matches!(prog_bytes.get(i), Some(b'=' | b'<' | b'>')) {
                        op = match prog_bytes[i] {
                            b'=' => b'n',
                            b'<' => b'G',
                            _ => b'L',
                        };
                        i += 1;
                    }
                    if let Some(&reg) = prog_bytes.get(i) {
                        i += 1;
                        if let (Some(top), Some(sec)) = (self.pop_num(), self.pop_num()) {
                            let ord = dec_cmp(&top, &sec);
                            let cond = match op {
                                b'=' => ord == core::cmp::Ordering::Equal,
                                b'n' => ord != core::cmp::Ordering::Equal,
                                b'>' => ord == core::cmp::Ordering::Greater,
                                b'G' => ord != core::cmp::Ordering::Less,
                                b'<' => ord == core::cmp::Ordering::Less,
                                b'L' => ord != core::cmp::Ordering::Greater,
                                _ => false,
                            };
                            if cond {
                                if let Some(DcVal::Str(mac)) =
                                    self.regs.get(&reg).and_then(|v| v.last()).cloned()
                                {
                                    let q = self.exec(sys, prog, &mac);
                                    if q > 0 {
                                        return q - 1;
                                    }
                                }
                            }
                        }
                    }
                }
                b'q' => return 2,
                b'Q' => {
                    if let Some(v) = self.pop_num() {
                        return (v.to_i64_trunc().max(0)) as i32;
                    }
                }
                b'?' => {}
                _ => {
                    if b.is_ascii_graphic() {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(
                            format!(": '{}' (0{:o}) unimplemented\n", b as char, b).as_bytes(),
                        );
                        emit_stderr(sys, &msg);
                    }
                }
            }
        }
        0
    }
}

pub fn run_dc(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"dc");
    let mut exprs: Vec<Vec<u8>> = Vec::new();
    let mut files: Vec<&[u8]> = Vec::new();
    let mut i = 1usize;

    let email_marker = b"Email bug reports to:";
    let usage_end = DC_HELP
        .windows(email_marker.len())
        .position(|w| w == email_marker)
        .unwrap_or(DC_HELP.len());
    let dc_usage = &DC_HELP[..usage_end];
    let dc_email = &DC_HELP[usage_end..];

    while i < args.len() {
        let a = args[i];
        if a == b"-h" || a == b"--help" {
            if let Err(c) = write_stdout_checked(sys, prog, DC_HELP, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-V" || a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, DC_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-e" || a == b"--expression" || a.starts_with(b"--expression=") {
            let v = if let Some(rest) = a.strip_prefix(b"--expression=") {
                rest
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            exprs.push(v.to_vec());
        } else if a == b"-f" || a == b"--file" || a.starts_with(b"--file=") {
            let v = if let Some(rest) = a.strip_prefix(b"--file=") {
                rest
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            files.push(v);
        } else if a == b"-i" || a == b"--interactive" || a.starts_with(b"--max-recursion") {
            // accepted
        } else if a.starts_with(b"--") {
            let _ = write_stdout_checked(sys, prog, dc_email, 1);
            let mut msg = b"dc: unrecognized option '".to_vec();
            msg.extend_from_slice(a);
            msg.extend_from_slice(b"'\n");
            msg.extend_from_slice(dc_usage);
            emit_stderr(sys, &msg);
            return 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            let _ = write_stdout_checked(sys, prog, dc_email, 1);
            let mut msg = b"dc: invalid option -- '".to_vec();
            msg.push(a[1]);
            msg.extend_from_slice(b"'\n");
            msg.extend_from_slice(dc_usage);
            emit_stderr(sys, &msg);
            return 1;
        } else {
            files.push(a);
        }
        i += 1;
    }

    let mut combined = Vec::new();
    for e in &exprs {
        combined.extend_from_slice(e);
        combined.push(b'\n');
    }
    for f in files {
        match sys.read_file(f) {
            Ok(d) => {
                combined.extend_from_slice(&d);
                combined.push(b'\n');
            }
            Err(_) => return 1,
        }
    }
    if exprs.is_empty() {
        match read_all_stdin(sys) {
            Ok(d) => combined.extend_from_slice(&d),
            Err(_) => return 1,
        }
    }

    let mut vm = DcVm {
        stack: Vec::new(),
        regs: BTreeMap::new(),
        arrays: BTreeMap::new(),
        scale: 0,
        ibase: 10,
        obase: 10,
        out: Vec::new(),
    };
    vm.exec(sys, prog, &combined);
    if !vm.out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &vm.out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_bc_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_bc(sys, &argv)
}

pub fn run_dc_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_dc(sys, &argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_bc_script(args: &[&[u8]], stdin: &[u8]) -> (i32, alloc::string::String, alloc::string::String) {
        let mut sys = MockSys::default();
        sys.stdin = stdin.to_vec();
        let rc = run_bc_applet(b"bc", args, &mut sys);
        (
            rc,
            alloc::string::String::from_utf8_lossy(&sys.stdout).into_owned(),
            alloc::string::String::from_utf8_lossy(&sys.stderr).into_owned(),
        )
    }

    #[test]
    fn test_bc_bug_bc() {
        let script = br#"
obase=16
ibase=16
x=1A8F5C99605AE52
y=BB0B404
q=245A07AD
r=147EB9E
"Base 16
"
"x    = "; x
"y    = "; y
"quo  = "; q
"rem  = "; r
"x/y  = "; x/y
"x%y  = "; x%y
"y*q+r= "; y*q+r
"
Base 10
"
ibase=A
obase=10
"x    = "; x
"y    = "; y
"q    = "; q
"r    = "; r
"x/y  = "; x/y
"x%y  = "; x%y
"y*q+r= "; y*q+r
"#;
        let (rc, out, err) = run_bc_script(&[], script);
        assert_eq!(rc, 0);
        assert_eq!(err, "");
        assert_eq!(
            out,
            "Base 16\nx    = 1A8F5C99605AE52\ny    = BB0B404\nquo  = 245A07AD\nrem  = 147EB9E\nx/y  = 245A07AD\nx%y  = 147EB9E\ny*q+r= 1A8F5C99605AE52\n\nBase 10\nx    = 119615636279504466\ny    = 196129796\nq    = 609879981\nr    = 21490590\nx/y  = 609879981\nx%y  = 21490590\ny*q+r= 119615636279504466\n"
        );
    }

    #[test]
    fn test_bc_arrayp_and_aryprm() {
        let arrayp = br#"
define p(a[],x,y) {
  auto i;
  for (i=x; i<y; i++) a[i];
}
define m(a[],x,y) {
  auto i;
  for (i=x; i<y; i++) a[i] = i;
}
define m1(*a[],x,y) {
  auto i;
  print "m1\n"
  for (i=x; i<y; i++) a[i] = i;
}
for (i=0; i<10; i++) a[i] = i;
j = p(a[],0,10);
j = m(b[],0,10);
j = p(b[],0,10);
print "---\n";
j = m1(b[],0,10);
j = p(b[],0,10);
quit
"#;
        let (rc, out, err) = run_bc_script(&[], arrayp);
        assert_eq!(rc, 0);
        assert_eq!(err, "");
        assert_eq!(
            out,
            "0\n1\n2\n3\n4\n5\n6\n7\n8\n9\n0\n0\n0\n0\n0\n0\n0\n0\n0\n0\n---\nm1\n0\n1\n2\n3\n4\n5\n6\n7\n8\n9\n"
        );

        let aryprm = br#"
define p ( x[] ) {
  auto i;
  for (i=0; i<10; i++) x[i];
}
define m ( x[] ) {
  auto i;
  for (i=0; i<10; i++) x[i] *= 2;
}
scale = 20;
for (i=0; i<10; i++) a[i] = sqrt(i);
p(a[]);
m(a[]);
p(a[]);
"#;
        let (rc2, out2, err2) = run_bc_script(&[], aryprm);
        assert_eq!(rc2, 0);
        assert_eq!(err2, "");
        let lines: Vec<&str> = out2.lines().collect();
        assert_eq!(lines.len(), 23);
        assert_eq!(lines[0], "0");
        assert_eq!(lines[1], "1.00000000000000000000");
        assert_eq!(lines[2], "1.41421356237309504880");
        assert_eq!(lines[10], "0"); // return of p(a[])
        assert_eq!(lines[11], "0"); // return of m(a[])
        assert_eq!(lines[12], "0"); // a[0] unchanged
        assert_eq!(lines[13], "1.00000000000000000000"); // a[1] unchanged
    }

    #[test]
    fn test_bc_exp_b() {
        let script = b"for (a=0; a<180; a+=.4) x=e(a)\nx\nquit\n";
        let (rc, out, err) = run_bc_script(&[b"-l"], script);
        assert_eq!(rc, 0);
        assert_eq!(err, "");
        assert_eq!(
            out,
            "99836408603283573660347145562829683495827909199408566065153345558783\\\n9427595471.89114392327665123852\n"
        );
    }

    #[test]
    fn test_bc_fast_big_mul() {
        let script = br#"
scale = 20
for (i=0; i<500; i++) {
  for (j=1000000000000000000000000000000000000000000000000000000000000000000; \
       j<1000000000000000000000000000000000000000000000000000000000000000050; \
       j++) b=i*j
}
b
quit
"#;
        let (rc, out, err) = run_bc_script(&[], script);
        assert_eq!(rc, 0);
        assert_eq!(err, "");
        assert_eq!(
            out,
            "49900000000000000000000000000000000000000000000000000000000000002445\\\n1\n"
        );
    }
}
