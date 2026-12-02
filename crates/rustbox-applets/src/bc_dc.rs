// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::dev_text_tools::bc_mul_scale;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave27_catalog::{BC_HELP, BC_VERSION, DC_HELP, DC_VERSION};

/// Arbitrary-precision decimal number stored least-significant base-10 digit first.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigDec {
    neg: bool,
    /// `digits[0]` is least significant digit (`10^{-scale}`). No trailing high-order zeros.
    digits: Vec<u8>,
    scale: usize,
}

impl BigDec {
    fn zero() -> Self {
        Self {
            neg: false,
            digits: Vec::new(),
            scale: 0,
        }
    }

    fn zero_with_scale(scale: usize) -> Self {
        Self {
            neg: false,
            digits: vec![0; scale],
            scale,
        }
    }

    fn from_i64(n: i64) -> Self {
        if n == 0 {
            return Self::zero();
        }
        let neg = n < 0;
        let mut u = n.unsigned_abs();
        let mut digits = Vec::new();
        while u > 0 {
            digits.push((u % 10) as u8);
            u /= 10;
        }
        Self {
            neg,
            digits,
            scale: 0,
        }
    }

    fn trim_top(&mut self) {
        while self.digits.len() > self.scale && *self.digits.last().unwrap_or(&1) == 0 {
            self.digits.pop();
        }
        if self.digits.iter().all(|&d| d == 0) {
            self.neg = false;
            if self.digits.is_empty() {
                self.scale = 0;
            }
        }
    }

    fn is_zero(&self) -> bool {
        self.digits.iter().all(|&d| d == 0)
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

    fn rescale(&self, new_scale: usize) -> Self {
        let mut r = self.clone();
        if new_scale > r.scale {
            let add = new_scale - r.scale;
            let mut d = vec![0u8; add];
            d.extend_from_slice(&r.digits);
            r.digits = d;
            r.scale = new_scale;
        } else if new_scale < r.scale {
            let drop = r.scale - new_scale;
            if drop >= r.digits.len() {
                r.digits.clear();
            } else {
                r.digits.drain(0..drop);
            }
            r.scale = new_scale;
        }
        r.trim_top();
        r
    }

    fn to_i64_trunc(&self) -> i64 {
        let mut v: i64 = 0;
        for &d in self.digits.iter().skip(self.scale).rev() {
            v = v.saturating_mul(10).saturating_add(d as i64);
        }
        if self.neg { -v } else { v }
    }
}

fn cmp_mag_aligned(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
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

fn add_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n + 1);
    let mut carry = 0u8;
    for i in 0..n {
        let s = a.get(i).copied().unwrap_or(0) + b.get(i).copied().unwrap_or(0) + carry;
        out.push(s % 10);
        carry = s / 10;
    }
    if carry > 0 {
        out.push(carry);
    }
    out
}

/// Assumes `a >= b` in magnitude.
fn sub_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i8;
    for i in 0..a.len() {
        let da = a[i] as i8 - borrow;
        let db = b.get(i).copied().unwrap_or(0) as i8;
        if da < db {
            out.push((da + 10 - db) as u8);
            borrow = 1;
        } else {
            out.push((da - db) as u8);
            borrow = 0;
        }
    }
    out
}

fn align_pair(a: &BigDec, b: &BigDec) -> (Vec<u8>, Vec<u8>, usize) {
    let s = a.scale.max(b.scale);
    let mut da = vec![0u8; s - a.scale];
    da.extend_from_slice(&a.digits);
    let mut db = vec![0u8; s - b.scale];
    db.extend_from_slice(&b.digits);
    (da, db, s)
}

fn dec_add(a: &BigDec, b: &BigDec) -> BigDec {
    let (da, db, scale) = align_pair(a, b);
    let mut r = if a.neg == b.neg {
        BigDec {
            neg: a.neg,
            digits: add_mag(&da, &db),
            scale,
        }
    } else {
        match cmp_mag_aligned(&da, &db) {
            core::cmp::Ordering::Equal => BigDec::zero_with_scale(scale),
            core::cmp::Ordering::Greater => BigDec {
                neg: a.neg,
                digits: sub_mag(&da, &db),
                scale,
            },
            core::cmp::Ordering::Less => BigDec {
                neg: b.neg,
                digits: sub_mag(&db, &da),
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
        (false, false) => {
            let (da, db, _) = align_pair(a, b);
            cmp_mag_aligned(&da, &db)
        }
        (true, true) => {
            let (da, db, _) = align_pair(a, b);
            cmp_mag_aligned(&db, &da)
        }
    }
}

fn mul_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut acc = vec![0u32; a.len() + b.len()];
    for (i, &da) in a.iter().enumerate() {
        if da == 0 {
            continue;
        }
        let mut carry = 0u32;
        for (j, &db) in b.iter().enumerate() {
            let v = acc[i + j] + (da as u32) * (db as u32) + carry;
            acc[i + j] = v % 10;
            carry = v / 10;
        }
        if carry > 0 {
            acc[i + b.len()] += carry;
        }
    }
    let mut carry = 0u32;
    let mut out = Vec::with_capacity(acc.len());
    for v in acc {
        let tot = v + carry;
        out.push((tot % 10) as u8);
        carry = tot / 10;
    }
    out
}

fn dec_mul(a: &BigDec, b: &BigDec, target_scale: usize) -> BigDec {
    if a.is_zero() || b.is_zero() {
        return BigDec::zero_with_scale(target_scale);
    }
    let full = BigDec {
        neg: a.neg != b.neg,
        digits: mul_mag(&a.digits, &b.digits),
        scale: a.scale + b.scale,
    };
    full.rescale(target_scale)
}

fn div_mag_digits(dividend_msf: &[u8], divisor_lsf: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut div_end = divisor_lsf.len();
    while div_end > 0 && divisor_lsf[div_end - 1] == 0 {
        div_end -= 1;
    }
    let divisor = &divisor_lsf[..div_end];
    if divisor.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut quot_msf = Vec::with_capacity(dividend_msf.len());
    let mut rem_lsf: Vec<u8> = Vec::new();
    for &d in dividend_msf {
        rem_lsf.insert(0, d);
        while *rem_lsf.last().unwrap_or(&1) == 0 && !rem_lsf.is_empty() {
            rem_lsf.pop();
        }
        let mut q = 0u8;
        if cmp_mag_aligned(&rem_lsf, divisor) != core::cmp::Ordering::Less {
            let mut lo = 1u8;
            let mut hi = 9u8;
            while lo <= hi {
                let mid = (lo + hi) / 2;
                let prod = mul_mag(divisor, &[mid]);
                if cmp_mag_aligned(&rem_lsf, &prod) != core::cmp::Ordering::Less {
                    q = mid;
                    lo = mid + 1;
                } else {
                    hi = mid - 1;
                }
            }
            let prod = mul_mag(divisor, &[q]);
            rem_lsf = sub_mag(&rem_lsf, &prod);
            while *rem_lsf.last().unwrap_or(&1) == 0 && !rem_lsf.is_empty() {
                rem_lsf.pop();
            }
        }
        quot_msf.push(q);
    }
    quot_msf.reverse();
    (quot_msf, rem_lsf)
}

fn dec_div_rem(a: &BigDec, b: &BigDec, target_scale: usize) -> Option<(BigDec, BigDec)> {
    if b.is_zero() {
        return None;
    }
    // Multiply a by 10^(target_scale + b.scale - a.scale) conceptually:
    // Let dividend = a_int * 10^(target_scale + b.scale), divisor = b_int * 10^a.scale.
    let shift_a = target_scale + b.scale;
    let mut num_lsf = vec![0u8; shift_a];
    num_lsf.extend_from_slice(&a.digits);
    let mut den_lsf = vec![0u8; a.scale];
    den_lsf.extend_from_slice(&b.digits);
    let mut num_msf = num_lsf;
    num_msf.reverse();
    let (quot_lsf, rem_lsf) = div_mag_digits(&num_msf, &den_lsf);
    let mut q = BigDec {
        neg: a.neg != b.neg,
        digits: quot_lsf,
        scale: target_scale,
    };
    q.trim_top();
    let mut rem = BigDec {
        neg: a.neg,
        digits: rem_lsf,
        scale: shift_a,
    };
    rem.trim_top();
    Some((q, rem))
}

fn dec_divmod_bc(a: &BigDec, b: &BigDec, scale: usize) -> Option<(BigDec, BigDec)> {
    let (q, rem_raw) = dec_div_rem(a, b, scale)?;
    // Reconstruct remainder with GNU bc semantics: a - q * b
    let qb = dec_mul(&q, b, scale + b.scale);
    let mut rem = dec_sub(a, &qb);
    rem.trim_top();
    let _ = rem_raw;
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
    let work_scale = if exp > 0 {
        final_scale
    } else {
        cur_scale + 4
    };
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

fn dec_sqrt(a: &BigDec, cur_scale: usize) -> Option<BigDec> {
    if a.neg {
        return None;
    }
    let target_scale = cur_scale.max(a.scale);
    if a.is_zero() {
        return Some(BigDec::zero_with_scale(target_scale));
    }
    let work_scale = target_scale + 4;
    let two = BigDec::from_i64(2);
    // Initial guess: roughly 10^(top_pow / 2)
    let int_digits = a.digits.len().saturating_sub(a.scale);
    let mut x = if int_digits > 0 {
        let mut g = BigDec::from_i64(1);
        g.digits = vec![0u8; int_digits / 2];
        g.digits.push(3);
        g
    } else {
        BigDec::from_i64(1)
    };
    for _ in 0..80 {
        let (q, _) = dec_div_rem(a, &x, work_scale)?;
        let sum = dec_add(&x, &q);
        let (nxt, _) = dec_div_rem(&sum, &two, work_scale)?;
        if nxt == x {
            break;
        }
        x = nxt;
    }
    Some(x.rescale(target_scale))
}

fn parse_radix_literal(tok: &[u8], ibase: u32) -> BigDec {
    let mut frac = 0usize;
    let mut seen_dot = false;
    let mut acc = BigDec::zero();
    let base_dec = BigDec::from_i64(ibase as i64);
    let total_digits = tok.iter().filter(|&&b| b != b'.').count();
    let mut digits_total = 0usize;
    for &b in tok {
        if b == b'.' {
            seen_dot = true;
            continue;
        }
        digits_total += 1;
        let d = match b {
            b'0'..=b'9' => (b - b'0') as i64,
            b'A'..=b'F' => (b - b'A' + 10) as i64,
            b'a'..=b'f' => (b - b'a' + 10) as i64,
            _ => 0,
        };
        let d = if d >= ibase as i64 && total_digits > 1 {
            (ibase as i64) - 1
        } else {
            d
        };
        acc = dec_mul(&acc, &base_dec, 0);
        acc = dec_add(&acc, &BigDec::from_i64(d));
        if seen_dot {
            frac += 1;
        }
    }
    if frac == 0 {
        acc
    } else {
        let mut denom = BigDec::from_i64(1);
        for _ in 0..frac {
            denom = dec_mul(&denom, &base_dec, 0);
        }
        let target = frac.max(digits_total);
        let (q, _) = dec_div_rem(&acc, &denom, target).unwrap();
        q
    }
}

fn div_small_lsf(digits: &[u8], divisor: u32) -> (Vec<u8>, u32) {
    let mut rem = 0u64;
    let mut quot = vec![0u8; digits.len()];
    for i in (0..digits.len()).rev() {
        let cur = rem * 10 + digits[i] as u64;
        quot[i] = (cur / divisor as u64) as u8;
        rem = cur % divisor as u64;
    }
    while *quot.last().unwrap_or(&1) == 0 && !quot.is_empty() {
        quot.pop();
    }
    (quot, rem as u32)
}

fn format_bc_dc(val: &BigDec, obase: u32, max_cols: usize) -> Vec<u8> {
    if val.is_zero() && val.scale == 0 {
        return b"0".to_vec();
    }
    let mut raw = Vec::new();
    if val.neg {
        raw.push(b'-');
    }
    if obase == 10 {
        let int_len = val.digits.len().saturating_sub(val.scale);
        if int_len > 0 {
            for &d in val.digits[val.scale..].iter().rev() {
                raw.push(b'0' + d);
            }
        } else if val.scale == 0 {
            raw.push(b'0');
        }
        if val.scale > 0 {
            raw.push(b'.');
            for idx in (0..val.scale).rev() {
                raw.push(b'0' + val.digits.get(idx).copied().unwrap_or(0));
            }
        }
    } else {
        let int_slice = if val.scale < val.digits.len() {
            &val.digits[val.scale..]
        } else {
            &[][..]
        };
        let mut cur = int_slice.to_vec();
        while *cur.last().unwrap_or(&1) == 0 && !cur.is_empty() {
            cur.pop();
        }
        let mut int_digits = Vec::new();
        if cur.is_empty() {
            int_digits.push(0u32);
        } else {
            while !cur.is_empty() {
                let (nq, r) = div_small_lsf(&cur, obase);
                int_digits.push(r);
                cur = nq;
            }
            int_digits.reverse();
        }
        if obase <= 16 {
            for d in int_digits {
                let c = if d < 10 { b'0' + d as u8 } else { b'A' + (d - 10) as u8 };
                raw.push(c);
            }
        } else {
            let width = format!("{}", obase - 1).len();
            for (idx, d) in int_digits.iter().enumerate() {
                if idx > 0 {
                    raw.push(b' ');
                }
                raw.extend_from_slice(format!("{:0width$}", d, width = width).as_bytes());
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
fn math_atan_core(x: &BigDec, work_scale: usize) -> BigDec {
    // Argument reduction using atan(x) = 2 * atan(x / (1 + sqrt(1 + x^2)))
    let one = BigDec::from_i64(1);
    let two = BigDec::from_i64(2);
    let mut t = x.abs();
    let mut doublings = 0usize;
    let thresh = BigDec {
        neg: false,
        digits: vec![1],
        scale: 2,
    }; // 0.01
    while dec_cmp(&t, &thresh) == core::cmp::Ordering::Greater && doublings < 16 {
        let t2 = dec_mul(&t, &t, work_scale);
        let one_plus = dec_add(&one, &t2);
        let root = dec_sqrt(&one_plus, work_scale).unwrap();
        let denom = dec_add(&one, &root);
        let (nt, _) = dec_div_rem(&t, &denom, work_scale).unwrap();
        t = nt;
        doublings += 1;
    }
    // Taylor series sum_{k>=0} (-1)^k t^(2k+1) / (2k+1)
    let t2 = dec_mul(&t, &t, work_scale);
    let mut term = t.clone();
    let mut sum = t;
    let mut k = 1i64;
    loop {
        term = dec_mul(&term, &t2, work_scale);
        let denom = BigDec::from_i64(2 * k + 1);
        let (add, _) = dec_div_rem(&term, &denom, work_scale).unwrap();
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
    for _ in 0..doublings {
        sum = dec_mul(&sum, &two, work_scale);
    }
    if x.neg { sum.neg() } else { sum }
}

fn math_pi(work_scale: usize) -> BigDec {
    let four = BigDec::from_i64(4);
    let a1 = math_atan_core(&BigDec::from_i64(1), work_scale);
    dec_mul(&four, &a1, work_scale)
}

fn math_sin_cos(x: &BigDec, cur_scale: usize, is_cos: bool) -> BigDec {
    let work_scale = cur_scale + 18;
    let pi = math_pi(work_scale + 4);
    let two = BigDec::from_i64(2);
    let two_pi = dec_mul(&two, &pi, work_scale + 4);
    // Reduce x mod 2*pi
    let (k, _) = dec_div_rem(x, &two_pi, 0).unwrap();
    let k_twopi = dec_mul(&k, &two_pi, work_scale + 4);
    let mut r = dec_sub(x, &k_twopi);
    if is_cos {
        let (half_pi, _) = dec_div_rem(&pi, &two, work_scale + 4).unwrap();
        r = dec_add(&r, &half_pi);
    }
    let r2 = dec_mul(&r, &r, work_scale);
    let mut term = r.clone();
    let mut sum = r;
    let mut n = 1i64;
    loop {
        let d = BigDec::from_i64((2 * n) * (2 * n + 1));
        term = dec_mul(&term, &r2, work_scale);
        let (nt, _) = dec_div_rem(&term, &d, work_scale).unwrap();
        term = nt;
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
    let work_scale = cur_scale + 18;
    let mut t = x.clone();
    let two = BigDec::from_i64(2);
    let mut halves = 0usize;
    let thresh = BigDec {
        neg: false,
        digits: vec![1],
        scale: 1,
    }; // 0.1
    while dec_cmp(&t.abs(), &thresh) == core::cmp::Ordering::Greater && halves < 32 {
        let (nt, _) = dec_div_rem(&t, &two, work_scale).unwrap();
        t = nt;
        halves += 1;
    }
    let mut sum = BigDec::from_i64(1).rescale(work_scale);
    let mut term = BigDec::from_i64(1).rescale(work_scale);
    let mut k = 1i64;
    loop {
        term = dec_mul(&term, &t, work_scale);
        let (nt, _) = dec_div_rem(&term, &BigDec::from_i64(k), work_scale).unwrap();
        term = nt;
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

fn math_ln(x: &BigDec, cur_scale: usize) -> BigDec {
    if x.neg || x.is_zero() {
        return BigDec::zero_with_scale(cur_scale);
    }
    let work_scale = cur_scale + 18;
    let one = BigDec::from_i64(1);
    if dec_cmp(x, &one) == core::cmp::Ordering::Equal {
        return BigDec::zero();
    }
    let two = BigDec::from_i64(2);
    let sqrt2 = dec_sqrt(&two, work_scale).unwrap();
    let (inv_sqrt2, _) = dec_div_rem(&one, &sqrt2, work_scale).unwrap();
    let mut t = x.clone();
    let mut k2: i64 = 0;
    while dec_cmp(&t, &sqrt2) == core::cmp::Ordering::Greater {
        let (nt, _) = dec_div_rem(&t, &two, work_scale).unwrap();
        t = nt;
        k2 += 1;
    }
    while dec_cmp(&t, &inv_sqrt2) == core::cmp::Ordering::Less {
        t = dec_mul(&t, &two, work_scale);
        k2 -= 1;
    }
    // ln(t) = 2 * sum y^(2m+1) / (2m+1) where y = (t - 1) / (t + 1)
    let num = dec_sub(&t, &one);
    let den = dec_add(&t, &one);
    let (y, _) = dec_div_rem(&num, &den, work_scale).unwrap();
    let y2 = dec_mul(&y, &y, work_scale);
    let mut term = y.clone();
    let mut sum = y;
    let mut m = 1i64;
    loop {
        term = dec_mul(&term, &y2, work_scale);
        let (add, _) = dec_div_rem(&term, &BigDec::from_i64(2 * m + 1), work_scale).unwrap();
        if add.is_zero() {
            break;
        }
        sum = dec_add(&sum, &add);
        m += 1;
    }
    let mut res = dec_mul(&two, &sum, work_scale);
    if k2 != 0 {
        // compute ln(2) directly via the same series
        let three = BigDec::from_i64(3);
        let (y_two, _) = dec_div_rem(&one, &three, work_scale).unwrap();
        let y2_two = dec_mul(&y_two, &y_two, work_scale);
        let mut t2 = y_two.clone();
        let mut s2 = y_two;
        let mut m2 = 1i64;
        loop {
            t2 = dec_mul(&t2, &y2_two, work_scale);
            let (add, _) = dec_div_rem(&t2, &BigDec::from_i64(2 * m2 + 1), work_scale).unwrap();
            if add.is_zero() {
                break;
            }
            s2 = dec_add(&s2, &add);
            m2 += 1;
        }
        let ln2 = dec_mul(&two, &s2, work_scale);
        let add_k = dec_mul(&BigDec::from_i64(k2), &ln2, work_scale);
        res = dec_add(&res, &add_k);
    }
    res.rescale(cur_scale)
}

fn math_bessel(n: i64, x: &BigDec, cur_scale: usize) -> BigDec {
    let work_scale = cur_scale + 18;
    let abs_n = n.unsigned_abs();
    let two = BigDec::from_i64(2);
    let (half_x, _) = dec_div_rem(x, &two, work_scale).unwrap();
    let hx2 = dec_mul(&half_x, &half_x, work_scale);
    let mut term = BigDec::from_i64(1).rescale(work_scale);
    for j in 1..=abs_n {
        term = dec_mul(&term, &half_x, work_scale);
        let (nt, _) = dec_div_rem(&term, &BigDec::from_i64(j as i64), work_scale).unwrap();
        term = nt;
    }
    let mut sum = term.clone();
    let mut k = 1u64;
    loop {
        let denom = (k as i64) * ((abs_n + k) as i64);
        term = dec_mul(&term, &hx2, work_scale);
        let (nt, _) = dec_div_rem(&term, &BigDec::from_i64(denom), work_scale).unwrap();
        term = nt;
        if term.is_zero() {
            break;
        }
        if k % 2 == 1 {
            sum = dec_sub(&sum, &term);
        } else {
            sum = dec_add(&sum, &term);
        }
        k += 1;
    }
    if n < 0 && (abs_n % 2 == 1) {
        sum = sum.neg();
    }
    sum.rescale(cur_scale)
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
            i += 2;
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
            out.push((BcTok::Num(src[s..i].to_vec()), line));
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
            Some(b"==") => {
                i += 2;
                BcTok::Eq
            }
            Some(b"!=") => {
                i += 2;
                BcTok::Ne
            }
            Some(b"<=") => {
                i += 2;
                BcTok::Le
            }
            Some(b">=") => {
                i += 2;
                BcTok::Ge
            }
            Some(b"&&") => {
                i += 2;
                BcTok::AndAnd
            }
            Some(b"||") => {
                i += 2;
                BcTok::OrOr
            }
            Some(b"++") => {
                i += 2;
                BcTok::PlusPlus
            }
            Some(b"--") => {
                i += 2;
                BcTok::MinusMinus
            }
            Some(b"+=") => {
                i += 2;
                BcTok::PlusAssign
            }
            Some(b"-=") => {
                i += 2;
                BcTok::MinusAssign
            }
            Some(b"*=") => {
                i += 2;
                BcTok::MulAssign
            }
            Some(b"/=") => {
                i += 2;
                BcTok::DivAssign
            }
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
enum BcExpr {
    Num(Vec<u8>),
    Var(Vec<u8>),
    Arr(Vec<u8>, alloc::boxed::Box<BcExpr>),
    Assign(Vec<u8>, Option<alloc::boxed::Box<BcExpr>>, alloc::boxed::Box<BcExpr>),
    OpAssign(Vec<u8>, Option<alloc::boxed::Box<BcExpr>>, u8, alloc::boxed::Box<BcExpr>),
    IncDec {
        name: Vec<u8>,
        idx: Option<alloc::boxed::Box<BcExpr>>,
        inc: bool,
        post: bool,
    },
    UnaryMinus(alloc::boxed::Box<BcExpr>),
    Not(alloc::boxed::Box<BcExpr>),
    Bin(u8, alloc::boxed::Box<BcExpr>, alloc::boxed::Box<BcExpr>),
    Call(Vec<u8>, Vec<BcExpr>),
}

#[derive(Clone)]
enum BcStmt {
    Expr(BcExpr),
    Print(Vec<BcPrintArg>),
    Str(Vec<u8>),
    Block(Vec<BcStmt>),
    If(BcExpr, alloc::boxed::Box<BcStmt>, Option<alloc::boxed::Box<BcStmt>>),
    While(BcExpr, alloc::boxed::Box<BcStmt>),
    For(Option<BcExpr>, Option<BcExpr>, Option<BcExpr>, alloc::boxed::Box<BcStmt>),
    Return(Option<BcExpr>),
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

struct BcFunc {
    params: Vec<Vec<u8>>,
    autos: Vec<Vec<u8>>,
    body: BcStmt,
}

enum Flow {
    None,
    Break,
    Continue,
    Return(BigDec),
    Halt,
}

struct BcVm<'a> {
    sys: &'a mut dyn Sys,
    vars: BTreeMap<Vec<u8>, BigDec>,
    arrays: BTreeMap<(Vec<u8>, i64), BigDec>,
    funcs: BTreeMap<Vec<u8>, BcFunc>,
    scale: usize,
    ibase: u32,
    obase: u32,
    last: BigDec,
    mathlib: bool,
    out: Vec<u8>,
}

impl<'a> BcVm<'a> {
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
            BcExpr::Num(tok) => Ok(parse_radix_literal(tok, self.ibase)),
            BcExpr::Var(name) => Ok(self.get_var(name)),
            BcExpr::Arr(name, idx_e) => {
                let idx = self.eval_expr(idx_e)?.to_i64_trunc();
                Ok(self
                    .arrays
                    .get(&(name.clone(), idx))
                    .cloned()
                    .unwrap_or_else(BigDec::zero))
            }
            BcExpr::Assign(name, idx_opt, rhs) => {
                let val = self.eval_expr(rhs)?;
                if let Some(ie) = idx_opt {
                    let idx = self.eval_expr(ie)?.to_i64_trunc();
                    self.arrays.insert((name.clone(), idx), val.clone());
                } else {
                    self.set_var(name, val.clone());
                }
                Ok(val)
            }
            BcExpr::OpAssign(name, idx_opt, op, rhs) => {
                let cur = if let Some(ie) = idx_opt {
                    let idx = self.eval_expr(ie)?.to_i64_trunc();
                    (Some(idx), self.arrays.get(&(name.clone(), idx)).cloned().unwrap_or_else(BigDec::zero))
                } else {
                    (None, self.get_var(name))
                };
                let r = self.eval_expr(rhs)?;
                let nv = self.eval_bin(*op, cur.1, r)?;
                if let Some(idx) = cur.0 {
                    self.arrays.insert((name.clone(), idx), nv.clone());
                } else {
                    self.set_var(name, nv.clone());
                }
                Ok(nv)
            }
            BcExpr::IncDec { name, idx, inc, post } => {
                let (iopt, cur) = if let Some(ie) = idx {
                    let k = self.eval_expr(ie)?.to_i64_trunc();
                    (Some(k), self.arrays.get(&(name.clone(), k)).cloned().unwrap_or_else(BigDec::zero))
                } else {
                    (None, self.get_var(name))
                };
                let one = BigDec::from_i64(1);
                let nv = if *inc { dec_add(&cur, &one) } else { dec_sub(&cur, &one) };
                if let Some(k) = iopt {
                    self.arrays.insert((name.clone(), k), nv.clone());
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
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    vals.push(self.eval_expr(a)?);
                }
                if name == b"sqrt" && vals.len() == 1 {
                    return dec_sqrt(&vals[0], self.scale).ok_or(b"Square root of a negative number".as_slice());
                }
                if name == b"length" && vals.len() == 1 {
                    let v = &vals[0];
                    let cnt = if v.is_zero() {
                        v.scale.max(1)
                    } else {
                        v.digits.len().max(v.scale)
                    };
                    return Ok(BigDec::from_i64(cnt as i64));
                }
                if name == b"scale" && vals.len() == 1 {
                    return Ok(BigDec::from_i64(vals[0].scale as i64));
                }
                if self.mathlib && !self.funcs.contains_key(name) {
                    match name.as_slice() {
                        b"s" if vals.len() == 1 => return Ok(math_sin_cos(&vals[0], self.scale, false)),
                        b"c" if vals.len() == 1 => return Ok(math_sin_cos(&vals[0], self.scale, true)),
                        b"a" if vals.len() == 1 => return Ok(math_atan_core(&vals[0], self.scale + 18).rescale(self.scale)),
                        b"e" if vals.len() == 1 => return Ok(math_exp(&vals[0], self.scale)),
                        b"l" if vals.len() == 1 => return Ok(math_ln(&vals[0], self.scale)),
                        b"j" if vals.len() == 2 => return Ok(math_bessel(vals[0].to_i64_trunc(), &vals[1], self.scale)),
                        _ => {}
                    }
                }
                let (params, autos, body) = match self.funcs.get(name) {
                    Some(f) => (f.params.clone(), f.autos.clone(), f.body.clone()),
                    None => return Err(b"Function not defined"),
                };
                let mut saved = Vec::new();
                for p in &params {
                    saved.push((p.clone(), self.vars.get(p).cloned()));
                }
                for a in &autos {
                    saved.push((a.clone(), self.vars.get(a).cloned()));
                    self.vars.insert(a.clone(), BigDec::zero());
                }
                for (p, v) in params.iter().zip(vals.into_iter()) {
                    self.vars.insert(p.clone(), v);
                }
                let res = match self.exec_stmt(&body)? {
                    Flow::Return(v) => v,
                    _ => BigDec::zero(),
                };
                for (k, old) in saved {
                    if let Some(ov) = old {
                        self.vars.insert(k, ov);
                    } else {
                        self.vars.remove(&k);
                    }
                }
                Ok(res)
            }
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
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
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

    fn parse_top(
        &mut self,
        funcs: &mut BTreeMap<Vec<u8>, BcFunc>,
    ) -> Result<Vec<BcStmt>, usize> {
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
                    funcs.insert(name, func);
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
            match self.peek().cloned() {
                Some(BcTok::Ident(p)) => {
                    self.pos += 1;
                    params.push(p);
                }
                _ => return Err(self.cur_line()),
            }
            if self.peek() == Some(&BcTok::Comma) {
                self.pos += 1;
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
                match self.peek().cloned() {
                    Some(BcTok::Ident(a)) => {
                        self.pos += 1;
                        autos.push(a);
                    }
                    _ => return Err(self.cur_line()),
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
                    Some(alloc::boxed::Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                Ok(BcStmt::If(cond, alloc::boxed::Box::new(tbranch), fbranch))
            }
            BcTok::KwWhile => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                let body = self.parse_stmt()?;
                Ok(BcStmt::While(cond, alloc::boxed::Box::new(body)))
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
                Ok(BcStmt::For(init, cond, step, alloc::boxed::Box::new(body)))
            }
            BcTok::KwReturn => {
                self.pos += 1;
                if matches!(self.peek(), None | Some(BcTok::Newline | BcTok::Semi | BcTok::RBrace)) {
                    Ok(BcStmt::Return(None))
                } else if self.peek() == Some(&BcTok::LParen) {
                    self.pos += 1;
                    if self.peek() == Some(&BcTok::RParen) {
                        self.pos += 1;
                        Ok(BcStmt::Return(None))
                    } else {
                        let e = self.parse_expr()?;
                        self.expect(BcTok::RParen)?;
                        Ok(BcStmt::Return(Some(e)))
                    }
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
            l = BcExpr::Bin(b'|', alloc::boxed::Box::new(l), alloc::boxed::Box::new(r));
        }
        Ok(l)
    }
    fn parse_and(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_not()?;
        while self.peek() == Some(&BcTok::AndAnd) {
            self.pos += 1;
            let r = self.parse_not()?;
            l = BcExpr::Bin(b'&', alloc::boxed::Box::new(l), alloc::boxed::Box::new(r));
        }
        Ok(l)
    }
    fn parse_not(&mut self) -> Result<BcExpr, usize> {
        if self.peek() == Some(&BcTok::Bang) {
            self.pos += 1;
            return Ok(BcExpr::Not(alloc::boxed::Box::new(self.parse_not()?)));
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
            l = BcExpr::Bin(op, alloc::boxed::Box::new(l), alloc::boxed::Box::new(r));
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
            _ => None,
        };
        if let Some(opch) = op {
            self.pos += 1;
            let r = self.parse_assign()?;
            return match l {
                BcExpr::Var(n) => {
                    if opch == 0 {
                        Ok(BcExpr::Assign(n, None, alloc::boxed::Box::new(r)))
                    } else {
                        Ok(BcExpr::OpAssign(n, None, opch, alloc::boxed::Box::new(r)))
                    }
                }
                BcExpr::Arr(n, idx) => {
                    if opch == 0 {
                        Ok(BcExpr::Assign(n, Some(idx), alloc::boxed::Box::new(r)))
                    } else {
                        Ok(BcExpr::OpAssign(n, Some(idx), opch, alloc::boxed::Box::new(r)))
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
                    l = BcExpr::Bin(b'+', alloc::boxed::Box::new(l), alloc::boxed::Box::new(self.parse_mul()?));
                }
                Some(BcTok::Minus) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'-', alloc::boxed::Box::new(l), alloc::boxed::Box::new(self.parse_mul()?));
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
                    l = BcExpr::Bin(b'*', alloc::boxed::Box::new(l), alloc::boxed::Box::new(self.parse_pow()?));
                }
                Some(BcTok::Slash) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'/', alloc::boxed::Box::new(l), alloc::boxed::Box::new(self.parse_pow()?));
                }
                Some(BcTok::Percent) => {
                    self.pos += 1;
                    l = BcExpr::Bin(b'%', alloc::boxed::Box::new(l), alloc::boxed::Box::new(self.parse_pow()?));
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
            Ok(BcExpr::Bin(b'^', alloc::boxed::Box::new(base), alloc::boxed::Box::new(exp)))
        } else {
            Ok(base)
        }
    }
    fn parse_unary(&mut self) -> Result<BcExpr, usize> {
        match self.peek() {
            Some(BcTok::Minus) => {
                self.pos += 1;
                Ok(BcExpr::UnaryMinus(alloc::boxed::Box::new(self.parse_unary()?)))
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
                e
            }
            BcTok::Ident(name) => {
                self.pos += 1;
                if self.peek() == Some(&BcTok::LParen) {
                    self.pos += 1;
                    let mut args = Vec::new();
                    while !matches!(self.peek(), Some(BcTok::RParen)) {
                        args.push(self.parse_expr()?);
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
                    BcExpr::Arr(name, alloc::boxed::Box::new(idx))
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
    let mut funcs = BTreeMap::new();
    let stmts = {
        let mut parser = BcParser {
            toks: &toks,
            pos: 0,
            warn_ext,
            std_err,
            sys,
            saw_std_error: false,
        };
        let res = parser.parse_top(&mut funcs);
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
        arrays: BTreeMap::new(),
        funcs,
        scale: if mathlib { 20 } else { 0 },
        ibase: 10,
        obase: 10,
        last: BigDec::zero(),
        mathlib,
        out: Vec::new(),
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
                                if n.is_zero() { n.scale.max(1) } else { n.digits.len().max(n.scale) }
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
                b'?' => {
                    // Scripted stdin already exhausted by read_stdin_all in single pass; treat '?' on EOF as no-op.
                }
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
