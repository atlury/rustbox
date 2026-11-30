// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

const SMALL_PRIMES: &[u64] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
    97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
    193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293,
    307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
    421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
    547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653,
    659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787,
    797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919,
    929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BigUint {
    // Little-endian 64-bit limbs, no trailing zeros. Note manual Ord implements numeric order.
    limbs: Vec<u64>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Self { limbs: vec![1] }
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

    fn is_even(&self) -> bool {
        self.limbs.first().is_none_or(|&l| (l & 1) == 0)
    }

    pub fn cmp_num(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        let mut i = self.limbs.len();
        while i > 0 {
            i -= 1;
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    pub fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u128;
        for i in 0..n {
            let a = u128::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u128::from(*other.limbs.get(i).unwrap_or(&0));
            let s = a + b + carry;
            out.push(s as u64);
            carry = s >> 64;
        }
        if carry != 0 {
            out.push(carry as u64);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    pub fn sub(&self, other: &Self) -> Self {
        debug_assert!(self.cmp_num(other) != Ordering::Less);
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0u128;
        for i in 0..self.limbs.len() {
            let a = u128::from(self.limbs[i]);
            let b = u128::from(*other.limbs.get(i).unwrap_or(&0)) + borrow;
            if a >= b {
                out.push((a - b) as u64);
                borrow = 0;
            } else {
                out.push(((1u128 << 64) + a - b) as u64);
                borrow = 1;
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = u128::from(a) * u128::from(b) + u128::from(out[i + j]) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + other.limbs.len()] = carry as u64;
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn mul_add_u64(&mut self, mul: u64, add: u64) {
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

    fn div_rem_u64(&self, d: u64) -> (Self, u64) {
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

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    fn bit(&self, idx: usize) -> bool {
        let w = idx / 64;
        let b = idx % 64;
        w < self.limbs.len() && ((self.limbs[w] >> b) & 1) != 0
    }

    fn set_bit(&mut self, idx: usize) {
        let w = idx / 64;
        let b = idx % 64;
        if w >= self.limbs.len() {
            self.limbs.resize(w + 1, 0);
        }
        self.limbs[w] |= 1u64 << b;
    }

    fn shl1_add_bit(&mut self, bit: bool) {
        let mut carry = u64::from(bit);
        for limb in &mut self.limbs {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn shr1(&self) -> Self {
        let mut out = vec![0u64; self.limbs.len()];
        let mut carry = 0u64;
        let mut i = self.limbs.len();
        while i > 0 {
            i -= 1;
            let l = self.limbs[i];
            out[i] = (l >> 1) | (carry << 63);
            carry = l & 1;
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    pub fn div_rem(&self, d: &Self) -> (Self, Self) {
        if self.cmp_num(d) == Ordering::Less {
            return (Self::zero(), self.clone());
        }
        if let Some(d64) = d.to_u128().and_then(|v| u64::try_from(v).ok()) {
            let (q, r) = self.div_rem_u64(d64);
            return (q, Self::from_u128(u128::from(r)));
        }
        let mut q = Self::zero();
        let mut r = Self::zero();
        let bits = self.bit_len();
        let mut i = bits;
        while i > 0 {
            i -= 1;
            r.shl1_add_bit(self.bit(i));
            if r.cmp_num(d) != Ordering::Less {
                r = r.sub(d);
                q.set_bit(i);
            }
        }
        q.trim();
        r.trim();
        (q, r)
    }

    pub fn from_decimal(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let mut out = Self::zero();
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            out.mul_add_u64(10, u64::from(b - b'0'));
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
            let (q, rem) = cur.div_rem_u64(1_000_000_000);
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
            let mut buf = [b'0'; 9];
            let mut j = 9;
            while j > 0 {
                j -= 1;
                buf[j] = b'0' + (val % 10) as u8;
                val /= 10;
            }
            out.extend_from_slice(&buf);
        }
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

/// Validate GNU `factor` integer syntax (`factor.c:1882`): leading ASCII spaces `b' '`,
/// optional `'+'`, non-empty digits only.
pub fn parse_factor_decimal(input: &[u8]) -> Option<BigUint> {
    let mut i = 0usize;
    while i < input.len() && input[i] == b' ' {
        i += 1;
    }
    if i < input.len() && input[i] == b'+' {
        i += 1;
    }
    BigUint::from_decimal(&input[i..])
}

/// Exact `(a * b) % m` for full 128-bit `a, b, m` using 64-bit limb product + 256-bit reduction.
fn mul_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let a = a % m;
    let b = b % m;
    if let Some(p) = a.checked_mul(b) {
        return p % m;
    }
    let a0 = a as u64 as u128;
    let a1 = a >> 64;
    let b0 = b as u64 as u128;
    let b1 = b >> 64;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let lo = p00;
    let mid = (lo >> 64) + (p01 as u64 as u128) + (p10 as u64 as u128);
    let hi0 = (p01 >> 64) + (p10 >> 64) + (mid >> 64) + (p11 as u64 as u128);
    let hi1 = (p11 >> 64) + (hi0 >> 64);

    let lo128 = (lo & 0xffff_ffff_ffff_ffff) | ((mid & 0xffff_ffff_ffff_ffff) << 64);
    let hi128 = (hi0 & 0xffff_ffff_ffff_ffff) | (hi1 << 64);

    // Reduce `(hi128 << 128) | lo128` modulo `m`. Since `hi128 < m`, reduce bit by bit on hi128
    // using exact `(rem * 2 + bit) mod m`.
    let mut rem = hi128 % m;
    let mut bit = 128;
    while bit > 0 {
        bit -= 1;
        let carry = (rem >> 127) != 0;
        rem = (rem << 1) | ((lo128 >> bit) & 1);
        if carry || rem >= m {
            rem = rem.wrapping_sub(m);
        }
    }
    rem
}

fn pow_mod_u128(mut base: u128, mut exp: u128, m: u128) -> u128 {
    let mut acc = 1u128 % m;
    base %= m;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = mul_mod_u128(acc, base, m);
        }
        exp >>= 1;
        if exp > 0 {
            base = mul_mod_u128(base, base, m);
        }
    }
    acc
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Deterministic Miller-Rabin primality test up through `u128::MAX` using prime bases 2..=41.
pub fn is_prime_u128(n: u128) -> bool {
    if n < 2 {
        return false;
    }
    for &p in SMALL_PRIMES {
        let p128 = u128::from(p);
        if n == p128 {
            return true;
        }
        if n % p128 == 0 {
            return false;
        }
    }
    if n < 1_000_000 {
        return true;
    }

    let d0 = n - 1;
    let s = d0.trailing_zeros();
    let d = d0 >> s;

    const BASES: &[u128] = &[2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41];
    for &a in BASES {
        if a >= n {
            break;
        }
        let mut x = pow_mod_u128(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = mul_mod_u128(x, x, n);
            if x == n - 1 {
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

/// Brent's Pollard-rho cycle finder returning a non-trivial divisor of odd composite `n`.
fn brent_divisor_u128(n: u128) -> u128 {
    if (n & 1) == 0 {
        return 2;
    }
    let mut c = 1u128;
    loop {
        let mut y = (c + 1) % n;
        let m = 128u128;
        let mut g = 1u128;
        let mut r = 1u128;
        let mut q = 1u128;
        let mut x = 0u128;
        let mut ys = 0u128;

        let f = |v: u128| -> u128 {
            let s = mul_mod_u128(v, v, n);
            let s = s + c;
            if s >= n { s - n } else { s }
        };

        while g == 1 {
            x = y;
            for _ in 0..r {
                y = f(y);
            }
            let mut k = 0u128;
            while k < r && g == 1 {
                ys = y;
                let lim = m.min(r - k);
                for _ in 0..lim {
                    y = f(y);
                    let diff = x.abs_diff(y);
                    q = mul_mod_u128(q, diff, n);
                }
                g = gcd_u128(q, n);
                k += m;
            }
            r <<= 1;
        }

        if g == n {
            loop {
                ys = f(ys);
                g = gcd_u128(x.abs_diff(ys), n);
                if g > 1 {
                    break;
                }
            }
        }

        if g != n {
            return g;
        }
        c += 1;
    }
}

fn factor_u128_rec(n: u128, out: &mut Vec<u128>) {
    if n < 2 {
        return;
    }
    if is_prime_u128(n) {
        out.push(n);
        return;
    }
    let d = brent_divisor_u128(n);
    factor_u128_rec(d, out);
    factor_u128_rec(n / d, out);
}

fn factor_u128(mut n: u128) -> Vec<u128> {
    let mut primes = Vec::new();
    if n < 2 {
        return primes;
    }
    for &p in SMALL_PRIMES {
        let p128 = u128::from(p);
        while n % p128 == 0 {
            primes.push(p128);
            n /= p128;
        }
        if n == 1 {
            break;
        }
    }
    if n > 1 {
        factor_u128_rec(n, &mut primes);
    }
    primes.sort_unstable();
    primes
}

fn mod_mul_big(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    let prod = a.mul(b);
    prod.div_rem(m).1
}

fn pow_mod_big(base: &BigUint, exp: &BigUint, m: &BigUint) -> BigUint {
    let mut result = BigUint::one().div_rem(m).1;
    let mut b = base.div_rem(m).1;
    let bits = exp.bit_len();
    for idx in 0..bits {
        if exp.bit(idx) {
            result = mod_mul_big(&result, &b, m);
        }
        if idx + 1 < bits {
            b = mod_mul_big(&b, &b, m);
        }
    }
    result
}

fn gcd_big(mut a: BigUint, mut b: BigUint) -> BigUint {
    while !b.is_zero() {
        let r = a.div_rem(&b).1;
        a = b;
        b = r;
    }
    a
}

fn is_prime_big(n: &BigUint) -> bool {
    if let Some(v) = n.to_u128() {
        return is_prime_u128(v);
    }
    let one = BigUint::one();
    let n_minus_1 = n.sub(&one);
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while d.is_even() {
        d = d.shr1();
        s += 1;
    }
    for &base_u64 in &[2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let a = BigUint::from_u128(u128::from(base_u64));
        let mut x = pow_mod_big(&a, &d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = mod_mul_big(&x, &x, n);
            if x == n_minus_1 {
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

fn brent_divisor_big(n: &BigUint) -> BigUint {
    let mut c = 1u64;
    let one = BigUint::one();
    loop {
        let c_big = BigUint::from_u128(u128::from(c));
        let mut y = BigUint::from_u128(u128::from(c + 1)).div_rem(n).1;
        let mut g = one.clone();
        let mut r = 1usize;
        let mut q = one.clone();
        let mut x = BigUint::zero();
        let mut ys = BigUint::zero();

        let step = |v: &BigUint| -> BigUint {
            let s = mod_mul_big(v, v, n).add(&c_big);
            if s.cmp_num(n) != Ordering::Less {
                s.sub(n)
            } else {
                s
            }
        };

        while g == one {
            x = y.clone();
            for _ in 0..r {
                y = step(&y);
            }
            let mut k = 0usize;
            while k < r && g == one {
                ys = y.clone();
                let lim = 64.min(r - k);
                for _ in 0..lim {
                    y = step(&y);
                    let diff = if x.cmp_num(&y) != Ordering::Less {
                        x.sub(&y)
                    } else {
                        y.sub(&x)
                    };
                    q = mod_mul_big(&q, &diff, n);
                }
                g = gcd_big(q.clone(), n.clone());
                k += 64;
            }
            r <<= 1;
        }

        if g == *n {
            loop {
                ys = step(&ys);
                let diff = if x.cmp_num(&ys) != Ordering::Less {
                    x.sub(&ys)
                } else {
                    ys.sub(&x)
                };
                g = gcd_big(diff, n.clone());
                if g.cmp_num(&one) == Ordering::Greater {
                    break;
                }
            }
        }

        if g != *n {
            return g;
        }
        c += 1;
    }
}

fn factor_big_rec(n: BigUint, out: &mut Vec<BigUint>) {
    if let Some(v) = n.to_u128() {
        for p in factor_u128(v) {
            out.push(BigUint::from_u128(p));
        }
        return;
    }
    if is_prime_big(&n) {
        out.push(n);
        return;
    }
    let d = brent_divisor_big(&n);
    let q = n.div_rem(&d).0;
    factor_big_rec(d, out);
    factor_big_rec(q, out);
}

/// Factorize any non-negative `BigUint` into sorted prime factors (empty for `0` and `1`).
pub fn factorize(n: &BigUint) -> Vec<BigUint> {
    if let Some(v) = n.to_u128() {
        return factor_u128(v).into_iter().map(BigUint::from_u128).collect();
    }
    let mut cur = n.clone();
    let mut out = Vec::new();
    for &p in SMALL_PRIMES {
        let p_big = BigUint::from_u128(u128::from(p));
        loop {
            let (q, rem) = cur.div_rem_u64(p);
            if rem != 0 {
                break;
            }
            out.push(p_big.clone());
            cur = q;
        }
        if cur.to_u128().is_some() {
            break;
        }
    }
    if !cur.is_zero() && cur != BigUint::one() {
        factor_big_rec(cur, &mut out);
    }
    out.sort_by(|a, b| a.cmp_num(b));
    out
}

pub fn format_factors_line(
    n: &BigUint,
    factors: &[BigUint],
    exponents: bool,
    out: &mut Vec<u8>,
) {
    n.append_decimal(out);
    out.push(b':');
    let mut i = 0usize;
    while i < factors.len() {
        let mut count = 1usize;
        if exponents {
            while i + count < factors.len() && factors[i + count] == factors[i] {
                count += 1;
            }
        }
        out.push(b' ');
        factors[i].append_decimal(out);
        if exponents && count > 1 {
            out.push(b'^');
            append_u128(count as u128, out);
        }
        i += count;
    }
    out.push(b'\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factors_small_u128_and_above_u128_numbers() {
        let cases = [
            (b"0".as_slice(), false, b"0:\n".as_slice()),
            (b"1", false, b"1:\n"),
            (b"120", false, b"120: 2 2 2 3 5\n"),
            (b"120", true, b"120: 2^3 3 5\n"),
            (
                b"340282366920938463463374607431768211455",
                false,
                b"340282366920938463463374607431768211455: 3 5 17 257 641 65537 274177 6700417 67280421310721\n",
            ),
            (
                b"170141183460469231731687303715884105727",
                false,
                b"170141183460469231731687303715884105727: 170141183460469231731687303715884105727\n",
            ),
            (
                b"340282366920938463463374607431768211456",
                true,
                b"340282366920938463463374607431768211456: 2^128\n",
            ),
        ];
        for (inp, exp, expected) in cases {
            let n = parse_factor_decimal(inp).unwrap();
            let f = factorize(&n);
            let mut out = Vec::new();
            format_factors_line(&n, &f, exp, &mut out);
            assert_eq!(out, expected);
        }
        assert!(parse_factor_decimal(b"-1").is_none());
        assert!(parse_factor_decimal(b"12x").is_none());
        assert!(parse_factor_decimal(b"+12").is_some());
    }
}
