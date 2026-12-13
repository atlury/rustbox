// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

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

    pub fn byte_len(&self) -> usize {
        self.limbs.len().saturating_mul(8)
    }

    pub fn cmp_num(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            match a.cmp(&b) {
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

    pub fn mul_add_u64(&mut self, mul: u64, add: u64) {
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

    pub fn pow10(mut exp: usize) -> Self {
        if exp == 0 {
            return Self::one();
        }
        let mut base = Self::from_u128(10);
        let mut res = Self::one();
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

    pub fn shr1(&self) -> Self {
        let mut out = vec![0u64; self.limbs.len()];
        let mut carry = 0u64;
        for i in (0..self.limbs.len()).rev() {
            let l = self.limbs[i];
            out[i] = (l >> 1) | (carry << 63);
            carry = l & 1;
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    pub fn isqrt(&self) -> Self {
        let bits = self.bit_len();
        if bits == 0 {
            return Self::zero();
        }
        if bits <= 2 {
            return Self::one();
        }
        let mut x = Self::zero();
        x.set_bit((bits + 1) / 2);
        loop {
            let (q, _) = self.div_rem(&x);
            let y = x.add(&q).shr1();
            if y.cmp_num(&x) != Ordering::Less {
                return x;
            }
            x = y;
        }
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    fn bit(&self, idx: usize) -> bool {
        let w = idx / 64;
        w < self.limbs.len() && ((self.limbs[w] >> (idx % 64)) & 1) != 0
    }

    fn set_bit(&mut self, idx: usize) {
        let w = idx / 64;
        if w >= self.limbs.len() {
            self.limbs.resize(w + 1, 0);
        }
        self.limbs[w] |= 1u64 << (idx % 64);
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
        let mut i = self.bit_len();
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
            for j in (0..9).rev() {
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

fn product_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    if let (Some(a), Some(b), Some(m)) = (a.to_u128(), b.to_u128(), n.to_u128())
        && let Some(p) = a.checked_mul(b)
    {
        return BigUint::from_u128(p % m);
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
fn gcd(mut a: BigUint, mut b: BigUint) -> BigUint {
    while !b.is_zero() {
        let r = a.div_rem(&b).1;
        a = b;
        b = r;
    }
    a
}
fn prime(n: &BigUint) -> bool {
    let one = BigUint::one();
    let minus = n.sub(&one);
    let mut odd = minus.clone();
    let mut twos = 0;
    while !odd.bit(0) {
        odd = odd.shr1();
        twos += 1;
    }
    // This witness set is deterministic below 2^64. For larger inputs a
    // passing witness only advances to the Lucas certificate below.
    for a in [2u32, 325, 9375, 28178, 450775, 9780504, 1795265022] {
        let a = BigUint::from_u128(a.into()).div_rem(n).1;
        if a.is_zero() {
            continue;
        }
        let mut x = pow_mod(&a, &odd, n);
        if x == one || x == minus {
            continue;
        }
        for _ in 1..twos {
            x = product_mod(&x, &x, n);
            if x == minus {
                break;
            }
        }
        if x != minus {
            return false;
        }
    }
    if n.bit_len() <= 64 {
        return true;
    }
    // Pocklington's criterion with the complete factorization of n-1.
    let mut divisors = factorize(&minus);
    divisors.dedup();
    for q in divisors {
        let exp = minus.div_rem(&q).0;
        let mut a = BigUint::from_u128(2);
        loop {
            if pow_mod(&a, &minus, n) != one {
                return false;
            }
            let x = pow_mod(&a, &exp, n);
            if !x.is_zero() && gcd(x.sub(&one), n.clone()) == one {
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
fn divisor(n: &BigUint) -> BigUint {
    let one = BigUint::one();
    let mut constant = one.clone();
    loop {
        let step = |x: &BigUint| {
            let r = product_mod(x, x, n).add(&constant);
            if r.cmp_num(n).is_lt() { r } else { r.sub(n) }
        };
        let mut slow = BigUint::from_u128(2);
        let mut fast = slow.clone();
        loop {
            slow = step(&slow);
            fast = step(&step(&fast));
            let delta = if slow.cmp_num(&fast).is_lt() {
                fast.sub(&slow)
            } else {
                slow.sub(&fast)
            };
            let d = gcd(delta, n.clone());
            if d == one {
                continue;
            }
            if &d != n {
                return d;
            }
            break;
        }
        constant = constant.add(&one);
        if &constant == n {
            constant = one.clone();
        }
    }
}
/// Factor zero and one as empty products in the GNU command's notation.
pub fn factorize(n: &BigUint) -> Vec<BigUint> {
    let mut out = Vec::new();
    if n.is_zero() {
        return out;
    }
    let mut n = n.clone();
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47] {
        loop {
            let (q, r) = n.div_rem_u64(p);
            if r != 0 {
                break;
            }
            out.push(BigUint::from_u128(p.into()));
            n = q;
        }
    }
    let mut work = vec![n];
    while let Some(n) = work.pop() {
        if n == BigUint::one() {
            continue;
        }
        if prime(&n) {
            out.push(n);
            continue;
        }
        let d = divisor(&n);
        work.push(n.div_rem(&d).0);
        work.push(d);
    }
    out.sort_unstable_by(BigUint::cmp_num);
    out
}
