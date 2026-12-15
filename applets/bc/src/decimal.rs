// SPDX-License-Identifier: GPL-3.0-or-later
use rustbox_primitive_core::factor::BigUint;
use alloc::{format, vec::Vec};
use core::cmp::Ordering;
/// Arbitrary-precision fixed-point decimal `(-1)^neg * mag * 10^(-scale)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BigDec {
    neg: bool,
    pub(super) mag: BigUint,
    pub(super) scale: usize,
}

impl BigDec {
    pub(super) fn zero() -> Self {
        Self {
            neg: false,
            mag: BigUint::zero(),
            scale: 0,
        }
    }

    pub(super) fn zero_with_scale(scale: usize) -> Self {
        Self {
            neg: false,
            mag: BigUint::zero(),
            scale,
        }
    }

    pub(super) fn from_i64(v: i64) -> Self {
        Self {
            neg: v < 0,
            mag: BigUint::from_u128(u128::from(v.unsigned_abs())),
            scale: 0,
        }
    }

    pub(super) fn is_zero(&self) -> bool {
        self.mag.is_zero()
    }

    pub(super) fn negate(&self) -> Self {
        Self {
            neg: !self.neg && !self.is_zero(),
            mag: self.mag.clone(),
            scale: self.scale,
        }
    }

    pub(super) fn rescale(&self, target: usize) -> Self {
        if target == self.scale {
            return self.clone();
        }
        let mag = if target > self.scale {
            self.mag.mul(&BigUint::pow10(target - self.scale))
        } else {
            self.mag.div_rem(&BigUint::pow10(self.scale - target)).0
        };
        Self {
            neg: self.neg && !mag.is_zero(),
            mag,
            scale: target,
        }
    }

    pub(super) fn to_i64_trunc(&self) -> i64 {
        let int_mag = if self.scale == 0 {
            self.mag.clone()
        } else {
            self.mag.div_rem(&BigUint::pow10(self.scale)).0
        };
        let u = int_mag
            .to_u128()
            .unwrap_or(i64::MAX as u128)
            .min(i64::MAX as u128) as i64;
        if self.neg && u != 0 { -u } else { u }
    }

    pub(super) fn total_digits(&self) -> usize {
        if self.is_zero() {
            return self.scale.max(1);
        }
        let b = self.mag.bit_len() as u128;
        // 1292913986 / 2^32 < log10(2) < 1292913987 / 2^32 (exact to within 1 digit up to 10^9 bits).
        let lo = (((b - 1) * 1_292_913_986) >> 32) as usize;
        let hi = ((b * 1_292_913_987) >> 32) as usize;
        let digits = if lo == hi || self.mag.cmp_num(&BigUint::pow10(hi)).is_lt() {
            lo + 1
        } else {
            hi + 1
        };
        digits.max(self.scale)
    }
}

pub(super) fn dec_cmp(a: &BigDec, b: &BigDec) -> Ordering {
    if a.is_zero() && b.is_zero() {
        return Ordering::Equal;
    }
    if a.neg != b.neg {
        return if a.neg {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let s = a.scale.max(b.scale);
    let am = if s > a.scale {
        a.mag.mul(&BigUint::pow10(s - a.scale))
    } else {
        a.mag.clone()
    };
    let bm = if s > b.scale {
        b.mag.mul(&BigUint::pow10(s - b.scale))
    } else {
        b.mag.clone()
    };
    let ord = am.cmp_num(&bm);
    if a.neg { ord.reverse() } else { ord }
}

pub(super) fn dec_add(a: &BigDec, b: &BigDec) -> BigDec {
    let s = a.scale.max(b.scale);
    let am = if s > a.scale {
        a.mag.mul(&BigUint::pow10(s - a.scale))
    } else {
        a.mag.clone()
    };
    let bm = if s > b.scale {
        b.mag.mul(&BigUint::pow10(s - b.scale))
    } else {
        b.mag.clone()
    };
    if a.neg == b.neg {
        let mag = am.add(&bm);
        BigDec {
            neg: a.neg && !mag.is_zero(),
            mag,
            scale: s,
        }
    } else {
        match am.cmp_num(&bm) {
            Ordering::Greater => BigDec {
                neg: a.neg,
                mag: am.sub(&bm),
                scale: s,
            },
            Ordering::Less => BigDec {
                neg: b.neg,
                mag: bm.sub(&am),
                scale: s,
            },
            Ordering::Equal => BigDec::zero_with_scale(s),
        }
    }
}

pub(super) fn dec_sub(a: &BigDec, b: &BigDec) -> BigDec {
    dec_add(a, &b.negate())
}

pub(super) fn dec_mul(a: &BigDec, b: &BigDec, rscale: usize) -> BigDec {
    if a.is_zero() || b.is_zero() {
        return BigDec::zero_with_scale(rscale);
    }
    let prod = a.mag.mul(&b.mag);
    let total = a.scale + b.scale;
    let mag = if total > rscale {
        prod.div_rem(&BigUint::pow10(total - rscale)).0
    } else if rscale > total {
        prod.mul(&BigUint::pow10(rscale - total))
    } else {
        prod
    };
    BigDec {
        neg: !mag.is_zero() && (a.neg ^ b.neg),
        mag,
        scale: rscale,
    }
}

pub(super) fn dec_div_rem(a: &BigDec, b: &BigDec, cur_scale: usize) -> Option<(BigDec, BigDec)> {
    if b.is_zero() {
        return None;
    }
    let rem_scale = a.scale.max(cur_scale + b.scale);
    if a.is_zero() {
        return Some((
            BigDec::zero_with_scale(cur_scale),
            BigDec::zero_with_scale(rem_scale),
        ));
    }
    let num_pow = cur_scale + b.scale;
    let (num, den) = if num_pow >= a.scale {
        (a.mag.mul(&BigUint::pow10(num_pow - a.scale)), b.mag.clone())
    } else {
        (a.mag.clone(), b.mag.mul(&BigUint::pow10(a.scale - num_pow)))
    };
    let (q_mag, r_mag) = num.div_rem(&den);
    let q = BigDec {
        neg: !q_mag.is_zero() && (a.neg ^ b.neg),
        mag: q_mag,
        scale: cur_scale,
    };
    let r = BigDec {
        neg: !r_mag.is_zero() && a.neg,
        mag: r_mag,
        scale: rem_scale,
    };
    Some((q, r))
}

pub(super) fn dec_div(a: &BigDec, b: &BigDec, cur_scale: usize) -> Option<BigDec> {
    dec_div_rem(a, b, cur_scale).map(|(q, _)| q)
}

pub(super) fn dec_rem(a: &BigDec, b: &BigDec, cur_scale: usize) -> Option<BigDec> {
    dec_div_rem(a, b, cur_scale).map(|(_, r)| r)
}

pub(super) fn dec_pow(
    a: &BigDec,
    exp: i64,
    cur_scale: usize,
    max_num_bytes: usize,
) -> Result<BigDec, &'static [u8]> {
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
    // Strip trailing fractional zeros (`10^k`) before squaring so `2.0000^100`
    // doesn't inflate intermediate magnitude by `10^400`.
    let mut base = a.mag.clone();
    let mut work_scale = a.scale;
    while work_scale > 0 {
        let (q, rem) = base.div_rem_u64(10);
        if rem != 0 {
            break;
        }
        base = q;
        work_scale -= 1;
    }
    if work_scale == 0
        && base.cmp_num(&BigUint::one()) == Ordering::Greater
        && abs_e > (max_num_bytes as u64).saturating_mul(8)
    {
        return Err(b"Exponent too large");
    }
    let exact_scale = work_scale
        .checked_mul(abs_e as usize)
        .filter(|s| *s <= max_num_bytes * 2)
        .ok_or(b"Scale too large".as_slice())?;
    let mut mag = BigUint::one();
    let mut e = abs_e;
    while e > 0 {
        if e & 1 != 0 {
            mag = mag.mul(&base);
            if mag.byte_len() > max_num_bytes {
                return Err(b"Number too large");
            }
        }
        e >>= 1;
        if e != 0 {
            base = base.mul(&base);
            if base.byte_len() > max_num_bytes {
                return Err(b"Number too large");
            }
        }
    }
    let power = BigDec {
        neg: a.neg && abs_e & 1 == 1,
        mag,
        scale: exact_scale,
    };
    if exp < 0 {
        dec_div(&BigDec::from_i64(1), &power, cur_scale).ok_or(b"Divide by zero")
    } else {
        Ok(power.rescale(final_scale))
    }
}

pub(super) fn dec_sqrt(a: &BigDec, cur_scale: usize) -> Option<BigDec> {
    if a.neg {
        return None;
    }
    // Zero and one have canonical integer roots even for scaled inputs.
    if a.is_zero() {
        return Some(BigDec::zero());
    }
    if a.mag == BigUint::pow10(a.scale) {
        return Some(BigDec::from_i64(1));
    }
    let target = cur_scale.max(a.scale);
    let scaled = a.rescale(target * 2);
    let mag = scaled.mag.isqrt();
    Some(BigDec {
        neg: false,
        mag,
        scale: target,
    })
}

pub(super) fn parse_radix_literal(tok: &[u8], ibase: u32) -> BigDec {
    if ibase == 10 && tok.iter().all(|&b| b.is_ascii_digit() || b == b'.') {
        let mut seen_dot = false;
        let mut frac = 0usize;
        let mut mag = BigUint::zero();
        let mut chunk_val = 0u64;
        let mut chunk_mul = 1u64;
        let mut count = 0u32;
        for &b in tok {
            if b == b'.' {
                seen_dot = true;
                continue;
            }
            chunk_val = chunk_val * 10 + u64::from(b - b'0');
            chunk_mul *= 10;
            count += 1;
            if seen_dot {
                frac += 1;
            }
            if count == 19 {
                mag.mul_add_u64(chunk_mul, chunk_val);
                chunk_val = 0;
                chunk_mul = 1;
                count = 0;
            }
        }
        if count > 0 {
            mag.mul_add_u64(chunk_mul, chunk_val);
        }
        return BigDec {
            neg: false,
            mag,
            scale: frac,
        };
    }
    let total_digits = tok.iter().filter(|&&b| b != b'.').count();
    let mut seen_dot = false;
    let mut frac = 0usize;
    let mut mag = BigUint::zero();
    for &b in tok {
        if b == b'.' {
            seen_dot = true;
            continue;
        }
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'F' => u32::from(b - b'A' + 10),
            b'a'..=b'f' => u32::from(b - b'a' + 10),
            _ => 0,
        };
        let d = if d >= ibase && total_digits > 1 {
            ibase - 1
        } else {
            d
        };
        mag.mul_add_u64(u64::from(ibase), u64::from(d));
        if seen_dot {
            frac += 1;
        }
    }
    if ibase == 10 || frac == 0 {
        BigDec {
            neg: false,
            mag,
            scale: frac,
        }
    } else {
        let mut den = BigUint::one();
        for _ in 0..frac {
            den.mul_add_u64(u64::from(ibase), 0);
        }
        let target = frac;
        dec_div(
            &BigDec {
                neg: false,
                mag,
                scale: 0,
            },
            &BigDec {
                neg: false,
                mag: den,
                scale: 0,
            },
            target,
        )
        .unwrap_or_else(BigDec::zero)
    }
}

pub(super) fn format_bc_num(val: &BigDec, obase: u32) -> Vec<u8> {
    if val.is_zero() {
        return b"0".to_vec();
    }
    let mut raw = Vec::new();
    if val.neg && !val.is_zero() {
        raw.push(b'-');
    }
    if obase == 10 {
        let mut digits = Vec::new();
        val.mag.append_decimal(&mut digits);
        if val.scale == 0 {
            raw.extend_from_slice(&digits);
        } else if digits.len() <= val.scale {
            raw.push(b'.');
            raw.resize(raw.len() + (val.scale - digits.len()), b'0');
            raw.extend_from_slice(&digits);
        } else {
            let split = digits.len() - val.scale;
            raw.extend_from_slice(&digits[..split]);
            raw.push(b'.');
            raw.extend_from_slice(&digits[split..]);
        }
        return raw;
    }

    let pow_s = BigUint::pow10(val.scale);
    let (mut int_part, mut frac_part) = if val.scale == 0 {
        (val.mag.clone(), BigUint::zero())
    } else {
        val.mag.div_rem(&pow_s)
    };
    let mut int_digits = Vec::new();
    while !int_part.is_zero() {
        let (nq, r) = int_part.div_rem_u64(u64::from(obase));
        int_digits.push(r as u32);
        int_part = nq;
    }
    int_digits.reverse();
    if int_digits.is_empty() && val.scale == 0 {
        int_digits.push(0);
    }
    let width = format!("{}", obase - 1).len();
    if obase <= 16 {
        for d in int_digits {
            raw.push(if d < 10 {
                b'0' + d as u8
            } else {
                b'A' + (d - 10) as u8
            });
        }
    } else {
        for d in &int_digits {
            raw.push(b' ');
            raw.extend_from_slice(format!("{d:0width$}").as_bytes());
        }
    }
    if val.scale > 0 {
        raw.push(b'.');
        let mut t_num = BigUint::one();
        let b64 = u64::from(obase);
        if obase <= 16 {
            const K: usize = 15; // 16^15 = 2^60 < 2^64
            let b_km1 = b64.pow((K - 1) as u32);
            let b_k = b_km1 * b64;
            let mut digits_buf = [0u8; K];
            loop {
                let mut probe = t_num.clone();
                probe.mul_add_u64(b_km1, 0);
                if probe.cmp_num(&pow_s) != Ordering::Less {
                    break;
                }
                frac_part.mul_add_u64(b_k, 0);
                let (chunk_big, rem) = frac_part.div_rem(&pow_s);
                frac_part = rem;
                let mut chunk = chunk_big.to_u64().unwrap_or(0);
                for idx in (0..K).rev() {
                    let d = (chunk % b64) as u8;
                    chunk /= b64;
                    digits_buf[idx] = if d < 10 { b'0' + d } else { b'A' + (d - 10) };
                }
                raw.extend_from_slice(&digits_buf);
                t_num.mul_add_u64(b_k, 0);
            }
        }
        let mut pre_space = false;
        while t_num.cmp_num(&pow_s) == Ordering::Less {
            frac_part.mul_add_u64(b64, 0);
            let (fd_big, rem) = frac_part.div_rem(&pow_s);
            let fd = fd_big.to_u128().unwrap_or(0) as u32;
            frac_part = rem;
            if obase <= 16 {
                raw.push(if fd < 10 {
                    b'0' + fd as u8
                } else {
                    b'A' + (fd - 10) as u8
                });
            } else {
                if pre_space {
                    raw.push(b' ');
                }
                raw.extend_from_slice(format!("{fd:0width$}").as_bytes());
                pre_space = true;
            }
            t_num.mul_add_u64(b64, 0);
        }
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn division_across_limb_boundaries() {
        let d = BigUint::pow10(35).add(&BigUint::one());
        let q = BigUint::pow10(50);
        let r = d.sub(&BigUint::one());
        assert_eq!(q.mul(&d).add(&r).div_rem(&d), (q, r));
    }

    #[test]
    fn square_root_scale_at_zero_and_one() {
        for scale in [0, 2, 8, 40] {
            for value in [0, 1] {
                let n = BigDec::from_i64(value);
                assert_eq!(dec_sqrt(&n.rescale(scale), 8), Some(n));
            }
        }
        for literal in [b"0.99", b"1.01", b"4.00"] {
            let n = parse_radix_literal(literal, 10);
            assert_eq!(dec_sqrt(&n, 8).unwrap().scale, 8);
        }
    }

    #[test]
    fn chunked_non_decimal_fraction_and_be_bytes() {
        for obase in [2u32, 8, 16] {
            for scale in [1usize, 14, 15, 16, 45] {
                let mut v = parse_radix_literal(b"0.1234567890123456789", 10);
                v = v.rescale(scale);
                let out = format_bc_num(&v, obase);
                assert!(out.starts_with(b"."));
                // Expected digit count m: smallest m >= 1 with obase^m >= 10^scale
                let pow_s = BigUint::pow10(scale);
                let mut t = BigUint::one();
                let mut m = 0usize;
                while t.cmp_num(&pow_s) == Ordering::Less {
                    t.mul_add_u64(u64::from(obase), 0);
                    m += 1;
                }
                assert_eq!(out.len() - 1, m);
            }
        }
        assert_eq!(BigUint::zero().to_be_bytes_trimmed(), alloc::vec![0]);
        let multi = BigUint::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
        assert_eq!(
            multi.to_be_bytes_trimmed(),
            alloc::vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
    }

    #[test]
    fn flat_long_sum_and_hash_comment_backslash() {
        use crate::{
            BcVm,
            parser::{BcInterner, parse},
        };
        let mut src = alloc::vec::Vec::from(b"# trailing backslash in comment\\\n".as_slice());
        for i in 1..=300 {
            if i > 1 {
                src.extend_from_slice(b" + ");
            }
            src.extend_from_slice(alloc::format!("{i}").as_bytes());
        }
        src.extend_from_slice(b"\n0 && (x = 9) && (y = 8)\n1 || (x = 7) || (y = 6)\nx + y\n");
        let mut vm = BcVm {
            input: None,
            interner: BcInterner::new(),
            vars: alloc::vec::Vec::new(),
            arrays: alloc::vec::Vec::new(),
            funcs: alloc::vec::Vec::new(),
            scale: 0,
            ibase: 10,
            obase: 10,
            last: BigDec::zero(),
            out: alloc::vec::Vec::new(),
            out_col: 0,
            call_depth: 0,
            eval_depth: 0,
            steps: 0,
        };
        let stmts = parse(&src, &mut vm.interner).expect("flat >256-token expression must parse");
        vm.sync_slots();
        for st in &stmts {
            assert!(matches!(vm.exec_stmt(st), Ok(crate::Flow::None)));
        }
        assert_eq!(vm.out, b"45150\n0\n1\n0\n");
    }

    #[test]
    fn power_truncates_after_exact_multiplication() {
        let n = parse_radix_literal(b"1.23", 10);
        assert_eq!(
            format_bc_num(&dec_pow(&n, 5, 3, 1024).unwrap(), 10),
            b"2.815"
        );
        let tiny = parse_radix_literal(b".001", 10);
        assert_eq!(
            format_bc_num(&dec_pow(&tiny, -3, 0, 1024).unwrap(), 10),
            b"1000000000"
        );
        assert!(super::super::parser::parse(b"1 2", &mut super::super::parser::BcInterner::new()).is_err());
    }
}
