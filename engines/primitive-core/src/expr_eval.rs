// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::factor::BigUint;

/// Arbitrary-precision signed integer matching `expr`'s GMP integer arithmetic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigInt {
    neg: bool,
    mag: BigUint,
}

impl BigInt {
    pub fn zero() -> Self {
        Self {
            neg: false,
            mag: BigUint::zero(),
        }
    }

    pub fn from_u64(v: u64) -> Self {
        Self {
            neg: false,
            mag: BigUint::from_u128(u128::from(v)),
        }
    }

    /// Parse `expr`'s integer representation (`-`? followed by one or more ASCII digits).
    pub fn from_expr_bytes(bytes: &[u8]) -> Option<Self> {
        let (neg, digits) = if let Some(rest) = bytes.strip_prefix(b"-") {
            (true, rest)
        } else {
            (false, bytes)
        };
        let mag = BigUint::from_decimal(digits)?;
        Some(Self {
            neg: neg && !mag.is_zero(),
            mag,
        })
    }

    pub fn is_zero(&self) -> bool {
        self.mag.is_zero()
    }

    pub fn add(&self, other: &Self) -> Self {
        if self.neg == other.neg {
            let mag = self.mag.add(&other.mag);
            Self {
                neg: self.neg && !mag.is_zero(),
                mag,
            }
        } else {
            match self.mag.cmp_num(&other.mag) {
                Ordering::Greater => Self {
                    neg: self.neg,
                    mag: self.mag.sub(&other.mag),
                },
                Ordering::Less => Self {
                    neg: other.neg,
                    mag: other.mag.sub(&self.mag),
                },
                Ordering::Equal => Self::zero(),
            }
        }
    }

    pub fn sub(&self, other: &Self) -> Self {
        let neg_other = Self {
            neg: !other.neg && !other.mag.is_zero(),
            mag: other.mag.clone(),
        };
        self.add(&neg_other)
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.mag.is_zero() || other.mag.is_zero() {
            return Self::zero();
        }
        Self {
            neg: self.neg ^ other.neg,
            mag: self.mag.mul(&other.mag),
        }
    }

    /// Truncating division `(q, r)` matching GMP `mpz_tdiv_q` / `mpz_tdiv_r`.
    pub fn tdiv_qr(&self, other: &Self) -> Option<(Self, Self)> {
        if other.mag.is_zero() {
            return None;
        }
        let (q_mag, r_mag) = self.mag.div_rem(&other.mag);
        let q = Self {
            neg: !q_mag.is_zero() && (self.neg ^ other.neg),
            mag: q_mag,
        };
        let r = Self {
            neg: !r_mag.is_zero() && self.neg,
            mag: r_mag,
        };
        Some((q, r))
    }

    pub fn append_decimal(&self, out: &mut Vec<u8>) {
        if self.neg && !self.mag.is_zero() {
            out.push(b'-');
        }
        self.mag.append_decimal(out);
    }

    /// Match `expr.c:getsize`: negative -> `usize::MAX`, fits `< usize::MAX` -> `val`, else `usize::MAX - 1`.
    pub fn to_expr_size(&self) -> usize {
        if self.neg {
            return usize::MAX;
        }
        if let Some(v) = self.mag.to_u128() {
            if let Ok(u) = usize::try_from(v) {
                if u < usize::MAX {
                    return u;
                }
            }
        }
        usize::MAX - 1
    }
}

fn parse_int_slice(s: &[u8]) -> (bool, &[u8]) {
    let (neg, rest) = if let Some(r) = s.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, s)
    };
    let mut i = 0;
    while i < rest.len() && rest[i] == b'0' {
        i += 1;
    }
    let trimmed = &rest[i..];
    (neg && !trimmed.is_empty(), trimmed)
}

/// Compare two optional-sign ASCII integer byte strings numerically (`gnulib::strintcmp`).
pub fn strintcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (neg_a, da) = parse_int_slice(a);
    let (neg_b, db) = parse_int_slice(b);
    if neg_a != neg_b {
        return if neg_a {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let mag_ord = da.len().cmp(&db.len()).then_with(|| da.cmp(db));
    if neg_a { mag_ord.reverse() } else { mag_ord }
}

/// Exact `expr.c::null` check for string values, matching `proofs/RustboxCore/ShredExpr.lean::exprIsNullBytes`.
pub fn expr_is_null_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let rest = bytes.strip_prefix(b"-").unwrap_or(bytes);
    !rest.is_empty() && rest.iter().all(|&b| b == b'0')
}

/// Block size round-up for `shred`, matching `proofs/RustboxCore/ShredExpr.lean::shredRoundUp`.
pub fn shred_round_up(size: u64, blksize: u64) -> u64 {
    if blksize == 0 {
        return size;
    }
    let rem = size % blksize;
    if rem == 0 {
        size
    } else {
        size.saturating_add(blksize - rem)
    }
}

/// Three-byte repeating unit of a 12-bit `shred` fill pattern, matching `ShredExpr.lean::shredPeriodicBytes`.
pub fn shred_periodic_bytes(pat: u32) -> (u8, u8, u8) {
    let mut bits = pat & 0xfff;
    bits |= bits << 12;
    (
        ((bits >> 4) & 0xff) as u8,
        ((bits >> 8) & 0xff) as u8,
        (bits & 0xff) as u8,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_and_comparisons() {
        let a = BigInt::from_expr_bytes(b"7").unwrap();
        let b = BigInt::from_expr_bytes(b"9").unwrap();
        let mut s = Vec::new();
        a.sub(&b).append_decimal(&mut s);
        assert_eq!(s, b"-2");

        let n7 = BigInt::from_expr_bytes(b"-7").unwrap();
        let p3 = BigInt::from_expr_bytes(b"3").unwrap();
        let (q, r) = n7.tdiv_qr(&p3).unwrap();
        let mut qs = Vec::new();
        let mut rs = Vec::new();
        q.append_decimal(&mut qs);
        r.append_decimal(&mut rs);
        assert_eq!(qs, b"-2");
        assert_eq!(rs, b"-1");

        assert_eq!(strintcmp(b"-0", b"0"), Ordering::Equal);
        assert_eq!(strintcmp(b"-10", b"-2"), Ordering::Less);
        assert_eq!(strintcmp(b"+007", b"7"), Ordering::Equal);
    }
}
