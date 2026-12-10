// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::format;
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
            sign | ((e as u32) << 23) | ((m & 0x03ff) << 13)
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

#[inline]
fn apply_sign_f64(v: f64, neg: bool) -> f64 {
    let mag = v.to_bits() & !(1u64 << 63);
    f64::from_bits(mag | (u64::from(neg) << 63))
}

/// Round normalized 64-bit significand `sig` (MSB at bit 63, value `(sig / 2^63) * 2^exp2`) into `f64`.
fn sig64_to_f64(neg: bool, sig: u64, mut sticky: bool, mut exp2: i32) -> (f64, bool) {
    if sig == 0 {
        return (apply_sign_f64(0.0, neg), sticky);
    }
    if exp2 > 1023 {
        return (apply_sign_f64(f64::INFINITY, neg), true);
    }
    if exp2 < -1075 {
        return (apply_sign_f64(0.0, neg), true);
    }
    let extra_sub = if exp2 < -1022 { (-1022 - exp2) as u32 } else { 0 };
    let rshift = 11 + extra_sub;
    let (mut kept, round_bit) = if rshift >= 64 {
        let rb = rshift == 64 && (sig >> 63) != 0;
        if rshift == 64 {
            sticky |= (sig & ((1u64 << 63) - 1)) != 0;
        } else {
            sticky = true;
        }
        (0u64, rb)
    } else {
        let low = sig & ((1u64 << rshift) - 1);
        let half = 1u64 << (rshift - 1);
        let rb = (low & half) != 0;
        sticky |= (low & (half - 1)) != 0;
        (sig >> rshift, rb)
    };
    if round_bit && (sticky || (kept & 1) == 1) {
        kept += 1;
        if extra_sub == 0 && kept == (1u64 << 53) {
            kept >>= 1;
            exp2 += 1;
        }
    }
    if exp2 > 1023 {
        return (apply_sign_f64(f64::INFINITY, neg), true);
    }
    if kept == 0 {
        return (apply_sign_f64(0.0, neg), true);
    }
    let bits = if extra_sub > 0 {
        kept
    } else {
        (((exp2 + 1023) as u64) << 52) | (kept & ((1u64 << 52) - 1))
    };
    (f64::from_bits((u64::from(neg) << 63) | bits), false)
}

#[derive(Clone, Copy, Debug)]
pub struct ExtFloat80(pub f64);

impl ExtFloat80 {
    pub const ZERO: Self = Self(0.0);

    #[inline]
    pub fn from_u64(v: u64) -> Self {
        Self(v as f64)
    }

    #[inline]
    pub fn from_f32(v: f32) -> Self {
        Self(f64::from(v))
    }

    #[inline]
    pub fn from_f64(v: f64) -> Self {
        Self(v)
    }

    pub fn from_x87_bytes10_le(bytes: [u8; 10]) -> Self {
        let sig = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let se = u16::from_le_bytes([bytes[8], bytes[9]]);
        let neg = (se & 0x8000) != 0;
        let exp = se & 0x7fff;
        if exp == 0 {
            return Self(apply_sign_f64(0.0, neg));
        }
        if (sig >> 63) == 0 {
            return Self(apply_sign_f64(f64::NAN, neg));
        }
        if exp == 0x7fff {
            if (sig & ((1u64 << 63) - 1)) == 0 {
                return Self(apply_sign_f64(f64::INFINITY, neg));
            }
            return Self(apply_sign_f64(f64::NAN, neg));
        }
        Self(sig64_to_f64(neg, sig, false, i32::from(exp) - 16383).0)
    }

    #[inline]
    pub fn to_f32(self) -> f32 {
        self.0 as f32
    }

    #[inline]
    pub fn to_f64(self) -> f64 {
        self.0
    }

    #[inline]
    pub fn is_nan(self) -> bool {
        self.0.is_nan()
    }

    #[inline]
    pub fn is_finite(self) -> bool {
        self.0.is_finite()
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.0 == 0.0
    }

    #[inline]
    pub fn is_neg(self) -> bool {
        self.0.is_sign_negative()
    }

    #[inline]
    pub fn ieee_eq(self, other: Self) -> bool {
        self.0 == other.0
    }

    #[inline]
    pub fn lt_ieee(self, other: Self) -> bool {
        self.0 < other.0
    }

    #[inline]
    pub fn add(self, other: Self) -> Self {
        Self(self.0 + other.0)
    }

    #[inline]
    pub fn sub(self, other: Self) -> Self {
        Self(self.0 - other.0)
    }

    #[inline]
    pub fn mul(self, other: Self) -> Self {
        Self(self.0 * other.0)
    }

    /// `sort -g` total order: `NaN < -Inf < finite < +Inf` with `-0 == +0`.
    pub fn sort_general_cmp(self, other: Self) -> Ordering {
        match (self.0.is_nan(), other.0.is_nan()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => {
                if self.0 == 0.0 && other.0 == 0.0 {
                    Ordering::Equal
                } else {
                    self.0.partial_cmp(&other.0).unwrap_or(Ordering::Equal)
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ParsedFloat {
    pub value: ExtFloat80,
    pub consumed: usize,
    pub range_error: bool,
}

pub fn parse_f80(input: &[u8], dec_pt: u8) -> Option<ParsedFloat> {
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
            value: ExtFloat80(apply_sign_f64(f64::INFINITY, neg)),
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
            value: ExtFloat80(apply_sign_f64(f64::NAN, neg)),
            consumed,
            range_error: false,
        });
    }

    let is_hex = rem.len() >= 2
        && rem[0] == b'0'
        && (rem[1] == b'x' || rem[1] == b'X')
        && (rem.get(2).is_some_and(u8::is_ascii_hexdigit)
            || (rem.get(2) == Some(&dec_pt) && rem.get(3).is_some_and(u8::is_ascii_hexdigit)));

    if is_hex {
        i += 2;
        let mut mant = 0u128;
        let mut sig_nibs = 0usize;
        let mut frac_nibs = 0i64;
        let mut seen_dot = false;
        let mut sticky = false;
        let mut any_nonzero = false;
        while i < input.len() {
            let b = input[i];
            if b.is_ascii_hexdigit() {
                let d = match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    _ => b - b'A' + 10,
                };
                if d != 0 || sig_nibs > 0 {
                    if d != 0 {
                        any_nonzero = true;
                    }
                    if sig_nibs < 24 {
                        mant = (mant << 4) | u128::from(d);
                        sig_nibs += 1;
                        if seen_dot {
                            frac_nibs += 1;
                        }
                    } else {
                        if d != 0 {
                            sticky = true;
                        }
                        if !seen_dot {
                            frac_nibs -= 1;
                        }
                    }
                }
                i += 1;
            } else if !seen_dot && b == dec_pt {
                seen_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        let mut exp2_adj = -frac_nibs * 4;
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
                let mut e_val = 0i64;
                while i < input.len() && input[i].is_ascii_digit() {
                    e_val = e_val.saturating_mul(10).saturating_add(i64::from(input[i] - b'0')).min(1_000_000);
                    i += 1;
                }
                exp2_adj += if exp_neg { -e_val } else { e_val };
            } else {
                i = saved;
            }
        }
        if !any_nonzero {
            return Some(ParsedFloat {
                value: ExtFloat80(apply_sign_f64(0.0, neg)),
                consumed: i,
                range_error: false,
            });
        }
        let bit_len = 128 - mant.leading_zeros();
        let top_exp = exp2_adj + i64::from(bit_len) - 1;
        let norm128 = mant << mant.leading_zeros();
        let sig64 = (norm128 >> 64) as u64;
        sticky |= (norm128 as u64) != 0;
        let clamped_exp = top_exp.clamp(-100_000, 100_000) as i32;
        let (v, range_error) = sig64_to_f64(neg, sig64, sticky, clamped_exp);
        return Some(ParsedFloat {
            value: ExtFloat80(v),
            consumed: i,
            range_error,
        });
    }

    let start_num = i;
    let mut saw_digit = false;
    let mut any_nonzero = false;
    let mut seen_dot = false;
    let mut buf = Vec::with_capacity(32);
    while i < input.len() {
        let b = input[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            if b != b'0' {
                any_nonzero = true;
            }
            if buf.len() < 800 {
                buf.push(b);
            } else if !seen_dot {
                buf.push(b'0');
            }
            i += 1;
        } else if !seen_dot && b == dec_pt {
            seen_dot = true;
            buf.push(b'.');
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        let _ = start_num;
        return None;
    }
    if i < input.len() && (input[i] == b'e' || input[i] == b'E') {
        let saved = i;
        i += 1;
        let exp_sign = if i < input.len() && (input[i] == b'+' || input[i] == b'-') {
            let s = input[i];
            i += 1;
            Some(s)
        } else {
            None
        };
        if i < input.len() && input[i].is_ascii_digit() {
            let mut e_val = 0i32;
            while i < input.len() && input[i].is_ascii_digit() {
                e_val = e_val.saturating_mul(10).saturating_add(i32::from(input[i] - b'0')).min(100_000);
                i += 1;
            }
            buf.push(b'e');
            if exp_sign == Some(b'-') {
                buf.push(b'-');
            }
            buf.extend_from_slice(format!("{e_val}").as_bytes());
        } else {
            i = saved;
        }
    }
    let s = core::str::from_utf8(&buf).ok()?;
    let mag: f64 = s.parse().ok()?;
    let range_error = (any_nonzero && mag == 0.0) || mag.is_infinite();
    Some(ParsedFloat {
        value: ExtFloat80(apply_sign_f64(mag, neg)),
        consumed: i,
        range_error,
    })
}

pub fn parse_f64(input: &[u8], dec_pt: u8) -> Option<ParsedFloat> {
    parse_f80(input, dec_pt)
}

pub fn parse_f32(input: &[u8], dec_pt: u8) -> Option<ParsedFloat> {
    let mut p = parse_f80(input, dec_pt)?;
    p.value = ExtFloat80(f64::from(p.value.0 as f32));
    Some(p)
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

fn format_signed_exponent(out: &mut Vec<u8>, e_char: u8, exp: i32, min_digits: usize) {
    out.push(e_char);
    out.push(if exp < 0 { b'-' } else { b'+' });
    let s = format!("{}", exp.unsigned_abs());
    if s.len() < min_digits {
        out.resize(out.len() + (min_digits - s.len()), b'0');
    }
    out.extend_from_slice(s.as_bytes());
}

fn format_hex_float(out: &mut Vec<u8>, abs_v: f64, spec: &FloatFormatSpec) {
    let hex_digits = if spec.upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    let p_char = if spec.upper { b'P' } else { b'p' };
    out.push(b'0');
    out.push(if spec.upper { b'X' } else { b'x' });
    let bits = abs_v.to_bits();
    let biased = ((bits >> 52) & 0x7ff) as i32;
    let mant52 = bits & ((1u64 << 52) - 1);
    if biased == 0 && mant52 == 0 {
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
        return;
    }
    let (sig53, exp_p) = if biased == 0 {
        let mut m = mant52;
        let mut e = -1022i32;
        while (m & (1u64 << 52)) == 0 {
            m <<= 1;
            e -= 1;
        }
        (m, e)
    } else {
        ((1u64 << 52) | mant52, biased - 1023)
    };
    let mut nibs = [0u8; 14];
    nibs[0] = ((sig53 >> 52) & 0xf) as u8;
    for k in 1..14 {
        nibs[k] = ((sig53 >> (52 - k * 4)) & 0xf) as u8;
    }
    let last_nz = nibs[1..].iter().rposition(|&d| d != 0).map_or(0, |x| x + 1);
    let frac_len = spec.prec.unwrap_or(last_nz);
    if let Some(p) = spec.prec && p < 13 && p < last_nz {
        let cut = p + 1;
        let half = nibs[cut].cmp(&8);
        let mut round_up = half == Ordering::Greater
            || (half == Ordering::Equal
                && (nibs[cut + 1..].iter().any(|&x| x != 0) || (nibs[cut - 1] & 1) == 1));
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
    out.push(hex_digits[usize::from(nibs[0])]);
    if frac_len > 0 || spec.alt_form {
        out.push(spec.dec_pt);
        for k in 1..=frac_len {
            out.push(hex_digits[usize::from(*nibs.get(k).unwrap_or(&0))]);
        }
    }
    format_signed_exponent(out, p_char, exp_p, 1);
}

pub fn format_extfloat(val: ExtFloat80, spec: &FloatFormatSpec) -> Vec<u8> {
    let sign_byte = if val.is_neg() {
        Some(b'-')
    } else if spec.plus {
        Some(b'+')
    } else if spec.space {
        Some(b' ')
    } else {
        None
    };

    if val.0.is_infinite() {
        return pad_float(sign_byte, if spec.upper { b"INF" } else { b"inf" }, spec, true);
    }
    if val.0.is_nan() {
        return pad_float(sign_byte, if spec.upper { b"NAN" } else { b"nan" }, spec, true);
    }

    let abs_v = apply_sign_f64(val.0, false);
    let mut body = Vec::new();
    match spec.conv {
        FloatConv::A => format_hex_float(&mut body, abs_v, spec),
        FloatConv::F => {
            let prec = spec.prec.unwrap_or(6);
            let eff_p = prec.min(512);
            let s = format!("{abs_v:.eff_p$}");
            for &b in s.as_bytes() {
                body.push(if b == b'.' { spec.dec_pt } else { b });
            }
            if prec == 0 && spec.alt_form {
                body.push(spec.dec_pt);
            } else if prec > eff_p {
                body.resize(body.len() + (prec - eff_p), b'0');
            }
        }
        FloatConv::E => {
            let prec = spec.prec.unwrap_or(6);
            let e_char = if spec.upper { b'E' } else { b'e' };
            if abs_v == 0.0 {
                body.push(b'0');
                if prec > 0 || spec.alt_form {
                    body.push(spec.dec_pt);
                    body.resize(body.len() + prec, b'0');
                }
                body.push(e_char);
                body.extend_from_slice(b"+00");
            } else {
                let eff_p = prec.min(512);
                let s = format!("{abs_v:.eff_p$e}");
                let (mant, exp_s) = s.split_once('e').unwrap_or((&s, "0"));
                let exp10: i32 = exp_s.parse().unwrap_or(0);
                for &b in mant.as_bytes() {
                    body.push(if b == b'.' { spec.dec_pt } else { b });
                }
                if prec == 0 && spec.alt_form {
                    body.push(spec.dec_pt);
                } else if prec > eff_p {
                    body.resize(body.len() + (prec - eff_p), b'0');
                }
                format_signed_exponent(&mut body, e_char, exp10, 2);
            }
        }
        FloatConv::G => {
            let p = spec.prec.unwrap_or(6).max(1);
            let e_char = if spec.upper { b'E' } else { b'e' };
            if abs_v == 0.0 {
                body.push(b'0');
                if spec.alt_form {
                    body.push(spec.dec_pt);
                    if p > 1 {
                        body.resize(body.len() + (p - 1), b'0');
                    }
                }
            } else {
                let eff_p = (p - 1).min(512);
                let s = format!("{abs_v:.eff_p$e}");
                let (mant, exp_s) = s.split_once('e').unwrap_or((&s, "0"));
                let exp10: i32 = exp_s.parse().unwrap_or(0);
                let mut digits: Vec<u8> = mant.bytes().filter(|&b| b != b'.').collect();
                if p > digits.len() {
                    digits.resize(p, b'0');
                }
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
                            while digits.last() == Some(&b'0') {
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
                        if digits.len() < il {
                            digits.resize(il, b'0');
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

fn ftoastr_common<F>(val: ExtFloat80, abs_lt_min: bool, dig: usize, bound: usize, dec_pt: u8, mut ok: F) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    let base_spec = |prec| FloatFormatSpec {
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
    };
    if !val.is_finite() {
        let mut sp = base_spec(1);
        sp.dec_pt = dec_pt;
        return format_extfloat(val, &sp);
    }
    let start = if abs_lt_min { 1 } else { dig };
    for prec in start..=bound {
        let txt = format_extfloat(val, &base_spec(prec));
        if prec == bound || ok(&txt) {
            return if dec_pt == b'.' {
                txt
            } else {
                txt.into_iter().map(|b| if b == b'.' { dec_pt } else { b }).collect()
            };
        }
    }
    unreachable!()
}

pub fn ftoastr(x: f32, dec_pt: u8) -> Vec<u8> {
    if x.is_nan() {
        return if x.is_sign_negative() { b"-nan".to_vec() } else { b"nan".to_vec() };
    }
    let abs_lt_min = !x.is_infinite() && x.abs() < f32::MIN_POSITIVE;
    ftoastr_common(ExtFloat80::from_f32(x), abs_lt_min, 6, 9, dec_pt, |txt| {
        parse_f32(txt, b'.').is_some_and(|p| p.value.to_f32() == x)
    })
}

pub fn dtoastr(x: f64, dec_pt: u8) -> Vec<u8> {
    if x.is_nan() {
        return if x.is_sign_negative() { b"-nan".to_vec() } else { b"nan".to_vec() };
    }
    let abs_lt_min = !x.is_infinite() && x.abs() < f64::MIN_POSITIVE;
    ftoastr_common(ExtFloat80::from_f64(x), abs_lt_min, 15, 17, dec_pt, |txt| {
        parse_f64(txt, b'.').is_some_and(|p| p.value.to_f64() == x)
    })
}

pub fn ldtoastr(x: ExtFloat80, dec_pt: u8) -> Vec<u8> {
    dtoastr(x.0, dec_pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extfloat_f64_parsing_and_formatting_vectors() {
        let six = parse_f80(b"0x1.8p+2", b'.').unwrap().value;
        assert_eq!(six.to_f64(), 6.0);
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
        assert_eq!(out_hex, b"0x1.8p+2");

        assert_eq!(ftoastr(f16_to_f32(0x0100), b'.'), b"1.5258789e-05");
        assert_eq!(ftoastr(bf16_to_f32(0x0100), b'.'), b"2.3509887e-38");

        let raw10: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(ldtoastr(ExtFloat80::from_x87_bytes10_le(raw10), b'.'), b"nan");
    }
}
