// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::dev_text_tools::bc_mul_scale;
use rustbox_core::factor::BigUint;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave27_catalog::{BC_HELP, BC_VERSION};

/// Arbitrary-precision fixed-point decimal `(-1)^neg * mag * 10^(-scale)`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigDec {
    neg: bool,
    mag: BigUint,
    scale: usize,
}

impl BigDec {
    fn zero() -> Self {
        Self { neg: false, mag: BigUint::zero(), scale: 0 }
    }

    fn zero_with_scale(scale: usize) -> Self {
        Self { neg: false, mag: BigUint::zero(), scale }
    }

    fn from_i64(v: i64) -> Self {
        Self {
            neg: v < 0,
            mag: BigUint::from_u128(u128::from(v.unsigned_abs())),
            scale: 0,
        }
    }

    fn is_zero(&self) -> bool {
        self.mag.is_zero()
    }

    fn negate(&self) -> Self {
        Self { neg: !self.neg && !self.is_zero(), mag: self.mag.clone(), scale: self.scale }
    }

    fn rescale(&self, target: usize) -> Self {
        if target == self.scale {
            return self.clone();
        }
        let mag = if target > self.scale {
            self.mag.mul(&BigUint::pow10(target - self.scale))
        } else {
            self.mag.div_rem(&BigUint::pow10(self.scale - target)).0
        };
        Self { neg: self.neg && !mag.is_zero(), mag, scale: target }
    }

    fn to_i64_trunc(&self) -> i64 {
        let int_mag = if self.scale == 0 {
            self.mag.clone()
        } else {
            self.mag.div_rem(&BigUint::pow10(self.scale)).0
        };
        let u = int_mag.to_u128().unwrap_or(i64::MAX as u128).min(i64::MAX as u128) as i64;
        if self.neg && u != 0 { -u } else { u }
    }

    fn total_digits(&self) -> usize {
        if self.is_zero() {
            return self.scale.max(1);
        }
        let mut dec = Vec::new();
        self.mag.append_decimal(&mut dec);
        dec.len().max(self.scale)
    }
}

fn dec_cmp(a: &BigDec, b: &BigDec) -> Ordering {
    if a.is_zero() && b.is_zero() {
        return Ordering::Equal;
    }
    if a.neg != b.neg {
        return if a.neg { Ordering::Less } else { Ordering::Greater };
    }
    let s = a.scale.max(b.scale);
    let am = if s > a.scale { a.mag.mul(&BigUint::pow10(s - a.scale)) } else { a.mag.clone() };
    let bm = if s > b.scale { b.mag.mul(&BigUint::pow10(s - b.scale)) } else { b.mag.clone() };
    let ord = am.cmp_num(&bm);
    if a.neg { ord.reverse() } else { ord }
}

fn dec_add(a: &BigDec, b: &BigDec) -> BigDec {
    let s = a.scale.max(b.scale);
    let am = if s > a.scale { a.mag.mul(&BigUint::pow10(s - a.scale)) } else { a.mag.clone() };
    let bm = if s > b.scale { b.mag.mul(&BigUint::pow10(s - b.scale)) } else { b.mag.clone() };
    if a.neg == b.neg {
        let mag = am.add(&bm);
        BigDec { neg: a.neg && !mag.is_zero(), mag, scale: s }
    } else {
        match am.cmp_num(&bm) {
            Ordering::Greater => BigDec { neg: a.neg, mag: am.sub(&bm), scale: s },
            Ordering::Less => BigDec { neg: b.neg, mag: bm.sub(&am), scale: s },
            Ordering::Equal => BigDec::zero_with_scale(s),
        }
    }
}

fn dec_sub(a: &BigDec, b: &BigDec) -> BigDec {
    dec_add(a, &b.negate())
}

fn dec_mul(a: &BigDec, b: &BigDec, rscale: usize) -> BigDec {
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
    BigDec { neg: !mag.is_zero() && (a.neg ^ b.neg), mag, scale: rscale }
}

fn dec_div(a: &BigDec, b: &BigDec, cur_scale: usize) -> Option<BigDec> {
    if b.is_zero() {
        return None;
    }
    if a.is_zero() {
        return Some(BigDec::zero_with_scale(cur_scale));
    }
    let num_pow = cur_scale + b.scale;
    let (num, den) = if num_pow >= a.scale {
        (a.mag.mul(&BigUint::pow10(num_pow - a.scale)), b.mag.clone())
    } else {
        (a.mag.clone(), b.mag.mul(&BigUint::pow10(a.scale - num_pow)))
    };
    let (q_mag, _) = num.div_rem(&den);
    Some(BigDec { neg: !q_mag.is_zero() && (a.neg ^ b.neg), mag: q_mag, scale: cur_scale })
}

fn dec_rem(a: &BigDec, b: &BigDec, cur_scale: usize) -> Option<BigDec> {
    let q = dec_div(a, b, cur_scale)?;
    let qb = dec_mul(&q, b, cur_scale + b.scale);
    Some(dec_sub(a, &qb))
}

fn dec_pow(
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
    if a.scale == 0
        && a.mag.cmp_num(&BigUint::one()) == Ordering::Greater
        && abs_e > (max_num_bytes as u64).saturating_mul(8)
    {
        return Err(b"Exponent too large");
    }
    let work_scale = if exp > 0 { final_scale } else { cur_scale.saturating_add(4) };
    if work_scale > max_num_bytes.saturating_mul(2) {
        return Err(b"Scale too large");
    }
    let mut base = a.clone();
    let mut res = BigDec::from_i64(1);
    let mut e = abs_e;
    while e > 0 {
        if (e & 1) == 1 {
            let s = bc_mul_scale(res.scale, base.scale, work_scale);
            res = dec_mul(&res, &base, s);
            if res.mag.byte_len() > max_num_bytes {
                return Err(b"Number too large");
            }
        }
        e >>= 1;
        if e > 0 {
            let s = bc_mul_scale(base.scale, base.scale, work_scale);
            base = dec_mul(&base, &base, s);
            if base.mag.byte_len() > max_num_bytes {
                return Err(b"Number too large");
            }
        }
    }
    if exp < 0 {
        Ok(dec_div(&BigDec::from_i64(1), &res, cur_scale).unwrap())
    } else {
        let out = res.rescale(final_scale);
        if out.mag.byte_len() > max_num_bytes {
            return Err(b"Number too large");
        }
        Ok(out)
    }
}

fn dec_sqrt(a: &BigDec, cur_scale: usize) -> Option<BigDec> {
    if a.neg {
        return None;
    }
    let target = cur_scale.max(a.scale);
    if a.is_zero() {
        return Some(BigDec::zero_with_scale(target));
    }
    let scaled = a.rescale(target * 2);
    let mag = scaled.mag.isqrt();
    Some(BigDec { neg: false, mag, scale: target })
}

fn parse_radix_literal(tok: &[u8], ibase: u32) -> BigDec {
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
        let d = if d >= ibase && total_digits > 1 { ibase - 1 } else { d };
        mag.mul_add_u64(u64::from(ibase), u64::from(d));
        if seen_dot {
            frac += 1;
        }
    }
    if ibase == 10 || frac == 0 {
        BigDec { neg: false, mag, scale: frac }
    } else {
        let mut den = BigUint::one();
        for _ in 0..frac {
            den.mul_add_u64(u64::from(ibase), 0);
        }
        let target = frac.max(total_digits);
        dec_div(
            &BigDec { neg: false, mag, scale: 0 },
            &BigDec { neg: false, mag: den, scale: 0 },
            target,
        )
        .unwrap_or_else(BigDec::zero)
    }
}

fn format_bc_num(val: &BigDec, obase: u32) -> Vec<u8> {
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
            raw.push(if d < 10 { b'0' + d as u8 } else { b'A' + (d - 10) as u8 });
        }
    } else {
        for (idx, d) in int_digits.iter().enumerate() {
            if idx > 0 {
                raw.push(b' ');
            }
            raw.extend_from_slice(format!("{d:0width$}").as_bytes());
        }
    }
    if val.scale > 0 {
        raw.push(b'.');
        let mut t_num = BigUint::one();
        let mut pre_space = false;
        while t_num.cmp_num(&pow_s) == Ordering::Less {
            frac_part.mul_add_u64(u64::from(obase), 0);
            let (fd_big, rem) = frac_part.div_rem(&pow_s);
            let fd = fd_big.to_u128().unwrap_or(0) as u32;
            frac_part = rem;
            if obase <= 16 {
                raw.push(if fd < 10 { b'0' + fd as u8 } else { b'A' + (fd - 10) as u8 });
            } else {
                if pre_space {
                    raw.push(b' ');
                }
                raw.extend_from_slice(format!("{fd:0width$}").as_bytes());
                pre_space = true;
            }
            t_num.mul_add_u64(u64::from(obase), 0);
        }
    }
    raw
}

const BC_LIBMATH_B: &[u8] = br#"
scale = 20
define e(x) {
  auto a, b, d, e, f, i, m, n, v, z
  if (ibase != A) { b = ibase; ibase = A; v = e(x); ibase = b; return (v) }
  if (x<0) { m = 1; x = -x }
  z = scale; n = 6 + z + .44*x; scale = scale(x)+1
  while (x > 1) { f += 1; x /= 2; scale += 1 }
  scale = n; v = 1+x; a = x; d = 1
  for (i=2; 1; i++) {
    e = (a *= x) / (d *= i)
    if (e == 0) {
      if (f>0) while (f--) v = v*v
      scale = z
      if (m) return (1/v)
      return (v/1)
    }
    v += e
  }
}
define l(x) {
  auto b, e, f, i, m, n, v, z
  if (ibase != A) { b = ibase; ibase = A; v = l(x); ibase = b; return (v) }
  if (x <= 0) return ((1 - 10^scale)/1)
  z = scale; scale = 6 + scale; f = 2
  while (x >= 2) { f *= 2; x = sqrt(x) }
  while (x <= .5) { f *= 2; x = sqrt(x) }
  v = n = (x-1)/(x+1); m = n*n
  for (i=3; 1; i+=2) {
    e = (n *= m) / i
    if (e == 0) { v = f*v; scale = z; return (v/1) }
    v += e
  }
}
define s(x) {
  auto b, e, i, m, n, s, v, z
  if (ibase != A) { b = ibase; ibase = A; v = s(x); ibase = b; return (v) }
  z = scale; scale = 1.1*z + 2; v = a(1)
  if (x < 0) { m = 1; x = -x }
  scale = 0; n = (x / v + 2 )/4; x = x - 4*n*v
  if (n%2) x = -x
  scale = z + 2; v = e = x; s = -x*x
  for (i=3; 1; i+=2) {
    e *= s/(i*(i-1))
    if (e == 0) { scale = z; if (m) return (-v/1); return (v/1) }
    v += e
  }
}
define c(x) {
  auto b, v, z
  if (ibase != A) { b = ibase; ibase = A; v = c(x); ibase = b; return (v) }
  z = scale; scale = scale*1.2; v = s(x+a(1)*2); scale = z; return (v/1)
}
define a(x) {
  auto a, b, e, f, i, m, n, s, v, z
  if (ibase != A) { b = ibase; ibase = A; v = a(x); ibase = b; return (v) }
  m = 1; if (x<0) { m = -1; x = -x }
  if (x==1) {
    if (scale <= 25) return (.7853981633974483096156608/m)
    if (scale <= 40) return (.7853981633974483096156608458198757210492/m)
    if (scale <= 60) return (.785398163397448309615660845819875721049292349843776455243736/m)
  }
  if (x==.2) {
    if (scale <= 25) return (.1973955598498807583700497/m)
    if (scale <= 40) return (.1973955598498807583700497651947902934475/m)
    if (scale <= 60) return (.197395559849880758370049765194790293447585103787852101517688/m)
  }
  z = scale
  if (x > .2) { scale = z+5; a = a(.2) }
  scale = z+3
  while (x > .2) { f += 1; x = (x-.2) / (1+x*.2) }
  v = n = x; s = -x*x
  for (i=3; 1; i+=2) {
    e = (n *= s) / i
    if (e == 0) { scale = z; return ((f*a+v)/m) }
    v += e
  }
}
define j(n,x) {
  auto a, b, d, e, f, i, m, s, v, z
  if (ibase != A) { b = ibase; ibase = A; v = j(n,x); ibase = b; return (v) }
  z = scale; scale = 0; n = n/1
  if (n<0) { n = -n; if (n%2 == 1) m = 1 }
  f = 1; for (i=2; i<=n; i++) f = f*i
  scale = 1.5*z; f = x^n / 2^n / f
  v = e = 1; s = -x*x/4; scale = 1.5*z + length(f) - scale(f)
  for (i=1; 1; i++) {
    e = e * s / i / (n+i)
    if (e == 0) { scale = z; if (m) return (-f*v/1); return (f*v/1) }
    v += e
  }
}
"#;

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
    OpAssign(u8),
    PlusPlus,
    MinusMinus,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    Rel(u8),
    AndAnd,
    OrOr,
    Bang,
    Kw(&'static [u8]),
}

fn lex_bc(src: &[u8]) -> Result<Vec<(BcTok, usize)>, usize> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < src.len() {
        let b = src[i];
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
        } else if b == b'\\' && src.get(i + 1) == Some(&b'\n') {
            line += 1;
            i += 2;
        } else if b == b'#' {
            while i < src.len() && src[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && src.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < src.len() && !(src[i] == b'*' && src[i + 1] == b'/') {
                if src[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(src.len());
        } else if b == b'\n' {
            line += 1;
            out.push((BcTok::Newline, line));
            i += 1;
        } else if b == b'"' {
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
        } else if b.is_ascii_digit() || matches!(b, b'A'..=b'F') || b == b'.' {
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
        } else if b.is_ascii_lowercase() || b == b'_' {
            let s = i;
            while i < src.len()
                && (src[i].is_ascii_lowercase() || src[i].is_ascii_digit() || src[i] == b'_')
            {
                i += 1;
            }
            let tok = match &src[s..i] {
                b"define" => BcTok::Kw(b"define"),
                b"void" => BcTok::Kw(b"void"),
                b"auto" => BcTok::Kw(b"auto"),
                b"if" => BcTok::Kw(b"if"),
                b"else" => BcTok::Kw(b"else"),
                b"while" => BcTok::Kw(b"while"),
                b"for" => BcTok::Kw(b"for"),
                b"break" => BcTok::Kw(b"break"),
                b"continue" => BcTok::Kw(b"continue"),
                b"return" => BcTok::Kw(b"return"),
                b"print" => BcTok::Kw(b"print"),
                b"quit" => BcTok::Kw(b"quit"),
                b"halt" => BcTok::Kw(b"halt"),
                w => BcTok::Ident(w.to_vec()),
            };
            out.push((tok, line));
        } else {
            let tok = match src.get(i..i + 2) {
                Some(b"==") => { i += 2; BcTok::Rel(b'=') }
                Some(b"!=") => { i += 2; BcTok::Rel(b'!') }
                Some(b"<=") => { i += 2; BcTok::Rel(b'[') }
                Some(b">=") => { i += 2; BcTok::Rel(b']') }
                Some(b"&&") => { i += 2; BcTok::AndAnd }
                Some(b"||") => { i += 2; BcTok::OrOr }
                Some(b"++") => { i += 2; BcTok::PlusPlus }
                Some(b"--") => { i += 2; BcTok::MinusMinus }
                Some(b"+=") => { i += 2; BcTok::OpAssign(b'+') }
                Some(b"-=") => { i += 2; BcTok::OpAssign(b'-') }
                Some(b"*=") => { i += 2; BcTok::OpAssign(b'*') }
                Some(b"/=") => { i += 2; BcTok::OpAssign(b'/') }
                Some(b"%=") => { i += 2; BcTok::OpAssign(b'%') }
                Some(b"^=") => { i += 2; BcTok::OpAssign(b'^') }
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
                        b'<' => BcTok::Rel(b'<'),
                        b'>' => BcTok::Rel(b'>'),
                        b'!' => BcTok::Bang,
                        _ => return Err(line),
                    }
                }
            };
            out.push((tok, line));
        }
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
    Assign(Vec<u8>, Option<Box<BcExpr>>, Option<u8>, Box<BcExpr>),
    IncDec { name: Vec<u8>, idx: Option<Box<BcExpr>>, inc: bool, post: bool },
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
enum BcPrintArg {
    Expr(BcExpr),
    Str(Vec<u8>),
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

enum Flow {
    None,
    Break,
    Continue,
    Return(BigDec),
}

enum BcStop {
    Halt,
    Runtime(&'static [u8]),
}

impl From<&'static [u8]> for BcStop {
    fn from(message: &'static [u8]) -> Self {
        Self::Runtime(message)
    }
}

enum EvalArg {
    Val(BigDec),
    ArraySlot(usize),
}

struct BcParser<'a> {
    toks: &'a [(BcTok, usize)],
    pos: usize,
    warn_ext: bool,
    std_err: bool,
    sys: &'a mut dyn Sys,
    saw_std_error: bool,
    depth: usize,
    max_depth: usize,
}

impl<'a> BcParser<'a> {
    fn peek(&self) -> Option<&BcTok> {
        self.toks.get(self.pos).map(|(t, _)| t)
    }
    fn peek_at(&self, off: usize) -> Option<&BcTok> {
        self.toks.get(self.pos + off).map(|(t, _)| t)
    }
    fn cur_line(&self) -> usize {
        self.toks.get(self.pos).or_else(|| self.toks.last()).map_or(1, |(_, l)| *l)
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
            let Some(t) = self.peek().cloned() else { break };
            match t {
                BcTok::Kw(b"quit") => {
                    items.push(BcStmt::Halt);
                    break;
                }
                BcTok::Kw(b"define") => {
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
        if self.peek() == Some(&BcTok::Kw(b"void")) {
            self.pos += 1;
        }
        let Some(BcTok::Ident(name)) = self.peek().cloned() else { return Err(self.cur_line()) };
        self.pos += 1;
        self.expect(BcTok::LParen)?;
        let mut params = Vec::new();
        while self.peek() != Some(&BcTok::RParen) {
            let is_ref = self.peek() == Some(&BcTok::Star);
            if is_ref {
                self.pos += 1;
            }
            let Some(BcTok::Ident(pname)) = self.peek().cloned() else { return Err(self.cur_line()) };
            self.pos += 1;
            if self.peek() == Some(&BcTok::LBrack) {
                self.pos += 1;
                self.expect(BcTok::RBrack)?;
                params.push(if is_ref { BcParam::ArrayRef(pname) } else { BcParam::ArrayVal(pname) });
            } else if is_ref {
                return Err(self.cur_line());
            } else {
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
        while self.peek() == Some(&BcTok::Kw(b"auto")) {
            self.pos += 1;
            loop {
                let Some(BcTok::Ident(aname)) = self.peek().cloned() else { return Err(self.cur_line()) };
                self.pos += 1;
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
        while self.peek() != Some(&BcTok::RBrace) {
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
        if self.depth >= self.max_depth {
            return Err(self.cur_line());
        }
        self.depth += 1;
        let res = self.parse_stmt_inner();
        self.depth -= 1;
        res
    }

    fn parse_stmt_inner(&mut self) -> Result<BcStmt, usize> {
        self.skip_nls();
        let Some(t) = self.peek().cloned() else { return Ok(BcStmt::Empty) };
        match t {
            BcTok::LBrace => {
                self.pos += 1;
                let mut stmts = Vec::new();
                self.skip_seps();
                while self.peek() != Some(&BcTok::RBrace) {
                    if self.peek().is_none() {
                        return Err(self.cur_line());
                    }
                    stmts.push(self.parse_stmt()?);
                    self.skip_seps();
                }
                self.expect(BcTok::RBrace)?;
                Ok(BcStmt::Block(stmts))
            }
            BcTok::Kw(b"print") => {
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
            BcTok::Kw(b"if") => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                let tb = self.parse_stmt()?;
                let fb = if self.peek() == Some(&BcTok::Kw(b"else")) {
                    self.pos += 1;
                    self.skip_nls();
                    Some(Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                Ok(BcStmt::If(cond, Box::new(tb), fb))
            }
            BcTok::Kw(b"while") => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                Ok(BcStmt::While(cond, Box::new(self.parse_stmt()?)))
            }
            BcTok::Kw(b"for") => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let init = if self.peek() != Some(&BcTok::Semi) { Some(self.parse_expr()?) } else { None };
                self.expect(BcTok::Semi)?;
                let cond = if self.peek() != Some(&BcTok::Semi) { Some(self.parse_expr()?) } else { None };
                self.expect(BcTok::Semi)?;
                let step = if self.peek() != Some(&BcTok::RParen) { Some(self.parse_expr()?) } else { None };
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                Ok(BcStmt::For(init, cond, step, Box::new(self.parse_stmt()?)))
            }
            BcTok::Kw(b"return") => {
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
            BcTok::Kw(b"break") => { self.pos += 1; Ok(BcStmt::Break) }
            BcTok::Kw(b"continue") => { self.pos += 1; Ok(BcStmt::Continue) }
            BcTok::Kw(b"halt" | b"quit") => { self.pos += 1; Ok(BcStmt::Halt) }
            _ => Ok(BcStmt::Expr(self.parse_expr()?)),
        }
    }

    fn parse_expr(&mut self) -> Result<BcExpr, usize> {
        if self.depth >= self.max_depth {
            return Err(self.cur_line());
        }
        self.depth += 1;
        let res = self.parse_expr_inner();
        self.depth -= 1;
        res
    }

    fn parse_expr_inner(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_and()?;
        while self.peek() == Some(&BcTok::OrOr) {
            self.pos += 1;
            l = BcExpr::Bin(b'|', Box::new(l), Box::new(self.parse_and()?));
        }
        Ok(l)
    }

    fn parse_and(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_not()?;
        while self.peek() == Some(&BcTok::AndAnd) {
            self.pos += 1;
            l = BcExpr::Bin(b'&', Box::new(l), Box::new(self.parse_not()?));
        }
        Ok(l)
    }

    fn parse_not(&mut self) -> Result<BcExpr, usize> {
        if self.peek() == Some(&BcTok::Bang) {
            self.pos += 1;
            return Ok(BcExpr::Not(Box::new(self.parse_not()?)));
        }
        let mut l = self.parse_assign()?;
        while let Some(&BcTok::Rel(op)) = self.peek() {
            self.pos += 1;
            l = BcExpr::Bin(op, Box::new(l), Box::new(self.parse_assign()?));
        }
        Ok(l)
    }

    fn parse_assign(&mut self) -> Result<BcExpr, usize> {
        let lhs = self.parse_add()?;
        let op_opt = match self.peek() {
            Some(BcTok::Assign) => Some(None),
            Some(BcTok::OpAssign(op)) => Some(Some(*op)),
            _ => None,
        };
        if let Some(op) = op_opt {
            self.pos += 1;
            let rhs = self.parse_assign()?;
            return match lhs {
                BcExpr::Var(n) => Ok(BcExpr::Assign(n, None, op, Box::new(rhs))),
                BcExpr::Arr(n, idx) => Ok(BcExpr::Assign(n, Some(idx), op, Box::new(rhs))),
                _ => Err(self.cur_line()),
            };
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_mul()?;
        while let Some(op) = match self.peek() {
            Some(BcTok::Plus) => Some(b'+'),
            Some(BcTok::Minus) => Some(b'-'),
            _ => None,
        } {
            self.pos += 1;
            l = BcExpr::Bin(op, Box::new(l), Box::new(self.parse_mul()?));
        }
        Ok(l)
    }

    fn parse_mul(&mut self) -> Result<BcExpr, usize> {
        let mut l = self.parse_pow()?;
        while let Some(op) = match self.peek() {
            Some(BcTok::Star) => Some(b'*'),
            Some(BcTok::Slash) => Some(b'/'),
            Some(BcTok::Percent) => Some(b'%'),
            _ => None,
        } {
            self.pos += 1;
            l = BcExpr::Bin(op, Box::new(l), Box::new(self.parse_pow()?));
        }
        Ok(l)
    }

    fn parse_pow(&mut self) -> Result<BcExpr, usize> {
        let base = self.parse_unary()?;
        if self.peek() == Some(&BcTok::Caret) {
            if self.depth >= self.max_depth {
                return Err(self.cur_line());
            }
            self.pos += 1;
            self.depth += 1;
            let rhs = self.parse_pow();
            self.depth -= 1;
            Ok(BcExpr::Bin(b'^', Box::new(base), Box::new(rhs?)))
        } else {
            Ok(base)
        }
    }

    fn parse_unary(&mut self) -> Result<BcExpr, usize> {
        match self.peek() {
            Some(BcTok::Minus) => {
                if self.depth >= self.max_depth {
                    return Err(self.cur_line());
                }
                self.pos += 1;
                self.depth += 1;
                let inner = self.parse_unary();
                self.depth -= 1;
                Ok(BcExpr::UnaryMinus(Box::new(inner?)))
            }
            Some(BcTok::PlusPlus | BcTok::MinusMinus) => {
                let inc = self.peek() == Some(&BcTok::PlusPlus);
                self.pos += 1;
                match self.parse_primary()? {
                    BcExpr::Var(name) => Ok(BcExpr::IncDec { name, idx: None, inc, post: false }),
                    BcExpr::Arr(name, idx) => Ok(BcExpr::IncDec { name, idx: Some(idx), inc, post: false }),
                    _ => Err(self.cur_line()),
                }
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<BcExpr, usize> {
        let Some(t) = self.peek().cloned() else { return Err(self.cur_line()) };
        let mut expr = match t {
            BcTok::Num(n) => { self.pos += 1; BcExpr::Num(n) }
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
                    while self.peek() != Some(&BcTok::RParen) {
                        if let Some(BcTok::Ident(aname)) = self.peek().cloned()
                            && self.peek_at(1) == Some(&BcTok::LBrack)
                            && self.peek_at(2) == Some(&BcTok::RBrack)
                        {
                            self.pos += 3;
                            args.push(BcCallArg::Array(aname));
                        } else {
                            args.push(BcCallArg::Expr(self.parse_expr()?));
                        }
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
                BcExpr::Var(name) => BcExpr::IncDec { name, idx: None, inc, post: true },
                BcExpr::Arr(name, idx) => BcExpr::IncDec { name, idx: Some(idx), inc, post: true },
                _ => return Err(self.cur_line()),
            };
        }
        Ok(expr)
    }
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
    out: Vec<u8>,
    out_col: usize,
    line_len: usize,
    std_only: bool,
    call_depth: usize,
    eval_depth: usize,
    max_depth: usize,
    max_num_bytes: usize,
    max_input_bytes: usize,
    steps: u64,
}

impl<'a> BcVm<'a> {
    fn emit_char(&mut self, b: u8, wrap_in_std: bool) {
        if b == b'\n' {
            self.out_col = 0;
            self.out.push(b'\n');
        } else {
            if wrap_in_std || !self.std_only {
                self.out_col += 1;
                if self.line_len > 0 && self.out_col >= self.line_len - 1 {
                    self.out.extend_from_slice(b"\\\n");
                    self.out_col = 1;
                }
            }
            self.out.push(b);
        }
    }

    fn emit_str(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.emit_char(b, false);
        }
    }

    fn emit_num(&mut self, val: &BigDec) {
        for b in format_bc_num(val, self.obase) {
            self.emit_char(b, true);
        }
    }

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
        self.array_env
            .get(name)
            .and_then(|&slot| self.array_slots[slot].get(&idx).cloned())
            .unwrap_or_else(BigDec::zero)
    }

    fn set_array(&mut self, name: &[u8], idx: i64, val: BigDec) {
        let slot = self.ensure_array_slot(name);
        self.array_slots[slot].insert(idx, val);
    }

    fn get_var(&self, name: &[u8]) -> BigDec {
        match name {
            b"scale" => BigDec::from_i64(self.scale as i64),
            b"ibase" => BigDec::from_i64(i64::from(self.ibase)),
            b"obase" => BigDec::from_i64(i64::from(self.obase)),
            b"last" => self.last.clone(),
            _ => self.vars.get(name).cloned().unwrap_or_else(BigDec::zero),
        }
    }

    fn set_var(&mut self, name: &[u8], val: BigDec) {
        match name {
            b"scale" => self.scale = (val.to_i64_trunc().max(0) as usize).min(100_000),
            b"ibase" => self.ibase = val.to_i64_trunc().clamp(2, 16) as u32,
            b"obase" => self.obase = val.to_i64_trunc().clamp(2, 999) as u32,
            b"last" => self.last = val,
            _ => { self.vars.insert(name.to_vec(), val); }
        }
    }

    fn eval_bin(&self, op: u8, l: BigDec, r: BigDec) -> Result<BigDec, &'static [u8]> {
        let res = match op {
            b'+' => dec_add(&l, &r),
            b'-' => dec_sub(&l, &r),
            b'*' => {
                if l.mag.byte_len().saturating_add(r.mag.byte_len()) > self.max_num_bytes.saturating_add(16) {
                    return Err(b"Number too large");
                }
                dec_mul(&l, &r, bc_mul_scale(l.scale, r.scale, self.scale))
            }
            b'/' => dec_div(&l, &r, self.scale).ok_or(b"Divide by zero".as_slice())?,
            b'%' => dec_rem(&l, &r, self.scale).ok_or(b"Divide by zero".as_slice())?,
            b'^' => dec_pow(&l, r.to_i64_trunc(), self.scale, self.max_num_bytes)?,
            b'=' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) == Ordering::Equal)),
            b'!' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) != Ordering::Equal)),
            b'<' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) == Ordering::Less)),
            b'[' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) != Ordering::Greater)),
            b'>' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) == Ordering::Greater)),
            b']' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) != Ordering::Less)),
            b'&' => BigDec::from_i64(i64::from(!l.is_zero() && !r.is_zero())),
            b'|' => BigDec::from_i64(i64::from(!l.is_zero() || !r.is_zero())),
            _ => BigDec::zero(),
        };
        if res.mag.byte_len() > self.max_num_bytes {
            return Err(b"Number too large");
        }
        Ok(res)
    }

    fn tick(&mut self) -> Result<(), &'static [u8]> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > 200_000_000 {
            return Err(b"Execution step budget exceeded");
        }
        if self.out.len() > self.max_input_bytes {
            return Err(b"Output size budget exceeded");
        }
        Ok(())
    }

    fn eval_expr(&mut self, expr: &BcExpr) -> Result<BigDec, BcStop> {
        self.tick()?;
        if self.eval_depth >= self.max_depth {
            return Err(BcStop::Runtime(b"Expression nesting limit exceeded"));
        }
        self.eval_depth += 1;
        let res = self.eval_expr_inner(expr);
        self.eval_depth -= 1;
        res
    }

    fn eval_expr_inner(&mut self, expr: &BcExpr) -> Result<BigDec, BcStop> {
        match expr {
            BcExpr::Paren(e) => self.eval_expr(e),
            BcExpr::Num(tok) => Ok(parse_radix_literal(tok, self.ibase)),
            BcExpr::Var(name) => Ok(self.get_var(name)),
            BcExpr::Arr(name, idx_e) => {
                let idx = self.eval_expr(idx_e)?.to_i64_trunc();
                Ok(self.get_array(name, idx))
            }
            BcExpr::Assign(name, idx_opt, op_opt, rhs) => {
                let idx = match idx_opt {
                    Some(ie) => Some(self.eval_expr(ie)?.to_i64_trunc()),
                    None => None,
                };
                let nv = if let Some(op) = op_opt {
                    let cur = idx.map_or_else(|| self.get_var(name), |k| self.get_array(name, k));
                    let r = self.eval_expr(rhs)?;
                    self.eval_bin(*op, cur, r)?
                } else {
                    self.eval_expr(rhs)?
                };
                if let Some(k) = idx {
                    self.set_array(name, k, nv.clone());
                } else {
                    self.set_var(name, nv.clone());
                }
                Ok(nv)
            }
            BcExpr::IncDec { name, idx, inc, post } => {
                let k_opt = match idx {
                    Some(ie) => Some(self.eval_expr(ie)?.to_i64_trunc()),
                    None => None,
                };
                let cur = k_opt.map_or_else(|| self.get_var(name), |k| self.get_array(name, k));
                let one = BigDec::from_i64(1);
                let nv = if *inc { dec_add(&cur, &one) } else { dec_sub(&cur, &one) };
                if let Some(k) = k_opt {
                    self.set_array(name, k, nv.clone());
                } else {
                    self.set_var(name, nv.clone());
                }
                Ok(if *post { cur } else { nv })
            }
            BcExpr::UnaryMinus(e) => Ok(self.eval_expr(e)?.negate()),
            BcExpr::Not(e) => Ok(BigDec::from_i64(i64::from(self.eval_expr(e)?.is_zero()))),
            BcExpr::Bin(b'&', l, r) => {
                if self.eval_expr(l)?.is_zero() {
                    Ok(BigDec::zero())
                } else {
                    Ok(BigDec::from_i64(i64::from(!self.eval_expr(r)?.is_zero())))
                }
            }
            BcExpr::Bin(b'|', l, r) => {
                if !self.eval_expr(l)?.is_zero() {
                    Ok(BigDec::from_i64(1))
                } else {
                    Ok(BigDec::from_i64(i64::from(!self.eval_expr(r)?.is_zero())))
                }
            }
            BcExpr::Bin(op, l, r) => {
                let lv = self.eval_expr(l)?;
                let rv = self.eval_expr(r)?;
                self.eval_bin(*op, lv, rv).map_err(BcStop::Runtime)
            }
            BcExpr::Call(name, args) => {
                let mut eval_args = Vec::with_capacity(args.len());
                for a in args {
                    match a {
                        BcCallArg::Expr(e) => eval_args.push(EvalArg::Val(self.eval_expr(e)?)),
                        BcCallArg::Array(aname) => eval_args.push(EvalArg::ArraySlot(self.ensure_array_slot(aname))),
                    }
                }
                self.call_func(name, eval_args)
            }
        }
    }

    fn read_stdin_expr(&mut self) -> Result<BigDec, BcStop> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match self.sys.read_stdin(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    if line.len() >= self.max_input_bytes {
                        return Err(BcStop::Runtime(b"read() input exceeds budget"));
                    }
                    line.push(byte[0]);
                }
                Err(_) => return Err(BcStop::Runtime(b"read() I/O error")),
            }
        }
        let trimmed: &[u8] = match line.iter().position(|b| !b.is_ascii_whitespace()) {
            Some(s) => &line[s..],
            None => return Ok(BigDec::zero()),
        };
        let toks = lex_bc(trimmed).map_err(|_| b"read() syntax error".as_slice())?;
        let expr = {
            let mut parser = BcParser {
                toks: &toks,
                pos: 0,
                warn_ext: false,
                std_err: false,
                sys: self.sys,
                saw_std_error: false,
                depth: 0,
                max_depth: self.max_depth,
            };
            let e = parser.parse_expr().map_err(|_| b"read() syntax error".as_slice())?;
            parser.skip_seps();
            if parser.peek().is_some() {
                return Err(BcStop::Runtime(b"read() trailing tokens"));
            }
            e
        };
        self.eval_expr(&expr)
    }

    fn call_func(&mut self, name: &[u8], eval_args: Vec<EvalArg>) -> Result<BigDec, BcStop> {
        if name == b"read" && eval_args.is_empty() {
            return self.read_stdin_expr();
        }
        if eval_args.len() == 1 && let EvalArg::Val(ref v) = eval_args[0] {
            match name {
                b"sqrt" => return dec_sqrt(v, self.scale).ok_or(BcStop::Runtime(b"Square root of a negative number")),
                b"length" => return Ok(BigDec::from_i64(v.total_digits() as i64)),
                b"scale" => return Ok(BigDec::from_i64(v.scale as i64)),
                _ => {}
            }
        }
        if self.call_depth >= self.max_depth {
            return Err(BcStop::Runtime(b"Function call recursion limit exceeded"));
        }
        let func = self.funcs.get(name).cloned().ok_or(b"Function not defined".as_slice())?;
        if func.params.len() != eval_args.len() {
            return Err(BcStop::Runtime(b"Parameter number mismatch"));
        }

        let mut saved_vars = Vec::new();
        let mut saved_arrays = Vec::new();
        let mut new_slots = Vec::new();

        for (p, arg) in func.params.iter().zip(eval_args) {
            match (p, arg) {
                (BcParam::Scalar(pn), EvalArg::Val(v)) => {
                    saved_vars.push((pn.clone(), self.vars.insert(pn.clone(), v)));
                }
                (BcParam::ArrayVal(pn), EvalArg::ArraySlot(cs)) => {
                    saved_arrays.push((pn.clone(), self.array_env.get(pn).copied()));
                    let cloned = self.array_slots[cs].clone();
                    let ns = self.array_slots.len();
                    self.array_slots.push(cloned);
                    new_slots.push((pn.clone(), ns));
                }
                (BcParam::ArrayRef(pn), EvalArg::ArraySlot(cs)) => {
                    saved_arrays.push((pn.clone(), self.array_env.get(pn).copied()));
                    new_slots.push((pn.clone(), cs));
                }
                _ => return Err(BcStop::Runtime(b"Parameter type mismatch")),
            }
        }
        for (pn, slot) in new_slots {
            self.array_env.insert(pn, slot);
        }
        for a in &func.autos {
            match a {
                BcAuto::Scalar(an) => saved_vars.push((an.clone(), self.vars.insert(an.clone(), BigDec::zero()))),
                BcAuto::Array(an) => {
                    saved_arrays.push((an.clone(), self.array_env.get(an).copied()));
                    let ns = self.array_slots.len();
                    self.array_slots.push(BTreeMap::new());
                    self.array_env.insert(an.clone(), ns);
                }
            }
        }

        self.call_depth += 1;
        let exec_res = self.exec_stmt(&func.body);
        self.call_depth -= 1;

        for (k, old) in saved_vars.into_iter().rev() {
            if let Some(ov) = old { self.vars.insert(k, ov); } else { self.vars.remove(&k); }
        }
        for (k, old) in saved_arrays.into_iter().rev() {
            if let Some(os) = old { self.array_env.insert(k, os); } else { self.array_env.remove(&k); }
        }

        match exec_res? {
            Flow::Return(v) => Ok(v),
            _ => Ok(BigDec::zero()),
        }
    }

    fn exec_stmt(&mut self, stmt: &BcStmt) -> Result<Flow, BcStop> {
        self.tick()?;
        match stmt {
            BcStmt::Empty => Ok(Flow::None),
            BcStmt::Halt => Err(BcStop::Halt),
            BcStmt::Break => Ok(Flow::Break),
            BcStmt::Continue => Ok(Flow::Continue),
            BcStmt::Define(name, func) => {
                self.funcs.insert(name.clone(), Rc::clone(func));
                Ok(Flow::None)
            }
            BcStmt::Return(e) => {
                let v = match e { Some(ex) => self.eval_expr(ex)?, None => BigDec::zero() };
                Ok(Flow::Return(v))
            }
            BcStmt::Str(s) => { self.emit_str(s); Ok(Flow::None) }
            BcStmt::Print(args) => {
                for a in args {
                    match a {
                        BcPrintArg::Str(s) => self.emit_str(&unescape_bc_str(s)),
                        BcPrintArg::Expr(e) => {
                            let v = self.eval_expr(e)?;
                            self.last = v.clone();
                            self.emit_num(&v);
                        }
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::Expr(e) => {
                let suppress = matches!(e, BcExpr::Assign(..));
                let v = self.eval_expr(e)?;
                if !suppress {
                    self.last = v.clone();
                    self.emit_num(&v);
                    self.emit_char(b'\n', true);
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
            BcStmt::If(cond, tb, fb) => {
                if !self.eval_expr(cond)?.is_zero() {
                    self.exec_stmt(tb)
                } else if let Some(f) = fb {
                    self.exec_stmt(f)
                } else {
                    Ok(Flow::None)
                }
            }
            BcStmt::While(cond, body) => {
                while !self.eval_expr(cond)?.is_zero() {
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::For(init, cond, step, body) => {
                if let Some(ie) = init { self.eval_expr(ie)?; }
                loop {
                    if let Some(ce) = cond && self.eval_expr(ce)?.is_zero() {
                        break;
                    }
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                    if let Some(se) = step { self.eval_expr(se)?; }
                }
                Ok(Flow::None)
            }
        }
    }
}

fn unescape_bc_str(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            match s[i + 1] {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'q' | b'"' => out.push(b'"'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                c => { out.push(b'\\'); out.push(c); }
            }
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn read_bc_file_bounded(sys: &mut dyn Sys, path: &[u8], max_bytes: usize) -> Result<Vec<u8>, i32> {
    let fd = sys.openat_flags(
        rustbox_sys::AT_FDCWD,
        path,
        0,
        rustbox_sys::DD_O_NONBLOCK,
        0,
        true,
        false,
    )?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match sys.read_fd(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    let _ = sys.close_fd(fd);
                    return Err(27);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok(out)
}

fn run_bc_source_chunk(
    vm: &mut BcVm<'_>,
    src: &[u8],
    warn_ext: bool,
    std_err: bool,
    had_error: &mut bool,
) -> bool {
    let toks = match lex_bc(src) {
        Ok(t) => t,
        Err(line) => {
            emit_stderr(vm.sys, format!("(standard_in) {line}: syntax error\n").as_bytes());
            *had_error = true;
            return false;
        }
    };
    let stmts = {
        let mut parser = BcParser {
            toks: &toks,
            pos: 0,
            warn_ext,
            std_err,
            sys: vm.sys,
            saw_std_error: false,
            depth: 0,
            max_depth: vm.max_depth,
        };
        let res = parser.parse_top();
        if parser.saw_std_error {
            *had_error = true;
            return false;
        }
        match res {
            Ok(s) => s,
            Err(line) => {
                emit_stderr(vm.sys, format!("(standard_in) {line}: syntax error\n").as_bytes());
                *had_error = true;
                return false;
            }
        }
    };
    for st in stmts {
        match vm.exec_stmt(&st) {
            Err(BcStop::Halt) => return true,
            Ok(_) => {}
            Err(BcStop::Runtime(err)) => {
                let mut msg = b"Runtime error (func=(main), adr=3): ".to_vec();
                push_bytes!(msg, err, b'\n');
                emit_stderr(vm.sys, &msg);
                *had_error = true;
                return false;
            }
        }
    }
    false
}

pub fn run_bc_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut mathlib = false;
    let mut warn_ext = false;
    let mut std_err = false;
    let mut files: Vec<&[u8]> = Vec::new();
    let mut end_opts = false;

    for &a in args {
        if !end_opts && a == b"--" {
            end_opts = true;
            continue;
        }
        if !end_opts && (a == b"-h" || a == b"--help") {
            if let Err(c) = write_stdout_checked(sys, program_name, BC_HELP, 1) { return c; }
            return finish_stdout(sys, program_name, 0, 1);
        }
        if !end_opts && (a == b"-v" || a == b"--version") {
            if let Err(c) = write_stdout_checked(sys, program_name, BC_VERSION, 1) { return c; }
            return finish_stdout(sys, program_name, 0, 1);
        }
        if !end_opts && matches!(a, b"-q" | b"--quiet" | b"-i" | b"--interactive" | b"-c" | b"--compile") {
            continue;
        } else if !end_opts && (a == b"-l" || a == b"--mathlib") {
            mathlib = true;
        } else if !end_opts && (a == b"-w" || a == b"--warn") {
            warn_ext = true;
        } else if !end_opts && (a == b"-s" || a == b"--standard") {
            std_err = true;
        } else if !end_opts && a.starts_with(b"--") {
            let _ = write_stdout_checked(sys, program_name, BC_HELP, 1);
            let mut msg = b"bc: unrecognized option '".to_vec();
            push_bytes!(msg, a, b"'\n");
            emit_stderr(sys, &msg);
            return 1;
        } else if !end_opts && a.starts_with(b"-") && a.len() > 1 {
            for &ch in &a[1..] {
                match ch {
                    b'q' | b'i' | b'c' => {}
                    b'l' => mathlib = true,
                    b'w' => warn_ext = true,
                    b's' => std_err = true,
                    _ => {
                        let _ = write_stdout_checked(sys, program_name, BC_HELP, 1);
                        emit_stderr(sys, format!("bc: invalid option -- '{}'\n", ch as char).as_bytes());
                        return 1;
                    }
                }
            }
        } else {
            files.push(a);
        }
    }

    let budget = crate::security_gate::resource_budget_for_env(b"bc", sys);
    let max_depth = (budget.max_nesting as usize).clamp(4, 512);
    let max_input_bytes = (budget.max_item_bytes.min(16 * 1024 * 1024)) as usize;
    let max_num_bytes = (budget.max_item_bytes.min(1024 * 1024)).max(64) as usize;

    let lib_stmts = if mathlib {
        let lib_toks = lex_bc(BC_LIBMATH_B).unwrap_or_default();
        let mut parser = BcParser {
            toks: &lib_toks,
            pos: 0,
            warn_ext: false,
            std_err: false,
            sys,
            saw_std_error: false,
            depth: 0,
            max_depth: max_depth.max(64),
        };
        parser.parse_top().unwrap_or_default()
    } else {
        Vec::new()
    };

    let line_len = sys
        .env_var(b"BC_LINE_LENGTH")
        .and_then(|v| core::str::from_utf8(&v).ok().and_then(|s| s.trim().parse::<usize>().ok()))
        .map_or(70, |n| if n == 0 { 0 } else if n < 3 { 70 } else { n });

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
        out: Vec::new(),
        out_col: 0,
        line_len,
        std_only: std_err,
        call_depth: 0,
        eval_depth: 0,
        max_depth,
        max_num_bytes,
        max_input_bytes,
        steps: 0,
    };
    for st in lib_stmts {
        if let Err(BcStop::Halt) = vm.exec_stmt(&st) {
            break;
        }
    }
    vm.out.clear();
    vm.out_col = 0;

    let mut halted = false;
    let mut ran_stdin_file = false;
    let mut had_error = false;

    for f in files {
        let src = if f == b"-" {
            ran_stdin_file = true;
            match read_all_stdin(vm.sys) {
                Ok(d) if d.len() <= max_input_bytes => d,
                Ok(_) => {
                    emit_stderr(vm.sys, b"bc: input exceeds resource budget\n");
                    return 1;
                }
                Err(_) => return 1,
            }
        } else {
            match read_bc_file_bounded(vm.sys, f, max_input_bytes) {
                Ok(d) => d,
                Err(_) => return 1,
            }
        };
        if run_bc_source_chunk(&mut vm, &src, warn_ext, std_err, &mut had_error) {
            halted = true;
            break;
        }
    }

    if !halted && !ran_stdin_file {
        let stdin_src = match read_all_stdin(vm.sys) {
            Ok(d) if d.len() <= max_input_bytes => d,
            Ok(_) => {
                emit_stderr(vm.sys, b"bc: input exceeds resource budget\n");
                return 1;
            }
            Err(_) => return 1,
        };
        if !stdin_src.is_empty() {
            let _ = run_bc_source_chunk(&mut vm, &stdin_src, warn_ext, std_err, &mut had_error);
        }
    }

    let out = vm.out;
    if !out.is_empty() && let Err(c) = write_stdout_checked(sys, program_name, &out, 1) {
        return c;
    }
    finish_stdout(sys, program_name, if had_error { 1 } else { 0 }, 1)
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
    fn test_bc_hex_arrays_mathlib_and_kernel_timeconst() {
        let hex_script = br#"
obase=16
ibase=16
x=1A8F5C99605AE52
y=BB0B404
q=x/y
r=x%y
q; r; y*q+r
ibase=A
obase=10
q; r
"#;
        let (rc, out, err) = run_bc_script(&[], hex_script);
        assert_eq!((rc, err.as_str()), (0, ""));
        assert_eq!(out, "245A07AD\n147EB9E\n1A8F5C99605AE52\n609879981\n21490590\n");

        let ary = br#"
define m1(*a[], n) { auto i; for (i=0; i<n; i++) a[i] = i*i; }
m1(b[], 4); b[0]; b[1]; b[2]; b[3]
quit
"#;
        let (rc2, out2, err2) = run_bc_script(&[], ary);
        assert_eq!((rc2, err2.as_str()), (0, ""));
        assert_eq!(out2, "0\n0\n1\n4\n9\n");

        // Linux kernel/time/timeconst.bc core GCD + reciprocal mul/shift calculation for HZ=250
        let ktime = br#"
scale=0
define gcd(a, b) {
    auto t;
    while (b) { t = b; b = a % b; a = t; }
    return a;
}
define fmul(b, n, d) { return (2^b * n + d - 1) / d; }
hz = 250
g = gcd(hz, 1000)
fmul(32, 1000/g, hz/g)
quit
"#;
        let (rc3, out3, err3) = run_bc_script(&[], ktime);
        assert_eq!((rc3, err3.as_str()), (0, ""));
        assert_eq!(out3, "17179869184\n");

        // Transcendentals (-l)
        let lib = b"scale=10; e(1); s(.80); scale=20; a(1)*4\nquit\n";
        let (rc4, out4, err4) = run_bc_script(&[b"-l"], lib);
        assert_eq!((rc4, err4.as_str()), (0, ""));
        assert_eq!(out4, "2.7182818284\n.7173560909\n3.14159265358979323844\n");
    }

    #[test]
    fn halt_in_a_function_ends_the_enclosing_expression_and_program() {
        let program = br#"
define stop() { print "done"; halt; }
define outer(x) { return stop() + (x = 9); }
print "before ",outer(1),"after"
1/0
"#;
        assert_eq!(run_bc_script(&[], program), (0, "before done".into(), "".into()));
    }

    #[test]
    fn test_bc_timeconst_read_and_resource_budgets() {
        // Exact Linux Kbuild invocation pattern: `echo 250 | bc -q kernel/time/timeconst.bc`
        let mut sys = MockSys::default();
        sys.stdin = b"250\nGARBAGE_AFTER_QUIT_MUST_NOT_BE_PARSED\n".to_vec();
        sys.files.insert(
            b"timeconst.bc".to_vec(),
            br#"scale=0
define gcd(a, b) { auto t; while (b) { t = b; b = a % b; a = t; } return a; }
define fmul(b, n, d) { return (2^b * n + d - 1) / d; }
hz = read()
if (hz == 0) { print "zero\n"; halt; }
g = gcd(hz, 1000)
fmul(32, 1000/g, hz/g)
quit
"#
            .to_vec(),
        );
        assert_eq!(run_bc_applet(b"bc", &[b"-q", b"timeconst.bc"], &mut sys), 0);
        assert_eq!(sys.stdout, b"17179869184\n");
        assert!(sys.stderr.is_empty());

        // Huge exponentiation `2^1000000000` must fail closed immediately without OOM
        let (rc_pow, _, err_pow) = run_bc_script(&[b"-q"], b"2^1000000000\n");
        assert_eq!(rc_pow, 1);
        assert!(err_pow.contains("too large"), "stderr={err_pow}");

        // Deep nesting must obey RUSTBOX_MAX_NESTING
        let mut nest_sys = MockSys::default();
        nest_sys.env.push((b"RUSTBOX_MAX_NESTING".to_vec(), b"6".to_vec()));
        nest_sys.stdin = b"((((((((((1))))))))))\n".to_vec();
        assert_eq!(run_bc_applet(b"bc", &[b"-q"], &mut nest_sys), 1);
    }
}
