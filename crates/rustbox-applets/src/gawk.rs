// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::archive_net_awk::awk_substr_span;
use rustbox_core::regex_bre::{RegexSyntax, compile_regex};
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

// --- Lexer ---

#[derive(Clone, Debug, PartialEq)]
enum TokKind {
    Ident(Vec<u8>),
    Str(Vec<u8>),
    Regex(Vec<u8>),
    Num(Vec<u8>),
    Field(Option<Vec<u8>>), // `$` alone or `$N` / `$name` parsed carefully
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
}

#[derive(Clone, Debug)]
struct Tok {
    kind: TokKind,
    line: usize,
    col: usize,
}

fn parse_escaped(src: &[u8], i: &mut usize, delim: u8) -> Vec<u8> {
    let mut out = Vec::new();
    while *i < src.len() {
        let b = src[*i];
        if b == delim {
            *i += 1;
            return out;
        }
        if b == b'\\' && *i + 1 < src.len() {
            let nxt = src[*i + 1];
            match nxt {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'/' if delim == b'/' => out.push(b'/'),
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
                _ => {
                    if delim == b'/' {
                        out.push(b'\\');
                        out.push(nxt);
                    } else {
                        out.push(nxt);
                    }
                }
            }
            *i += 2;
        } else {
            out.push(b);
            *i += 1;
        }
    }
    out
}

fn tokenize(src: &[u8]) -> Vec<Tok> {
    let mut out: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize;

    let can_regex_follow = |prev: Option<&TokKind>| -> bool {
        !matches!(
            prev,
            Some(
                TokKind::Ident(_)
                    | TokKind::Num(_)
                    | TokKind::Str(_)
                    | TokKind::RParen
                    | TokKind::RBrack
                    | TokKind::PlusPlus
                    | TokKind::MinusMinus
            )
        )
    };

    while i < src.len() {
        let b = src[i];
        let col = i - line_start;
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
                i += 1;
            }
            continue;
        }
        if b == b'\n' {
            out.push(Tok { kind: TokKind::Newline, line, col });
            i += 1;
            line += 1;
            line_start = i;
            continue;
        }
        if b == b'@' && src[i..].starts_with(b"@load") {
            out.push(Tok { kind: TokKind::AtLoad, line, col });
            i += 5;
            continue;
        }
        if b == b'"' {
            i += 1;
            let s = parse_escaped(src, &mut i, b'"');
            out.push(Tok { kind: TokKind::Str(s), line, col });
            continue;
        }
        if b == b'/' && can_regex_follow(out.last().map(|t| &t.kind)) {
            i += 1;
            let r = parse_escaped(src, &mut i, b'/');
            out.push(Tok { kind: TokKind::Regex(r), line, col });
            continue;
        }
        if b.is_ascii_digit() || (b == b'.' && src.get(i + 1).is_some_and(|c| c.is_ascii_digit())) {
            let s = i;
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
            out.push(Tok { kind: TokKind::Num(src[s..i].to_vec()), line, col });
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
            out.push(Tok { kind, line, col });
            continue;
        }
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
                    _ => TokKind::Field(None),
                }
            }
        };
        out.push(Tok { kind, line, col });
    }
    out
}

// --- AST ---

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
    Var(Vec<u8>),
    Field(Box<Expr>),
    Idx(Vec<u8>, Vec<Expr>),
    Assign(Box<Expr>, Box<Expr>),
    OpAssign(Box<Expr>, u8, Box<Expr>),
    IncDec { target: Box<Expr>, inc: bool, post: bool },
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    InArr(Vec<Expr>, Vec<u8>),
    Match(Box<Expr>, Box<Expr>, bool),
    Cmp(u8, Box<Expr>, Box<Expr>),
    Concat(Box<Expr>, Box<Expr>),
    Bin(u8, Box<Expr>, Box<Expr>),
    Unary(u8, Box<Expr>),
    Call(Vec<u8>, Vec<Expr>),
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
    ForIn(Vec<u8>, Vec<u8>, Box<Stmt>),
    Break,
    Continue,
    Next,
    Nextfile,
    Exit(Option<Expr>),
    Return(Option<Expr>),
    Delete(Vec<u8>, Option<Vec<Expr>>),
}

struct Rule {
    is_begin: bool,
    is_end: bool,
    pattern: Option<Expr>,
    body: Stmt,
}

#[derive(Clone)]
struct AwkFunc {
    params: Vec<Vec<u8>>,
    body: Stmt,
}

struct Program {
    loads: Vec<(Vec<u8>, usize)>,
    funcs: BTreeMap<Vec<u8>, AwkFunc>,
    rules: Vec<Rule>,
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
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
                    let name = match self.peek_kind().cloned() {
                        Some(TokKind::Ident(n)) => {
                            self.pos += 1;
                            n
                        }
                        _ => return Err(self.err()),
                    };
                    self.expect(&TokKind::LParen)?;
                    let mut params = Vec::new();
                    while !matches!(self.peek_kind(), Some(TokKind::RParen)) {
                        if let Some(TokKind::Ident(p)) = self.peek_kind().cloned() {
                            self.pos += 1;
                            params.push(p);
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
                    prog.funcs.insert(name, AwkFunc { params, body });
                }
                TokKind::KwBegin => {
                    self.pos += 1;
                    self.skip_nls();
                    let body = self.parse_block()?;
                    prog.rules.push(Rule { is_begin: true, is_end: false, pattern: None, body });
                }
                TokKind::KwEnd => {
                    self.pos += 1;
                    self.skip_nls();
                    let body = self.parse_block()?;
                    prog.rules.push(Rule { is_begin: false, is_end: true, pattern: None, body });
                }
                TokKind::LBrace => {
                    let body = self.parse_block()?;
                    prog.rules.push(Rule { is_begin: false, is_end: false, pattern: None, body });
                }
                _ => {
                    let pat = self.parse_expr()?;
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
                    let v = var.clone();
                    let a = arr.clone();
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
                Ok(Stmt::Delete(arr, idx))
            }
            TokKind::KwPrint | TokKind::KwPrintf => {
                let is_printf = kind == TokKind::KwPrintf;
                self.pos += 1;
                let mut args = Vec::new();
                if !self.stmt_ends()
                    && !matches!(
                        self.peek_kind(),
                        Some(TokKind::Gt | TokKind::Append | TokKind::Pipe)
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
                return Ok(Expr::InArr(vec![l], arr));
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

    fn starts_expr(&self) -> bool {
        matches!(
            self.peek_kind(),
            Some(
                TokKind::Ident(_)
                    | TokKind::Str(_)
                    | TokKind::Num(_)
                    | TokKind::Regex(_)
                    | TokKind::LParen
                    | TokKind::Dollar
                    | TokKind::Bang
                    | TokKind::PlusPlus
                    | TokKind::MinusMinus
                    | TokKind::KwGetline
            )
        )
    }

    fn parse_getline_lval(&mut self) -> Result<Option<Box<Expr>>, (usize, usize)> {
        match self.peek_kind().cloned() {
            Some(TokKind::Ident(name))
                if self.toks.get(self.pos + 1).map(|t| &t.kind) != Some(&TokKind::LParen) =>
            {
                self.pos += 1;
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
                    Ok(Some(Box::new(Expr::Idx(name, ks))))
                } else {
                    Ok(Some(Box::new(Expr::Var(name))))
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
        while self.starts_expr() {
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

    fn parse_postfix(&mut self) -> Result<Expr, (usize, usize)> {
        let mut e = self.parse_primary()?;
        if matches!(self.peek_kind(), Some(TokKind::PlusPlus | TokKind::MinusMinus)) {
            let inc = self.peek_kind() == Some(&TokKind::PlusPlus);
            self.pos += 1;
            e = Expr::IncDec { target: Box::new(e), inc, post: true };
        }
        Ok(e)
    }

    fn parse_primary(&mut self) -> Result<Expr, (usize, usize)> {
        let Some(kind) = self.peek_kind().cloned() else {
            return Err(self.err());
        };
        match kind {
            TokKind::Num(raw) => {
                self.pos += 1;
                let f = core::str::from_utf8(&raw).ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                let bi = if raw.iter().all(|b| b.is_ascii_digit()) {
                    core::str::from_utf8(&raw).ok().and_then(|s| s.parse::<i128>().ok()).map(BigInt::from_i128)
                } else {
                    None
                };
                Ok(Expr::Num(f, bi))
            }
            TokKind::Str(s) => { self.pos += 1; Ok(Expr::Str(s)) }
            TokKind::Regex(r) => { self.pos += 1; Ok(Expr::Regex(r)) }
            TokKind::Dollar => {
                self.pos += 1;
                let inner = self.parse_postfix()?;
                Ok(Expr::Field(Box::new(inner)))
            }
            TokKind::LParen => {
                self.pos += 1;
                let e = self.parse_expr()?;
                self.expect(&TokKind::RParen)?;
                Ok(e)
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
                    Ok(Expr::Call(name, args))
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
                    Ok(Expr::Idx(name, ks))
                } else {
                    Ok(Expr::Var(name))
                }
            }
            _ => Err(self.err()),
        }
    }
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
    fn uninit() -> Self {
        Self { s: Vec::new(), n: 0.0, has_num: false, has_str: false, big: None }
    }
    fn num(n: f64) -> Self {
        Self { s: Vec::new(), n, has_num: true, has_str: false, big: None }
    }
    fn big_int(b: BigInt) -> Self {
        let n = b.to_f64();
        let s = b.to_bytes();
        Self { s, n, has_num: true, has_str: false, big: Some(b) }
    }
    fn str_bytes(s: Vec<u8>) -> Self {
        Self { s, n: 0.0, has_num: false, has_str: true, big: None }
    }
    fn field_str(s: Vec<u8>) -> Self {
        let trimmed = trim_ws(&s);
        let parsed = parse_prefix_num(trimmed);
        Self { s, n: parsed.unwrap_or(0.0), has_num: parsed.is_some(), has_str: true, big: None }
    }
    fn as_num(&self) -> f64 {
        if self.has_num {
            self.n
        } else {
            parse_leading_num(&self.s)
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
    fn as_str(&self, ofmt: &[u8]) -> Vec<u8> {
        if self.has_str {
            self.s.clone()
        } else if !self.has_num {
            Vec::new()
        } else if let Some(b) = &self.big {
            b.to_bytes()
        } else {
            format_awk_num(self.n, ofmt)
        }
    }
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
    core::str::from_utf8(s).ok()?.parse::<f64>().ok()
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
    core::str::from_utf8(&t[..end]).ok().and_then(|st| st.parse::<f64>().ok()).unwrap_or(0.0)
}

fn format_awk_num(n: f64, fmt: &[u8]) -> Vec<u8> {
    if !n.is_finite() {
        return if n.is_nan() { b"nan".to_vec() } else if n < 0.0 { b"-inf".to_vec() } else { b"inf".to_vec() };
    }
    if n == 0.0 {
        return b"0".to_vec();
    }
    if n == floor_f64(n) && n.abs() < 1e12 {
        return format!("{}", n as i64).into_bytes();
    }
    if !fmt.is_empty() && fmt != b"%.6g" && fmt != b"%g" && fmt.starts_with(b"%") {
        return format_printf(&[Val::str_bytes(fmt.to_vec()), Val::num(n)], b"%.6g");
    }
    // %.6g formatting
    let neg = n < 0.0;
    let abs = n.abs();
    let mut exp = 0i32;
    let mut m = abs;
    while m >= 10.0 {
        m /= 10.0;
        exp += 1;
    }
    while m > 0.0 && m < 1.0 {
        m *= 10.0;
        exp -= 1;
    }
    // Round m * 10^5 to 6 significant digits
    let scaled = floor_f64(m * 100000.0 + 0.5) as u64;
    let mut s = format!("{scaled}");
    if s.len() > 6 {
        s.pop();
        exp += 1;
    }
    let trimmed = s.trim_end_matches('0');
    let sig = if trimmed.is_empty() { "0" } else { trimmed };
    let mut out = Vec::new();
    if neg {
        out.push(b'-');
    }
    if exp < -4 || exp >= 6 {
        out.push(sig.as_bytes()[0]);
        if sig.len() > 1 {
            out.push(b'.');
            out.extend_from_slice(&sig.as_bytes()[1..]);
        }
        let sign = if exp < 0 { '-' } else { '+' };
        out.extend_from_slice(format!("e{sign}{:02}", exp.abs()).as_bytes());
    } else if exp < 0 {
        out.extend_from_slice(b"0.");
        for _ in 0..(-exp - 1) {
            out.push(b'0');
        }
        out.extend_from_slice(sig.as_bytes());
    } else {
        let int_digits = (exp + 1) as usize;
        if sig.len() <= int_digits {
            out.extend_from_slice(sig.as_bytes());
            for _ in 0..(int_digits - sig.len()) {
                out.push(b'0');
            }
        } else {
            out.extend_from_slice(&sig.as_bytes()[..int_digits]);
            out.push(b'.');
            out.extend_from_slice(&sig.as_bytes()[int_digits..]);
        }
    }
    out
}

fn format_printf(args: &[Val], ofmt: &[u8]) -> Vec<u8> {
    let Some(fmt_val) = args.first() else {
        return Vec::new();
    };
    let fmt = fmt_val.as_str(ofmt);
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut ai = 1usize;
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
        let mut zero_pad = false;
        let mut left_align = false;
        while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            if fmt[i] == b'-' {
                left_align = true;
            } else if fmt[i] == b'0' {
                zero_pad = true;
            }
            i += 1;
        }
        if left_align {
            zero_pad = false;
        }
        let mut width = 0usize;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            width = width * 10 + (fmt[i] - b'0') as usize;
            i += 1;
        }
        let mut prec: Option<usize> = None;
        if fmt.get(i) == Some(&b'.') {
            i += 1;
            let mut p = 0usize;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                p = p * 10 + (fmt[i] - b'0') as usize;
                i += 1;
            }
            prec = Some(p);
        }
        let spec = fmt.get(i).copied().unwrap_or(b's');
        if i < fmt.len() {
            i += 1;
        }
        let val = args.get(ai).cloned().unwrap_or_else(Val::uninit);
        ai += 1;
        let push_aligned = |dst: &mut Vec<u8>, bytes: &[u8], pad_ch: u8| {
            if left_align {
                dst.extend_from_slice(bytes);
                for _ in bytes.len()..width {
                    dst.push(b' ');
                }
            } else {
                for _ in bytes.len()..width {
                    dst.push(pad_ch);
                }
                dst.extend_from_slice(bytes);
            }
        };
        match spec {
            b's' => {
                let s = val.as_str(ofmt);
                let take = prec.map(|p| p.min(s.len())).unwrap_or(s.len());
                push_aligned(&mut out, &s[..take], b' ');
            }
            b'd' | b'i' => {
                let n = val.as_num() as i64;
                let s = format!("{n}");
                push_aligned(&mut out, s.as_bytes(), if zero_pad { b'0' } else { b' ' });
            }
            b'x' | b'X' => {
                let n = val.as_num() as u64;
                let s = if spec == b'x' { format!("{n:x}") } else { format!("{n:X}") };
                push_aligned(&mut out, s.as_bytes(), if zero_pad { b'0' } else { b' ' });
            }
            b'c' => {
                if val.has_num && !val.has_str {
                    out.push((val.n as u64 & 0xff) as u8);
                } else {
                    let s = val.as_str(ofmt);
                    out.push(s.first().copied().unwrap_or(0));
                }
            }
            b'f' | b'F' => {
                let p = prec.unwrap_or(6);
                let v = val.as_num();
                let neg = v < 0.0;
                let mut mult = 1.0f64;
                for _ in 0..p {
                    mult *= 10.0;
                }
                let scaled = floor_f64(v.abs() * mult + 0.5) as u64;
                let div = mult as u64;
                let ip = scaled / div;
                let fp = scaled % div;
                let mut s = if neg { b"-".to_vec() } else { Vec::new() };
                s.extend_from_slice(format!("{ip}").as_bytes());
                if p > 0 {
                    s.push(b'.');
                    let fstr = format!("{fp:0width$}", width = p);
                    s.extend_from_slice(fstr.as_bytes());
                }
                push_aligned(&mut out, &s, if zero_pad { b'0' } else { b' ' });
            }
            _ => out.extend_from_slice(&val.as_str(ofmt)),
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

    fn contains_key(&self, key: &[u8]) -> bool {
        self.get(key).is_some()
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

enum Flow {
    None,
    Break,
    Continue,
    Next,
    Nextfile,
    Return(Val),
    Exit(i32),
}

struct Vm<'a> {
    sys: &'a mut dyn Sys,
    vars: BTreeMap<Vec<u8>, Val>,
    arrays: BTreeMap<Vec<u8>, AwkArray>,
    funcs: BTreeMap<Vec<u8>, AwkFunc>,
    fields: Vec<Val>,
    raw_rec: Vec<u8>,
    fs: Vec<u8>,
    ofs: Vec<u8>,
    ors: Vec<u8>,
    ofmt: Vec<u8>,
    convfmt: Vec<u8>,
    subsep: Vec<u8>,
    rs: Vec<u8>,
    rstart: usize,
    rlength: isize,
    rand_seed: u64,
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
}

fn read_record_from(buf: &[u8], pos: &mut usize, rs: &[u8]) -> Option<Vec<u8>> {
    if *pos >= buf.len() {
        return None;
    }
    if rs.is_empty() {
        // Paragraph mode: skip leading newlines, read until blank line (\n\n) or EOF.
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
        let mut next_pos = end;
        while next_pos < buf.len() && buf[next_pos] == b'\n' {
            next_pos += 1;
        }
        *pos = next_pos;
        Some(buf[start..end].to_vec())
    } else if rs.len() == 1 {
        let delim = rs[0];
        let start = *pos;
        if let Some(rel) = buf[start..].iter().position(|&b| b == delim) {
            let end = start + rel;
            *pos = end + 1;
            Some(buf[start..end].to_vec())
        } else {
            *pos = buf.len();
            Some(buf[start..].to_vec())
        }
    } else {
        let start = *pos;
        if let Some((st, en)) = regex_search(&buf[start..], rs) {
            let end = start + st;
            *pos = start + en.max(st + 1);
            Some(buf[start..end].to_vec())
        } else {
            *pos = buf.len();
            Some(buf[start..].to_vec())
        }
    }
}

impl<'a> Vm<'a> {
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
            let mut parts = split_regex_bytes(rec, &self.fs);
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

    fn get_var(&self, name: &[u8]) -> Val {
        match name {
            b"NR" => Val::num(self.nr as f64),
            b"FNR" => Val::num(self.fnr as f64),
            b"NF" => Val::num(self.fields.len() as f64),
            b"FILENAME" => Val::str_bytes(self.filename.clone()),
            b"FS" => Val::str_bytes(self.fs.clone()),
            b"OFS" => Val::str_bytes(self.ofs.clone()),
            b"ORS" => Val::str_bytes(self.ors.clone()),
            b"OFMT" => Val::str_bytes(self.ofmt.clone()),
            b"CONVFMT" => Val::str_bytes(self.convfmt.clone()),
            b"SUBSEP" => Val::str_bytes(self.subsep.clone()),
            b"RS" => Val::str_bytes(self.rs.clone()),
            b"RSTART" => Val::num(self.rstart as f64),
            b"RLENGTH" => Val::num(self.rlength as f64),
            _ => self.vars.get(name).cloned().unwrap_or_else(Val::uninit),
        }
    }

    fn set_var(&mut self, name: &[u8], val: Val) {
        match name {
            b"FS" => self.fs = val.as_str(&self.convfmt),
            b"OFS" => self.ofs = val.as_str(&self.convfmt),
            b"ORS" => self.ors = val.as_str(&self.convfmt),
            b"OFMT" => self.ofmt = val.as_str(&self.convfmt),
            b"CONVFMT" => self.convfmt = val.as_str(&self.convfmt),
            b"SUBSEP" => self.subsep = val.as_str(&self.convfmt),
            b"RS" => self.rs = val.as_str(&self.convfmt),
            b"RSTART" => self.rstart = val.as_num().max(0.0) as usize,
            b"RLENGTH" => self.rlength = val.as_num() as isize,
            _ => {
                self.vars.insert(name.to_vec(), val);
            }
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

    fn eval(&mut self, e: &Expr) -> Val {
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
                let target = self.raw_rec.clone();
                Val::num(if regex_search(&target, r).is_some() { 1.0 } else { 0.0 })
            }
            Expr::Var(n) => self.get_var(n),
            Expr::Field(idx_e) => {
                let idx = self.eval(idx_e).as_num() as isize;
                if idx <= 0 {
                    Val::field_str(self.raw_rec.clone())
                } else {
                    self.fields.get((idx - 1) as usize).cloned().unwrap_or_else(Val::uninit)
                }
            }
            Expr::Idx(arr, ks) => {
                let mut key = Vec::new();
                for (i, ke) in ks.iter().enumerate() {
                    if i > 0 {
                        key.extend_from_slice(&self.subsep);
                    }
                    let kv = self.eval(ke);
                    key.extend_from_slice(&kv.as_str(&self.convfmt));
                }
                self.arrays
                    .get(arr)
                    .and_then(|m| m.get(&key))
                    .cloned()
                    .unwrap_or_else(Val::uninit)
            }
            Expr::Assign(lhs, rhs) => {
                let v = self.eval(rhs);
                self.assign_lval(lhs, v.clone());
                v
            }
            Expr::OpAssign(lhs, op, rhs) => {
                let cur = self.eval(lhs);
                let rv = self.eval(rhs);
                let nv = self.eval_bin(*op, cur, rv);
                self.assign_lval(lhs, nv.clone());
                nv
            }
            Expr::IncDec { target, inc, post } => {
                let cur = self.eval(target);
                let cnum = cur.as_num();
                let nv = Val::num(if *inc { cnum + 1.0 } else { cnum - 1.0 });
                self.assign_lval(target, nv.clone());
                if *post { cur } else { nv }
            }
            Expr::Cond(c, t, f) => {
                if self.eval(c).is_true() { self.eval(t) } else { self.eval(f) }
            }
            Expr::Or(l, r) => Val::num(if self.eval(l).is_true() || self.eval(r).is_true() { 1.0 } else { 0.0 }),
            Expr::And(l, r) => Val::num(if self.eval(l).is_true() && self.eval(r).is_true() { 1.0 } else { 0.0 }),
            Expr::InArr(ks, arr) => {
                let k = self.join_keys(ks);
                let hit = self.arrays.get(arr).is_some_and(|m| m.contains_key(&k));
                Val::num(if hit { 1.0 } else { 0.0 })
            }
            Expr::Match(l, r, neg) => {
                let lv = self.eval(l).as_str(&self.ofmt);
                let pat = match r.as_ref() {
                    Expr::Regex(p) => p.clone(),
                    other => self.eval(other).as_str(&self.ofmt),
                };
                let hit = regex_search(&lv, &pat).is_some();
                Val::num(if hit ^ *neg { 1.0 } else { 0.0 })
            }
            Expr::Cmp(op, l, r) => {
                let lv = self.eval(l);
                let rv = self.eval(r);
                let ord = if (lv.has_num && !lv.has_str) || (rv.has_num && !rv.has_str) {
                    lv.as_num().partial_cmp(&rv.as_num()).unwrap_or(core::cmp::Ordering::Equal)
                } else {
                    lv.as_str(&self.convfmt).cmp(&rv.as_str(&self.convfmt))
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
            Expr::Call(name, args) => self.call_fn(name, args),
            Expr::Getline { var, source } => {
                let rec_opt: Result<Option<Vec<u8>>, ()> = match source {
                    GetlineSource::Current => {
                        let rs = self.rs.clone();
                        let r = read_record_from(&self.cur_stream, &mut self.cur_pos, &rs);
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
                        let rs = self.rs.clone();
                        let entry = self.files_in.get_mut(&fname).unwrap();
                        Ok(read_record_from(&entry.0, &mut entry.1, &rs))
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
                        let rs = self.rs.clone();
                        let entry = self.pipes_in.get_mut(&cmd).unwrap();
                        Ok(read_record_from(&entry.0, &mut entry.1, &rs))
                    }
                };
                match rec_opt {
                    Err(()) => Val::num(-1.0),
                    Ok(None) => Val::num(0.0),
                    Ok(Some(rec)) => {
                        if let Some(target) = var {
                            self.assign_lval(target, Val::field_str(rec));
                        } else {
                            self.set_record(&rec);
                        }
                        Val::num(1.0)
                    }
                }
            }
        }
    }

    fn assign_lval(&mut self, lhs: &Expr, v: Val) {
        match lhs {
            Expr::Var(n) => self.set_var(n, v),
            Expr::Idx(arr, ks) => {
                let mut key = Vec::new();
                for (i, ke) in ks.iter().enumerate() {
                    if i > 0 {
                        key.extend_from_slice(&self.subsep);
                    }
                    let kv = self.eval(ke);
                    key.extend_from_slice(&kv.as_str(&self.convfmt));
                }
                self.arrays.entry(arr.clone()).or_default().insert(key, v);
            }
            Expr::Field(idx_e) => {
                let idx = self.eval(idx_e).as_num() as isize;
                if idx <= 0 {
                    let s = v.as_str(&self.ofmt);
                    self.set_record(&s);
                } else {
                    let pos = (idx - 1) as usize;
                    if pos >= self.fields.len() {
                        self.fields.resize(pos + 1, Val::str_bytes(Vec::new()));
                    }
                    self.fields[pos] = v;
                    self.rebuild_rec();
                }
            }
            _ => {}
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

    fn call_fn(&mut self, name: &[u8], arg_exprs: &[Expr]) -> Val {
        match name {
            b"sub" | b"gsub" => {
                let global = name == b"gsub";
                let pat = match arg_exprs.first() {
                    Some(Expr::Regex(p)) => p.clone(),
                    Some(e) => self.eval(e).as_str(&self.ofmt),
                    None => Vec::new(),
                };
                let repl = arg_exprs.get(1).map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let target_expr = arg_exprs.get(2);
                let cur_s = match target_expr {
                    Some(te) => self.eval(te).as_str(&self.ofmt),
                    None => self.raw_rec.clone(),
                };
                let (cnt, replaced) = regex_subst(&cur_s, &pat, &repl, global);
                if let Some(te) = target_expr {
                    self.assign_lval(te, Val::str_bytes(replaced));
                } else {
                    self.set_record(&replaced);
                }
                return Val::num(cnt as f64);
            }
            b"split" => {
                let s = arg_exprs.first().map(|e| self.eval(e).as_str(&self.ofmt)).unwrap_or_default();
                let arr_name = match arg_exprs.get(1) {
                    Some(Expr::Var(a)) => a.clone(),
                    _ => return Val::num(0.0),
                };
                let sep = match arg_exprs.get(2) {
                    Some(Expr::Regex(p)) => p.clone(),
                    Some(e) => self.eval(e).as_str(&self.ofmt),
                    None => self.fs.clone(),
                };
                let parts = split_regex_bytes(&s, &sep);
                let n = parts.len();
                let map = self.arrays.entry(arr_name).or_default();
                map.clear();
                for (i, p) in parts.into_iter().enumerate() {
                    map.insert(format!("{}", i + 1).into_bytes(), Val::field_str(p));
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
                let caps = regex_search_caps(&s, &pat);
                if let Some(Expr::Var(arr)) = arg_exprs.get(2) {
                    let map = self.arrays.entry(arr.clone()).or_default();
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
            _ => {}
        }

        let mut args = Vec::with_capacity(arg_exprs.len());
        for a in arg_exprs {
            args.push(self.eval(a));
        }

        match name {
            b"length" => {
                let s = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_else(|| self.raw_rec.clone());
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
            b"int" => return Val::num(floor_f64(args.first().map(|v| v.as_num()).unwrap_or(0.0))),
            b"sqrt" => return Val::num(sqrt_f64(args.first().map(|v| v.as_num()).unwrap_or(0.0))),
            b"exp" => return Val::num(exp_f64(args.first().map(|v| v.as_num()).unwrap_or(0.0))),
            b"log" => return Val::num(ln_f64(args.first().map(|v| v.as_num()).unwrap_or(0.0))),
            b"sin" => return Val::num(sin_f64(args.first().map(|v| v.as_num()).unwrap_or(0.0))),
            b"cos" => return Val::num(cos_f64(args.first().map(|v| v.as_num()).unwrap_or(0.0))),
            b"atan2" => {
                let y = args.first().map(|v| v.as_num()).unwrap_or(0.0);
                let x = args.get(1).map(|v| v.as_num()).unwrap_or(0.0);
                return Val::num(atan2_f64(y, x));
            }
            b"rand" => {
                let mut x = self.rand_seed;
                if x == 0 {
                    x = 0x9e37_79b9_7f4a_7c15;
                }
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.rand_seed = x;
                let u = ((x.wrapping_mul(0x2545_f491_4f6c_dd1d)) >> 11) as f64 / ((1u64 << 53) as f64);
                return Val::num(u);
            }
            b"srand" => {
                let old = self.rand_seed as f64;
                let new_seed = match args.first() {
                    Some(v) => v.as_num() as u64,
                    None => self.sys.clock_realtime_sec().unwrap_or(1) as u64,
                };
                self.rand_seed = if new_seed == 0 { 1 } else { new_seed };
                return Val::num(old);
            }
            b"tolower" => {
                let mut s = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                s.make_ascii_lowercase();
                return Val::str_bytes(s);
            }
            b"toupper" => {
                let mut s = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                s.make_ascii_uppercase();
                return Val::str_bytes(s);
            }
            b"substr" => {
                let s = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let pos = (args.get(1).map(|v| v.as_num()).unwrap_or(1.0).max(0.0)) as usize;
                let rlen = args.get(2).map(|v| v.as_num().max(0.0) as usize).unwrap_or(s.len());
                let (off, take) = awk_substr_span(pos, rlen, s.len());
                return Val::str_bytes(s[off..off + take].to_vec());
            }
            b"index" => {
                let hay = args.first().map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                let ned = args.get(1).map(|v| v.as_str(&self.convfmt)).unwrap_or_default();
                if ned.is_empty() {
                    return Val::num(1.0);
                }
                let idx = hay.windows(ned.len()).position(|w| w == ned.as_slice()).map(|p| p + 1).unwrap_or(0);
                return Val::num(idx as f64);
            }
            b"sprintf" => return Val::str_bytes(format_printf(&args, &self.convfmt)),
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
                return Val::num(rc as f64);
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
                return Val::num(0.0);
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
                return Val::num(0.0);
            }
            b"ord" if self.ordchr_enabled => {
                let s = args.first().map(|v| v.as_str(&self.ofmt)).unwrap_or_default();
                return Val::num(s.first().copied().unwrap_or(0) as f64);
            }
            b"chr" if self.ordchr_enabled => {
                let ch = args.first().map(|v| v.as_num() as u8).unwrap_or(0);
                return Val::str_bytes(vec![ch]);
            }
            _ => {}
        }

        let Some(f) = self.funcs.get(name).cloned() else {
            return Val::uninit();
        };
        let mut saved = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            saved.push((p.clone(), self.vars.get(p).cloned()));
            let val = args.get(idx).cloned().unwrap_or_else(Val::uninit);
            self.vars.insert(p.clone(), val);
        }
        let ret = match self.exec(&f.body) {
            Flow::Return(v) => v,
            _ => Val::uninit(),
        };
        for (p, old) in saved {
            if let Some(ov) = old {
                self.vars.insert(p, ov);
            } else {
                self.vars.remove(&p);
            }
        }
        ret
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
        match stmt {
            Stmt::Empty => Flow::None,
            Stmt::Block(list) => {
                for s in list {
                    match self.exec(s) {
                        Flow::None => {}
                        other => return other,
                    }
                }
                Flow::None
            }
            Stmt::Expr(e) => {
                let _ = self.eval(e);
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
                }
                let bytes = format_printf(&vals, &self.ofmt);
                self.emit_to_redir(redir, &bytes);
                Flow::None
            }
            Stmt::If(c, tb, fb) => {
                if self.eval(c).is_true() {
                    self.exec(tb)
                } else if let Some(else_s) = fb {
                    self.exec(else_s)
                } else {
                    Flow::None
                }
            }
            Stmt::While(c, body) => {
                while self.eval(c).is_true() {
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
                }
                Flow::None
            }
            Stmt::For(init, cond, step, body) => {
                if let Some(ie) = init {
                    let _ = self.eval(ie);
                }
                loop {
                    if let Some(ce) = cond {
                        if !self.eval(ce).is_true() {
                            break;
                        }
                    }
                    match self.exec(body) {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                    if let Some(se) = step {
                        let _ = self.eval(se);
                    }
                }
                Flow::None
            }
            Stmt::ForIn(var, arr, body) => {
                let mut keys: Vec<Vec<u8>> = self
                    .arrays
                    .get(arr)
                    .map(|m| m.keys())
                    .unwrap_or_default();
                let sort_mode = self
                    .arrays
                    .get(b"PROCINFO".as_slice())
                    .and_then(|m| m.get(b"sorted_in".as_slice()))
                    .map(|v| v.as_str(&self.ofmt))
                    .unwrap_or_default();
                if sort_mode == b"@ind_str_asc" {
                    keys.sort();
                } else if sort_mode == b"@ind_str_desc" {
                    keys.sort_by(|a, b| b.cmp(a));
                }
                for k in keys {
                    self.set_var(var, Val::str_bytes(k));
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
                let code = e.as_ref().map(|ex| self.eval(ex).as_num() as i32).unwrap_or(0);
                Flow::Exit(code)
            }
            Stmt::Return(e) => {
                let v = e.as_ref().map(|ex| self.eval(ex)).unwrap_or_else(Val::uninit);
                Flow::Return(v)
            }
            Stmt::Delete(arr, idx) => {
                if let Some(ks) = idx {
                    let k = self.join_keys(ks);
                    if let Some(m) = self.arrays.get_mut(arr) {
                        m.remove(&k);
                    }
                } else {
                    self.arrays.remove(arr);
                }
                Flow::None
            }
        }
    }
}

fn regex_search(hay: &[u8], pat: &[u8]) -> Option<(usize, usize)> {
    let re = compile_regex(pat, RegexSyntax::PosixExtendedNewline).ok()?;
    let (st, en, _) = re.find_next_captures(hay, 0, true)?;
    Some((st, en))
}

fn regex_search_caps(hay: &[u8], pat: &[u8]) -> Option<Vec<Option<(usize, usize)>>> {
    let re = compile_regex(pat, RegexSyntax::PosixExtendedNewline).ok()?;
    let (st, en, mut caps) = re.find_next_captures(hay, 0, true)?;
    caps.insert(0, Some((st, en)));
    Some(caps)
}

fn regex_subst(hay: &[u8], pat: &[u8], repl: &[u8], global: bool) -> (usize, Vec<u8>) {
    let Ok(re) = compile_regex(pat, RegexSyntax::PosixExtendedNewline) else {
        return (0, hay.to_vec());
    };
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos <= hay.len() {
        let Some((st, en, _)) = re.find_next_captures(hay, pos, true) else {
            break;
        };
        out.extend_from_slice(&hay[pos..st]);
        for &b in repl {
            if b == b'&' {
                out.extend_from_slice(&hay[st..en]);
            } else {
                out.push(b);
            }
        }
        count += 1;
        if !global {
            out.extend_from_slice(&hay[en..]);
            return (count, out);
        }
        pos = if en == st {
            if st < hay.len() {
                out.push(hay[st]);
                st + 1
            } else {
                break;
            }
        } else {
            en
        };
    }
    out.extend_from_slice(&hay[pos..]);
    (count, out)
}

fn split_regex_bytes(s: &[u8], sep: &[u8]) -> Vec<Vec<u8>> {
    if s.is_empty() {
        return Vec::new();
    }
    if sep == b" " {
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
    let Ok(re) = compile_regex(sep, RegexSyntax::PosixExtendedNewline) else {
        return vec![s.to_vec()];
    };
    let mut res = Vec::new();
    let mut pos = 0usize;
    while pos <= s.len() {
        let Some((st, en, _)) = re.find_next_captures(s, pos, true) else {
            res.push(s[pos..].to_vec());
            break;
        };
        if en == st {
            pos += 1;
            continue;
        }
        res.push(s[pos..st].to_vec());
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
        } else if !end_opts
            && (a == b"-P"
                || a == b"--posix"
                || a == b"-c"
                || a == b"--traditional"
                || a.starts_with(b"-L")
                || a.starts_with(b"--lint"))
        {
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
    for pf in prog_files {
        match read_awk_prog_file(sys, &pf) {
            Ok(d) => {
                full_src.extend_from_slice(&d);
                full_src.push(b'\n');
            }
            Err(_) => {
                let mut msg = format!(
                    "{}: fatal: can't open source file `",
                    String::from_utf8_lossy(prog)
                )
                .into_bytes();
                msg.extend_from_slice(&pf);
                msg.extend_from_slice(b"' for reading: No such file or directory\n");
                emit_stderr(sys, &msg);
                return 2;
            }
        }
    }
    for s in sources {
        full_src.extend_from_slice(&s);
        full_src.push(b'\n');
    }

    let mut input_files = Vec::new();
    if full_src.is_empty() {
        if let Some(first) = rest_operands.first() {
            full_src = first.clone();
            input_files.extend_from_slice(&rest_operands[1..]);
        }
    } else {
        input_files = rest_operands;
    }

    let toks = tokenize(&full_src);
    let parsed = {
        let mut p = Parser { toks: &toks, pos: 0 };
        p.parse_program()
    };
    let program = match parsed {
        Ok(p) => p,
        Err((err_line, err_col)) => {
            let src_line = full_src
                .split(|&b| b == b'\n')
                .nth(err_line.saturating_sub(1))
                .unwrap_or(b"");
            let mut msg = format!("{}: cmd. line:{err_line}: ", String::from_utf8_lossy(prog)).into_bytes();
            msg.extend_from_slice(src_line);
            msg.push(b'\n');
            msg.extend_from_slice(format!("{}: cmd. line:{err_line}: ", String::from_utf8_lossy(prog)).as_bytes());
            for _ in 0..err_col {
                msg.push(b' ');
            }
            msg.extend_from_slice(b"^ syntax error\n");
            emit_stderr(sys, &msg);
            return 1;
        }
    };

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
            let mut msg = format!("{}: cmd. line:1: error: cannot open shared library `", String::from_utf8_lossy(prog)).into_bytes();
            msg.extend_from_slice(ext);
            msg.extend_from_slice(b"' for reading: No such file or directory\n");
            emit_stderr(sys, &msg);
            return 1;
        }
        if ext == b"ordchr" {
            ordchr_enabled = true;
        }
    }

    let mut vm = Vm {
        sys,
        vars: BTreeMap::new(),
        arrays: BTreeMap::new(),
        funcs: program.funcs,
        fields: Vec::new(),
        raw_rec: Vec::new(),
        fs,
        ofs: b" ".to_vec(),
        ors: b"\n".to_vec(),
        ofmt: b"%.6g".to_vec(),
        convfmt: b"%.6g".to_vec(),
        subsep: vec![0x1c],
        rs: b"\n".to_vec(),
        rstart: 0,
        rlength: -1,
        rand_seed: 1,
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
    };

    {
        let argv_map = vm.arrays.entry(b"ARGV".to_vec()).or_default();
        argv_map.insert(b"0".to_vec(), Val::str_bytes(short_prog.to_vec()));
        for (idx, op) in input_files.iter().enumerate() {
            argv_map.insert(format!("{}", idx + 1).into_bytes(), Val::field_str(op.clone()));
        }
        vm.set_var(b"ARGC", Val::num((1 + input_files.len()) as f64));
    }

    {
        let envs = vm.sys.env_vars();
        let env_map = vm.arrays.entry(b"ENVIRON".to_vec()).or_default();
        for (k, v) in envs {
            env_map.insert(k, Val::field_str(v));
        }
    }

    for (k, v) in assigns {
        let val = Val::field_str(v);
        vm.set_var(&k, val);
    }

    let mut exit_code: Option<i32> = None;
    for r in program.rules.iter().filter(|r| r.is_begin) {
        if let Flow::Exit(c) = vm.exec(&r.body) {
            exit_code = Some(c);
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

    let has_main = program.rules.iter().any(|r| !r.is_begin && !r.is_end);
    let reads_input = has_main || program.rules.iter().any(|r| r.is_end);
    let mut saw_file_operand = false;
    let mut io_err = false;
    if exit_code.is_none() {
        'operand_loop: for op in &input_files {
            if let Some((k, v)) = split_assign(op) {
                vm.set_var(k, Val::field_str(v.to_vec()));
                continue;
            }
            saw_file_operand = true;
            if !reads_input {
                continue;
            }
            let data = if op == b"-" {
                read_stdin_bytes(vm.sys)
            } else {
                match vm.sys.read_file(op) {
                    Ok(d) => d,
                    Err(_) => {
                        let msg = format!(
                            "{}: fatal: cannot open file `{}' for reading\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(op)
                        );
                        emit_stderr(vm.sys, msg.as_bytes());
                        io_err = true;
                        break 'operand_loop;
                    }
                }
            };
            vm.filename = op.clone();
            vm.fnr = 0;
            vm.cur_stream = data;
            vm.cur_pos = 0;
            loop {
                let rs = vm.rs.clone();
                let Some(rec) = read_record_from(&vm.cur_stream, &mut vm.cur_pos, &rs) else {
                    break;
                };
                vm.nr += 1;
                vm.fnr += 1;
                vm.set_record(&rec);
                for r in program.rules.iter().filter(|r| !r.is_begin && !r.is_end) {
                    let matched = match &r.pattern {
                        None => true,
                        Some(p) => vm.eval(p).is_true(),
                    };
                    if matched {
                        match vm.exec(&r.body) {
                            Flow::Next => break,
                            Flow::Nextfile => continue 'operand_loop,
                            Flow::Exit(c) => {
                                exit_code = Some(c);
                                break 'operand_loop;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if reads_input && !saw_file_operand && exit_code.is_none() {
            let data = read_stdin_bytes(vm.sys);
            vm.filename = b"-".to_vec();
            vm.fnr = 0;
            vm.cur_stream = data;
            vm.cur_pos = 0;
            'stdin_loop: loop {
                let rs = vm.rs.clone();
                let Some(rec) = read_record_from(&vm.cur_stream, &mut vm.cur_pos, &rs) else {
                    break;
                };
                vm.nr += 1;
                vm.fnr += 1;
                vm.set_record(&rec);
                for r in program.rules.iter().filter(|r| !r.is_begin && !r.is_end) {
                    let matched = match &r.pattern {
                        None => true,
                        Some(p) => vm.eval(p).is_true(),
                    };
                    if matched {
                        match vm.exec(&r.body) {
                            Flow::Next => break,
                            Flow::Nextfile => break 'stdin_loop,
                            Flow::Exit(c) => {
                                exit_code = Some(c);
                                break 'stdin_loop;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    if !io_err {
        for r in program.rules.iter().filter(|r| r.is_end) {
            if let Flow::Exit(c) = vm.exec(&r.body) {
                exit_code = Some(c);
                break;
            }
        }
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
