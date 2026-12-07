// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `jq` JSON processor, filter compiler, and evaluator.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::base64::{Base64Decoder, encode_raw as b64_encode_raw};
use rustbox_core::diag::format_error;
use rustbox_core::regex_bre::{RegexSyntax, compile_regex_icase};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, read_all_stdin, write_stdout_checked};

const MAX_JSON_DEPTH: usize = 256;
const MAX_AST_DEPTH: usize = 256;

const JQ_HELP: &[u8] = b"jq - commandline JSON processor [rustbox]\n\
Usage: jq [options] <jq filter> [file...]\n\
\n\
  -c, --compact-output      compact instead of pretty-printed output\n\
  -n, --null-input          use 'null' as the single input value\n\
  -e, --exit-status         set exit status code based on output\n\
  -s, --slurp               read (slurp) all inputs into an array\n\
  -R, --raw-input           read each line as string instead of JSON\n\
  -r, --raw-output          output raw strings, not JSON texts\n\
  -j, --join-output         like -r, without newlines between outputs\n\
  -S, --sort-keys           sort keys of objects on output\n\
      --tab                 use tabs for indentation\n\
      --indent n            use n spaces for indentation (max 8)\n\
  -f, --from-file filename  read filter from file\n\
      --arg name value      set variable $name to string value\n\
      --argjson name value  set variable $name to JSON value\n\
  -M, --monochrome-output   output without color\n\
  -C, --color-output        output with color\n\
  -h, --help                show help and exit\n\
  -V, --version             show version and exit\n";

const JQ_VERSION: &[u8] = b"jq-1.7 (rustbox)\n";

// ---------- Pure no_std float helpers ----------

#[inline]
fn abs_f64(x: f64) -> f64 {
    if x < 0.0 { -x } else { x }
}

#[inline]
fn floor_f64(x: f64) -> f64 {
    if !x.is_finite() || abs_f64(x) >= 4_503_599_627_370_496.0 {
        return x;
    }
    let i = x as i64;
    let f = i as f64;
    if x < f { f - 1.0 } else { f }
}

#[inline]
fn ceil_f64(x: f64) -> f64 {
    if !x.is_finite() || abs_f64(x) >= 4_503_599_627_370_496.0 {
        return x;
    }
    let i = x as i64;
    let f = i as f64;
    if x > f { f + 1.0 } else { f }
}

#[inline]
fn round_f64(x: f64) -> f64 {
    if !x.is_finite() || abs_f64(x) >= 4_503_599_627_370_496.0 {
        return x;
    }
    if x >= 0.0 {
        floor_f64(x + 0.5)
    } else {
        ceil_f64(x - 0.5)
    }
}

#[inline]
fn trunc_f64(x: f64) -> f64 {
    if !x.is_finite() || abs_f64(x) >= 4_503_599_627_370_496.0 {
        return x;
    }
    (x as i64) as f64
}

// ---------- JSON Value & Stream Parser ----------

#[derive(Clone, Debug, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    fn type_name(&self) -> &'static str {
        match self {
            JVal::Null => "null",
            JVal::Bool(_) => "boolean",
            JVal::Num(_) => "number",
            JVal::Str(_) => "string",
            JVal::Arr(_) => "array",
            JVal::Obj(_) => "object",
        }
    }

    fn is_truthy(&self) -> bool {
        !matches!(self, JVal::Null | JVal::Bool(false))
    }

    fn cmp_jq(&self, other: &JVal) -> core::cmp::Ordering {
        use core::cmp::Ordering;
        let rank = |v: &JVal| -> u8 {
            match v {
                JVal::Null => 0,
                JVal::Bool(false) => 1,
                JVal::Bool(true) => 2,
                JVal::Num(_) => 3,
                JVal::Str(_) => 4,
                JVal::Arr(_) => 5,
                JVal::Obj(_) => 6,
            }
        };
        let ra = rank(self);
        let rb = rank(other);
        if ra != rb {
            return ra.cmp(&rb);
        }
        match (self, other) {
            (JVal::Null, JVal::Null) | (JVal::Bool(_), JVal::Bool(_)) => Ordering::Equal,
            (JVal::Num(a), JVal::Num(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (JVal::Str(a), JVal::Str(b)) => a.cmp(b),
            (JVal::Arr(a), JVal::Arr(b)) => {
                for (x, y) in a.iter().zip(b.iter()) {
                    let c = x.cmp_jq(y);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                a.len().cmp(&b.len())
            }
            (JVal::Obj(a), JVal::Obj(b)) => {
                let mut ka: Vec<&str> = a.iter().map(|(k, _)| k.as_str()).collect();
                let mut kb: Vec<&str> = b.iter().map(|(k, _)| k.as_str()).collect();
                ka.sort();
                kb.sort();
                let kc = ka.cmp(&kb);
                if kc != Ordering::Equal {
                    return kc;
                }
                for k in ka {
                    let va = a.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v);
                    let vb = b.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v);
                    if let (Some(x), Some(y)) = (va, vb) {
                        let vc = x.cmp_jq(y);
                        if vc != Ordering::Equal {
                            return vc;
                        }
                    }
                }
                Ordering::Equal
            }
            _ => Ordering::Equal,
        }
    }

    fn obj_get(&self, key: &str) -> Option<&JVal> {
        let JVal::Obj(entries) = self else {
            return None;
        };
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn obj_set(&mut self, key: String, val: JVal) {
        let JVal::Obj(entries) = self else {
            return;
        };
        if let Some(slot) = entries.iter_mut().rev().find(|(k, _)| *k == key) {
            slot.1 = val;
        } else {
            entries.push((key, val));
        }
    }
}

struct JsonParser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a [u8]) -> Self {
        Self { s, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.s.len() && matches!(self.s[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".into());
        }
        self.skip_ws();
        if self.pos >= self.s.len() {
            return Err("unexpected end of JSON input".into());
        }
        match self.s[self.pos] {
            b'n' => {
                if self.s[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JVal::Null)
                } else {
                    Err("invalid literal".into())
                }
            }
            b't' => {
                if self.s[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JVal::Bool(true))
                } else {
                    Err("invalid literal".into())
                }
            }
            b'f' => {
                if self.s[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JVal::Bool(false))
                } else {
                    Err("invalid literal".into())
                }
            }
            b'"' => self.parse_string().map(JVal::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            c => Err(format!("unexpected byte '{}'", c as char)),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.s.len() {
            return Err("truncated \\uXXXX escape".into());
        }
        let hex = core::str::from_utf8(&self.s[self.pos..self.pos + 4])
            .map_err(|_| "invalid hex escape".to_string())?;
        let val = u16::from_str_radix(hex, 16).map_err(|_| "invalid hex escape".to_string())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.pos >= self.s.len() || self.s[self.pos] != b'"' {
            return Err("expected string".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.s.len() {
            let b = self.s[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.s.len() {
                    return Err("unterminated escape".into());
                }
                let esc = self.s[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xd800..=0xdbff).contains(&code)
                            && self.s.get(self.pos..self.pos + 2) == Some(b"\\u")
                        {
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if (0xdc00..=0xdfff).contains(&low) {
                                let cp = 0x1_0000
                                    + ((((code as u32) - 0xd800) << 10) | ((low as u32) - 0xdc00));
                                out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                            } else {
                                out.push('\u{fffd}');
                            }
                        } else {
                            out.push(char::from_u32(code as u32).unwrap_or('\u{fffd}'));
                        }
                    }
                    _ => return Err("invalid string escape".into()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".into());
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let rest = core::str::from_utf8(&self.s[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest.chars().next().ok_or("eof")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_number(&mut self) -> Result<JVal, String> {
        let start = self.pos;
        if self.s.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.pos < self.s.len() && self.s[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err("invalid number".into());
        }
        if self.s.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let fs = self.pos;
            while self.pos < self.s.len() && self.s[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == fs {
                return Err("invalid fractional number".into());
            }
        }
        if matches!(self.s.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.s.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let es = self.pos;
            while self.pos < self.s.len() && self.s[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == es {
                return Err("invalid exponent".into());
            }
        }
        let num_str = core::str::from_utf8(&self.s[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        let val = num_str.parse::<f64>().map_err(|_| "invalid float".to_string())?;
        Ok(JVal::Num(val))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.s.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JVal::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.s.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in array".into()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JVal, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.s.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            self.skip_ws();
            if self.s.get(self.pos) != Some(&b':') {
                return Err("expected ':' in object".into());
            }
            self.pos += 1;
            let v = self.parse_value(depth)?;
            if let Some(slot) = entries.iter_mut().find(|(ek, _)| *ek == k) {
                slot.1 = v;
            } else {
                entries.push((k, v));
            }
            self.skip_ws();
            match self.s.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JVal::Obj(entries));
                }
                _ => return Err("expected ',' or '}' in object".into()),
            }
        }
    }
}

fn parse_json_stream(input: &[u8]) -> Result<Vec<JVal>, String> {
    let body = input.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(input);
    let mut p = JsonParser::new(body);
    let mut vals = Vec::new();
    loop {
        p.skip_ws();
        if p.pos >= p.s.len() {
            break;
        }
        vals.push(p.parse_value(0)?);
    }
    Ok(vals)
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn format_num(n: f64) -> String {
    if !n.is_finite() {
        return "null".into();
    }
    if n == 0.0 {
        return "0".into();
    }
    if floor_f64(n) == n && abs_f64(n) < 9_007_199_254_740_992.0 {
        return format!("{}", n as i64);
    }
    format!("{n}")
}

fn serialize_json(v: &JVal, out: &mut String, compact: bool, sort_keys: bool, indent_str: &str, depth: usize) {
    match v {
        JVal::Null => out.push_str("null"),
        JVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JVal::Num(n) => out.push_str(&format_num(*n)),
        JVal::Str(s) => push_json_escaped(out, s),
        JVal::Arr(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if !compact {
                    out.push('\n');
                    for _ in 0..=depth {
                        out.push_str(indent_str);
                    }
                }
                serialize_json(item, out, compact, sort_keys, indent_str, depth + 1);
            }
            if !compact {
                out.push('\n');
                for _ in 0..depth {
                    out.push_str(indent_str);
                }
            }
            out.push(']');
        }
        JVal::Obj(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut order: Vec<usize> = (0..entries.len()).collect();
            if sort_keys {
                order.sort_by(|&a, &b| entries[a].0.cmp(&entries[b].0));
            }
            out.push('{');
            for (pos, &idx) in order.iter().enumerate() {
                if pos > 0 {
                    out.push(',');
                }
                if !compact {
                    out.push('\n');
                    for _ in 0..=depth {
                        out.push_str(indent_str);
                    }
                }
                push_json_escaped(out, &entries[idx].0);
                out.push_str(if compact { ":" } else { ": " });
                serialize_json(&entries[idx].1, out, compact, sort_keys, indent_str, depth + 1);
            }
            if !compact {
                out.push('\n');
                for _ in 0..depth {
                    out.push_str(indent_str);
                }
            }
            out.push('}');
        }
    }
}

// ---------- Filter AST & Compiler ----------

#[derive(Clone, Debug)]
enum PathSeg {
    Field(String, bool),
    Index(Expr, bool),
    Slice(Option<Expr>, Option<Expr>, bool),
    Iter(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Alt,
}

#[derive(Clone, Debug)]
enum ObjKeySpec {
    Static(String),
    Ident(String), // shorthand `{a}` -> a: .a
    Expr(Expr),
}

#[derive(Clone, Debug)]
enum Expr {
    Identity,
    Recurse,
    Literal(JVal),
    Var(String),
    InterpStr(Vec<InterpPart>),
    Path(Vec<PathSeg>),
    Postfix(alloc::boxed::Box<Expr>, alloc::boxed::Box<PathSeg>),
    Pipe(alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
    Comma(alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
    Array(Option<alloc::boxed::Box<Expr>>),
    Object(Vec<(ObjKeySpec, Option<Expr>)>),
    UnaryNeg(alloc::boxed::Box<Expr>),
    Bin(BinOp, alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
    Bind(alloc::boxed::Box<Expr>, String, alloc::boxed::Box<Expr>),
    Update(alloc::boxed::Box<Expr>, UpdateOp, alloc::boxed::Box<Expr>),
    If(Vec<(Expr, Expr)>, Option<alloc::boxed::Box<Expr>>),
    TryCatch(alloc::boxed::Box<Expr>, Option<alloc::boxed::Box<Expr>>),
    Reduce(alloc::boxed::Box<Expr>, String, alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
    Call(String, Vec<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateOp {
    Assign,
    PipeUpdate,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
}

#[derive(Clone, Debug)]
enum InterpPart {
    Text(String),
    Code(Expr),
}

struct FilterParser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> FilterParser<'a> {
    fn new(s: &'a [u8]) -> Self {
        Self { s, pos: 0 }
    }

    fn skip_ws_comments(&mut self) {
        while self.pos < self.s.len() {
            let b = self.s[self.pos];
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else if b == b'#' {
                while self.pos < self.s.len() && self.s[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_comments();
        self.s.get(self.pos).copied()
    }

    fn starts_with(&mut self, lit: &[u8]) -> bool {
        self.skip_ws_comments();
        self.s[self.pos..].starts_with(lit)
    }

    fn starts_with_kw(&mut self, kw: &[u8]) -> bool {
        self.skip_ws_comments();
        if !self.s[self.pos..].starts_with(kw) {
            return false;
        }
        let after = self.pos + kw.len();
        !self.s.get(after).is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
    }

    fn consume_ident(&mut self) -> Option<String> {
        self.skip_ws_comments();
        let start = self.pos;
        if let Some(&first) = self.s.get(self.pos) {
            if first.is_ascii_alphabetic() || first == b'_' || first == b'@' {
                self.pos += 1;
                while self.pos < self.s.len()
                    && (self.s[self.pos].is_ascii_alphanumeric() || self.s[self.pos] == b'_')
                {
                    self.pos += 1;
                }
                return Some(String::from_utf8_lossy(&self.s[start..self.pos]).into_owned());
            }
        }
        None
    }

    fn parse(&mut self) -> Result<Expr, String> {
        let e = self.parse_pipe(0)?;
        self.skip_ws_comments();
        if self.pos < self.s.len() {
            return Err(format!(
                "unexpected trailing token at '{}'",
                String::from_utf8_lossy(&self.s[self.pos..])
            ));
        }
        Ok(e)
    }

    fn parse_pipe(&mut self, depth: usize) -> Result<Expr, String> {
        if depth > MAX_AST_DEPTH {
            return Err("filter expression too deep".into());
        }
        let mut left = self.parse_comma(depth + 1)?;
        loop {
            if self.starts_with(b"|=") {
                break;
            }
            if self.peek() == Some(b'|') {
                self.pos += 1;
                let right = self.parse_pipe(depth + 1)?;
                return Ok(Expr::Pipe(alloc::boxed::Box::new(left), alloc::boxed::Box::new(right)));
            }
            if self.starts_with_kw(b"as") {
                self.pos += 2;
                self.skip_ws_comments();
                if self.s.get(self.pos) != Some(&b'$') {
                    return Err("expected $var after 'as'".into());
                }
                self.pos += 1;
                let vname = self.consume_ident().ok_or("expected variable name")?;
                if self.peek() != Some(b'|') {
                    return Err("expected '|' after binding".into());
                }
                self.pos += 1;
                let body = self.parse_pipe(depth + 1)?;
                left = Expr::Bind(
                    alloc::boxed::Box::new(left),
                    vname,
                    alloc::boxed::Box::new(body),
                );
                return Ok(left);
            }
            break;
        }
        Ok(left)
    }

    fn parse_comma(&mut self, depth: usize) -> Result<Expr, String> {
        let mut left = self.parse_assign(depth)?;
        while self.peek() == Some(b',') {
            self.pos += 1;
            let right = self.parse_assign(depth)?;
            left = Expr::Comma(alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
        }
        Ok(left)
    }

    fn parse_assign(&mut self, depth: usize) -> Result<Expr, String> {
        let left = self.parse_alt(depth)?;
        let op = if self.starts_with(b"|=") {
            self.pos += 2;
            Some(UpdateOp::PipeUpdate)
        } else if self.starts_with(b"+=") {
            self.pos += 2;
            Some(UpdateOp::AddAssign)
        } else if self.starts_with(b"-=") {
            self.pos += 2;
            Some(UpdateOp::SubAssign)
        } else if self.starts_with(b"*=") {
            self.pos += 2;
            Some(UpdateOp::MulAssign)
        } else if self.starts_with(b"/=") {
            self.pos += 2;
            Some(UpdateOp::DivAssign)
        } else if self.starts_with(b"=") && !self.starts_with(b"==") {
            self.pos += 1;
            Some(UpdateOp::Assign)
        } else {
            None
        };
        if let Some(uop) = op {
            let rhs = self.parse_assign(depth)?;
            Ok(Expr::Update(
                alloc::boxed::Box::new(left),
                uop,
                alloc::boxed::Box::new(rhs),
            ))
        } else {
            Ok(left)
        }
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Expr, String> {
        let mut left = self.parse_or(depth)?;
        while self.starts_with(b"//") {
            self.pos += 2;
            let right = self.parse_or(depth)?;
            left = Expr::Bin(BinOp::Alt, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
        }
        Ok(left)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, String> {
        let mut left = self.parse_and(depth)?;
        while self.starts_with_kw(b"or") {
            self.pos += 2;
            let right = self.parse_and(depth)?;
            left = Expr::Bin(BinOp::Or, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, String> {
        let mut left = self.parse_cmp(depth)?;
        while self.starts_with_kw(b"and") {
            self.pos += 3;
            let right = self.parse_cmp(depth)?;
            left = Expr::Bin(BinOp::And, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
        }
        Ok(left)
    }

    fn parse_cmp(&mut self, depth: usize) -> Result<Expr, String> {
        let mut left = self.parse_add(depth)?;
        loop {
            let op = if self.starts_with(b"==") {
                self.pos += 2;
                BinOp::Eq
            } else if self.starts_with(b"!=") {
                self.pos += 2;
                BinOp::Ne
            } else if self.starts_with(b"<=") {
                self.pos += 2;
                BinOp::Le
            } else if self.starts_with(b">=") {
                self.pos += 2;
                BinOp::Ge
            } else if self.peek() == Some(b'<') {
                self.pos += 1;
                BinOp::Lt
            } else if self.peek() == Some(b'>') {
                self.pos += 1;
                BinOp::Gt
            } else {
                break;
            };
            let right = self.parse_add(depth)?;
            left = Expr::Bin(op, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
        }
        Ok(left)
    }

    fn parse_add(&mut self, depth: usize) -> Result<Expr, String> {
        let mut left = self.parse_mul(depth)?;
        loop {
            if self.peek() == Some(b'+') && !self.starts_with(b"+=") {
                self.pos += 1;
                let right = self.parse_mul(depth)?;
                left = Expr::Bin(BinOp::Add, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
            } else if self.peek() == Some(b'-') && !self.starts_with(b"-=") {
                self.pos += 1;
                let right = self.parse_mul(depth)?;
                left = Expr::Bin(BinOp::Sub, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_mul(&mut self, depth: usize) -> Result<Expr, String> {
        let mut left = self.parse_unary(depth)?;
        loop {
            if self.peek() == Some(b'*') && !self.starts_with(b"*=") {
                self.pos += 1;
                let right = self.parse_unary(depth)?;
                left = Expr::Bin(BinOp::Mul, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
            } else if self.peek() == Some(b'/') && !self.starts_with(b"//") && !self.starts_with(b"/=") {
                self.pos += 1;
                let right = self.parse_unary(depth)?;
                left = Expr::Bin(BinOp::Div, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
            } else if self.peek() == Some(b'%') {
                self.pos += 1;
                let right = self.parse_unary(depth)?;
                left = Expr::Bin(BinOp::Mod, alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
            let inner = self.parse_unary(depth)?;
            return Ok(Expr::UnaryNeg(alloc::boxed::Box::new(inner)));
        }
        let mut e = self.parse_primary(depth)?;
        loop {
            self.skip_ws_comments();
            if self.s.get(self.pos) == Some(&b'[') {
                let seg = self.parse_bracket_seg(depth)?;
                e = Expr::Postfix(alloc::boxed::Box::new(e), alloc::boxed::Box::new(seg));
            } else if self.s.get(self.pos) == Some(&b'.') && self.s.get(self.pos + 1) != Some(&b'.') {
                self.pos += 1;
                let seg = self.parse_dot_seg()?;
                e = Expr::Postfix(alloc::boxed::Box::new(e), alloc::boxed::Box::new(seg));
            } else if self.s.get(self.pos) == Some(&b'?') && !matches!(e, Expr::TryCatch(_, _)) {
                self.pos += 1;
                e = Expr::TryCatch(alloc::boxed::Box::new(e), None);
            } else {
                break;
            }
        }
        Ok(e)
    }

    fn parse_dot_seg(&mut self) -> Result<PathSeg, String> {
        if self.s.get(self.pos) == Some(&b'"') {
            let mut jp = JsonParser::new(&self.s[self.pos..]);
            let key = jp.parse_string()?;
            self.pos += jp.pos;
            let opt = self.take_opt_q();
            Ok(PathSeg::Field(key, opt))
        } else {
            let start = self.pos;
            while self.pos < self.s.len()
                && (self.s[self.pos].is_ascii_alphanumeric() || self.s[self.pos] == b'_')
            {
                self.pos += 1;
            }
            if self.pos == start {
                return Err("expected field name after '.'".into());
            }
            let key = String::from_utf8_lossy(&self.s[start..self.pos]).into_owned();
            let opt = self.take_opt_q();
            Ok(PathSeg::Field(key, opt))
        }
    }

    fn take_opt_q(&mut self) -> bool {
        if self.s.get(self.pos) == Some(&b'?') {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_bracket_seg(&mut self, depth: usize) -> Result<PathSeg, String> {
        self.pos += 1; // '['
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(PathSeg::Iter(self.take_opt_q()));
        }
        if self.peek() == Some(b':') {
            self.pos += 1;
            let end_e = if self.peek() == Some(b']') {
                None
            } else {
                Some(self.parse_pipe(depth + 1)?)
            };
            if self.peek() != Some(b']') {
                return Err("expected ']'".into());
            }
            self.pos += 1;
            return Ok(PathSeg::Slice(None, end_e, self.take_opt_q()));
        }
        let first = self.parse_pipe(depth + 1)?;
        if self.peek() == Some(b':') {
            self.pos += 1;
            let end_e = if self.peek() == Some(b']') {
                None
            } else {
                Some(self.parse_pipe(depth + 1)?)
            };
            if self.peek() != Some(b']') {
                return Err("expected ']'".into());
            }
            self.pos += 1;
            return Ok(PathSeg::Slice(Some(first), end_e, self.take_opt_q()));
        }
        if self.peek() != Some(b']') {
            return Err("expected ']'".into());
        }
        self.pos += 1;
        Ok(PathSeg::Index(first, self.take_opt_q()))
    }

    fn parse_jq_string(&mut self, depth: usize) -> Result<Expr, String> {
        self.pos += 1; // '"'
        let mut parts: Vec<InterpPart> = Vec::new();
        let mut cur = String::new();
        while self.pos < self.s.len() {
            let b = self.s[self.pos];
            if b == b'"' {
                self.pos += 1;
                if parts.is_empty() {
                    return Ok(Expr::Literal(JVal::Str(cur)));
                }
                if !cur.is_empty() {
                    parts.push(InterpPart::Text(cur));
                }
                return Ok(Expr::InterpStr(parts));
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.s.len() {
                    return Err("unterminated string escape".into());
                }
                let esc = self.s[self.pos];
                self.pos += 1;
                match esc {
                    b'(' => {
                        if !cur.is_empty() {
                            parts.push(InterpPart::Text(core::mem::take(&mut cur)));
                        }
                        let expr = self.parse_pipe(depth + 1)?;
                        if self.peek() != Some(b')') {
                            return Err("expected ')' closing interpolation".into());
                        }
                        self.pos += 1;
                        parts.push(InterpPart::Code(expr));
                    }
                    b'"' => cur.push('"'),
                    b'\\' => cur.push('\\'),
                    b'/' => cur.push('/'),
                    b'b' => cur.push('\x08'),
                    b'f' => cur.push('\x0c'),
                    b'n' => cur.push('\n'),
                    b'r' => cur.push('\r'),
                    b't' => cur.push('\t'),
                    b'u' => {
                        let mut jp = JsonParser::new(&self.s[self.pos..]);
                        let code = jp.parse_hex4()?;
                        self.pos += jp.pos;
                        cur.push(char::from_u32(code as u32).unwrap_or('\u{fffd}'));
                    }
                    other => {
                        cur.push('\\');
                        cur.push(other as char);
                    }
                }
            } else {
                let rest = core::str::from_utf8(&self.s[self.pos..]).unwrap_or("");
                if let Some(ch) = rest.chars().next() {
                    cur.push(ch);
                    self.pos += ch.len_utf8();
                } else {
                    self.pos += 1;
                }
            }
        }
        Err("unterminated string literal".into())
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, String> {
        let Some(b) = self.peek() else {
            return Err("unexpected end of filter".into());
        };
        if b == b'(' {
            self.pos += 1;
            let e = self.parse_pipe(depth + 1)?;
            if self.peek() != Some(b')') {
                return Err("expected ')'".into());
            }
            self.pos += 1;
            return Ok(e);
        }
        if b == b'[' {
            self.pos += 1;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(Expr::Array(None));
            }
            let inner = self.parse_pipe(depth + 1)?;
            if self.peek() != Some(b']') {
                return Err("expected ']'".into());
            }
            self.pos += 1;
            return Ok(Expr::Array(Some(alloc::boxed::Box::new(inner))));
        }
        if b == b'{' {
            self.pos += 1;
            let mut pairs = Vec::new();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Expr::Object(pairs));
            }
            loop {
                self.skip_ws_comments();
                let key = match self.peek() {
                    Some(b'"') => match self.parse_jq_string(depth + 1)? {
                        Expr::Literal(JVal::Str(s)) => ObjKeySpec::Static(s),
                        other => ObjKeySpec::Expr(other),
                    },
                    Some(b'(') => {
                        self.pos += 1;
                        let e = self.parse_pipe(depth + 1)?;
                        if self.peek() != Some(b')') {
                            return Err("expected ')' in object key".into());
                        }
                        self.pos += 1;
                        ObjKeySpec::Expr(e)
                    }
                    _ => {
                        let id = self.consume_ident().ok_or("expected object key")?;
                        ObjKeySpec::Ident(id)
                    }
                };
                if self.peek() == Some(b':') {
                    self.pos += 1;
                    let val = self.parse_assign(depth + 1)?;
                    pairs.push((key, Some(val)));
                } else {
                    pairs.push((key, None));
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        break;
                    }
                    _ => return Err("expected ',' or '}' in object constructor".into()),
                }
            }
            return Ok(Expr::Object(pairs));
        }
        if b == b'"' {
            return self.parse_jq_string(depth);
        }
        if b == b'$' {
            self.pos += 1;
            let name = self.consume_ident().ok_or("expected variable name")?;
            return Ok(Expr::Var(name));
        }
        if self.starts_with(b"..") {
            self.pos += 2;
            return Ok(Expr::Recurse);
        }
        if b == b'.' {
            self.pos += 1;
            let mut segs = Vec::new();
            // Check immediate .field or .[
            if self.s.get(self.pos) == Some(&b'"')
                || self
                    .s
                    .get(self.pos)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            {
                segs.push(self.parse_dot_seg()?);
            }
            loop {
                if self.s.get(self.pos) == Some(&b'.') && self.s.get(self.pos + 1) != Some(&b'.') {
                    self.pos += 1;
                    segs.push(self.parse_dot_seg()?);
                } else if self.s.get(self.pos) == Some(&b'[') {
                    segs.push(self.parse_bracket_seg(depth)?);
                } else {
                    break;
                }
            }
            return Ok(if segs.is_empty() { Expr::Identity } else { Expr::Path(segs) });
        }
        if b.is_ascii_digit() {
            let mut jp = JsonParser::new(&self.s[self.pos..]);
            let num = jp.parse_number()?;
            self.pos += jp.pos;
            return Ok(Expr::Literal(num));
        }
        if self.starts_with_kw(b"if") {
            self.pos += 2;
            let mut branches = Vec::new();
            let cond = self.parse_pipe(depth + 1)?;
            if !self.starts_with_kw(b"then") {
                return Err("expected 'then'".into());
            }
            self.pos += 4;
            let body = self.parse_pipe(depth + 1)?;
            branches.push((cond, body));
            while self.starts_with_kw(b"elif") {
                self.pos += 4;
                let ec = self.parse_pipe(depth + 1)?;
                if !self.starts_with_kw(b"then") {
                    return Err("expected 'then'".into());
                }
                self.pos += 4;
                let eb = self.parse_pipe(depth + 1)?;
                branches.push((ec, eb));
            }
            let else_b = if self.starts_with_kw(b"else") {
                self.pos += 4;
                Some(alloc::boxed::Box::new(self.parse_pipe(depth + 1)?))
            } else {
                None
            };
            if !self.starts_with_kw(b"end") {
                return Err("expected 'end'".into());
            }
            self.pos += 3;
            return Ok(Expr::If(branches, else_b));
        }
        if self.starts_with_kw(b"try") {
            self.pos += 3;
            let body = self.parse_assign(depth + 1)?;
            let handler = if self.starts_with_kw(b"catch") {
                self.pos += 5;
                Some(alloc::boxed::Box::new(self.parse_assign(depth + 1)?))
            } else {
                None
            };
            return Ok(Expr::TryCatch(alloc::boxed::Box::new(body), handler));
        }
        if self.starts_with_kw(b"reduce") {
            self.pos += 6;
            let gen_expr = self.parse_alt(depth + 1)?;
            if !self.starts_with_kw(b"as") {
                return Err("expected 'as' in reduce".into());
            }
            self.pos += 2;
            self.skip_ws_comments();
            if self.s.get(self.pos) != Some(&b'$') {
                return Err("expected $var in reduce".into());
            }
            self.pos += 1;
            let vname = self.consume_ident().ok_or("expected var name")?;
            if self.peek() != Some(b'(') {
                return Err("expected '(' in reduce".into());
            }
            self.pos += 1;
            let init = self.parse_pipe(depth + 1)?;
            if self.peek() != Some(b';') {
                return Err("expected ';' in reduce".into());
            }
            self.pos += 1;
            let update = self.parse_pipe(depth + 1)?;
            if self.peek() != Some(b')') {
                return Err("expected ')' in reduce".into());
            }
            self.pos += 1;
            return Ok(Expr::Reduce(
                alloc::boxed::Box::new(gen_expr),
                vname,
                alloc::boxed::Box::new(init),
                alloc::boxed::Box::new(update),
            ));
        }
        if let Some(ident) = self.consume_ident() {
            match ident.as_str() {
                "null" => return Ok(Expr::Literal(JVal::Null)),
                "true" => return Ok(Expr::Literal(JVal::Bool(true))),
                "false" => return Ok(Expr::Literal(JVal::Bool(false))),
                _ => {}
            }
            let mut fn_args = Vec::new();
            if self.peek() == Some(b'(') {
                self.pos += 1;
                if self.peek() != Some(b')') {
                    loop {
                        fn_args.push(self.parse_pipe(depth + 1)?);
                        if self.peek() == Some(b';') {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    if self.peek() != Some(b')') {
                        return Err("expected ')' after arguments".into());
                    }
                }
                self.pos += 1;
            }
            return Ok(Expr::Call(ident, fn_args));
        }
        Err(format!("syntax error near '{}'", String::from_utf8_lossy(&self.s[self.pos..])))
    }
}

// ---------- Evaluator ----------

struct EvalCtx<'a> {
    vars: BTreeMap<String, JVal>,
    sys: &'a dyn Sys,
}

fn eval_step(val: &JVal, seg: &PathSeg, ctx: &mut EvalCtx<'_>) -> Result<Vec<JVal>, String> {
    let suppress = match seg {
        PathSeg::Field(_, opt) | PathSeg::Index(_, opt) | PathSeg::Slice(_, _, opt) | PathSeg::Iter(opt) => *opt,
    };
    let res: Result<Vec<JVal>, String> = match seg {
        PathSeg::Field(key, _) => match val {
            JVal::Null => Ok(vec![JVal::Null]),
            JVal::Obj(_) => Ok(vec![val.obj_get(key).cloned().unwrap_or(JVal::Null)]),
            other => Err(format!("Cannot index {} with string \"{key}\"", other.type_name())),
        },
        PathSeg::Index(idx_e, _) => {
            let idxs = eval(idx_e, val, ctx)?;
            let mut out = Vec::new();
            for iv in idxs {
                match (val, iv) {
                    (JVal::Null, _) => out.push(JVal::Null),
                    (JVal::Arr(arr), JVal::Num(n)) => {
                        let i = trunc_f64(n) as isize;
                        let pos = if i < 0 { (arr.len() as isize + i) as usize } else { i as usize };
                        if (i < 0 && (-i) as usize > arr.len()) || pos >= arr.len() {
                            out.push(JVal::Null);
                        } else {
                            out.push(arr[pos].clone());
                        }
                    }
                    (JVal::Obj(_), JVal::Str(k)) => out.push(val.obj_get(&k).cloned().unwrap_or(JVal::Null)),
                    (JVal::Str(s), JVal::Num(n)) => {
                        let chars: Vec<char> = s.chars().collect();
                        let i = trunc_f64(n) as isize;
                        let pos = if i < 0 { (chars.len() as isize + i) as usize } else { i as usize };
                        if (i < 0 && (-i) as usize > chars.len()) || pos >= chars.len() {
                            out.push(JVal::Null);
                        } else {
                            out.push(JVal::Str(chars[pos].to_string()));
                        }
                    }
                    (t, k) => {
                        return Err(format!("Cannot index {} with {}", t.type_name(), k.type_name()));
                    }
                }
            }
            Ok(out)
        }
        PathSeg::Slice(lo_e, hi_e, _) => {
            let lo = match lo_e {
                Some(e) => match eval(e, val, ctx)?.first() {
                    Some(JVal::Num(n)) => Some(trunc_f64(*n) as isize),
                    _ => None,
                },
                None => None,
            };
            let hi = match hi_e {
                Some(e) => match eval(e, val, ctx)?.first() {
                    Some(JVal::Num(n)) => Some(trunc_f64(*n) as isize),
                    _ => None,
                },
                None => None,
            };
            let clamp_idx = |len: usize, idx: isize| -> usize {
                if idx < 0 {
                    (len as isize + idx).max(0) as usize
                } else {
                    (idx as usize).min(len)
                }
            };
            match val {
                JVal::Null => Ok(vec![JVal::Null]),
                JVal::Arr(arr) => {
                    let s = clamp_idx(arr.len(), lo.unwrap_or(0));
                    let e = clamp_idx(arr.len(), hi.unwrap_or(arr.len() as isize));
                    Ok(vec![JVal::Arr(if s < e { arr[s..e].to_vec() } else { Vec::new() })])
                }
                JVal::Str(st) => {
                    let chars: Vec<char> = st.chars().collect();
                    let s = clamp_idx(chars.len(), lo.unwrap_or(0));
                    let e = clamp_idx(chars.len(), hi.unwrap_or(chars.len() as isize));
                    let slice: String = if s < e { chars[s..e].iter().collect() } else { String::new() };
                    Ok(vec![JVal::Str(slice)])
                }
                other => Err(format!("Cannot slice {}", other.type_name())),
            }
        }
        PathSeg::Iter(_) => match val {
            JVal::Arr(arr) => Ok(arr.clone()),
            JVal::Obj(entries) => Ok(entries.iter().map(|(_, v)| v.clone()).collect()),
            other => Err(format!("Cannot iterate over {} ({})", other.type_name(), other_preview(other))),
        },
    };
    match res {
        Ok(v) => Ok(v),
        Err(_e) if suppress => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn other_preview(v: &JVal) -> String {
    let mut s = String::new();
    serialize_json(v, &mut s, true, false, "", 0);
    if s.len() > 24 {
        s.truncate(24);
        s.push_str("...");
    }
    s
}

fn apply_bin(op: BinOp, a: &JVal, b: &JVal) -> Result<JVal, String> {
    match op {
        BinOp::Eq => Ok(JVal::Bool(a.cmp_jq(b) == core::cmp::Ordering::Equal && matches_same_eq(a, b))),
        BinOp::Ne => Ok(JVal::Bool(!(a.cmp_jq(b) == core::cmp::Ordering::Equal && matches_same_eq(a, b)))),
        BinOp::Lt => Ok(JVal::Bool(a.cmp_jq(b) == core::cmp::Ordering::Less)),
        BinOp::Le => Ok(JVal::Bool(a.cmp_jq(b) != core::cmp::Ordering::Greater)),
        BinOp::Gt => Ok(JVal::Bool(a.cmp_jq(b) == core::cmp::Ordering::Greater)),
        BinOp::Ge => Ok(JVal::Bool(a.cmp_jq(b) != core::cmp::Ordering::Less)),
        BinOp::Add => match (a, b) {
            (JVal::Null, v) | (v, JVal::Null) => Ok(v.clone()),
            (JVal::Num(x), JVal::Num(y)) => Ok(JVal::Num(x + y)),
            (JVal::Str(x), JVal::Str(y)) => Ok(JVal::Str(format!("{x}{y}"))),
            (JVal::Arr(x), JVal::Arr(y)) => {
                let mut out = x.clone();
                out.extend_from_slice(y);
                Ok(JVal::Arr(out))
            }
            (JVal::Obj(x), JVal::Obj(y)) => {
                let mut out = JVal::Obj(x.clone());
                for (k, v) in y {
                    out.obj_set(k.clone(), v.clone());
                }
                Ok(out)
            }
            _ => Err(format!("{} and {} cannot be added", a.type_name(), b.type_name())),
        },
        BinOp::Sub => match (a, b) {
            (JVal::Num(x), JVal::Num(y)) => Ok(JVal::Num(x - y)),
            (JVal::Arr(x), JVal::Arr(y)) => {
                let mut out = Vec::new();
                for item in x {
                    if !y.iter().any(|rem| item.cmp_jq(rem) == core::cmp::Ordering::Equal) {
                        out.push(item.clone());
                    }
                }
                Ok(JVal::Arr(out))
            }
            _ => Err(format!("{} and {} cannot be subtracted", a.type_name(), b.type_name())),
        },
        BinOp::Mul => match (a, b) {
            (JVal::Num(x), JVal::Num(y)) => Ok(JVal::Num(x * y)),
            (JVal::Str(s), JVal::Num(n)) | (JVal::Num(n), JVal::Str(s)) => {
                let cnt = trunc_f64(*n).max(0.0) as usize;
                Ok(JVal::Str(s.repeat(cnt.min(65536))))
            }
            (JVal::Obj(x), JVal::Obj(y)) => Ok(recursive_obj_merge(x, y)),
            _ => Err(format!("{} and {} cannot be multiplied", a.type_name(), b.type_name())),
        },
        BinOp::Div => match (a, b) {
            (JVal::Num(x), JVal::Num(y)) => {
                if *y == 0.0 {
                    Err("division by zero".into())
                } else {
                    Ok(JVal::Num(x / y))
                }
            }
            (JVal::Str(s), JVal::Str(sep)) => {
                let parts = if sep.is_empty() {
                    s.chars().map(|c| JVal::Str(c.to_string())).collect()
                } else {
                    s.split(sep.as_str()).map(|p| JVal::Str(p.to_string())).collect()
                };
                Ok(JVal::Arr(parts))
            }
            _ => Err(format!("{} and {} cannot be divided", a.type_name(), b.type_name())),
        },
        BinOp::Mod => match (a, b) {
            (JVal::Num(x), JVal::Num(y)) => {
                let yi = trunc_f64(*y) as i64;
                if yi == 0 {
                    Err("modulo by zero".into())
                } else {
                    Ok(JVal::Num(((trunc_f64(*x) as i64) % yi) as f64))
                }
            }
            _ => Err("cannot compute remainder".into()),
        },
        BinOp::And | BinOp::Or | BinOp::Alt => Ok(JVal::Null),
    }
}

fn matches_same_eq(a: &JVal, b: &JVal) -> bool {
    match (a, b) {
        (JVal::Bool(x), JVal::Bool(y)) => x == y,
        _ => true,
    }
}

fn recursive_obj_merge(a: &[(String, JVal)], b: &[(String, JVal)]) -> JVal {
    let mut out = JVal::Obj(a.to_vec());
    for (k, v) in b {
        if let (Some(JVal::Obj(prev)), JVal::Obj(next)) = (out.obj_get(k).cloned(), v) {
            out.obj_set(k.clone(), recursive_obj_merge(&prev, next));
        } else {
            out.obj_set(k.clone(), v.clone());
        }
    }
    out
}

fn value_contains(hay: &JVal, needle: &JVal) -> bool {
    match (hay, needle) {
        (JVal::Str(a), JVal::Str(b)) => a.contains(b.as_str()),
        (JVal::Arr(a), JVal::Arr(b)) => b.iter().all(|nb| a.iter().any(|ha| value_contains(ha, nb))),
        (JVal::Obj(a), JVal::Obj(b)) => b.iter().all(|(k, nv)| {
            a.iter()
                .rev()
                .find(|(ak, _)| ak == k)
                .is_some_and(|(_, hv)| value_contains(hv, nv))
        }),
        _ => hay.cmp_jq(needle) == core::cmp::Ordering::Equal && matches_same_eq(hay, needle),
    }
}

fn update_target(target: &Expr, root: JVal, op: UpdateOp, rhs: &Expr, ctx: &mut EvalCtx<'_>) -> Result<JVal, String> {
    match target {
        Expr::Identity => {
            if op == UpdateOp::PipeUpdate {
                Ok(eval(rhs, &root, ctx)?.into_iter().next().unwrap_or(JVal::Null))
            } else {
                let rv = eval(rhs, &root, ctx)?.into_iter().next().unwrap_or(JVal::Null);
                match op {
                    UpdateOp::Assign => Ok(rv),
                    UpdateOp::AddAssign => apply_bin(BinOp::Add, &root, &rv),
                    UpdateOp::SubAssign => apply_bin(BinOp::Sub, &root, &rv),
                    UpdateOp::MulAssign => apply_bin(BinOp::Mul, &root, &rv),
                    UpdateOp::DivAssign => apply_bin(BinOp::Div, &root, &rv),
                    UpdateOp::PipeUpdate => Ok(rv),
                }
            }
        }
        Expr::Path(segs) => {
            let rhs_static = if op == UpdateOp::PipeUpdate {
                None
            } else {
                Some(eval(rhs, &root, ctx)?.into_iter().next().unwrap_or(JVal::Null))
            };
            update_path_segs(root, segs, op, rhs, rhs_static.as_ref(), ctx)
        }
        _ => Err("Invalid path expression with update".into()),
    }
}

fn update_path_segs(
    mut cur: JVal,
    segs: &[PathSeg],
    op: UpdateOp,
    rhs: &Expr,
    rhs_static: Option<&JVal>,
    ctx: &mut EvalCtx<'_>,
) -> Result<JVal, String> {
    if segs.is_empty() {
        return match op {
            UpdateOp::PipeUpdate => Ok(eval(rhs, &cur, ctx)?.into_iter().next().unwrap_or(JVal::Null)),
            UpdateOp::Assign => Ok(rhs_static.cloned().unwrap_or(JVal::Null)),
            UpdateOp::AddAssign => apply_bin(BinOp::Add, &cur, rhs_static.unwrap_or(&JVal::Null)),
            UpdateOp::SubAssign => apply_bin(BinOp::Sub, &cur, rhs_static.unwrap_or(&JVal::Null)),
            UpdateOp::MulAssign => apply_bin(BinOp::Mul, &cur, rhs_static.unwrap_or(&JVal::Null)),
            UpdateOp::DivAssign => apply_bin(BinOp::Div, &cur, rhs_static.unwrap_or(&JVal::Null)),
        };
    }
    let head = &segs[0];
    let rest = &segs[1..];
    match head {
        PathSeg::Field(k, _) => {
            if matches!(cur, JVal::Null) {
                cur = JVal::Obj(Vec::new());
            }
            if let JVal::Obj(_) = cur {
                let child = cur.obj_get(k).cloned().unwrap_or(JVal::Null);
                let updated = update_path_segs(child, rest, op, rhs, rhs_static, ctx)?;
                cur.obj_set(k.clone(), updated);
                Ok(cur)
            } else {
                Err("cannot set field on non-object".into())
            }
        }
        PathSeg::Index(idx_e, _) => {
            let idxs = eval(idx_e, &cur, ctx)?;
            if let Some(iv) = idxs.first() {
                match (&mut cur, iv) {
                    (JVal::Arr(arr), JVal::Num(n)) => {
                        let i = trunc_f64(*n) as isize;
                        let idx = if i < 0 { (arr.len() as isize + i).max(0) as usize } else { i as usize };
                        while arr.len() <= idx {
                            arr.push(JVal::Null);
                        }
                        let ch = core::mem::replace(&mut arr[idx], JVal::Null);
                        arr[idx] = update_path_segs(ch, rest, op, rhs, rhs_static, ctx)?;
                    }
                    (JVal::Obj(_), JVal::Str(k)) => {
                        let ch = cur.obj_get(k).cloned().unwrap_or(JVal::Null);
                        let upd = update_path_segs(ch, rest, op, rhs, rhs_static, ctx)?;
                        cur.obj_set(k.clone(), upd);
                    }
                    _ => return Err("cannot update non-indexable value".into()),
                }
            }
            Ok(cur)
        }
        PathSeg::Iter(_) => match cur {
            JVal::Arr(arr) => {
                let mut new_arr = Vec::with_capacity(arr.len());
                for item in arr {
                    new_arr.push(update_path_segs(item, rest, op, rhs, rhs_static, ctx)?);
                }
                Ok(JVal::Arr(new_arr))
            }
            JVal::Obj(entries) => {
                let mut new_entries = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    let nv = update_path_segs(v, rest, op, rhs, rhs_static, ctx)?;
                    new_entries.push((k, nv));
                }
                Ok(JVal::Obj(new_entries))
            }
            other => Err(format!("cannot iterate {} in update", other.type_name())),
        },
        PathSeg::Slice(..) => Err("cannot update slice".into()),
    }
}

fn eval_call(name: &str, args: &[Expr], val: &JVal, ctx: &mut EvalCtx<'_>) -> Result<Vec<JVal>, String> {
    match (name, args.len()) {
        ("empty", 0) => Ok(Vec::new()),
        ("not", 0) => Ok(vec![JVal::Bool(!val.is_truthy())]),
        ("type", 0) => Ok(vec![JVal::Str(val.type_name().into())]),
        ("error", 0) => {
            let msg = match val {
                JVal::Str(s) => s.clone(),
                other => other_preview(other),
            };
            Err(msg)
        }
        ("error", 1) => {
            let v = eval(&args[0], val, ctx)?;
            let msg = match v.first() {
                Some(JVal::Str(s)) => s.clone(),
                Some(other) => other_preview(other),
                None => "error".into(),
            };
            Err(msg)
        }
        ("keys", 0) => match val {
            JVal::Obj(e) => {
                let mut ks: Vec<String> = e.iter().map(|(k, _)| k.clone()).collect();
                ks.sort();
                Ok(vec![JVal::Arr(ks.into_iter().map(JVal::Str).collect())])
            }
            JVal::Arr(a) => Ok(vec![JVal::Arr((0..a.len()).map(|i| JVal::Num(i as f64)).collect())]),
            other => Err(format!("{} has no keys", other.type_name())),
        },
        ("keys_unsorted", 0) => match val {
            JVal::Obj(e) => Ok(vec![JVal::Arr(e.iter().map(|(k, _)| JVal::Str(k.clone())).collect())]),
            JVal::Arr(a) => Ok(vec![JVal::Arr((0..a.len()).map(|i| JVal::Num(i as f64)).collect())]),
            other => Err(format!("{} has no keys", other.type_name())),
        },
        ("values", 0) => Ok(match val {
            JVal::Null => Vec::new(),
            v => vec![v.clone()],
        }),
        ("length", 0) => match val {
            JVal::Null => Ok(vec![JVal::Num(0.0)]),
            JVal::Str(s) => Ok(vec![JVal::Num(s.chars().count() as f64)]),
            JVal::Arr(a) => Ok(vec![JVal::Num(a.len() as f64)]),
            JVal::Obj(o) => Ok(vec![JVal::Num(o.len() as f64)]),
            JVal::Num(n) => Ok(vec![JVal::Num(abs_f64(*n))]),
            other => Err(format!("{} has no length", other.type_name())),
        },
        ("utf8bytelength", 0) => match val {
            JVal::Str(s) => Ok(vec![JVal::Num(s.len() as f64)]),
            other => Err(format!("{} has no utf8bytelength", other.type_name())),
        },
        ("select", 1) => {
            let conds = eval(&args[0], val, ctx)?;
            if conds.into_iter().any(|c| c.is_truthy()) {
                Ok(vec![val.clone()])
            } else {
                Ok(Vec::new())
            }
        }
        ("map", 1) => match val {
            JVal::Arr(arr) => {
                let mut out = Vec::new();
                for item in arr {
                    out.extend(eval(&args[0], item, ctx)?);
                }
                Ok(vec![JVal::Arr(out)])
            }
            JVal::Obj(entries) => {
                let mut out = Vec::new();
                for (_, v) in entries {
                    out.extend(eval(&args[0], v, ctx)?);
                }
                Ok(vec![JVal::Arr(out)])
            }
            other => Err(format!("Cannot map over {}", other.type_name())),
        },
        ("map_values", 1) => match val {
            JVal::Arr(arr) => {
                let mut out = Vec::new();
                for item in arr {
                    if let Some(first) = eval(&args[0], item, ctx)?.into_iter().next() {
                        out.push(first);
                    }
                }
                Ok(vec![JVal::Arr(out)])
            }
            JVal::Obj(entries) => {
                let mut out = Vec::new();
                for (k, v) in entries {
                    if let Some(first) = eval(&args[0], v, ctx)?.into_iter().next() {
                        out.push((k.clone(), first));
                    }
                }
                Ok(vec![JVal::Obj(out)])
            }
            other => Err(format!("Cannot map_values over {}", other.type_name())),
        },
        ("has", 1) => {
            let keys = eval(&args[0], val, ctx)?;
            let mut out = Vec::new();
            for kv in keys {
                let res = match (val, kv) {
                    (JVal::Null, _) => false,
                    (JVal::Obj(_), JVal::Str(k)) => val.obj_get(&k).is_some(),
                    (JVal::Arr(a), JVal::Num(n)) => n >= 0.0 && (trunc_f64(n) as usize) < a.len(),
                    _ => return Err("Cannot check has".into()),
                };
                out.push(JVal::Bool(res));
            }
            Ok(out)
        }
        ("in", 1) => {
            let objs = eval(&args[0], val, ctx)?;
            let mut out = Vec::new();
            for ov in objs {
                let res = match (&ov, val) {
                    (JVal::Obj(_), JVal::Str(k)) => ov.obj_get(k).is_some(),
                    (JVal::Arr(a), JVal::Num(n)) => *n >= 0.0 && (trunc_f64(*n) as usize) < a.len(),
                    _ => false,
                };
                out.push(JVal::Bool(res));
            }
            Ok(out)
        }
        ("contains", 1) => {
            let needles = eval(&args[0], val, ctx)?;
            Ok(needles.into_iter().map(|n| JVal::Bool(value_contains(val, &n))).collect())
        }
        ("inside", 1) => {
            let hays = eval(&args[0], val, ctx)?;
            Ok(hays.into_iter().map(|h| JVal::Bool(value_contains(&h, val))).collect())
        }
        ("add", 0) => match val {
            JVal::Arr(arr) => {
                let mut acc = JVal::Null;
                for item in arr {
                    acc = apply_bin(BinOp::Add, &acc, item)?;
                }
                Ok(vec![acc])
            }
            _ => Err("cannot add non-array".into()),
        },
        ("any", 0) => match val {
            JVal::Arr(arr) => Ok(vec![JVal::Bool(arr.iter().any(JVal::is_truthy))]),
            _ => Err("any requires array".into()),
        },
        ("any", 1) => match val {
            JVal::Arr(arr) => {
                for item in arr {
                    if eval(&args[0], item, ctx)?.into_iter().any(|v| v.is_truthy()) {
                        return Ok(vec![JVal::Bool(true)]);
                    }
                }
                Ok(vec![JVal::Bool(false)])
            }
            _ => Err("any requires array".into()),
        },
        ("all", 0) => match val {
            JVal::Arr(arr) => Ok(vec![JVal::Bool(arr.iter().all(JVal::is_truthy))]),
            _ => Err("all requires array".into()),
        },
        ("all", 1) => match val {
            JVal::Arr(arr) => {
                for item in arr {
                    if !eval(&args[0], item, ctx)?.into_iter().any(|v| v.is_truthy()) {
                        return Ok(vec![JVal::Bool(false)]);
                    }
                }
                Ok(vec![JVal::Bool(true)])
            }
            _ => Err("all requires array".into()),
        },
        ("flatten", 0) => {
            fn flat(v: &JVal, out: &mut Vec<JVal>, depth: usize) {
                if let JVal::Arr(a) = v {
                    for x in a {
                        if depth > 0 {
                            flat(x, out, depth - 1);
                        } else {
                            out.push(x.clone());
                        }
                    }
                } else {
                    out.push(v.clone());
                }
            }
            match val {
                JVal::Arr(_) => {
                    let mut out = Vec::new();
                    flat(val, &mut out, 64);
                    Ok(vec![JVal::Arr(out)])
                }
                _ => Err("flatten requires array".into()),
            }
        }
        ("flatten", 1) => {
            let ds = eval(&args[0], val, ctx)?;
            let d = match ds.first() {
                Some(JVal::Num(n)) => trunc_f64(*n).max(0.0) as usize,
                _ => return Err("flatten depth must be number".into()),
            };
            fn flat_d(v: &JVal, out: &mut Vec<JVal>, rem: usize) {
                if let JVal::Arr(a) = v {
                    for x in a {
                        if rem > 0 {
                            flat_d(x, out, rem - 1);
                        } else {
                            out.push(x.clone());
                        }
                    }
                } else {
                    out.push(v.clone());
                }
            }
            let JVal::Arr(arr) = val else {
                return Err("flatten requires array".into());
            };
            let mut out = Vec::new();
            for item in arr {
                flat_d(item, &mut out, d);
            }
            Ok(vec![JVal::Arr(out)])
        }
        ("reverse", 0) => match val {
            JVal::Arr(a) => {
                let mut rev = a.clone();
                rev.reverse();
                Ok(vec![JVal::Arr(rev)])
            }
            JVal::Str(s) => Ok(vec![JVal::Str(s.chars().rev().collect())]),
            _ => Err("reverse requires array or string".into()),
        },
        ("sort", 0) => match val {
            JVal::Arr(a) => {
                let mut s = a.clone();
                s.sort_by(JVal::cmp_jq);
                Ok(vec![JVal::Arr(s)])
            }
            _ => Err("sort requires array".into()),
        },
        ("sort_by", 1) => {
            let JVal::Arr(arr) = val else {
                return Err("sort_by requires array".into());
            };
            let mut keyed: Vec<(Vec<JVal>, JVal)> = Vec::with_capacity(arr.len());
            for item in arr {
                keyed.push((eval(&args[0], item, ctx)?, item.clone()));
            }
            keyed.sort_by(|a, b| JVal::Arr(a.0.clone()).cmp_jq(&JVal::Arr(b.0.clone())));
            Ok(vec![JVal::Arr(keyed.into_iter().map(|(_, v)| v).collect())])
        }
        ("unique", 0) => {
            let JVal::Arr(arr) = val else {
                return Err("unique requires array".into());
            };
            let mut s = arr.clone();
            s.sort_by(JVal::cmp_jq);
            let mut out: Vec<JVal> = Vec::new();
            for item in s {
                if !out.last().is_some_and(|p| p.cmp_jq(&item) == core::cmp::Ordering::Equal) {
                    out.push(item);
                }
            }
            Ok(vec![JVal::Arr(out)])
        }
        ("unique_by", 1) => {
            let JVal::Arr(arr) = val else {
                return Err("unique_by requires array".into());
            };
            let mut keyed: Vec<(JVal, JVal)> = Vec::with_capacity(arr.len());
            for item in arr {
                let k = eval(&args[0], item, ctx)?.into_iter().next().unwrap_or(JVal::Null);
                keyed.push((k, item.clone()));
            }
            keyed.sort_by(|a, b| a.0.cmp_jq(&b.0));
            let mut out: Vec<(JVal, JVal)> = Vec::new();
            for pair in keyed {
                if !out.last().is_some_and(|p| p.0.cmp_jq(&pair.0) == core::cmp::Ordering::Equal) {
                    out.push(pair);
                }
            }
            Ok(vec![JVal::Arr(out.into_iter().map(|(_, v)| v).collect())])
        }
        ("group_by", 1) => {
            let JVal::Arr(arr) = val else {
                return Err("group_by requires array".into());
            };
            let mut keyed: Vec<(JVal, JVal)> = Vec::with_capacity(arr.len());
            for item in arr {
                let k = eval(&args[0], item, ctx)?.into_iter().next().unwrap_or(JVal::Null);
                keyed.push((k, item.clone()));
            }
            keyed.sort_by(|a, b| a.0.cmp_jq(&b.0));
            let mut groups: Vec<JVal> = Vec::new();
            let mut cur_key: Option<JVal> = None;
            let mut cur_grp: Vec<JVal> = Vec::new();
            for (k, v) in keyed {
                if cur_key.as_ref().is_some_and(|pk| pk.cmp_jq(&k) == core::cmp::Ordering::Equal) {
                    cur_grp.push(v);
                } else {
                    if !cur_grp.is_empty() {
                        groups.push(JVal::Arr(core::mem::take(&mut cur_grp)));
                    }
                    cur_key = Some(k);
                    cur_grp.push(v);
                }
            }
            if !cur_grp.is_empty() {
                groups.push(JVal::Arr(cur_grp));
            }
            Ok(vec![JVal::Arr(groups)])
        }
        ("min", 0) => match val {
            JVal::Arr(a) => Ok(vec![a.iter().min_by(|x, y| x.cmp_jq(y)).cloned().unwrap_or(JVal::Null)]),
            _ => Err("min requires array".into()),
        },
        ("max", 0) => match val {
            JVal::Arr(a) => Ok(vec![a.iter().max_by(|x, y| x.cmp_jq(y)).cloned().unwrap_or(JVal::Null)]),
            _ => Err("max requires array".into()),
        },
        ("min_by", 1) | ("max_by", 1) => {
            let JVal::Arr(arr) = val else {
                return Err("requires array".into());
            };
            let want_max = name == "max_by";
            let mut best: Option<(JVal, JVal)> = None;
            for item in arr {
                let k = eval(&args[0], item, ctx)?.into_iter().next().unwrap_or(JVal::Null);
                match &best {
                    None => best = Some((k, item.clone())),
                    Some((bk, _)) => {
                        let cmp = k.cmp_jq(bk);
                        if (want_max && cmp == core::cmp::Ordering::Greater)
                            || (!want_max && cmp == core::cmp::Ordering::Less)
                        {
                            best = Some((k, item.clone()));
                        }
                    }
                }
            }
            Ok(vec![best.map(|(_, v)| v).unwrap_or(JVal::Null)])
        }
        ("first", 0) => match val {
            JVal::Arr(a) => Ok(vec![a.first().cloned().unwrap_or(JVal::Null)]),
            _ => Err("first requires array".into()),
        },
        ("first", 1) => Ok(eval(&args[0], val, ctx)?.into_iter().take(1).collect()),
        ("last", 0) => match val {
            JVal::Arr(a) => Ok(vec![a.last().cloned().unwrap_or(JVal::Null)]),
            _ => Err("last requires array".into()),
        },
        ("last", 1) => Ok(eval(&args[0], val, ctx)?.into_iter().last().into_iter().collect()),
        ("nth", 1) => {
            let ns = eval(&args[0], val, ctx)?;
            let Some(JVal::Num(n)) = ns.first() else {
                return Err("nth index must be number".into());
            };
            let idx = trunc_f64(*n).max(0.0) as usize;
            match val {
                JVal::Arr(a) => Ok(vec![a.get(idx).cloned().unwrap_or(JVal::Null)]),
                _ => Err("nth requires array".into()),
            }
        }
        ("range", 1) => {
            let ends = eval(&args[0], val, ctx)?;
            let mut out = Vec::new();
            for ev in ends {
                if let JVal::Num(n) = ev {
                    let hi = trunc_f64(n) as i64;
                    for k in 0..hi.min(100_000) {
                        out.push(JVal::Num(k as f64));
                    }
                }
            }
            Ok(out)
        }
        ("range", 2) => {
            let ls = eval(&args[0], val, ctx)?;
            let hs = eval(&args[1], val, ctx)?;
            let mut out = Vec::new();
            if let (Some(JVal::Num(a)), Some(JVal::Num(b))) = (ls.first(), hs.first()) {
                let lo = trunc_f64(*a) as i64;
                let hi = trunc_f64(*b) as i64;
                let mut k = lo;
                let mut cnt = 0usize;
                while k < hi && cnt < 100_000 {
                    out.push(JVal::Num(k as f64));
                    k += 1;
                    cnt += 1;
                }
            }
            Ok(out)
        }
        ("to_entries", 0) => match val {
            JVal::Obj(entries) => Ok(vec![JVal::Arr(
                entries
                    .iter()
                    .map(|(k, v)| JVal::Obj(vec![("key".into(), JVal::Str(k.clone())), ("value".into(), v.clone())]))
                    .collect(),
            )]),
            _ => Err("to_entries requires object".into()),
        },
        ("from_entries", 0) => match val {
            JVal::Arr(items) => {
                let mut out = JVal::Obj(Vec::new());
                for item in items {
                    let key_val = item
                        .obj_get("key")
                        .or_else(|| item.obj_get("Key"))
                        .or_else(|| item.obj_get("name"))
                        .or_else(|| item.obj_get("Name"));
                    let val_val = item
                        .obj_get("value")
                        .or_else(|| item.obj_get("Value"))
                        .cloned()
                        .unwrap_or(JVal::Null);
                    if let Some(JVal::Str(k)) = key_val {
                        out.obj_set(k.clone(), val_val);
                    }
                }
                Ok(vec![out])
            }
            _ => Err("from_entries requires array".into()),
        },
        ("with_entries", 1) => {
            let JVal::Obj(entries) = val else {
                return Err("with_entries requires object".into());
            };
            let mut out = JVal::Obj(Vec::new());
            for (k, v) in entries {
                let kv = JVal::Obj(vec![("key".into(), JVal::Str(k.clone())), ("value".into(), v.clone())]);
                for mapped in eval(&args[0], &kv, ctx)? {
                    let nk = mapped.obj_get("key").or_else(|| mapped.obj_get("name"));
                    let nv = mapped.obj_get("value").cloned().unwrap_or(JVal::Null);
                    if let Some(JVal::Str(ks)) = nk {
                        out.obj_set(ks.clone(), nv);
                    }
                }
            }
            Ok(vec![out])
        }
        ("del", 1) => {
            let mut copy = val.clone();
            if let Expr::Path(segs) = &args[0] {
                if let [PathSeg::Field(k, _)] = segs.as_slice() {
                    if let JVal::Obj(ref mut entries) = copy {
                        entries.retain(|(ek, _)| ek != k);
                    }
                } else if let [PathSeg::Index(idx_e, _)] = segs.as_slice() {
                    if let Some(iv) = eval(idx_e, val, ctx)?.first() {
                        match (&mut copy, iv) {
                            (JVal::Obj(entries), JVal::Str(k)) => entries.retain(|(ek, _)| ek != k),
                            (JVal::Arr(arr), JVal::Num(n)) => {
                                let i = trunc_f64(*n) as isize;
                                let idx = if i < 0 { (arr.len() as isize + i) as usize } else { i as usize };
                                if idx < arr.len() {
                                    arr.remove(idx);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(vec![copy])
        }
        ("tonumber", 0) => match val {
            JVal::Num(n) => Ok(vec![JVal::Num(*n)]),
            JVal::Str(s) => s
                .trim()
                .parse::<f64>()
                .map(|n| vec![JVal::Num(n)])
                .map_err(|_| format!("Invalid numeric literal '{s}'")),
            _ => Err("cannot convert to number".into()),
        },
        ("tostring", 0) => match val {
            JVal::Str(s) => Ok(vec![JVal::Str(s.clone())]),
            other => {
                let mut s = String::new();
                serialize_json(other, &mut s, true, false, "", 0);
                Ok(vec![JVal::Str(s)])
            }
        },
        ("tojson", 0) => {
            let mut s = String::new();
            serialize_json(val, &mut s, true, false, "", 0);
            Ok(vec![JVal::Str(s)])
        }
        ("fromjson", 0) => match val {
            JVal::Str(s) => {
                let mut jp = JsonParser::new(s.as_bytes());
                let parsed = jp.parse_value(0)?;
                Ok(vec![parsed])
            }
            _ => Err("fromjson requires string".into()),
        },
        ("ascii_downcase", 0) => match val {
            JVal::Str(s) => Ok(vec![JVal::Str(s.to_ascii_lowercase())]),
            _ => Err("ascii_downcase requires string".into()),
        },
        ("ascii_upcase", 0) => match val {
            JVal::Str(s) => Ok(vec![JVal::Str(s.to_ascii_uppercase())]),
            _ => Err("ascii_upcase requires string".into()),
        },
        ("ltrimstr", 1) | ("rtrimstr", 1) | ("startswith", 1) | ("endswith", 1) => {
            let JVal::Str(s) = val else {
                return Err("string function requires string input".into());
            };
            let pats = eval(&args[0], val, ctx)?;
            let mut out = Vec::new();
            for pv in pats {
                let JVal::Str(p) = pv else {
                    return Err("argument must be string".into());
                };
                match name {
                    "ltrimstr" => out.push(JVal::Str(s.strip_prefix(p.as_str()).unwrap_or(s).into())),
                    "rtrimstr" => out.push(JVal::Str(s.strip_suffix(p.as_str()).unwrap_or(s).into())),
                    "startswith" => out.push(JVal::Bool(s.starts_with(p.as_str()))),
                    _ => out.push(JVal::Bool(s.ends_with(p.as_str()))),
                }
            }
            Ok(out)
        }
        ("split", 1) | ("join", 1) => {
            let seps = eval(&args[0], val, ctx)?;
            let Some(JVal::Str(sep)) = seps.first() else {
                return Err("separator must be string".into());
            };
            if name == "split" {
                let JVal::Str(s) = val else {
                    return Err("split requires string".into());
                };
                let parts = if sep.is_empty() {
                    s.chars().map(|c| JVal::Str(c.to_string())).collect()
                } else {
                    s.split(sep.as_str()).map(|x| JVal::Str(x.into())).collect()
                };
                Ok(vec![JVal::Arr(parts)])
            } else {
                let JVal::Arr(arr) = val else {
                    return Err("join requires array".into());
                };
                let mut joined = String::new();
                for (idx, item) in arr.iter().enumerate() {
                    if idx > 0 {
                        joined.push_str(sep);
                    }
                    match item {
                        JVal::Null => {}
                        JVal::Str(s) => joined.push_str(s),
                        JVal::Bool(b) => joined.push_str(if *b { "true" } else { "false" }),
                        JVal::Num(n) => joined.push_str(&format_num(*n)),
                        _ => return Err("cannot join array containing objects/arrays".into()),
                    }
                }
                Ok(vec![JVal::Str(joined)])
            }
        }
        ("test", 1) => {
            let JVal::Str(s) = val else {
                return Err("test requires string".into());
            };
            let pats = eval(&args[0], val, ctx)?;
            let mut out = Vec::new();
            for pv in pats {
                let JVal::Str(p) = pv else {
                    return Err("regex pattern must be string".into());
                };
                let re = compile_regex_icase(p.as_bytes(), RegexSyntax::PosixExtended, false)
                    .map_err(|_| "invalid regex".to_string())?;
                out.push(JVal::Bool(re.find_next_captures(s.as_bytes(), 0, false).is_some()));
            }
            Ok(out)
        }
        ("sub", 2) | ("gsub", 2) => {
            let JVal::Str(s) = val else {
                return Err("sub/gsub requires string".into());
            };
            let pats = eval(&args[0], val, ctx)?;
            let reps = eval(&args[1], val, ctx)?;
            let (Some(JVal::Str(p)), Some(JVal::Str(rep))) = (pats.first(), reps.first()) else {
                return Err("pattern and replacement must be strings".into());
            };
            let re = compile_regex_icase(p.as_bytes(), RegexSyntax::PosixExtended, false)
                .map_err(|_| "invalid regex".to_string())?;
            let bytes = s.as_bytes();
            let mut out = Vec::new();
            let mut pos = 0usize;
            while pos <= bytes.len() {
                if let Some((so, eo, _)) = re.find_next_captures(bytes, pos, false) {
                    out.extend_from_slice(&bytes[pos..so]);
                    out.extend_from_slice(rep.as_bytes());
                    if eo > so {
                        pos = eo;
                    } else if pos < bytes.len() {
                        out.push(bytes[pos]);
                        pos += 1;
                    } else {
                        break;
                    }
                    if name == "sub" {
                        out.extend_from_slice(&bytes[pos..]);
                        break;
                    }
                } else {
                    out.extend_from_slice(&bytes[pos..]);
                    break;
                }
            }
            Ok(vec![JVal::Str(String::from_utf8_lossy(&out).into_owned())])
        }
        ("floor", 0) => match val {
            JVal::Num(n) => Ok(vec![JVal::Num(floor_f64(*n))]),
            _ => Err("floor requires number".into()),
        },
        ("ceil", 0) => match val {
            JVal::Num(n) => Ok(vec![JVal::Num(ceil_f64(*n))]),
            _ => Err("ceil requires number".into()),
        },
        ("round", 0) => match val {
            JVal::Num(n) => Ok(vec![JVal::Num(round_f64(*n))]),
            _ => Err("round requires number".into()),
        },
        ("abs", 0) => match val {
            JVal::Num(n) => Ok(vec![JVal::Num(abs_f64(*n))]),
            _ => Err("abs requires number".into()),
        },
        ("env", 0) => {
            let mut entries = Vec::new();
            for (k, v) in ctx.sys.env_vars() {
                entries.push((
                    String::from_utf8_lossy(&k).into_owned(),
                    JVal::Str(String::from_utf8_lossy(&v).into_owned()),
                ));
            }
            Ok(vec![JVal::Obj(entries)])
        }
        ("@text", 0) => eval_call("tostring", &[], val, ctx),
        ("@json", 0) => eval_call("tojson", &[], val, ctx),
        ("@base64", 0) => {
            let s = match eval_call("tostring", &[], val, ctx)?.pop() {
                Some(JVal::Str(s)) => s,
                _ => String::new(),
            };
            let enc = b64_encode_raw(s.as_bytes());
            Ok(vec![JVal::Str(String::from_utf8_lossy(&enc).into_owned())])
        }
        ("@base64d", 0) => {
            let JVal::Str(s) = val else {
                return Err("@base64d requires string".into());
            };
            let mut dec = Base64Decoder::new();
            let mut out = Vec::new();
            if !dec.feed(s.as_bytes(), false, &mut out) || !dec.finalize(&mut out) {
                return Err("invalid base64 data".into());
            }
            Ok(vec![JVal::Str(String::from_utf8_lossy(&out).into_owned())])
        }
        ("@uri", 0) => {
            let s = match eval_call("tostring", &[], val, ctx)?.pop() {
                Some(JVal::Str(s)) => s,
                _ => String::new(),
            };
            let mut out = String::new();
            for &b in s.as_bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            Ok(vec![JVal::Str(out)])
        }
        ("@csv", 0) | ("@tsv", 0) => {
            let JVal::Arr(arr) = val else {
                return Err("@csv/@tsv requires array".into());
            };
            let is_csv = name == "@csv";
            let mut row = String::new();
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    row.push(if is_csv { ',' } else { '\t' });
                }
                match item {
                    JVal::Null => {}
                    JVal::Bool(b) => row.push_str(if *b { "true" } else { "false" }),
                    JVal::Num(n) => row.push_str(&format_num(*n)),
                    JVal::Str(s) => {
                        if is_csv {
                            row.push('"');
                            for ch in s.chars() {
                                if ch == '"' {
                                    row.push('"');
                                }
                                row.push(ch);
                            }
                            row.push('"');
                        } else {
                            for ch in s.chars() {
                                match ch {
                                    '\t' => row.push_str("\\t"),
                                    '\n' => row.push_str("\\n"),
                                    '\r' => row.push_str("\\r"),
                                    '\\' => row.push_str("\\\\"),
                                    c => row.push(c),
                                }
                            }
                        }
                    }
                    _ => return Err("cannot format object/array as csv/tsv cell".into()),
                }
            }
            Ok(vec![JVal::Str(row)])
        }
        ("@sh", 0) => {
            let s = match eval_call("tostring", &[], val, ctx)?.pop() {
                Some(JVal::Str(s)) => s,
                _ => String::new(),
            };
            let mut out = String::from("'");
            for ch in s.chars() {
                if ch == '\'' {
                    out.push_str("'\\''");
                } else {
                    out.push(ch);
                }
            }
            out.push('\'');
            Ok(vec![JVal::Str(out)])
        }
        _ => Err(format!("{name}/{} is not defined", args.len())),
    }
}

fn eval(expr: &Expr, val: &JVal, ctx: &mut EvalCtx<'_>) -> Result<Vec<JVal>, String> {
    match expr {
        Expr::Identity => Ok(vec![val.clone()]),
        Expr::Recurse => {
            fn walk(v: &JVal, out: &mut Vec<JVal>) {
                out.push(v.clone());
                match v {
                    JVal::Arr(a) => {
                        for item in a {
                            walk(item, out);
                        }
                    }
                    JVal::Obj(e) => {
                        for (_, child) in e {
                            walk(child, out);
                        }
                    }
                    _ => {}
                }
            }
            let mut out = Vec::new();
            walk(val, &mut out);
            Ok(out)
        }
        Expr::Literal(v) => Ok(vec![v.clone()]),
        Expr::Var(name) => ctx
            .vars
            .get(name)
            .cloned()
            .map(|v| vec![v])
            .ok_or_else(|| format!("${name} is not defined")),
        Expr::InterpStr(parts) => {
            let mut s = String::new();
            for p in parts {
                match p {
                    InterpPart::Text(t) => s.push_str(t),
                    InterpPart::Code(e) => {
                        let vals = eval(e, val, ctx)?;
                        if let Some(first) = vals.first() {
                            match first {
                                JVal::Str(ss) => s.push_str(ss),
                                other => serialize_json(other, &mut s, true, false, "", 0),
                            }
                        }
                    }
                }
            }
            Ok(vec![JVal::Str(s)])
        }
        Expr::Path(segs) => {
            let mut cur = vec![val.clone()];
            for seg in segs {
                let mut next = Vec::new();
                for item in &cur {
                    next.extend(eval_step(item, seg, ctx)?);
                }
                cur = next;
            }
            Ok(cur)
        }
        Expr::Postfix(base, seg) => {
            let bases = eval(base, val, ctx)?;
            let mut out = Vec::new();
            for b in &bases {
                out.extend(eval_step(b, seg, ctx)?);
            }
            Ok(out)
        }
        Expr::Pipe(l, r) => {
            let mids = eval(l, val, ctx)?;
            let mut out = Vec::new();
            for m in &mids {
                out.extend(eval(r, m, ctx)?);
            }
            Ok(out)
        }
        Expr::Comma(l, r) => {
            let mut out = eval(l, val, ctx)?;
            out.extend(eval(r, val, ctx)?);
            Ok(out)
        }
        Expr::Array(None) => Ok(vec![JVal::Arr(Vec::new())]),
        Expr::Array(Some(inner)) => Ok(vec![JVal::Arr(eval(inner, val, ctx)?)]),
        Expr::Object(pairs) => {
            let mut acc: Vec<Vec<(String, JVal)>> = vec![Vec::new()];
            for (kspec, vspec) in pairs {
                let keys: Vec<String> = match kspec {
                    ObjKeySpec::Static(s) => vec![s.clone()],
                    ObjKeySpec::Ident(id) => vec![id.clone()],
                    ObjKeySpec::Expr(ke) => eval(ke, val, ctx)?
                        .into_iter()
                        .filter_map(|v| match v {
                            JVal::Str(s) => Some(s),
                            _ => None,
                        })
                        .collect(),
                };
                let vals: Vec<JVal> = match (kspec, vspec) {
                    (_, Some(ve)) => eval(ve, val, ctx)?,
                    (ObjKeySpec::Ident(id), None) => vec![val.obj_get(id).cloned().unwrap_or(JVal::Null)],
                    (ObjKeySpec::Static(s), None) => vec![val.obj_get(s).cloned().unwrap_or(JVal::Null)],
                    _ => vec![JVal::Null],
                };
                let mut next_acc = Vec::new();
                for base in &acc {
                    for k in &keys {
                        for vv in &vals {
                            let mut cloned = base.clone();
                            if let Some(slot) = cloned.iter_mut().find(|(ek, _)| ek == k) {
                                slot.1 = vv.clone();
                            } else {
                                cloned.push((k.clone(), vv.clone()));
                            }
                            next_acc.push(cloned);
                        }
                    }
                }
                acc = next_acc;
            }
            Ok(acc.into_iter().map(JVal::Obj).collect())
        }
        Expr::UnaryNeg(inner) => {
            let vals = eval(inner, val, ctx)?;
            vals.into_iter()
                .map(|v| match v {
                    JVal::Num(n) => Ok(JVal::Num(-n)),
                    other => Err(format!("{} cannot be negated", other.type_name())),
                })
                .collect()
        }
        Expr::Bin(op, l, r) => match op {
            BinOp::And => {
                let ls = eval(l, val, ctx)?;
                let mut out = Vec::new();
                for lv in ls {
                    if !lv.is_truthy() {
                        out.push(JVal::Bool(false));
                    } else {
                        for rv in eval(r, val, ctx)? {
                            out.push(JVal::Bool(rv.is_truthy()));
                        }
                    }
                }
                Ok(out)
            }
            BinOp::Or => {
                let ls = eval(l, val, ctx)?;
                let mut out = Vec::new();
                for lv in ls {
                    if lv.is_truthy() {
                        out.push(JVal::Bool(true));
                    } else {
                        for rv in eval(r, val, ctx)? {
                            out.push(JVal::Bool(rv.is_truthy()));
                        }
                    }
                }
                Ok(out)
            }
            BinOp::Alt => {
                let ls: Vec<JVal> = eval(l, val, ctx)?
                    .into_iter()
                    .filter(JVal::is_truthy)
                    .collect();
                if ls.is_empty() {
                    eval(r, val, ctx)
                } else {
                    Ok(ls)
                }
            }
            _ => {
                let ls = eval(l, val, ctx)?;
                let rs = eval(r, val, ctx)?;
                let mut out = Vec::new();
                for lv in &ls {
                    for rv in &rs {
                        out.push(apply_bin(*op, lv, rv)?);
                    }
                }
                Ok(out)
            }
        },
        Expr::Bind(val_e, vname, body) => {
            let bound = eval(val_e, val, ctx)?;
            let prev = ctx.vars.get(vname).cloned();
            let mut out = Vec::new();
            for bv in bound {
                ctx.vars.insert(vname.clone(), bv);
                out.extend(eval(body, val, ctx)?);
            }
            if let Some(p) = prev {
                ctx.vars.insert(vname.clone(), p);
            } else {
                ctx.vars.remove(vname);
            }
            Ok(out)
        }
        Expr::Update(target, op, rhs) => Ok(vec![update_target(target, val.clone(), *op, rhs, ctx)?]),
        Expr::If(branches, else_b) => {
            for (cond, body) in branches {
                if eval(cond, val, ctx)?.into_iter().any(|c| c.is_truthy()) {
                    return eval(body, val, ctx);
                }
            }
            if let Some(eb) = else_b {
                eval(eb, val, ctx)
            } else {
                Ok(vec![val.clone()])
            }
        }
        Expr::TryCatch(body, handler) => match eval(body, val, ctx) {
            Ok(v) => Ok(v),
            Err(err_msg) => match handler {
                Some(h) => eval(h, &JVal::Str(err_msg), ctx),
                None => Ok(Vec::new()),
            },
        },
        Expr::Reduce(gen_expr, vname, init, update) => {
            let mut acc = eval(init, val, ctx)?.into_iter().next().unwrap_or(JVal::Null);
            let items = eval(gen_expr, val, ctx)?;
            let prev = ctx.vars.get(vname).cloned();
            for item in items {
                ctx.vars.insert(vname.clone(), item);
                acc = eval(update, &acc, ctx)?.into_iter().next().unwrap_or(JVal::Null);
            }
            if let Some(p) = prev {
                ctx.vars.insert(vname.clone(), p);
            } else {
                ctx.vars.remove(vname);
            }
            Ok(vec![acc])
        }
        Expr::Call(name, args) => eval_call(name, args, val, ctx),
    }
}

pub fn run_jq(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut compact = false;
    let mut null_input = false;
    let mut exit_status = false;
    let mut slurp = false;
    let mut raw_input = false;
    let mut raw_output = false;
    let mut join_output = false;
    let mut sort_keys = false;
    let mut indent_str = String::from("  ");
    let mut filter_file: Option<&[u8]> = None;
    let mut vars: BTreeMap<String, JVal> = BTreeMap::new();
    let mut positionals: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            positionals.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            match name {
                b"--help" => return write_stdout_checked(sys, program_name, JQ_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, JQ_VERSION, 1).err().unwrap_or(0),
                b"--compact-output" => compact = true,
                b"--null-input" => null_input = true,
                b"--exit-status" => exit_status = true,
                b"--slurp" => slurp = true,
                b"--raw-input" => raw_input = true,
                b"--raw-output" => raw_output = true,
                b"--join-output" => {
                    raw_output = true;
                    join_output = true;
                }
                b"--sort-keys" => sort_keys = true,
                b"--tab" => indent_str = "\t".into(),
                b"--monochrome-output" | b"--color-output" => {}
                b"--indent" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return 2,
                    };
                    let n = core::str::from_utf8(v)
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(2)
                        .min(8);
                    indent_str = " ".repeat(n);
                }
                b"--from-file" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return 2,
                    };
                    filter_file = Some(v);
                }
                b"--arg" | b"--argjson" => {
                    if i + 2 >= args.len() {
                        emit_stderr(sys, &format_error(program_name, None, b"option requires two arguments"));
                        return 2;
                    }
                    let vname = String::from_utf8_lossy(args[i + 1]).into_owned();
                    let raw_v = args[i + 2];
                    i += 2;
                    if name == b"--arg" {
                        vars.insert(vname, JVal::Str(String::from_utf8_lossy(raw_v).into_owned()));
                    } else {
                        let mut jp = JsonParser::new(raw_v);
                        match jp.parse_value(0) {
                            Ok(jv) => {
                                vars.insert(vname, jv);
                            }
                            Err(msg) => {
                                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                                return 2;
                            }
                        }
                    }
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 2;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'h' => return write_stdout_checked(sys, program_name, JQ_HELP, 1).err().unwrap_or(0),
                b'V' => return write_stdout_checked(sys, program_name, JQ_VERSION, 1).err().unwrap_or(0),
                b'c' => compact = true,
                b'n' => null_input = true,
                b'e' => exit_status = true,
                b's' => slurp = true,
                b'R' => raw_input = true,
                b'r' => raw_output = true,
                b'j' => {
                    raw_output = true;
                    join_output = true;
                }
                b'S' => sort_keys = true,
                b'M' | b'C' => {}
                b'f' => {
                    let v = if j + 1 < a.len() {
                        let r = &a[j + 1..];
                        j = a.len();
                        r
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i]
                    } else {
                        return 2;
                    };
                    filter_file = Some(v);
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 2;
                }
            }
            j += 1;
        }
        i += 1;
    }

    let (filter_src, file_args) = if let Some(ff) = filter_file {
        match sys.read_file(ff) {
            Ok(b) => (b, positionals),
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), ff));
                return 2;
            }
        }
    } else if positionals.is_empty() {
        (b".".to_vec(), Vec::new())
    } else {
        let f = positionals[0].to_vec();
        (f, positionals[1..].to_vec())
    };

    let ast = match FilterParser::new(&filter_src).parse() {
        Ok(e) => e,
        Err(msg) => {
            emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
            return 3;
        }
    };

    let mut inputs: Vec<JVal> = Vec::new();
    if null_input {
        inputs.push(JVal::Null);
    } else {
        let sources: Vec<Vec<u8>> = if file_args.is_empty() {
            match read_all_stdin(sys) {
                Ok(b) => vec![b],
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), b"stdin"));
                    return 2;
                }
            }
        } else {
            let mut list = Vec::new();
            for p in file_args {
                let data = if p == b"-" {
                    read_all_stdin(sys)
                } else {
                    sys.read_file(p)
                };
                match data {
                    Ok(b) => list.push(b),
                    Err(e) => {
                        emit_stderr(sys, &format_error(program_name, Some(e), p));
                        return 2;
                    }
                }
            }
            list
        };

        if raw_input {
            let mut combined_lines = Vec::new();
            for src in sources {
                if slurp {
                    combined_lines.push(String::from_utf8_lossy(&src).into_owned());
                } else {
                    for ln in src.split(|&b| b == b'\n') {
                        let line = ln.strip_suffix(b"\r").unwrap_or(ln);
                        if line.is_empty() && src.ends_with(b"\n") {
                            continue;
                        }
                        inputs.push(JVal::Str(String::from_utf8_lossy(line).into_owned()));
                    }
                }
            }
            if slurp {
                inputs.push(JVal::Str(combined_lines.join("")));
            }
        } else {
            for src in sources {
                match parse_json_stream(&src) {
                    Ok(mut v) => inputs.append(&mut v),
                    Err(msg) => {
                        emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                        return 4;
                    }
                }
            }
            if slurp {
                let arr = core::mem::take(&mut inputs);
                inputs.push(JVal::Arr(arr));
            }
        }
    }

    let mut ctx = EvalCtx { vars, sys };
    let mut out = String::new();
    let mut last_val: Option<JVal> = None;

    for inp in &inputs {
        let produced = match eval(&ast, inp, &mut ctx) {
            Ok(v) => v,
            Err(msg) => {
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return 5;
            }
        };
        for pv in produced {
            if raw_output {
                if let JVal::Str(ref s) = pv {
                    out.push_str(s);
                } else {
                    serialize_json(&pv, &mut out, compact, sort_keys, &indent_str, 0);
                }
            } else {
                serialize_json(&pv, &mut out, compact, sort_keys, &indent_str, 0);
            }
            if !join_output {
                out.push('\n');
            }
            last_val = Some(pv);
        }
    }

    if !out.is_empty() {
        if let Err(rc) = write_stdout_checked(sys, program_name, out.as_bytes(), 2) {
            return rc;
        }
    }
    if exit_status {
        match last_val {
            Some(v) if v.is_truthy() => 0,
            Some(_) => 1,
            None => 4,
        }
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn jq_queries_pipes_builtins_args_and_updates() {
        let mut sys = MockSys::default();
        sys.stdin = br#"{"users":[{"name":"alice","score":10},{"name":"bob","score":25}]}"#.to_vec();
        assert_eq!(
            run_jq(b"jq", &[b"-r", b".users[] | select(.score > 15) | .name"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"bob\n");

        let mut s2 = MockSys::default();
        s2.stdin = br#"{"a":1,"b":[2,3]}"#.to_vec();
        assert_eq!(
            run_jq(
                b"jq",
                &[b"-c", b"--arg", b"tag", b"ok", b". + {tag: $tag, sum: (.b | add)}"],
                &mut s2,
            ),
            0
        );
        assert_eq!(s2.stdout, b"{\"a\":1,\"b\":[2,3],\"tag\":\"ok\",\"sum\":5}\n");

        let mut s3 = MockSys::default();
        s3.stdin = b"{\"x\":5}".to_vec();
        assert_eq!(run_jq(b"jq", &[b"-c", b".x += 3"], &mut s3), 0);
        assert_eq!(s3.stdout, b"{\"x\":8}\n");
    }
}
