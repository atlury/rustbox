use crate::value::{ObjMap, V, err, parse_single, range_obj};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::cmp::Ordering;

const STDLIB: &str = r#"
def true: 0 == 0;
def false: 0 != 0;
def not: if . then false else true end;
def select(f): if f then . else empty end;
def tostring: "\(.)";
def range(from; to): range(from; to; 1);
def range(to): range(0; to; 1);
def repeat(f): def rec: f, rec; rec;
def recurse(f): def rec: ., (f | rec); rec;
def recurse: recurse(.[]?);
def recurse(f; cond): recurse(f | select(cond));
def while(cond; update): def rec: if cond then ., (update | rec) else empty end; rec;
def until(cond; update): def rec: if cond then . else update | rec end; rec;
def paths: skip(1; path(..));
def paths(p): skip(1; path_value(..)) | if .[1] | p then .[0] else empty end;
def getpath($path): reduce $path[] as $p (.; .[$p]);
def setpath($path; $x): getpath($path) = $x;
def delpaths($paths): reduce $paths[] as $path (.; getpath($path) |= empty);
def map(f): [.[] | f];
def map_values(f): .[] |= f;
def walk(f): .. |= f;
def del(f): f |= empty;
def first: .[0];
def last: .[-1];
def nth(n): .[n];
def nth(n; g): first(skip(n; g));
def join($s): .[] |= tostring | .[:-1][] += $s | reduce .[] as $x (""; . + $x);
def to_entries: [key_values[] as [$key, $value] | { $key, $value }];
def from_entries: reduce (.[] | { (.key): .value }) as $x ({}; . + $x);
def with_entries(f): to_entries | map(f) | from_entries;
def isempty(g): first((g | false), true);
def all(g; cond): isempty(g | cond and empty);
def any(g; cond): isempty(g | cond or empty) | not;
def all(cond): all(.[]; cond);
def any(cond): any(.[]; cond);
def all: all(.[]; .);
def any: any(.[]; .);
def keys: keys_unsorted | sort;
def add: reduce .[] as $x (null; . + $x);
def min: sort | first;
def max: sort | last;
def reverse: [range(length-1; -1; -1) as $i | .[$i]];
def values: select(. != null);
def arrays: select(type == "array");
def objects: select(type == "object");
def numbers: select(type == "number");
def strings: select(type == "string");
def booleans: select(type == "boolean");
def nulls: select(. == null);
def iterables: select(type == "array" or type == "object");
def scalars: select(type != "array" and type != "object");
def split($d): . / $d;
def sort_by(f): [to_entries[] | [(.value | [f]), .key, .value]] | sort | map(.[2]);
"#;

// ─── Lexer ──────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Dot,
    DotDot,
    DotField(String),
    Quest,
    Pipe,
    Comma,
    Semi,
    Colon,
    LParen,
    RParen,
    LBrack,
    RBrack,
    LBrace,
    RBrace,
    Assign,
    Update,
    AddEq,
    SubEq,
    MulEq,
    DivEq,
    RemEq,
    AltEq,
    Alt,
    Eq,
    Ne,
    Le,
    Ge,
    Lt,
    Gt,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Num(String),
    Ident(String),
    Var(String),
    Str(Vec<RawStrPart>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RawStrPart {
    Lit(String),
    Code(String),
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn decode_hex4(s: &[u8]) -> Option<u16> {
    if s.len() < 4 {
        return None;
    }
    let mut v = 0u16;
    for &b in &s[..4] {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | (d as u16);
    }
    Some(v)
}

fn lex_string(src: &str, mut i: usize) -> Result<(Vec<RawStrPart>, usize), String> {
    let b = src.as_bytes();
    i += 1; // skip opening '"'
    let mut parts = Vec::new();
    let mut cur = String::new();
    while i < b.len() {
        match b[i] {
            b'"' => {
                if !cur.is_empty() || parts.is_empty() {
                    parts.push(RawStrPart::Lit(cur));
                }
                return Ok((parts, i + 1));
            }
            0x00..=0x1f => return Err(err("control char in filter string")),
            b'\\' => {
                i += 1;
                let Some(&esc) = b.get(i) else {
                    return Err(err("unterminated escape"));
                };
                i += 1;
                match esc {
                    b'"' => cur.push('"'),
                    b'\\' => cur.push('\\'),
                    b'/' => cur.push('/'),
                    b'b' => cur.push('\u{08}'),
                    b'f' => cur.push('\u{0c}'),
                    b'n' => cur.push('\n'),
                    b'r' => cur.push('\r'),
                    b't' => cur.push('\t'),
                    b'u' => {
                        let hi = decode_hex4(&b[i..]).ok_or_else(|| err("bad \\u escape"))?;
                        i += 4;
                        let cp = if (0xD800..=0xDBFF).contains(&hi) {
                            if b.get(i..i + 2) != Some(b"\\u") {
                                return Err(err("unpaired surrogate"));
                            }
                            i += 2;
                            let lo = decode_hex4(&b[i..]).ok_or_else(|| err("bad \\u escape"))?;
                            i += 4;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err(err("bad low surrogate"));
                            }
                            0x10000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00))
                        } else {
                            hi as u32
                        };
                        cur.push(char::from_u32(cp).ok_or_else(|| err("bad unicode scalar"))?);
                    }
                    b'(' => {
                        if !cur.is_empty() {
                            parts.push(RawStrPart::Lit(core::mem::take(&mut cur)));
                        }
                        let expr_start = i;
                        let mut depth = 1usize;
                        while i < b.len() && depth > 0 {
                            match b[i] {
                                b'#' => {
                                    while i < b.len() && b[i] != b'\n' {
                                        i += 1;
                                    }
                                }
                                b'"' => {
                                    let (_, next_i) = lex_string(src, i)?;
                                    i = next_i;
                                    continue;
                                }
                                b'(' => depth += 1,
                                b')' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            i += 1;
                        }
                        if depth != 0 {
                            return Err(err("unclosed string interpolation"));
                        }
                        parts.push(RawStrPart::Code(String::from(&src[expr_start..i])));
                        i += 1; // skip ')'
                    }
                    _ => return Err(err("invalid string escape")),
                }
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err(err("unterminated string"))
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'"' {
            let (parts, next_i) = lex_string(src, i)?;
            out.push(Tok::Str(parts));
            i = next_i;
            continue;
        }
        if c == b'.' {
            if b.get(i + 1) == Some(&b'.') {
                out.push(Tok::DotDot);
                i += 2;
                continue;
            }
            if b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                let start = i;
                i += 1;
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                if matches!(b.get(i), Some(b'e' | b'E')) {
                    i += 1;
                    if matches!(b.get(i), Some(b'+' | b'-')) {
                        i += 1;
                    }
                    let d0 = i;
                    while b.get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                    if i == d0 {
                        return Err(err("invalid number exponent"));
                    }
                }
                out.push(Tok::Num(["0", &src[start..i]].concat()));
                continue;
            }
            if b.get(i + 1).copied().is_some_and(is_ident_start) {
                let start = i + 1;
                i += 2;
                while b.get(i).copied().is_some_and(is_ident_cont) {
                    i += 1;
                }
                out.push(Tok::DotField(String::from(&src[start..i])));
                continue;
            }
            out.push(Tok::Dot);
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if b.get(i) == Some(&b'.') && b.get(i + 1) != Some(&b'.') {
                i += 1;
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
            if matches!(b.get(i), Some(b'e' | b'E')) {
                i += 1;
                if matches!(b.get(i), Some(b'+' | b'-')) {
                    i += 1;
                }
                let d0 = i;
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                if i == d0 {
                    return Err(err("invalid number exponent"));
                }
            }
            out.push(Tok::Num(String::from(&src[start..i])));
            continue;
        }
        if c == b'$' {
            let start = i + 1;
            if !b.get(start).copied().is_some_and(is_ident_start) {
                return Err(err("invalid variable name"));
            }
            i = start + 1;
            while b.get(i).copied().is_some_and(is_ident_cont) {
                i += 1;
            }
            out.push(Tok::Var(String::from(&src[start..i])));
            continue;
        }
        if is_ident_start(c) {
            let start = i;
            i += 1;
            while b.get(i).copied().is_some_and(is_ident_cont) {
                i += 1;
            }
            out.push(Tok::Ident(String::from(&src[start..i])));
            continue;
        }
        if b.get(i..i + 3) == Some(b"//=") {
            out.push(Tok::AltEq);
            i += 3;
            continue;
        }
        if let Some(two) = b.get(i..i + 2) {
            let tok = match two {
                b"|=" => Some(Tok::Update),
                b"+=" => Some(Tok::AddEq),
                b"-=" => Some(Tok::SubEq),
                b"*=" => Some(Tok::MulEq),
                b"/=" => Some(Tok::DivEq),
                b"%=" => Some(Tok::RemEq),
                b"//" => Some(Tok::Alt),
                b"==" => Some(Tok::Eq),
                b"!=" => Some(Tok::Ne),
                b"<=" => Some(Tok::Le),
                b">=" => Some(Tok::Ge),
                _ => None,
            };
            if let Some(t) = tok {
                out.push(t);
                i += 2;
                continue;
            }
        }
        let tok = match c {
            b'?' => Tok::Quest,
            b'|' => Tok::Pipe,
            b',' => Tok::Comma,
            b';' => Tok::Semi,
            b':' => Tok::Colon,
            b'(' => Tok::LParen,
            b')' => Tok::RParen,
            b'[' => Tok::LBrack,
            b']' => Tok::RBrack,
            b'{' => Tok::LBrace,
            b'}' => Tok::RBrace,
            b'=' => Tok::Assign,
            b'<' => Tok::Lt,
            b'>' => Tok::Gt,
            b'+' => Tok::Add,
            b'-' => Tok::Sub,
            b'*' => Tok::Mul,
            b'/' => Tok::Div,
            b'%' => Tok::Rem,
            _ => return Err(err("unexpected character in filter")),
        };
        out.push(tok);
        i += 1;
    }
    Ok(out)
}

// ─── AST & Parser ───────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MathOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
enum BinOp {
    Pipe(Option<Pat>),
    Comma,
    Assign,
    Update,
    UpdateMath(MathOp),
    UpdateAlt,
    Alt,
    Or,
    And,
    Cmp(CmpOp),
    Math(MathOp),
}

impl BinOp {
    fn prec(&self) -> u8 {
        match self {
            Self::Pipe(None) => 0,
            Self::Comma => 1,
            Self::Pipe(Some(_)) => 2,
            Self::Assign | Self::Update | Self::UpdateMath(_) | Self::UpdateAlt => 3,
            Self::Alt => 4,
            Self::Or => 5,
            Self::And => 6,
            Self::Cmp(CmpOp::Eq | CmpOp::Ne) => 7,
            Self::Cmp(_) => 8,
            Self::Math(MathOp::Add | MathOp::Sub) => 9,
            Self::Math(MathOp::Mul | MathOp::Div) => 10,
            Self::Math(MathOp::Rem) => 11,
        }
    }
    fn right_assoc(&self) -> bool {
        matches!(
            self,
            Self::Pipe(_) | Self::Assign | Self::Update | Self::UpdateMath(_) | Self::UpdateAlt
        )
    }
}

#[derive(Clone, Debug)]
enum Pat {
    Var(String),
    Arr(Vec<Pat>),
    Obj(Vec<(Expr, Pat)>),
}

#[derive(Clone, Debug)]
enum StrPart {
    Lit(String),
    Expr(Expr),
}

#[derive(Clone, Debug)]
enum PathPart {
    Index(Expr),
    Values,
    Range(Option<Expr>, Option<Expr>),
}

#[derive(Clone, Debug)]
struct PathStep {
    part: PathPart,
    optional: bool,
}

#[derive(Clone, Debug)]
struct Def {
    name: String,
    args: Vec<DefArg>,
    body: Expr,
}

#[derive(Clone, Debug)]
enum DefArg {
    Var(String),
    Filter(String),
}

#[derive(Clone, Debug)]
enum Expr {
    Id,
    Recurse,
    Empty,
    Num(V),
    Str(Vec<StrPart>),
    Arr(Option<Box<Expr>>),
    Obj(Vec<(Expr, Expr)>),
    Neg(Box<Expr>),
    Bin(Box<Expr>, BinOp, Box<Expr>),
    If(Vec<(Expr, Expr)>, Option<Box<Expr>>),
    Try(Box<Expr>, Option<Box<Expr>>),
    Reduce(Box<Expr>, Pat, Box<Expr>, Box<Expr>),
    Foreach(Box<Expr>, Pat, Box<Expr>, Box<Expr>, Option<Box<Expr>>),
    Label(String, Box<Expr>),
    Break(String),
    Defs(Vec<Def>, Box<Expr>),
    Var(String),
    Call(String, Vec<Expr>),
    Path(Box<Expr>, Vec<PathStep>),
}

impl Expr {
    fn lit_str(s: String) -> Self {
        Self::Str(vec![StrPart::Lit(s)])
    }
    fn push_step(self, step: PathStep) -> Self {
        match self {
            Self::Path(base, mut steps) => {
                steps.push(step);
                Self::Path(base, steps)
            }
            other => Self::Path(Box::new(other), vec![step]),
        }
    }
}

struct P<'a> {
    toks: &'a [Tok],
    pos: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<&'a Tok> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }
    fn eat(&mut self, want: &Tok) -> bool {
        if self.peek() == Some(want) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn eat_kw(&mut self, kw: &str) -> bool {
        if let Some(Tok::Ident(s)) = self.peek()
            && s == kw
        {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(s)) if s == kw)
    }
    fn expect(&mut self, want: &Tok) -> Result<(), String> {
        if self.eat(want) {
            Ok(())
        } else {
            Err(err("syntax error"))
        }
    }
    fn expect_kw(&mut self, kw: &str) -> Result<(), String> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(err("syntax error"))
        }
    }

    fn parse_str_parts(&self, raw: &[RawStrPart]) -> Result<Vec<StrPart>, String> {
        if self.depth > 64 {
            return Err(err("filter nesting too deep"));
        }
        let mut out = Vec::with_capacity(raw.len());
        for p in raw {
            match p {
                RawStrPart::Lit(s) => out.push(StrPart::Lit(s.clone())),
                RawStrPart::Code(code) => {
                    let sub_toks = tokenize(code)?;
                    let mut sp = P {
                        toks: &sub_toks,
                        pos: 0,
                        depth: self.depth + 1,
                    };
                    let e = sp.parse_program()?;
                    if sp.pos != sub_toks.len() {
                        return Err(err("trailing tokens in interpolation"));
                    }
                    out.push(StrPart::Expr(e));
                }
            }
        }
        Ok(out)
    }

    fn parse_defs(&mut self) -> Result<Vec<Def>, String> {
        let mut defs = Vec::new();
        while self.eat_kw("def") {
            let Some(Tok::Ident(name)) = self.next() else {
                return Err(err("expected function name"));
            };
            let name = name.clone();
            let mut args = Vec::new();
            if self.eat(&Tok::LParen) {
                loop {
                    match self.next() {
                        Some(Tok::Var(v)) => args.push(DefArg::Var(v.clone())),
                        Some(Tok::Ident(f)) => args.push(DefArg::Filter(f.clone())),
                        _ => return Err(err("expected def parameter")),
                    }
                    if self.eat(&Tok::Semi) {
                        continue;
                    }
                    self.expect(&Tok::RParen)?;
                    break;
                }
            }
            self.expect(&Tok::Colon)?;
            let body = self.parse_program()?;
            self.expect(&Tok::Semi)?;
            defs.push(Def { name, args, body });
        }
        Ok(defs)
    }

    fn parse_program(&mut self) -> Result<Expr, String> {
        if self.depth > 64 {
            return Err(err("filter nesting too deep"));
        }
        self.depth += 1;
        let defs = self.parse_defs()?;
        let body = self.parse_term(true)?;
        self.depth -= 1;
        if defs.is_empty() {
            Ok(body)
        } else {
            Ok(Expr::Defs(defs, Box::new(body)))
        }
    }

    fn parse_pattern(&mut self) -> Result<Pat, String> {
        match self.next() {
            Some(Tok::Var(v)) => Ok(Pat::Var(v.clone())),
            Some(Tok::LBrack) => {
                let mut items = Vec::new();
                loop {
                    items.push(self.parse_pattern()?);
                    if self.eat(&Tok::Comma) {
                        continue;
                    }
                    self.expect(&Tok::RBrack)?;
                    break;
                }
                Ok(Pat::Arr(items))
            }
            Some(Tok::LBrace) => {
                let mut entries = Vec::new();
                loop {
                    let (key, pat) = match self.next() {
                        Some(Tok::Var(v)) => {
                            let name = v.clone();
                            let pat = if self.eat(&Tok::Colon) {
                                self.parse_pattern()?
                            } else {
                                Pat::Var(name.clone())
                            };
                            (Expr::lit_str(name), pat)
                        }
                        Some(Tok::Ident(id)) => {
                            let key = Expr::lit_str(id.clone());
                            self.expect(&Tok::Colon)?;
                            (key, self.parse_pattern()?)
                        }
                        Some(Tok::Str(raw)) => {
                            let key = Expr::Str(self.parse_str_parts(raw)?);
                            self.expect(&Tok::Colon)?;
                            (key, self.parse_pattern()?)
                        }
                        Some(Tok::LParen) => {
                            let key = self.parse_program()?;
                            self.expect(&Tok::RParen)?;
                            self.expect(&Tok::Colon)?;
                            (key, self.parse_pattern()?)
                        }
                        _ => return Err(err("invalid object pattern")),
                    };
                    entries.push((key, pat));
                    if self.eat(&Tok::Comma) {
                        if self.eat(&Tok::RBrace) {
                            break;
                        }
                        continue;
                    }
                    self.expect(&Tok::RBrace)?;
                    break;
                }
                Ok(Pat::Obj(entries))
            }
            _ => Err(err("expected binding pattern")),
        }
    }

    fn parse_binop(&mut self, with_comma: bool) -> Result<Option<BinOp>, String> {
        let op = match self.peek() {
            Some(Tok::Pipe) => {
                self.pos += 1;
                BinOp::Pipe(None)
            }
            Some(Tok::Comma) if with_comma => {
                self.pos += 1;
                BinOp::Comma
            }
            Some(Tok::Ident(s)) if s == "as" => {
                self.pos += 1;
                let pat = self.parse_pattern()?;
                self.expect(&Tok::Pipe)?;
                BinOp::Pipe(Some(pat))
            }
            Some(Tok::Assign) => {
                self.pos += 1;
                BinOp::Assign
            }
            Some(Tok::Update) => {
                self.pos += 1;
                BinOp::Update
            }
            Some(Tok::AddEq) => {
                self.pos += 1;
                BinOp::UpdateMath(MathOp::Add)
            }
            Some(Tok::SubEq) => {
                self.pos += 1;
                BinOp::UpdateMath(MathOp::Sub)
            }
            Some(Tok::MulEq) => {
                self.pos += 1;
                BinOp::UpdateMath(MathOp::Mul)
            }
            Some(Tok::DivEq) => {
                self.pos += 1;
                BinOp::UpdateMath(MathOp::Div)
            }
            Some(Tok::RemEq) => {
                self.pos += 1;
                BinOp::UpdateMath(MathOp::Rem)
            }
            Some(Tok::AltEq) => {
                self.pos += 1;
                BinOp::UpdateAlt
            }
            Some(Tok::Alt) => {
                self.pos += 1;
                BinOp::Alt
            }
            Some(Tok::Ident(s)) if s == "or" => {
                self.pos += 1;
                BinOp::Or
            }
            Some(Tok::Ident(s)) if s == "and" => {
                self.pos += 1;
                BinOp::And
            }
            Some(Tok::Eq) => {
                self.pos += 1;
                BinOp::Cmp(CmpOp::Eq)
            }
            Some(Tok::Ne) => {
                self.pos += 1;
                BinOp::Cmp(CmpOp::Ne)
            }
            Some(Tok::Lt) => {
                self.pos += 1;
                BinOp::Cmp(CmpOp::Lt)
            }
            Some(Tok::Le) => {
                self.pos += 1;
                BinOp::Cmp(CmpOp::Le)
            }
            Some(Tok::Gt) => {
                self.pos += 1;
                BinOp::Cmp(CmpOp::Gt)
            }
            Some(Tok::Ge) => {
                self.pos += 1;
                BinOp::Cmp(CmpOp::Ge)
            }
            Some(Tok::Add) => {
                self.pos += 1;
                BinOp::Math(MathOp::Add)
            }
            Some(Tok::Sub) => {
                self.pos += 1;
                BinOp::Math(MathOp::Sub)
            }
            Some(Tok::Mul) => {
                self.pos += 1;
                BinOp::Math(MathOp::Mul)
            }
            Some(Tok::Div) => {
                self.pos += 1;
                BinOp::Math(MathOp::Div)
            }
            Some(Tok::Rem) => {
                self.pos += 1;
                BinOp::Math(MathOp::Rem)
            }
            _ => return Ok(None),
        };
        Ok(Some(op))
    }

    fn parse_term(&mut self, with_comma: bool) -> Result<Expr, String> {
        let head = self.parse_atom()?;
        let mut tail = Vec::new();
        while let Some(op) = self.parse_binop(with_comma)? {
            tail.push((op, self.parse_atom()?));
        }
        Ok(climb_as(head, &mut tail.into_iter()))
    }

    fn parse_atom(&mut self) -> Result<Expr, String> {
        if self.eat(&Tok::Sub) {
            return Ok(Expr::Neg(Box::new(self.parse_atom()?)));
        }
        if self.is_kw("def") {
            return self.parse_program();
        }
        if self.eat_kw("if") {
            let mut branches = Vec::new();
            loop {
                let cond = self.parse_program()?;
                self.expect_kw("then")?;
                let body = self.parse_program()?;
                branches.push((cond, body));
                if self.eat_kw("elif") {
                    continue;
                }
                break;
            }
            let else_b = if self.eat_kw("else") {
                Some(Box::new(self.parse_program()?))
            } else {
                None
            };
            self.expect_kw("end")?;
            return self.parse_postfix(Expr::If(branches, else_b));
        }
        if self.eat_kw("try") {
            let body = self.parse_atom()?;
            let handler = if self.eat_kw("catch") {
                Some(Box::new(self.parse_atom()?))
            } else {
                None
            };
            return Ok(Expr::Try(Box::new(body), handler));
        }
        if self.eat_kw("label") {
            let Some(Tok::Var(v)) = self.next() else {
                return Err(err("expected label variable"));
            };
            let v = v.clone();
            self.expect(&Tok::Pipe)?;
            let body = self.parse_program()?;
            return Ok(Expr::Label(v, Box::new(body)));
        }
        if self.eat_kw("break") {
            let Some(Tok::Var(v)) = self.next() else {
                return Err(err("expected break label variable"));
            };
            return Ok(Expr::Break(v.clone()));
        }
        let is_reduce = self.eat_kw("reduce");
        let is_foreach = !is_reduce && self.eat_kw("foreach");
        if is_reduce || is_foreach {
            let xs = self.parse_atom()?;
            self.expect_kw("as")?;
            let pat = self.parse_pattern()?;
            self.expect(&Tok::LParen)?;
            let init = self.parse_program()?;
            self.expect(&Tok::Semi)?;
            let update = self.parse_program()?;
            let extract = if is_foreach && self.eat(&Tok::Semi) {
                Some(Box::new(self.parse_program()?))
            } else {
                None
            };
            self.expect(&Tok::RParen)?;
            return if is_reduce {
                Ok(Expr::Reduce(
                    Box::new(xs),
                    pat,
                    Box::new(init),
                    Box::new(update),
                ))
            } else {
                Ok(Expr::Foreach(
                    Box::new(xs),
                    pat,
                    Box::new(init),
                    Box::new(update),
                    extract,
                ))
            };
        }

        let base = match self.next() {
            Some(Tok::DotDot) => Expr::Recurse,
            Some(Tok::Dot) => {
                if let Some(Tok::Str(raw)) = self.peek() {
                    let raw = raw.clone();
                    self.pos += 1;
                    let key = Expr::Str(self.parse_str_parts(&raw)?);
                    let opt = self.eat(&Tok::Quest);
                    Expr::Id.push_step(PathStep {
                        part: PathPart::Index(key),
                        optional: opt,
                    })
                } else {
                    Expr::Id
                }
            }
            Some(Tok::DotField(f)) => {
                let key = Expr::lit_str(f.clone());
                let opt = self.eat(&Tok::Quest);
                Expr::Id.push_step(PathStep {
                    part: PathPart::Index(key),
                    optional: opt,
                })
            }
            Some(Tok::Num(n)) => Expr::Num(V::from_num(n)?),
            Some(Tok::Str(raw)) => Expr::Str(self.parse_str_parts(raw)?),
            Some(Tok::Var(v)) => Expr::Var(v.clone()),
            Some(Tok::LParen) => {
                let e = self.parse_program()?;
                self.expect(&Tok::RParen)?;
                e
            }
            Some(Tok::LBrack) => {
                if self.eat(&Tok::RBrack) {
                    Expr::Arr(None)
                } else {
                    let e = self.parse_program()?;
                    self.expect(&Tok::RBrack)?;
                    Expr::Arr(Some(Box::new(e)))
                }
            }
            Some(Tok::LBrace) => {
                let mut entries = Vec::new();
                if !self.eat(&Tok::RBrace) {
                    loop {
                        let entry = self.parse_obj_entry()?;
                        entries.push(entry);
                        if self.eat(&Tok::Comma) {
                            if self.eat(&Tok::RBrace) {
                                break;
                            }
                            continue;
                        }
                        self.expect(&Tok::RBrace)?;
                        break;
                    }
                }
                Expr::Obj(entries)
            }
            Some(Tok::Ident(name)) if !is_reserved(name) => {
                let name = name.clone();
                let mut args = Vec::new();
                if self.eat(&Tok::LParen) {
                    loop {
                        args.push(self.parse_program()?);
                        if self.eat(&Tok::Semi) {
                            continue;
                        }
                        self.expect(&Tok::RParen)?;
                        break;
                    }
                }
                if name == "empty" && args.is_empty() {
                    Expr::Empty
                } else {
                    Expr::Call(name, args)
                }
            }
            _ => return Err(err("expected filter expression")),
        };
        self.parse_postfix(base)
    }

    fn parse_obj_entry(&mut self) -> Result<(Expr, Expr), String> {
        match self.next() {
            Some(Tok::Var(v)) => {
                let v = v.clone();
                let val = if self.eat(&Tok::Colon) {
                    self.parse_term(false)?
                } else {
                    Expr::Var(v.clone())
                };
                Ok((Expr::lit_str(v), val))
            }
            Some(Tok::Ident(id)) => {
                let id = id.clone();
                if self.eat(&Tok::Colon) {
                    Ok((Expr::lit_str(id), self.parse_term(false)?))
                } else {
                    let val = Expr::Id.push_step(PathStep {
                        part: PathPart::Index(Expr::lit_str(id.clone())),
                        optional: false,
                    });
                    Ok((Expr::lit_str(id), val))
                }
            }
            Some(Tok::Str(raw)) => {
                let key = Expr::Str(self.parse_str_parts(raw)?);
                if self.eat(&Tok::Colon) {
                    Ok((key, self.parse_term(false)?))
                } else {
                    let val = Expr::Id.push_step(PathStep {
                        part: PathPart::Index(key.clone()),
                        optional: false,
                    });
                    Ok((key, val))
                }
            }
            Some(Tok::LParen) => {
                let key = self.parse_program()?;
                self.expect(&Tok::RParen)?;
                self.expect(&Tok::Colon)?;
                Ok((key, self.parse_term(false)?))
            }
            _ => Err(err("invalid object literal entry")),
        }
    }

    fn parse_postfix(&mut self, mut expr: Expr) -> Result<Expr, String> {
        loop {
            match self.peek() {
                Some(Tok::Quest) => {
                    self.pos += 1;
                    if let Expr::Path(_, ref mut steps) = expr
                        && let Some(last) = steps.last_mut()
                        && !last.optional
                    {
                        last.optional = true;
                    } else {
                        expr = Expr::Try(Box::new(expr), None);
                    }
                }
                Some(Tok::DotField(f)) => {
                    let key = Expr::lit_str(f.clone());
                    self.pos += 1;
                    let opt = self.eat(&Tok::Quest);
                    expr = expr.push_step(PathStep {
                        part: PathPart::Index(key),
                        optional: opt,
                    });
                }
                Some(Tok::Dot) => {
                    if let Some(Tok::Str(raw)) = self.toks.get(self.pos + 1) {
                        let raw = raw.clone();
                        self.pos += 2;
                        let key = Expr::Str(self.parse_str_parts(&raw)?);
                        let opt = self.eat(&Tok::Quest);
                        expr = expr.push_step(PathStep {
                            part: PathPart::Index(key),
                            optional: opt,
                        });
                    } else {
                        break;
                    }
                }
                Some(Tok::LBrack) => {
                    self.pos += 1;
                    let part = if self.eat(&Tok::RBrack) {
                        PathPart::Values
                    } else if self.eat(&Tok::Colon) {
                        let end = if self.eat(&Tok::RBrack) {
                            return Err(err("slice requires start or end"));
                        } else {
                            let e = self.parse_program()?;
                            self.expect(&Tok::RBrack)?;
                            Some(e)
                        };
                        PathPart::Range(None, end)
                    } else {
                        let first = self.parse_program()?;
                        if self.eat(&Tok::Colon) {
                            let end = if self.eat(&Tok::RBrack) {
                                None
                            } else {
                                let e = self.parse_program()?;
                                self.expect(&Tok::RBrack)?;
                                Some(e)
                            };
                            PathPart::Range(Some(first), end)
                        } else {
                            self.expect(&Tok::RBrack)?;
                            PathPart::Index(first)
                        }
                    };
                    let opt = self.eat(&Tok::Quest);
                    expr = expr.push_step(PathStep {
                        part,
                        optional: opt,
                    });
                }
                _ => break,
            }
        }
        Ok(expr)
    }
}

fn is_reserved(s: &str) -> bool {
    matches!(
        s,
        "def"
            | "as"
            | "if"
            | "then"
            | "elif"
            | "else"
            | "end"
            | "and"
            | "or"
            | "try"
            | "catch"
            | "reduce"
            | "foreach"
            | "label"
            | "break"
            | "import"
            | "include"
            | "module"
    )
}

fn climb_as(head: Expr, tail: &mut impl Iterator<Item = (BinOp, Expr)>) -> Expr {
    let mapped = core::iter::from_fn(|| {
        tail.next().map(|(op, tm)| match op {
            BinOp::Pipe(Some(_)) => (op, climb_as(tm, tail)),
            _ => (op, tm),
        })
    });
    let mut iter = mapped.peekable();
    climb_prec(head, &mut iter, 0)
}

fn climb_prec<I: Iterator<Item = (BinOp, Expr)>>(
    mut x: Expr,
    iter: &mut core::iter::Peekable<I>,
    min_prec: u8,
) -> Expr {
    while let Some((op, mut rhs)) = iter.next_if(|(op, _)| op.prec() >= min_prec) {
        let p = op.prec();
        let rassoc = op.right_assoc();
        while let Some((nop, _)) = iter.peek() {
            let np = nop.prec();
            if np > p || (rassoc && np == p) {
                rhs = climb_prec(rhs, iter, np);
            } else {
                break;
            }
        }
        x = Expr::Bin(Box::new(x), op, Box::new(rhs));
    }
    x
}

// ─── Static Name & Arity Validation + Evaluator ─────────────────────────────

fn is_builtin(name: &str, arity: usize) -> bool {
    matches!(
        (name, arity),
        ("empty", 0)
            | ("null", 0)
            | ("error", 0)
            | ("error", 1)
            | ("type", 0)
            | ("length", 0)
            | ("utf8bytelength", 0)
            | ("sort", 0)
            | ("unique", 0)
            | ("tonumber", 0)
            | ("fromjson", 0)
            | ("tojson", 0)
            | ("keys_unsorted", 0)
            | ("key_values", 0)
            | ("floor", 0)
            | ("ceil", 0)
            | ("round", 0)
            | ("abs", 0)
            | ("ascii_downcase", 0)
            | ("ascii_upcase", 0)
            | ("has", 1)
            | ("in", 1)
            | ("startswith", 1)
            | ("endswith", 1)
            | ("ltrimstr", 1)
            | ("rtrimstr", 1)
            | ("contains", 1)
            | ("inside", 1)
            | ("path", 1)
            | ("path_value", 1)
            | ("first", 1)
            | ("last", 1)
            | ("limit", 2)
            | ("skip", 2)
            | ("range", 3)
            | ("flatten", 0)
            | ("flatten", 1)
    )
}

fn collect_pat_vars<'a>(pat: &'a Pat, vars: &mut Vec<&'a str>, fns: &[(String, usize)], lbls: &[&str]) -> Result<(), String> {
    match pat {
        Pat::Var(v) => vars.push(v.as_str()),
        Pat::Arr(xs) => {
            for x in xs {
                collect_pat_vars(x, vars, fns, lbls)?;
            }
        }
        Pat::Obj(entries) => {
            for (k, p) in entries {
                check_expr(k, vars, fns, lbls)?;
                collect_pat_vars(p, vars, fns, lbls)?;
            }
        }
    }
    Ok(())
}

fn check_expr(
    e: &Expr,
    vars: &[&str],
    fns: &[(String, usize)],
    lbls: &[&str],
) -> Result<(), String> {
    match e {
        Expr::Id | Expr::Recurse | Expr::Empty | Expr::Num(_) => Ok(()),
        Expr::Var(v) => {
            if vars.contains(&v.as_str()) {
                Ok(())
            } else {
                Err(err("undefined variable"))
            }
        }
        Expr::Break(l) => {
            if lbls.contains(&l.as_str()) {
                Ok(())
            } else {
                Err(err("undefined label"))
            }
        }
        Expr::Label(l, body) => {
            let mut nl = lbls.to_vec();
            nl.push(l.as_str());
            check_expr(body, vars, fns, &nl)
        }
        Expr::Str(parts) => {
            for p in parts {
                if let StrPart::Expr(sub) = p {
                    check_expr(sub, vars, fns, lbls)?;
                }
            }
            Ok(())
        }
        Expr::Arr(Some(x)) | Expr::Neg(x) => check_expr(x, vars, fns, lbls),
        Expr::Arr(None) => Ok(()),
        Expr::Obj(entries) => {
            for (k, v) in entries {
                check_expr(k, vars, fns, lbls)?;
                check_expr(v, vars, fns, lbls)?;
            }
            Ok(())
        }
        Expr::Bin(l, BinOp::Pipe(Some(pat)), r) => {
            check_expr(l, vars, fns, lbls)?;
            let mut nv = vars.to_vec();
            collect_pat_vars(pat, &mut nv, fns, lbls)?;
            check_expr(r, &nv, fns, lbls)
        }
        Expr::Bin(l, _, r) => {
            check_expr(l, vars, fns, lbls)?;
            check_expr(r, vars, fns, lbls)
        }
        Expr::If(branches, else_b) => {
            for (c, b) in branches {
                check_expr(c, vars, fns, lbls)?;
                check_expr(b, vars, fns, lbls)?;
            }
            if let Some(eb) = else_b {
                check_expr(eb, vars, fns, lbls)?;
            }
            Ok(())
        }
        Expr::Try(b, h) => {
            check_expr(b, vars, fns, lbls)?;
            if let Some(hc) = h {
                check_expr(hc, vars, fns, lbls)?;
            }
            Ok(())
        }
        Expr::Reduce(xs, pat, init, upd) => {
            check_expr(xs, vars, fns, lbls)?;
            check_expr(init, vars, fns, lbls)?;
            let mut nv = vars.to_vec();
            collect_pat_vars(pat, &mut nv, fns, lbls)?;
            check_expr(upd, &nv, fns, lbls)
        }
        Expr::Foreach(xs, pat, init, upd, ext) => {
            check_expr(xs, vars, fns, lbls)?;
            check_expr(init, vars, fns, lbls)?;
            let mut nv = vars.to_vec();
            collect_pat_vars(pat, &mut nv, fns, lbls)?;
            check_expr(upd, &nv, fns, lbls)?;
            if let Some(ex) = ext {
                check_expr(ex, &nv, fns, lbls)?;
            }
            Ok(())
        }
        Expr::Defs(defs, body) => {
            let mut nf = fns.to_vec();
            for d in defs {
                let mut dv = vars.to_vec();
                let mut df = nf.clone();
                df.push((d.name.clone(), d.args.len()));
                for a in &d.args {
                    match a {
                        DefArg::Var(v) => dv.push(v.as_str()),
                        DefArg::Filter(f) => df.push((f.clone(), 0)),
                    }
                }
                check_expr(&d.body, &dv, &df, lbls)?;
                nf.push((d.name.clone(), d.args.len()));
            }
            check_expr(body, vars, &nf, lbls)
        }
        Expr::Call(name, args) => {
            for a in args {
                check_expr(a, vars, fns, lbls)?;
            }
            let arity = args.len();
            if is_builtin(name, arity) || fns.iter().any(|(n, a)| n == name && *a == arity) {
                Ok(())
            } else {
                Err(err("unknown function"))
            }
        }
        Expr::Path(base, steps) => {
            check_expr(base, vars, fns, lbls)?;
            for s in steps {
                match &s.part {
                    PathPart::Index(k) => check_expr(k, vars, fns, lbls)?,
                    PathPart::Values => {}
                    PathPart::Range(a, b) => {
                        if let Some(x) = a {
                            check_expr(x, vars, fns, lbls)?;
                        }
                        if let Some(y) = b {
                            check_expr(y, vars, fns, lbls)?;
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

#[derive(Clone)]
pub struct Program {
    base_env: Rc<Env>,
    root: Expr,
}

#[derive(Clone)]
struct Closure {
    args: Vec<DefArg>,
    body: Expr,
    env: Rc<Env>,
    self_key: Option<(String, usize)>,
}

#[derive(Clone, Default)]
struct Env {
    vars: BTreeMap<String, V>,
    fns: BTreeMap<(String, usize), Closure>,
    labels: BTreeMap<String, usize>,
    next_label: usize,
}

#[derive(Debug)]
enum Exn {
    Err(V),
    Break(usize),
}

impl From<String> for Exn {
    fn from(s: String) -> Self {
        Self::Err(V::from(s))
    }
}

impl Exn {
    fn into_msg(self) -> String {
        match self {
            Self::Err(v) => v.into_string(),
            Self::Break(_) => String::from("unhandled break"),
        }
    }
}

pub fn compile(code: &str, globals: &[(String, V)]) -> Result<Program, String> {
    let std_toks = tokenize(STDLIB)?;
    let mut sp = P {
        toks: &std_toks,
        pos: 0,
        depth: 0,
    };
    let stdlib = sp.parse_defs()?;
    if sp.pos != std_toks.len() {
        return Err(err("invalid stdlib"));
    }

    let toks = tokenize(code)?;
    if toks.is_empty() {
        return Err(err("empty filter"));
    }
    let mut p = P {
        toks: &toks,
        pos: 0,
        depth: 0,
    };
    let root = p.parse_program()?;
    if p.pos != toks.len() {
        return Err(err("unexpected trailing tokens in filter"));
    }

    let vars: Vec<&str> = globals.iter().map(|(k, _)| k.as_str()).collect();
    let mut fns: Vec<(String, usize)> = Vec::with_capacity(stdlib.len());
    for d in &stdlib {
        let mut dv = Vec::new();
        let mut df = fns.clone();
        df.push((d.name.clone(), d.args.len()));
        for a in &d.args {
            match a {
                DefArg::Var(v) => dv.push(v.as_str()),
                DefArg::Filter(f) => df.push((f.clone(), 0)),
            }
        }
        check_expr(&d.body, &dv, &df, &[])?;
        fns.push((d.name.clone(), d.args.len()));
    }
    check_expr(&root, &vars, &fns, &[])?;

    let mut env = Env::default();
    for (k, v) in globals {
        env.vars.insert(k.clone(), v.clone());
    }
    let base_env = bind_defs(&stdlib, Rc::new(env));

    Ok(Program { base_env, root })
}

impl Program {
    pub fn run(&self, input: V) -> Result<Vec<V>, String> {
        let mut out = Vec::new();
        eval(&self.root, &self.base_env, input, None, &mut out, 0).map_err(Exn::into_msg)?;
        Ok(out)
    }
}

fn bind_defs(defs: &[Def], mut env: Rc<Env>) -> Rc<Env> {
    for d in defs {
        let key = (d.name.clone(), d.args.len());
        let clos = Closure {
            args: d.args.clone(),
            body: d.body.clone(),
            env: env.clone(),
            self_key: Some(key.clone()),
        };
        let mut next = (*env).clone();
        next.fns.insert(key, clos);
        env = Rc::new(next);
    }
    env
}

fn bind_pat(pat: &Pat, val: V, env: &Rc<Env>, input: &V, depth: usize) -> Result<Vec<Rc<Env>>, Exn> {
    match pat {
        Pat::Var(name) => {
            let mut next = (**env).clone();
            next.vars.insert(name.clone(), val);
            Ok(vec![Rc::new(next)])
        }
        Pat::Arr(pats) => {
            let mut envs = vec![env.clone()];
            for (idx, p) in pats.iter().enumerate() {
                let elem = val.index(&V::Num(idx as f64)).map_err(Exn::from)?;
                let mut next_envs = Vec::new();
                for e in envs {
                    next_envs.extend(bind_pat(p, elem.clone(), &e, input, depth + 1)?);
                }
                envs = next_envs;
            }
            Ok(envs)
        }
        Pat::Obj(entries) => {
            let mut envs = vec![env.clone()];
            for (k_expr, p) in entries {
                let mut keys = Vec::new();
                eval(k_expr, env, input.clone(), None, &mut keys, depth + 1)?;
                let mut next_envs = Vec::new();
                for k in keys {
                    let elem = val.index(&k).map_err(Exn::from)?;
                    for e in &envs {
                        next_envs.extend(bind_pat(p, elem.clone(), e, input, depth + 1)?);
                    }
                }
                envs = next_envs;
            }
            Ok(envs)
        }
    }
}

fn eval_math(a: V, op: MathOp, b: V) -> Result<V, Exn> {
    (match op {
        MathOp::Add => a + b,
        MathOp::Sub => a - b,
        MathOp::Mul => a * b,
        MathOp::Div => a / b,
        MathOp::Rem => a % b,
    })
    .map_err(Exn::from)
}

fn eval_cmp(a: &V, op: CmpOp, b: &V) -> V {
    V::Bool(match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
    })
}

fn eval_recurse(v: V, limit: Option<usize>, out: &mut Vec<V>) {
    if limit.is_some_and(|m| out.len() >= m) {
        return;
    }
    out.push(v.clone());
    if let Ok(children) = v.values_vec() {
        for c in children {
            if limit.is_some_and(|m| out.len() >= m) {
                break;
            }
            eval_recurse(c, limit, out);
        }
    }
}

fn eval(
    expr: &Expr,
    env: &Rc<Env>,
    input: V,
    limit: Option<usize>,
    out: &mut Vec<V>,
    depth: usize,
) -> Result<(), Exn> {
    if depth > 256 {
        return Err(Exn::from(err("evaluation recursion limit exceeded")));
    }
    if limit.is_some_and(|m| out.len() >= m) {
        return Ok(());
    }
    match expr {
        Expr::Id => out.push(input),
        Expr::Empty => {}
        Expr::Recurse => eval_recurse(input, limit, out),
        Expr::Num(n) => out.push(n.clone()),
        Expr::Var(v) => {
            let val = env
                .vars
                .get(v)
                .cloned()
                .ok_or_else(|| Exn::from(err("undefined variable")))?;
            out.push(val);
        }
        Expr::Defs(defs, body) => {
            let next_env = bind_defs(defs, env.clone());
            eval(body, &next_env, input, limit, out, depth + 1)?;
        }
        Expr::Label(name, body) => {
            let mut next = (**env).clone();
            let id = next.next_label;
            next.next_label += 1;
            next.labels.insert(name.clone(), id);
            match eval(body, &Rc::new(next), input, limit, out, depth + 1) {
                Err(Exn::Break(bid)) if bid == id => {}
                other => return other,
            }
        }
        Expr::Break(name) => {
            let id = *env
                .labels
                .get(name)
                .ok_or_else(|| Exn::from(err("undefined label")))?;
            return Err(Exn::Break(id));
        }
        Expr::Str(parts) => {
            let mut acc = vec![String::new()];
            for p in parts {
                match p {
                    StrPart::Lit(s) => {
                        for a in &mut acc {
                            a.push_str(s);
                        }
                    }
                    StrPart::Expr(sub) => {
                        let mut vals = Vec::new();
                        eval(sub, env, input.clone(), None, &mut vals, depth + 1)?;
                        let mut next_acc = Vec::with_capacity(acc.len() * vals.len());
                        for prefix in &acc {
                            for v in &vals {
                                let mut s = prefix.clone();
                                s.push_str(&v.clone().into_string());
                                next_acc.push(s);
                            }
                        }
                        acc = next_acc;
                        if acc.is_empty() {
                            break;
                        }
                    }
                }
            }
            for s in acc {
                out.push(V::from(s));
                if limit.is_some_and(|m| out.len() >= m) {
                    break;
                }
            }
        }
        Expr::Arr(None) => out.push(V::Array(Default::default())),
        Expr::Arr(Some(inner)) => {
            let mut elems = Vec::new();
            eval(inner, env, input, None, &mut elems, depth + 1)?;
            out.push(V::Array(Rc::new(elems)));
        }
        Expr::Obj(entries) => {
            let mut objs = vec![ObjMap::with_capacity(entries.len())];
            for (k_expr, v_expr) in entries {
                let mut keys = Vec::new();
                eval(k_expr, env, input.clone(), None, &mut keys, depth + 1)?;
                let mut vals = Vec::new();
                eval(v_expr, env, input.clone(), None, &mut vals, depth + 1)?;
                let mut next_objs = Vec::with_capacity(objs.len() * keys.len() * vals.len());
                for base in &objs {
                    for k in &keys {
                        let V::Str(ks) = k else {
                            return Err(Exn::from(err("object key must be a string")));
                        };
                        for v in &vals {
                            let mut m = base.clone();
                            m.put(ks.clone(), v.clone());
                            next_objs.push(m);
                        }
                    }
                }
                objs = next_objs;
                if objs.is_empty() {
                    break;
                }
            }
            for o in objs {
                out.push(V::Object(Rc::new(o)));
                if limit.is_some_and(|m| out.len() >= m) {
                    break;
                }
            }
        }
        Expr::Neg(x) => {
            let mut xs = Vec::new();
            eval(x, env, input, None, &mut xs, depth + 1)?;
            for v in xs {
                out.push((-v).map_err(Exn::from)?);
                if limit.is_some_and(|m| out.len() >= m) {
                    break;
                }
            }
        }
        Expr::Try(body, handler) => {
            let start_len = out.len();
            if let Err(e) = eval(body, env, input, limit, out, depth + 1) {
                match e {
                    Exn::Err(err_val) => {
                        if let Some(h) = handler {
                            eval(h, env, err_val, limit, out, depth + 1)?;
                        }
                    }
                    brk @ Exn::Break(_) => {
                        let _ = start_len;
                        return Err(brk);
                    }
                }
            }
        }
        Expr::If(branches, else_b) => {
            eval_if(branches, else_b.as_deref(), env, input, limit, out, depth + 1)?;
        }
        Expr::Reduce(xs, pat, init, upd) => {
            let mut gen_vals = Vec::new();
            eval(xs, env, input.clone(), None, &mut gen_vals, depth + 1)?;
            let mut accs = Vec::new();
            eval(init, env, input.clone(), None, &mut accs, depth + 1)?;
            for x in gen_vals {
                let bound_envs = bind_pat(pat, x, env, &input, depth + 1)?;
                let mut next_accs = Vec::new();
                for acc in accs {
                    for benv in &bound_envs {
                        eval(upd, benv, acc.clone(), None, &mut next_accs, depth + 1)?;
                    }
                }
                accs = next_accs;
            }
            for a in accs {
                out.push(a);
                if limit.is_some_and(|m| out.len() >= m) {
                    break;
                }
            }
        }
        Expr::Foreach(xs, pat, init, upd, ext) => {
            let mut gen_vals = Vec::new();
            eval(xs, env, input.clone(), None, &mut gen_vals, depth + 1)?;
            let mut accs = Vec::new();
            eval(init, env, input.clone(), None, &mut accs, depth + 1)?;
            for x in gen_vals {
                let bound_envs = bind_pat(pat, x, env, &input, depth + 1)?;
                let mut next_accs = Vec::new();
                for acc in accs {
                    for benv in &bound_envs {
                        let mut updated = Vec::new();
                        eval(upd, benv, acc.clone(), None, &mut updated, depth + 1)?;
                        for u in updated {
                            if let Some(ex) = ext {
                                eval(ex, benv, u.clone(), limit, out, depth + 1)?;
                            } else {
                                out.push(u.clone());
                            }
                            next_accs.push(u);
                            if limit.is_some_and(|m| out.len() >= m) {
                                return Ok(());
                            }
                        }
                    }
                }
                accs = next_accs;
            }
        }
        Expr::Path(base, steps) => {
            let mut cur = Vec::new();
            eval(base, env, input.clone(), None, &mut cur, depth + 1)?;
            for step in steps {
                let mut next = Vec::new();
                match &step.part {
                    PathPart::Values => {
                        for v in cur {
                            match v.values_vec() {
                                Ok(vs) => next.extend(vs),
                                Err(_) if step.optional => {}
                                Err(e) => return Err(Exn::from(e)),
                            }
                        }
                    }
                    PathPart::Index(k_expr) => {
                        let mut keys = Vec::new();
                        eval(k_expr, env, input.clone(), None, &mut keys, depth + 1)?;
                        for k in &keys {
                            for v in &cur {
                                match v.index(k) {
                                    Ok(r) => next.push(r),
                                    Err(_) if step.optional => {}
                                    Err(e) => return Err(Exn::from(e)),
                                }
                            }
                        }
                    }
                    PathPart::Range(s_expr, e_expr) => {
                        let starts = if let Some(se) = s_expr {
                            let mut v = Vec::new();
                            eval(se, env, input.clone(), None, &mut v, depth + 1)?;
                            v.into_iter().map(Some).collect()
                        } else {
                            vec![None]
                        };
                        let ends = if let Some(ee) = e_expr {
                            let mut v = Vec::new();
                            eval(ee, env, input.clone(), None, &mut v, depth + 1)?;
                            v.into_iter().map(Some).collect()
                        } else {
                            vec![None]
                        };
                        for st in &starts {
                            for en in &ends {
                                for v in &cur {
                                    match v.slice(st.as_ref(), en.as_ref()) {
                                        Ok(r) => next.push(r),
                                        Err(_) if step.optional => {}
                                        Err(e) => return Err(Exn::from(e)),
                                    }
                                }
                            }
                        }
                    }
                }
                cur = next;
                if cur.is_empty() {
                    break;
                }
            }
            for v in cur {
                out.push(v);
                if limit.is_some_and(|m| out.len() >= m) {
                    break;
                }
            }
        }
        Expr::Bin(lhs, op, rhs) => match op {
            BinOp::Comma => {
                eval(lhs, env, input.clone(), limit, out, depth + 1)?;
                if !limit.is_some_and(|m| out.len() >= m) {
                    eval(rhs, env, input, limit, out, depth + 1)?;
                }
            }
            BinOp::Pipe(None) => {
                let mut mids = Vec::new();
                eval(lhs, env, input, None, &mut mids, depth + 1)?;
                for m in mids {
                    eval(rhs, env, m, limit, out, depth + 1)?;
                    if limit.is_some_and(|lim| out.len() >= lim) {
                        break;
                    }
                }
            }
            BinOp::Pipe(Some(pat)) => {
                let mut bound = Vec::new();
                eval(lhs, env, input.clone(), None, &mut bound, depth + 1)?;
                for b in bound {
                    for benv in bind_pat(pat, b, env, &input, depth + 1)? {
                        eval(rhs, &benv, input.clone(), limit, out, depth + 1)?;
                        if limit.is_some_and(|lim| out.len() >= lim) {
                            return Ok(());
                        }
                    }
                }
            }
            BinOp::Alt => {
                let mut lvals = Vec::new();
                eval(lhs, env, input.clone(), None, &mut lvals, depth + 1)?;
                let truthy: Vec<V> = lvals.into_iter().filter(V::as_bool).collect();
                if truthy.is_empty() {
                    eval(rhs, env, input, limit, out, depth + 1)?;
                } else {
                    for v in truthy {
                        out.push(v);
                        if limit.is_some_and(|m| out.len() >= m) {
                            break;
                        }
                    }
                }
            }
            BinOp::Or | BinOp::And => {
                let is_or = matches!(op, BinOp::Or);
                let mut lvals = Vec::new();
                eval(lhs, env, input.clone(), None, &mut lvals, depth + 1)?;
                for lv in lvals {
                    if lv.as_bool() == is_or {
                        out.push(V::Bool(is_or));
                    } else {
                        let mut rvals = Vec::new();
                        eval(rhs, env, input.clone(), None, &mut rvals, depth + 1)?;
                        for rv in rvals {
                            out.push(V::Bool(rv.as_bool()));
                            if limit.is_some_and(|m| out.len() >= m) {
                                return Ok(());
                            }
                        }
                    }
                    if limit.is_some_and(|m| out.len() >= m) {
                        return Ok(());
                    }
                }
            }
            BinOp::Cmp(cop) => {
                let mut ls = Vec::new();
                let mut rs = Vec::new();
                eval(lhs, env, input.clone(), None, &mut ls, depth + 1)?;
                eval(rhs, env, input, None, &mut rs, depth + 1)?;
                for r in &rs {
                    for l in &ls {
                        out.push(eval_cmp(l, *cop, r));
                        if limit.is_some_and(|m| out.len() >= m) {
                            return Ok(());
                        }
                    }
                }
            }
            BinOp::Math(mop) => {
                let mut ls = Vec::new();
                let mut rs = Vec::new();
                eval(lhs, env, input.clone(), None, &mut ls, depth + 1)?;
                eval(rhs, env, input, None, &mut rs, depth + 1)?;
                for r in &rs {
                    for l in &ls {
                        out.push(eval_math(l.clone(), *mop, r.clone())?);
                        if limit.is_some_and(|m| out.len() >= m) {
                            return Ok(());
                        }
                    }
                }
            }
            BinOp::Update => {
                let res = update_expr(
                    lhs,
                    env,
                    input,
                    &mut |cur| {
                        let mut vs = Vec::new();
                        eval(rhs, env, cur, Some(1), &mut vs, depth + 1)?;
                        Ok(vs.into_iter().next())
                    },
                    depth + 1,
                )?;
                out.push(res);
            }
            BinOp::Assign => {
                let mut rvals = Vec::new();
                eval(rhs, env, input.clone(), None, &mut rvals, depth + 1)?;
                for rv in rvals {
                    let res = update_expr(
                        lhs,
                        env,
                        input.clone(),
                        &mut |_| Ok(Some(rv.clone())),
                        depth + 1,
                    )?;
                    out.push(res);
                    if limit.is_some_and(|m| out.len() >= m) {
                        break;
                    }
                }
            }
            BinOp::UpdateMath(mop) => {
                let mut rvals = Vec::new();
                eval(rhs, env, input.clone(), None, &mut rvals, depth + 1)?;
                if rvals.is_empty() {
                    let res = update_expr(lhs, env, input, &mut |_| Ok(None), depth + 1)?;
                    out.push(res);
                } else {
                    for rv in rvals {
                        let res = update_expr(
                            lhs,
                            env,
                            input.clone(),
                            &mut |cur| eval_math(cur, *mop, rv.clone()).map(Some),
                            depth + 1,
                        )?;
                        out.push(res);
                        if limit.is_some_and(|m| out.len() >= m) {
                            break;
                        }
                    }
                }
            }
            BinOp::UpdateAlt => {
                let mut rvals = Vec::new();
                eval(rhs, env, input.clone(), Some(1), &mut rvals, depth + 1)?;
                let fallback = rvals.into_iter().next();
                let res = update_expr(
                    lhs,
                    env,
                    input,
                    &mut |cur| {
                        if cur.as_bool() {
                            Ok(Some(cur))
                        } else {
                            Ok(fallback.clone())
                        }
                    },
                    depth + 1,
                )?;
                out.push(res);
            }
        },
        Expr::Call(name, args) => {
            if let Some(clos) = env.fns.get(&(name.clone(), args.len())).cloned() {
                call_closure(&clos, args, env, input, limit, out, depth + 1)?;
            } else {
                eval_builtin(name, args, env, input, limit, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn eval_if(
    branches: &[(Expr, Expr)],
    else_b: Option<&Expr>,
    env: &Rc<Env>,
    input: V,
    limit: Option<usize>,
    out: &mut Vec<V>,
    depth: usize,
) -> Result<(), Exn> {
    let Some(((cond, then_b), rest)) = branches.split_first() else {
        if let Some(eb) = else_b {
            return eval(eb, env, input, limit, out, depth);
        }
        out.push(input);
        return Ok(());
    };
    let mut cvals = Vec::new();
    eval(cond, env, input.clone(), None, &mut cvals, depth + 1)?;
    for cv in cvals {
        if cv.as_bool() {
            eval(then_b, env, input.clone(), limit, out, depth + 1)?;
        } else {
            eval_if(rest, else_b, env, input.clone(), limit, out, depth + 1)?;
        }
        if limit.is_some_and(|m| out.len() >= m) {
            break;
        }
    }
    Ok(())
}

fn call_closure(
    clos: &Closure,
    args: &[Expr],
    caller_env: &Rc<Env>,
    input: V,
    limit: Option<usize>,
    out: &mut Vec<V>,
    depth: usize,
) -> Result<(), Exn> {
    let mut base = (*clos.env).clone();
    if let Some(ref sk) = clos.self_key {
        base.fns.insert(sk.clone(), clos.clone());
    }
    let mut envs = vec![base];
    for (param, actual) in clos.args.iter().zip(args.iter()) {
        match param {
            DefArg::Filter(fname) => {
                let fclos = Closure {
                    args: Vec::new(),
                    body: actual.clone(),
                    env: caller_env.clone(),
                    self_key: None,
                };
                for e in &mut envs {
                    e.fns.insert((fname.clone(), 0), fclos.clone());
                }
            }
            DefArg::Var(vname) => {
                let mut vals = Vec::new();
                eval(actual, caller_env, input.clone(), None, &mut vals, depth + 1)?;
                let mut next_envs = Vec::with_capacity(envs.len() * vals.len());
                for v in vals {
                    for e in &envs {
                        let mut ne = e.clone();
                        ne.vars.insert(vname.clone(), v.clone());
                        next_envs.push(ne);
                    }
                }
                envs = next_envs;
            }
        }
    }
    for e in envs {
        eval(&clos.body, &Rc::new(e), input.clone(), limit, out, depth + 1)?;
        if limit.is_some_and(|m| out.len() >= m) {
            break;
        }
    }
    Ok(())
}

fn eval_builtin(
    name: &str,
    args: &[Expr],
    env: &Rc<Env>,
    input: V,
    limit: Option<usize>,
    out: &mut Vec<V>,
    depth: usize,
) -> Result<(), Exn> {
    match (name, args.len()) {
        ("empty", 0) => {}
        ("null", 0) => out.push(V::Null),
        ("error", 0) => return Err(Exn::Err(input)),
        ("error", 1) => {
            let mut msgs = Vec::new();
            eval(&args[0], env, input, Some(1), &mut msgs, depth + 1)?;
            if let Some(m) = msgs.into_iter().next() {
                return Err(Exn::Err(m));
            }
        }
        ("type", 0) => out.push(input.kind()),
        ("length", 0) => out.push(input.length().map_err(Exn::from)?),
        ("utf8bytelength", 0) => match input {
            V::Str(s) => out.push(V::Num(s.len() as f64)),
            _ => return Err(Exn::from(err("expected string"))),
        },
        ("sort", 0) => out.push(input.sorted(false).map_err(Exn::from)?),
        ("unique", 0) => out.push(input.sorted(true).map_err(Exn::from)?),
        ("tonumber", 0) => match input {
            V::Num(_) | V::Wide(_) => out.push(input),
            V::Str(s) => out.push(V::from_num(&s).map_err(Exn::from)?),
            _ => return Err(Exn::from(err("expected number"))),
        },
        ("fromjson", 0) => match input {
            V::Str(s) => out.push(parse_single(s.as_bytes()).map_err(Exn::from)?),
            _ => return Err(Exn::from(err("expected JSON string"))),
        },
        ("tojson", 0) => out.push(V::from(input.to_string())),
        ("keys_unsorted", 0) => {
            let kvs = input.key_values().map_err(Exn::from)?;
            out.push(kvs.into_iter().map(|(k, _)| k).collect());
        }
        ("key_values", 0) => {
            let kvs = input.key_values().map_err(Exn::from)?;
            out.push(
                kvs.into_iter()
                    .map(|(k, v)| [k, v].into_iter().collect())
                    .collect(),
            );
        }
        ("floor", 0) | ("ceil", 0) | ("round", 0) | ("abs", 0) => match input {
            V::Wide(_) if name != "abs" => out.push(input),
            V::Wide(n) => out.push(crate::value::integer(
                n.checked_abs()
                    .ok_or_else(|| Exn::from(err("abs overflow")))?,
            )),
            V::Num(n) => {
                let r = match name {
                    "floor" => libm_floor(n),
                    "ceil" => libm_ceil(n),
                    "round" => libm_round(n),
                    _ => n.abs(),
                };
                out.push(crate::value::number(r).map_err(Exn::from)?);
            }
            _ => return Err(Exn::from(err("expected number"))),
        },
        ("ascii_downcase", 0) | ("ascii_upcase", 0) => match input {
            V::Str(s) => {
                let mapped = if name == "ascii_downcase" {
                    s.to_ascii_lowercase()
                } else {
                    s.to_ascii_uppercase()
                };
                out.push(V::from(mapped));
            }
            _ => return Err(Exn::from(err("expected string"))),
        },
        ("has", 1) => {
            let mut ks = Vec::new();
            eval(&args[0], env, input.clone(), None, &mut ks, depth + 1)?;
            for k in ks {
                let b = match (&input, k) {
                    (V::Object(m), V::Str(s)) => m.has(&s),
                    (V::Array(_), V::Wide(_)) => false,
                    (V::Array(a), V::Num(n)) => {
                        n >= 0. && n < a.len() as f64 && (n as usize as f64) == n
                    }
                    (V::Null, _) => false,
                    _ => return Err(Exn::from(err("invalid key"))),
                };
                out.push(V::Bool(b));
            }
        }
        ("in", 1) => {
            let mut objs = Vec::new();
            eval(&args[0], env, input.clone(), None, &mut objs, depth + 1)?;
            for obj in objs {
                let b = match (&obj, &input) {
                    (V::Object(m), V::Str(s)) => m.has(s),
                    (V::Array(_), V::Wide(_)) => false,
                    (V::Array(a), V::Num(n)) => {
                        *n >= 0. && *n < a.len() as f64 && (*n as usize as f64) == *n
                    }
                    (V::Null, _) => false,
                    _ => return Err(Exn::from(err("invalid key"))),
                };
                out.push(V::Bool(b));
            }
        }
        ("startswith", 1) | ("endswith", 1) | ("ltrimstr", 1) | ("rtrimstr", 1) => {
            let mut ps = Vec::new();
            eval(&args[0], env, input.clone(), None, &mut ps, depth + 1)?;
            for p in ps {
                match (&input, &p) {
                    (V::Str(s), V::Str(sub)) => match name {
                        "startswith" => out.push(V::Bool(s.starts_with(&**sub))),
                        "endswith" => out.push(V::Bool(s.ends_with(&**sub))),
                        "ltrimstr" => {
                            out.push(s.strip_prefix(&**sub).map_or_else(|| input.clone(), V::from))
                        }
                        _ => out.push(s.strip_suffix(&**sub).map_or_else(|| input.clone(), V::from)),
                    },
                    _ if matches!(name, "ltrimstr" | "rtrimstr") => out.push(input.clone()),
                    _ => return Err(Exn::from(err("expected string"))),
                }
            }
        }
        ("contains", 1) | ("inside", 1) => {
            let mut bs = Vec::new();
            eval(&args[0], env, input.clone(), None, &mut bs, depth + 1)?;
            for b in bs {
                let ok = if name == "contains" {
                    val_contains(&input, &b)
                } else {
                    val_contains(&b, &input)
                };
                out.push(V::Bool(ok));
            }
        }
        ("flatten", 0) | ("flatten", 1) => {
            let V::Array(a) = &input else {
                return Err(Exn::from(err("expected array")));
            };
            let max_d = if args.is_empty() {
                usize::MAX
            } else {
                let mut ds = Vec::new();
                eval(&args[0], env, input.clone(), Some(1), &mut ds, depth + 1)?;
                let d = ds.first().ok_or_else(|| Exn::from(err("empty depth")))?.int().map_err(Exn::from)?;
                if d < 0 {
                    return Err(Exn::from(err("negative flatten depth")));
                }
                d as usize
            };
            let mut flat = Vec::new();
            flatten_arr(a, max_d, &mut flat);
            out.push(V::Array(Rc::new(flat)));
        }
        ("first", 1) => {
            let mut tmp = Vec::new();
            eval(&args[0], env, input, Some(1), &mut tmp, depth + 1)?;
            out.extend(tmp.into_iter().take(1));
        }
        ("last", 1) => {
            let mut tmp = Vec::new();
            eval(&args[0], env, input, None, &mut tmp, depth + 1)?;
            if let Some(last) = tmp.pop() {
                out.push(last);
            }
        }
        ("limit", 2) => {
            let mut ns = Vec::new();
            eval(&args[0], env, input.clone(), None, &mut ns, depth + 1)?;
            for nv in ns {
                let n = nv.int().map_err(Exn::from)?;
                if n > 0 {
                    let mut tmp = Vec::new();
                    eval(&args[1], env, input.clone(), Some(n as usize), &mut tmp, depth + 1)?;
                    for v in tmp.into_iter().take(n as usize) {
                        out.push(v);
                        if limit.is_some_and(|m| out.len() >= m) {
                            return Ok(());
                        }
                    }
                }
            }
        }
        ("skip", 2) => {
            let mut ns = Vec::new();
            eval(&args[0], env, input.clone(), None, &mut ns, depth + 1)?;
            for nv in ns {
                let n = nv.int().map_err(Exn::from)?.max(0) as usize;
                let mut tmp = Vec::new();
                let sub_lim = limit.map(|m| m.saturating_sub(out.len()).saturating_add(n));
                eval(&args[1], env, input.clone(), sub_lim, &mut tmp, depth + 1)?;
                for v in tmp.into_iter().skip(n) {
                    out.push(v);
                    if limit.is_some_and(|m| out.len() >= m) {
                        return Ok(());
                    }
                }
            }
        }
        ("range", 3) => {
            let mut fs = Vec::new();
            let mut ts = Vec::new();
            let mut bs = Vec::new();
            eval(&args[0], env, input.clone(), None, &mut fs, depth + 1)?;
            eval(&args[1], env, input.clone(), None, &mut ts, depth + 1)?;
            eval(&args[2], env, input, None, &mut bs, depth + 1)?;
            let zero = V::Num(0.0);
            for from in &fs {
                for to in &ts {
                    for by in &bs {
                        let ord = by.cmp(&zero);
                        let mut cur = from.clone();
                        loop {
                            let cont = match ord {
                                Ordering::Greater => cur < *to,
                                Ordering::Less => cur > *to,
                                Ordering::Equal => cur != *to,
                            };
                            if !cont {
                                break;
                            }
                            let next = (cur.clone() + by.clone()).map_err(Exn::from)?;
                            out.push(cur);
                            if limit.is_some_and(|m| out.len() >= m) {
                                return Ok(());
                            }
                            cur = next;
                        }
                    }
                }
            }
        }
        ("path", 1) | ("path_value", 1) => {
            let pvs = paths_of(&args[0], env, input, depth + 1)?;
            let with_val = name == "path_value";
            for (p, v) in pvs {
                let pv: V = p.into_iter().collect();
                if with_val {
                    out.push([pv, v].into_iter().collect());
                } else {
                    out.push(pv);
                }
                if limit.is_some_and(|m| out.len() >= m) {
                    break;
                }
            }
        }
        _ => return Err(Exn::from(err("unknown builtin"))),
    }
    Ok(())
}

// ─── Path Extraction & Lens Update ──────────────────────────────────────────

fn paths_recurse(v: V, prefix: Vec<V>, out: &mut Vec<(Vec<V>, V)>) {
    out.push((prefix.clone(), v.clone()));
    if let Ok(kvs) = v.key_values() {
        for (k, child) in kvs {
            let mut p = prefix.clone();
            p.push(k);
            paths_recurse(child, p, out);
        }
    }
}

fn paths_of(expr: &Expr, env: &Rc<Env>, input: V, depth: usize) -> Result<Vec<(Vec<V>, V)>, Exn> {
    if depth > 256 {
        return Err(Exn::from(err("path recursion limit exceeded")));
    }
    match expr {
        Expr::Id => Ok(vec![(Vec::new(), input)]),
        Expr::Empty => Ok(Vec::new()),
        Expr::Recurse => {
            let mut res = Vec::new();
            paths_recurse(input, Vec::new(), &mut res);
            Ok(res)
        }
        Expr::Path(base, steps) => {
            let mut cur = paths_of(base, env, input.clone(), depth + 1)?;
            for step in steps {
                let mut next = Vec::new();
                match &step.part {
                    PathPart::Values => {
                        for (p, v) in cur {
                            match v.key_values() {
                                Ok(kvs) => {
                                    for (k, cv) in kvs {
                                        let mut np = p.clone();
                                        np.push(k);
                                        next.push((np, cv));
                                    }
                                }
                                Err(_) if step.optional => {}
                                Err(e) => return Err(Exn::from(e)),
                            }
                        }
                    }
                    PathPart::Index(k_expr) => {
                        let mut keys = Vec::new();
                        eval(k_expr, env, input.clone(), None, &mut keys, depth + 1)?;
                        for k in keys {
                            for (p, v) in &cur {
                                match v.index(&k) {
                                    Ok(cv) => {
                                        let mut np = p.clone();
                                        np.push(k.clone());
                                        next.push((np, cv));
                                    }
                                    Err(_) if step.optional => {}
                                    Err(e) => return Err(Exn::from(e)),
                                }
                            }
                        }
                    }
                    PathPart::Range(s_expr, e_expr) => {
                        let starts = if let Some(se) = s_expr {
                            let mut v = Vec::new();
                            eval(se, env, input.clone(), None, &mut v, depth + 1)?;
                            v.into_iter().map(Some).collect()
                        } else {
                            vec![None]
                        };
                        let ends = if let Some(ee) = e_expr {
                            let mut v = Vec::new();
                            eval(ee, env, input.clone(), None, &mut v, depth + 1)?;
                            v.into_iter().map(Some).collect()
                        } else {
                            vec![None]
                        };
                        for st in &starts {
                            for en in &ends {
                                for (p, v) in &cur {
                                    match v.slice(st.as_ref(), en.as_ref()) {
                                        Ok(cv) => {
                                            let mut np = p.clone();
                                            np.push(range_obj(st.clone(), en.clone()));
                                            next.push((np, cv));
                                        }
                                        Err(_) if step.optional => {}
                                        Err(e) => return Err(Exn::from(e)),
                                    }
                                }
                            }
                        }
                    }
                }
                cur = next;
            }
            Ok(cur)
        }
        Expr::Bin(l, BinOp::Comma, r) => {
            let mut out = paths_of(l, env, input.clone(), depth + 1)?;
            out.extend(paths_of(r, env, input, depth + 1)?);
            Ok(out)
        }
        Expr::Bin(l, BinOp::Pipe(None), r) => {
            let mut out = Vec::new();
            for (p1, v1) in paths_of(l, env, input, depth + 1)? {
                for (p2, v2) in paths_of(r, env, v1, depth + 1)? {
                    let mut p = p1.clone();
                    p.extend(p2);
                    out.push((p, v2));
                }
            }
            Ok(out)
        }
        Expr::Bin(l, BinOp::Pipe(Some(pat)), r) => {
            let mut out = Vec::new();
            let mut bound = Vec::new();
            eval(l, env, input.clone(), None, &mut bound, depth + 1)?;
            for b in bound {
                for benv in bind_pat(pat, b, env, &input, depth + 1)? {
                    out.extend(paths_of(r, &benv, input.clone(), depth + 1)?);
                }
            }
            Ok(out)
        }
        Expr::Try(body, handler) => match paths_of(body, env, input, depth + 1) {
            Ok(v) => Ok(v),
            Err(Exn::Err(ev)) => {
                if let Some(h) = handler {
                    paths_of(h, env, ev, depth + 1)
                } else {
                    Ok(Vec::new())
                }
            }
            Err(brk) => Err(brk),
        },
        Expr::If(branches, else_b) => {
            for (c, b) in branches {
                let mut cv = Vec::new();
                eval(c, env, input.clone(), Some(1), &mut cv, depth + 1)?;
                if cv.first().is_some_and(V::as_bool) {
                    return paths_of(b, env, input, depth + 1);
                }
            }
            if let Some(eb) = else_b {
                paths_of(eb, env, input, depth + 1)
            } else {
                Ok(vec![(Vec::new(), input)])
            }
        }
        Expr::Reduce(xs, pat, init, upd) => {
            let mut gen_vals = Vec::new();
            eval(xs, env, input.clone(), None, &mut gen_vals, depth + 1)?;
            let mut cur = paths_of(init, env, input.clone(), depth + 1)?;
            for x in gen_vals {
                let bound_envs = bind_pat(pat, x, env, &input, depth + 1)?;
                let mut next = Vec::new();
                for (p1, v1) in cur {
                    for benv in &bound_envs {
                        for (p2, v2) in paths_of(upd, benv, v1.clone(), depth + 1)? {
                            let mut p = p1.clone();
                            p.extend(p2);
                            next.push((p, v2));
                        }
                    }
                }
                cur = next;
            }
            Ok(cur)
        }
        Expr::Defs(defs, body) => {
            let nenv = bind_defs(defs, env.clone());
            paths_of(body, &nenv, input, depth + 1)
        }
        Expr::Call(name, args) => {
            if let Some(clos) = env.fns.get(&(name.clone(), args.len())).cloned() {
                let mut base = (*clos.env).clone();
                if let Some(ref sk) = clos.self_key {
                    base.fns.insert(sk.clone(), clos.clone());
                }
                let mut envs = vec![base];
                for (param, actual) in clos.args.iter().zip(args.iter()) {
                    match param {
                        DefArg::Filter(fname) => {
                            let fclos = Closure {
                                args: Vec::new(),
                                body: actual.clone(),
                                env: env.clone(),
                                self_key: None,
                            };
                            for e in &mut envs {
                                e.fns.insert((fname.clone(), 0), fclos.clone());
                            }
                        }
                        DefArg::Var(vname) => {
                            let mut vals = Vec::new();
                            eval(actual, env, input.clone(), None, &mut vals, depth + 1)?;
                            let mut next_envs = Vec::new();
                            for v in vals {
                                for e in &envs {
                                    let mut ne = e.clone();
                                    ne.vars.insert(vname.clone(), v.clone());
                                    next_envs.push(ne);
                                }
                            }
                            envs = next_envs;
                        }
                    }
                }
                let mut out = Vec::new();
                for e in envs {
                    out.extend(paths_of(&clos.body, &Rc::new(e), input.clone(), depth + 1)?);
                }
                Ok(out)
            } else if name == "first" && args.len() == 1 {
                Ok(paths_of(&args[0], env, input, depth + 1)?
                    .into_iter()
                    .take(1)
                    .collect())
            } else if name == "last" && args.len() == 1 {
                Ok(paths_of(&args[0], env, input, depth + 1)?
                    .into_iter()
                    .last()
                    .into_iter()
                    .collect())
            } else if name == "skip" && args.len() == 2 {
                let mut ns = Vec::new();
                eval(&args[0], env, input.clone(), Some(1), &mut ns, depth + 1)?;
                let n = ns.first().map_or(Ok(0), V::int).map_err(Exn::from)?.max(0) as usize;
                Ok(paths_of(&args[1], env, input, depth + 1)?
                    .into_iter()
                    .skip(n)
                    .collect())
            } else if name == "limit" && args.len() == 2 {
                let mut ns = Vec::new();
                eval(&args[0], env, input.clone(), Some(1), &mut ns, depth + 1)?;
                let n = ns.first().map_or(Ok(0), V::int).map_err(Exn::from)?.max(0) as usize;
                Ok(paths_of(&args[1], env, input, depth + 1)?
                    .into_iter()
                    .take(n)
                    .collect())
            } else {
                Err(Exn::from(err("invalid path expression")))
            }
        }
        _ => Err(Exn::from(err("invalid path expression"))),
    }
}

fn update_recurse(
    v: V,
    f: &mut dyn FnMut(V) -> Result<Option<V>, Exn>,
) -> Result<Option<V>, Exn> {
    let v = match v {
        V::Array(_) | V::Object(_) => v.update_values(true, &mut |child| update_recurse(child, f))?,
        other => other,
    };
    f(v)
}

fn update_steps(
    steps: &[PathStep],
    env: &Rc<Env>,
    idx_ctx: &V,
    cur: V,
    f: &mut dyn FnMut(V) -> Result<Option<V>, Exn>,
    depth: usize,
) -> Result<Option<V>, Exn> {
    let Some((step, rest)) = steps.split_first() else {
        return f(cur);
    };
    let mut inner = |sub: V| update_steps(rest, env, idx_ctx, sub, f, depth + 1);
    let updated = match &step.part {
        PathPart::Values => cur.update_values(step.optional, &mut inner)?,
        PathPart::Index(k_expr) => {
            let mut keys = Vec::new();
            eval(k_expr, env, idx_ctx.clone(), None, &mut keys, depth + 1)?;
            let mut acc = cur;
            for k in &keys {
                acc = acc.update_index(k, step.optional, &mut inner)?;
            }
            acc
        }
        PathPart::Range(s_expr, e_expr) => {
            let starts = if let Some(se) = s_expr {
                let mut v = Vec::new();
                eval(se, env, idx_ctx.clone(), None, &mut v, depth + 1)?;
                v.into_iter().map(Some).collect()
            } else {
                vec![None]
            };
            let ends = if let Some(ee) = e_expr {
                let mut v = Vec::new();
                eval(ee, env, idx_ctx.clone(), None, &mut v, depth + 1)?;
                v.into_iter().map(Some).collect()
            } else {
                vec![None]
            };
            let mut acc = cur;
            for st in &starts {
                for en in &ends {
                    acc = acc.update_slice(st.as_ref(), en.as_ref(), step.optional, &mut inner)?;
                }
            }
            acc
        }
    };
    Ok(Some(updated))
}

fn update_opt(
    expr: &Expr,
    env: &Rc<Env>,
    cur: V,
    f: &mut dyn FnMut(V) -> Result<Option<V>, Exn>,
    depth: usize,
) -> Result<Option<V>, Exn> {
    if depth > 256 {
        return Err(Exn::from(err("update recursion limit exceeded")));
    }
    match expr {
        Expr::Id => f(cur),
        Expr::Empty => Ok(Some(cur)),
        Expr::Recurse => update_recurse(cur, f),
        Expr::Path(base, steps) => {
            let idx_ctx = cur.clone();
            update_opt(
                base,
                env,
                cur,
                &mut |bval| update_steps(steps, env, &idx_ctx, bval, f, depth + 1),
                depth + 1,
            )
        }
        Expr::Bin(l, BinOp::Pipe(None), r) => update_opt(
            l,
            env,
            cur,
            &mut |mval| update_opt(r, env, mval, f, depth + 1),
            depth + 1,
        ),
        Expr::Bin(l, BinOp::Comma, r) => {
            let Some(mid) = update_opt(l, env, cur, f, depth + 1)? else {
                return Ok(None);
            };
            update_opt(r, env, mid, f, depth + 1)
        }
        Expr::Bin(l, BinOp::Pipe(Some(pat)), r) => {
            let mut bound = Vec::new();
            eval(l, env, cur.clone(), None, &mut bound, depth + 1)?;
            let mut acc = cur;
            for b in bound {
                for benv in bind_pat(pat, b, env, &acc, depth + 1)? {
                    let Some(next) = update_opt(r, &benv, acc, f, depth + 1)? else {
                        return Ok(None);
                    };
                    acc = next;
                }
            }
            Ok(Some(acc))
        }
        Expr::Try(body, None) => match update_opt(body, env, cur.clone(), f, depth + 1) {
            Ok(v) => Ok(v),
            Err(Exn::Err(_)) => Ok(Some(cur)),
            Err(brk) => Err(brk),
        },
        Expr::If(branches, else_b) => {
            for (c, b) in branches {
                let mut cv = Vec::new();
                eval(c, env, cur.clone(), Some(1), &mut cv, depth + 1)?;
                if cv.first().is_some_and(V::as_bool) {
                    return update_opt(b, env, cur, f, depth + 1);
                }
            }
            if let Some(eb) = else_b {
                update_opt(eb, env, cur, f, depth + 1)
            } else {
                Ok(Some(cur))
            }
        }
        Expr::Call(name, args) if name == "select" && args.len() == 1 => {
            let mut cv = Vec::new();
            eval(&args[0], env, cur.clone(), Some(1), &mut cv, depth + 1)?;
            if cv.first().is_some_and(V::as_bool) {
                f(cur)
            } else {
                Ok(Some(cur))
            }
        }
        Expr::Call(name, args) => {
            if let Some(clos) = env.fns.get(&(name.clone(), args.len())).cloned() {
                let mut base = (*clos.env).clone();
                if let Some(ref sk) = clos.self_key {
                    base.fns.insert(sk.clone(), clos.clone());
                }
                for (param, actual) in clos.args.iter().zip(args.iter()) {
                    match param {
                        DefArg::Filter(fname) => {
                            base.fns.insert(
                                (fname.clone(), 0),
                                Closure {
                                    args: Vec::new(),
                                    body: actual.clone(),
                                    env: env.clone(),
                                    self_key: None,
                                },
                            );
                        }
                        DefArg::Var(vname) => {
                            let mut vals = Vec::new();
                            eval(actual, env, cur.clone(), Some(1), &mut vals, depth + 1)?;
                            if let Some(v) = vals.into_iter().next() {
                                base.vars.insert(vname.clone(), v);
                            }
                        }
                    }
                }
                update_opt(&clos.body, &Rc::new(base), cur, f, depth + 1)
            } else {
                // Fallback via explicit paths_of + setpath/delpath
                let pvs = paths_of(expr, env, cur.clone(), depth + 1)?;
                let mut root = cur;
                for (path, _) in pvs.into_iter().rev() {
                    root = apply_at_path(root, &path, f)?.unwrap_or(V::Null);
                }
                Ok(Some(root))
            }
        }
        _ => {
            let pvs = paths_of(expr, env, cur.clone(), depth + 1)?;
            let mut root = cur;
            for (path, _) in pvs.into_iter().rev() {
                root = apply_at_path(root, &path, f)?.unwrap_or(V::Null);
            }
            Ok(Some(root))
        }
    }
}

fn apply_at_path(
    cur: V,
    path: &[V],
    f: &mut dyn FnMut(V) -> Result<Option<V>, Exn>,
) -> Result<Option<V>, Exn> {
    let Some((head, tail)) = path.split_first() else {
        return f(cur);
    };
    let mut inner = |sub: V| apply_at_path(sub, tail, f);
    if let V::Object(m) = head {
        Ok(Some(cur.update_slice(
            m.get("start"),
            m.get("end"),
            false,
            &mut inner,
        )?))
    } else {
        Ok(Some(cur.update_index(head, false, &mut inner)?))
    }
}

fn update_expr(
    expr: &Expr,
    env: &Rc<Env>,
    cur: V,
    f: &mut dyn FnMut(V) -> Result<Option<V>, Exn>,
    depth: usize,
) -> Result<V, Exn> {
    Ok(update_opt(expr, env, cur, f, depth)?.unwrap_or(V::Null))
}

// ─── Small Pure `#![no_std]` Helpers ────────────────────────────────────────

fn val_contains(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Str(x), V::Str(y)) => x.contains(&**y),
        (V::Array(x), V::Array(y)) => y.iter().all(|ye| x.iter().any(|xe| val_contains(xe, ye))),
        (V::Object(x), V::Object(y)) => y
            .iter()
            .all(|(k, yv)| x.get(k).is_some_and(|xv| val_contains(xv, yv))),
        _ => a == b,
    }
}

fn flatten_arr(a: &[V], depth: usize, out: &mut Vec<V>) {
    for v in a {
        if let V::Array(sub) = v
            && depth > 0
        {
            flatten_arr(sub, depth - 1, out);
        } else {
            out.push(v.clone());
        }
    }
}

fn libm_floor(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4503599627370496.0 {
        return x;
    }
    let t = x as i64 as f64;
    if t > x { t - 1.0 } else { t }
}

fn libm_ceil(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4503599627370496.0 {
        return x;
    }
    let t = x as i64 as f64;
    if t < x { t + 1.0 } else { t }
}

fn libm_round(x: f64) -> f64 {
    if x >= 0.0 {
        libm_floor(x + 0.5)
    } else {
        libm_ceil(x - 0.5)
    }
}
