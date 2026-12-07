// SPDX-License-Identifier: GPL-3.0-or-later

//! Expression parser and evaluator matching util-linux `libsmartcols` filters (`-Q` / `--filter`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScolsDataType {
    String,
    U64,
    Float,
    Bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ScolsCell {
    Empty(ScolsDataType),
    Str(Vec<u8>),
    U64(u64),
    Float(f64),
    Bool(bool),
}

impl ScolsCell {
    pub fn data_type(&self) -> ScolsDataType {
        match self {
            ScolsCell::Empty(t) => *t,
            ScolsCell::Str(_) => ScolsDataType::String,
            ScolsCell::U64(_) => ScolsDataType::U64,
            ScolsCell::Float(_) => ScolsDataType::Float,
            ScolsCell::Bool(_) => ScolsDataType::Bool,
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, ScolsCell::Empty(_))
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Eq,
    Ne,
    Le,
    Lt,
    Ge,
    Gt,
    Reg,
    NReg,
    Bool(bool),
    U64(u64),
    Float(f64),
    Str(Vec<u8>),
    Holder(String),
}

fn trim_ascii_whitespace(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn size_suffix_mult(b: u8) -> Option<u64> {
    match b {
        b'K' => Some(1024),
        b'M' => Some(1024u64.pow(2)),
        b'G' => Some(1024u64.pow(3)),
        b'T' => Some(1024u64.pow(4)),
        b'P' => Some(1024u64.pow(5)),
        b'E' => Some(1024u64.pow(6)),
        b'Z' | b'Y' => None, // exceeds u64::MAX unless 0
        _ => None,
    }
}

/// Verified bit-shift for `libsmartcols` binary size suffixes (`K`..`E`).
#[inline]
pub const fn scols_size_suffix_shift(suffix: u8) -> Option<u32> {
    match suffix {
        b'K' => Some(10),
        b'M' => Some(20),
        b'G' => Some(30),
        b'T' => Some(40),
        b'P' => Some(50),
        b'E' => Some(60),
        _ => None,
    }
}

/// Verified checked binary scaling (`val * 2^shift`) bounded to `shift <= 60`.
#[inline]
pub const fn scols_scale_binary(val: u64, shift: u32) -> Option<u64> {
    if shift > 60 {
        None
    } else {
        val.checked_mul(1u64 << shift)
    }
}

/// Verified tri-state truthiness model for `libsmartcols` filter holders.
#[inline]
pub const fn scols_cell_truthy(is_empty: bool, is_zero_num: bool, is_false_lit: bool) -> bool {
    !is_empty && !is_zero_num && !is_false_lit
}

fn lex(input: &[u8]) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < input.len() {
        let b = input[i];
        if matches!(b, b' ' | b'\t' | b'\n') {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'&' if input.get(i + 1) == Some(&b'&') => {
                tokens.push(Token::And);
                i += 2;
            }
            b'|' if input.get(i + 1) == Some(&b'|') => {
                tokens.push(Token::Or);
                i += 2;
            }
            b'=' if input.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Eq);
                i += 2;
            }
            b'=' if input.get(i + 1) == Some(&b'~') => {
                tokens.push(Token::Reg);
                i += 2;
            }
            b'!' if input.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Ne);
                i += 2;
            }
            b'!' if input.get(i + 1) == Some(&b'~') => {
                tokens.push(Token::NReg);
                i += 2;
            }
            b'!' => {
                tokens.push(Token::Not);
                i += 1;
            }
            b'<' if input.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Le);
                i += 2;
            }
            b'<' => {
                tokens.push(Token::Lt);
                i += 1;
            }
            b'>' if input.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Ge);
                i += 2;
            }
            b'>' => {
                tokens.push(Token::Gt);
                i += 1;
            }
            b'"' | b'\'' => {
                let q = b;
                let start = i + 1;
                let mut end = start;
                while end < input.len() && input[end] != q && input[end] != b'\n' {
                    end += 1;
                }
                if end >= input.len() || input[end] != q {
                    return Err(String::from("syntax error, unterminated string"));
                }
                let inner = trim_ascii_whitespace(&input[start..end]);
                tokens.push(Token::Str(inner.to_vec()));
                i = end + 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < input.len() && input[i].is_ascii_digit() {
                    i += 1;
                }
                // Check float: {int}+\.{int}+
                if i < input.len() && input[i] == b'.' {
                    let frac_start = i + 1;
                    if frac_start >= input.len() || !input[frac_start].is_ascii_digit() {
                        return Err(String::from("syntax error, unexpected '.'"));
                    }
                    i = frac_start;
                    while i < input.len() && input[i].is_ascii_digit() {
                        i += 1;
                    }
                    let txt = core::str::from_utf8(&input[start..i])
                        .map_err(|_| String::from("invalid float token"))?;
                    let f: f64 = txt
                        .parse()
                        .map_err(|_| format!("\"{txt}\" float token error"))?;
                    tokens.push(Token::Float(f));
                    continue;
                }

                let num_bytes = &input[start..i];
                let base_str = core::str::from_utf8(num_bytes)
                    .map_err(|_| String::from("invalid number token"))?;

                // Check optional size suffix: [KMGTPEZY](iB)?
                if i < input.len() && matches!(input[i], b'K' | b'M' | b'G' | b'T' | b'P' | b'E' | b'Z' | b'Y') {
                    let suf = input[i];
                    let mut end = i + 1;
                    if input.get(end) == Some(&b'i') && input.get(end + 1) == Some(&b'B') {
                        end += 2;
                    }
                    // Reject trailing alphabetic characters like "4KB" matching flex's {int}+([KMGTPEZY](iB)?) followed by 'B'
                    // Note: in flex {id} starts immediately after with 'B', which becomes a syntax error in the parser anyway;
                    // failing cleanly here or letting parser fail produces identical error behavior.
                    let full_txt = core::str::from_utf8(&input[start..end])
                        .map_err(|_| String::from("invalid size token"))?;
                    let base: u64 = base_str
                        .parse()
                        .map_err(|_| format!("\"{full_txt}\" number too large"))?;
                    if base == 0 {
                        tokens.push(Token::U64(0));
                    } else {
                        let Some(mult) = size_suffix_mult(suf) else {
                            return Err(format!("\"{full_txt}\" number too large"));
                        };
                        let val = base
                            .checked_mul(mult)
                            .ok_or_else(|| format!("\"{full_txt}\" number too large"))?;
                        tokens.push(Token::U64(val));
                    }
                    i = end;
                } else {
                    let val: u64 = base_str
                        .parse()
                        .map_err(|_| format!("\"{base_str}\" number too large"))?;
                    tokens.push(Token::U64(val));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' => {
                let start = i;
                i += 1;
                while i < input.len()
                    && (input[i].is_ascii_alphanumeric()
                        || matches!(input[i], b'_' | b'.' | b'%' | b':' | b'/' | b'-'))
                {
                    i += 1;
                }
                let word = &input[start..i];
                let tok = match word {
                    b"and" | b"AND" => Token::And,
                    b"or" | b"OR" => Token::Or,
                    b"not" | b"NOT" => Token::Not,
                    b"eq" | b"EQ" => Token::Eq,
                    b"ne" | b"NE" => Token::Ne,
                    b"le" | b"LE" => Token::Le,
                    b"lt" | b"LT" => Token::Lt,
                    b"ge" | b"GE" => Token::Ge,
                    b"gt" | b"GT" => Token::Gt,
                    b"true" | b"TRUE" => Token::Bool(true),
                    b"false" | b"FALSE" => Token::Bool(false),
                    _ => {
                        let s = core::str::from_utf8(word)
                            .map_err(|_| String::from("invalid identifier"))?;
                        Token::Holder(String::from(s))
                    }
                };
                tokens.push(tok);
            }
            _ => {
                return Err(format!("syntax error, unexpected '{}'", b as char));
            }
        }
    }

    Ok(tokens)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Le,
    Lt,
    Ge,
    Gt,
}

#[derive(Clone, Debug)]
enum Param {
    Literal(ScolsCell),
    Holder(String),
}

impl Param {
    fn is_holder(&self) -> bool {
        matches!(self, Param::Holder(_))
    }

    fn static_data_type(&self) -> Option<ScolsDataType> {
        match self {
            Param::Literal(c) => Some(c.data_type()),
            Param::Holder(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
enum Node {
    Param(Param),
    And(alloc::boxed::Box<Node>, alloc::boxed::Box<Node>),
    Or(alloc::boxed::Box<Node>, alloc::boxed::Box<Node>),
    Not(alloc::boxed::Box<Node>),
    Cmp(CmpOp, alloc::boxed::Box<Node>, alloc::boxed::Box<Node>),
    Regex {
        negate: bool,
        lhs: alloc::boxed::Box<Node>,
        re: CompiledRegex,
    },
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    holders: Vec<String>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let t = self.tokens.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_logic(&mut self) -> Result<Node, String> {
        let mut lhs = self.parse_not()?;
        while let Some(tok) = self.peek() {
            match tok {
                Token::And => {
                    self.next();
                    let rhs = self.parse_not()?;
                    lhs = Node::And(alloc::boxed::Box::new(lhs), alloc::boxed::Box::new(rhs));
                }
                Token::Or => {
                    self.next();
                    let rhs = self.parse_not()?;
                    lhs = Node::Or(alloc::boxed::Box::new(lhs), alloc::boxed::Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<Node, String> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            let inner = self.parse_not()?;
            return Ok(Node::Not(alloc::boxed::Box::new(inner)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> Result<Node, String> {
        let mut lhs = self.parse_primary()?;
        while let Some(tok) = self.peek().cloned() {
            match tok {
                Token::Eq | Token::Ne | Token::Le | Token::Lt | Token::Ge | Token::Gt => {
                    self.next();
                    let rhs = self.parse_primary()?;
                    let op = match tok {
                        Token::Eq => CmpOp::Eq,
                        Token::Ne => CmpOp::Ne,
                        Token::Le => CmpOp::Le,
                        Token::Lt => CmpOp::Lt,
                        Token::Ge => CmpOp::Ge,
                        Token::Gt => CmpOp::Gt,
                        _ => unreachable!(),
                    };
                    lhs = Node::Cmp(op, alloc::boxed::Box::new(lhs), alloc::boxed::Box::new(rhs));
                }
                Token::Reg | Token::NReg => {
                    self.next();
                    let negate = tok == Token::NReg;
                    let rhs = self.parse_primary()?;
                    let pat = match &rhs {
                        Node::Param(Param::Literal(ScolsCell::Str(b))) => b.as_slice(),
                        _ => {
                            return Err(String::from(
                                "regular expression operand must be a quoted string",
                            ));
                        }
                    };
                    let re = compile_regex(pat, RegexSyntax::PosixExtended).map_err(|e| {
                        core::str::from_utf8(e).unwrap_or("invalid regular expression").to_string()
                    })?;
                    lhs = Node::Regex {
                        negate,
                        lhs: alloc::boxed::Box::new(lhs),
                        re,
                    };
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self) -> Result<Node, String> {
        match self.next().cloned() {
            Some(Token::LParen) => {
                let inner = self.parse_logic()?;
                if self.next() != Some(&Token::RParen) {
                    return Err(String::from("syntax error, unexpected end of expression, expecting )"));
                }
                Ok(inner)
            }
            Some(Token::U64(n)) => Ok(Node::Param(Param::Literal(ScolsCell::U64(n)))),
            Some(Token::Float(f)) => Ok(Node::Param(Param::Literal(ScolsCell::Float(f)))),
            Some(Token::Str(s)) => Ok(Node::Param(Param::Literal(ScolsCell::Str(s)))),
            Some(Token::Bool(b)) => Ok(Node::Param(Param::Literal(ScolsCell::Bool(b)))),
            Some(Token::Holder(h)) => {
                self.holders.push(h.clone());
                Ok(Node::Param(Param::Holder(h)))
            }
            Some(other) => Err(format!("syntax error, unexpected token {:?}", other)),
            None => Err(String::from("syntax error, unexpected end of input")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Filter {
    root: Node,
    holders: Vec<String>,
}

impl Filter {
    pub fn parse(query: &[u8]) -> Result<Self, String> {
        let tokens = lex(query)?;
        if tokens.is_empty() {
            return Err(String::from("syntax error, unexpected end of input"));
        }
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
            holders: Vec::new(),
        };
        let root = parser.parse_logic()?;
        if parser.pos < tokens.len() {
            return Err(format!(
                "syntax error, unexpected token {:?}",
                tokens[parser.pos]
            ));
        }
        Ok(Filter {
            root,
            holders: parser.holders,
        })
    }

    pub fn holders(&self) -> &[String] {
        &self.holders
    }

    pub fn eval<F>(&self, mut lookup: F) -> Result<bool, String>
    where
        F: FnMut(&str) -> ScolsCell,
    {
        eval_node(&self.root, &mut lookup)
    }
}

fn cell_truthy(cell: &ScolsCell) -> bool {
    match cell {
        ScolsCell::Empty(_) => false,
        ScolsCell::Str(s) => !s.is_empty(),
        ScolsCell::U64(n) => *n != 0,
        ScolsCell::Float(f) => *f != 0.0,
        ScolsCell::Bool(b) => *b,
    }
}

fn node_to_cell<F>(
    node: &Node,
    lookup: &mut F,
) -> Result<(ScolsCell, bool), String>
where
    F: FnMut(&str) -> ScolsCell,
{
    match node {
        Node::Param(Param::Literal(c)) => Ok((c.clone(), false)),
        Node::Param(Param::Holder(name)) => Ok((lookup(name), true)),
        _ => Ok((ScolsCell::Bool(eval_node(node, lookup)?), false)),
    }
}

fn node_static_type(node: &Node) -> Option<ScolsDataType> {
    match node {
        Node::Param(p) => p.static_data_type(),
        _ => Some(ScolsDataType::Bool),
    }
}

fn node_is_holder(node: &Node) -> bool {
    matches!(node, Node::Param(p) if p.is_holder())
}

fn guess_datatype(lhs: &Node, lcell: &ScolsCell, rhs: &Node, rcell: &ScolsCell) -> ScolsDataType {
    let l_static = node_static_type(lhs);
    let r_static = node_static_type(rhs);
    let lt = lcell.data_type();
    let rt = rcell.data_type();

    let mut ty = if lt == rt {
        lt
    } else {
        let lh = node_is_holder(lhs);
        let rh = node_is_holder(rhs);
        if lh && !rh {
            r_static.unwrap_or(rt)
        } else if rh && !lh {
            l_static.unwrap_or(lt)
        } else {
            lt
        }
    };
    if ty == ScolsDataType::U64 && (lt == ScolsDataType::Float || rt == ScolsDataType::Float) {
        ty = ScolsDataType::Float;
    }
    ty
}

fn cast_cell(cell: ScolsCell, target: ScolsDataType) -> Result<ScolsCell, String> {
    if cell.data_type() == target {
        return Ok(cell);
    }
    match cell {
        ScolsCell::Empty(_) => Ok(ScolsCell::Empty(target)),
        ScolsCell::Str(raw) => {
            let trimmed = trim_ascii_whitespace(&raw);
            match target {
                ScolsDataType::String => Ok(ScolsCell::Str(trimmed.to_vec())),
                ScolsDataType::U64 => {
                    let s = core::str::from_utf8(trimmed)
                        .map_err(|_| String::from("invalid integer string"))?;
                    let v: u64 = s.parse().map_err(|_| format!("invalid integer '{s}'"))?;
                    Ok(ScolsCell::U64(v))
                }
                ScolsDataType::Float => {
                    let s = core::str::from_utf8(trimmed)
                        .map_err(|_| String::from("invalid float string"))?;
                    let v: f64 = s.parse().map_err(|_| format!("invalid float '{s}'"))?;
                    Ok(ScolsCell::Float(v))
                }
                ScolsDataType::Bool => {
                    let b = trimmed == b"1"
                        || trimmed.eq_ignore_ascii_case(b"true")
                        || matches!(trimmed.first(), Some(b'y' | b'Y'));
                    Ok(ScolsCell::Bool(b))
                }
            }
        }
        ScolsCell::U64(n) => match target {
            ScolsDataType::String => Ok(ScolsCell::Str(format!("{n}").into_bytes())),
            ScolsDataType::U64 => Ok(ScolsCell::U64(n)),
            ScolsDataType::Float => Ok(ScolsCell::Float(n as f64)),
            ScolsDataType::Bool => Ok(ScolsCell::Bool(n != 0)),
        },
        ScolsCell::Float(f) => match target {
            ScolsDataType::String => Ok(ScolsCell::Str(format!("{f}").into_bytes())),
            ScolsDataType::U64 => Ok(ScolsCell::U64(f as u64)),
            ScolsDataType::Float => Ok(ScolsCell::Float(f)),
            ScolsDataType::Bool => Ok(ScolsCell::Bool(f != 0.0)),
        },
        ScolsCell::Bool(b) => match target {
            ScolsDataType::String => {
                Ok(ScolsCell::Str(if b { b"true".to_vec() } else { b"false".to_vec() }))
            }
            ScolsDataType::U64 => Ok(ScolsCell::U64(u64::from(b))),
            ScolsDataType::Float => Ok(ScolsCell::Float(if b { 1.0 } else { 0.0 })),
            ScolsDataType::Bool => Ok(ScolsCell::Bool(b)),
        },
    }
}

fn xstrcmp(a: &ScolsCell, b: &ScolsCell) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    match (a, b) {
        (ScolsCell::Empty(_), ScolsCell::Empty(_)) => Ordering::Equal,
        (ScolsCell::Empty(_), _) => Ordering::Less,
        (_, ScolsCell::Empty(_)) => Ordering::Greater,
        (ScolsCell::Str(sa), ScolsCell::Str(sb)) => sa.cmp(sb),
        _ => Ordering::Equal,
    }
}

fn cmp_cells(op: CmpOp, l: ScolsCell, r: ScolsCell) -> bool {
    match (&l, &r) {
        (ScolsCell::Str(_), _) | (_, ScolsCell::Str(_)) | (ScolsCell::Empty(ScolsDataType::String), ScolsCell::Empty(ScolsDataType::String)) => {
            let ord = xstrcmp(&l, &r);
            match op {
                CmpOp::Eq => ord.is_eq(),
                CmpOp::Ne => ord.is_ne(),
                CmpOp::Le => ord.is_le(),
                CmpOp::Lt => ord.is_lt(),
                CmpOp::Ge => ord.is_ge(),
                CmpOp::Gt => ord.is_gt(),
            }
        }
        (ScolsCell::U64(a), ScolsCell::U64(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            CmpOp::Le => a <= b,
            CmpOp::Lt => a < b,
            CmpOp::Ge => a >= b,
            CmpOp::Gt => a > b,
        },
        (ScolsCell::Float(a), ScolsCell::Float(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            CmpOp::Le => a <= b,
            CmpOp::Lt => a < b,
            CmpOp::Ge => a >= b,
            CmpOp::Gt => a > b,
        },
        (ScolsCell::Bool(a), ScolsCell::Bool(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            CmpOp::Le => a <= b,
            CmpOp::Lt => a < b,
            CmpOp::Ge => a >= b,
            CmpOp::Gt => a > b,
        },
        // u64_opers / float_opers / bool_opers return false if either operand is Empty
        _ => false,
    }
}

fn eval_node<F>(node: &Node, lookup: &mut F) -> Result<bool, String>
where
    F: FnMut(&str) -> ScolsCell,
{
    match node {
        Node::Param(Param::Literal(c)) => Ok(cell_truthy(c)),
        Node::Param(Param::Holder(name)) => Ok(cell_truthy(&lookup(name))),
        Node::And(l, r) => Ok(eval_node(l, lookup)? && eval_node(r, lookup)?),
        Node::Or(l, r) => Ok(eval_node(l, lookup)? || eval_node(r, lookup)?),
        Node::Not(inner) => Ok(!eval_node(inner, lookup)?),
        Node::Regex { negate, lhs, re } => {
            let (lcell, _) = node_to_cell(lhs, lookup)?;
            let matched = match cast_cell(lcell, ScolsDataType::String) {
                Ok(ScolsCell::Str(s)) => re.has_match(&s),
                Ok(ScolsCell::Empty(_)) => re.has_match(b""),
                _ => false,
            };
            Ok(if *negate { !matched } else { matched })
        }
        Node::Cmp(op, lhs, rhs) => {
            let (lcell, _) = node_to_cell(lhs, lookup)?;
            let (rcell, _) = node_to_cell(rhs, lookup)?;
            let ty = guess_datatype(lhs, &lcell, rhs, &rcell);
            // If casting fails (e.g. non-numeric holder string compared with u64), match libsmartcols behavior or propagate?
            // Wait: in filter-param.c, fetch_holder_data returns rc if cast_param fails and filter_eval_expr propagates error,
            // EXCEPT empty holders return Empty(ty). If cast fails on non-numeric string, return Err(msg).
            let lc = cast_cell(lcell, ty)?;
            let rc = cast_cell(rcell, ty)?;
            Ok(cmp_cells(*op, lc, rc))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup_sample(col: &str) -> ScolsCell {
        match col {
            "PID" => ScolsCell::U64(1234),
            "SIZE" => ScolsCell::U64(4096),
            "EMPTY_U64" => ScolsCell::Empty(ScolsDataType::U64),
            "PATH" => ScolsCell::Str(b"/tmp/foo--99".to_vec()),
            "TYPE" => ScolsCell::Str(b"FLOCK".to_vec()),
            "M" => ScolsCell::Bool(false),
            "LOAD" => ScolsCell::Float(2.5),
            _ => ScolsCell::Empty(ScolsDataType::String),
        }
    }

    #[test]
    fn filter_basic_ops_and_sizes() {
        let f = Filter::parse(b"PID == 1234 and SIZE == 4K and TYPE != 'POSIX'").unwrap();
        assert_eq!(f.holders(), &["PID", "SIZE", "TYPE"]);
        assert!(f.eval(lookup_sample).unwrap());

        let f2 = Filter::parse(b"PATH =~ '.*/foo--[0-9]+' and not TYPE == 'POSIX'").unwrap();
        assert!(f2.eval(lookup_sample).unwrap());

        let f3 = Filter::parse(b"EMPTY_U64 < 4096 or EMPTY_U64 != 4096").unwrap();
        assert!(!f3.eval(lookup_sample).unwrap());

        let f4 = Filter::parse(b"LOAD > 2 and LOAD <= 2.5").unwrap();
        assert!(f4.eval(lookup_sample).unwrap());
    }

    #[test]
    fn filter_syntax_errors() {
        assert!(Filter::parse(b"LOAD == 4.").is_err());
        assert!(Filter::parse(b"LOAD == .5").is_err());
        assert!(Filter::parse(b"SIZE == 4KB").is_err());
        assert!(Filter::parse(b"PID == 123 and").is_err());
        assert!(Filter::parse(b"TYPE == 'unclosed").is_err());
    }
}
