// SPDX-License-Identifier: GPL-3.0-or-later
use super::decimal::BigDec;
use alloc::{boxed::Box, rc::Rc, vec::Vec};
use core::cell::OnceCell;
use rustbox_primitive_core::fxhash::FxMap;

pub(super) const ID_SCALE: u16 = 0;
pub(super) const ID_IBASE: u16 = 1;
pub(super) const ID_OBASE: u16 = 2;
pub(super) const ID_LAST: u16 = 3;
pub(super) const ID_READ: u16 = 4;
pub(super) const ID_SQRT: u16 = 5;
pub(super) const ID_LENGTH: u16 = 6;

pub(super) struct BcInterner {
    map: FxMap<Vec<u8>, u16>,
    next_id: u16,
}

impl BcInterner {
    pub(super) fn new() -> Self {
        let mut map = FxMap::with_capacity(64);
        map.insert(b"scale".to_vec(), ID_SCALE);
        map.insert(b"ibase".to_vec(), ID_IBASE);
        map.insert(b"obase".to_vec(), ID_OBASE);
        map.insert(b"last".to_vec(), ID_LAST);
        map.insert(b"read".to_vec(), ID_READ);
        map.insert(b"sqrt".to_vec(), ID_SQRT);
        map.insert(b"length".to_vec(), ID_LENGTH);
        Self { map, next_id: 7 }
    }

    pub(super) fn intern(&mut self, name: &[u8]) -> Option<u16> {
        if let Some(&id) = self.map.get(name) {
            return Some(id);
        }
        if self.next_id == u16::MAX {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.map.insert(name.to_vec(), id);
        Some(id)
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.next_id as usize
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum BcTok {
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
        if out.len() >= 262144 {
            return Err(line);
        }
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
            if i + 1 >= src.len() {
                return Err(line);
            }
            i += 2;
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
            if i == src.len() {
                return Err(line);
            }
            i += 1;
            out.push((BcTok::Str(s), line));
        } else if b.is_ascii_digit() || matches!(b, b'A'..=b'F') || b == b'.' {
            let s = i;
            while i < src.len()
                && (src[i].is_ascii_digit() || matches!(src[i], b'A'..=b'F') || src[i] == b'.')
            {
                i += 1;
            }
            if src[s..i].iter().filter(|&&c| c == b'.').count() > 1 {
                return Err(line);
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
                b"quit" => return Ok(alloc::vec![(BcTok::Kw(b"quit"), line)]),
                b"halt" => BcTok::Kw(b"halt"),
                w => BcTok::Ident(w.to_vec()),
            };
            out.push((tok, line));
        } else {
            let tok = match src.get(i..i + 2) {
                Some(b"==") => {
                    i += 2;
                    BcTok::Rel(b'=')
                }
                Some(b"!=") => {
                    i += 2;
                    BcTok::Rel(b'!')
                }
                Some(b"<=") => {
                    i += 2;
                    BcTok::Rel(b'[')
                }
                Some(b">=") => {
                    i += 2;
                    BcTok::Rel(b']')
                }
                Some(b"&&") => {
                    i += 2;
                    BcTok::AndAnd
                }
                Some(b"||") => {
                    i += 2;
                    BcTok::OrOr
                }
                Some(b"++") => {
                    i += 2;
                    BcTok::PlusPlus
                }
                Some(b"--") => {
                    i += 2;
                    BcTok::MinusMinus
                }
                Some(b"+=") => {
                    i += 2;
                    BcTok::OpAssign(b'+')
                }
                Some(b"-=") => {
                    i += 2;
                    BcTok::OpAssign(b'-')
                }
                Some(b"*=") => {
                    i += 2;
                    BcTok::OpAssign(b'*')
                }
                Some(b"/=") => {
                    i += 2;
                    BcTok::OpAssign(b'/')
                }
                Some(b"%=") => {
                    i += 2;
                    BcTok::OpAssign(b'%')
                }
                Some(b"^=") => {
                    i += 2;
                    BcTok::OpAssign(b'^')
                }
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
pub(super) enum BcCallArg {
    Expr(BcExpr),
    Array(u16),
}

#[derive(Clone)]
pub(super) enum BcExpr {
    Num(Vec<u8>, OnceCell<BigDec>),
    Var(u16),
    Arr(u16, Box<BcExpr>),
    Assign(u16, Option<Box<BcExpr>>, Option<u8>, Box<BcExpr>),
    IncDec {
        name: u16,
        idx: Option<Box<BcExpr>>,
        inc: bool,
        post: bool,
    },
    UnaryMinus(Box<BcExpr>),
    Not(Box<BcExpr>),
    Bin(u8, Box<BcExpr>, Box<BcExpr>),
    Call(u16, Vec<BcCallArg>),
    Paren(Box<BcExpr>),
}

#[derive(Clone, Copy)]
pub(super) enum BcParam {
    Scalar(u16),
    ArrayVal(u16),
    ArrayRef(u16),
}

#[derive(Clone, Copy)]
pub(super) enum BcAuto {
    Scalar(u16),
    Array(u16),
}

#[derive(Clone)]
pub(super) struct BcFunc {
    pub(super) params: Vec<BcParam>,
    pub(super) autos: Vec<BcAuto>,
    pub(super) body: BcStmt,
}

#[derive(Clone)]
pub(super) enum BcPrintArg {
    Expr(BcExpr),
    Str(Vec<u8>),
}

#[derive(Clone)]
pub(super) enum BcStmt {
    Expr(BcExpr),
    Print(Vec<BcPrintArg>),
    Str(Vec<u8>),
    Block(Vec<BcStmt>),
    If(BcExpr, Box<BcStmt>, Option<Box<BcStmt>>),
    While(BcExpr, Box<BcStmt>),
    For(Option<BcExpr>, Option<BcExpr>, Option<BcExpr>, Box<BcStmt>),
    Return(Option<BcExpr>),
    Define(u16, Rc<BcFunc>),
    Break,
    Continue,
    Halt,
}

struct BcParser<'a> {
    toks: &'a [(BcTok, usize)],
    interner: &'a mut BcInterner,
    pos: usize,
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
        self.toks
            .get(self.pos)
            .or_else(|| self.toks.last())
            .map_or(1, |(_, l)| *l)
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

    fn statement_end(&self) -> Result<(), usize> {
        if matches!(
            self.peek(),
            None | Some(BcTok::Newline | BcTok::Semi | BcTok::RBrace)
        ) {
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
                    self.statement_end()?;
                    items.push(BcStmt::Define(name, Rc::new(func)));
                }
                _ => {
                    let st = self.parse_stmt()?;
                    self.statement_end()?;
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

    fn intern_ident(&mut self, name: &[u8]) -> Result<u16, usize> {
        self.interner.intern(name).ok_or_else(|| self.cur_line())
    }

    fn parse_func(&mut self) -> Result<(u16, BcFunc), usize> {
        self.pos += 1;
        if self.peek() == Some(&BcTok::Kw(b"void")) {
            return Err(self.cur_line());
        }
        let Some(BcTok::Ident(name)) = self.peek().cloned() else {
            return Err(self.cur_line());
        };
        let fn_id = self.intern_ident(&name)?;
        self.pos += 1;
        self.expect(BcTok::LParen)?;
        let mut params = Vec::new();
        while self.peek() != Some(&BcTok::RParen) {
            let is_ref = self.peek() == Some(&BcTok::Star);
            if is_ref {
                self.pos += 1;
            }
            let Some(BcTok::Ident(pname)) = self.peek().cloned() else {
                return Err(self.cur_line());
            };
            let pid = self.intern_ident(&pname)?;
            self.pos += 1;
            if self.peek() == Some(&BcTok::LBrack) {
                self.pos += 1;
                self.expect(BcTok::RBrack)?;
                params.push(if is_ref {
                    BcParam::ArrayRef(pid)
                } else {
                    BcParam::ArrayVal(pid)
                });
            } else if is_ref {
                return Err(self.cur_line());
            } else {
                params.push(BcParam::Scalar(pid));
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
                let Some(BcTok::Ident(aname)) = self.peek().cloned() else {
                    return Err(self.cur_line());
                };
                let aid = self.intern_ident(&aname)?;
                self.pos += 1;
                if self.peek() == Some(&BcTok::LBrack) {
                    self.pos += 1;
                    self.expect(BcTok::RBrack)?;
                    autos.push(BcAuto::Array(aid));
                } else {
                    autos.push(BcAuto::Scalar(aid));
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
            self.statement_end()?;
            self.skip_seps();
        }
        self.expect(BcTok::RBrace)?;
        Ok((
            fn_id,
            BcFunc {
                params,
                autos,
                body: BcStmt::Block(stmts),
            },
        ))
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
        let Some(t) = self.peek().cloned() else {
            return Err(self.cur_line());
        };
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
                    self.statement_end()?;
                    self.skip_seps();
                }
                self.expect(BcTok::RBrace)?;
                Ok(BcStmt::Block(stmts))
            }
            BcTok::Kw(b"print") => {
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
                let init = if self.peek() != Some(&BcTok::Semi) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(BcTok::Semi)?;
                let cond = if self.peek() != Some(&BcTok::Semi) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(BcTok::Semi)?;
                let step = if self.peek() != Some(&BcTok::RParen) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                self.expect(BcTok::RParen)?;
                self.skip_nls();
                Ok(BcStmt::For(init, cond, step, Box::new(self.parse_stmt()?)))
            }
            BcTok::Kw(b"return") => {
                self.pos += 1;
                if matches!(
                    self.peek(),
                    None | Some(BcTok::Newline | BcTok::Semi | BcTok::RBrace)
                ) {
                    Ok(BcStmt::Return(None))
                } else if self.peek() == Some(&BcTok::LParen)
                    && self.peek_at(1) == Some(&BcTok::RParen)
                {
                    self.pos += 2;
                    Ok(BcStmt::Return(None))
                } else {
                    Ok(BcStmt::Return(Some(self.parse_expr()?)))
                }
            }
            BcTok::Kw(b"break") => {
                self.pos += 1;
                Ok(BcStmt::Break)
            }
            BcTok::Kw(b"continue") => {
                self.pos += 1;
                Ok(BcStmt::Continue)
            }
            BcTok::Kw(b"halt" | b"quit") => {
                self.pos += 1;
                Ok(BcStmt::Halt)
            }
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
        if self.toks[self.pos..]
            .iter()
            .take_while(|(t, _)| {
                !matches!(
                    t,
                    BcTok::Newline | BcTok::Semi | BcTok::LBrace | BcTok::RBrace
                )
            })
            .take(257)
            .count()
            > 256
        {
            return Err(self.cur_line());
        }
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
                    BcExpr::Var(name) => Ok(BcExpr::IncDec {
                        name,
                        idx: None,
                        inc,
                        post: false,
                    }),
                    BcExpr::Arr(name, idx) => Ok(BcExpr::IncDec {
                        name,
                        idx: Some(idx),
                        inc,
                        post: false,
                    }),
                    _ => Err(self.cur_line()),
                }
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<BcExpr, usize> {
        let Some(t) = self.peek().cloned() else {
            return Err(self.cur_line());
        };
        let mut expr = match t {
            BcTok::Num(n) => {
                self.pos += 1;
                BcExpr::Num(n, OnceCell::new())
            }
            BcTok::LParen => {
                self.pos += 1;
                let e = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                BcExpr::Paren(Box::new(e))
            }
            BcTok::Ident(name) => {
                let id = self.intern_ident(&name)?;
                self.pos += 1;
                if self.peek() == Some(&BcTok::LParen) {
                    self.pos += 1;
                    let mut args = Vec::new();
                    while self.peek() != Some(&BcTok::RParen) {
                        if let Some(BcTok::Ident(aname)) = self.peek().cloned()
                            && self.peek_at(1) == Some(&BcTok::LBrack)
                            && self.peek_at(2) == Some(&BcTok::RBrack)
                        {
                            let aid = self.intern_ident(&aname)?;
                            self.pos += 3;
                            args.push(BcCallArg::Array(aid));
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
                    BcExpr::Call(id, args)
                } else if self.peek() == Some(&BcTok::LBrack) {
                    self.pos += 1;
                    let idx = self.parse_expr()?;
                    self.expect(BcTok::RBrack)?;
                    BcExpr::Arr(id, Box::new(idx))
                } else {
                    BcExpr::Var(id)
                }
            }
            _ => return Err(self.cur_line()),
        };
        if matches!(self.peek(), Some(BcTok::PlusPlus | BcTok::MinusMinus)) {
            let inc = self.peek() == Some(&BcTok::PlusPlus);
            self.pos += 1;
            expr = match expr {
                BcExpr::Var(name) => BcExpr::IncDec {
                    name,
                    idx: None,
                    inc,
                    post: true,
                },
                BcExpr::Arr(name, idx) => BcExpr::IncDec {
                    name,
                    idx: Some(idx),
                    inc,
                    post: true,
                },
                _ => return Err(self.cur_line()),
            };
        }
        Ok(expr)
    }
}

pub(super) fn parse(src: &[u8], interner: &mut BcInterner) -> Result<Vec<BcStmt>, (usize, bool)> {
    let toks = lex_bc(src).map_err(|line| (line, false))?;
    let mut parser = BcParser {
        toks: &toks,
        interner,
        pos: 0,
        depth: 0,
        max_depth: super::MAX_DEPTH,
    };
    parser
        .parse_top()
        .map_err(|line| (line, parser.peek().is_none()))
}
pub(super) fn read_expr(src: &[u8], interner: &mut BcInterner) -> Result<BcExpr, usize> {
    let toks = lex_bc(src)?;
    let mut p = BcParser {
        toks: &toks,
        interner,
        pos: 0,
        depth: 0,
        max_depth: super::MAX_DEPTH,
    };
    let e = p.parse_expr()?;
    p.skip_seps();
    if p.peek().is_some() {
        return Err(p.cur_line());
    }
    Ok(e)
}
