use alloc::{boxed::Box, string::String, vec::Vec};
// Recursive-descent parser for POSIX awk.

use crate::ast::*;
use crate::lexer::{Lexer, Tok};

struct Parser<'a> {
    // Recursive descent uses the native stack. The token budget also bounds
    // left-associated expression trees, whose destruction is recursive.
    depth: u8,
    expr_remaining: Option<u16>,
    lx: Lexer<'a>,
    cur: Tok,
    line: usize,
    // in print args, bare `>` is redirect not comparison
    no_gt: bool,
    // token already read from the lexer but not yet consumed
    peeked: Option<(Tok, usize)>,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Result<Self, String> {
        let mut lx = Lexer::new(src);
        let (cur, line) = lx.next()?;
        Ok(Parser {
            depth: 0,
            expr_remaining: None,
            lx,
            cur,
            line,
            no_gt: false,
            peeked: None,
        })
    }

    fn nested<T>(&mut self, parse: fn(&mut Self) -> Result<T, String>) -> Result<T, String> {
        if self.depth == 32 {
            return Err(format!("line {}: nesting limit exceeded", self.line));
        }
        self.depth += 1;
        let result = parse(self);
        self.depth -= 1;
        result
    }

    /// Advance to the next token, preferring an already peeked one.
    fn bump(&mut self) -> Result<(), String> {
        if let Some(left) = &mut self.expr_remaining {
            *left = left
                .checked_sub(1)
                .ok_or_else(|| format!("line {}: expression too large", self.line))?;
        }
        if let Some((t, l)) = self.peeked.take() {
            self.cur = t;
            self.line = l;
            return Ok(());
        }
        let (t, l) = self.lx.next()?;
        self.cur = t;
        self.line = l;
        Ok(())
    }

    /// Look one token ahead without consuming it.
    fn peek(&mut self) -> Result<Tok, String> {
        if let Some((t, _)) = &self.peeked {
            return Ok(t.clone());
        }
        let (t, l) = self.lx.next()?;
        self.peeked = Some((t.clone(), l));
        Ok(t)
    }

    fn eat(&mut self, t: Tok) -> Result<(), String> {
        if self.cur == t {
            self.bump()
        } else {
            Err(format!(
                "line {}: expected {:?}, got {:?}",
                self.line, t, self.cur
            ))
        }
    }

    fn newlines(&mut self) -> Result<(), String> {
        while self.cur == Tok::Newline {
            self.bump()?;
        }
        Ok(())
    }

    fn ident(&mut self) -> Result<String, String> {
        match core::mem::replace(&mut self.cur, Tok::Eof) {
            Tok::Ident(name) => {
                self.bump()?;
                Ok(name)
            }
            token => Err(format!(
                "line {}: expected identifier, got {:?}",
                self.line, token
            )),
        }
    }

    fn function(&mut self) -> Result<FuncDef, String> {
        self.eat(Tok::Function)?;
        let name = self.ident()?;
        self.eat(Tok::LParen)?;
        let mut params = Vec::new();
        if self.cur != Tok::RParen {
            loop {
                params.push(self.ident()?);
                if self.cur != Tok::Comma {
                    break;
                }
                self.bump()?;
                self.newlines()?;
            }
        }
        self.eat(Tok::RParen)?;
        self.newlines()?;
        let body = Box::new(self.parse_block_stmt()?);
        Ok(FuncDef { name, params, body })
    }

    fn parse_rule(&mut self) -> Result<Rule, String> {
        let pattern = match self.cur {
            Tok::Begin => {
                self.bump()?;
                Some(Pattern::Begin)
            }
            Tok::End => {
                self.bump()?;
                Some(Pattern::End)
            }
            Tok::LBrace => None,
            _ => Some(self.parse_pattern()?),
        };
        let action = if self.cur == Tok::LBrace {
            self.parse_block_stmt()?
        } else if matches!(pattern, Some(Pattern::Expr(_) | Pattern::Range(_, _)))
            && matches!(self.cur, Tok::Newline | Tok::Semicolon | Tok::Eof)
        {
            default_print()
        } else {
            return Err(format!("line {}: expected rule action", self.line));
        };
        Ok(Rule {
            pattern,
            action: Some(action),
        })
    }

    fn parse_pattern(&mut self) -> Result<Pattern, String> {
        let first = self.parse_expr()?;
        if self.cur == Tok::Comma {
            self.bump()?;
            self.newlines()?;
            return Ok(Pattern::Range(first, self.parse_expr()?));
        }
        Ok(Pattern::Expr(first))
    }

    fn parse_block_stmt(&mut self) -> Result<Stmt, String> {
        self.eat(Tok::LBrace)?;
        let mut stmts = Vec::new();
        loop {
            while matches!(self.cur, Tok::Newline | Tok::Semicolon) {
                self.bump()?;
            }
            if self.cur == Tok::RBrace {
                break;
            }
            if self.cur == Tok::Eof {
                return Err(format!("line {}: unclosed block", self.line));
            }
            stmts.push(self.nested(Self::parse_statement)?);
        }
        self.eat(Tok::RBrace)?;
        Ok(Stmt::Block(stmts))
    }

    fn parse_statement(&mut self) -> Result<Stmt, String> {
        match &self.cur {
            Tok::Newline | Tok::Semicolon => {
                self.bump()?;
                Ok(Stmt::Empty)
            }
            Tok::LBrace => self.parse_block_stmt(),
            Tok::If => {
                self.bump()?;
                self.eat(Tok::LParen)?;
                let cond = self.parse_expr()?;
                self.eat(Tok::RParen)?;
                self.newlines()?;
                let then = Box::new(self.nested(Self::parse_statement)?);
                while matches!(self.cur, Tok::Semicolon | Tok::Newline) {
                    self.bump()?;
                }
                let els = if self.cur == Tok::Else {
                    self.bump()?;
                    self.newlines()?;
                    Some(Box::new(self.nested(Self::parse_statement)?))
                } else {
                    None
                };
                Ok(Stmt::If(cond, then, els))
            }
            Tok::While => {
                self.bump()?;
                self.eat(Tok::LParen)?;
                let cond = self.parse_expr()?;
                self.eat(Tok::RParen)?;
                self.newlines()?;
                let body = Box::new(self.nested(Self::parse_statement)?);
                Ok(Stmt::While(cond, body))
            }
            Tok::Do => {
                self.bump()?;
                self.newlines()?;
                let body = Box::new(self.nested(Self::parse_statement)?);
                // optional newline before while
                while matches!(self.cur, Tok::Newline) {
                    self.bump()?;
                }
                self.eat(Tok::While)?;
                self.eat(Tok::LParen)?;
                let cond = self.parse_expr()?;
                self.eat(Tok::RParen)?;
                Ok(Stmt::DoWhile(body, cond))
            }
            Tok::For => self.parse_for(),
            Tok::Break => {
                self.bump()?;
                Ok(Stmt::Break)
            }
            Tok::Continue => {
                self.bump()?;
                Ok(Stmt::Continue)
            }
            Tok::Next => {
                self.bump()?;
                Ok(Stmt::Next)
            }
            Tok::Nextfile => {
                self.bump()?;
                Ok(Stmt::Nextfile)
            }
            Tok::Exit => {
                self.bump()?;
                let e = if self.expr_start() {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                Ok(Stmt::Exit(e))
            }
            Tok::Return => {
                self.bump()?;
                let e = if self.expr_start() {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                Ok(Stmt::Return(e))
            }
            Tok::Delete => {
                self.bump()?;
                let name = match core::mem::replace(&mut self.cur, Tok::Eof) {
                    Tok::Ident(s) => {
                        self.bump()?;
                        s
                    }
                    _ => return Err(format!("line {}: expected array name", self.line)),
                };
                if self.cur == Tok::LBracket {
                    self.bump()?;
                    let mut idx = self.parse_expr()?;
                    if self.cur == Tok::Comma {
                        let mut list = vec![idx];
                        while self.cur == Tok::Comma {
                            self.bump()?;
                            self.newlines()?;
                            list.push(self.parse_expr()?);
                        }
                        idx = Expr::Sublist(list);
                    }
                    self.eat(Tok::RBracket)?;
                    Ok(Stmt::Delete(name, Some(idx)))
                } else {
                    Ok(Stmt::Delete(name, None))
                }
            }
            Tok::Ident(s) if s == "print" => self.parse_print(false),
            Tok::Ident(s) if s == "printf" => self.parse_print(true),
            _ => {
                let e = self.parse_expr()?;
                // implicit print? no - expression statement
                Ok(Stmt::Expr(e))
            }
        }
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.eat(Tok::For)?;
        self.eat(Tok::LParen)?;
        // init
        let init = if self.cur == Tok::Semicolon {
            None
        } else if matches!(self.cur, Tok::Ident(_)) && self.peek()? == Tok::In {
            let name = self.ident()?;
            self.eat(Tok::In)?;
            let arr = self.ident()?;
            self.eat(Tok::RParen)?;
            self.newlines()?;
            return Ok(Stmt::ForIn(
                vec![name],
                arr,
                Box::new(self.nested(Self::parse_statement)?),
            ));
        } else {
            let e = self.parse_expr()?;
            Some(Box::new(Stmt::Expr(e)))
        };
        self.eat(Tok::Semicolon)?;
        let cond = if self.cur == Tok::Semicolon {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.eat(Tok::Semicolon)?;
        let step = if self.cur == Tok::RParen {
            None
        } else {
            let e = self.parse_expr()?;
            Some(Box::new(Stmt::Expr(e)))
        };
        self.eat(Tok::RParen)?;
        self.newlines()?;
        let body = Box::new(self.nested(Self::parse_statement)?);
        Ok(Stmt::For(init, cond, step, body))
    }

    fn parse_print(&mut self, is_printf: bool) -> Result<Stmt, String> {
        self.bump()?; // print / printf
        let mut args = Vec::new();
        if self.expr_start() {
            self.no_gt = true;
            loop {
                match self.parse_expr()? {
                    Expr::Sublist(list) if args.is_empty() => args = list,
                    expr => args.push(expr),
                }
                if self.cur != Tok::Comma {
                    break;
                }
                self.bump()?;
                self.newlines()?;
            }
            self.no_gt = false;
        }
        let redir = if self.cur == Tok::Gt {
            self.bump()?;
            if self.cur == Tok::Gt {
                self.bump()?;
                Some(Redir::Append(self.parse_expr()?))
            } else {
                Some(Redir::Trunc(self.parse_expr()?))
            }
        } else if self.cur == Tok::Pipe {
            self.bump()?;
            Some(Redir::Pipe(self.parse_expr()?))
        } else {
            None
        };
        if is_printf {
            Ok(Stmt::Printf(args, redir))
        } else {
            Ok(Stmt::Print(args, redir))
        }
    }

    fn expr_start(&self) -> bool {
        matches!(
            self.cur,
            Tok::Num(_)
                | Tok::Str(_)
                | Tok::DivAssign
                | Tok::Slash
                | Tok::Ident(_)
                | Tok::Dollar
                | Tok::LParen
                | Tok::LBracket
                | Tok::Minus
                | Tok::Plus
                | Tok::Not
                | Tok::Inc
                | Tok::Dec
                | Tok::Getline
        )
    }

    // ----- expressions with precedence climbing -----

    fn parse_expr(&mut self) -> Result<Expr, String> {
        if self.expr_remaining.is_some() {
            return self.nested(Self::parse_assign);
        }
        self.expr_remaining = Some(512);
        let result = self.nested(Self::parse_assign);
        self.expr_remaining = None;
        result
    }

    /// Right-associative assignment below ternary.
    fn parse_assign(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_ternary()?;
        let op = match self.cur {
            Tok::Assign => 0,
            Tok::PlusAssign => 1,
            Tok::MinusAssign => 2,
            Tok::MulAssign => 3,
            Tok::DivAssign => 4,
            Tok::ModAssign => 5,
            Tok::PowAssign => 6,
            _ => return Ok(lhs),
        };
        self.bump()?;
        let rhs = self.nested(Self::parse_assign)?;
        let e = match op {
            0 => Expr::Assign(Box::new(lhs), Box::new(rhs)),
            1 => Expr::PlusAssign(Box::new(lhs), Box::new(rhs)),
            2 => Expr::MinusAssign(Box::new(lhs), Box::new(rhs)),
            3 => Expr::MulAssign(Box::new(lhs), Box::new(rhs)),
            4 => Expr::DivAssign(Box::new(lhs), Box::new(rhs)),
            5 => Expr::ModAssign(Box::new(lhs), Box::new(rhs)),
            6 => Expr::PowAssign(Box::new(lhs), Box::new(rhs)),
            _ => unreachable!(),
        };
        Ok(e)
    }

    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let cond = self.parse_or()?;
        if self.cur == Tok::Question {
            self.bump()?;
            let a = self.parse_expr()?;
            self.eat(Tok::Colon)?;
            let b = self.parse_expr()?;
            return Ok(Expr::Ternary(Box::new(cond), Box::new(a), Box::new(b)));
        }
        Ok(cond)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_and()?;
        loop {
            if self.cur == Tok::OrOr {
                self.bump()?;
                self.newlines()?;
                let r = self.parse_and()?;
                e = Expr::Or(Box::new(e), Box::new(r));
            } else if self.cur == Tok::Pipe && matches!(self.peek()?, Tok::Getline) {
                // `cmd | getline [var]`: the left side is the command
                self.bump()?;
                self.bump()?; // getline
                let target = self.parse_getline_target()?;
                e = Expr::Call(
                    "getline".into(),
                    vec![target, Expr::Call("|".into(), vec![e])],
                );
            } else {
                break;
            }
        }
        Ok(e)
    }

    /// Variable part of a getline, defaults to $0.
    fn parse_getline_target(&mut self) -> Result<Expr, String> {
        match &self.cur {
            Tok::Ident(name) => {
                let n = name.clone();
                self.bump()?;
                Ok(Expr::Var(n))
            }
            Tok::Dollar => {
                self.bump()?;
                let f = self.nested(Self::parse_unary)?;
                Ok(Expr::Field(Box::new(f)))
            }
            _ => Ok(Expr::Var("$0".into())),
        }
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_match()?;
        while self.cur == Tok::AndAnd {
            self.bump()?;
            self.newlines()?;
            let r = self.parse_match()?;
            e = Expr::And(Box::new(e), Box::new(r));
        }
        Ok(e)
    }

    fn parse_match(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_cmp()?;
        loop {
            match self.cur {
                Tok::Match => {
                    self.bump()?;
                    let re = self.parse_concat()?;
                    e = Expr::Match(Box::new(e), Box::new(re));
                }
                Tok::NoMatch => {
                    self.bump()?;
                    let re = self.parse_concat()?;
                    e = Expr::NoMatch(Box::new(e), Box::new(re));
                }
                Tok::In => {
                    // e in array
                    self.bump()?;
                    let arr = match core::mem::replace(&mut self.cur, Tok::Eof) {
                        Tok::Ident(a) => {
                            self.bump()?;
                            a
                        }
                        _ => return Err(format!("line {}: expected array name", self.line)),
                    };
                    e = Expr::InArray(Box::new(e), arr);
                }
                _ => break,
            }
        }
        Ok(e)
    }

    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_concat()?;
        loop {
            let op = match self.cur {
                Tok::Lt => Tok::Lt,
                Tok::Le => Tok::Le,
                Tok::Gt if !self.no_gt => Tok::Gt,
                Tok::Ge => Tok::Ge,
                Tok::Eq => Tok::Eq,
                Tok::Ne => Tok::Ne,
                _ => break,
            };
            self.bump()?;
            let r = self.parse_concat()?;
            e = match op {
                Tok::Lt => Expr::Lt(Box::new(e), Box::new(r)),
                Tok::Le => Expr::Le(Box::new(e), Box::new(r)),
                Tok::Gt => Expr::Gt(Box::new(e), Box::new(r)),
                Tok::Ge => Expr::Ge(Box::new(e), Box::new(r)),
                Tok::Eq => Expr::Eq(Box::new(e), Box::new(r)),
                Tok::Ne => Expr::Ne(Box::new(e), Box::new(r)),
                _ => unreachable!(),
            };
        }
        Ok(e)
    }

    /// Concatenation: juxtaposition of additive expressions.
    fn parse_concat(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_add()?;
        while self.concat_start() {
            let r = self.parse_add()?;
            e = Expr::Concat(Box::new(e), Box::new(r));
        }
        Ok(e)
    }

    fn concat_start(&self) -> bool {
        matches!(
            self.cur,
            Tok::Num(_) | Tok::Str(_) | Tok::Dollar | Tok::LParen | Tok::LBracket
        ) || matches!(&self.cur, Tok::Ident(_))
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_mul()?;
        loop {
            match self.cur {
                Tok::Plus => {
                    self.bump()?;
                    let r = self.parse_mul()?;
                    e = Expr::Add(Box::new(e), Box::new(r));
                }
                Tok::Minus => {
                    self.bump()?;
                    let r = self.parse_mul()?;
                    e = Expr::Sub(Box::new(e), Box::new(r));
                }
                _ => break,
            }
        }
        Ok(e)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_unary()?;
        loop {
            match self.cur {
                Tok::Star => {
                    self.bump()?;
                    let r = self.parse_unary()?;
                    e = Expr::Mul(Box::new(e), Box::new(r));
                }
                Tok::Slash => {
                    self.bump()?;
                    let r = self.parse_unary()?;
                    e = Expr::Div(Box::new(e), Box::new(r));
                }
                Tok::Percent => {
                    self.bump()?;
                    let r = self.parse_unary()?;
                    e = Expr::Mod(Box::new(e), Box::new(r));
                }
                _ => break,
            }
        }
        Ok(e)
    }

    fn parse_pow(&mut self) -> Result<Expr, String> {
        let e = self.parse_postfix()?;
        if self.cur == Tok::Caret || self.cur == Tok::StarStar {
            self.bump()?;
            // right associative
            let r = self.nested(Self::parse_unary)?;
            return Ok(Expr::Pow(Box::new(e), Box::new(r)));
        }
        Ok(e)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.cur {
            Tok::Minus => {
                self.bump()?;
                let e = self.nested(Self::parse_unary)?;
                Ok(Expr::Neg(Box::new(e)))
            }
            Tok::Plus => {
                self.bump()?;
                self.nested(Self::parse_unary)
            }
            Tok::Inc => {
                self.bump()?;
                let e = self.nested(Self::parse_unary)?;
                Ok(Expr::PreInc(Box::new(e)))
            }
            Tok::Dec => {
                self.bump()?;
                let e = self.nested(Self::parse_unary)?;
                Ok(Expr::PreDec(Box::new(e)))
            }
            Tok::Not => {
                self.bump()?;
                Ok(Expr::Not(Box::new(self.nested(Self::parse_unary)?)))
            }
            _ => self.parse_pow(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_primary()?;
        loop {
            match &self.cur {
                Tok::LBracket => {
                    self.bump()?;
                    let mut idx = self.parse_expr()?;
                    if self.cur == Tok::Comma {
                        let mut list = vec![idx];
                        while self.cur == Tok::Comma {
                            self.bump()?;
                            self.newlines()?;
                            list.push(self.parse_expr()?);
                        }
                        idx = Expr::Sublist(list);
                    }
                    self.eat(Tok::RBracket)?;
                    e = Expr::Index(Box::new(e), Box::new(idx));
                }
                Tok::LParen => {
                    if let Expr::Var(name) = &e {
                        let name = name.clone();
                        self.bump()?;
                        let mut args = Vec::new();
                        if self.cur != Tok::RParen {
                            loop {
                                args.push(self.parse_expr()?);
                                if self.cur == Tok::Comma {
                                    self.bump()?;
                                    self.newlines()?;
                                } else {
                                    break;
                                }
                            }
                        }
                        self.eat(Tok::RParen)?;
                        e = Expr::Call(name, args);
                    } else {
                        break;
                    }
                }
                Tok::Inc => {
                    self.bump()?;
                    e = Expr::PostInc(Box::new(e));
                }
                Tok::Dec => {
                    self.bump()?;
                    e = Expr::PostDec(Box::new(e));
                }
                _ => break,
            }
        }
        Ok(e)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match core::mem::replace(&mut self.cur, Tok::Eof) {
            Tok::Num(n) => {
                self.bump()?;
                Ok(Expr::Num(n))
            }
            Tok::Str(s) => {
                self.bump()?;
                Ok(Expr::Str(s))
            }
            t @ (Tok::Slash | Tok::DivAssign) => {
                let text = self.lx.regex_body(t == Tok::DivAssign)?;
                self.bump()?;
                Ok(Expr::Regex(text))
            }
            Tok::Ident(s) => {
                self.bump()?;
                Ok(Expr::Var(s))
            }
            Tok::Dollar => {
                self.bump()?;
                let field = match self.cur {
                    Tok::Minus | Tok::Plus | Tok::Not => self.nested(Self::parse_unary)?,
                    _ => self.nested(Self::parse_primary)?,
                };
                Ok(Expr::Field(Box::new(field)))
            }
            Tok::LParen => {
                self.bump()?;
                let saved = self.no_gt;
                self.no_gt = false;
                let mut e = self.parse_expr()?;
                if self.cur == Tok::Comma {
                    // `(i,j) in arr` subscript list
                    let mut list = vec![e];
                    while self.cur == Tok::Comma {
                        self.bump()?;
                        self.newlines()?;
                        list.push(self.parse_expr()?);
                    }
                    e = Expr::Sublist(list);
                }
                self.no_gt = saved;
                self.eat(Tok::RParen)?;
                Ok(e)
            }
            Tok::Getline => {
                // getline [var] [< file | | cmd]
                self.bump()?;
                let target = self.parse_getline_target()?;
                let mut args = vec![target];
                if self.cur == Tok::Lt {
                    self.bump()?;
                    args.push(Expr::Call(
                        "<".into(),
                        vec![self.nested(Self::parse_concat)?],
                    ));
                }
                Ok(Expr::Call("getline".into(), args))
            }
            other => Err(format!("line {}: unexpected token {:?}", self.line, other)),
        }
    }
}

fn default_print() -> Stmt {
    Stmt::Print(vec![Expr::Field(Box::new(Expr::Num(0.0)))], None)
}

pub fn parse_full(src: &str) -> Result<(Vec<FuncDef>, Program), String> {
    let mut parser = Parser::new(src)?;
    let mut functions = Vec::new();
    let mut rules = Vec::new();
    loop {
        match parser.cur {
            Tok::Eof => return Ok((functions, Program::Rules(rules))),
            Tok::Newline | Tok::Semicolon => parser.bump()?,
            Tok::Function => functions.push(parser.function()?),
            _ => rules.push(parser.parse_rule()?),
        }
    }
}
