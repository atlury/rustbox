// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::expr_eval::{BigInt, expr_is_null_bytes, strintcmp};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::quote_locale;
use rustbox_core::regex_bre::{RegexSyntax, compile_regex_locale};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const EXPR_INVALID: i32 = 2;

#[derive(Clone, Debug)]
enum Value {
    Int(BigInt),
    Str(Vec<u8>),
}

impl Value {
    fn into_string_bytes(self) -> Vec<u8> {
        match self {
            Value::Int(i) => {
                let mut out = Vec::new();
                i.append_decimal(&mut out);
                out
            }
            Value::Str(s) => s,
        }
    }

    fn to_arith(&mut self) -> bool {
        match self {
            Value::Int(_) => true,
            Value::Str(s) => match BigInt::from_expr_bytes(s) {
                Some(v) => {
                    *self = Value::Int(v);
                    true
                }
                None => false,
            },
        }
    }

    fn is_null(&self) -> bool {
        match self {
            Value::Int(i) => i.is_zero(),
            Value::Str(s) => expr_is_null_bytes(s),
        }
    }
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" EXPRESSION\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" OPTION\n\n");
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nPrint the value of EXPRESSION to standard output.  A blank line below\n",
            "separates increasing precedence groups.  EXPRESSION may be:\n\n",
            "  ARG1 | ARG2       ARG1 if it is neither null nor 0, otherwise ARG2\n\n",
            "  ARG1 & ARG2       ARG1 if neither argument is null or 0, otherwise 0\n\n",
            "  ARG1 < ARG2       ARG1 is less than ARG2\n",
            "  ARG1 <= ARG2      ARG1 is less than or equal to ARG2\n",
            "  ARG1 = ARG2       ARG1 is equal to ARG2\n",
            "  ARG1 != ARG2      ARG1 is unequal to ARG2\n",
            "  ARG1 >= ARG2      ARG1 is greater than or equal to ARG2\n",
            "  ARG1 > ARG2       ARG1 is greater than ARG2\n\n",
            "  ARG1 + ARG2       arithmetic sum of ARG1 and ARG2\n",
            "  ARG1 - ARG2       arithmetic difference of ARG1 and ARG2\n\n",
            "  ARG1 * ARG2       arithmetic product of ARG1 and ARG2\n",
            "  ARG1 / ARG2       arithmetic quotient of ARG1 divided by ARG2\n",
            "  ARG1 % ARG2       arithmetic remainder of ARG1 divided by ARG2\n\n",
            "  STRING : REGEXP   anchored pattern match of REGEXP in STRING\n\n",
            "  match STRING REGEXP        same as STRING : REGEXP\n",
            "  substr STRING POS LENGTH   substring of STRING, POS counted from 1\n",
            "  index STRING CHARS         index in STRING where any CHARS is found, or 0\n",
            "  length STRING              length of STRING\n",
            "  + TOKEN                    interpret TOKEN as a string, even if it is a\n",
            "                               keyword like 'match' or an operator like '/'\n\n",
            "  ( EXPRESSION )             value of EXPRESSION\n\n",
            "Beware that many operators need to be escaped or quoted for shells.\n",
            "Comparisons are arithmetic if both ARGs are numbers, else lexicographical.\n",
            "Pattern matches return the string matched between \\( and \\) or null; if\n",
            "\\( and \\) are not used, they return the number of characters matched or 0.\n\n",
            "Exit status is 0 if EXPRESSION is neither null nor 0, 1 if EXPRESSION is null\n",
            "or 0, 2 if EXPRESSION is syntactically invalid, and 3 if an error occurred.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "expr");
    out
}

fn syntax_err(program_name: &[u8], msg: &[u8], sys: &mut dyn Sys) -> i32 {
    emit_stderr(sys, &format_error(program_name, None, msg));
    EXPR_INVALID
}

fn logical_char_len(s: &[u8], locale: LocaleKind) -> usize {
    if matches!(locale, LocaleKind::Posix | LocaleKind::Iso88591) {
        return s.len();
    }
    let mut off = 0usize;
    let mut count = 0usize;
    while off < s.len() {
        let g = scan_mcel(&s[off..], locale);
        off += g.len;
        count += 1;
    }
    count
}

fn offset_to_chars(s: &[u8], ofs: usize, locale: LocaleKind) -> usize {
    if matches!(locale, LocaleKind::Posix | LocaleKind::Iso88591) {
        return ofs.min(s.len());
    }
    let lim = ofs.min(s.len());
    let mut off = 0usize;
    let mut count = 0usize;
    while off < lim {
        let g = scan_mcel(&s[off..], locale);
        off += g.len;
        count += 1;
    }
    count
}

fn logical_cspn(s: &[u8], accept: &[u8], locale: LocaleKind) -> usize {
    if accept.is_empty() {
        return 0;
    }
    if matches!(locale, LocaleKind::Posix | LocaleKind::Iso88591) {
        for (idx, &b) in s.iter().enumerate() {
            if accept.contains(&b) {
                return idx + 1;
            }
        }
        return 0;
    }
    let mut off = 0usize;
    let mut cidx = 0usize;
    while off < s.len() {
        cidx += 1;
        let g = scan_mcel(&s[off..], locale);
        let ch_bytes = &s[off..off + g.len];
        let mut aoff = 0usize;
        while aoff < accept.len() {
            let ga = scan_mcel(&accept[aoff..], locale);
            if ch_bytes == &accept[aoff..aoff + ga.len] {
                return cidx;
            }
            aoff += ga.len;
        }
        off += g.len;
    }
    0
}

fn logical_substr(s: &[u8], pos: usize, len: usize, locale: LocaleKind) -> Vec<u8> {
    if pos == 0 || len == usize::MAX {
        return Vec::new();
    }
    let llen = logical_char_len(s, locale);
    let mut vlen = if pos <= llen {
        len.min(llen - pos + 1)
    } else {
        0
    };
    if vlen == 0 {
        return Vec::new();
    }
    if matches!(locale, LocaleKind::Posix | LocaleKind::Iso88591) {
        return s[pos - 1..pos - 1 + vlen].to_vec();
    }
    let mut off = 0usize;
    let mut idx = 1usize;
    let mut substart = 0usize;
    let mut sublen = 0usize;
    while off < s.len() && vlen > 0 {
        let g = scan_mcel(&s[off..], locale);
        if pos <= idx {
            if pos == idx {
                substart = off;
            }
            vlen -= 1;
            sublen += g.len;
        }
        off += g.len;
        idx += 1;
    }
    s[substart..substart + sublen].to_vec()
}

fn looks_like_integer(bytes: &[u8]) -> bool {
    let digits = bytes.strip_prefix(b"-").unwrap_or(bytes);
    !digits.is_empty() && digits.iter().all(|b| b.is_ascii_digit())
}

struct Parser<'a, 'b> {
    program_name: &'a [u8],
    args: &'a [&'a [u8]],
    idx: usize,
    locale: LocaleKind,
    sys: &'b mut dyn Sys,
}

impl<'a, 'b> Parser<'a, 'b> {
    fn nomoreargs(&self) -> bool {
        self.idx >= self.args.len()
    }

    fn nextarg(&mut self, lit: &[u8]) -> bool {
        if self.idx < self.args.len() && self.args[self.idx] == lit {
            self.idx += 1;
            true
        } else {
            false
        }
    }

    fn require_more_args(&mut self) -> Result<(), i32> {
        if self.nomoreargs() {
            let prev = self.args[self.idx - 1];
            let mut msg = Vec::from(&b"syntax error: missing argument after "[..]);
            msg.extend_from_slice(&quote_locale(prev, self.locale));
            return Err(syntax_err(self.program_name, &msg, self.sys));
        }
        Ok(())
    }

    fn docolon(&mut self, sv: Value, pv: Value) -> Result<Value, i32> {
        let s = sv.into_string_bytes();
        let p = pv.into_string_bytes();
        let re = match compile_regex_locale(&p, RegexSyntax::PosixBasic, false, self.locale) {
            Ok(r) => r,
            Err(errmsg) => {
                return Err(syntax_err(self.program_name, errmsg, self.sys));
            }
        };
        match re.match_anchored_expr(&s) {
            Some((match_end, g1)) => {
                if re.num_groups() > 0 {
                    match g1 {
                        Some((gs, ge)) if ge >= gs && ge <= s.len() => Ok(Value::Str(s[gs..ge].to_vec())),
                        _ => Ok(Value::Str(Vec::new())),
                    }
                } else {
                    let chars = offset_to_chars(&s, match_end, self.locale);
                    Ok(Value::Int(BigInt::from_u64(chars as u64)))
                }
            }
            None => {
                if re.num_groups() > 0 {
                    Ok(Value::Str(Vec::new()))
                } else {
                    Ok(Value::Int(BigInt::zero()))
                }
            }
        }
    }

    fn eval(&mut self, evaluate: bool) -> Result<Value, i32> {
        let mut l = self.eval1(evaluate)?;
        while self.nextarg(b"|") {
            let l_null = l.is_null();
            let r = self.eval1(evaluate && l_null)?;
            if l_null {
                l = if r.is_null() {
                    Value::Int(BigInt::zero())
                } else {
                    r
                };
            }
        }
        Ok(l)
    }

    fn eval1(&mut self, evaluate: bool) -> Result<Value, i32> {
        let mut l = self.eval2(evaluate)?;
        while self.nextarg(b"&") {
            let l_null = l.is_null();
            let r = self.eval2(evaluate && !l_null)?;
            if l_null || r.is_null() {
                l = Value::Int(BigInt::zero());
            }
        }
        Ok(l)
    }

    fn eval2(&mut self, evaluate: bool) -> Result<Value, i32> {
        #[derive(Clone, Copy)]
        enum CmpOp {
            Lt,
            Le,
            Eq,
            Ne,
            Ge,
            Gt,
        }
        let mut l = self.eval3(evaluate)?;
        loop {
            let op = if self.nextarg(b"<") {
                CmpOp::Lt
            } else if self.nextarg(b"<=") {
                CmpOp::Le
            } else if self.nextarg(b"=") || self.nextarg(b"==") {
                CmpOp::Eq
            } else if self.nextarg(b"!=") {
                CmpOp::Ne
            } else if self.nextarg(b">=") {
                CmpOp::Ge
            } else if self.nextarg(b">") {
                CmpOp::Gt
            } else {
                return Ok(l);
            };
            let r = self.eval3(evaluate)?;
            let mut val = false;
            if evaluate {
                let ls = l.into_string_bytes();
                let rs = r.into_string_bytes();
                let ord = if looks_like_integer(&ls) && looks_like_integer(&rs) {
                    strintcmp(&ls, &rs)
                } else {
                    ls.cmp(&rs)
                };
                val = match op {
                    CmpOp::Lt => ord == Ordering::Less,
                    CmpOp::Le => ord != Ordering::Greater,
                    CmpOp::Eq => ord == Ordering::Equal,
                    CmpOp::Ne => ord != Ordering::Equal,
                    CmpOp::Ge => ord != Ordering::Less,
                    CmpOp::Gt => ord == Ordering::Greater,
                };
            }
            l = Value::Int(BigInt::from_u64(u64::from(val)));
        }
    }

    fn eval3(&mut self, evaluate: bool) -> Result<Value, i32> {
        let mut l = self.eval4(evaluate)?;
        loop {
            let plus = if self.nextarg(b"+") {
                true
            } else if self.nextarg(b"-") {
                false
            } else {
                return Ok(l);
            };
            let mut r = self.eval4(evaluate)?;
            if evaluate {
                if !l.to_arith() || !r.to_arith() {
                    return Err(syntax_err(self.program_name, b"non-integer argument", self.sys));
                }
                if let (Value::Int(li), Value::Int(ri)) = (&l, &r) {
                    l = Value::Int(if plus { li.add(ri) } else { li.sub(ri) });
                }
            }
        }
    }

    fn eval4(&mut self, evaluate: bool) -> Result<Value, i32> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum MulOp {
            Mul,
            Div,
            Mod,
        }
        let mut l = self.eval5(evaluate)?;
        loop {
            let op = if self.nextarg(b"*") {
                MulOp::Mul
            } else if self.nextarg(b"/") {
                MulOp::Div
            } else if self.nextarg(b"%") {
                MulOp::Mod
            } else {
                return Ok(l);
            };
            let mut r = self.eval5(evaluate)?;
            if evaluate {
                if !l.to_arith() || !r.to_arith() {
                    return Err(syntax_err(self.program_name, b"non-integer argument", self.sys));
                }
                if let (Value::Int(li), Value::Int(ri)) = (&l, &r) {
                    if op == MulOp::Mul {
                        l = Value::Int(li.mul(ri));
                    } else if let Some((q, rem)) = li.tdiv_qr(ri) {
                        l = Value::Int(if op == MulOp::Div { q } else { rem });
                    } else {
                        return Err(syntax_err(self.program_name, b"division by zero", self.sys));
                    }
                }
            }
        }
    }

    fn eval5(&mut self, evaluate: bool) -> Result<Value, i32> {
        let mut l = self.eval6(evaluate)?;
        while self.nextarg(b":") {
            let r = self.eval6(evaluate)?;
            if evaluate {
                l = self.docolon(l, r)?;
            }
        }
        Ok(l)
    }

    fn eval6(&mut self, evaluate: bool) -> Result<Value, i32> {
        if self.nextarg(b"+") {
            self.require_more_args()?;
            let s = self.args[self.idx].to_vec();
            self.idx += 1;
            Ok(Value::Str(s))
        } else if self.nextarg(b"length") {
            let r = self.eval6(evaluate)?;
            let rs = r.into_string_bytes();
            let n = logical_char_len(&rs, self.locale);
            Ok(Value::Int(BigInt::from_u64(n as u64)))
        } else if self.nextarg(b"match") {
            let l = self.eval6(evaluate)?;
            let r = self.eval6(evaluate)?;
            if evaluate {
                self.docolon(l, r)
            } else {
                Ok(l)
            }
        } else if self.nextarg(b"index") {
            let l = self.eval6(evaluate)?.into_string_bytes();
            let r = self.eval6(evaluate)?.into_string_bytes();
            let pos = logical_cspn(&l, &r, self.locale);
            Ok(Value::Int(BigInt::from_u64(pos as u64)))
        } else if self.nextarg(b"substr") {
            let l = self.eval6(evaluate)?.into_string_bytes();
            let mut i1 = self.eval6(evaluate)?;
            let mut i2 = self.eval6(evaluate)?;
            if !i1.to_arith() || !i2.to_arith() {
                return Ok(Value::Str(Vec::new()));
            }
            let pos = match &i1 {
                Value::Int(v) => v.to_expr_size(),
                _ => unreachable!(),
            };
            let len = match &i2 {
                Value::Int(v) => v.to_expr_size(),
                _ => unreachable!(),
            };
            Ok(Value::Str(logical_substr(&l, pos, len, self.locale)))
        } else {
            self.eval7(evaluate)
        }
    }

    fn eval7(&mut self, evaluate: bool) -> Result<Value, i32> {
        self.require_more_args()?;
        if self.nextarg(b"(") {
            let v = self.eval(evaluate)?;
            if self.nomoreargs() {
                let prev = self.args[self.idx - 1];
                let mut msg = Vec::from(&b"syntax error: expecting ')' after "[..]);
                msg.extend_from_slice(&quote_locale(prev, self.locale));
                return Err(syntax_err(self.program_name, &msg, self.sys));
            }
            if !self.nextarg(b")") {
                let cur = self.args[self.idx];
                let mut msg = Vec::from(&b"syntax error: expecting ')' instead of "[..]);
                msg.extend_from_slice(&quote_locale(cur, self.locale));
                return Err(syntax_err(self.program_name, &msg, self.sys));
            }
            return Ok(v);
        }
        if self.nextarg(b")") {
            return Err(syntax_err(
                self.program_name,
                b"syntax error: unexpected ')'",
                self.sys,
            ));
        }
        let s = self.args[self.idx].to_vec();
        self.idx += 1;
        Ok(Value::Str(s))
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    if args.len() == 1 {
        if args[0] == b"--help" {
            let text = help_text(program_name);
            return match write_stdout_checked(sys, program_name, &text, 3) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
        if args[0] == b"--version" {
            let text = format_version(
                "expr",
                &["Mike Parker", "James Youngman", "Paul Eggert"],
            );
            return match write_stdout_checked(sys, program_name, &text, 3) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
    }

    let expr_args = if !args.is_empty() && args[0] == b"--" {
        &args[1..]
    } else {
        args
    };

    if expr_args.is_empty() {
        let mut msg = format_error(program_name, None, b"missing operand");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return EXPR_INVALID;
    }

    let mut parser = Parser {
        program_name,
        args: expr_args,
        idx: 0,
        locale,
        sys,
    };

    let val = match parser.eval(true) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if !parser.nomoreargs() {
        let cur = expr_args[parser.idx];
        let mut msg = Vec::from(&b"syntax error: unexpected argument "[..]);
        msg.extend_from_slice(&quote_locale(cur, locale));
        return syntax_err(program_name, &msg, sys);
    }

    let is_null = val.is_null();
    let mut out = val.into_string_bytes();
    out.push(b'\n');
    if let Err(code) = write_stdout_checked(sys, program_name, &out, 3) {
        return code;
    }
    i32::from(is_null)
}
