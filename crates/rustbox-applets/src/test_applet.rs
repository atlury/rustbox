// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_error, format_version,
};
use rustbox_core::expr_eval::strintcmp;
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_locale;
use rustbox_sys::{FileKind, Sys};

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const TEST_FAILURE: i32 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TestMode {
    Test,
    Lbracket,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinOp {
    EqString,
    GtString,
    LtString,
    NeString,
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
    Ne,
    Ef,
    Nt,
    Ot,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        concat!(
            "Usage: test EXPRESSION\n",
            "  or:  test\n",
            "  or:  [ EXPRESSION ]\n",
            "  or:  [ ]\n",
            "  or:  [ OPTION\n",
            "Exit with the status determined by EXPRESSION.\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nAn omitted EXPRESSION defaults to false.  Otherwise,\n",
            "EXPRESSION is true or false and sets exit status.  It is one of:\n\n",
            "  ( EXPRESSION )               EXPRESSION is true\n",
            "  ! EXPRESSION                 EXPRESSION is false\n",
            "  EXPRESSION1 -a EXPRESSION2   both EXPRESSION1 and EXPRESSION2 are true\n",
            "  EXPRESSION1 -o EXPRESSION2   either EXPRESSION1 or EXPRESSION2 is true\n\n",
            "  -n STRING            the length of STRING is nonzero\n",
            "  STRING               equivalent to -n STRING\n",
            "  -z STRING            the length of STRING is zero\n",
            "  STRING1 = STRING2    the strings are equal\n",
            "  STRING1 != STRING2   the strings are not equal\n",
            "  STRING1 > STRING2    STRING1 is greater than STRING2 in the current locale\n",
            "  STRING1 < STRING2    STRING1 is less than STRING2 in the current locale\n\n",
            "  INTEGER1 -eq INTEGER2   INTEGER1 is equal to INTEGER2\n",
            "  INTEGER1 -ge INTEGER2   INTEGER1 is greater than or equal to INTEGER2\n",
            "  INTEGER1 -gt INTEGER2   INTEGER1 is greater than INTEGER2\n",
            "  INTEGER1 -le INTEGER2   INTEGER1 is less than or equal to INTEGER2\n",
            "  INTEGER1 -lt INTEGER2   INTEGER1 is less than INTEGER2\n",
            "  INTEGER1 -ne INTEGER2   INTEGER1 is not equal to INTEGER2\n\n",
            "  FILE1 -ef FILE2   FILE1 and FILE2 have the same device and inode numbers\n",
            "  FILE1 -nt FILE2   FILE1 is newer (modification date) than FILE2\n",
            "  FILE1 -ot FILE2   FILE1 is older than FILE2\n\n",
            "  -b FILE     FILE exists and is block special\n",
            "  -c FILE     FILE exists and is character special\n",
            "  -d FILE     FILE exists and is a directory\n",
            "  -e FILE     FILE exists\n",
            "  -f FILE     FILE exists and is a regular file\n",
            "  -g FILE     FILE exists and its set-group-ID bit is set\n",
            "  -G FILE     FILE exists and is owned by the effective group ID\n",
            "  -h FILE     FILE exists and is a symbolic link (same as -L)\n",
            "  -k FILE     FILE exists and has its sticky bit set\n",
            "  -L FILE     FILE exists and is a symbolic link (same as -h)\n",
            "  -N FILE     FILE exists and has been modified since it was last read\n",
            "  -O FILE     FILE exists and is owned by the effective user ID\n",
            "  -p FILE     FILE exists and is a named pipe\n",
            "  -r FILE     FILE exists and the user has read access\n",
            "  -s FILE     FILE exists and has a size greater than zero\n",
            "  -S FILE     FILE exists and is a socket\n",
            "  -t FD       file descriptor FD is opened on a terminal\n",
            "  -u FILE     FILE exists and its set-user-ID bit is set\n",
            "  -w FILE     FILE exists and the user has write access\n",
            "  -x FILE     FILE exists and the user has execute (or search) access\n\n",
            "Except for -h and -L, all FILE-related tests dereference symbolic links.\n",
            "Beware that parentheses need to be escaped (e.g., by backslashes) for shells.\n",
            "INTEGER may also be -l STRING, which evaluates to the length of STRING.\n\n",
            "Binary -a and -o are ambiguous.  Use 'test EXPR1 && test EXPR2'\n",
            "or 'test EXPR1 || test EXPR2' instead.\n\n",
            "'[' honors --help and --version, but 'test' treats them as STRINGs.\n",
        )
        .as_bytes(),
    );
    append_usage_builtin_warning(&mut out, "test and/or [");
    append_ancillary_info(&mut out, "test");
    let _ = program_name;
    out
}

fn parse_binop(s: &[u8]) -> Option<BinOp> {
    match s {
        b"=" | b"==" => Some(BinOp::EqString),
        b"!=" => Some(BinOp::NeString),
        b">" => Some(BinOp::GtString),
        b"<" => Some(BinOp::LtString),
        b"-eq" => Some(BinOp::Eq),
        b"-ne" => Some(BinOp::Ne),
        b"-lt" => Some(BinOp::Lt),
        b"-le" => Some(BinOp::Le),
        b"-gt" => Some(BinOp::Gt),
        b"-ge" => Some(BinOp::Ge),
        b"-ot" => Some(BinOp::Ot),
        b"-nt" => Some(BinOp::Nt),
        b"-ef" => Some(BinOp::Ef),
        _ => None,
    }
}

struct TestEval<'a, 'b> {
    program_name: &'a [u8],
    args: &'a [&'a [u8]],
    pos: usize,
    locale: LocaleKind,
    sys: &'b mut dyn Sys,
}

impl<'a, 'b> TestEval<'a, 'b> {
    fn syntax_err(&mut self, msg: &[u8]) -> i32 {
        emit_stderr(self.sys, &format_error(self.program_name, None, msg));
        TEST_FAILURE
    }

    fn beyond(&mut self) -> i32 {
        let last = if self.args.is_empty() {
            self.program_name
        } else {
            self.args[self.args.len() - 1]
        };
        let mut msg = Vec::from(&b"missing argument after "[..]);
        msg.extend_from_slice(&quote_locale(last, self.locale));
        self.syntax_err(&msg)
    }

    fn advance(&mut self, check: bool) -> Result<(), i32> {
        self.pos += 1;
        if check && self.pos >= self.args.len() {
            return Err(self.beyond());
        }
        Ok(())
    }

    fn unary_advance(&mut self) -> Result<&'a [u8], i32> {
        self.advance(true)?;
        let arg = self.args[self.pos];
        self.pos += 1;
        Ok(arg)
    }

    fn find_int(&mut self, raw: &'a [u8]) -> Result<&'a [u8], i32> {
        let mut i = 0;
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        let start;
        if raw.get(i) == Some(&b'+') {
            i += 1;
            start = i;
        } else {
            start = i;
            if raw.get(i) == Some(&b'-') {
                i += 1;
            }
        }
        if i < raw.len() && raw[i].is_ascii_digit() {
            i += 1;
            while i < raw.len() && raw[i].is_ascii_digit() {
                i += 1;
            }
            while i < raw.len() && raw[i].is_ascii_whitespace() {
                i += 1;
            }
            if i == raw.len() {
                return Ok(&raw[start..]);
            }
        }
        let mut msg = Vec::from(&b"invalid integer "[..]);
        msg.extend_from_slice(&quote_locale(raw, self.locale));
        Err(self.syntax_err(&msg))
    }

    fn get_mtime(&self, path: &[u8]) -> (i64, i64) {
        match self.sys.stat(path, true) {
            Ok(st) => (st.mtime_sec, st.mtime_nsec),
            Err(_) => (i64::MIN, -1),
        }
    }

    fn unary_operator(&mut self) -> Result<bool, i32> {
        let op = self.args[self.pos];
        let kind = op[1];
        let arg = self.unary_advance()?;
        match kind {
            b'e' => Ok(self.sys.stat(arg, true).is_ok()),
            b'r' => Ok(self.sys.euidaccess(arg, 4).is_ok()),
            b'w' => Ok(self.sys.euidaccess(arg, 2).is_ok()),
            b'x' => Ok(self.sys.euidaccess(arg, 1).is_ok()),
            b'N' => Ok(match self.sys.stat(arg, true) {
                Ok(st) => (st.mtime_sec, st.mtime_nsec) > (st.atime_sec, st.atime_nsec),
                Err(_) => false,
            }),
            b'O' => Ok(match self.sys.stat(arg, true) {
                Ok(st) => self.sys.geteuid() == st.uid,
                Err(_) => false,
            }),
            b'G' => Ok(match self.sys.stat(arg, true) {
                Ok(st) => self.sys.getegid() == st.gid,
                Err(_) => false,
            }),
            b'f' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o170000) == 0o100000)),
            b'd' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o170000) == 0o040000)),
            b's' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if st.size > 0)),
            b'S' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o170000) == 0o140000)),
            b'c' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o170000) == 0o020000)),
            b'b' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o170000) == 0o060000)),
            b'p' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o170000) == 0o010000)),
            b'L' | b'h' => Ok(matches!(self.sys.lstat_kind(arg), Ok(FileKind::Symlink))),
            b'u' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o4000) != 0)),
            b'g' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o2000) != 0)),
            b'k' => Ok(matches!(self.sys.stat(arg, true), Ok(st) if (st.mode & 0o1000) != 0)),
            b't' => {
                let num_bytes = self.find_int(arg)?;
                let trimmed = {
                    let mut end = num_bytes.len();
                    while end > 0 && num_bytes[end - 1].is_ascii_whitespace() {
                        end -= 1;
                    }
                    &num_bytes[..end]
                };
                if let Ok(s) = core::str::from_utf8(trimmed) {
                    if let Ok(fd) = s.parse::<i32>() {
                        return Ok(fd >= 0 && self.sys.is_tty(fd));
                    }
                }
                Ok(false)
            }
            b'n' => Ok(!arg.is_empty()),
            b'z' => Ok(arg.is_empty()),
            _ => {
                let mut msg = quote_locale(op, self.locale);
                msg.extend_from_slice(b": unary operator expected");
                Err(self.syntax_err(&msg))
            }
        }
    }

    fn binary_operator(&mut self, l_is_l: bool, bop: BinOp) -> Result<bool, i32> {
        if l_is_l {
            self.advance(false)?;
        }
        let op = self.pos + 1;
        let r_is_l = op + 2 < self.args.len() && self.args[op + 1] == b"-l";
        if r_is_l {
            self.advance(false)?;
        }
        self.pos += 3;

        let lhs_raw = self.args[op - 1];
        let rhs_raw = if r_is_l { self.args[op + 2] } else { self.args[op + 1] };
        let op_tok = self.args[op];

        match bop {
            BinOp::Eq | BinOp::Ge | BinOp::Gt | BinOp::Le | BinOp::Lt | BinOp::Ne => {
                let l_buf;
                let l_bytes = if l_is_l {
                    l_buf = alloc::format!("{}", lhs_raw.len()).into_bytes();
                    &l_buf[..]
                } else {
                    self.find_int(lhs_raw)?
                };
                let r_buf;
                let r_bytes = if r_is_l {
                    r_buf = alloc::format!("{}", rhs_raw.len()).into_bytes();
                    &r_buf[..]
                } else {
                    self.find_int(rhs_raw)?
                };
                fn trim_ws(b: &[u8]) -> &[u8] {
                    let mut end = b.len();
                    while end > 0 && b[end - 1].is_ascii_whitespace() {
                        end -= 1;
                    }
                    &b[..end]
                }
                let ord = strintcmp(trim_ws(l_bytes), trim_ws(r_bytes));
                Ok(match bop {
                    BinOp::Eq => ord == Ordering::Equal,
                    BinOp::Ne => ord != Ordering::Equal,
                    BinOp::Lt => ord == Ordering::Less,
                    BinOp::Le => ord != Ordering::Greater,
                    BinOp::Gt => ord == Ordering::Greater,
                    BinOp::Ge => ord != Ordering::Less,
                    _ => unreachable!(),
                })
            }
            BinOp::Nt | BinOp::Ot => {
                if l_is_l || r_is_l {
                    let mut msg = op_tok.to_vec();
                    msg.extend_from_slice(b" does not accept -l");
                    return Err(self.syntax_err(&msg));
                }
                let t1 = self.get_mtime(lhs_raw);
                let t2 = self.get_mtime(rhs_raw);
                Ok(if bop == BinOp::Ot { t1 < t2 } else { t1 > t2 })
            }
            BinOp::Ef => {
                if l_is_l || r_is_l {
                    return Err(self.syntax_err(b"-ef does not accept -l"));
                }
                Ok(match (self.sys.stat(lhs_raw, true), self.sys.stat(rhs_raw, true)) {
                    (Ok(s1), Ok(s2)) => s1.dev == s2.dev && s1.ino == s2.ino,
                    _ => false,
                })
            }
            BinOp::EqString => Ok(lhs_raw == rhs_raw),
            BinOp::NeString => Ok(lhs_raw != rhs_raw),
            BinOp::LtString => Ok(lhs_raw < rhs_raw),
            BinOp::GtString => Ok(lhs_raw > rhs_raw),
        }
    }

    fn one_argument(&mut self) -> bool {
        let v = !self.args[self.pos].is_empty();
        self.pos += 1;
        v
    }

    fn two_arguments(&mut self) -> Result<bool, i32> {
        if self.args[self.pos] == b"!" {
            self.advance(false)?;
            Ok(!self.one_argument())
        } else if self.args[self.pos].len() == 2 && self.args[self.pos][0] == b'-' {
            self.unary_operator()
        } else {
            Err(self.beyond())
        }
    }

    fn three_arguments(&mut self) -> Result<bool, i32> {
        if let Some(bop) = parse_binop(self.args[self.pos + 1]) {
            self.binary_operator(false, bop)
        } else if self.args[self.pos] == b"!" {
            self.advance(true)?;
            Ok(!self.two_arguments()?)
        } else if self.args[self.pos] == b"(" && self.args[self.pos + 2] == b")" {
            self.advance(false)?;
            let v = self.one_argument();
            self.advance(false)?;
            Ok(v)
        } else if matches!(self.args[self.pos + 1], b"-a" | b"-o" | b">" | b"<") {
            self.eval_expr()
        } else {
            let mut msg = quote_locale(self.args[self.pos + 1], self.locale);
            msg.extend_from_slice(b": binary operator expected");
            Err(self.syntax_err(&msg))
        }
    }

    fn posixtest(&mut self, nargs: usize) -> Result<bool, i32> {
        match nargs {
            1 => Ok(self.one_argument()),
            2 => self.two_arguments(),
            3 => self.three_arguments(),
            4 => {
                if self.args[self.pos] == b"!" {
                    self.advance(true)?;
                    return Ok(!self.three_arguments()?);
                }
                if self.args[self.pos] == b"(" && self.args[self.pos + 3] == b")" {
                    self.advance(false)?;
                    let v = self.two_arguments()?;
                    self.advance(false)?;
                    return Ok(v);
                }
                self.eval_expr()
            }
            _ => self.eval_expr(),
        }
    }

    fn term(&mut self) -> Result<bool, i32> {
        let mut negated = false;
        while self.pos < self.args.len() && self.args[self.pos] == b"!" {
            self.advance(true)?;
            negated = !negated;
        }
        if self.pos >= self.args.len() {
            return Err(self.beyond());
        }
        let val = if self.args[self.pos] == b"(" {
            self.advance(true)?;
            let mut nargs = 1usize;
            while self.pos + nargs < self.args.len() && self.args[self.pos + nargs] != b")" {
                nargs += 1;
                if nargs == 4 {
                    nargs = self.args.len() - self.pos;
                    break;
                }
            }
            let v = self.posixtest(nargs)?;
            if self.pos >= self.args.len() {
                let mut msg = quote_locale(b")", self.locale);
                msg.extend_from_slice(b" expected");
                return Err(self.syntax_err(&msg));
            }
            if self.args[self.pos] != b")" {
                let mut msg = quote_locale(b")", self.locale);
                msg.extend_from_slice(b" expected, found ");
                msg.extend_from_slice(&quote_locale(self.args[self.pos], self.locale));
                return Err(self.syntax_err(&msg));
            }
            self.advance(false)?;
            v
        } else if self.args.len() - self.pos >= 4 && self.args[self.pos] == b"-l" {
            if let Some(bop) = parse_binop(self.args[self.pos + 2]) {
                self.binary_operator(true, bop)?
            } else {
                self.unary_operator()?
            }
        } else if self.args.len() - self.pos >= 3 && parse_binop(self.args[self.pos + 1]).is_some()
        {
            let bop = parse_binop(self.args[self.pos + 1]).unwrap();
            self.binary_operator(false, bop)?
        } else if self.args[self.pos].len() == 2
            && self.args[self.pos][0] == b'-'
            && self.args[self.pos][1] != b'a'
            && self.args[self.pos][1] != b'o'
        {
            self.unary_operator()?
        } else {
            let v = !self.args[self.pos].is_empty();
            self.advance(false)?;
            v
        };
        Ok(negated ^ val)
    }

    fn eval_and(&mut self) -> Result<bool, i32> {
        let mut val = true;
        loop {
            let t = self.term()?;
            val = t && val;
            if !(self.pos < self.args.len() && self.args[self.pos] == b"-a") {
                return Ok(val);
            }
            self.advance(false)?;
        }
    }

    fn eval_or(&mut self) -> Result<bool, i32> {
        let mut val = false;
        loop {
            let a = self.eval_and()?;
            val = a || val;
            if !(self.pos < self.args.len() && self.args[self.pos] == b"-o") {
                return Ok(val);
            }
            self.advance(false)?;
        }
    }

    fn eval_expr(&mut self) -> Result<bool, i32> {
        if self.pos >= self.args.len() {
            return Err(self.beyond());
        }
        self.eval_or()
    }
}

pub fn run_mode(program_name: &[u8], args: &[&[u8]], mode: TestMode, sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut end = args.len();

    if mode == TestMode::Lbracket {
        if args.len() == 1 {
            if args[0] == b"--help" {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, TEST_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            if args[0] == b"--version" {
                let text = format_version("[", &["Kevin Braunsdorf", "Matthew Bradburn"]);
                return match write_stdout_checked(sys, program_name, &text, TEST_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
        }
        if args.is_empty() || args[args.len() - 1] != b"]" {
            let mut msg = Vec::from(&b"missing "[..]);
            msg.extend_from_slice(&quote_locale(b"]", locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return TEST_FAILURE;
        }
        end -= 1;
    }

    let expr_args = &args[..end];
    if expr_args.is_empty() {
        return 1;
    }

    let mut eval = TestEval {
        program_name,
        args: expr_args,
        pos: 0,
        locale,
        sys,
    };

    let result = match eval.posixtest(expr_args.len()) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if eval.pos != expr_args.len() {
        let extra = expr_args[eval.pos];
        let mut msg = Vec::from(&b"extra argument "[..]);
        msg.extend_from_slice(&quote_locale(extra, locale));
        return eval.syntax_err(&msg);
    }
    i32::from(!result)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_mode(program_name, args, TestMode::Test, sys)
}

pub fn run_bracket(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_mode(program_name, args, TestMode::Lbracket, sys)
}
