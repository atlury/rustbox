// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::regex_bre::{RegexSyntax, compile_regex};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave27_catalog::{M4_HELP, M4_VERSION};

#[derive(Clone)]
enum MacroDef {
    Builtin(u8),
    User(Vec<u8>),
}

const B_DEFINE: u8 = 1;
const B_UNDEFINE: u8 = 2;
const B_DEFN: u8 = 3;
const B_PUSHDEF: u8 = 4;
const B_POPDEF: u8 = 5;
const B_IFDEF: u8 = 6;
const B_IFELSE: u8 = 7;
const B_DNL: u8 = 8;
const B_EVAL: u8 = 9;
const B_SUBSTR: u8 = 10;
const B_TRANSLIT: u8 = 11;
const B_REGEXP: u8 = 12;
const B_PATSUBST: u8 = 13;
const B_FORMAT: u8 = 14;
const B_INCLUDE: u8 = 15;
const B_SINCLUDE: u8 = 16;
const B_LEN: u8 = 17;
const B_INDEX: u8 = 18;
const B_INCR: u8 = 19;
const B_DECR: u8 = 20;
const B_SHIFT: u8 = 21;
const B_ERRPRINT: u8 = 22;
const B_DIVERT: u8 = 23;
const B_UNDIVERT: u8 = 24;
const B_DIVNUM: u8 = 25;
const B_CHANGEQUOTE: u8 = 26;
const B_CHANGECOM: u8 = 27;
const B_M4EXIT: u8 = 28;
const B_DUMPDEF: u8 = 29;

struct M4State {
    macros: BTreeMap<Vec<u8>, Vec<MacroDef>>,
    traced: BTreeMap<Vec<u8>, bool>,
    trace_all: bool,
    fatal_warnings: bool,
    synclines: bool,
    include_dirs: Vec<Vec<u8>>,
    lquote: Vec<u8>,
    rquote: Vec<u8>,
    bcom: Vec<u8>,
    ecom: Vec<u8>,
    diversions: BTreeMap<i32, Vec<u8>>,
    cur_div: i32,
    depth: usize,
    warning_exit: Option<i32>,
    exit_requested: Option<i32>,
    emitted_line1_sync: bool,
    cur_file: Vec<u8>,
    cur_line: usize,
}

impl M4State {
    fn new(prefix_builtins: bool) -> Self {
        let mut s = Self {
            macros: BTreeMap::new(),
            traced: BTreeMap::new(),
            trace_all: false,
            fatal_warnings: false,
            synclines: false,
            include_dirs: Vec::new(),
            lquote: b"`".to_vec(),
            rquote: b"'".to_vec(),
            bcom: b"#".to_vec(),
            ecom: b"\n".to_vec(),
            diversions: BTreeMap::new(),
            cur_div: 0,
            depth: 0,
            warning_exit: None,
            exit_requested: None,
            emitted_line1_sync: false,
            cur_file: b"stdin".to_vec(),
            cur_line: 1,
        };
        let builtins: &[(&[u8], u8)] = &[
            (b"define", B_DEFINE),
            (b"undefine", B_UNDEFINE),
            (b"defn", B_DEFN),
            (b"pushdef", B_PUSHDEF),
            (b"popdef", B_POPDEF),
            (b"ifdef", B_IFDEF),
            (b"ifelse", B_IFELSE),
            (b"dnl", B_DNL),
            (b"eval", B_EVAL),
            (b"substr", B_SUBSTR),
            (b"translit", B_TRANSLIT),
            (b"regexp", B_REGEXP),
            (b"patsubst", B_PATSUBST),
            (b"format", B_FORMAT),
            (b"include", B_INCLUDE),
            (b"sinclude", B_SINCLUDE),
            (b"len", B_LEN),
            (b"index", B_INDEX),
            (b"incr", B_INCR),
            (b"decr", B_DECR),
            (b"shift", B_SHIFT),
            (b"errprint", B_ERRPRINT),
            (b"divert", B_DIVERT),
            (b"undivert", B_UNDIVERT),
            (b"divnum", B_DIVNUM),
            (b"changequote", B_CHANGEQUOTE),
            (b"changecom", B_CHANGECOM),
            (b"m4exit", B_M4EXIT),
            (b"dumpdef", B_DUMPDEF),
        ];
        for &(name, id) in builtins {
            let mut key = Vec::new();
            if prefix_builtins {
                key.extend_from_slice(b"m4_");
            }
            key.extend_from_slice(name);
            s.macros.insert(key, vec![MacroDef::Builtin(id)]);
        }
        if prefix_builtins {
            s.macros
                .insert(b"m4exit".to_vec(), vec![MacroDef::Builtin(B_M4EXIT)]);
        }
        s
    }

    fn define(&mut self, name: Vec<u8>, def: MacroDef) {
        self.macros.insert(name, vec![def]);
    }

    fn pushdef(&mut self, name: Vec<u8>, def: MacroDef) {
        self.macros.entry(name).or_default().push(def);
    }

    fn popdef(&mut self, name: &[u8]) {
        if let Some(stack) = self.macros.get_mut(name) {
            stack.pop();
            if stack.is_empty() {
                self.macros.remove(name);
            }
        }
    }

    fn warn(&mut self, sys: &mut dyn Sys, msg: &[u8]) {
        let mut line = Vec::new();
        line.extend_from_slice(b"m4:");
        line.extend_from_slice(&self.cur_file);
        line.extend_from_slice(format!(":{}: ", self.cur_line).as_bytes());
        line.extend_from_slice(msg);
        line.push(b'\n');
        emit_stderr(sys, &line);
        if self.fatal_warnings && self.warning_exit.is_none() {
            self.warning_exit = Some(1);
        }
    }

    fn emit_byte_or_slice(&mut self, out: &mut Vec<u8>, bytes: &[u8]) {
        if self.cur_div < 0 || bytes.is_empty() {
            return;
        }
        if self.cur_div == 0 {
            if self.synclines && !self.emitted_line1_sync {
                out.extend_from_slice(b"#line 1 \"");
                out.extend_from_slice(&self.cur_file);
                out.extend_from_slice(b"\"\n");
                self.emitted_line1_sync = true;
            }
            out.extend_from_slice(bytes);
        } else {
            self.diversions
                .entry(self.cur_div)
                .or_default()
                .extend_from_slice(bytes);
        }
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn starts_at(input: &[u8], pos: usize, tok: &[u8]) -> bool {
    !tok.is_empty() && pos + tok.len() <= input.len() && &input[pos..pos + tok.len()] == tok
}

fn scan_quoted(input: &[u8], pos: &mut usize, lq: &[u8], rq: &[u8], line: &mut usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut nest = 1usize;
    *pos += lq.len();
    while *pos < input.len() {
        if starts_at(input, *pos, rq) {
            nest -= 1;
            if nest == 0 {
                *pos += rq.len();
                return out;
            }
            out.extend_from_slice(rq);
            for &b in rq {
                if b == b'\n' {
                    *line += 1;
                }
            }
            *pos += rq.len();
        } else if starts_at(input, *pos, lq) {
            nest += 1;
            out.extend_from_slice(lq);
            for &b in lq {
                if b == b'\n' {
                    *line += 1;
                }
            }
            *pos += lq.len();
        } else {
            let b = input[*pos];
            if b == b'\n' {
                *line += 1;
            }
            out.push(b);
            *pos += 1;
        }
    }
    out
}

fn collect_args(
    state: &mut M4State,
    sys: &mut dyn Sys,
    input: &[u8],
    pos: &mut usize,
) -> Option<Vec<Vec<u8>>> {
    if *pos >= input.len() || input[*pos] != b'(' {
        return None;
    }
    *pos += 1;
    let mut args = Vec::new();
    let mut cur = Vec::new();
    let mut paren_depth = 0usize;
    let mut leading_ws = true;
    while *pos < input.len() {
        if !state.lquote.is_empty() && starts_at(input, *pos, &state.lquote) {
            let mut l = state.cur_line;
            let q = scan_quoted(input, pos, &state.lquote, &state.rquote, &mut l);
            state.cur_line = l;
            if paren_depth > 0 {
                cur.extend_from_slice(&state.lquote);
                cur.extend_from_slice(&q);
                cur.extend_from_slice(&state.rquote);
            } else {
                cur.extend_from_slice(&q);
            }
            leading_ws = false;
            continue;
        }
        let b = input[*pos];
        if leading_ws && (b == b' ' || b == b'\t' || b == b'\n' || b == b'\r') {
            if b == b'\n' {
                state.cur_line += 1;
            }
            *pos += 1;
            continue;
        }
        leading_ws = false;
        if paren_depth == 0 && b == b',' {
            args.push(cur);
            cur = Vec::new();
            leading_ws = true;
            *pos += 1;
            continue;
        }
        if paren_depth == 0 && b == b')' {
            args.push(cur);
            *pos += 1;
            return Some(args);
        }
        if b == b'(' {
            paren_depth += 1;
            cur.push(b);
            *pos += 1;
            continue;
        }
        if b == b')' {
            paren_depth -= 1;
            cur.push(b);
            *pos += 1;
            continue;
        }
        if is_ident_start(b) {
            let start = *pos;
            *pos += 1;
            while *pos < input.len() && is_ident_cont(input[*pos]) {
                *pos += 1;
            }
            let ident = input[start..*pos].to_vec();
            if state.macros.contains_key(&ident) {
                let mut sub = Vec::new();
                expand_macro_invocation(state, sys, &ident, input, pos, &mut sub);
                cur.extend_from_slice(&sub);
                if state.exit_requested.is_some() {
                    return Some(args);
                }
            } else {
                cur.extend_from_slice(&ident);
            }
            continue;
        }
        if b == b'\n' {
            state.cur_line += 1;
        }
        cur.push(b);
        *pos += 1;
    }
    args.push(cur);
    Some(args)
}

fn subst_user_macro(template: &[u8], name: &[u8], args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < template.len() {
        if template[i] == b'$' && i + 1 < template.len() {
            let nxt = template[i + 1];
            if nxt.is_ascii_digit() {
                let mut j = i + 1;
                let mut idx = 0usize;
                while j < template.len() && template[j].is_ascii_digit() {
                    idx = idx.saturating_mul(10).saturating_add((template[j] - b'0') as usize);
                    j += 1;
                }
                if idx == 0 {
                    out.extend_from_slice(name);
                } else if let Some(a) = args.get(idx - 1) {
                    out.extend_from_slice(a);
                }
                i = j;
                continue;
            }
            match nxt {
                b'#' => {
                    out.extend_from_slice(format!("{}", args.len()).as_bytes());
                    i += 2;
                    continue;
                }
                b'*' => {
                    for (k, a) in args.iter().enumerate() {
                        if k > 0 {
                            out.push(b',');
                        }
                        out.extend_from_slice(a);
                    }
                    i += 2;
                    continue;
                }
                b'@' => {
                    for (k, a) in args.iter().enumerate() {
                        if k > 0 {
                            out.push(b',');
                        }
                        out.push(b'`');
                        out.extend_from_slice(a);
                        out.push(b'\'');
                    }
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(template[i]);
        i += 1;
    }
    out
}

fn parse_m4_i32(s: &[u8]) -> Option<i32> {
    let t = core::str::from_utf8(s).ok()?.trim();
    if t.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let val: u32 = if let Some(h) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()?
    } else if let Some(b) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
        u32::from_str_radix(b, 2).ok()?
    } else if rest.starts_with('0') && rest.len() > 1 {
        u32::from_str_radix(&rest[1..], 8).ok()?
    } else {
        rest.parse::<u32>().ok()?
    };
    let v = val as i32;
    Some(if neg { v.wrapping_neg() } else { v })
}

struct EvalParser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> EvalParser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn parse(&mut self) -> Option<i32> {
        let v = self.lor()?;
        self.skip_ws();
        if self.i == self.s.len() {
            Some(v)
        } else {
            None
        }
    }
    fn lor(&mut self) -> Option<i32> {
        let mut v = self.land()?;
        loop {
            self.skip_ws();
            if self.s[self.i..].starts_with(b"||") {
                self.i += 2;
                let r = self.land()?;
                v = i32::from(v != 0 || r != 0);
            } else {
                return Some(v);
            }
        }
    }
    fn land(&mut self) -> Option<i32> {
        let mut v = self.bor()?;
        loop {
            self.skip_ws();
            if self.s[self.i..].starts_with(b"&&") {
                self.i += 2;
                let r = self.bor()?;
                v = i32::from(v != 0 && r != 0);
            } else {
                return Some(v);
            }
        }
    }
    fn bor(&mut self) -> Option<i32> {
        let mut v = self.bxor()?;
        loop {
            self.skip_ws();
            if self.i < self.s.len() && self.s[self.i] == b'|' && !self.s[self.i..].starts_with(b"||") {
                self.i += 1;
                v |= self.bxor()?;
            } else {
                return Some(v);
            }
        }
    }
    fn bxor(&mut self) -> Option<i32> {
        let mut v = self.band()?;
        loop {
            self.skip_ws();
            if self.i < self.s.len() && self.s[self.i] == b'^' {
                self.i += 1;
                v ^= self.band()?;
            } else {
                return Some(v);
            }
        }
    }
    fn band(&mut self) -> Option<i32> {
        let mut v = self.eq()?;
        loop {
            self.skip_ws();
            if self.i < self.s.len() && self.s[self.i] == b'&' && !self.s[self.i..].starts_with(b"&&") {
                self.i += 1;
                v &= self.eq()?;
            } else {
                return Some(v);
            }
        }
    }
    fn eq(&mut self) -> Option<i32> {
        let mut v = self.rel()?;
        loop {
            self.skip_ws();
            if self.s[self.i..].starts_with(b"==") {
                self.i += 2;
                v = i32::from(v == self.rel()?);
            } else if self.s[self.i..].starts_with(b"!=") {
                self.i += 2;
                v = i32::from(v != self.rel()?);
            } else {
                return Some(v);
            }
        }
    }
    fn rel(&mut self) -> Option<i32> {
        let mut v = self.shift()?;
        loop {
            self.skip_ws();
            if self.s[self.i..].starts_with(b"<=") {
                self.i += 2;
                v = i32::from(v <= self.shift()?);
            } else if self.s[self.i..].starts_with(b">=") {
                self.i += 2;
                v = i32::from(v >= self.shift()?);
            } else if self.i < self.s.len() && self.s[self.i] == b'<' && !self.s[self.i..].starts_with(b"<<") {
                self.i += 1;
                v = i32::from(v < self.shift()?);
            } else if self.i < self.s.len() && self.s[self.i] == b'>' && !self.s[self.i..].starts_with(b">>") {
                self.i += 1;
                v = i32::from(v > self.shift()?);
            } else {
                return Some(v);
            }
        }
    }
    fn shift(&mut self) -> Option<i32> {
        let mut v = self.add()?;
        loop {
            self.skip_ws();
            if self.s[self.i..].starts_with(b"<<") {
                self.i += 2;
                let sh = self.add()?;
                v = v.wrapping_shl(sh as u32);
            } else if self.s[self.i..].starts_with(b">>") {
                self.i += 2;
                let sh = self.add()?;
                v = v.wrapping_shr(sh as u32);
            } else {
                return Some(v);
            }
        }
    }
    fn add(&mut self) -> Option<i32> {
        let mut v = self.mul()?;
        loop {
            self.skip_ws();
            if self.i < self.s.len() && self.s[self.i] == b'+' {
                self.i += 1;
                v = v.wrapping_add(self.mul()?);
            } else if self.i < self.s.len() && self.s[self.i] == b'-' {
                self.i += 1;
                v = v.wrapping_sub(self.mul()?);
            } else {
                return Some(v);
            }
        }
    }
    fn mul(&mut self) -> Option<i32> {
        let mut v = self.pow()?;
        loop {
            self.skip_ws();
            if self.i < self.s.len() && self.s[self.i] == b'*' && !self.s[self.i..].starts_with(b"**") {
                self.i += 1;
                v = v.wrapping_mul(self.pow()?);
            } else if self.i < self.s.len() && self.s[self.i] == b'/' {
                self.i += 1;
                let d = self.pow()?;
                if d == 0 {
                    return None;
                }
                v = v.wrapping_div(d);
            } else if self.i < self.s.len() && self.s[self.i] == b'%' {
                self.i += 1;
                let d = self.pow()?;
                if d == 0 {
                    return None;
                }
                v = v.wrapping_rem(d);
            } else {
                return Some(v);
            }
        }
    }
    fn pow(&mut self) -> Option<i32> {
        let base = self.unary()?;
        self.skip_ws();
        if self.s[self.i..].starts_with(b"**") {
            self.i += 2;
            let exp = self.pow()?;
            if exp < 0 {
                return Some(0);
            }
            Some(base.wrapping_pow(exp as u32))
        } else {
            Some(base)
        }
    }
    fn unary(&mut self) -> Option<i32> {
        self.skip_ws();
        if self.i < self.s.len() {
            match self.s[self.i] {
                b'+' => {
                    self.i += 1;
                    return self.unary();
                }
                b'-' => {
                    self.i += 1;
                    return Some(self.unary()?.wrapping_neg());
                }
                b'~' => {
                    self.i += 1;
                    return Some(!self.unary()?);
                }
                b'!' => {
                    self.i += 1;
                    return Some(i32::from(self.unary()? == 0));
                }
                b'(' => {
                    self.i += 1;
                    let v = self.lor()?;
                    self.skip_ws();
                    if self.i < self.s.len() && self.s[self.i] == b')' {
                        self.i += 1;
                        return Some(v);
                    }
                    return None;
                }
                _ => {}
            }
        }
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_alphanumeric() {
            self.i += 1;
        }
        if self.i == start {
            return None;
        }
        parse_m4_i32(&self.s[start..self.i])
    }
}

fn expand_translit_set(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        if i + 2 < s.len() && s[i + 1] == b'-' {
            let a = s[i];
            let b = s[i + 2];
            if a <= b {
                for ch in a..=b {
                    out.push(ch);
                }
            } else {
                let mut ch = a;
                loop {
                    out.push(ch);
                    if ch == b {
                        break;
                    }
                    ch -= 1;
                }
            }
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn expand_replacement(repl: &[u8], hay: &[u8], groups: &[Option<(usize, usize)>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < repl.len() {
        if repl[i] == b'\\' && i + 1 < repl.len() {
            let nxt = repl[i + 1];
            if nxt.is_ascii_digit() {
                let g = (nxt - b'0') as usize;
                if let Some(Some((a, b))) = groups.get(g) {
                    out.extend_from_slice(&hay[*a..*b]);
                }
                i += 2;
                continue;
            } else if nxt == b'&' || nxt == b'\\' {
                out.push(nxt);
                i += 2;
                continue;
            }
        } else if repl[i] == b'&' {
            if let Some(Some((a, b))) = groups.first() {
                out.extend_from_slice(&hay[*a..*b]);
            }
            i += 1;
            continue;
        }
        out.push(repl[i]);
        i += 1;
    }
    out
}

fn format_m4(fmt: &[u8], args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        if i + 1 < fmt.len() && fmt[i + 1] == b'%' {
            out.push(b'%');
            i += 2;
            continue;
        }
        let mut j = i + 1;
        let mut zero_pad = false;
        let mut left_align = false;
        while j < fmt.len() && matches!(fmt[j], b'-' | b'+' | b' ' | b'#' | b'0') {
            if fmt[j] == b'0' {
                zero_pad = true;
            }
            if fmt[j] == b'-' {
                left_align = true;
            }
            j += 1;
        }
        let mut width: usize = 0;
        while j < fmt.len() && fmt[j].is_ascii_digit() {
            width = width.saturating_mul(10).saturating_add((fmt[j] - b'0') as usize);
            j += 1;
        }
        if j < fmt.len() && fmt[j] == b'.' {
            j += 1;
            while j < fmt.len() && fmt[j].is_ascii_digit() {
                j += 1;
            }
        }
        if j >= fmt.len() {
            out.extend_from_slice(&fmt[i..]);
            break;
        }
        let spec = fmt[j];
        let val = args.get(arg_idx).map(|v| v.as_slice()).unwrap_or(b"");
        arg_idx += 1;
        let rendered: Vec<u8> = match spec {
            b's' => val.to_vec(),
            b'c' => vec![parse_m4_i32(val).unwrap_or(0) as u8],
            b'd' | b'i' => format!("{}", parse_m4_i32(val).unwrap_or(0)).into_bytes(),
            b'u' => format!("{}", parse_m4_i32(val).unwrap_or(0) as u32).into_bytes(),
            b'x' => format!("{:x}", parse_m4_i32(val).unwrap_or(0) as u32).into_bytes(),
            b'X' => format!("{:X}", parse_m4_i32(val).unwrap_or(0) as u32).into_bytes(),
            b'o' => format!("{:o}", parse_m4_i32(val).unwrap_or(0) as u32).into_bytes(),
            _ => vec![b'%', spec],
        };
        if rendered.len() < width {
            let pad = width - rendered.len();
            let pad_ch = if zero_pad && !left_align { b'0' } else { b' ' };
            if left_align {
                out.extend_from_slice(&rendered);
                out.resize(out.len() + pad, b' ');
            } else {
                out.resize(out.len() + pad, pad_ch);
                out.extend_from_slice(&rendered);
            }
        } else {
            out.extend_from_slice(&rendered);
        }
        i = j + 1;
    }
    out
}

fn eval_builtin(
    state: &mut M4State,
    sys: &mut dyn Sys,
    id: u8,
    args: &[Vec<u8>],
) -> (Vec<u8>, Vec<u8>) {
    let a0 = args.first().map(|v| v.as_slice()).unwrap_or(b"");
    let a1 = args.get(1).map(|v| v.as_slice()).unwrap_or(b"");
    let a2 = args.get(2).map(|v| v.as_slice()).unwrap_or(b"");
    match id {
        B_DEFINE => {
            if !a0.is_empty() {
                state.define(a0.to_vec(), MacroDef::User(a1.to_vec()));
            }
            (Vec::new(), Vec::new())
        }
        B_PUSHDEF => {
            if !a0.is_empty() {
                state.pushdef(a0.to_vec(), MacroDef::User(a1.to_vec()));
            }
            (Vec::new(), Vec::new())
        }
        B_POPDEF => {
            for a in args {
                state.popdef(a);
            }
            (Vec::new(), Vec::new())
        }
        B_UNDEFINE => {
            for a in args {
                state.macros.remove(a);
            }
            (Vec::new(), Vec::new())
        }
        B_DEFN => {
            let mut out = Vec::new();
            for a in args {
                if let Some(Some(MacroDef::User(u))) = state.macros.get(a).map(|v| v.last()) {
                    out.extend_from_slice(&state.lquote);
                    out.extend_from_slice(u);
                    out.extend_from_slice(&state.rquote);
                }
            }
            (out, Vec::new())
        }
        B_IFDEF => {
            if state.macros.contains_key(a0) {
                (a1.to_vec(), Vec::new())
            } else {
                (a2.to_vec(), Vec::new())
            }
        }
        B_IFELSE => {
            if args.len() <= 1 {
                return (Vec::new(), Vec::new());
            }
            let mut idx = 0usize;
            while idx + 2 < args.len() {
                if args[idx] == args[idx + 1] {
                    return (args[idx + 2].clone(), Vec::new());
                }
                idx += 3;
            }
            if idx < args.len() {
                (args[idx].clone(), Vec::new())
            } else {
                (Vec::new(), Vec::new())
            }
        }
        B_DNL => (Vec::new(), Vec::new()),
        B_EVAL => {
            let mut p = EvalParser { s: a0, i: 0 };
            match p.parse() {
                Some(v) => (format!("{v}").into_bytes(), Vec::new()),
                None => {
                    state.warn(sys, b"bad expression in eval");
                    (Vec::new(), Vec::new())
                }
            }
        }
        B_SUBSTR => {
            let start_i = parse_m4_i32(a1).unwrap_or(0);
            if start_i < 0 || (start_i as usize) >= a0.len() {
                return (Vec::new(), Vec::new());
            }
            let start = start_i as usize;
            let len = if args.len() >= 3 {
                let l = parse_m4_i32(a2).unwrap_or(0);
                if l <= 0 {
                    return (Vec::new(), Vec::new());
                }
                (l as usize).min(a0.len() - start)
            } else {
                a0.len() - start
            };
            (a0[start..start + len].to_vec(), Vec::new())
        }
        B_TRANSLIT => {
            let from = expand_translit_set(a1);
            let to = expand_translit_set(a2);
            let mut out = Vec::with_capacity(a0.len());
            for &b in a0 {
                if let Some(pos) = from.iter().position(|&c| c == b) {
                    if let Some(&rep) = to.get(pos) {
                        out.push(rep);
                    }
                } else {
                    out.push(b);
                }
            }
            (out, Vec::new())
        }
        B_REGEXP => {
            let Ok(re) = compile_regex(a1, RegexSyntax::GnuDefault) else {
                return (Vec::new(), Vec::new());
            };
            if let Some((start, end, caps)) = re.find_next_captures(a0, 0, true) {
                if args.len() >= 3 && !a2.is_empty() {
                    let mut groups = Vec::with_capacity(caps.len() + 1);
                    groups.push(Some((start, end)));
                    groups.extend(caps);
                    (expand_replacement(a2, a0, &groups), Vec::new())
                } else {
                    (format!("{start}").into_bytes(), Vec::new())
                }
            } else if args.len() >= 3 {
                (Vec::new(), Vec::new())
            } else {
                (b"-1".to_vec(), Vec::new())
            }
        }
        B_PATSUBST => {
            let Ok(re) = compile_regex(a1, RegexSyntax::GnuDefault) else {
                return (a0.to_vec(), Vec::new());
            };
            let mut out = Vec::new();
            let mut idx = 0usize;
            while idx <= a0.len() {
                if let Some((abs_s, abs_e, caps)) = re.find_next_captures(a0, idx, true) {
                    out.extend_from_slice(&a0[idx..abs_s]);
                    let mut groups = Vec::with_capacity(caps.len() + 1);
                    groups.push(Some((abs_s, abs_e)));
                    groups.extend(caps);
                    out.extend_from_slice(&expand_replacement(a2, a0, &groups));
                    if abs_e == abs_s {
                        if abs_e < a0.len() {
                            out.push(a0[abs_e]);
                        }
                        idx = abs_e + 1;
                    } else {
                        idx = abs_e;
                    }
                } else {
                    out.extend_from_slice(&a0[idx..]);
                    break;
                }
            }
            (out, Vec::new())
        }
        B_FORMAT => (format_m4(a0, if args.len() > 1 { &args[1..] } else { &[] }), Vec::new()),
        B_INCLUDE | B_SINCLUDE => {
            let mut data = sys.read_file(a0);
            if data.is_err() && !a0.starts_with(b"/") {
                for dir in &state.include_dirs {
                    let mut p = dir.clone();
                    if !p.ends_with(b"/") {
                        p.push(b'/');
                    }
                    p.extend_from_slice(a0);
                    if let Ok(d) = sys.read_file(&p) {
                        data = Ok(d);
                        break;
                    }
                }
            }
            match data {
                Ok(d) => (Vec::new(), d),
                Err(_) => {
                    if id == B_INCLUDE {
                        state.warn(sys, b"cannot open file");
                    }
                    (Vec::new(), Vec::new())
                }
            }
        }
        B_LEN => (format!("{}", a0.len()).into_bytes(), Vec::new()),
        B_INDEX => {
            let res = if a1.is_empty() {
                0isize
            } else {
                a0.windows(a1.len())
                    .position(|w| w == a1)
                    .map(|p| p as isize)
                    .unwrap_or(-1)
            };
            (format!("{res}").into_bytes(), Vec::new())
        }
        B_INCR => {
            let v = parse_m4_i32(a0).unwrap_or(0).wrapping_add(1);
            (format!("{v}").into_bytes(), Vec::new())
        }
        B_DECR => {
            let v = parse_m4_i32(a0).unwrap_or(0).wrapping_sub(1);
            (format!("{v}").into_bytes(), Vec::new())
        }
        B_SHIFT => {
            let mut out = Vec::new();
            for (k, a) in args.iter().skip(1).enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(a);
            }
            (out, Vec::new())
        }
        B_ERRPRINT => {
            let mut msg = Vec::new();
            for (k, a) in args.iter().enumerate() {
                if k > 0 {
                    msg.push(b' ');
                }
                msg.extend_from_slice(a);
            }
            emit_stderr(sys, &msg);
            (Vec::new(), Vec::new())
        }
        B_DIVERT => {
            state.cur_div = parse_m4_i32(a0).unwrap_or(0);
            (Vec::new(), Vec::new())
        }
        B_UNDIVERT => {
            let mut out = Vec::new();
            if args.is_empty() || a0.is_empty() {
                let keys: Vec<i32> = state.diversions.keys().copied().filter(|&k| k > 0 && k != state.cur_div).collect();
                for k in keys {
                    if let Some(d) = state.diversions.remove(&k) {
                        out.extend_from_slice(&d);
                    }
                }
            } else {
                for a in args {
                    if let Some(k) = parse_m4_i32(a) {
                        if k > 0 && k != state.cur_div {
                            if let Some(d) = state.diversions.remove(&k) {
                                out.extend_from_slice(&d);
                            }
                        }
                    }
                }
            }
            (out, Vec::new())
        }
        B_DIVNUM => (format!("{}", state.cur_div).into_bytes(), Vec::new()),
        B_CHANGEQUOTE => {
            if args.is_empty() {
                state.lquote = b"`".to_vec();
                state.rquote = b"'".to_vec();
            } else {
                state.lquote = a0.to_vec();
                state.rquote = if args.len() >= 2 { a1.to_vec() } else { b"'".to_vec() };
            }
            (Vec::new(), Vec::new())
        }
        B_CHANGECOM => {
            if args.is_empty() {
                state.bcom.clear();
                state.ecom.clear();
            } else {
                state.bcom = a0.to_vec();
                state.ecom = if args.len() >= 2 { a1.to_vec() } else { b"\n".to_vec() };
            }
            (Vec::new(), Vec::new())
        }
        B_M4EXIT => {
            if args.is_empty() || a0.is_empty() {
                state.exit_requested = Some(0);
            } else if let Some(code) = parse_m4_i32(a0) {
                state.exit_requested = Some(code);
            } else {
                state.warn(sys, b"non-numeric argument to builtin `m4exit'");
                state.exit_requested = Some(state.warning_exit.unwrap_or(0));
            }
            (Vec::new(), Vec::new())
        }
        B_DUMPDEF => (Vec::new(), Vec::new()),
        _ => (Vec::new(), Vec::new()),
    }
}

fn expand_macro_invocation(
    state: &mut M4State,
    sys: &mut dyn Sys,
    ident: &[u8],
    input: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
) {
    let Some(def) = state.macros.get(ident).and_then(|s| s.last()).cloned() else {
        out.extend_from_slice(ident);
        return;
    };
    if matches!(def, MacroDef::Builtin(B_DNL)) && (*pos >= input.len() || input[*pos] != b'(') {
        if state.trace_all || state.traced.contains_key(ident) {
            let mut tr = format!("m4trace: -{}- ", state.depth + 1).into_bytes();
            tr.extend_from_slice(ident);
            tr.push(b'\n');
            emit_stderr(sys, &tr);
        }
        while *pos < input.len() {
            let b = input[*pos];
            *pos += 1;
            if b == b'\n' {
                state.cur_line += 1;
                break;
            }
        }
        return;
    }
    let has_paren = *pos < input.len() && input[*pos] == b'(';
    if matches!(def, MacroDef::Builtin(_)) && !has_paren {
        // GNU m4 builtins that require arguments expand literally when called without '('
        let needs_args = !matches!(
            def,
            MacroDef::Builtin(B_DIVNUM)
                | MacroDef::Builtin(B_DIVERT)
                | MacroDef::Builtin(B_UNDIVERT)
                | MacroDef::Builtin(B_M4EXIT)
                | MacroDef::Builtin(B_CHANGEQUOTE)
                | MacroDef::Builtin(B_CHANGECOM)
                | MacroDef::Builtin(B_DUMPDEF)
        );
        if needs_args {
            out.extend_from_slice(ident);
            return;
        }
    }
    let args = if has_paren {
        collect_args(state, sys, input, pos).unwrap_or_default()
    } else {
        Vec::new()
    };
    state.depth += 1;
    if state.trace_all || state.traced.contains_key(ident) {
        let mut tr = format!("m4trace: -{}- ", state.depth).into_bytes();
        tr.extend_from_slice(ident);
        tr.push(b'\n');
        emit_stderr(sys, &tr);
    }
    match def {
        MacroDef::Builtin(id) => {
            if id == B_DNL {
                while *pos < input.len() {
                    let b = input[*pos];
                    *pos += 1;
                    if b == b'\n' {
                        state.cur_line += 1;
                        break;
                    }
                }
            } else {
                let (rescan, file_inc) = eval_builtin(state, sys, id, &args);
                if !rescan.is_empty() && state.exit_requested.is_none() {
                    process_bytes(state, sys, &rescan, out);
                }
                if !file_inc.is_empty() && state.exit_requested.is_none() {
                    process_bytes(state, sys, &file_inc, out);
                }
            }
        }
        MacroDef::User(tmpl) => {
            let expanded = subst_user_macro(&tmpl, ident, &args);
            if !expanded.is_empty() {
                process_bytes(state, sys, &expanded, out);
            }
        }
    }
    state.depth -= 1;
}

fn process_bytes(state: &mut M4State, sys: &mut dyn Sys, input: &[u8], out: &mut Vec<u8>) {
    let mut pos = 0usize;
    while pos < input.len() {
        if state.exit_requested.is_some() {
            break;
        }
        if !state.lquote.is_empty() && starts_at(input, pos, &state.lquote) {
            let mut l = state.cur_line;
            let q = scan_quoted(input, &mut pos, &state.lquote, &state.rquote, &mut l);
            state.cur_line = l;
            state.emit_byte_or_slice(out, &q);
            continue;
        }
        if !state.bcom.is_empty() && starts_at(input, pos, &state.bcom) {
            let start = pos;
            pos += state.bcom.len();
            let mut closed = false;
            while pos < input.len() {
                if starts_at(input, pos, &state.ecom) {
                    for &b in &state.ecom {
                        if b == b'\n' {
                            state.cur_line += 1;
                        }
                    }
                    pos += state.ecom.len();
                    closed = true;
                    break;
                }
                if input[pos] == b'\n' {
                    state.cur_line += 1;
                }
                pos += 1;
            }
            if closed {
                state.emit_byte_or_slice(out, &input[start..pos]);
            } else {
                let mut msg = b"m4:".to_vec();
                msg.extend_from_slice(&state.cur_file);
                msg.extend_from_slice(format!(":{}: ERROR: end of file in comment\n", state.cur_line).as_bytes());
                emit_stderr(sys, &msg);
                state.exit_requested = Some(1);
            }
            continue;
        }
        let b = input[pos];
        if b == 0 {
            pos += 1;
            continue;
        }
        if is_ident_start(b) {
            let start = pos;
            pos += 1;
            while pos < input.len() && is_ident_cont(input[pos]) {
                pos += 1;
            }
            let ident = input[start..pos].to_vec();
            if state.macros.contains_key(&ident) {
                let mut sub = Vec::new();
                expand_macro_invocation(state, sys, &ident, input, &mut pos, &mut sub);
                state.emit_byte_or_slice(out, &sub);
            } else {
                state.emit_byte_or_slice(out, &ident);
            }
            continue;
        }
        if b == b'\n' {
            state.cur_line += 1;
        }
        let one = [b];
        state.emit_byte_or_slice(out, &one);
        pos += 1;
    }
}

pub fn run_m4(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"m4");
    let mut prefix_builtins = false;
    let mut fatal_warnings = false;
    let mut synclines = false;
    let mut defines: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut undefines: Vec<Vec<u8>> = Vec::new();
    let mut traces: Vec<Vec<u8>> = Vec::new();
    let mut includes: Vec<Vec<u8>> = Vec::new();
    let mut files: Vec<Vec<u8>> = Vec::new();
    let mut i = 1usize;
    let mut end_opts = false;

    while i < args.len() {
        let a = args[i];
        if !end_opts && a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a == b"--help" {
            let text = String::from_utf8_lossy(M4_HELP).replacen(
                "Usage: m4 ",
                &format!("Usage: {} ", String::from_utf8_lossy(prog)),
                1,
            );
            if let Err(c) = write_stdout_checked(sys, prog, text.as_bytes(), 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if !end_opts && a == b"--version" {
            let eff_locale = sys
                .env_var(b"LC_ALL")
                .filter(|v| !v.is_empty())
                .or_else(|| sys.env_var(b"LC_CTYPE").filter(|v| !v.is_empty()))
                .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))
                .unwrap_or_default();
            let eff_s = String::from_utf8_lossy(&eff_locale).to_ascii_lowercase();
            let ver_owned = if eff_s.contains("utf-8") || eff_s.contains("utf8") {
                String::from_utf8_lossy(M4_VERSION).replacen(
                    "Rene' Seindal",
                    "Ren\u{00e9} Seindal",
                    1,
                )
            } else {
                String::from_utf8_lossy(M4_VERSION).into_owned()
            };
            if let Err(c) = write_stdout_checked(sys, prog, ver_owned.as_bytes(), 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if !end_opts && (a == b"-P" || a == b"--prefix-builtins") {
            prefix_builtins = true;
        } else if !end_opts && (a == b"-E" || a == b"--fatal-warnings") {
            fatal_warnings = true;
        } else if !end_opts && (a == b"-s" || a == b"--synclines") {
            synclines = true;
        } else if !end_opts && a.starts_with(b"--trace=") {
            traces.push(a[b"--trace=".len()..].to_vec());
        } else if !end_opts && (a == b"-t" || a == b"--trace") {
            if i + 1 < args.len() {
                i += 1;
                traces.push(args[i].to_vec());
            }
        } else if !end_opts && a.starts_with(b"-D") {
            let spec = if a.len() > 2 { &a[2..] } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
            if let Some(eq) = spec.iter().position(|&c| c == b'=') {
                defines.push((spec[..eq].to_vec(), spec[eq + 1..].to_vec()));
            } else {
                defines.push((spec.to_vec(), Vec::new()));
            }
        } else if !end_opts && a.starts_with(b"-U") {
            let spec = if a.len() > 2 { &a[2..] } else if i + 1 < args.len() { i += 1; args[i] } else { b"" };
            undefines.push(spec.to_vec());
        } else if !end_opts && (a.starts_with(b"-I") || a.starts_with(b"--include=")) {
            let dir = if let Some(rest) = a.strip_prefix(b"--include=") {
                rest
            } else if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            includes.push(dir.to_vec());
        } else if !end_opts && a.starts_with(b"--") {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b": unrecognized option '");
            msg.extend_from_slice(a);
            msg.extend_from_slice(b"'\nTry `");
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b" --help' for more information.\n");
            emit_stderr(sys, &msg);
            return 1;
        } else if !end_opts && a.len() > 1 && a[0] == b'-' {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b": invalid option -- '");
            msg.push(a[1]);
            msg.extend_from_slice(b"'\nTry `");
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b" --help' for more information.\n");
            emit_stderr(sys, &msg);
            return 1;
        } else {
            files.push(a.to_vec());
        }
        i += 1;
    }

    let mut state = M4State::new(prefix_builtins);
    state.fatal_warnings = fatal_warnings;
    state.synclines = synclines;
    state.include_dirs = includes;
    for (k, v) in defines {
        state.define(k, MacroDef::User(v));
    }
    for k in undefines {
        state.macros.remove(&k);
    }
    for t in traces {
        state.traced.insert(t, true);
    }

    let mut out = Vec::new();
    if files.is_empty() {
        let data = match read_all_stdin(sys) {
            Ok(d) => d,
            Err(_) => return 1,
        };
        process_bytes(&mut state, sys, &data, &mut out);
    } else {
        for f in files {
            state.cur_file = if f == b"-" { b"stdin".to_vec() } else { f.clone() };
            state.cur_line = 1;
            let data = if f == b"-" {
                match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(_) => return 1,
                }
            } else {
                match sys.read_file(&f) {
                    Ok(d) => d,
                    Err(_) => {
                        state.warn(sys, b"cannot open file");
                        continue;
                    }
                }
            };
            process_bytes(&mut state, sys, &data, &mut out);
            if state.exit_requested.is_some() {
                break;
            }
        }
    }
    if state.exit_requested.is_none() {
        let keys: Vec<i32> = state.diversions.keys().copied().filter(|&k| k > 0).collect();
        for k in keys {
            if let Some(d) = state.diversions.remove(&k) {
                out.extend_from_slice(&d);
            }
        }
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    let exit_code = state.exit_requested.or(state.warning_exit).unwrap_or(0);
    finish_stdout(sys, prog, exit_code, 1)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_m4(sys, &argv)
}
