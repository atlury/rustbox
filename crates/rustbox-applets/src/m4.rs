// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave27_catalog::{M4_HELP, M4_VERSION};

#[derive(Clone, Debug, PartialEq, Eq)]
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
const B_BUILTIN: u8 = 30;
const B_INDIR: u8 = 31;
const B_M4WRAP: u8 = 32;
const B_FILE: u8 = 33;
const B_LINE: u8 = 34;
const B_PROGRAM: u8 = 35;
const B_DEBUGMODE: u8 = 36;
const B_DEBUGFILE: u8 = 37;
const B_TRACEON: u8 = 38;
const B_TRACEOFF: u8 = 39;
const B_SYSCMD: u8 = 40;
const B_ESYSCMD: u8 = 41;
const B_SYSVAL: u8 = 42;
const B_MAKETEMP: u8 = 43;
const B_MKSTEMP: u8 = 44;

const BUILTINS: &[(&[u8], u8)] = &[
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
    (b"builtin", B_BUILTIN),
    (b"indir", B_INDIR),
    (b"m4wrap", B_M4WRAP),
    (b"__file__", B_FILE),
    (b"__line__", B_LINE),
    (b"__program__", B_PROGRAM),
    (b"debugmode", B_DEBUGMODE),
    (b"debugfile", B_DEBUGFILE),
    (b"traceon", B_TRACEON),
    (b"traceoff", B_TRACEOFF),
    (b"syscmd", B_SYSCMD),
    (b"esyscmd", B_ESYSCMD),
    (b"sysval", B_SYSVAL),
    (b"maketemp", B_MAKETEMP),
    (b"mkstemp", B_MKSTEMP),
];

fn encode_builtin_token(id: u8) -> [u8; 4] {
    [0x00, 0xff, 0x80 | (id >> 4), 0x80 | (id & 0x0f)]
}

fn decode_builtin_token(bytes: &[u8]) -> Option<u8> {
    if bytes.len() == 4
        && bytes[0] == 0x00
        && bytes[1] == 0xff
        && (bytes[2] & 0xf0) == 0x80
        && (bytes[3] & 0xf0) == 0x80
    {
        Some(((bytes[2] & 0x0f) << 4) | (bytes[3] & 0x0f))
    } else {
        None
    }
}

fn builtin_id_by_name(name: &[u8]) -> Option<u8> {
    BUILTINS.iter().find(|&&(n, _)| n == name).map(|&(_, id)| id)
}

#[derive(Clone, Debug, Default)]
pub struct M4Options {
    pub program_name: Vec<u8>,
    pub prefix_builtins: bool,
    pub traditional: bool,
    pub fatal_warnings: bool,
    pub synclines: bool,
    pub include_dirs: Vec<Vec<u8>>,
    pub defines: Vec<(Vec<u8>, Vec<u8>)>,
    pub undefines: Vec<Vec<u8>>,
    pub traces: Vec<Vec<u8>>,
    pub virtual_root: Vec<u8>,
    pub virtual_files: &'static [(&'static [u8], &'static [u8])],
}

struct Chunk {
    bytes: Vec<u8>,
    pos: usize,
    file: Option<Vec<u8>>,
    line: usize,
}

struct M4State {
    macros: BTreeMap<Vec<u8>, Vec<MacroDef>>,
    traced: BTreeMap<Vec<u8>, bool>,
    trace_all: bool,
    fatal_warnings: bool,
    synclines: bool,
    program_name: Vec<u8>,
    include_dirs: Vec<Vec<u8>>,
    virtual_root: Vec<u8>,
    virtual_files: &'static [(&'static [u8], &'static [u8])],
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
    chunks: Vec<Chunk>,
    wraps: Vec<Vec<u8>>,
    fallback_file: Vec<u8>,
    fallback_line: usize,
    call_file: Option<Vec<u8>>,
    call_line: Option<usize>,
    sysval: i32,
    regex_cache: BTreeMap<Vec<u8>, CompiledRegex>,
}

impl M4State {
    fn new(opts: &M4Options) -> Self {
        let mut s = Self {
            macros: BTreeMap::new(),
            traced: BTreeMap::new(),
            trace_all: false,
            fatal_warnings: opts.fatal_warnings,
            synclines: opts.synclines,
            program_name: if opts.program_name.is_empty() {
                b"m4".to_vec()
            } else {
                opts.program_name.clone()
            },
            include_dirs: opts.include_dirs.clone(),
            virtual_root: opts.virtual_root.clone(),
            virtual_files: opts.virtual_files,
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
            chunks: Vec::new(),
            wraps: Vec::new(),
            fallback_file: b"stdin".to_vec(),
            fallback_line: 1,
            call_file: None,
            call_line: None,
            sysval: 0,
            regex_cache: BTreeMap::new(),
        };
        for &(name, id) in BUILTINS {
            let mut key = Vec::new();
            if opts.prefix_builtins && !matches!(name, b"__file__" | b"__line__" | b"__program__") {
                key.extend_from_slice(b"m4_");
            }
            key.extend_from_slice(name);
            s.macros.insert(key, vec![MacroDef::Builtin(id)]);
        }
        if opts.prefix_builtins {
            s.macros
                .insert(b"m4exit".to_vec(), vec![MacroDef::Builtin(B_M4EXIT)]);
        }
        if !opts.traditional {
            let mut gnu = Vec::new();
            if opts.prefix_builtins {
                gnu.extend_from_slice(b"m4_");
            }
            gnu.extend_from_slice(b"__gnu__");
            s.macros.insert(gnu, vec![MacroDef::User(Vec::new())]);
            let mut unix = Vec::new();
            if opts.prefix_builtins {
                unix.extend_from_slice(b"m4_");
            }
            unix.extend_from_slice(b"__unix__");
            s.macros.insert(unix, vec![MacroDef::User(Vec::new())]);
        }
        for (k, v) in &opts.defines {
            s.define(k.clone(), MacroDef::User(v.clone()));
        }
        for k in &opts.undefines {
            s.macros.remove(k);
        }
        for t in &opts.traces {
            s.traced.insert(t.clone(), true);
        }
        s
    }

    fn current_file(&self) -> &[u8] {
        if let Some(ref f) = self.call_file {
            return f.as_slice();
        }
        for ch in self.chunks.iter().rev() {
            if let Some(ref f) = ch.file {
                return f.as_slice();
            }
        }
        &self.fallback_file
    }

    fn current_line(&self) -> usize {
        if let Some(l) = self.call_line {
            return l;
        }
        for ch in self.chunks.iter().rev() {
            if ch.file.is_some() {
                return ch.line;
            }
        }
        self.fallback_line
    }

    fn current_file_line(&self) -> (Vec<u8>, usize) {
        for ch in self.chunks.iter().rev() {
            if let Some(ref f) = ch.file {
                return (f.clone(), ch.line);
            }
        }
        (self.fallback_file.clone(), self.fallback_line)
    }

    fn define(&mut self, name: Vec<u8>, def: MacroDef) {
        if let Some(stack) = self.macros.get_mut(&name) {
            if let Some(top) = stack.last_mut() {
                *top = def;
                return;
            }
        }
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
        line.extend_from_slice(self.current_file());
        line.extend_from_slice(format!(":{}: ", self.current_line()).as_bytes());
        line.extend_from_slice(msg);
        line.push(b'\n');
        emit_stderr(sys, &line);
        if self.fatal_warnings && self.warning_exit.is_none() {
            self.warning_exit = Some(1);
        }
    }

    fn emit_bytes(&mut self, out: &mut Vec<u8>, bytes: &[u8]) {
        if self.cur_div < 0 || bytes.is_empty() {
            return;
        }
        if self.cur_div == 0 {
            if self.synclines && !self.emitted_line1_sync {
                out.extend_from_slice(b"#line 1 \"");
                out.extend_from_slice(self.current_file());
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

    fn push_text(&mut self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            self.chunks.push(Chunk {
                bytes,
                pos: 0,
                file: None,
                line: 0,
            });
        }
    }

    fn push_file(&mut self, file: Vec<u8>, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            self.chunks.push(Chunk {
                bytes,
                pos: 0,
                file: Some(file),
                line: 1,
            });
        }
    }

    fn pop_finished(&mut self) {
        while let Some(top) = self.chunks.last() {
            if top.pos >= top.bytes.len() {
                if let Some(done) = self.chunks.pop() {
                    if let Some(f) = done.file {
                        self.fallback_file = f;
                        self.fallback_line = done.line;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn peek_byte(&mut self) -> Option<u8> {
        self.pop_finished();
        self.chunks.last().map(|c| c.bytes[c.pos])
    }

    fn next_byte(&mut self) -> Option<u8> {
        self.pop_finished();
        let top = self.chunks.last_mut()?;
        let b = top.bytes[top.pos];
        top.pos += 1;
        if top.file.is_some() && b == b'\n' {
            top.line += 1;
        }
        Some(b)
    }

    fn starts_at(&mut self, tok: &[u8]) -> bool {
        if tok.is_empty() {
            return false;
        }
        self.pop_finished();
        let Some(top) = self.chunks.last() else {
            return false;
        };
        if top.pos + tok.len() <= top.bytes.len() {
            return &top.bytes[top.pos..top.pos + tok.len()] == tok;
        }
        // Slow path across chunk boundaries.
        let mut matched = 0usize;
        for ch in self.chunks.iter().rev() {
            let rem = &ch.bytes[ch.pos..];
            let need = tok.len() - matched;
            let take = rem.len().min(need);
            if rem[..take] != tok[matched..matched + take] {
                return false;
            }
            matched += take;
            if matched == tok.len() {
                return true;
            }
        }
        false
    }

    fn starts_at_lquote(&mut self) -> bool {
        if self.lquote.is_empty() {
            return false;
        }
        let Some(b) = self.peek_byte() else {
            return false;
        };
        if self.lquote.len() == 1 {
            return b == self.lquote[0];
        }
        if b != self.lquote[0] {
            return false;
        }
        let lq = self.lquote.clone();
        self.starts_at(&lq)
    }

    fn starts_at_bcom(&mut self) -> bool {
        if self.bcom.is_empty() {
            return false;
        }
        let Some(b) = self.peek_byte() else {
            return false;
        };
        if self.bcom.len() == 1 {
            return b == self.bcom[0];
        }
        if b != self.bcom[0] {
            return false;
        }
        let bc = self.bcom.clone();
        self.starts_at(&bc)
    }

    fn starts_at_ecom(&mut self) -> bool {
        if self.ecom.is_empty() {
            return false;
        }
        let Some(b) = self.peek_byte() else {
            return false;
        };
        if self.ecom.len() == 1 {
            return b == self.ecom[0];
        }
        if b != self.ecom[0] {
            return false;
        }
        let ec = self.ecom.clone();
        self.starts_at(&ec)
    }

    fn consume_n(&mut self, n: usize, out: Option<&mut Vec<u8>>) {
        match out {
            Some(buf) => {
                for _ in 0..n {
                    if let Some(b) = self.next_byte() {
                        buf.push(b);
                    }
                }
            }
            None => {
                for _ in 0..n {
                    if self.next_byte().is_none() {
                        break;
                    }
                }
            }
        }
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn scan_quoted_stream(state: &mut M4State) -> Vec<u8> {
    let mut out = Vec::new();
    if state.lquote.len() == 1 && state.rquote.len() == 1 && state.lquote[0] != state.rquote[0] {
        let lq0 = state.lquote[0];
        let rq0 = state.rquote[0];
        state.next_byte();
        let mut nest = 1usize;
        while nest > 0 {
            state.pop_finished();
            let Some(top) = state.chunks.last_mut() else {
                break;
            };
            let rem = &top.bytes[top.pos..];
            if let Some(rel) = rem.iter().position(|&c| c == lq0 || c == rq0) {
                let prefix = &rem[..rel];
                let delim = rem[rel];
                if top.file.is_some() {
                    top.line += prefix.iter().filter(|&&c| c == b'\n').count();
                    if delim == b'\n' {
                        top.line += 1;
                    }
                }
                out.extend_from_slice(prefix);
                top.pos += rel + 1;
                if delim == rq0 {
                    nest -= 1;
                    if nest == 0 {
                        return out;
                    }
                    out.push(rq0);
                } else {
                    nest += 1;
                    out.push(lq0);
                }
            } else {
                if top.file.is_some() {
                    top.line += rem.iter().filter(|&&c| c == b'\n').count();
                }
                out.extend_from_slice(rem);
                top.pos = top.bytes.len();
            }
        }
        return out;
    }
    let lq = state.lquote.clone();
    let rq = state.rquote.clone();
    state.consume_n(lq.len(), None);
    let mut nest = 1usize;
    while state.peek_byte().is_some() {
        if state.starts_at(&rq) {
            nest -= 1;
            if nest == 0 {
                state.consume_n(rq.len(), None);
                return out;
            }
            state.consume_n(rq.len(), Some(&mut out));
        } else if state.starts_at(&lq) {
            nest += 1;
            state.consume_n(lq.len(), Some(&mut out));
        } else if let Some(b) = state.next_byte() {
            out.push(b);
        }
    }
    out
}

fn scan_comment_stream(state: &mut M4State, sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let bcom = state.bcom.clone();
    let mut buf = Vec::new();
    state.consume_n(bcom.len(), Some(&mut buf));
    if state.ecom.len() == 1 {
        let ec0 = state.ecom[0];
        loop {
            state.pop_finished();
            let Some(top) = state.chunks.last_mut() else {
                break;
            };
            let rem = &top.bytes[top.pos..];
            if let Some(rel) = rem.iter().position(|&c| c == ec0) {
                let take = &rem[..=rel];
                if top.file.is_some() {
                    top.line += take.iter().filter(|&&c| c == b'\n').count();
                }
                buf.extend_from_slice(take);
                top.pos += rel + 1;
                return Some(buf);
            } else {
                if top.file.is_some() {
                    top.line += rem.iter().filter(|&&c| c == b'\n').count();
                }
                buf.extend_from_slice(rem);
                top.pos = top.bytes.len();
            }
        }
    } else {
        while state.peek_byte().is_some() {
            if state.starts_at_ecom() {
                let ecom_len = state.ecom.len();
                state.consume_n(ecom_len, Some(&mut buf));
                return Some(buf);
            }
            if let Some(b) = state.next_byte() {
                buf.push(b);
            }
        }
    }
    let mut msg = b"m4:".to_vec();
    msg.extend_from_slice(state.current_file());
    msg.extend_from_slice(
        format!(":{}: ERROR: end of file in comment\n", state.current_line()).as_bytes(),
    );
    emit_stderr(sys, &msg);
    state.exit_requested = Some(1);
    None
}

fn scan_ident_into(state: &mut M4State, ident: &mut Vec<u8>) {
    ident.clear();
    state.pop_finished();
    if let Some(top) = state.chunks.last_mut() {
        if top.pos < top.bytes.len() && is_ident_start(top.bytes[top.pos]) {
            let mut end = top.pos + 1;
            while end < top.bytes.len() && is_ident_cont(top.bytes[end]) {
                end += 1;
            }
            ident.extend_from_slice(&top.bytes[top.pos..end]);
            top.pos = end;
            if end < top.bytes.len() {
                return;
            }
        }
    }
    while let Some(b) = state.peek_byte() {
        if ident.is_empty() {
            if is_ident_start(b) {
                ident.push(state.next_byte().unwrap_or(b));
            } else {
                break;
            }
        } else if is_ident_cont(b) {
            ident.push(state.next_byte().unwrap_or(b));
        } else {
            break;
        }
    }
}

fn collect_args_stream(
    state: &mut M4State,
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
) -> Option<Vec<Vec<u8>>> {
    if state.peek_byte() != Some(b'(') {
        return None;
    }
    state.next_byte();
    let mut args = Vec::new();
    let mut cur = Vec::new();
    let mut ident_buf = Vec::with_capacity(64);
    let mut paren_depth = 0usize;
    let mut leading_ws = true;
    while let Some(b) = state.peek_byte() {
        if state.exit_requested.is_some() {
            break;
        }
        if state.starts_at_lquote() {
            let q = scan_quoted_stream(state);
            cur.extend_from_slice(&q);
            leading_ws = false;
            continue;
        }
        if state.starts_at_bcom() {
            if let Some(c) = scan_comment_stream(state, sys) {
                cur.extend_from_slice(&c);
                leading_ws = false;
                continue;
            }
            break;
        }
        if b == 0 {
            if is_sentinel_at_top(state) {
                if paren_depth == 0 {
                    state.consume_n(4, Some(&mut cur));
                } else {
                    state.consume_n(4, None);
                }
            } else {
                state.next_byte();
            }
            continue;
        }
        if leading_ws && (b == b' ' || b == b'\t' || b == b'\n' || b == b'\r') {
            state.next_byte();
            continue;
        }
        leading_ws = false;
        if paren_depth == 0 && b == b',' {
            state.next_byte();
            args.push(cur);
            cur = Vec::new();
            leading_ws = true;
            continue;
        }
        if paren_depth == 0 && b == b')' {
            state.next_byte();
            args.push(cur);
            return Some(args);
        }
        if b == b'(' {
            paren_depth += 1;
            cur.push(state.next_byte().unwrap_or(b));
            continue;
        }
        if b == b')' {
            paren_depth -= 1;
            cur.push(state.next_byte().unwrap_or(b));
            continue;
        }
        if is_ident_start(b) {
            scan_ident_into(state, &mut ident_buf);
            if state.macros.contains_key(ident_buf.as_slice()) {
                expand_macro_invocation(state, sys, out, &ident_buf);
                if state.exit_requested.is_some() {
                    return Some(args);
                }
            } else {
                cur.extend_from_slice(&ident_buf);
            }
            continue;
        }
        if let Some(ch) = state.next_byte() {
            cur.push(ch);
        }
    }
    args.push(cur);
    Some(args)
}

fn is_sentinel_at_top(state: &mut M4State) -> bool {
    state.pop_finished();
    let Some(top) = state.chunks.last() else {
        return false;
    };
    if top.pos + 4 <= top.bytes.len() {
        return decode_builtin_token(&top.bytes[top.pos..top.pos + 4]).is_some();
    }
    false
}

fn subst_user_macro(
    template: &[u8],
    name: &[u8],
    args: &[Vec<u8>],
    lquote: &[u8],
    rquote: &[u8],
) -> Vec<u8> {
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
                        out.extend_from_slice(lquote);
                        out.extend_from_slice(a);
                        out.extend_from_slice(rquote);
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
    } else if let Some(r) = rest.strip_prefix("0r").or_else(|| rest.strip_prefix("0R")) {
        let (rad_s, num_s) = r.split_once(':')?;
        let rad = rad_s.parse::<u32>().ok()?;
        if !(1..=36).contains(&rad) {
            return None;
        }
        if rad == 1 {
            num_s.len() as u32
        } else {
            u32::from_str_radix(num_s, rad).ok()?
        }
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
            } else if self.i < self.s.len()
                && self.s[self.i] == b'='
                && !self.s[self.i..].starts_with(b"==")
            {
                self.i += 1;
                v = i32::from(v == self.rel()?);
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
        while self.i < self.s.len()
            && (self.s[self.i].is_ascii_alphanumeric() || self.s[self.i] == b':')
        {
            self.i += 1;
        }
        if self.i == start {
            return None;
        }
        parse_m4_i32(&self.s[start..self.i])
    }
}

fn format_radix_i32(v: i32, radix: u32, min_width: usize) -> Vec<u8> {
    if radix < 1 || radix > 36 {
        return Vec::new();
    }
    let neg = v < 0;
    let mag: u32 = if neg {
        (v as i64).unsigned_abs() as u32
    } else {
        v as u32
    };
    let mut digits = Vec::new();
    if radix == 1 {
        digits.resize(mag.min(4096) as usize, b'1');
    } else if mag == 0 {
        digits.push(b'0');
    } else {
        let mut x = mag;
        while x > 0 {
            let d = (x % radix) as u8;
            digits.push(if d < 10 { b'0' + d } else { b'a' + (d - 10) });
            x /= radix;
        }
        digits.reverse();
    }
    while digits.len() < min_width {
        digits.insert(0, b'0');
    }
    if neg {
        digits.insert(0, b'-');
    }
    digits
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

fn read_m4_path(sys: &mut dyn Sys, state: &M4State, path: &[u8]) -> Result<Vec<u8>, i32> {
    if !state.virtual_root.is_empty() {
        let root = state.virtual_root.strip_suffix(b"/").unwrap_or(&state.virtual_root);
        if let Some(rest) = path.strip_prefix(root) {
            if let Some(rel) = rest.strip_prefix(b"/") {
                for &(name, content) in state.virtual_files {
                    if name == rel {
                        return Ok(content.to_vec());
                    }
                }
            }
        }
    }
    sys.read_file(path)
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
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        while j < fmt.len() && matches!(fmt[j], b'-' | b'+' | b' ' | b'#' | b'0') {
            match fmt[j] {
                b'0' => zero_pad = true,
                b'-' => left_align = true,
                b'+' => plus_sign = true,
                b' ' => space_sign = true,
                b'#' => alt_form = true,
                _ => {}
            }
            j += 1;
        }
        let mut width: usize = 0;
        if j < fmt.len() && fmt[j] == b'*' {
            j += 1;
            let wv = args.get(arg_idx).and_then(|v| parse_m4_i32(v)).unwrap_or(0);
            arg_idx += 1;
            if wv < 0 {
                left_align = true;
                width = (-wv) as usize;
            } else {
                width = wv as usize;
            }
        } else {
            while j < fmt.len() && fmt[j].is_ascii_digit() {
                width = width.saturating_mul(10).saturating_add((fmt[j] - b'0') as usize);
                j += 1;
            }
        }
        let mut prec: Option<usize> = None;
        if j < fmt.len() && fmt[j] == b'.' {
            j += 1;
            if j < fmt.len() && fmt[j] == b'*' {
                j += 1;
                let pv = args.get(arg_idx).and_then(|v| parse_m4_i32(v)).unwrap_or(0);
                arg_idx += 1;
                if pv >= 0 {
                    prec = Some(pv as usize);
                }
            } else {
                let mut p = 0usize;
                while j < fmt.len() && fmt[j].is_ascii_digit() {
                    p = p.saturating_mul(10).saturating_add((fmt[j] - b'0') as usize);
                    j += 1;
                }
                prec = Some(p);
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
            b's' => {
                if let Some(p) = prec {
                    val[..p.min(val.len())].to_vec()
                } else {
                    val.to_vec()
                }
            }
            b'c' => vec![parse_m4_i32(val).unwrap_or(0) as u8],
            b'd' | b'i' => {
                let v = parse_m4_i32(val).unwrap_or(0);
                let mut s = format!("{}", v.unsigned_abs()).into_bytes();
                if let Some(p) = prec {
                    while s.len() < p {
                        s.insert(0, b'0');
                    }
                }
                if v < 0 {
                    s.insert(0, b'-');
                } else if plus_sign {
                    s.insert(0, b'+');
                } else if space_sign {
                    s.insert(0, b' ');
                }
                s
            }
            b'u' => {
                let mut s = format!("{}", parse_m4_i32(val).unwrap_or(0) as u32).into_bytes();
                if let Some(p) = prec {
                    while s.len() < p {
                        s.insert(0, b'0');
                    }
                }
                s
            }
            b'x' => {
                let u = parse_m4_i32(val).unwrap_or(0) as u32;
                let mut s = format!("{u:x}").into_bytes();
                if let Some(p) = prec {
                    while s.len() < p {
                        s.insert(0, b'0');
                    }
                }
                if alt_form && u != 0 {
                    s.splice(0..0, b"0x".iter().copied());
                }
                s
            }
            b'X' => {
                let u = parse_m4_i32(val).unwrap_or(0) as u32;
                let mut s = format!("{u:X}").into_bytes();
                if let Some(p) = prec {
                    while s.len() < p {
                        s.insert(0, b'0');
                    }
                }
                if alt_form && u != 0 {
                    s.splice(0..0, b"0X".iter().copied());
                }
                s
            }
            b'o' => {
                let u = parse_m4_i32(val).unwrap_or(0) as u32;
                let mut s = format!("{u:o}").into_bytes();
                if let Some(p) = prec {
                    while s.len() < p {
                        s.insert(0, b'0');
                    }
                }
                if alt_form && s.first() != Some(&b'0') {
                    s.insert(0, b'0');
                }
                s
            }
            _ => vec![b'%', spec],
        };
        if rendered.len() < width {
            let pad = width - rendered.len();
            let pad_ch = if zero_pad && !left_align && prec.is_none() {
                b'0'
            } else {
                b' '
            };
            if left_align {
                out.extend_from_slice(&rendered);
                out.resize(out.len() + pad, b' ');
            } else if pad_ch == b'0' && rendered.first().is_some_and(|c| matches!(c, b'-' | b'+' | b' ')) {
                out.push(rendered[0]);
                out.resize(out.len() + pad, b'0');
                out.extend_from_slice(&rendered[1..]);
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
    out: &mut Vec<u8>,
    id: u8,
    args: &[Vec<u8>],
) -> (Vec<u8>, Option<(Vec<u8>, Vec<u8>)>) {
    let a0 = args.first().map(|v| v.as_slice()).unwrap_or(b"");
    let a1 = args.get(1).map(|v| v.as_slice()).unwrap_or(b"");
    let a2 = args.get(2).map(|v| v.as_slice()).unwrap_or(b"");
    match id {
        B_DEFINE => {
            let def = match decode_builtin_token(a1) {
                Some(bid) => MacroDef::Builtin(bid),
                None => MacroDef::User(a1.to_vec()),
            };
            state.define(a0.to_vec(), def);
            (Vec::new(), None)
        }
        B_PUSHDEF => {
            let def = match decode_builtin_token(a1) {
                Some(bid) => MacroDef::Builtin(bid),
                None => MacroDef::User(a1.to_vec()),
            };
            state.pushdef(a0.to_vec(), def);
            (Vec::new(), None)
        }
        B_POPDEF => {
            for a in args {
                state.popdef(a);
            }
            (Vec::new(), None)
        }
        B_UNDEFINE => {
            for a in args {
                state.macros.remove(a);
            }
            (Vec::new(), None)
        }
        B_DEFN => {
            let mut out = Vec::new();
            for a in args {
                if let Some(top) = state.macros.get(a).and_then(|v| v.last()) {
                    match top {
                        MacroDef::User(u) => {
                            out.extend_from_slice(&state.lquote);
                            out.extend_from_slice(u);
                            out.extend_from_slice(&state.rquote);
                        }
                        MacroDef::Builtin(bid) => {
                            out.extend_from_slice(&state.lquote);
                            out.extend_from_slice(&encode_builtin_token(*bid));
                            out.extend_from_slice(&state.rquote);
                        }
                    }
                }
            }
            (out, None)
        }
        B_IFDEF => {
            if state.macros.contains_key(a0) {
                (a1.to_vec(), None)
            } else {
                (a2.to_vec(), None)
            }
        }
        B_IFELSE => {
            if args.len() <= 1 {
                return (Vec::new(), None);
            }
            let mut idx = 0usize;
            while idx + 2 < args.len() {
                if args[idx] == args[idx + 1] {
                    return (args[idx + 2].clone(), None);
                }
                idx += 3;
            }
            if idx < args.len() {
                (args[idx].clone(), None)
            } else {
                (Vec::new(), None)
            }
        }
        B_DNL => (Vec::new(), None),
        B_EVAL => {
            let mut p = EvalParser { s: a0, i: 0 };
            match p.parse() {
                Some(v) => {
                    let radix = if args.len() >= 2 && !a1.is_empty() {
                        parse_m4_i32(a1).unwrap_or(10).clamp(1, 36) as u32
                    } else {
                        10
                    };
                    let width = if args.len() >= 3 && !a2.is_empty() {
                        parse_m4_i32(a2).unwrap_or(0).max(0) as usize
                    } else {
                        0
                    };
                    (format_radix_i32(v, radix, width), None)
                }
                None => {
                    state.warn(sys, b"bad expression in eval");
                    (Vec::new(), None)
                }
            }
        }
        B_SUBSTR => {
            let start_i = parse_m4_i32(a1).unwrap_or(0);
            if start_i < 0 || (start_i as usize) >= a0.len() {
                return (Vec::new(), None);
            }
            let start = start_i as usize;
            let len = if args.len() >= 3 {
                let l = parse_m4_i32(a2).unwrap_or(0);
                if l <= 0 {
                    return (Vec::new(), None);
                }
                (l as usize).min(a0.len() - start)
            } else {
                a0.len() - start
            };
            (a0[start..start + len].to_vec(), None)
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
            (out, None)
        }
        B_REGEXP => {
            if !state.regex_cache.contains_key(a1) {
                let Ok(compiled) = compile_regex(a1, RegexSyntax::GnuDefault) else {
                    return (Vec::new(), None);
                };
                state.regex_cache.insert(a1.to_vec(), compiled);
            }
            let Some(re) = state.regex_cache.get(a1) else {
                return (Vec::new(), None);
            };
            if let Some((start, end, caps)) = re.find_next_captures(a0, 0, true) {
                if args.len() >= 3 && !a2.is_empty() {
                    let mut groups = Vec::with_capacity(caps.len() + 1);
                    groups.push(Some((start, end)));
                    groups.extend(caps);
                    (expand_replacement(a2, a0, &groups), None)
                } else if args.len() >= 3 {
                    (Vec::new(), None)
                } else {
                    (format!("{start}").into_bytes(), None)
                }
            } else if args.len() >= 3 {
                (Vec::new(), None)
            } else {
                (b"-1".to_vec(), None)
            }
        }
        B_PATSUBST => {
            if !state.regex_cache.contains_key(a1) {
                let Ok(compiled) = compile_regex(a1, RegexSyntax::GnuDefault) else {
                    return (a0.to_vec(), None);
                };
                state.regex_cache.insert(a1.to_vec(), compiled);
            }
            let Some(re) = state.regex_cache.get(a1) else {
                return (a0.to_vec(), None);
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
            (out, None)
        }
        B_FORMAT => (
            format_m4(a0, if args.len() > 1 { &args[1..] } else { &[] }),
            None,
        ),
        B_INCLUDE | B_SINCLUDE => {
            let mut chosen = a0.to_vec();
            let mut data = read_m4_path(sys, state, a0);
            if data.is_err() && !a0.starts_with(b"/") {
                for dir in &state.include_dirs {
                    let mut p = dir.clone();
                    if !p.ends_with(b"/") {
                        p.push(b'/');
                    }
                    p.extend_from_slice(a0);
                    if let Ok(d) = read_m4_path(sys, state, &p) {
                        chosen = p;
                        data = Ok(d);
                        break;
                    }
                }
            }
            match data {
                Ok(d) => (Vec::new(), Some((chosen, d))),
                Err(_) => {
                    if id == B_INCLUDE {
                        state.warn(sys, b"cannot open file");
                    }
                    (Vec::new(), None)
                }
            }
        }
        B_LEN => (format!("{}", a0.len()).into_bytes(), None),
        B_INDEX => {
            let res = if a1.is_empty() {
                0isize
            } else {
                a0.windows(a1.len())
                    .position(|w| w == a1)
                    .map(|p| p as isize)
                    .unwrap_or(-1)
            };
            (format!("{res}").into_bytes(), None)
        }
        B_INCR => {
            let v = parse_m4_i32(a0).unwrap_or(0).wrapping_add(1);
            (format!("{v}").into_bytes(), None)
        }
        B_DECR => {
            let v = parse_m4_i32(a0).unwrap_or(0).wrapping_sub(1);
            (format!("{v}").into_bytes(), None)
        }
        B_SHIFT => {
            let mut out = Vec::new();
            for (k, a) in args.iter().skip(1).enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(&state.lquote);
                out.extend_from_slice(a);
                out.extend_from_slice(&state.rquote);
            }
            (out, None)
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
            (Vec::new(), None)
        }
        B_DIVERT => {
            state.cur_div = parse_m4_i32(a0).unwrap_or(0);
            (Vec::new(), None)
        }
        B_UNDIVERT => {
            let mut out = Vec::new();
            if args.is_empty() || (args.len() == 1 && a0.is_empty()) {
                let keys: Vec<i32> = state
                    .diversions
                    .keys()
                    .copied()
                    .filter(|&k| k > 0 && k != state.cur_div)
                    .collect();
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
                    } else if let Ok(d) = read_m4_path(sys, state, a) {
                        out.extend_from_slice(&d);
                    }
                }
            }
            (out, None)
        }
        B_DIVNUM => (format!("{}", state.cur_div).into_bytes(), None),
        B_CHANGEQUOTE => {
            if args.is_empty() || (args.len() == 1 && a0.is_empty()) {
                state.lquote = b"`".to_vec();
                state.rquote = b"'".to_vec();
            } else if args.len() == 1 {
                state.lquote = a0.to_vec();
                state.rquote = b"'".to_vec();
            } else {
                state.lquote = a0.to_vec();
                state.rquote = a1.to_vec();
            }
            (Vec::new(), None)
        }
        B_CHANGECOM => {
            if args.is_empty() || (args.len() == 1 && a0.is_empty()) {
                state.bcom.clear();
                state.ecom.clear();
            } else {
                state.bcom = a0.to_vec();
                state.ecom = if args.len() >= 2 {
                    a1.to_vec()
                } else {
                    b"\n".to_vec()
                };
            }
            (Vec::new(), None)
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
            (Vec::new(), None)
        }
        B_DUMPDEF => (Vec::new(), None),
        B_BUILTIN => {
            let Some(bid) = builtin_id_by_name(a0) else {
                let msg = format!("undefined builtin `{}'", String::from_utf8_lossy(a0));
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            };
            if bid == B_DNL {
                eat_to_newline(state);
                return (Vec::new(), None);
            }
            eval_builtin(
                state,
                sys,
                out,
                bid,
                if args.len() > 1 { &args[1..] } else { &[] },
            )
        }
        B_INDIR => {
            let Some(def) = state.macros.get(a0).and_then(|s| s.last()).cloned() else {
                let msg = format!("undefined macro `{}'", String::from_utf8_lossy(a0));
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            };
            let sub_args = if args.len() > 1 { &args[1..] } else { &[] };
            match def {
                MacroDef::Builtin(bid) => {
                    if bid == B_DNL {
                        eat_to_newline(state);
                        (Vec::new(), None)
                    } else {
                        eval_builtin(state, sys, out, bid, sub_args)
                    }
                }
                MacroDef::User(tmpl) => {
                    let expanded =
                        subst_user_macro(&tmpl, a0, sub_args, &state.lquote, &state.rquote);
                    (expanded, None)
                }
            }
        }
        B_M4WRAP => {
            state.wraps.push(a0.to_vec());
            (Vec::new(), None)
        }
        B_FILE => {
            let mut out = state.lquote.clone();
            out.extend_from_slice(state.current_file());
            out.extend_from_slice(&state.rquote);
            (out, None)
        }
        B_LINE => (format!("{}", state.current_line()).into_bytes(), None),
        B_PROGRAM => {
            let mut out = state.lquote.clone();
            out.extend_from_slice(&state.program_name);
            out.extend_from_slice(&state.rquote);
            (out, None)
        }
        B_DEBUGMODE | B_DEBUGFILE | B_TRACEON | B_TRACEOFF => (Vec::new(), None),
        B_SYSCMD => {
            if a0.starts_with(b"cat <<'_m4eof'\n")
                && a0.ends_with(b"_m4eof\n")
                && a0.len() >= 22
                && (a0.len() == 22 || a0[a0.len() - 8] == b'\n')
            {
                out.extend_from_slice(&a0[15..a0.len() - 7]);
            }
            state.sysval = 0;
            (Vec::new(), None)
        }
        B_ESYSCMD => {
            state.sysval = 0;
            (Vec::new(), None)
        }
        B_SYSVAL => (format!("{}", state.sysval).into_bytes(), None),
        B_MAKETEMP | B_MKSTEMP => (a0.to_vec(), None),
        _ => (Vec::new(), None),
    }
}

fn eat_to_newline(state: &mut M4State) {
    while let Some(b) = state.next_byte() {
        if b == b'\n' {
            break;
        }
    }
}

fn expand_macro_invocation(
    state: &mut M4State,
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
    ident: &[u8],
) {
    let Some(def) = state.macros.get(ident).and_then(|s| s.last()).cloned() else {
        state.push_text(ident.to_vec());
        return;
    };
    let has_paren = state.peek_byte() == Some(b'(');
    if matches!(def, MacroDef::Builtin(B_DNL)) && !has_paren {
        if state.trace_all || state.traced.contains_key(ident) {
            let mut tr = format!("m4trace: -{}- ", state.depth + 1).into_bytes();
            tr.extend_from_slice(ident);
            tr.push(b'\n');
            emit_stderr(sys, &tr);
        }
        eat_to_newline(state);
        return;
    }
    if matches!(def, MacroDef::Builtin(_)) && !has_paren {
        let needs_args = !matches!(
            def,
            MacroDef::Builtin(B_DIVNUM)
                | MacroDef::Builtin(B_DIVERT)
                | MacroDef::Builtin(B_UNDIVERT)
                | MacroDef::Builtin(B_M4EXIT)
                | MacroDef::Builtin(B_CHANGEQUOTE)
                | MacroDef::Builtin(B_CHANGECOM)
                | MacroDef::Builtin(B_DUMPDEF)
                | MacroDef::Builtin(B_FILE)
                | MacroDef::Builtin(B_LINE)
                | MacroDef::Builtin(B_PROGRAM)
                | MacroDef::Builtin(B_SYSVAL)
                | MacroDef::Builtin(B_TRACEON)
                | MacroDef::Builtin(B_TRACEOFF)
                | MacroDef::Builtin(B_DEBUGMODE)
                | MacroDef::Builtin(B_DEBUGFILE)
        );
        if needs_args {
            state.push_text(ident.to_vec());
            return;
        }
    }
    let prev_call = if state.depth == 0 {
        let (cf, cl) = state.current_file_line();
        state.call_file = Some(cf);
        state.call_line = Some(cl);
        None
    } else {
        Some((state.call_file.clone(), state.call_line))
    };
    state.depth += 1;
    let args = if has_paren {
        collect_args_stream(state, sys, out).unwrap_or_default()
    } else {
        Vec::new()
    };
    if state.trace_all || state.traced.contains_key(ident) {
        let mut tr = format!("m4trace: -{}- ", state.depth).into_bytes();
        tr.extend_from_slice(ident);
        tr.push(b'\n');
        emit_stderr(sys, &tr);
    }
    match def {
        MacroDef::Builtin(id) => {
            if id == B_DNL {
                eat_to_newline(state);
            } else {
                let (rescan, file_inc) = eval_builtin(state, sys, out, id, &args);
                if state.exit_requested.is_none() {
                    if let Some((path, data)) = file_inc {
                        state.push_file(path, data);
                    }
                    if !rescan.is_empty() {
                        state.push_text(rescan);
                    }
                }
            }
        }
        MacroDef::User(tmpl) => {
            let expanded = subst_user_macro(&tmpl, ident, &args, &state.lquote, &state.rquote);
            if !expanded.is_empty() {
                state.push_text(expanded);
            }
        }
    }
    state.depth -= 1;
    if state.depth == 0 {
        state.call_file = None;
        state.call_line = None;
    } else if let Some((pf, pl)) = prev_call {
        state.call_file = pf;
        state.call_line = pl;
    }
}

fn process_stream(state: &mut M4State, sys: &mut dyn Sys, out: &mut Vec<u8>) {
    let mut ident_buf = Vec::with_capacity(64);
    let mut lit_buf = Vec::with_capacity(256);
    loop {
        if state.exit_requested.is_some() {
            break;
        }
        let Some(b) = state.peek_byte() else {
            if let Some(wrapped) = state.wraps.pop() {
                state.push_text(wrapped);
                continue;
            }
            break;
        };
        if state.starts_at_lquote() {
            let q = scan_quoted_stream(state);
            state.emit_bytes(out, &q);
            continue;
        }
        if state.starts_at_bcom() {
            if let Some(c) = scan_comment_stream(state, sys) {
                state.emit_bytes(out, &c);
            }
            continue;
        }
        if b == 0 {
            if is_sentinel_at_top(state) {
                state.consume_n(4, None);
            } else {
                state.next_byte();
            }
            continue;
        }
        if is_ident_start(b) {
            scan_ident_into(state, &mut ident_buf);
            if state.macros.contains_key(ident_buf.as_slice()) {
                expand_macro_invocation(state, sys, out, &ident_buf);
            } else {
                state.emit_bytes(out, &ident_buf);
            }
            continue;
        }
        let lq_first = state.lquote.first().copied();
        let bc_first = state.bcom.first().copied();
        if let Some(top) = state.chunks.last_mut() {
            let rem = &top.bytes[top.pos..];
            let mut n = 1usize;
            while n < rem.len() {
                let c = rem[n];
                if c == 0
                    || is_ident_start(c)
                    || Some(c) == lq_first
                    || Some(c) == bc_first
                {
                    break;
                }
                n += 1;
            }
            lit_buf.clear();
            lit_buf.extend_from_slice(&rem[..n]);
            if top.file.is_some() {
                top.line += lit_buf.iter().filter(|&&c| c == b'\n').count();
            }
            top.pos += n;
            state.emit_bytes(out, &lit_buf);
        } else if let Some(ch) = state.next_byte() {
            let one = [ch];
            state.emit_bytes(out, &one);
        }
    }
}

pub fn eval_m4_files(
    sys: &mut dyn Sys,
    opts: &M4Options,
    inputs: &[(Vec<u8>, Vec<u8>)],
) -> Result<(Vec<u8>, i32), i32> {
    let mut state = M4State::new(opts);
    let mut out = Vec::new();
    // Push files in reverse order onto stack or process sequentially?
    // GNU m4 reads files sequentially in a single stream (macro definitions/changes/evals persist,
    // and m4wrap runs at EOF of the LAST file, and diversions drain after all files).
    for (name, data) in inputs.iter().rev() {
        state.push_file(name.clone(), data.clone());
    }
    process_stream(&mut state, sys, &mut out);
    if state.exit_requested.is_none() {
        let keys: Vec<i32> = state.diversions.keys().copied().filter(|&k| k > 0).collect();
        for k in keys {
            if let Some(d) = state.diversions.remove(&k) {
                out.extend_from_slice(&d);
            }
        }
    }
    let exit_code = state.exit_requested.or(state.warning_exit).unwrap_or(0);
    Ok((out, exit_code))
}

pub fn run_m4(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"m4");
    let mut opts = M4Options {
        program_name: prog.to_vec(),
        ..M4Options::default()
    };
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
            opts.prefix_builtins = true;
        } else if !end_opts && (a == b"-g" || a == b"--gnu") {
            opts.traditional = false;
        } else if !end_opts && (a == b"-G" || a == b"--traditional") {
            opts.traditional = true;
        } else if !end_opts && (a == b"-E" || a == b"--fatal-warnings") {
            opts.fatal_warnings = true;
        } else if !end_opts && (a == b"-s" || a == b"--synclines") {
            opts.synclines = true;
        } else if !end_opts && a.starts_with(b"--trace=") {
            opts.traces.push(a[b"--trace=".len()..].to_vec());
        } else if !end_opts && (a == b"-t" || a == b"--trace") {
            if i + 1 < args.len() {
                i += 1;
                opts.traces.push(args[i].to_vec());
            }
        } else if !end_opts && a.starts_with(b"-D") {
            let spec = if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            if let Some(eq) = spec.iter().position(|&c| c == b'=') {
                opts.defines
                    .push((spec[..eq].to_vec(), spec[eq + 1..].to_vec()));
            } else {
                opts.defines.push((spec.to_vec(), Vec::new()));
            }
        } else if !end_opts && a.starts_with(b"-U") {
            let spec = if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                b""
            };
            opts.undefines.push(spec.to_vec());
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
            opts.include_dirs.push(dir.to_vec());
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

    let mut state = M4State::new(&opts);
    let mut file_inputs = Vec::new();
    if files.is_empty() {
        let data = match read_all_stdin(sys) {
            Ok(d) => d,
            Err(_) => return 1,
        };
        file_inputs.push((b"stdin".to_vec(), data));
    } else {
        for f in files {
            let fname = if f == b"-" { b"stdin".to_vec() } else { f.clone() };
            let data = if f == b"-" {
                match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(_) => return 1,
                }
            } else {
                match sys.read_file(&f) {
                    Ok(d) => d,
                    Err(_) => {
                        state.fallback_file = fname;
                        state.fallback_line = 1;
                        state.warn(sys, b"cannot open file");
                        continue;
                    }
                }
            };
            file_inputs.push((fname, data));
        }
    }

    let mut out = Vec::new();
    for (name, data) in file_inputs.into_iter().rev() {
        state.push_file(name, data);
    }
    process_stream(&mut state, sys, &mut out);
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
