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

fn builtin_id_by_name(name: &[u8]) -> Option<u8> {
    BUILTINS.iter().find(|&&(n, _)| n == name).map(|&(_, id)| id)
}

fn builtin_name_by_id(id: u8) -> Option<&'static [u8]> {
    BUILTINS.iter().find(|&&(_, bid)| bid == id).map(|&(n, _)| n)
}

const DEFAULT_MACRO_SEQUENCE: &[u8] = br"\$\({[^}]*}\|[0-9][0-9]+\)";

const DBG_A: u16 = 1 << 0;
const DBG_E: u16 = 1 << 1;
const DBG_Q: u16 = 1 << 2;
const DBG_T: u16 = 1 << 3;
const DBG_L: u16 = 1 << 4;
const DBG_F: u16 = 1 << 5;
const DBG_P: u16 = 1 << 6;
const DBG_I: u16 = 1 << 7;
const DBG_DEFAULT: u16 = DBG_A | DBG_E | DBG_Q;

fn apply_debug_flags(cur: u16, spec: &[u8], empty_val: u16) -> u16 {
    if spec.is_empty() {
        return empty_val;
    }
    let (mode, flags) = match spec[0] {
        b'+' => (1i8, &spec[1..]),
        b'-' => (-1i8, &spec[1..]),
        _ => (0i8, spec),
    };
    let mut mask = 0u16;
    for &b in flags {
        match b {
            b'a' => mask |= DBG_A,
            b'e' => mask |= DBG_E,
            b'q' => mask |= DBG_Q,
            b't' => mask |= DBG_T,
            b'l' => mask |= DBG_L,
            b'f' => mask |= DBG_F,
            b'p' => mask |= DBG_P,
            b'i' => mask |= DBG_I,
            b'V' => mask |= DBG_A | DBG_E | DBG_Q | DBG_T | DBG_L | DBG_F | DBG_P | DBG_I,
            _ => {}
        }
    }
    match mode {
        1 => cur | mask,
        -1 => cur & !mask,
        _ => mask,
    }
}

#[derive(Clone, Debug, Default)]
pub struct M4Options {
    pub program_name: Vec<u8>,
    pub prefix_builtins: bool,
    pub traditional: bool,
    pub fatal_warnings: bool,
    pub fatal_warnings_stop: bool,
    pub suppress_warnings: bool,
    pub synclines: bool,
    pub arglength: usize,
    pub nesting_limit: Option<usize>,
    pub word_regexp: Option<Vec<u8>>,
    pub warn_macro_sequence: Option<Vec<u8>>,
    pub regex_syntax: Option<RegexSyntax>,
    pub debug_file: Option<Option<Vec<u8>>>,
    pub freeze_state: Option<Vec<u8>>,
    pub reload_state: Option<Vec<u8>>,
    pub debug_specs: Vec<Vec<u8>>,
    pub include_dirs: Vec<Vec<u8>>,
    pub defines: Vec<(Vec<u8>, Vec<u8>)>,
    pub undefines: Vec<Vec<u8>>,
    pub traces: Vec<Vec<u8>>,
    pub virtual_root: Vec<u8>,
    pub virtual_files: &'static [(&'static [u8], &'static [u8])],
    pub disable_shell_builtins: bool,
    pub disable_file_builtins: bool,
}

#[derive(Clone)]
struct M4Arg {
    text: Vec<u8>,
    func: Option<u8>,
}

impl M4Arg {
    fn from_text(text: Vec<u8>) -> Self {
        Self { text, func: None }
    }
}

struct Chunk {
    bytes: Vec<u8>,
    pos: usize,
    file: Option<Vec<u8>>,
    orig_file: Vec<u8>,
    line: usize,
    pending_nl: bool,
    builtin_token: Option<u8>,
}

fn advance_file_slice(line: &mut usize, pending_nl: &mut bool, consumed: &[u8]) {
    if consumed.is_empty() {
        return;
    }
    if *pending_nl {
        *line += 1;
        *pending_nl = false;
    }
    let last_nl = consumed.last() == Some(&b'\n');
    let nls = consumed.iter().filter(|&&c| c == b'\n').count();
    if last_nl {
        *line += nls.saturating_sub(1);
        *pending_nl = true;
    } else {
        *line += nls;
    }
}

struct M4State {
    macros: BTreeMap<Vec<u8>, Vec<MacroDef>>,
    traced: BTreeMap<Vec<u8>, bool>,
    debug_flags: u16,
    trace_all: bool,
    fatal_warnings: bool,
    fatal_warnings_stop: bool,
    suppress_warnings: bool,
    traditional: bool,
    synclines: bool,
    arglength: usize,
    nesting_limit: usize,
    word_regexp: Option<CompiledRegex>,
    macro_sequence: Option<CompiledRegex>,
    regex_syntax: RegexSyntax,
    debug_file: Option<Option<Vec<u8>>>,
    debug_buf: Vec<u8>,
    pending_debug: Vec<Vec<u8>>,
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
    start_of_output_line: bool,
    output_current_line: i32,
    direct_stdout: bool,
    substitute_warned: bool,
    tmp_seq: u32,
    chunks: Vec<Chunk>,
    wraps: Vec<(Vec<u8>, usize, Vec<u8>)>,
    fallback_file: Vec<u8>,
    fallback_line: usize,
    call_file: Option<Vec<u8>>,
    call_line: Option<usize>,
    sysval: i32,
    regex_cache: BTreeMap<Vec<u8>, CompiledRegex>,
    disable_shell_builtins: bool,
    disable_file_builtins: bool,
    pending_builtin_token: Option<u8>,
}

impl M4State {
    fn is_builtin_disabled(&self, id: u8) -> bool {
        (self.disable_shell_builtins
            && matches!(
                id,
                B_SYSCMD | B_ESYSCMD | B_SYSVAL | B_MAKETEMP | B_MKSTEMP | B_DEBUGFILE
            ))
            || (self.disable_file_builtins && matches!(id, B_INCLUDE | B_SINCLUDE))
    }

    fn new(opts: &M4Options) -> Self {
        let mut debug_flags = DBG_DEFAULT;
        for spec in &opts.debug_specs {
            debug_flags = apply_debug_flags(debug_flags, spec, DBG_DEFAULT);
        }
        let regex_syntax = opts.regex_syntax.unwrap_or(RegexSyntax::GnuDefault);
        let word_regexp = opts.word_regexp.as_deref().and_then(|pat| {
            if pat.is_empty() || pat == b"[_a-zA-Z][_a-zA-Z0-9]*" {
                None
            } else {
                compile_regex(pat, regex_syntax).ok()
            }
        });
        let macro_sequence = opts.warn_macro_sequence.as_deref().and_then(|pat| {
            if pat.is_empty() {
                None
            } else {
                compile_regex(pat, regex_syntax).ok()
            }
        });
        let mut s = Self {
            macros: BTreeMap::new(),
            traced: BTreeMap::new(),
            debug_flags,
            trace_all: (debug_flags & DBG_T) != 0,
            fatal_warnings: opts.fatal_warnings,
            fatal_warnings_stop: opts.fatal_warnings_stop,
            suppress_warnings: opts.suppress_warnings,
            traditional: opts.traditional,
            synclines: opts.synclines,
            arglength: opts.arglength,
            nesting_limit: opts.nesting_limit.unwrap_or(1024),
            word_regexp,
            macro_sequence,
            regex_syntax,
            debug_file: opts.debug_file.clone(),
            debug_buf: Vec::new(),
            pending_debug: Vec::new(),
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
            start_of_output_line: true,
            output_current_line: -1,
            direct_stdout: false,
            substitute_warned: false,
            tmp_seq: 0,
            chunks: Vec::new(),
            wraps: Vec::new(),
            fallback_file: b"stdin".to_vec(),
            fallback_line: 1,
            call_file: None,
            call_line: None,
            sysval: 0,
            regex_cache: BTreeMap::new(),
            disable_shell_builtins: opts.disable_shell_builtins,
            disable_file_builtins: opts.disable_file_builtins,
            pending_builtin_token: None,
        };
        for &(name, id) in BUILTINS {
            if s.is_builtin_disabled(id) {
                continue;
            }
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
            if ch.pos < ch.bytes.len() {
                return ch.orig_file.as_slice();
            }
        }
        &self.fallback_file
    }

    fn current_line(&self) -> usize {
        if let Some(l) = self.call_line {
            return l;
        }
        for ch in self.chunks.iter().rev() {
            if ch.pos < ch.bytes.len() {
                return ch.line;
            }
        }
        self.fallback_line
    }

    fn current_file_line(&self) -> (Vec<u8>, usize) {
        (self.current_file().to_vec(), self.current_line())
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

    fn warn_at(&mut self, sys: &mut dyn Sys, file: &[u8], line_no: usize, msg: &[u8]) {
        let _ = self.suppress_warnings;
        let mut line = Vec::new();
        line.extend_from_slice(b"m4:");
        line.extend_from_slice(file);
        line.extend_from_slice(format!(":{line_no}: ").as_bytes());
        line.extend_from_slice(msg);
        line.push(b'\n');
        emit_stderr(sys, &line);
        if self.fatal_warnings && self.warning_exit.is_none() {
            self.warning_exit = Some(1);
        }
        if self.fatal_warnings_stop && self.exit_requested.is_none() {
            self.exit_requested = Some(1);
        }
    }

    fn warn(&mut self, sys: &mut dyn Sys, msg: &[u8]) {
        let (f, l) = self.current_file_line();
        self.warn_at(sys, &f, l, msg);
    }

    fn check_macro_sequence(&mut self, sys: &mut dyn Sys, name: &[u8], text: &[u8]) {
        let Some(re) = self.macro_sequence.clone() else {
            return;
        };
        let mut off = 0usize;
        while off <= text.len() {
            let Some((s, e, _)) = re.find_next_captures(text, off, true) else {
                break;
            };
            if s == e {
                off += 1;
                continue;
            }
            let seq = String::from_utf8_lossy(&text[s..e]);
            let nm = String::from_utf8_lossy(name);
            let msg = format!("Warning: definition of `{nm}' contains sequence `{seq}'");
            self.warn(sys, msg.as_bytes());
            off = e;
        }
    }

    fn flush_debug_file(&mut self, sys: &mut dyn Sys) {
        self.flush_pending_debug(sys);
        if self.debug_buf.is_empty() {
            return;
        }
        if let Some(Some(ref path)) = self.debug_file {
            if let Ok(fd) = sys.open_write_target(path, true) {
                let _ = sys.write_fd(fd, &self.debug_buf);
                let _ = sys.close_fd(fd);
            }
        }
        self.debug_buf.clear();
    }

    fn flush_pending_debug(&mut self, sys: &mut dyn Sys) {
        if self.pending_debug.is_empty() {
            return;
        }
        let msgs = core::mem::take(&mut self.pending_debug);
        for m in msgs {
            self.emit_debug(sys, &m);
        }
    }

    fn emit_debug(&mut self, sys: &mut dyn Sys, bytes: &[u8]) {
        match &self.debug_file {
            None => emit_stderr(sys, bytes),
            Some(None) => {}
            Some(Some(_)) => self.debug_buf.extend_from_slice(bytes),
        }
    }

    fn debug_msg(&mut self, sys: &mut dyn Sys, bytes: &[u8]) {
        let mut line = b"m4debug: ".to_vec();
        line.extend_from_slice(bytes);
        line.push(b'\n');
        self.emit_debug(sys, &line);
    }

    fn emit_raw_bytes(&mut self, out: &mut Vec<u8>, bytes: &[u8]) {
        if self.cur_div < 0 || bytes.is_empty() {
            return;
        }
        if self.cur_div == 0 {
            out.extend_from_slice(bytes);
        } else {
            self.diversions
                .entry(self.cur_div)
                .or_default()
                .extend_from_slice(bytes);
        }
    }

    fn emit_bytes_at(&mut self, out: &mut Vec<u8>, bytes: &[u8], tok_file: &[u8], tok_line: usize) {
        if self.cur_div < 0 || bytes.is_empty() {
            return;
        }
        if !self.synclines {
            self.emit_raw_bytes(out, bytes);
            return;
        }
        let mut emitted = Vec::new();
        if self.start_of_output_line {
            self.start_of_output_line = false;
            self.output_current_line += 1;
            if self.output_current_line != tok_line as i32 {
                emitted.extend_from_slice(format!("#line {tok_line}").as_bytes());
                if self.output_current_line < 1 && !tok_file.is_empty() {
                    emitted.extend_from_slice(b" \"");
                    emitted.extend_from_slice(tok_file);
                    emitted.push(b'"');
                }
                emitted.push(b'\n');
                self.output_current_line = tok_line as i32;
            }
        }
        for &ch in bytes {
            if self.start_of_output_line {
                self.start_of_output_line = false;
                self.output_current_line += 1;
            }
            emitted.push(ch);
            if ch == b'\n' {
                self.start_of_output_line = true;
            }
        }
        self.emit_raw_bytes(out, &emitted);
    }

    fn emit_bytes(&mut self, out: &mut Vec<u8>, bytes: &[u8]) {
        let (f, l) = self.current_file_line();
        self.emit_bytes_at(out, bytes, &f, l);
    }

    fn push_builtin_token(&mut self, bid: u8, file: Vec<u8>, line: usize) {
        self.chunks.push(Chunk {
            bytes: Vec::new(),
            pos: 0,
            file: None,
            orig_file: file,
            line,
            pending_nl: false,
            builtin_token: Some(bid),
        });
    }

    fn take_builtin_token(&mut self) -> Option<u8> {
        self.pop_finished();
        if self.chunks.last().and_then(|c| c.builtin_token).is_some() {
            return self.chunks.pop().and_then(|c| c.builtin_token);
        }
        None
    }

    fn push_text_at(&mut self, bytes: Vec<u8>, file: Vec<u8>, line: usize) {
        if !bytes.is_empty() {
            // Tail-call optimization: drop already-consumed string chunks.
            while let Some(top) = self.chunks.last() {
                if top.file.is_none() && top.builtin_token.is_none() && top.pos >= top.bytes.len() {
                    self.chunks.pop();
                } else {
                    break;
                }
            }
            self.chunks.push(Chunk {
                bytes,
                pos: 0,
                file: None,
                orig_file: file,
                line,
                pending_nl: false,
                builtin_token: None,
            });
        }
    }

    fn push_file(&mut self, file: Vec<u8>, bytes: Vec<u8>) {
        if (self.debug_flags & DBG_I) != 0 {
            let mut m = b"m4debug: input read from ".to_vec();
            m.extend_from_slice(&file);
            m.push(b'\n');
            self.pending_debug.push(m);
        }
        self.output_current_line = -1;
        self.fallback_file = file.clone();
        self.fallback_line = 1;
        if !bytes.is_empty() {
            self.chunks.push(Chunk {
                bytes,
                pos: 0,
                file: Some(file.clone()),
                orig_file: file,
                line: 1,
                pending_nl: false,
                builtin_token: None,
            });
        } else if (self.debug_flags & DBG_I) != 0 {
            let mut m = b"m4debug: ".to_vec();
            if let Some(prev) = self.chunks.iter().rev().find(|c| c.pos < c.bytes.len()) {
                m.extend_from_slice(b"input reverted to ");
                m.extend_from_slice(&prev.orig_file);
                m.extend_from_slice(format!(", line {}", prev.line).as_bytes());
            } else {
                m.extend_from_slice(b"input exhausted");
            }
            m.push(b'\n');
            self.pending_debug.push(m);
        }
    }

    fn pop_finished(&mut self) {
        while let Some(top) = self.chunks.last() {
            if top.builtin_token.is_none() && top.pos >= top.bytes.len() {
                if let Some(done) = self.chunks.pop() {
                    if let Some(f) = done.file {
                        self.fallback_file = f;
                        self.fallback_line = done.line;
                        self.output_current_line = -1;
                        if (self.debug_flags & DBG_I) != 0 {
                            let mut m = b"m4debug: ".to_vec();
                            if let Some(prev) =
                                self.chunks.iter().rev().find(|c| c.pos < c.bytes.len())
                            {
                                m.extend_from_slice(b"input reverted to ");
                                m.extend_from_slice(&prev.orig_file);
                                m.extend_from_slice(format!(", line {}", prev.line).as_bytes());
                            } else {
                                m.extend_from_slice(b"input exhausted");
                            }
                            m.push(b'\n');
                            self.pending_debug.push(m);
                        }
                    }
                }
            } else {
                break;
            }
        }
    }

    fn peek_byte(&mut self) -> Option<u8> {
        self.pop_finished();
        self.chunks.last().and_then(|c| c.bytes.get(c.pos).copied())
    }

    fn next_byte(&mut self) -> Option<u8> {
        self.pop_finished();
        let top = self.chunks.last_mut()?;
        if top.builtin_token.is_some() {
            return None;
        }
        let b = *top.bytes.get(top.pos)?;
        top.pos += 1;
        if top.file.is_some() {
            if top.pending_nl {
                top.line += 1;
                top.pending_nl = false;
            }
            if b == b'\n' {
                top.pending_nl = true;
            }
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
        if top.builtin_token.is_some() {
            return false;
        }
        if top.pos + tok.len() <= top.bytes.len() {
            return &top.bytes[top.pos..top.pos + tok.len()] == tok;
        }
        // Slow path across chunk boundaries.
        let mut matched = 0usize;
        for ch in self.chunks.iter().rev() {
            if ch.builtin_token.is_some() {
                return false;
            }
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

    fn peek_window(&mut self, max_len: usize) -> Vec<u8> {
        self.pop_finished();
        let mut buf = Vec::new();
        for ch in self.chunks.iter().rev() {
            let rem = &ch.bytes[ch.pos..];
            let need = max_len.saturating_sub(buf.len());
            if need == 0 {
                break;
            }
            let take = rem.len().min(need);
            buf.extend_from_slice(&rem[..take]);
        }
        buf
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

fn scan_quoted_stream(state: &mut M4State, sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if state.lquote.len() == 1 && state.rquote.len() == 1 && state.lquote[0] != state.rquote[0] {
        let lq0 = state.lquote[0];
        let rq0 = state.rquote[0];
        state.next_byte();
        let (start_file, start_line) = state.current_file_line();
        let mut nest = 1usize;
        while nest > 0 {
            state.pop_finished();
            let Some(top) = state.chunks.last_mut() else {
                break;
            };
            let rem = &top.bytes[top.pos..];
            if let Some(rel) = rem.iter().position(|&c| c == lq0 || c == rq0) {
                let take = &rem[..=rel];
                let delim = rem[rel];
                if top.file.is_some() {
                    advance_file_slice(&mut top.line, &mut top.pending_nl, take);
                }
                out.extend_from_slice(&rem[..rel]);
                top.pos += rel + 1;
                if delim == rq0 {
                    nest -= 1;
                    if nest == 0 {
                        return Some(out);
                    }
                    out.push(rq0);
                } else {
                    nest += 1;
                    out.push(lq0);
                }
            } else {
                if top.file.is_some() {
                    advance_file_slice(&mut top.line, &mut top.pending_nl, rem);
                }
                out.extend_from_slice(rem);
                top.pos = top.bytes.len();
            }
        }
        let mut msg = b"m4:".to_vec();
        msg.extend_from_slice(&start_file);
        msg.extend_from_slice(
            format!(":{start_line}: ERROR: end of file in string\n").as_bytes(),
        );
        emit_stderr(sys, &msg);
        state.exit_requested = Some(1);
        return None;
    }
    let lq = state.lquote.clone();
    let rq = state.rquote.clone();
    state.consume_n(lq.len(), None);
    let (start_file, start_line) = state.current_file_line();
    let mut nest = 1usize;
    while state.peek_byte().is_some() {
        if state.starts_at(&rq) {
            nest -= 1;
            if nest == 0 {
                state.consume_n(rq.len(), None);
                return Some(out);
            }
            state.consume_n(rq.len(), Some(&mut out));
        } else if state.starts_at(&lq) {
            nest += 1;
            state.consume_n(lq.len(), Some(&mut out));
        } else if let Some(b) = state.next_byte() {
            out.push(b);
        }
    }
    let mut msg = b"m4:".to_vec();
    msg.extend_from_slice(&start_file);
    msg.extend_from_slice(format!(":{start_line}: ERROR: end of file in string\n").as_bytes());
    emit_stderr(sys, &msg);
    state.exit_requested = Some(1);
    None
}

fn scan_comment_stream(state: &mut M4State, sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let bcom = state.bcom.clone();
    let mut buf = Vec::new();
    state.consume_n(bcom.len(), Some(&mut buf));
    let (start_file, start_line) = state.current_file_line();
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
                    advance_file_slice(&mut top.line, &mut top.pending_nl, take);
                }
                buf.extend_from_slice(take);
                top.pos += rel + 1;
                return Some(buf);
            } else {
                if top.file.is_some() {
                    advance_file_slice(&mut top.line, &mut top.pending_nl, rem);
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
    msg.extend_from_slice(&start_file);
    msg.extend_from_slice(format!(":{start_line}: ERROR: end of file in comment\n").as_bytes());
    emit_stderr(sys, &msg);
    state.exit_requested = Some(1);
    None
}

fn try_scan_word_regexp(state: &mut M4State) -> Option<(Vec<u8>, Vec<u8>)> {
    let re = state.word_regexp.as_ref()?.clone();
    let view = state.peek_window(512);
    if view.is_empty() {
        return None;
    }
    let (mlen, g1) = re.match_anchored_expr(&view)?;
    if mlen == 0 {
        return None;
    }
    let orig = view[..mlen].to_vec();
    state.consume_n(mlen, None);
    let key = if let Some((gs, ge)) = g1 {
        if ge <= mlen && gs <= ge {
            orig[gs..ge].to_vec()
        } else {
            orig.clone()
        }
    } else {
        orig.clone()
    };
    Some((orig, key))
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
            if top.file.is_some() {
                advance_file_slice(
                    &mut top.line,
                    &mut top.pending_nl,
                    &top.bytes[top.pos..end],
                );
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
    groks_macro: bool,
) -> Option<Vec<M4Arg>> {
    if state.peek_byte() != Some(b'(') {
        return None;
    }
    state.next_byte();
    let (open_file, open_line) = state.current_file_line();
    let mut args = Vec::new();
    let mut cur = Vec::new();
    let mut arg_func: Option<u8> = None;
    let mut ident_buf = Vec::with_capacity(64);
    let mut paren_depth = 0usize;
    let mut leading_ws = true;
    loop {
        if state.exit_requested.is_some() {
            return None;
        }
        if let Some(bid) = state.take_builtin_token() {
            if groks_macro {
                if cur.is_empty() && arg_func.is_none() && paren_depth == 0 {
                    arg_func = Some(bid);
                    leading_ws = false;
                } else {
                    arg_func = None;
                    state.warn(sys, b"Warning: cannot concatenate builtin tokens");
                }
            }
            continue;
        }
        let Some(b) = state.peek_byte() else {
            break;
        };
        if leading_ws && (b == b' ' || b == b'\t' || b == b'\n' || b == b'\r') {
            state.next_byte();
            continue;
        }
        leading_ws = false;
        if state.starts_at_bcom() {
            if let Some(c) = scan_comment_stream(state, sys) {
                cur.extend_from_slice(&c);
                continue;
            }
            return None;
        }
        if state.word_regexp.is_some() {
            if let Some((orig, key)) = try_scan_word_regexp(state) {
                if state.macros.contains_key(key.as_slice()) {
                    expand_macro_invocation(state, sys, out, &key);
                    if state.exit_requested.is_some() {
                        return None;
                    }
                } else {
                    cur.extend_from_slice(&orig);
                }
                continue;
            }
        } else if is_ident_start(b) {
            scan_ident_into(state, &mut ident_buf);
            if state.macros.contains_key(ident_buf.as_slice()) {
                expand_macro_invocation(state, sys, out, &ident_buf);
                if state.exit_requested.is_some() {
                    return None;
                }
            } else {
                cur.extend_from_slice(&ident_buf);
            }
            continue;
        }
        if state.starts_at_lquote() {
            let Some(q) = scan_quoted_stream(state, sys) else {
                return None;
            };
            cur.extend_from_slice(&q);
            continue;
        }
        if paren_depth == 0 && (b == b',' || b == b')') {
            let closing = b == b')';
            state.next_byte();
            if arg_func.is_some() && !cur.is_empty() {
                state.warn(sys, b"Warning: cannot concatenate builtin tokens");
                arg_func = None;
            }
            if let Some(bid) = arg_func.take() {
                args.push(M4Arg {
                    text: Vec::new(),
                    func: Some(bid),
                });
            } else {
                args.push(M4Arg::from_text(cur));
            }
            cur = Vec::new();
            if closing {
                return Some(args);
            }
            leading_ws = true;
            continue;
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
        if let Some(ch) = state.next_byte() {
            cur.push(ch);
        }
    }
    let mut msg = b"m4:".to_vec();
    msg.extend_from_slice(&open_file);
    msg.extend_from_slice(
        format!(":{open_line}: ERROR: end of file in argument list\n").as_bytes(),
    );
    emit_stderr(sys, &msg);
    state.exit_requested = Some(1);
    None
}

fn subst_user_macro(
    template: &[u8],
    name: &[u8],
    args: &[M4Arg],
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
                    out.extend_from_slice(&a.text);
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
                        out.extend_from_slice(&a.text);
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
                        out.extend_from_slice(&a.text);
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EvalErr {
    Ok,
    DivZero,
    ModZero,
    NegExp,
    Syntax,
    MissingRight,
    UnknownInput,
    ExcessInput,
    InvalidNumber,
    InvalidOperator,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EvalTok {
    Eot,
    Number(i32),
    BadNum,
    BadOp,
    Err,
    LeftP,
    RightP,
    LNot,
    Not,
    Plus,
    Minus,
    Times,
    Divide,
    Modulo,
    Exponent,
    LShift,
    RShift,
    Gt,
    Gteq,
    Ls,
    Lseq,
    Assign,
    Eq,
    NotEq,
    And,
    Xor,
    Or,
    LAnd,
    LOr,
}

impl EvalTok {
    fn prec(self) -> u8 {
        match self {
            EvalTok::LOr => 1,
            EvalTok::LAnd => 2,
            EvalTok::Or => 3,
            EvalTok::Xor => 4,
            EvalTok::And => 5,
            EvalTok::Assign | EvalTok::Eq | EvalTok::NotEq => 6,
            EvalTok::Gt | EvalTok::Gteq | EvalTok::Ls | EvalTok::Lseq => 7,
            EvalTok::LShift | EvalTok::RShift => 8,
            EvalTok::Plus | EvalTok::Minus => 9,
            EvalTok::Times | EvalTok::Divide | EvalTok::Modulo => 10,
            EvalTok::Exponent => 11,
            _ => 0,
        }
    }
}

struct EvalParser<'a> {
    s: &'a [u8],
    i: usize,
    last_i: usize,
    warned_assign: bool,
}

impl<'a> EvalParser<'a> {
    fn new(s: &'a [u8]) -> Self {
        Self {
            s,
            i: 0,
            last_i: 0,
            warned_assign: false,
        }
    }

    fn lex(&mut self) -> EvalTok {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
        self.last_i = self.i;
        if self.i >= self.s.len() {
            return EvalTok::Eot;
        }
        if self.s[self.i].is_ascii_digit() {
            let base: u32;
            let mut seen_digit = false;
            if self.s[self.i] == b'0' {
                self.i += 1;
                match self.s.get(self.i).copied() {
                    Some(b'x' | b'X') => {
                        base = 16;
                        self.i += 1;
                    }
                    Some(b'b' | b'B') => {
                        base = 2;
                        self.i += 1;
                    }
                    Some(b'r' | b'R') => {
                        self.i += 1;
                        let mut b = 0u32;
                        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() && b <= 36 {
                            b = b * 10 + (self.s[self.i] - b'0') as u32;
                            self.i += 1;
                        }
                        if b == 0 || b > 36 || self.s.get(self.i) != Some(&b':') {
                            return EvalTok::BadNum;
                        }
                        self.i += 1;
                        base = b;
                    }
                    _ => {
                        base = 8;
                        seen_digit = true;
                    }
                }
            } else {
                base = 10;
            }
            let mut val: u32 = 0;
            while self.i < self.s.len() {
                let c = self.s[self.i];
                let digit = if c.is_ascii_digit() {
                    (c - b'0') as u32
                } else if c.is_ascii_lowercase() {
                    (c - b'a' + 10) as u32
                } else if c.is_ascii_uppercase() {
                    (c - b'A' + 10) as u32
                } else {
                    break;
                };
                if base == 1 {
                    if digit == 1 {
                        val = val.wrapping_add(1);
                    } else if digit == 0 && val == 0 {
                        // Ignore leading zeros in radix 1.
                    } else {
                        return EvalTok::BadNum;
                    }
                } else if digit >= base {
                    return EvalTok::BadNum;
                } else {
                    val = val.wrapping_mul(base).wrapping_add(digit);
                }
                self.i += 1;
                seen_digit = true;
            }
            if !seen_digit {
                return EvalTok::BadNum;
            }
            return EvalTok::Number(val as i32);
        }

        let b = self.s[self.i];
        self.i += 1;
        let nxt = self.s.get(self.i).copied();
        match b {
            b'+' => {
                if matches!(nxt, Some(b'+' | b'=')) {
                    EvalTok::BadOp
                } else {
                    EvalTok::Plus
                }
            }
            b'-' => {
                if matches!(nxt, Some(b'-' | b'=')) {
                    EvalTok::BadOp
                } else {
                    EvalTok::Minus
                }
            }
            b'*' => {
                if nxt == Some(b'*') {
                    self.i += 1;
                    EvalTok::Exponent
                } else if nxt == Some(b'=') {
                    EvalTok::BadOp
                } else {
                    EvalTok::Times
                }
            }
            b'/' => {
                if nxt == Some(b'=') {
                    EvalTok::BadOp
                } else {
                    EvalTok::Divide
                }
            }
            b'%' => {
                if nxt == Some(b'=') {
                    EvalTok::BadOp
                } else {
                    EvalTok::Modulo
                }
            }
            b'=' => {
                if nxt == Some(b'=') {
                    self.i += 1;
                    EvalTok::Eq
                } else {
                    EvalTok::Assign
                }
            }
            b'!' => {
                if nxt == Some(b'=') {
                    self.i += 1;
                    EvalTok::NotEq
                } else {
                    EvalTok::LNot
                }
            }
            b'>' => {
                if nxt == Some(b'=') {
                    self.i += 1;
                    EvalTok::Gteq
                } else if nxt == Some(b'>') {
                    self.i += 1;
                    if self.s.get(self.i) == Some(&b'=') {
                        EvalTok::BadOp
                    } else {
                        EvalTok::RShift
                    }
                } else {
                    EvalTok::Gt
                }
            }
            b'<' => {
                if nxt == Some(b'=') {
                    self.i += 1;
                    EvalTok::Lseq
                } else if nxt == Some(b'<') {
                    self.i += 1;
                    if self.s.get(self.i) == Some(&b'=') {
                        EvalTok::BadOp
                    } else {
                        EvalTok::LShift
                    }
                } else {
                    EvalTok::Ls
                }
            }
            b'^' => {
                if nxt == Some(b'=') {
                    EvalTok::BadOp
                } else {
                    EvalTok::Xor
                }
            }
            b'~' => EvalTok::Not,
            b'&' => {
                if nxt == Some(b'&') {
                    self.i += 1;
                    EvalTok::LAnd
                } else if nxt == Some(b'=') {
                    EvalTok::BadOp
                } else {
                    EvalTok::And
                }
            }
            b'|' => {
                if nxt == Some(b'|') {
                    self.i += 1;
                    EvalTok::LOr
                } else if nxt == Some(b'=') {
                    EvalTok::BadOp
                } else {
                    EvalTok::Or
                }
            }
            b'(' => EvalTok::LeftP,
            b')' => EvalTok::RightP,
            _ => EvalTok::Err,
        }
    }

    fn undo(&mut self) {
        self.i = self.last_i;
    }

    fn primary(&mut self) -> (EvalErr, i32) {
        match self.lex() {
            EvalTok::Number(n) => (EvalErr::Ok, n),
            EvalTok::LeftP => {
                let (e0, mut v) = self.primary();
                let e1 = self.parse_expr(&mut v, e0, 1);
                if e1 >= EvalErr::Syntax {
                    return (e1, v);
                }
                match self.lex() {
                    EvalTok::Err => (EvalErr::UnknownInput, v),
                    EvalTok::BadNum => (EvalErr::InvalidNumber, v),
                    EvalTok::BadOp => (EvalErr::InvalidOperator, v),
                    EvalTok::RightP => (e1, v),
                    _ => (EvalErr::MissingRight, v),
                }
            }
            EvalTok::Plus => self.primary(),
            EvalTok::Minus => {
                let (e, v) = self.primary();
                (e, v.wrapping_neg())
            }
            EvalTok::Not => {
                let (e, v) = self.primary();
                (e, !v)
            }
            EvalTok::LNot => {
                let (e, v) = self.primary();
                (e, i32::from(v == 0))
            }
            EvalTok::Err => (EvalErr::UnknownInput, 0),
            EvalTok::BadNum => (EvalErr::InvalidNumber, 0),
            EvalTok::BadOp => (EvalErr::InvalidOperator, 0),
            _ => (EvalErr::Syntax, 0),
        }
    }

    fn parse_expr(&mut self, v1: &mut i32, mut er: EvalErr, min_prec: u8) -> EvalErr {
        if er >= EvalErr::Syntax {
            return er;
        }
        let mut et = self.lex();
        while et.prec() >= min_prec {
            let op = et;
            let op_prec = op.prec();
            let (mut er2, mut v2) = self.primary();
            if er2 >= EvalErr::Syntax {
                return er2;
            }
            let mut next_et = self.lex();
            while next_et.prec() > op_prec || (next_et == EvalTok::Exponent && op == EvalTok::Exponent)
            {
                self.undo();
                er2 = self.parse_expr(&mut v2, er2, next_et.prec());
                if er2 >= EvalErr::Syntax {
                    return er2;
                }
                next_et = self.lex();
            }
            et = next_et;
            if er2 != EvalErr::Ok {
                match op {
                    EvalTok::LAnd if *v1 == 0 => {
                        er2 = EvalErr::Ok;
                    }
                    EvalTok::LOr if *v1 != 0 => {
                        er2 = EvalErr::Ok;
                    }
                    _ => {
                        if er == EvalErr::Ok {
                            er = er2;
                        }
                        continue;
                    }
                }
            }
            match op {
                EvalTok::Exponent => {
                    if v2 < 0 {
                        if er == EvalErr::Ok {
                            er = EvalErr::NegExp;
                        }
                    } else if *v1 == 0 && v2 == 0 {
                        if er == EvalErr::Ok {
                            er = EvalErr::DivZero;
                        }
                    } else {
                        *v1 = v1.wrapping_pow(v2 as u32);
                    }
                }
                EvalTok::Times => *v1 = v1.wrapping_mul(v2),
                EvalTok::Divide => {
                    if v2 == 0 {
                        if er == EvalErr::Ok {
                            er = EvalErr::DivZero;
                        }
                    } else {
                        *v1 = v1.wrapping_div(v2);
                    }
                }
                EvalTok::Modulo => {
                    if v2 == 0 {
                        if er == EvalErr::Ok {
                            er = EvalErr::ModZero;
                        }
                    } else {
                        *v1 = v1.wrapping_rem(v2);
                    }
                }
                EvalTok::Plus => *v1 = v1.wrapping_add(v2),
                EvalTok::Minus => *v1 = v1.wrapping_sub(v2),
                EvalTok::LShift => *v1 = v1.wrapping_shl((v2 as u32) & 0x1f),
                EvalTok::RShift => *v1 = v1.wrapping_shr((v2 as u32) & 0x1f),
                EvalTok::Gt => *v1 = i32::from(*v1 > v2),
                EvalTok::Gteq => *v1 = i32::from(*v1 >= v2),
                EvalTok::Ls => *v1 = i32::from(*v1 < v2),
                EvalTok::Lseq => *v1 = i32::from(*v1 <= v2),
                EvalTok::Assign => {
                    self.warned_assign = true;
                    *v1 = i32::from(*v1 == v2);
                }
                EvalTok::Eq => *v1 = i32::from(*v1 == v2),
                EvalTok::NotEq => *v1 = i32::from(*v1 != v2),
                EvalTok::And => *v1 &= v2,
                EvalTok::Xor => *v1 ^= v2,
                EvalTok::Or => *v1 |= v2,
                EvalTok::LAnd => *v1 = i32::from(*v1 != 0 && v2 != 0),
                EvalTok::LOr => *v1 = i32::from(*v1 != 0 || v2 != 0),
                _ => return EvalErr::Syntax,
            }
            if er == EvalErr::Ok {
                er = er2;
            }
        }
        self.undo();
        er
    }

    fn parse(&mut self) -> (EvalErr, i32) {
        let (e0, mut val) = self.primary();
        let mut err = self.parse_expr(&mut val, e0, 1);
        if err == EvalErr::Ok {
            let trail = self.lex();
            if trail != EvalTok::Eot {
                err = match trail {
                    EvalTok::BadNum => EvalErr::InvalidNumber,
                    EvalTok::BadOp => EvalErr::InvalidOperator,
                    _ => EvalErr::ExcessInput,
                };
            }
        }
        (err, val)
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
        digits.resize(min_width.saturating_sub(mag as usize), b'0');
        digits.resize(digits.len() + mag.min(4096) as usize, b'1');
        if neg {
            digits.insert(0, b'-');
        }
        return digits;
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
    let mut from: Option<u8> = None;
    let mut i = 0usize;
    while i < s.len() {
        let ch = s[i];
        if ch == b'-' {
            if let Some(prev) = from {
                if i + 1 >= s.len() {
                    out.push(b'-');
                    break;
                }
                i += 1;
                let to = s[i];
                if prev <= to {
                    for c in prev.saturating_add(1)..=to {
                        out.push(c);
                    }
                } else {
                    let mut c = prev;
                    while c > to {
                        c -= 1;
                        out.push(c);
                    }
                }
                from = Some(to);
                i += 1;
                continue;
            }
        }
        out.push(ch);
        from = Some(ch);
        i += 1;
    }
    out
}

fn expand_replacement(
    state: &mut M4State,
    sys: &mut dyn Sys,
    repl: &[u8],
    hay: &[u8],
    groups: &[Option<(usize, usize)>],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < repl.len() {
        if repl[i] == b'\\' {
            if i + 1 >= repl.len() {
                state.warn(sys, b"Warning: trailing \\ ignored in replacement");
                break;
            }
            let nxt = repl[i + 1];
            match nxt {
                b'0' => {
                    if !state.substitute_warned {
                        state.warn(
                            sys,
                            b"Warning: \\0 will disappear, use \\& instead in replacements",
                        );
                        state.substitute_warned = true;
                    }
                    if let Some(Some((a, b))) = groups.first() {
                        out.extend_from_slice(&hay[*a..*b]);
                    }
                }
                b'&' => {
                    if let Some(Some((a, b))) = groups.first() {
                        out.extend_from_slice(&hay[*a..*b]);
                    }
                }
                b'1'..=b'9' => {
                    let g = (nxt - b'0') as usize;
                    if g >= groups.len() {
                        let msg = format!("Warning: sub-expression {g} not present");
                        state.warn(sys, msg.as_bytes());
                    } else if let Some(Some((a, b))) = groups.get(g) {
                        out.extend_from_slice(&hay[*a..*b]);
                    }
                }
                other => {
                    out.push(other);
                }
            }
            i += 2;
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

fn open_with_search(
    sys: &mut dyn Sys,
    state: &mut M4State,
    req: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    match read_m4_path(sys, state, req) {
        Ok(d) => Ok((req.to_vec(), d)),
        Err(first_err) => {
            if !req.starts_with(b"/") {
                for dir in state.include_dirs.clone() {
                    let mut p = dir;
                    if !p.ends_with(b"/") {
                        p.push(b'/');
                    }
                    p.extend_from_slice(req);
                    if let Ok(d) = read_m4_path(sys, state, &p) {
                        if (state.debug_flags & DBG_P) != 0 {
                            let msg = format!(
                                "path search for `{}' found `{}'",
                                String::from_utf8_lossy(req),
                                String::from_utf8_lossy(&p)
                            );
                            state.debug_msg(sys, msg.as_bytes());
                        }
                        return Ok((p, d));
                    }
                }
            }
            Err(first_err)
        }
    }
}

fn errno_msg(err: i32) -> &'static [u8] {
    match err {
        2 => b"No such file or directory",
        13 => b"Permission denied",
        17 => b"File exists",
        20 => b"Not a directory",
        21 => b"Is a directory",
        22 => b"Invalid argument",
        _ => b"Input/output error",
    }
}

fn pow2_f64(exp: i32) -> f64 {
    let mut res = 1.0_f64;
    if exp >= 0 {
        for _ in 0..exp.min(1024) {
            res *= 2.0;
        }
    } else {
        for _ in 0..(-exp).min(1080) {
            res *= 0.5;
        }
    }
    res
}

fn parse_m4_f64(s: &[u8]) -> Option<f64> {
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
    let lower = rest.to_ascii_lowercase();
    if lower == "inf" || lower == "infinity" {
        return Some(if neg { f64::NEG_INFINITY } else { f64::INFINITY });
    }
    if lower == "nan" {
        return Some(f64::NAN);
    }
    if let Some(hex_body) = lower.strip_prefix("0x") {
        let (mant_str, exp_part) = match hex_body.find('p') {
            Some(p) => (&hex_body[..p], Some(&hex_body[p + 1..])),
            None => (hex_body, None),
        };
        let mut mant: u64 = 0;
        let mut frac_nibbles = 0i32;
        let mut seen_dot = false;
        let mut seen_digit = false;
        for b in mant_str.bytes() {
            if b == b'.' && !seen_dot {
                seen_dot = true;
                continue;
            }
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u64,
                b'a'..=b'f' => (b - b'a' + 10) as u64,
                _ => return None,
            };
            seen_digit = true;
            if mant < (1u64 << 59) {
                mant = (mant << 4) | d;
                if seen_dot {
                    frac_nibbles += 1;
                }
            } else if !seen_dot {
                frac_nibbles -= 1;
            }
        }
        if !seen_digit {
            return None;
        }
        let exp2 = if let Some(ep) = exp_part {
            ep.parse::<i32>().ok()?
        } else {
            0
        };
        let v = (mant as f64) * pow2_f64(exp2 - frac_nibbles * 4);
        return Some(if neg { -v } else { v });
    }
    t.parse::<f64>().ok()
}

fn format_hex_float(ax: f64, prec: Option<usize>, alt_form: bool, upper: bool) -> Vec<u8> {
    let bits = ax.to_bits();
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let (lead, exp2) = if exp_bits == 0 {
        if frac == 0 {
            (0u8, 0i32)
        } else {
            (0u8, -1022i32)
        }
    } else {
        (1u8, exp_bits - 1023)
    };
    let mut nibs = [0u8; 13];
    for idx in 0..13 {
        nibs[idx] = ((frac >> (48 - idx * 4)) & 0xf) as u8;
    }
    let mut lead_val = lead;
    let mut nib_len = if let Some(p) = prec {
        let p_clamp = p.min(13);
        if p_clamp < 13 && nibs[p_clamp] >= 8 {
            let mut carry = 1u8;
            let mut k = p_clamp;
            while k > 0 && carry > 0 {
                k -= 1;
                let s = nibs[k] + carry;
                nibs[k] = s & 0xf;
                carry = s >> 4;
            }
            if carry > 0 {
                lead_val += 1;
            }
        }
        p
    } else {
        let mut last = 13usize;
        while last > 0 && nibs[last - 1] == 0 {
            last -= 1;
        }
        last
    };
    let mut out = Vec::new();
    out.extend_from_slice(if upper { b"0X" } else { b"0x" });
    out.push(b'0' + lead_val);
    if nib_len > 0 || alt_form {
        out.push(b'.');
        let digits = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
        for idx in 0..nib_len {
            let d = if idx < 13 { nibs[idx] } else { 0 };
            out.push(digits[d as usize]);
        }
        let _ = &mut nib_len;
    }
    out.push(if upper { b'P' } else { b'p' });
    out.extend_from_slice(format!("{exp2:+}").as_bytes());
    out
}

fn format_exp_float(ax: f64, prec: usize, alt_form: bool, upper: bool, trim_g: bool) -> Vec<u8> {
    let raw = if upper {
        format!("{ax:.prec$E}")
    } else {
        format!("{ax:.prec$e}")
    };
    let e_ch = if upper { 'E' } else { 'e' };
    if let Some((mant, exp_s)) = raw.split_once(e_ch) {
        let exp_val = exp_s.parse::<i32>().unwrap_or(0);
        let mut m = mant.as_bytes().to_vec();
        if trim_g && !alt_form && m.contains(&b'.') {
            while m.last() == Some(&b'0') {
                m.pop();
            }
            if m.last() == Some(&b'.') {
                m.pop();
            }
        } else if alt_form && !m.contains(&b'.') {
            m.push(b'.');
        }
        m.push(if upper { b'E' } else { b'e' });
        let sign = if exp_val < 0 { b'-' } else { b'+' };
        m.push(sign);
        m.extend_from_slice(format!("{:02}", exp_val.abs()).as_bytes());
        m
    } else {
        raw.into_bytes()
    }
}

fn format_m4(state: &mut M4State, sys: &mut dyn Sys, fmt: &[u8], args: &[M4Arg]) -> Vec<u8> {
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
            let wv = args
                .get(arg_idx)
                .and_then(|v| parse_m4_i32(&v.text))
                .unwrap_or(0);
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
                let pv = args
                    .get(arg_idx)
                    .and_then(|v| parse_m4_i32(&v.text))
                    .unwrap_or(0);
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
        if j < fmt.len() && (fmt[j] == b'l' || fmt[j] == b'h') {
            j += 1;
            if j < fmt.len() && fmt[j] == b'h' && fmt[j - 1] == b'h' {
                j += 1;
            }
        }
        if j >= fmt.len() {
            let msg = format!(
                "Warning: unrecognized specifier in `{}'",
                String::from_utf8_lossy(fmt)
            );
            state.warn(sys, msg.as_bytes());
            break;
        }
        let spec = fmt[j];
        if !matches!(
            spec,
            b's' | b'c'
                | b'd'
                | b'i'
                | b'u'
                | b'x'
                | b'X'
                | b'o'
                | b'f'
                | b'F'
                | b'e'
                | b'E'
                | b'g'
                | b'G'
                | b'a'
                | b'A'
        ) {
            let msg = format!(
                "Warning: unrecognized specifier in `{}'",
                String::from_utf8_lossy(fmt)
            );
            state.warn(sys, msg.as_bytes());
            i = j + 1;
            continue;
        }
        let val = args.get(arg_idx).map(|v| v.text.as_slice()).unwrap_or(b"");
        arg_idx += 1;
        let mut non_finite_float = false;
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
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                let x = parse_m4_f64(val).unwrap_or(0.0);
                let upper = matches!(spec, b'F' | b'E' | b'G' | b'A');
                let neg = x.is_sign_negative() && !x.is_nan();
                let ax = x.abs();
                let mut s = if x.is_nan() {
                    non_finite_float = true;
                    if upper { b"NAN".to_vec() } else { b"nan".to_vec() }
                } else if x.is_infinite() {
                    non_finite_float = true;
                    if upper { b"INF".to_vec() } else { b"inf".to_vec() }
                } else {
                    match spec {
                        b'f' | b'F' => {
                            let p = prec.unwrap_or(6);
                            let mut body = format!("{ax:.p$}").into_bytes();
                            if alt_form && !body.contains(&b'.') {
                                body.push(b'.');
                            }
                            body
                        }
                        b'e' | b'E' => format_exp_float(ax, prec.unwrap_or(6), alt_form, upper, false),
                        b'a' | b'A' => format_hex_float(ax, prec, alt_form, upper),
                        b'g' | b'G' => {
                            let p = prec.unwrap_or(6).max(1);
                            let exp10 = if ax == 0.0 {
                                0i32
                            } else {
                                let es = format!("{ax:.0e}");
                                es.split_once('e')
                                    .and_then(|(_, e)| e.parse::<i32>().ok())
                                    .unwrap_or(0)
                            };
                            if exp10 >= -4 && exp10 < p as i32 {
                                let fp = ((p as i32) - 1 - exp10).max(0) as usize;
                                let mut body = format!("{ax:.fp$}").into_bytes();
                                if !alt_form && body.contains(&b'.') {
                                    while body.last() == Some(&b'0') {
                                        body.pop();
                                    }
                                    if body.last() == Some(&b'.') {
                                        body.pop();
                                    }
                                } else if alt_form && !body.contains(&b'.') {
                                    body.push(b'.');
                                }
                                body
                            } else {
                                format_exp_float(ax, p - 1, alt_form, upper, true)
                            }
                        }
                        _ => Vec::new(),
                    }
                };
                if neg {
                    s.insert(0, b'-');
                } else if plus_sign {
                    s.insert(0, b'+');
                } else if space_sign {
                    s.insert(0, b' ');
                }
                s
            }
            _ => Vec::new(),
        };
        if rendered.len() < width {
            let pad = width - rendered.len();
            let int_or_float_no_prec = !matches!(spec, b's' | b'c')
                && (!matches!(spec, b'd' | b'i' | b'u' | b'x' | b'X' | b'o') || prec.is_none());
            let pad_ch = if zero_pad && !left_align && int_or_float_no_prec && !non_finite_float {
                b'0'
            } else {
                b' '
            };
            if left_align {
                out.extend_from_slice(&rendered);
                out.resize(out.len() + pad, b' ');
            } else if pad_ch == b'0'
                && rendered.first().is_some_and(|c| matches!(c, b'-' | b'+' | b' '))
            {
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

fn builtin_groks_macro(id: u8) -> bool {
    matches!(id, B_DEFINE | B_PUSHDEF | B_BUILTIN | B_INDIR)
}

fn bad_argc_check(
    state: &mut M4State,
    sys: &mut dyn Sys,
    name: &[u8],
    args_len: usize,
    min_args: usize,
    max_args: Option<usize>,
) -> bool {
    if min_args > 0 && args_len < min_args {
        if !state.suppress_warnings {
            let msg = format!(
                "Warning: too few arguments to builtin `{}'",
                String::from_utf8_lossy(name)
            );
            state.warn(sys, msg.as_bytes());
        }
        return true;
    }
    if let Some(mx) = max_args {
        if args_len > mx && !state.suppress_warnings {
            let msg = format!(
                "Warning: excess arguments to builtin `{}' ignored",
                String::from_utf8_lossy(name)
            );
            state.warn(sys, msg.as_bytes());
        }
    }
    false
}

fn parse_numeric_arg(state: &mut M4State, sys: &mut dyn Sys, macro_name: &[u8], arg: &[u8]) -> Option<i32> {
    if arg.is_empty() {
        let msg = format!(
            "empty string treated as 0 in builtin `{}'",
            String::from_utf8_lossy(macro_name)
        );
        state.warn(sys, msg.as_bytes());
        return Some(0);
    }
    let has_lead_ws = arg.first().is_some_and(|c| c.is_ascii_whitespace());
    let mut i = 0usize;
    while i < arg.len() && arg[i].is_ascii_whitespace() {
        i += 1;
    }
    let neg = match arg.get(i).copied() {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let d_start = i;
    let mut u: u64 = 0;
    let mut overflow = false;
    while i < arg.len() && arg[i].is_ascii_digit() {
        let d = (arg[i] - b'0') as u64;
        if let Some(next) = u.checked_mul(10).and_then(|v| v.checked_add(d)) {
            if next > (i64::MAX as u64) {
                overflow = true;
            }
            u = next;
        } else {
            overflow = true;
        }
        i += 1;
    }
    if i == d_start || i != arg.len() {
        let msg = format!(
            "non-numeric argument to builtin `{}'",
            String::from_utf8_lossy(macro_name)
        );
        state.warn(sys, msg.as_bytes());
        return None;
    }
    if has_lead_ws {
        let msg = format!(
            "leading whitespace ignored in builtin `{}'",
            String::from_utf8_lossy(macro_name)
        );
        state.warn(sys, msg.as_bytes());
    } else if overflow {
        let msg = format!(
            "numeric overflow detected in builtin `{}'",
            String::from_utf8_lossy(macro_name)
        );
        state.warn(sys, msg.as_bytes());
    }
    let v = if neg {
        (u as i64).wrapping_neg() as i32
    } else {
        (u as i64) as i32
    };
    Some(v)
}

fn parse_strict_dec_i32(arg: &[u8]) -> Option<i32> {
    if arg.is_empty() || arg.first().is_some_and(|c| c.is_ascii_whitespace()) {
        return None;
    }
    let mut i = 0usize;
    let neg = match arg.get(i).copied() {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    if i >= arg.len() {
        return None;
    }
    let mut v: i64 = 0;
    while i < arg.len() {
        let c = arg[i];
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.saturating_mul(10).saturating_add((c - b'0') as i64);
        i += 1;
    }
    Some(if neg { (-v) as i32 } else { v as i32 })
}

fn mkstemp_m4(
    state: &mut M4State,
    sys: &mut dyn Sys,
    me: &[u8],
    pattern: &[u8],
) -> Vec<u8> {
    let mut tmpl = pattern.to_vec();
    let mut xcount = 0usize;
    while xcount < 6 && xcount < tmpl.len() && tmpl[tmpl.len() - 1 - xcount] == b'X' {
        xcount += 1;
    }
    for _ in xcount..6 {
        tmpl.push(b'X');
    }
    let mut total_x = 0usize;
    while total_x < tmpl.len() && tmpl[tmpl.len() - 1 - total_x] == b'X' {
        total_x += 1;
    }
    let x_start = tmpl.len() - total_x;
    const ALPH: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let pid = (sys.getpid() as u32) as u64;
    let seq = state.tmp_seq as u64;
    state.tmp_seq = state.tmp_seq.wrapping_add(1);
    for attempt in 0u64..1024 {
        let mut seed = pid.wrapping_mul(1315423911) ^ seq.wrapping_mul(2654435761) ^ attempt;
        for pos in x_start..tmpl.len() {
            tmpl[pos] = ALPH[(seed % 62) as usize];
            seed = seed.wrapping_div(62).wrapping_add(attempt.wrapping_mul(17) + (pos as u64));
        }
        match sys.open_create_mode(&tmpl, 0o600, false, true) {
            Ok(fd) => {
                let _ = sys.close_fd(fd);
                let mut res = state.lquote.clone();
                res.extend_from_slice(&tmpl);
                res.extend_from_slice(&state.rquote);
                return res;
            }
            Err(17) => continue,
            Err(e) => {
                let msg = format!(
                    "{}: cannot create tempfile `{}': {}",
                    String::from_utf8_lossy(me),
                    String::from_utf8_lossy(pattern),
                    String::from_utf8_lossy(errno_msg(e))
                );
                state.warn(sys, msg.as_bytes());
                return Vec::new();
            }
        }
    }
    Vec::new()
}

fn eval_builtin(
    state: &mut M4State,
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
    id: u8,
    call_name: &[u8],
    args: &[M4Arg],
    has_paren: bool,
) -> (Vec<u8>, Option<(Vec<u8>, Vec<u8>)>) {
    if state.is_builtin_disabled(id) {
        let msg = format!(
            "Warning: {}: disabled builtin ignored",
            String::from_utf8_lossy(call_name)
        );
        state.warn(sys, msg.as_bytes());
        return (Vec::new(), None);
    }
    let a0 = args.first().map(|v| v.text.as_slice()).unwrap_or(b"");
    let a1 = args.get(1).map(|v| v.text.as_slice()).unwrap_or(b"");
    let a2 = args.get(2).map(|v| v.text.as_slice()).unwrap_or(b"");
    match id {
        B_DEFINE | B_PUSHDEF => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(2)) {
                return (Vec::new(), None);
            }
            if args.first().is_some_and(|a| a.func.is_some()) {
                let msg = format!(
                    "Warning: {}: invalid macro name ignored",
                    String::from_utf8_lossy(call_name)
                );
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            }
            let def = if args.len() < 2 {
                MacroDef::User(Vec::new())
            } else if let Some(bid) = args[1].func {
                MacroDef::Builtin(bid)
            } else {
                state.check_macro_sequence(sys, a0, a1);
                MacroDef::User(a1.to_vec())
            };
            if id == B_DEFINE {
                state.define(a0.to_vec(), def);
            } else {
                state.pushdef(a0.to_vec(), def);
            }
            (Vec::new(), None)
        }
        B_POPDEF => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            for a in args {
                state.popdef(&a.text);
            }
            (Vec::new(), None)
        }
        B_UNDEFINE => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            for a in args {
                state.macros.remove(&a.text);
            }
            (Vec::new(), None)
        }
        B_DEFN => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            let mut res = Vec::new();
            for a in args {
                if let Some(top) = state.macros.get(&a.text).and_then(|v| v.last()).cloned() {
                    match top {
                        MacroDef::User(u) => {
                            res.extend_from_slice(&state.lquote);
                            res.extend_from_slice(&u);
                            res.extend_from_slice(&state.rquote);
                        }
                        MacroDef::Builtin(bid) => {
                            if args.len() != 1 {
                                let msg = format!(
                                    "Warning: cannot concatenate builtin `{}'",
                                    String::from_utf8_lossy(&a.text)
                                );
                                state.warn(sys, msg.as_bytes());
                            } else if !state.is_builtin_disabled(bid) {
                                state.pending_builtin_token = Some(bid);
                            }
                        }
                    }
                }
            }
            (res, None)
        }
        B_IFDEF => {
            if bad_argc_check(state, sys, call_name, args.len(), 2, Some(3)) {
                return (Vec::new(), None);
            }
            if state.macros.contains_key(a0) {
                (a1.to_vec(), None)
            } else if args.len() >= 3 {
                (a2.to_vec(), None)
            } else {
                (Vec::new(), None)
            }
        }
        B_IFELSE => {
            if args.len() == 1 {
                return (Vec::new(), None);
            }
            if bad_argc_check(state, sys, call_name, args.len(), 3, None) {
                return (Vec::new(), None);
            }
            if args.len() % 3 == 2 && !state.suppress_warnings {
                let msg = format!(
                    "Warning: excess arguments to builtin `{}' ignored",
                    String::from_utf8_lossy(call_name)
                );
                state.warn(sys, msg.as_bytes());
            }
            let mut idx = 0usize;
            loop {
                if args[idx].text == args[idx + 1].text {
                    return (args[idx + 2].text.clone(), None);
                }
                let rem = args.len() - idx;
                match rem {
                    3 => return (Vec::new(), None),
                    4 | 5 => return (args[idx + 3].text.clone(), None),
                    _ => idx += 3,
                }
            }
        }
        B_DNL => {
            if has_paren && bad_argc_check(state, sys, call_name, args.len(), 0, Some(0)) {
                return (Vec::new(), None);
            }
            eat_to_newline(state, sys);
            (Vec::new(), None)
        }
        B_EVAL => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(3)) {
                return (Vec::new(), None);
            }
            let radix = if args.len() >= 2 && !a1.is_empty() {
                let Some(r) = parse_numeric_arg(state, sys, call_name, a1) else {
                    return (Vec::new(), None);
                };
                if !(1..=36).contains(&r) {
                    let msg = format!(
                        "radix {r} in builtin `{}' out of range",
                        String::from_utf8_lossy(call_name)
                    );
                    state.warn(sys, msg.as_bytes());
                    return (Vec::new(), None);
                }
                r as u32
            } else {
                10
            };
            let width = if args.len() >= 3 {
                let Some(w) = parse_numeric_arg(state, sys, call_name, a2) else {
                    return (Vec::new(), None);
                };
                if w < 0 {
                    let msg = format!(
                        "negative width to builtin `{}'",
                        String::from_utf8_lossy(call_name)
                    );
                    state.warn(sys, msg.as_bytes());
                    return (Vec::new(), None);
                }
                w as usize
            } else {
                0
            };
            if a0.is_empty() {
                let msg = format!(
                    "empty string treated as 0 in builtin `{}'",
                    String::from_utf8_lossy(call_name)
                );
                state.warn(sys, msg.as_bytes());
                return (format_radix_i32(0, radix, width), None);
            }
            let mut p = EvalParser::new(a0);
            let (err, v) = p.parse();
            if p.warned_assign {
                state.warn(
                    sys,
                    b"Warning: recommend ==, not =, for equality operator",
                );
            }
            match err {
                EvalErr::Ok => (format_radix_i32(v, radix, width), None),
                other => {
                    let expr_s = String::from_utf8_lossy(a0);
                    let msg = match other {
                        EvalErr::MissingRight => format!(
                            "bad expression in eval (missing right parenthesis): {expr_s}"
                        ),
                        EvalErr::Syntax => format!("bad expression in eval: {expr_s}"),
                        EvalErr::UnknownInput => {
                            format!("bad expression in eval (bad input): {expr_s}")
                        }
                        EvalErr::ExcessInput => {
                            format!("bad expression in eval (excess input): {expr_s}")
                        }
                        EvalErr::InvalidNumber => format!("invalid number in eval: {expr_s}"),
                        EvalErr::InvalidOperator => {
                            if state.warning_exit.is_none() {
                                state.warning_exit = Some(1);
                            }
                            format!("invalid operator in eval: {expr_s}")
                        }
                        EvalErr::DivZero => format!("divide by zero in eval: {expr_s}"),
                        EvalErr::ModZero => format!("modulo by zero in eval: {expr_s}"),
                        EvalErr::NegExp => format!("negative exponent in eval: {expr_s}"),
                        EvalErr::Ok => String::new(),
                    };
                    state.warn(sys, msg.as_bytes());
                    (Vec::new(), None)
                }
            }
        }
        B_SUBSTR => {
            if bad_argc_check(state, sys, call_name, args.len(), 2, Some(3)) {
                return if args.len() == 1 {
                    (a0.to_vec(), None)
                } else {
                    (Vec::new(), None)
                };
            }
            let Some(start_i) = parse_numeric_arg(state, sys, call_name, a1) else {
                return (Vec::new(), None);
            };
            let len_i = if args.len() >= 3 {
                let Some(l) = parse_numeric_arg(state, sys, call_name, a2) else {
                    return (Vec::new(), None);
                };
                l
            } else {
                a0.len() as i32
            };
            if start_i < 0 || len_i <= 0 || (start_i as usize) >= a0.len() {
                return (Vec::new(), None);
            }
            let start = start_i as usize;
            let take = (len_i as usize).min(a0.len() - start);
            (a0[start..start + take].to_vec(), None)
        }
        B_TRANSLIT => {
            if bad_argc_check(state, sys, call_name, args.len(), 2, Some(3)) {
                return if args.len() == 1 {
                    (a0.to_vec(), None)
                } else {
                    (Vec::new(), None)
                };
            }
            if a0.is_empty() || a1.is_empty() {
                return (a0.to_vec(), None);
            }
            let from = expand_translit_set(a1);
            let to = expand_translit_set(a2);
            let mut out_v = Vec::with_capacity(a0.len());
            for &b in a0 {
                if let Some(pos) = from.iter().position(|&c| c == b) {
                    if let Some(&rep) = to.get(pos) {
                        out_v.push(rep);
                    }
                } else {
                    out_v.push(b);
                }
            }
            (out_v, None)
        }
        B_REGEXP => {
            if bad_argc_check(state, sys, call_name, args.len(), 2, Some(3)) {
                return if args.len() == 1 {
                    (b"0".to_vec(), None)
                } else {
                    (Vec::new(), None)
                };
            }
            if !state.regex_cache.contains_key(a1) {
                let Ok(compiled) = compile_regex(a1, state.regex_syntax) else {
                    let msg = format!(
                        "bad regular expression: `{}'",
                        String::from_utf8_lossy(a1)
                    );
                    state.warn(sys, msg.as_bytes());
                    return (Vec::new(), None);
                };
                state.regex_cache.insert(a1.to_vec(), compiled);
            }
            let Some(re) = state.regex_cache.get(a1).cloned() else {
                return (Vec::new(), None);
            };
            if let Some((start, end, caps)) = re.find_next_captures(a0, 0, true) {
                if args.len() >= 3 && !a2.is_empty() {
                    let mut groups = Vec::with_capacity(caps.len() + 1);
                    groups.push(Some((start, end)));
                    groups.extend(caps);
                    (expand_replacement(state, sys, a2, a0, &groups), None)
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
            if bad_argc_check(state, sys, call_name, args.len(), 2, Some(3)) {
                return if args.len() == 1 {
                    (a0.to_vec(), None)
                } else {
                    (Vec::new(), None)
                };
            }
            if !state.regex_cache.contains_key(a1) {
                let Ok(compiled) = compile_regex(a1, state.regex_syntax) else {
                    let msg = format!(
                        "bad regular expression: `{}'",
                        String::from_utf8_lossy(a1)
                    );
                    state.warn(sys, msg.as_bytes());
                    return (Vec::new(), None);
                };
                state.regex_cache.insert(a1.to_vec(), compiled);
            }
            let Some(re) = state.regex_cache.get(a1).cloned() else {
                return (a0.to_vec(), None);
            };
            let mut out_v = Vec::new();
            let mut idx = 0usize;
            while idx <= a0.len() {
                if let Some((abs_s, abs_e, caps)) = re.find_next_captures(a0, idx, true) {
                    out_v.extend_from_slice(&a0[idx..abs_s]);
                    let mut groups = Vec::with_capacity(caps.len() + 1);
                    groups.push(Some((abs_s, abs_e)));
                    groups.extend(caps);
                    out_v.extend_from_slice(&expand_replacement(state, sys, a2, a0, &groups));
                    if abs_e == abs_s {
                        if abs_e < a0.len() {
                            out_v.push(a0[abs_e]);
                        }
                        idx = abs_e + 1;
                    } else {
                        idx = abs_e;
                    }
                } else {
                    out_v.extend_from_slice(&a0[idx..]);
                    break;
                }
            }
            (out_v, None)
        }
        B_FORMAT => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            (
                format_m4(state, sys, a0, if args.len() > 1 { &args[1..] } else { &[] }),
                None,
            )
        }
        B_INCLUDE | B_SINCLUDE => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            match open_with_search(sys, state, a0) {
                Ok((chosen, d)) => (Vec::new(), Some((chosen, d))),
                Err(e) => {
                    if id == B_INCLUDE {
                        let msg = format!(
                            "cannot open `{}': {}",
                            String::from_utf8_lossy(a0),
                            String::from_utf8_lossy(errno_msg(e))
                        );
                        state.warn(sys, msg.as_bytes());
                        if state.warning_exit.is_none() {
                            state.warning_exit = Some(1);
                        }
                    }
                    (Vec::new(), None)
                }
            }
        }
        B_LEN => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            (format!("{}", a0.len()).into_bytes(), None)
        }
        B_INDEX => {
            let _ = bad_argc_check(state, sys, call_name, args.len(), 2, Some(2));
            if args.is_empty() {
                return (Vec::new(), None);
            }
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
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            let Some(v) = parse_numeric_arg(state, sys, call_name, a0) else {
                return (Vec::new(), None);
            };
            (format!("{}", v.wrapping_add(1)).into_bytes(), None)
        }
        B_DECR => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            let Some(v) = parse_numeric_arg(state, sys, call_name, a0) else {
                return (Vec::new(), None);
            };
            (format!("{}", v.wrapping_sub(1)).into_bytes(), None)
        }
        B_SHIFT => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            let mut out_v = Vec::new();
            for (k, a) in args.iter().skip(1).enumerate() {
                if k > 0 {
                    out_v.push(b',');
                }
                out_v.extend_from_slice(&state.lquote);
                out_v.extend_from_slice(&a.text);
                out_v.extend_from_slice(&state.rquote);
            }
            (out_v, None)
        }
        B_ERRPRINT => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            let mut msg = Vec::new();
            for (k, a) in args.iter().enumerate() {
                if k > 0 {
                    msg.push(b' ');
                }
                msg.extend_from_slice(&a.text);
            }
            state.flush_debug_file(sys);
            emit_stderr(sys, &msg);
            (Vec::new(), None)
        }
        B_DIVERT => {
            if bad_argc_check(state, sys, call_name, args.len(), 0, Some(1)) {
                return (Vec::new(), None);
            }
            let new_div = if args.is_empty() {
                0
            } else {
                let Some(d) = parse_numeric_arg(state, sys, call_name, a0) else {
                    return (Vec::new(), None);
                };
                d
            };
            if new_div != state.cur_div {
                state.cur_div = new_div;
                state.output_current_line = -1;
            }
            (Vec::new(), None)
        }
        B_UNDIVERT => {
            let (cur_f, cur_l) = state.current_file_line();
            let move_div = |st: &mut M4State, out_v: &mut Vec<u8>, k: i32| {
                if let Some(d) = st.diversions.remove(&k) {
                    if !d.is_empty() {
                        st.output_current_line = -1;
                        if st.cur_div > 0 {
                            let target = st.diversions.entry(st.cur_div).or_default();
                            if target.is_empty() {
                                *target = d;
                            } else {
                                target.extend_from_slice(&d);
                            }
                        } else {
                            st.emit_raw_bytes(out_v, &d);
                        }
                    }
                }
            };
            if args.is_empty() {
                let keys: Vec<i32> = state
                    .diversions
                    .keys()
                    .copied()
                    .filter(|&k| k > 0 && k != state.cur_div)
                    .collect();
                for k in keys {
                    move_div(state, out, k);
                }
            } else {
                for a in args {
                    if a.text.is_empty() {
                        continue;
                    } else if let Some(k) = parse_strict_dec_i32(&a.text) {
                        if k > 0 && k != state.cur_div {
                            move_div(state, out, k);
                        }
                    } else if state.traditional {
                        let msg = format!(
                            "non-numeric argument to builtin `{}'",
                            String::from_utf8_lossy(call_name)
                        );
                        state.warn(sys, msg.as_bytes());
                    } else {
                        match open_with_search(sys, state, &a.text) {
                            Ok((_, d)) => {
                                state.emit_bytes_at(out, &d, &cur_f, cur_l);
                            }
                            Err(e) => {
                                let msg = format!(
                                    "cannot undivert `{}': {}",
                                    String::from_utf8_lossy(&a.text),
                                    String::from_utf8_lossy(errno_msg(e))
                                );
                                state.warn(sys, msg.as_bytes());
                            }
                        }
                    }
                }
            }
            (Vec::new(), None)
        }
        B_DIVNUM => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            (format!("{}", state.cur_div).into_bytes(), None)
        }
        B_CHANGEQUOTE => {
            if bad_argc_check(state, sys, call_name, args.len(), 0, Some(2)) {
                return (Vec::new(), None);
            }
            if args.is_empty() {
                state.lquote = b"`".to_vec();
                state.rquote = b"'".to_vec();
            } else if args.len() == 1 || (!a0.is_empty() && a1.is_empty()) {
                state.lquote = a0.to_vec();
                state.rquote = b"'".to_vec();
            } else {
                state.lquote = a0.to_vec();
                state.rquote = a1.to_vec();
            }
            (Vec::new(), None)
        }
        B_CHANGECOM => {
            if bad_argc_check(state, sys, call_name, args.len(), 0, Some(2)) {
                return (Vec::new(), None);
            }
            if args.is_empty() {
                state.bcom.clear();
                state.ecom.clear();
            } else if args.len() == 1 || (!a0.is_empty() && a1.is_empty()) {
                state.bcom = a0.to_vec();
                state.ecom = b"\n".to_vec();
            } else {
                state.bcom = a0.to_vec();
                state.ecom = a1.to_vec();
            }
            (Vec::new(), None)
        }
        B_M4EXIT => {
            let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(1));
            let mut code = if args.is_empty() {
                0
            } else {
                parse_numeric_arg(state, sys, call_name, a0).unwrap_or(1)
            };
            if !(0..=255).contains(&code) {
                let msg = format!("exit status out of range: `{code}'");
                state.warn(sys, msg.as_bytes());
                code = 1;
            }
            if code == 0 {
                code = state.warning_exit.unwrap_or(0);
            }
            state.exit_requested = Some(code);
            (Vec::new(), None)
        }
        B_DUMPDEF => {
            let mut list: Vec<(Vec<u8>, MacroDef)> = Vec::new();
            if args.is_empty() {
                for (name, stack) in &state.macros {
                    if let Some(top) = stack.last() {
                        list.push((name.clone(), top.clone()));
                    }
                }
            } else {
                for a in args {
                    if let Some(top) = state.macros.get(&a.text).and_then(|s| s.last()) {
                        list.push((a.text.clone(), top.clone()));
                    } else {
                        let msg = format!(
                            "undefined macro `{}'",
                            String::from_utf8_lossy(&a.text)
                        );
                        state.warn(sys, msg.as_bytes());
                    }
                }
            }
            list.sort_by(|x, y| x.0.cmp(&y.0));
            for (name, def) in list {
                let mut line = Vec::new();
                line.extend_from_slice(&name);
                line.extend_from_slice(b":\t");
                match def {
                    MacroDef::User(u) => {
                        if (state.debug_flags & DBG_Q) != 0 {
                            line.extend_from_slice(&state.lquote);
                            line.extend_from_slice(&u);
                            line.extend_from_slice(&state.rquote);
                        } else {
                            line.extend_from_slice(&u);
                        }
                    }
                    MacroDef::Builtin(bid) => {
                        line.push(b'<');
                        line.extend_from_slice(builtin_name_by_id(bid).unwrap_or(b"builtin"));
                        line.push(b'>');
                    }
                }
                line.push(b'\n');
                state.emit_debug(sys, &line);
            }
            (Vec::new(), None)
        }
        B_BUILTIN => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            if args[0].func.is_some() {
                let msg = format!(
                    "Warning: {}: invalid macro name ignored",
                    String::from_utf8_lossy(call_name)
                );
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            }
            let Some(bid) = builtin_id_by_name(a0) else {
                let msg = format!("undefined builtin `{}'", String::from_utf8_lossy(a0));
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            };
            if state.is_builtin_disabled(bid) {
                let msg = format!("disabled builtin `{}'", String::from_utf8_lossy(a0));
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            }
            let groks = builtin_groks_macro(bid);
            let sub_args: Vec<M4Arg> = args[1..]
                .iter()
                .map(|arg| {
                    if !groks && arg.func.is_some() {
                        M4Arg::from_text(Vec::new())
                    } else {
                        arg.clone()
                    }
                })
                .collect();
            let sub_has_paren = !sub_args.is_empty();
            if bid == B_DNL {
                if sub_has_paren {
                    let _ = bad_argc_check(state, sys, a0, sub_args.len(), 0, Some(0));
                }
                eat_to_newline(state, sys);
                return (Vec::new(), None);
            }
            eval_builtin(state, sys, out, bid, a0, &sub_args, sub_has_paren)
        }
        B_INDIR => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            if args[0].func.is_some() {
                let msg = format!(
                    "Warning: {}: invalid macro name ignored",
                    String::from_utf8_lossy(call_name)
                );
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            }
            let Some(def) = state.macros.get(a0).and_then(|s| s.last()).cloned() else {
                let msg = format!("undefined macro `{}'", String::from_utf8_lossy(a0));
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            };
            let groks = matches!(def, MacroDef::Builtin(bid) if builtin_groks_macro(bid));
            let sub_args: Vec<M4Arg> = args[1..]
                .iter()
                .map(|arg| {
                    if !groks && arg.func.is_some() {
                        M4Arg::from_text(Vec::new())
                    } else {
                        arg.clone()
                    }
                })
                .collect();
            let sub_has_paren = !sub_args.is_empty();
            match def {
                MacroDef::Builtin(bid) => {
                    if bid == B_DNL {
                        if sub_has_paren {
                            let _ = bad_argc_check(state, sys, a0, sub_args.len(), 0, Some(0));
                        }
                        eat_to_newline(state, sys);
                        (Vec::new(), None)
                    } else {
                        eval_builtin(state, sys, out, bid, a0, &sub_args, sub_has_paren)
                    }
                }
                MacroDef::User(tmpl) => {
                    let expanded =
                        subst_user_macro(&tmpl, a0, &sub_args, &state.lquote, &state.rquote);
                    (expanded, None)
                }
            }
        }
        B_M4WRAP => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            let mut text = Vec::new();
            if state.traditional {
                text.extend_from_slice(a0);
            } else {
                for (k, a) in args.iter().enumerate() {
                    if k > 0 {
                        text.push(b' ');
                    }
                    text.extend_from_slice(&a.text);
                }
            }
            let (wf, wl) = state.current_file_line();
            state.wraps.push((wf, wl, text));
            (Vec::new(), None)
        }
        B_FILE => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            let mut out_v = state.lquote.clone();
            out_v.extend_from_slice(state.current_file());
            out_v.extend_from_slice(&state.rquote);
            (out_v, None)
        }
        B_LINE => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            (format!("{}", state.current_line()).into_bytes(), None)
        }
        B_PROGRAM => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            let mut out_v = state.lquote.clone();
            out_v.extend_from_slice(&state.program_name);
            out_v.extend_from_slice(&state.rquote);
            (out_v, None)
        }
        B_DEBUGMODE => {
            if bad_argc_check(state, sys, call_name, args.len(), 0, Some(1)) {
                return (Vec::new(), None);
            }
            if args.is_empty() {
                state.debug_flags = 0;
                state.trace_all = false;
            } else {
                state.debug_flags = apply_debug_flags(state.debug_flags, a0, DBG_DEFAULT);
                state.trace_all = (state.debug_flags & DBG_T) != 0;
            }
            (Vec::new(), None)
        }
        B_DEBUGFILE => {
            if bad_argc_check(state, sys, call_name, args.len(), 0, Some(1)) {
                return (Vec::new(), None);
            }
            state.flush_debug_file(sys);
            if args.is_empty() {
                state.debug_file = None;
            } else if a0.is_empty() {
                state.debug_file = Some(None);
            } else {
                match sys.open_create_mode(a0, 0o666, true, false) {
                    Ok(fd) => {
                        let _ = sys.close_fd(fd);
                        state.debug_file = Some(Some(a0.to_vec()));
                    }
                    Err(_) => {
                        let msg =
                            format!("cannot set debug file `{}'", String::from_utf8_lossy(a0));
                        state.warn(sys, msg.as_bytes());
                    }
                }
            }
            (Vec::new(), None)
        }
        B_TRACEON => {
            if args.is_empty() {
                state.trace_all = true;
            } else {
                let mut had_nonempty = false;
                for a in args {
                    if !a.text.is_empty() {
                        state.traced.insert(a.text.clone(), true);
                        had_nonempty = true;
                    }
                }
                if !had_nonempty {
                    state.trace_all = true;
                }
            }
            (Vec::new(), None)
        }
        B_TRACEOFF => {
            if args.is_empty() {
                state.trace_all = false;
                state.debug_flags &= !DBG_T;
                state.traced.clear();
            } else {
                for a in args {
                    if a.text.is_empty() {
                        state.trace_all = false;
                        state.debug_flags &= !DBG_T;
                        state.traced.clear();
                    } else {
                        state.traced.remove(a.text.as_slice());
                    }
                }
            }
            (Vec::new(), None)
        }
        B_SYSCMD => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                state.sysval = 0;
                return (Vec::new(), None);
            }
            if a0.is_empty() {
                state.sysval = 0;
                return (Vec::new(), None);
            }
            state.flush_debug_file(sys);
            let capture = !state.direct_stdout;
            if state.direct_stdout && !out.is_empty() {
                let _ = write_stdout_checked(sys, &state.program_name, out, 1);
                out.clear();
            }
            let mut xcmd = b" ".to_vec();
            xcmd.extend_from_slice(a0);
            match sys.fork_exec_capture(b"/bin/sh", &[b"sh", b"-c", &xcmd], &[], capture, false) {
                Ok((code, captured)) => {
                    state.sysval = if (129..192).contains(&code) {
                        (code - 128) << 8
                    } else {
                        code
                    };
                    if capture && !captured.is_empty() {
                        out.extend_from_slice(&captured);
                    }
                }
                Err(e) => {
                    state.sysval = 127;
                    let msg = format!(
                        "cannot run command `{}': {}",
                        String::from_utf8_lossy(a0),
                        String::from_utf8_lossy(errno_msg(e))
                    );
                    state.warn(sys, msg.as_bytes());
                }
            }
            (Vec::new(), None)
        }
        B_ESYSCMD => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                state.sysval = 0;
                return (Vec::new(), None);
            }
            if a0.is_empty() {
                state.sysval = 0;
                return (Vec::new(), None);
            }
            state.flush_debug_file(sys);
            let mut xcmd = b" ".to_vec();
            xcmd.extend_from_slice(a0);
            match sys.fork_exec_capture(b"/bin/sh", &[b"sh", b"-c", &xcmd], &[], true, false) {
                Ok((code, captured)) => {
                    state.sysval = if (129..192).contains(&code) {
                        (code - 128) << 8
                    } else {
                        code
                    };
                    (captured, None)
                }
                Err(e) => {
                    state.sysval = 127;
                    let msg = format!(
                        "cannot run command `{}': {}",
                        String::from_utf8_lossy(a0),
                        String::from_utf8_lossy(errno_msg(e))
                    );
                    state.warn(sys, msg.as_bytes());
                    (Vec::new(), None)
                }
            }
        }
        B_SYSVAL => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            (format!("{}", state.sysval).into_bytes(), None)
        }
        B_MAKETEMP => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            if state.traditional {
                state.warn(sys, b"recommend using mkstemp instead");
                let mut idx = a0.len();
                while idx > 1 && a0[idx - 1] == b'X' {
                    idx -= 1;
                }
                let xlen = a0.len() - idx;
                let mut res = a0[..idx].to_vec();
                if xlen > 0 {
                    let pid_s = format!("{}", sys.getpid()).into_bytes();
                    if pid_s.len() >= xlen {
                        res.extend_from_slice(&pid_s[pid_s.len() - xlen..]);
                    } else {
                        res.resize(res.len() + (xlen - pid_s.len()), b'0');
                        res.extend_from_slice(&pid_s);
                    }
                }
                (res, None)
            } else {
                (mkstemp_m4(state, sys, call_name, a0), None)
            }
        }
        B_MKSTEMP => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            (mkstemp_m4(state, sys, call_name, a0), None)
        }
        _ => (Vec::new(), None),
    }
}

fn eat_to_newline(state: &mut M4State, sys: &mut dyn Sys) {
    let (f, l) = state.current_file_line();
    loop {
        match state.next_byte() {
            Some(b'\n') => break,
            Some(_) => {}
            None => {
                state.warn_at(sys, &f, l, b"Warning: end of file treated as newline");
                break;
            }
        }
    }
}

fn push_trace_slice(tr: &mut Vec<u8>, data: &[u8], arglength: usize) {
    if arglength > 0 && data.len() > arglength {
        tr.extend_from_slice(&data[..arglength]);
        tr.extend_from_slice(b"...");
    } else {
        tr.extend_from_slice(data);
    }
}

fn emit_trace(
    state: &mut M4State,
    sys: &mut dyn Sys,
    depth: usize,
    ident: &[u8],
    args: Option<&[M4Arg]>,
    expansion: Option<&[u8]>,
) {
    let mut tr = b"m4trace:".to_vec();
    if (state.debug_flags & DBG_F) != 0 {
        tr.extend_from_slice(state.current_file());
        tr.push(b':');
    }
    if (state.debug_flags & DBG_L) != 0 {
        tr.extend_from_slice(format!("{}:", state.current_line()).as_bytes());
    }
    tr.extend_from_slice(format!(" -{depth}- ").as_bytes());
    tr.extend_from_slice(ident);
    if let Some(av) = args {
        if (state.debug_flags & DBG_A) != 0 {
            tr.push(b'(');
            for (idx, arg) in av.iter().enumerate() {
                if idx > 0 {
                    tr.extend_from_slice(b", ");
                }
                if let Some(bid) = arg.func {
                    tr.push(b'<');
                    tr.extend_from_slice(builtin_name_by_id(bid).unwrap_or(b"builtin"));
                    tr.push(b'>');
                } else if (state.debug_flags & DBG_Q) != 0 {
                    tr.extend_from_slice(&state.lquote);
                    push_trace_slice(&mut tr, &arg.text, state.arglength);
                    tr.extend_from_slice(&state.rquote);
                } else {
                    push_trace_slice(&mut tr, &arg.text, state.arglength);
                }
            }
            tr.push(b')');
        }
    }
    if let Some(exp) = expansion {
        if !exp.is_empty() && (state.debug_flags & DBG_E) != 0 {
            tr.extend_from_slice(b" -> ");
            if (state.debug_flags & DBG_Q) != 0 {
                tr.extend_from_slice(&state.lquote);
                push_trace_slice(&mut tr, exp, state.arglength);
                tr.extend_from_slice(&state.rquote);
            } else {
                push_trace_slice(&mut tr, exp, state.arglength);
            }
        }
    }
    tr.push(b'\n');
    state.emit_debug(sys, &tr);
}

fn expand_macro_invocation(
    state: &mut M4State,
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
    ident: &[u8],
) {
    let Some(def) = state.macros.get(ident).and_then(|s| s.last()).cloned() else {
        state.emit_bytes(out, ident);
        return;
    };
    let (loc_open_file, loc_open_line) = state.current_file_line();
    let has_paren = state.peek_byte() == Some(b'(')
        && !state.starts_at_bcom()
        && !state.starts_at_lquote();
    if matches!(def, MacroDef::Builtin(B_DNL)) && !has_paren {
        if state.trace_all || (state.debug_flags & DBG_T) != 0 || state.traced.contains_key(ident) {
            emit_trace(state, sys, state.depth + 1, ident, None, None);
        }
        eat_to_newline(state, sys);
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
            state.emit_bytes_at(out, ident, &loc_open_file, loc_open_line);
            return;
        }
    }
    state.depth += 1;
    if state.nesting_limit > 0 && state.depth > state.nesting_limit {
        let mut msg = b"m4:".to_vec();
        msg.extend_from_slice(&loc_open_file);
        msg.extend_from_slice(
            format!(
                ":{}: recursion limit of {} exceeded, use -L<N> to change it\n",
                loc_open_line, state.nesting_limit
            )
            .as_bytes(),
        );
        emit_stderr(sys, &msg);
        state.exit_requested = Some(1);
        state.depth -= 1;
        return;
    }
    let groks = matches!(def, MacroDef::Builtin(bid) if builtin_groks_macro(bid));
    let args = if has_paren {
        match collect_args_stream(state, sys, out, groks) {
            Some(a) => a,
            None => {
                state.depth -= 1;
                return;
            }
        }
    } else {
        Vec::new()
    };
    if state.exit_requested.is_some() {
        state.depth -= 1;
        return;
    }
    let saved_call = (state.call_file.take(), state.call_line.take());
    state.call_file = Some(loc_open_file.clone());
    state.call_line = Some(loc_open_line);
    let is_traced =
        state.trace_all || (state.debug_flags & DBG_T) != 0 || state.traced.contains_key(ident);
    let trace_args = if has_paren {
        Some(args.as_slice())
    } else {
        None
    };
    match def {
        MacroDef::Builtin(id) => {
            if id == B_DNL {
                if is_traced {
                    emit_trace(state, sys, state.depth, ident, trace_args, None);
                }
                eval_builtin(state, sys, out, id, ident, &args, has_paren);
            } else {
                state.pending_builtin_token = None;
                let (rescan, file_inc) = eval_builtin(state, sys, out, id, ident, &args, has_paren);
                let btok = state.pending_builtin_token.take();
                let trace_exp = if rescan.is_empty() || btok.is_some() {
                    None
                } else {
                    Some(rescan.as_slice())
                };
                if is_traced {
                    emit_trace(state, sys, state.depth, ident, trace_args, trace_exp);
                }
                if state.exit_requested.is_none() {
                    if let Some((path, data)) = file_inc {
                        state.push_file(path, data);
                    }
                    if let Some(bid) = btok {
                        state.push_builtin_token(bid, loc_open_file.clone(), loc_open_line);
                    }
                    if !rescan.is_empty() {
                        state.push_text_at(rescan, loc_open_file, loc_open_line);
                    }
                }
            }
        }
        MacroDef::User(tmpl) => {
            let expanded = subst_user_macro(&tmpl, ident, &args, &state.lquote, &state.rquote);
            if is_traced {
                emit_trace(
                    state,
                    sys,
                    state.depth,
                    ident,
                    trace_args,
                    if expanded.is_empty() {
                        None
                    } else {
                        Some(expanded.as_slice())
                    },
                );
            }
            if !expanded.is_empty() && state.exit_requested.is_none() {
                state.push_text_at(expanded, loc_open_file, loc_open_line);
            }
        }
    }
    state.call_file = saved_call.0;
    state.call_line = saved_call.1;
    state.depth = state.depth.saturating_sub(1);
}

fn process_stream(state: &mut M4State, sys: &mut dyn Sys, out: &mut Vec<u8>) {
    let mut ident_buf = Vec::with_capacity(64);
    let mut lit_buf = Vec::with_capacity(256);
    loop {
        state.flush_pending_debug(sys);
        if state.exit_requested.is_some() {
            break;
        }
        if state.take_builtin_token().is_some() {
            continue;
        }
        let Some(b) = state.peek_byte() else {
            break;
        };
        if state.starts_at_bcom() {
            let (cf, cl) = {
                let mut peek_f = state.current_file().to_vec();
                let mut peek_l = state.current_line();
                if let Some(top) = state.chunks.last() {
                    peek_f = top.orig_file.clone();
                    peek_l = if top.file.is_some() && top.pending_nl {
                        top.line + 1
                    } else {
                        top.line
                    };
                }
                (peek_f, peek_l)
            };
            if let Some(c) = scan_comment_stream(state, sys) {
                state.emit_bytes_at(out, &c, &cf, cl);
            }
            continue;
        }
        if state.word_regexp.is_some() {
            if let Some((orig, key)) = try_scan_word_regexp(state) {
                if state.macros.contains_key(key.as_slice()) {
                    expand_macro_invocation(state, sys, out, &key);
                } else {
                    state.emit_bytes(out, &orig);
                }
                continue;
            }
            if let Some(ch) = state.next_byte() {
                let one = [ch];
                state.emit_bytes(out, &one);
            }
            continue;
        }
        if is_ident_start(b) {
            let mut tok_f = Vec::new();
            let mut tok_l = 1usize;
            if let Some(top) = state.chunks.last() {
                tok_f = top.orig_file.clone();
                tok_l = if top.file.is_some() && top.pending_nl {
                    top.line + 1
                } else {
                    top.line
                };
            }
            scan_ident_into(state, &mut ident_buf);
            if state.macros.contains_key(ident_buf.as_slice()) {
                expand_macro_invocation(state, sys, out, &ident_buf);
            } else {
                state.emit_bytes_at(out, &ident_buf, &tok_f, tok_l);
            }
            continue;
        }
        if state.starts_at_lquote() {
            let (tok_f, tok_l) = if let Some(top) = state.chunks.last() {
                (
                    top.orig_file.clone(),
                    if top.file.is_some() && top.pending_nl {
                        top.line + 1
                    } else {
                        top.line
                    },
                )
            } else {
                state.current_file_line()
            };
            if let Some(q) = scan_quoted_stream(state, sys) {
                state.emit_bytes_at(out, &q, &tok_f, tok_l);
            }
            continue;
        }
        let lq_first = state.lquote.first().copied();
        let bc_first = state.bcom.first().copied();
        let stop_nl = state.synclines;
        if let Some(top) = state.chunks.last_mut() {
            let rem = &top.bytes[top.pos..];
            let mut n = 1usize;
            if !stop_nl || rem[0] != b'\n' {
                while n < rem.len() {
                    let c = rem[n];
                    if c == 0
                        || is_ident_start(c)
                        || Some(c) == lq_first
                        || Some(c) == bc_first
                    {
                        break;
                    }
                    if stop_nl && c == b'\n' {
                        n += 1;
                        break;
                    }
                    n += 1;
                }
            }
            lit_buf.clear();
            lit_buf.extend_from_slice(&rem[..n]);
            let tok_file = top.orig_file.clone();
            let tok_line = if top.file.is_some() {
                if top.pending_nl {
                    top.line += 1;
                    top.pending_nl = false;
                }
                let l = top.line;
                if lit_buf[0] == b'\n' {
                    top.pending_nl = true;
                }
                advance_file_slice(&mut top.line, &mut top.pending_nl, &lit_buf[1..]);
                l
            } else {
                top.line
            };
            top.pos += n;
            state.emit_bytes_at(out, &lit_buf, &tok_file, tok_line);
        } else if let Some(ch) = state.next_byte() {
            let one = [ch];
            state.emit_bytes(out, &one);
        }
    }
    state.flush_pending_debug(sys);
}

fn drain_m4_wraps(state: &mut M4State, sys: &mut dyn Sys, out: &mut Vec<u8>) {
    while state.exit_requested.is_none() && !state.wraps.is_empty() {
        let wave = core::mem::take(&mut state.wraps);
        for (wf, wl, wrapped) in wave {
            if !wrapped.is_empty() {
                state.chunks.push(Chunk {
                    bytes: wrapped,
                    pos: 0,
                    file: None,
                    orig_file: wf,
                    line: wl,
                    pending_nl: false,
                    builtin_token: None,
                });
            }
        }
        process_stream(state, sys, out);
    }
}

pub fn eval_m4_files(
    sys: &mut dyn Sys,
    opts: &M4Options,
    inputs: &[(Vec<u8>, Vec<u8>)],
) -> Result<(Vec<u8>, i32), i32> {
    let mut state = M4State::new(opts);
    let mut out = Vec::new();
    for (name, data) in inputs.iter().rev() {
        state.push_file(name.clone(), data.clone());
    }
    process_stream(&mut state, sys, &mut out);
    drain_m4_wraps(&mut state, sys, &mut out);
    if state.exit_requested.is_none() {
        let keys: Vec<i32> = state.diversions.keys().copied().filter(|&k| k > 0).collect();
        for k in keys {
            if let Some(d) = state.diversions.remove(&k) {
                out.extend_from_slice(&d);
            }
        }
    }
    state.flush_debug_file(sys);
    let exit_code = state.exit_requested.or(state.warning_exit).unwrap_or(0);
    Ok((out, exit_code))
}

fn produce_frozen_state(state: &M4State, sys: &mut dyn Sys, path: &[u8]) -> Result<(), i32> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"# This is a frozen state file generated by GNU M4 1.4.21\nV1\n");
    if state.lquote != b"`" || state.rquote != b"'" {
        buf.extend_from_slice(format!("Q{},{}\n", state.lquote.len(), state.rquote.len()).as_bytes());
        buf.extend_from_slice(&state.lquote);
        buf.extend_from_slice(&state.rquote);
        buf.push(b'\n');
    }
    if state.bcom != b"#" || state.ecom != b"\n" {
        buf.extend_from_slice(format!("C{},{}\n", state.bcom.len(), state.ecom.len()).as_bytes());
        buf.extend_from_slice(&state.bcom);
        buf.extend_from_slice(&state.ecom);
        buf.push(b'\n');
    }
    for (name, stack) in &state.macros {
        for def in stack {
            match def {
                MacroDef::User(text) => {
                    buf.extend_from_slice(
                        format!("T{},{}\n", name.len(), text.len()).as_bytes(),
                    );
                    buf.extend_from_slice(name);
                    buf.extend_from_slice(text);
                    buf.push(b'\n');
                }
                MacroDef::Builtin(bid) => {
                    if let Some(bname) = builtin_name_by_id(*bid) {
                        buf.extend_from_slice(
                            format!("F{},{}\n", name.len(), bname.len()).as_bytes(),
                        );
                        buf.extend_from_slice(name);
                        buf.extend_from_slice(bname);
                        buf.push(b'\n');
                    }
                }
            }
        }
    }
    for (&divnum, data) in &state.diversions {
        if divnum > 0 && !data.is_empty() {
            buf.extend_from_slice(format!("D{divnum},{}\n", data.len()).as_bytes());
            buf.extend_from_slice(data);
            buf.push(b'\n');
        }
    }
    buf.extend_from_slice(b"# End of frozen state file\n");
    let fd = sys.open_create_mode(path, 0o666, true, false).map_err(|_| 1)?;
    let wr = sys.write_fd(fd, &buf);
    let cl = sys.close_fd(fd);
    if wr.is_err() || cl.is_err() {
        return Err(1);
    }
    Ok(())
}

fn reload_frozen_state(state: &mut M4State, sys: &mut dyn Sys, path: &[u8]) -> Result<(), i32> {
    let mut data = sys.read_file(path);
    if data.is_err() && !path.starts_with(b"/") {
        for dir in &state.include_dirs {
            let mut cand = dir.clone();
            if !cand.ends_with(b"/") {
                cand.push(b'/');
            }
            cand.extend_from_slice(path);
            if let Ok(d) = sys.read_file(&cand) {
                data = Ok(d);
                break;
            }
        }
    }
    let bytes = match data {
        Ok(b) => b,
        Err(_) => {
            let msg = format!("m4: cannot open {}\n", String::from_utf8_lossy(path));
            emit_stderr(sys, msg.as_bytes());
            return Err(1);
        }
    };

    let mut pos = 0usize;
    let skip_directives = |p: &mut usize| {
        while *p < bytes.len() {
            if bytes[*p] == b'\n' {
                *p += 1;
            } else if bytes[*p] == b'#' {
                while *p < bytes.len() && bytes[*p] != b'\n' {
                    *p += 1;
                }
                if *p < bytes.len() && bytes[*p] == b'\n' {
                    *p += 1;
                }
            } else {
                break;
            }
        }
    };
    let parse_u = |p: &mut usize| -> Option<usize> {
        let s = *p;
        let mut v = 0usize;
        while *p < bytes.len() && bytes[*p].is_ascii_digit() {
            v = v.checked_mul(10)?.checked_add((bytes[*p] - b'0') as usize)?;
            *p += 1;
        }
        if *p == s { None } else { Some(v) }
    };
    let parse_i = |p: &mut usize| -> Option<i32> {
        let neg = if *p < bytes.len() && bytes[*p] == b'-' {
            *p += 1;
            true
        } else {
            false
        };
        let u = parse_u(p)?;
        let v = i32::try_from(u).ok()?;
        Some(if neg { -v } else { v })
    };

    skip_directives(&mut pos);
    if bytes.get(pos) != Some(&b'V') {
        emit_stderr(sys, b"m4: ill-formed frozen file, version directive expected\n");
        return Err(1);
    }
    pos += 1;
    let Some(ver) = parse_u(&mut pos) else {
        emit_stderr(sys, b"m4: ill-formed frozen file, version directive expected\n");
        return Err(1);
    };
    if ver > 1 {
        let msg = format!("m4: frozen file version {ver} greater than max supported of 1\n");
        emit_stderr(sys, msg.as_bytes());
        return Err(63);
    }
    if ver < 1 || bytes.get(pos) != Some(&b'\n') {
        emit_stderr(sys, b"m4: ill-formed frozen file, version directive expected\n");
        return Err(1);
    }
    pos += 1;

    state.macros.clear();

    loop {
        skip_directives(&mut pos);
        if pos >= bytes.len() {
            break;
        }
        let op = bytes[pos];
        pos += 1;
        if !matches!(op, b'C' | b'D' | b'F' | b'T' | b'Q') {
            emit_stderr(sys, b"m4: ill-formed frozen file\n");
            return Err(1);
        }
        let n0 = if op == b'D' {
            parse_i(&mut pos)
        } else {
            parse_u(&mut pos).and_then(|u| i32::try_from(u).ok())
        };
        let Some(n0) = n0 else {
            emit_stderr(sys, b"m4: ill-formed frozen file\n");
            return Err(1);
        };
        if bytes.get(pos) != Some(&b',') {
            emit_stderr(sys, b"m4: ill-formed frozen file\n");
            return Err(1);
        }
        pos += 1;
        let Some(n1) = parse_u(&mut pos) else {
            emit_stderr(sys, b"m4: ill-formed frozen file\n");
            return Err(1);
        };
        if bytes.get(pos) != Some(&b'\n') {
            emit_stderr(sys, b"m4: ill-formed frozen file\n");
            return Err(1);
        }
        pos += 1;

        let s0 = if op == b'D' {
            Vec::new()
        } else {
            let Ok(u0) = usize::try_from(n0) else {
                emit_stderr(sys, b"m4: ill-formed frozen file\n");
                return Err(1);
            };
            if pos + u0 > bytes.len() {
                emit_stderr(sys, b"m4: premature end of frozen file\n");
                return Err(1);
            }
            let v = bytes[pos..pos + u0].to_vec();
            pos += u0;
            v
        };
        if pos + n1 > bytes.len() {
            emit_stderr(sys, b"m4: premature end of frozen file\n");
            return Err(1);
        }
        let s1 = bytes[pos..pos + n1].to_vec();
        pos += n1;
        if bytes.get(pos) != Some(&b'\n') {
            emit_stderr(sys, b"m4: expecting line feed in frozen file\n");
            return Err(1);
        }
        pos += 1;

        match op {
            b'Q' => {
                state.lquote = s0;
                state.rquote = s1;
            }
            b'C' => {
                state.bcom = s0;
                state.ecom = s1;
            }
            b'T' => {
                state.check_macro_sequence(sys, &s0, &s1);
                state.pushdef(s0, MacroDef::User(s1));
            }
            b'F' => {
                if let Some(bid) = builtin_id_by_name(&s1) {
                    state.pushdef(s0, MacroDef::Builtin(bid));
                }
            }
            b'D' => {
                state.cur_div = n0;
                if n0 >= 0 && !s1.is_empty() {
                    state.diversions.entry(n0).or_default().extend_from_slice(&s1);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_m4_regex_syntax(name: &[u8]) -> Option<RegexSyntax> {
    if name.eq_ignore_ascii_case(b"emacs")
        || name.eq_ignore_ascii_case(b"gnu")
        || name.eq_ignore_ascii_case(b"gnu-m4")
        || name.eq_ignore_ascii_case(b"default")
    {
        Some(RegexSyntax::GnuDefault)
    } else if name.eq_ignore_ascii_case(b"extended")
        || name.eq_ignore_ascii_case(b"posix-extended")
        || name.eq_ignore_ascii_case(b"ere")
        || name.eq_ignore_ascii_case(b"egrep")
        || name.eq_ignore_ascii_case(b"posix-egrep")
        || name.eq_ignore_ascii_case(b"awk")
        || name.eq_ignore_ascii_case(b"gnu-awk")
        || name.eq_ignore_ascii_case(b"posix-awk")
    {
        Some(RegexSyntax::PosixExtended)
    } else if name.eq_ignore_ascii_case(b"basic")
        || name.eq_ignore_ascii_case(b"posix-basic")
        || name.eq_ignore_ascii_case(b"bre")
        || name.eq_ignore_ascii_case(b"grep")
        || name.eq_ignore_ascii_case(b"sed")
        || name.eq_ignore_ascii_case(b"ed")
    {
        Some(RegexSyntax::PosixBasic)
    } else if name.eq_ignore_ascii_case(b"perl") || name.eq_ignore_ascii_case(b"pcre") {
        Some(RegexSyntax::Perl)
    } else {
        None
    }
}

enum CliAction {
    Define(Vec<u8>, Vec<u8>),
    Undefine(Vec<u8>),
    Trace(Vec<u8>),
    Synclines,
    IncludeDir(Vec<u8>),
    DebugSpec(Vec<u8>),
    DebugFile(Option<Vec<u8>>),
    File(Vec<u8>),
}

fn m4_take_req<'a>(
    eq_val: Option<&'a [u8]>,
    args: &[&'a [u8]],
    idx: &mut usize,
) -> Option<&'a [u8]> {
    if let Some(v) = eq_val {
        Some(v)
    } else if *idx + 1 < args.len() {
        *idx += 1;
        Some(args[*idx])
    } else {
        None
    }
}

pub fn run_m4(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"m4");
    let mut opts = M4Options {
        program_name: prog.to_vec(),
        ..M4Options::default()
    };
    let mut actions: Vec<CliAction> = Vec::new();
    let mut i = 1usize;
    let mut end_opts = false;

    let missing_arg_long = |sys: &mut dyn Sys, flag: &[u8]| -> i32 {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b": option '");
        msg.extend_from_slice(flag);
        msg.extend_from_slice(b"' requires an argument\nTry `");
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" --help' for more information.\n");
        emit_stderr(sys, &msg);
        1
    };
    let missing_arg_short = |sys: &mut dyn Sys, ch: u8| -> i32 {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b": option requires an argument -- '");
        msg.push(ch);
        msg.extend_from_slice(b"'\nTry `");
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" --help' for more information.\n");
        emit_stderr(sys, &msg);
        1
    };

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
        if !end_opts && a.starts_with(b"--") {
            let (flag, eq_val) = match a.iter().position(|&b| b == b'=') {
                Some(p) => (&a[..p], Some(&a[p + 1..])),
                None => (a, None),
            };
            match flag {
                b"--prefix-builtins" => opts.prefix_builtins = true,
                b"--gnu" => opts.traditional = false,
                b"--traditional" => opts.traditional = true,
                b"--fatal-warnings" => {
                    if !opts.fatal_warnings {
                        opts.fatal_warnings = true;
                    } else {
                        opts.fatal_warnings_stop = true;
                    }
                }
                b"--synclines" => actions.push(CliAction::Synclines),
                b"--quiet" | b"--silent" => opts.suppress_warnings = true,
                b"--interactive" | b"--batch" => {}
                b"--debug" => {
                    actions.push(CliAction::DebugSpec(eq_val.unwrap_or(b"").to_vec()));
                }
                b"--debugfile" => {
                    actions.push(CliAction::DebugFile(eq_val.map(|v| v.to_vec())));
                }
                b"--error-output" => {
                    let Some(v) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    actions.push(CliAction::DebugFile(Some(v.to_vec())));
                }
                b"--arglength" => {
                    let Some(v) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    let n = parse_m4_i32(v).unwrap_or(0);
                    opts.arglength = if n > 0 { n as usize } else { 0 };
                }
                b"--nesting-limit" => {
                    let Some(v) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    let n = parse_m4_i32(v).unwrap_or(0);
                    opts.nesting_limit = Some(if n > 0 { n as usize } else { 0 });
                }
                b"--hashsize" | b"--diversions" => {
                    if m4_take_req(eq_val, args, &mut i).is_none() {
                        return missing_arg_long(sys, flag);
                    }
                }
                b"--trace" => {
                    let Some(v) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    actions.push(CliAction::Trace(v.to_vec()));
                }
                b"--define" => {
                    let Some(spec) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    if let Some(eq) = spec.iter().position(|&c| c == b'=') {
                        actions.push(CliAction::Define(
                            spec[..eq].to_vec(),
                            spec[eq + 1..].to_vec(),
                        ));
                    } else {
                        actions.push(CliAction::Define(spec.to_vec(), Vec::new()));
                    }
                }
                b"--undefine" => {
                    let Some(spec) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    actions.push(CliAction::Undefine(spec.to_vec()));
                }
                b"--include" => {
                    let Some(dir) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    actions.push(CliAction::IncludeDir(dir.to_vec()));
                }
                b"--freeze-state" => {
                    let Some(f) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    opts.freeze_state = Some(f.to_vec());
                }
                b"--reload-state" => {
                    let Some(f) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    opts.reload_state = Some(f.to_vec());
                }
                b"--word-regexp" => {
                    let Some(re) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    opts.word_regexp = Some(re.to_vec());
                }
                b"--warn-macro-sequence" => {
                    let re = eq_val.unwrap_or(DEFAULT_MACRO_SEQUENCE);
                    opts.warn_macro_sequence = Some(re.to_vec());
                }
                b"--regexp-syntax" => {
                    let Some(syn) = m4_take_req(eq_val, args, &mut i) else {
                        return missing_arg_long(sys, flag);
                    };
                    let Some(parsed_syn) = parse_m4_regex_syntax(syn) else {
                        let msg = format!(
                            "{}: unknown regexp syntax '{}'\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(syn)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    opts.regex_syntax = Some(parsed_syn);
                }
                _ => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(prog);
                    msg.extend_from_slice(b": unrecognized option '");
                    msg.extend_from_slice(a);
                    msg.extend_from_slice(b"'\nTry `");
                    msg.extend_from_slice(prog);
                    msg.extend_from_slice(b" --help' for more information.\n");
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.len() > 1 && a[0] == b'-' {
            let mut k = 1usize;
            while k < a.len() {
                let ch = a[k];
                match ch {
                    b'P' => opts.prefix_builtins = true,
                    b'g' => opts.traditional = false,
                    b'G' => opts.traditional = true,
                    b'E' => {
                        if !opts.fatal_warnings {
                            opts.fatal_warnings = true;
                        } else {
                            opts.fatal_warnings_stop = true;
                        }
                    }
                    b's' => actions.push(CliAction::Synclines),
                    b'Q' => opts.suppress_warnings = true,
                    b'i' | b'e' | b'b' => {}
                    b'd' => {
                        let spec = if k + 1 < a.len() { &a[k + 1..] } else { b"" };
                        actions.push(CliAction::DebugSpec(spec.to_vec()));
                        break;
                    }
                    b'D' | b'U' | b'I' | b'F' | b'R' | b'W' | b'N' | b't' | b'l' | b'L'
                    | b'o' | b'H' | b'B' | b'S' | b'T' => {
                        let val = if k + 1 < a.len() {
                            &a[k + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            return missing_arg_short(sys, ch);
                        };
                        match ch {
                            b'D' => {
                                if let Some(eq) = val.iter().position(|&c| c == b'=') {
                                    actions.push(CliAction::Define(
                                        val[..eq].to_vec(),
                                        val[eq + 1..].to_vec(),
                                    ));
                                } else {
                                    actions.push(CliAction::Define(val.to_vec(), Vec::new()));
                                }
                            }
                            b'U' => actions.push(CliAction::Undefine(val.to_vec())),
                            b'I' => actions.push(CliAction::IncludeDir(val.to_vec())),
                            b'F' => opts.freeze_state = Some(val.to_vec()),
                            b'R' => opts.reload_state = Some(val.to_vec()),
                            b'W' => opts.word_regexp = Some(val.to_vec()),
                            b't' => actions.push(CliAction::Trace(val.to_vec())),
                            b'l' => {
                                let n = parse_m4_i32(val).unwrap_or(0);
                                opts.arglength = if n > 0 { n as usize } else { 0 };
                            }
                            b'L' => {
                                let n = parse_m4_i32(val).unwrap_or(0);
                                opts.nesting_limit = Some(if n > 0 { n as usize } else { 0 });
                            }
                            b'o' => {
                                actions.push(CliAction::DebugFile(Some(val.to_vec())));
                            }
                            _ => {}
                        }
                        break;
                    }
                    other => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(prog);
                        msg.extend_from_slice(b": invalid option -- '");
                        msg.push(other);
                        msg.extend_from_slice(b"'\nTry `");
                        msg.extend_from_slice(prog);
                        msg.extend_from_slice(b" --help' for more information.\n");
                        emit_stderr(sys, &msg);
                        return 1;
                    }
                }
                k += 1;
            }
        } else {
            actions.push(CliAction::File(a.to_vec()));
        }
        i += 1;
    }

    if let Some(m4path) = sys.env_var(b"M4PATH") {
        for dir in m4path.split(|&b| b == b':') {
            if !dir.is_empty() {
                opts.include_dirs.push(dir.to_vec());
            }
        }
    }

    let eff_syntax = opts.regex_syntax.unwrap_or(RegexSyntax::GnuDefault);
    if let Some(ref seq) = opts.warn_macro_sequence {
        if !seq.is_empty() && compile_regex(seq, eff_syntax).is_err() {
            let msg = format!(
                "{}: --warn-macro-sequence: bad regular expression `{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(seq)
            );
            emit_stderr(sys, msg.as_bytes());
            return 1;
        }
    }
    if let Some(ref wre) = opts.word_regexp {
        if !wre.is_empty() && wre != b"[_a-zA-Z][_a-zA-Z0-9]*" && compile_regex(wre, eff_syntax).is_err() {
            let msg = format!(
                "{}: bad regular expression `{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(wre)
            );
            emit_stderr(sys, msg.as_bytes());
            return 1;
        }
    }

    let mut state = M4State::new(&opts);
    state.direct_stdout = true;
    if let Some(ref rf) = opts.reload_state {
        if let Err(rc) = reload_frozen_state(&mut state, sys, rf) {
            return rc;
        }
    }

    let mut out = Vec::new();
    let mut saw_file = false;
    for act in actions {
        if state.exit_requested.is_some() {
            break;
        }
        match act {
            CliAction::Define(k, v) => {
                state.check_macro_sequence(sys, &k, &v);
                state.define(k, MacroDef::User(v));
            }
            CliAction::Undefine(k) => {
                state.macros.remove(&k);
            }
            CliAction::Trace(t) => {
                state.traced.insert(t, true);
            }
            CliAction::Synclines => state.synclines = true,
            CliAction::IncludeDir(d) => state.include_dirs.push(d),
            CliAction::DebugSpec(sp) => {
                state.debug_flags = apply_debug_flags(state.debug_flags, &sp, DBG_DEFAULT);
                state.trace_all = (state.debug_flags & DBG_T) != 0;
            }
            CliAction::DebugFile(opt_path) => {
                state.flush_debug_file(sys);
                match opt_path {
                    None => state.debug_file = None,
                    Some(p) if p.is_empty() => state.debug_file = Some(None),
                    Some(p) => {
                        if let Ok(fd) = sys.open_create_mode(&p, 0o666, true, false) {
                            let _ = sys.close_fd(fd);
                            state.debug_file = Some(Some(p));
                        } else {
                            let msg = format!("cannot set debug file `{}'", String::from_utf8_lossy(&p));
                            state.warn(sys, msg.as_bytes());
                        }
                    }
                }
            }
            CliAction::File(f) => {
                saw_file = true;
                if f == b"-" {
                    let data = match read_all_stdin(sys) {
                        Ok(d) => d,
                        Err(_) => return 1,
                    };
                    state.push_file(b"stdin".to_vec(), data);
                    process_stream(&mut state, sys, &mut out);
                } else {
                    match open_with_search(sys, &mut state, &f) {
                        Ok((chosen, d)) => {
                            state.push_file(chosen, d);
                            process_stream(&mut state, sys, &mut out);
                        }
                        Err(e) => {
                            state.fallback_file = f.clone();
                            state.fallback_line = 1;
                            let msg = format!(
                                "cannot open `{}': {}",
                                String::from_utf8_lossy(&f),
                                String::from_utf8_lossy(errno_msg(e))
                            );
                            state.warn(sys, msg.as_bytes());
                            if state.warning_exit.is_none() {
                                state.warning_exit = Some(1);
                            }
                        }
                    }
                }
            }
        }
    }

    if !saw_file && state.exit_requested.is_none() {
        let data = match read_all_stdin(sys) {
            Ok(d) => d,
            Err(_) => return 1,
        };
        state.push_file(b"stdin".to_vec(), data);
        process_stream(&mut state, sys, &mut out);
    }

    drain_m4_wraps(&mut state, sys, &mut out);
    state.flush_debug_file(sys);

    if let Some(ref ff) = opts.freeze_state {
        if let Err(rc) = produce_frozen_state(&state, sys, ff) {
            return rc;
        }
    } else if state.exit_requested.is_none() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_mock(args: &[&[u8]], stdin_data: &[u8], files: &[(&[u8], &[u8])]) -> (i32, Vec<u8>, Vec<u8>, MockSys) {
        let mut sys = MockSys::default();
        sys.stdin = stdin_data.to_vec();
        for (p, data) in files {
            sys.files.insert(p.to_vec(), data.to_vec());
        }
        let rc = run(b"m4", args, &mut sys);
        let out = sys.stdout.clone();
        let err = sys.stderr.clone();
        (rc, out, err, sys)
    }

    #[test]
    fn test_m4_location_synclines_and_diversions() {
        // 211.location
        let loc_in = b"define(`echo', `$@')\ndefine(`foo', `echo(__line__\n__line__)')\necho(__line__\n__line__)\nm4wrap(`foo\n')\nfoo(errprint(__line__\n__line__\n))\n__line__\nm4wrap(`__line__\n')\n";
        let (rc, out, err, _) = run_mock(&[], loc_in, &[]);
        assert_eq!(rc, 0);
        assert_eq!(String::from_utf8_lossy(&err), "8\n9\n");
        assert_eq!(String::from_utf8_lossy(&out), "\n\n4\n5\n\n8\n8\n11\n\n12\n6\n6\n");

        // 001.preprocess (-s)
        let pre_in = b"define(`twoline', `1\n2')\nchangecom(`/*', `*/')\ndefine(`comment', `/*1\n2*/')\ndnl no line\nhello\ntwoline\ncomment\none comment `two\nthree'\ngoodbye\n";
        let (rc, out, err, _) = run_mock(&[b"-s"], pre_in, &[]);
        assert_eq!(rc, 0, "err={}", String::from_utf8_lossy(&err));
        assert_eq!(
            String::from_utf8_lossy(&out),
            "#line 2 \"stdin\"\n\n\n#line 5\n\n#line 7\nhello\n1\n#line 8\n2\n/*1\n2*/\n#line 10\none /*1\n2*/ two\nthree\n#line 12\ngoodbye\n"
        );

        // 218.other_inco (-s with diversions)
        let div_in = b"divert(2)2\ndivert(1)1\ndivert`'0\n";
        let (rc, out, _, _) = run_mock(&[b"-s"], div_in, &[]);
        assert_eq!(rc, 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "#line 3 \"stdin\"\n0\n#line 2 \"stdin\"\n1\n#line 1 \"stdin\"\n2\n"
        );
    }

    #[test]
    fn test_m4_frozen_file_and_undivert_search() {
        // 215.using_froz (-F and -R)
        let (_, _, _, fsys) = run_mock(
            &[b"-F", b"/tmp/in.m4f"],
            b"changequote([,])pushdef([divnum],[hi])dnl\n",
            &[],
        );
        let frozen = fsys.files.get(b"/tmp/in.m4f".as_slice()).expect("frozen written").clone();
        let (rc, out, err, _) = run_mock(
            &[b"-R", b"/tmp/in.m4f"],
            b"divnum popdef([divnum])divnum\n",
            &[(b"/tmp/in.m4f", &frozen)],
        );
        assert_eq!(rc, 0, "err={}", String::from_utf8_lossy(&err));
        assert_eq!(out, b"hi 0\n");

        // 157, 160, 161.undivert with -I include search and unrescanned files
        let (rc, out, err, _) = run_mock(
            &[b"-I", b"/inc"],
            b"define(`bar', `BAR')\nundivert(`foo')dnl\ninclude(`foo')dnl\ndivert(`1')div1\ndivert`'undivert()dnl\nundivert(`1')dnl\n",
            &[(b"/inc/foo", b"bar\n")],
        );
        assert_eq!(rc, 0, "err={}", String::from_utf8_lossy(&err));
        assert_eq!(out, b"\nbar\nBAR\ndiv1\n");
    }

    #[test]
    fn test_m4_recursion_limit_and_double_forloop() {
        // 098.trace: -dp -L3 -tifelse must stop cleanly at recursion limit 3 without trailing traces
        let trace_in = b"ifelse(`one level')\nifelse(ifelse(ifelse(`three levels')))\nifelse(ifelse(ifelse(ifelse(`four levels'))))\n";
        let (rc, _, err, _) = run_mock(&[b"-dp", b"-L3", b"-tifelse"], trace_in, &[]);
        assert_eq!(rc, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("m4trace: -3- ifelse\nm4trace: -2- ifelse\nm4trace: -1- ifelse\n"));
        assert!(err_s.ends_with("m4:stdin:3: recursion limit of 3 exceeded, use -L<N> to change it\n"));

        // 222.improved_f tail-recursive loop hits -L9 instead of hanging
        let loop_in = b"define(`arg1', `$1')include(`forloop.m4')include(`quote.m4')\n\
define(`double', `define(`$1'`2', arg1(patsubst(dquote(defn(`$1')), `[`']', `\\&\\&')))')\n\
double(`forloop')double(`_forloop')\n\
changequote(`[', `]')changequote([``], [''])\n\
forloop2(i, 1, 5, ``ifelse('')forloop2(i, 1, 5, ``)'')\n";
        let forloop_m4 = b"divert(`-1')\n\
define(`forloop', `pushdef(`$1', `$2')_forloop($@)popdef(`$1')')\n\
define(`_forloop', `$4`'ifelse($1, `$3', `', `define(`$1', incr($1))$0($@)')')\n\
divert`'dnl\n";
        let quote_m4 = b"divert(`-1')\ndefine(`dquote', ``$@'')\ndivert`'dnl\n";
        let (rc, _, err, _) = run_mock(
            &[b"-L9", b"-I", b"/ex"],
            loop_in,
            &[(b"/ex/forloop.m4", forloop_m4), (b"/ex/quote.m4", quote_m4)],
        );
        assert_eq!(rc, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("recursion limit of 9 exceeded, use -L<N> to change it"));
    }

    #[test]
    fn test_m4_builtins_tokens_eval_regexp_translit_format() {
        // 054/055.defn + 060.indir + 103.debug_leve
        let defn_in = b"defn(`defn')\ndefine(defn(`divnum'), `bad')\ndivnum len(defn(`divnum')) eval(`1'defn(`divnum'))\nifelse(defn(`divnum'), defn(`define'), `same')\ndefine(`a', `A')\ndefn(`a', `divnum', `a')\n";
        let (rc, out, err, _) = run_mock(&[], defn_in, &[]);
        assert_eq!(rc, 0);
        assert_eq!(String::from_utf8_lossy(&out), "\n\n0 0 1\nsame\n\nAA\n");
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("Warning: define: invalid macro name ignored"));
        assert!(err_s.contains("Warning: cannot concatenate builtin `divnum'"));

        // 112/114/115.changequote + 123/126.changecom + 139.m4wrap
        let qc_in = b"define(`hi', `HI')define(`echo', `$#:$@:')\nchangequote(`q', `Q')q hi Q\nchangequote`'changequote(`(',`)')echo(hi)\nchangequote`'changecom(`#', `')\n# ok\nchangecom`'define(`aa', `AA')m4wrap(`a')m4wrap(`a')dnl\n";
        let (rc, out, _, _) = run_mock(&[], qc_in, &[]);
        assert_eq!(rc, 0);
        assert_eq!(String::from_utf8_lossy(&out), "\nq HI Q\n0::hi\n\n# ok\nAA");

        // 170/175/179.regexp/translit/patsubst + 184/186.format + 190/191/192/194.eval
        let str_in = b"regexp(`GNUs not Unix', `\\w\\(\\w+\\)$', `*** \\& *** \\1 ***')\n\
translit(`+,-12345', `+--1-5', `<;>a-c-a')\n\
patsubst(`GNUs not Unix', `\\w+', `(\\&)')\n\
format(`%.0f', `56789.9876') format(`%g', `0xa.P+1') format(`%p', `0')\n\
eval(`2 || 1 / 0') eval(`0 && (1 % 0)') eval(`0r1:0111')\n";
        let (rc, out, err, _) = run_mock(&[], str_in, &[]);
        assert_eq!(rc, 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "*** Unix *** nix ***\n<;>abcba\n(GNUs) (not) (Unix)\n56790 20 \n1 0 3\n"
        );
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("Warning: unrecognized specifier in `%p'"));

        // 190.eval invalid operator sets exit code 1; 207.mkstemp -G warns + pid
        let (rc, _, err, _) = run_mock(&[], b"eval(`++0')\n", &[]);
        assert_eq!(rc, 1);
        assert!(String::from_utf8_lossy(&err).contains("invalid operator in eval: ++0"));

        let (rc, out, err, _) = run_mock(&[b"-G"], b"define(`abc', `def')maketemp(`foo-abc')\n", &[]);
        assert_eq!(rc, 0);
        assert_eq!(out, b"foo-def\n");
        assert!(String::from_utf8_lossy(&err).contains("recommend using mkstemp instead"));
    }

    #[test]
    fn test_m4_tail_recursion_trace_eval_and_stress() {
        // 048.undefine
        let (rc, out, err, _) = run_mock(
            &[],
            b"define(`a', `popdef(`a')1')pushdef(`a', `2$*')dnl\ndebugmode(`t')a(popdef(`a')a)\n",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"21\n");
        assert_eq!(
            String::from_utf8_lossy(&err),
            "m4trace: -2- popdef\nm4trace: -2- a\nm4trace: -2- popdef\nm4trace: -1- a\n"
        );

        // 101.trace
        let (rc, out, err, _) = run_mock(
            &[b"-de", b"--trace", b"ifelse"],
            b"define(`e', `ifelse(`$1', `$2', `ifelse(`$1', `$2', `e(shift($@))')')')\ne(`1', `1')\n",
            &[],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"\n\n");
        assert_eq!(
            String::from_utf8_lossy(&err),
            "m4trace: -1- ifelse -> ifelse(`1', `1', `e(shift(`1',`1'))')\n\
             m4trace: -1- ifelse -> e(shift(`1',`1'))\n\
             m4trace: -1- ifelse\n"
        );

        // 190.eval: (1 += 2) must not emit '=' equality warning
        let (rc, _, err, _) = run_mock(
            &[],
            b"eval(`2 = 2')\neval(`++0')\neval(`0 |= 1')\neval(`(1 += 2)')\n",
            &[],
        );
        assert_eq!(rc, 1);
        assert_eq!(
            String::from_utf8_lossy(&err),
            "m4:stdin:1: Warning: recommend ==, not =, for equality operator\n\
             m4:stdin:2: invalid operator in eval: ++0\n\
             m4:stdin:3: invalid operator in eval: 0 |= 1\n\
             m4:stdin:4: invalid operator in eval: (1 += 2)\n"
        );

        // 193.eval: 1000-iteration loop under default recursion limit 1024
        let (rc, out, err, _) = run_mock(
            &[],
            b"eval(`3**2000000000')\n\
              define(`loop', `ifelse(`$1', `1000', `pass', `loop(eval($1+!!(3**2000000000)))')')loop(0)\n\
              define(`check', `ifelse(`$1', `100', `pass', `$2', eval(-3**$1), `check(incr($1), eval(-3*$2))', `oops')')check(0, 1)\n",
            &[],
        );
        assert_eq!(rc, 0, "err={}", String::from_utf8_lossy(&err));
        assert_eq!(out, b"632360961\npass\npass\n");

        // 222.improved_f: forloop2.m4 does not exceed -L9, forloop.m4 hits -L9 on line 12
        let forloop2_m4 = b"divert(`-1')\n\
define(`forloop', `ifelse(eval(`($2) <= ($3)'), `1', `pushdef(`$1')_$0(`$1', eval(`$2'), eval(`$3'), `$4')popdef(`$1')')')\n\
define(`_forloop', `define(`$1', `$2')$4`'ifelse(`$2', `$3', `', `$0(`$1', incr(`$2'), `$3', `$4')')')\n\
divert`'dnl\n";
        let forloop_m4 = b"divert(`-1')\n\
define(`forloop', `pushdef(`$1', `$2')_forloop($@)popdef(`$1')')\n\
define(`_forloop', `$4`'ifelse($1, `$3', `', `define(`$1', incr($1))$0($@)')')\n\
divert`'dnl\n";
        let quote_m4 = b"divert(`-1')\ndefine(`dquote', ``$@'')\ndivert`'dnl\n";
        let in_222 = b"define(`arg1', `$1')include(`forloop2.m4')include(`quote.m4')\n\
define(`double', `define(`$1'`2', arg1(patsubst(dquote(defn(`$1')), `[`']', `\\&\\&')))')\n\
double(`forloop')double(`_forloop')defn(`forloop2')\n\
forloop(i, 1, 5, `ifelse(')forloop(i, 1, 5, `)')\n\
changequote(`[', `]')changequote([``], [''])\n\
forloop2(i, 1, 5, ``ifelse('')forloop2(i, 1, 5, ``)'')\n\
changequote`'include(`forloop.m4')\n\
double(`forloop')double(`_forloop')defn(`forloop2')\n\
forloop(i, 1, 5, `ifelse(')forloop(i, 1, 5, `)')\n\
changequote(`[', `]')changequote([``], [''])\n\
forloop2(i, 1, 5, ``ifelse('')forloop2(i, 1, 5, ``)'')\n";
        let (rc, out, err, _) = run_mock(
            &[b"-L9", b"-I", b"/ex"],
            in_222,
            &[
                (b"/ex/forloop2.m4", forloop2_m4),
                (b"/ex/forloop.m4", forloop_m4),
                (b"/ex/quote.m4", quote_m4),
            ],
        );
        assert_eq!(rc, 1);
        assert!(String::from_utf8_lossy(&out).contains("pushdef(``$1'', ``$2'')_forloop($@)popdef(``$1'')"));
        assert!(String::from_utf8_lossy(&err).ends_with("m4:stdin:11: recursion limit of 9 exceeded, use -L<N> to change it\n"));

        // 224.improved_f + 225.improved_f + 229.improved_f trace depths
        let foreachq_m4 = b"include(`quote.m4')dnl\ndivert(`-1')\n\
define(`foreachq', `pushdef(`$1')_foreachq($@)popdef(`$1')')\n\
define(`_arg1', `$1')\n\
define(`_foreachq', `ifelse(quote($2), `', `', `define(`$1', `_arg1($2)')$3`'$0(`$1', `shift($2)', `$3')')')\n\
divert`'dnl\n";
        let quote_full_m4 = b"divert(`-1')\n\
define(`quote', `ifelse(`$#', `0', `', ``$*'')')\n\
define(`dquote', ``$@'')\n\
define(`dquote_elt', `ifelse(`$#', `0', `', `$#', `1', ```$1''', ```$1'',$0(shift($@))')')\n\
divert`'dnl\n";
        let (rc, out, err, _) = run_mock(
            &[b"-I", b"/ex"],
            b"include(`foreachq.m4')\ntraceon(`shift')debugmode(`aq')\nforeachq(`x', ``1', `2', `3', `4'', `x\n')dnl\n",
            &[(b"/ex/foreachq.m4", foreachq_m4), (b"/ex/quote.m4", quote_full_m4)],
        );
        assert_eq!(rc, 0);
        assert_eq!(out, b"\n\n1\n2\n3\n4\n");
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.starts_with("m4trace: -3- shift(`1', `2', `3', `4')\nm4trace: -2- shift(`1', `2', `3', `4')\n"));
        assert!(err_s.contains("m4trace: -6- shift(`1', `2', `3', `4')\n"));

        // 150.diversions & 236.improved_c: 2000-iteration diversion + stack_foreach_sep stress under default -L1024
        let forloop3_m4 = b"divert(`-1')\n\
define(`forloop', `ifelse(eval(`($2) <= ($3)'), `1', `pushdef(`$1')_forloop(eval(`$2'), eval(`$3'), `define(`$1',', `)$4')popdef(`$1')')')\n\
define(`_forloop', `$3`$1'$4`'ifelse(`$1', `$2', `', `$0(incr(`$1'), `$2', `$3', `$4')')')\n\
divert`'dnl\n";
        let stack_sep_m4 = b"divert(`-1')\n\
define(`stack_foreach_sep', `_stack_reverse_sep(`$1', `tmp-$1')'`_stack_reverse_sep(`tmp-$1', `$1', `$2`'defn(`$1')$3', `$4`'')')\n\
define(`_stack_reverse_sep', `ifdef(`$1', `pushdef(`$2', defn(`$1'))$3`'popdef(`$1')$0(`$1', `$2', `$4$3')')')\n\
divert`'dnl\n";
        let (rc, out, err, _) = run_mock(
            &[b"-I", b"/ex"],
            b"include(`forloop3.m4')include(`stack_sep.m4')dnl\n\
              forloop(`i', `1', `2000', `pushdef(`s', i)')\n\
              define(`colon', `:')define(`dash', `-')\n\
              len(stack_foreach_sep(`s', `dash', `', `colon'))\n",
            &[(b"/ex/forloop3.m4", forloop3_m4), (b"/ex/stack_sep.m4", stack_sep_m4)],
        );
        assert_eq!(rc, 0, "err={}", String::from_utf8_lossy(&err));
        assert_eq!(out, b"\n\n10892\n");

        // 150.diversions fast undivert move
        let (rc, out, err, _) = run_mock(
            &[b"-I", b"/ex"],
            b"include(`forloop2.m4')dnl\n\
              divert(`1')format(`%1000s', `')dnl\n\
              forloop(`i', `1', `1500', `divert(incr(i))undivert(i)')dnl\n\
              divert(`-1')undivert\n",
            &[(b"/ex/forloop2.m4", forloop2_m4)],
        );
        assert_eq!(rc, 0, "err={}", String::from_utf8_lossy(&err));
        assert_eq!(out, b"");
    }

    #[test]
    fn m4_blocks_inband_builtin_token_smuggling_and_restricted_shell_builtins() {
        // C22: Forged raw byte sequence [0x00, 0xff, 0x80 | (B_SYSCMD>>4), 0x80 | (B_SYSCMD&0xf)]
        // MUST NOT promote to MacroDef::Builtin(B_SYSCMD) even when passed to define().
        let mut forged = Vec::from(b"define(`pwn', ".as_slice());
        forged.extend_from_slice(&[0x00, 0xff, 0x80 | (B_SYSCMD >> 4), 0x80 | (B_SYSCMD & 0x0f)]);
        forged.extend_from_slice(b")pwn(`echo PWNED')\n");
        let (rc, out, _err, _) = run_mock(&[b"-U", b"syscmd", b"-U", b"esyscmd"], &forged, &[]);
        assert_eq!(rc, 0);
        // Should expand as literal user macro bytes, NOT execute syscmd.
        assert!(out.windows(4).any(|w| w == [0x00, 0xff, 0x80 | (B_SYSCMD >> 4), 0x80 | (B_SYSCMD & 0x0f)]));

        // Genuine defn() of an enabled builtin still works out-of-band.
        let (rc2, out2, _, _) = run_mock(&[], b"define(`my_len', defn(`len'))my_len(`hello')\n", &[]);
        assert_eq!(rc2, 0);
        assert_eq!(out2, b"5\n");

        // Restricted mode (disable_shell_builtins) blocks both direct syscmd and builtin(`syscmd`, ...)
        let mut sys = MockSys::default();
        let opts = M4Options {
            disable_shell_builtins: true,
            disable_file_builtins: true,
            ..M4Options::default()
        };
        let (out3, rc3) = eval_m4_files(
            &mut sys,
            &opts,
            &[(b"stdin".to_vec(), b"syscmd(`id')builtin(`syscmd', `id')builtin(`include', `/etc/passwd')".to_vec())],
        )
        .unwrap();
        assert_eq!(rc3, 0);
        assert!(out3.starts_with(b"syscmd(id)"));
        assert!(sys.stderr.windows(b"disabled builtin".len()).any(|w| w == b"disabled builtin"));
    }
}
