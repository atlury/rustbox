// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::argmatch::{ArgMatchError, argmatch};
use rustbox_core::diag::{append_strerror, format_error, short_program_name};
use rustbox_sedes::compat::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::{primitives::{Access, Sys, read_contents}, stream::Reader};

use crate::common::{emit_stderr, emit_stdout_exit, write_stdout_checked};
use crate::ports::mktemp::fill_random_xs;

pub fn m4(argv: &[&[u8]]) -> Result<(), String> {
    let mut sys = Sys::confine(Access::Env)?;
    rustbox_sys::stream::exit(run_m4(&mut sys, argv))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MacroValue {
    Builtin(Builtin),
    Text(Rc<[u8]>),
}

impl MacroValue {
    #[inline]
    fn from_vec(v: Vec<u8>) -> Self {
        Self::Text(Rc::from(v))
    }

    #[inline]
    fn empty_text() -> Self {
        Self::Text(Rc::from(&[][..]))
    }

    fn text(&self) -> &[u8] {
        match self {
            Self::Text(bytes) => bytes,
            Self::Builtin(_) => &[],
        }
    }

    fn builtin(&self) -> Option<Builtin> {
        match self {
            Self::Builtin(id) => Some(*id),
            Self::Text(_) => None,
        }
    }
}

macro_rules! m4_builtins {
    ($( $variant:ident => $name:literal ),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        enum Builtin { $( $variant ),+ }

        impl Builtin {
            const ALL: &[Self] = &[$(Self::$variant),+];

            fn name(self) -> &'static [u8] {
                const NAMES: &[&[u8]] = &[$($name),+];
                NAMES[self as usize]
            }

            fn from_name(name: &[u8]) -> Option<Self> {
                Self::ALL.iter().copied().find(|id| id.name() == name)
            }
        }
    };
}

m4_builtins! {
    Define => b"define", Undefine => b"undefine", Defn => b"defn",
    Pushdef => b"pushdef", Popdef => b"popdef", Ifdef => b"ifdef",
    Ifelse => b"ifelse", Dnl => b"dnl", Eval => b"eval",
    Substr => b"substr", Translit => b"translit", Regexp => b"regexp",
    Patsubst => b"patsubst", Format => b"format", Include => b"include",
    Sinclude => b"sinclude", Len => b"len", Index => b"index",
    Incr => b"incr", Decr => b"decr", Shift => b"shift",
    Errprint => b"errprint", Divert => b"divert", Undivert => b"undivert",
    Divnum => b"divnum", Changequote => b"changequote", Changecom => b"changecom", Changeword => b"changeword",
    M4Exit => b"m4exit", Dumpdef => b"dumpdef", Builtin => b"builtin",
    Indir => b"indir", M4Wrap => b"m4wrap", File => b"__file__",
    Line => b"__line__", Program => b"__program__", Debugmode => b"debugmode",
    Debugfile => b"debugfile", Traceon => b"traceon", Traceoff => b"traceoff",
    Syscmd => b"syscmd", Esyscmd => b"esyscmd", Sysval => b"sysval",
    Maketemp => b"maketemp", Mkstemp => b"mkstemp",
}

impl Builtin {
    fn needs_parens(self) -> bool {
        !matches!(self, Self::Dnl | Self::Divnum | Self::Divert | Self::Undivert |
            Self::M4Exit | Self::Changequote | Self::Changecom | Self::Dumpdef |
            Self::File | Self::Line | Self::Program | Self::Sysval | Self::Traceon |
            Self::Traceoff | Self::Debugmode | Self::Debugfile)
    }

    fn gnu_extension(self) -> bool {
        matches!(self, Self::Changeword | Self::File | Self::Line | Self::Program | Self::Builtin | Self::Debugmode
            | Self::Debugfile | Self::Esyscmd | Self::Format | Self::Indir | Self::Patsubst | Self::Regexp)
    }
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
const DBG_C: u16 = 1 << 8;
const DBG_X: u16 = 1 << 9;
const DBG_DEFAULT: u16 = DBG_A | DBG_E | DBG_Q;

fn debug_mask(flags: &[u8]) -> Option<u16> {
    if flags.is_empty() { return Some(DBG_DEFAULT); }
    let mut mask = 0;
    for b in flags {
        mask |= match b {
            b'a' => DBG_A,
            b'e' => DBG_E,
            b'q' => DBG_Q,
            b't' => DBG_T,
            b'l' => DBG_L,
            b'f' => DBG_F,
            b'p' => DBG_P,
            b'i' => DBG_I,
            b'c' => DBG_C,
            b'x' => DBG_X,
            b'V' => DBG_A | DBG_E | DBG_Q | DBG_T | DBG_L | DBG_F | DBG_P | DBG_I | DBG_C | DBG_X,
            _ => return None,
        };
    }
    Some(mask)
}

fn change_debug_flags(current: u16, spec: &[u8]) -> Option<u16> {
    match spec.split_first() {
        Some((b'+', rest)) => Some(current | debug_mask(rest)?),
        Some((b'-', rest)) => Some(current & !debug_mask(rest)?),
        _ => debug_mask(spec),
    }
}

#[derive(Clone, Debug, Default)]
struct M4Options {
    program_name: Vec<u8>,
    prefix_builtins: bool,
    traditional: bool,
    interactive: bool,
    fatal_warnings: bool,
    fatal_warnings_stop: bool,
    suppress_warnings: bool,
    arglength: usize,
    nesting_limit: Option<usize>,
    word_regexp: Option<Vec<u8>>,
    warn_macro_sequence: Option<Vec<u8>>,
    regex_syntax: Option<RegexSyntax>,
    freeze_state: Option<Vec<u8>>,
    reload_state: Option<Vec<u8>>,
    include_dirs: Vec<Vec<u8>>,
}

struct Chunk {
    bytes: Vec<u8>,
    pos: usize,
    is_file: bool,
    reader: Option<Reader>,
    read_failed: bool,
    orig_file: Rc<[u8]>,
    line: usize,
    pending_nl: bool,
    builtin_token: Option<Builtin>,
}

impl Chunk {
    // Fetch only when the parser actually needs another byte. A short read
    // does not end a token. Keep any partial delimiter or lookahead intact.
    fn at(&mut self, offset: usize) -> Option<u8> {
        while offset >= self.bytes.len() - self.pos {
            let input = self.reader.as_ref()?;
            self.bytes.drain(..self.pos);
            self.pos = 0;
            let end = self.bytes.len();
            self.bytes.resize(end + 8192, 0);
            let n = input.read(&mut self.bytes[end..]).unwrap_or_else(|_| {
                self.read_failed = true;
                0
            });
            self.bytes.truncate(end + n);
            if n == 0 {
                self.reader = None;
                break;
            }
        }
        self.bytes.get(self.pos + offset).copied()
    }

    fn token_location(&self) -> (Rc<[u8]>, usize) {
        (self.orig_file.clone(), self.line + usize::from(self.is_file && self.pending_nl))
    }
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
    macros: rustbox_core::fxhash::FxMap<Vec<u8>, Vec<MacroValue>>,
    traced: rustbox_core::fxhash::FxMap<Vec<u8>, ()>,
    debug_flags: u16,
    call_id: u64,
    trace_buf: Vec<u8>,
    fatal_warnings: bool,
    fatal_warnings_stop: bool,
    suppress_warnings: bool,
    traditional: bool,
    interactive: bool,
    synclines: bool,
    arglength: usize,
    nesting_limit: usize,
    word_regexp: Option<CompiledRegex>,
    macro_sequence: Option<Rc<CompiledRegex>>,
    regex_syntax: RegexSyntax,
    debug_file: Option<Option<i32>>,
    debug_buf: Vec<u8>,
    pending_debug: Vec<Vec<u8>>,
    program_name: Vec<u8>,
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
    start_of_output_line: bool,
    output_current_line: i32,
    substitute_warned: bool,
    chunks: Vec<Chunk>,
    wraps: Vec<(Rc<[u8]>, usize, Vec<u8>)>,
    fallback_file: Rc<[u8]>,
    fallback_line: usize,
    call_file: Option<Rc<[u8]>>,
    call_line: Option<usize>,
    sysval: i32,
    regex_cache: Option<(Vec<u8>, Rc<CompiledRegex>)>,
    pending_builtin_token: Option<Builtin>,
    stdout_err: Option<i32>,
}

impl M4State {
    fn new(opts: &M4Options) -> Self {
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
            macros: rustbox_core::fxhash::FxMap::with_capacity(128),
            traced: rustbox_core::fxhash::FxMap::new(),
            debug_flags: 0,
            call_id: 0,
            trace_buf: Vec::new(),
            fatal_warnings: opts.fatal_warnings,
            fatal_warnings_stop: opts.fatal_warnings_stop,
            suppress_warnings: opts.suppress_warnings,
            traditional: opts.traditional,
            interactive: opts.interactive,
            synclines: false,
            arglength: opts.arglength,
            nesting_limit: opts.nesting_limit.unwrap_or(1024),
            word_regexp,
            macro_sequence: macro_sequence.map(Rc::new),
            regex_syntax,
            debug_file: None,
            debug_buf: Vec::new(),
            pending_debug: Vec::new(),
            program_name: if opts.program_name.is_empty() {
                b"m4".to_vec()
            } else {
                opts.program_name.clone()
            },
            include_dirs: opts.include_dirs.clone(),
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
            substitute_warned: false,
            chunks: Vec::new(),
            wraps: Vec::new(),
            fallback_file: Rc::from(&b"stdin"[..]),
            fallback_line: 1,
            call_file: None,
            call_line: None,
            sysval: 0,
            regex_cache: None,
            pending_builtin_token: None,
            stdout_err: None,
        };
        for &id in Builtin::ALL {
            if opts.traditional && id.gnu_extension() {
                continue;
            }
            let mut name = Vec::new();
            if opts.prefix_builtins {
                name.extend_from_slice(b"m4_");
            }
            name.extend_from_slice(id.name());
            s.define(name, MacroValue::Builtin(id));
        }
        let predefined: &[&[u8]] = if opts.traditional { &[b"unix"] } else { &[b"__gnu__", b"__unix__"] };
        for &name in predefined {
            s.define(name.to_vec(), MacroValue::empty_text());
        }
        s
    }

    fn current_file(&self) -> &Rc<[u8]> {
        if let Some(ref f) = self.call_file {
            return f;
        }
        for ch in self.chunks.iter().rev() {
            if ch.pos < ch.bytes.len() || ch.reader.is_some() {
                return &ch.orig_file;
            }
        }
        &self.fallback_file
    }

    fn current_line(&self) -> usize {
        if let Some(l) = self.call_line {
            return l;
        }
        for ch in self.chunks.iter().rev() {
            if ch.pos < ch.bytes.len() || ch.reader.is_some() {
                return ch.line;
            }
        }
        self.fallback_line
    }

    fn current_file_line(&self) -> (Rc<[u8]>, usize) {
        (self.current_file().clone(), self.current_line())
    }

    fn define(&mut self, name: Vec<u8>, def: MacroValue) {
        if let Some(stack) = self.macros.get_mut(&name) {
            if let Some(top) = stack.last_mut() {
                *top = def;
                return;
            }
        }
        self.macros.insert(name, vec![def]);
    }

    fn pushdef(&mut self, name: Vec<u8>, def: MacroValue) {
        self.macros.get_or_insert_with(name, Vec::new).push(def);
    }

    fn popdef(&mut self, name: &[u8]) {
        if let Some(stack) = self.macros.get_mut(name) {
            stack.pop();
            if stack.is_empty() {
                self.macros.remove(name);
            }
        }
    }

    fn warn_at(&mut self, sys: &mut Sys, file: &[u8], line_no: usize, msg: &[u8]) {
        let mut line = Vec::new();
        push_bytes!(line, short_program_name(&self.program_name), b":", file, format!(":{line_no}: ").as_bytes(), msg);
        line.push(b'\n');
        emit_stderr(sys, &line);
        if self.fatal_warnings && self.warning_exit.is_none() {
            self.warning_exit = Some(1);
        }
        if self.fatal_warnings_stop && self.exit_requested.is_none() {
            self.exit_requested = Some(1);
        }
    }

    fn warn(&mut self, sys: &mut Sys, msg: &[u8]) {
        let (f, l) = self.current_file_line();
        self.warn_at(sys, &f, l, msg);
    }

    fn pattern(&mut self, sys: &mut Sys, pat: &[u8]) -> Option<Rc<CompiledRegex>> {
        if let Some((prev, re)) = &self.regex_cache && prev == pat {
            return Some(re.clone());
        }
        let Ok(re) = compile_regex(pat, self.regex_syntax) else {
            self.warn(sys, format!("bad regular expression: `{}'", String::from_utf8_lossy(pat)).as_bytes());
            return None;
        };
        let re = Rc::new(re);
        self.regex_cache = Some((pat.to_vec(), re.clone()));
        Some(re)
    }

    fn check_macro_sequence(&mut self, sys: &mut Sys, name: &[u8], text: &[u8]) {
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

    fn flush_debug_file(&mut self, sys: &mut Sys) {
        self.flush_pending_debug(sys);
        if let Some(Some(fd)) = self.debug_file {
            if let Err(e) = sys.write_fd(fd, &self.debug_buf) {
                emit_stderr(sys, &format_error(&self.program_name, Some(e), b"debug write error"));
                self.warning_exit = Some(1);
            }
        }
        self.debug_buf.clear();
    }

    fn set_debug_file(&mut self, sys: &mut Sys, name: Option<&[u8]>) {
        self.flush_debug_file(sys);
        let next = match name {
            None => None,
            Some(b"") => Some(None),
            Some(path) => match sys.open_write_target(path, true) {
                Ok(fd) => Some(Some(fd)),
                Err(e) => {
                    self.warn(sys, &operand_error(b"cannot set debug file", path, e));
                    return;
                }
            }
        };
        if let Some(Some(fd)) = self.debug_file {
            if let Err(e) = sys.close_fd(fd) {
                emit_stderr(sys, &format_error(&self.program_name, Some(e), b"debug close error"));
                self.warning_exit = Some(1);
            }
        }
        self.debug_file = next;
    }

    fn flush_pending_debug(&mut self, sys: &mut Sys) {
        if self.pending_debug.is_empty() {
            return;
        }
        let msgs = core::mem::take(&mut self.pending_debug);
        for m in msgs {
            emit_debug(sys, &self.debug_file, &mut self.debug_buf, &m);
        }
    }

    fn debug_header(&self, location: Option<(&[u8], usize)>) -> Vec<u8> {
        let mut buf = b"m4debug:".to_vec();
        if let Some((file, line)) = location {
            append_debug_location(&mut buf, self.debug_flags, file, line);
        }
        buf.push(b' ');
        buf
    }

    fn debug_msg(&mut self, sys: &mut Sys, bytes: &[u8]) {
        let mut line = self.debug_header(self.call_file.as_deref().zip(self.call_line));
        push_bytes!(line, bytes, b'\n');
        emit_debug(sys, &self.debug_file, &mut self.debug_buf, &line);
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

    fn drain_diversions(&mut self, out: &mut Vec<u8>) {
        for (number, data) in core::mem::take(&mut self.diversions) {
            if number > 0 {
                if out.is_empty() {
                    *out = data;
                } else {
                    out.extend_from_slice(&data);
                }
            }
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
                    push_bytes!(emitted, b" \"", tok_file, b'"');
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

    fn push_builtin_token(&mut self, bid: Builtin, file: Rc<[u8]>, line: usize) {
        self.chunks.push(Chunk {
            bytes: Vec::new(),
            pos: 0,
            is_file: false,
            reader: None,
            read_failed: false,
            orig_file: file,
            line,
            pending_nl: false,
            builtin_token: Some(bid),
        });
    }

    fn take_builtin_token(&mut self) -> Option<Builtin> {
        self.pop_finished();
        if self.chunks.last().and_then(|c| c.builtin_token).is_some() {
            return self.chunks.pop().and_then(|c| c.builtin_token);
        }
        None
    }

    fn push_text_at(&mut self, bytes: Vec<u8>, file: Rc<[u8]>, line: usize) {
        if !bytes.is_empty() {
            // Tail-call optimization: drop already-consumed string chunks.
            while let Some(top) = self.chunks.last() {
                if !top.is_file && top.builtin_token.is_none() && top.pos >= top.bytes.len() {
                    self.chunks.pop();
                } else {
                    break;
                }
            }
            self.chunks.push(Chunk {
                bytes,
                pos: 0,
                is_file: false,
                reader: None,
                read_failed: false,
                orig_file: file,
                line,
                pending_nl: false,
                builtin_token: None,
            });
        }
    }

    fn push_file(&mut self, sys: &mut Sys, file: Vec<u8>, input: Reader) {
        let (bytes, reader) = if self.interactive {
            (Vec::new(), Some(input))
        } else {
            match read_contents(input) {
                Ok(data) => (data, None),
                Err(e) => {
                    emit_stderr(sys, &format_error(&self.program_name, None, &operand_error(b"cannot read", &file, e)));
                    self.warning_exit = Some(1);
                    return;
                }
            }
        };
        if (self.debug_flags & DBG_I) != 0 {
            let mut m = self.debug_header(self.call_file.as_deref().zip(self.call_line));
            push_bytes!(m, b"input read from ", &file, b'\n');
            self.pending_debug.push(m);
        }
        self.output_current_line = -1;
        let file: Rc<[u8]> = file.into();
        self.fallback_file = file.clone();
        self.fallback_line = 1;
        self.chunks.push(Chunk {
            bytes,
            pos: 0,
            is_file: true,
            reader,
            read_failed: false,
            orig_file: file,
            line: 1,
            pending_nl: false,
            builtin_token: None,
        });
    }

    fn pop_finished(&mut self) {
        while self.chunks.last_mut().is_some_and(|top| top.builtin_token.is_none() && top.at(0).is_none()) {
            let Some(done) = self.chunks.pop() else { break };
            if done.read_failed {
                let _ = rustbox_sys::write_fd(2, &format_error(&self.program_name, None, b"read error"));
                self.exit_requested = Some(1);
            }
            if done.is_file {
                let eof_line = done.line + usize::from(done.pending_nl);
                if self.debug_flags & DBG_I != 0 {
                    let mut m = self.debug_header(Some((&done.orig_file, eof_line)));
                    if let Some(prev) = self.chunks.iter().rev().find(|ch| ch.is_file || ch.pos < ch.bytes.len()) {
                        push_bytes!(m, b"input reverted to ", prev.orig_file.as_ref(), format!(", line {}", prev.line).as_bytes());
                    } else {
                        m.extend_from_slice(b"input exhausted");
                    }
                    m.push(b'\n');
                    self.pending_debug.push(m);
                }
                self.fallback_file = done.orig_file;
                self.fallback_line = done.line;
                self.output_current_line = -1;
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
        if top.is_file {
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

    fn starts_at(chunks: &mut [Chunk], delimiter: &[u8]) -> bool {
        if delimiter.is_empty() {
            return false;
        }
        let mut expected = delimiter.iter();
        for chunk in chunks.iter_mut().rev() {
            if chunk.builtin_token.is_some() {
                break;
            }
            let mut i = 0;
            while let Some(b) = chunk.at(i) {
                if expected.next() != Some(&b) {
                    return false;
                }
                if expected.len() == 0 {
                    return true;
                }
                i += 1;
            }
        }
        false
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

fn scan_quoted_stream(state: &mut M4State, sys: &mut Sys) -> Option<Vec<u8>> {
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
            if let Some(rel) = rustbox_sedes::bytes::memchr2(lq0, rq0, rem) {
                let take = &rem[..=rel];
                let delim = rem[rel];
                if top.is_file {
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
                if top.is_file {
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
    state.consume_n(state.lquote.len(), None);
    let (start_file, start_line) = state.current_file_line();
    let mut nest = 1usize;
    while state.peek_byte().is_some() {
        if M4State::starts_at(&mut state.chunks, &state.rquote) {
            nest -= 1;
            if nest == 0 {
                state.consume_n(state.rquote.len(), None);
                return Some(out);
            }
            state.consume_n(state.rquote.len(), Some(&mut out));
        } else if M4State::starts_at(&mut state.chunks, &state.lquote) {
            nest += 1;
            state.consume_n(state.lquote.len(), Some(&mut out));
        } else if let Some(b) = state.next_byte() {
            out.push(b);
        }
    }
    let mut msg = b"m4:".to_vec();
    push_bytes!(msg, start_file.as_ref(), format!(":{start_line}: ERROR: end of file in string\n").as_bytes());
    emit_stderr(sys, &msg);
    state.exit_requested = Some(1);
    None
}

fn scan_comment_stream(state: &mut M4State, sys: &mut Sys) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    state.consume_n(state.bcom.len(), Some(&mut buf));
    let (start_file, start_line) = state.current_file_line();
    if state.ecom.len() == 1 {
        let ec0 = state.ecom[0];
        loop {
            state.pop_finished();
            let Some(top) = state.chunks.last_mut() else {
                break;
            };
            let rem = &top.bytes[top.pos..];
            if let Some(rel) = rustbox_sedes::bytes::memchr(ec0, rem) {
                let take = &rem[..=rel];
                if top.is_file {
                    advance_file_slice(&mut top.line, &mut top.pending_nl, take);
                }
                buf.extend_from_slice(take);
                top.pos += rel + 1;
                return Some(buf);
            } else {
                if top.is_file {
                    advance_file_slice(&mut top.line, &mut top.pending_nl, rem);
                }
                buf.extend_from_slice(rem);
                top.pos = top.bytes.len();
            }
        }
    } else {
        while state.peek_byte().is_some() {
            if M4State::starts_at(&mut state.chunks, &state.ecom) {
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
    push_bytes!(msg, start_file.as_ref(), format!(":{start_line}: ERROR: end of file in comment\n").as_bytes());
    emit_stderr(sys, &msg);
    state.exit_requested = Some(1);
    None
}

fn try_scan_word_regexp(state: &mut M4State) -> Option<(Vec<u8>, Vec<u8>)> {
    let re = state.word_regexp.as_ref()?;
    // A custom word must match at every prefix, including across expansion
    // boundaries. Keep the original spelling for undefined captured names.
    let mut word = Vec::new();
    let mut capture = None;
    'scan: for chunk in state.chunks.iter_mut().rev() {
        if chunk.builtin_token.is_some() {
            break;
        }
        let mut i = 0;
        while let Some(byte) = chunk.at(i) {
            i += 1;
            word.push(byte);
            match re.match_anchored_expr(&word) {
                Some((n, group)) if n == word.len() => capture = group,
                _ => {
                    word.pop();
                    break 'scan;
                }
            }
        }
    }
    if word.is_empty() {
        return None;
    }
    state.consume_n(word.len(), None);
    let key = capture.map_or(&word[..], |(s, e)| &word[s..e]).to_vec();
    Some((word, key))
}

fn scan_ident_into(state: &mut M4State, ident: &mut Vec<u8>) {
    ident.clear();
    while let Some(top) = state.chunks.last_mut() {
        let rem = &top.bytes[top.pos..];
        let len = rem.iter().position(|&b| !is_ident_cont(b)).unwrap_or(rem.len());
        if top.is_file {
            advance_file_slice(&mut top.line, &mut top.pending_nl, &rem[..len]);
        }
        ident.extend_from_slice(&rem[..len]);
        top.pos += len;
        if len < rem.len() {
            break;
        }
        // Look ahead without switching files before this token has been emitted.
        let following = state.chunks.iter_mut().rev()
            .take_while(|ch| ch.builtin_token.is_none())
            .find_map(|ch| ch.at(0));
        if !following.is_some_and(is_ident_cont) {
            break;
        }
        state.pop_finished();
    }
}

fn collect_args_stream(
    state: &mut M4State,
    sys: &mut Sys,
    out: &mut Vec<u8>,
    groks_macro: bool,
) -> Option<Vec<MacroValue>> {
    if state.peek_byte() != Some(b'(') {
        return None;
    }
    state.next_byte();
    let (open_file, open_line) = state.current_file_line();
    let mut args = Vec::new();
    let mut cur = Vec::new();
    let mut arg_func: Option<Builtin> = None;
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
        if M4State::starts_at(&mut state.chunks, &state.bcom) {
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
        if M4State::starts_at(&mut state.chunks, &state.lquote) {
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
                args.push(MacroValue::Builtin(bid));
            } else {
                args.push(MacroValue::from_vec(cur));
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

fn subst_user_macro(state: &M4State, mut text: &[u8], name: &[u8], args: &[MacroValue]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = text.iter().position(|&b| b == b'$') {
        out.extend_from_slice(&text[..pos]);
        text = &text[pos + 1..];
        match text.first() {
            Some(b'0'..=b'9') => {
                let mut index = usize::from(text[0] - b'0');
                text = &text[1..];
                if !state.traditional {
                    while let Some((&digit @ b'0'..=b'9', rest)) = text.split_first() {
                        index = index.saturating_mul(10).saturating_add(usize::from(digit - b'0'));
                        text = rest;
                    }
                }
                if index == 0 {
                    out.extend_from_slice(name);
                } else if let Some(arg) = args.get(index - 1) {
                    out.extend_from_slice(arg.text());
                }
            }
            Some(b'#') => {
                out.extend_from_slice(format!("{}", args.len()).as_bytes());
                text = &text[1..];
            }
            Some(b'*' | b'@') => {
                let quoted = text[0] == b'@';
                text = &text[1..];
                for (i, arg) in args.iter().enumerate() {
                    if i != 0 { out.push(b','); }
                    if quoted { out.extend_from_slice(&state.lquote); }
                    out.extend_from_slice(arg.text());
                    if quoted { out.extend_from_slice(&state.rquote); }
                }
            }
            _ => out.push(b'$'),
        }
    }
    out.extend_from_slice(text);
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
    depth: usize,
    warned_assign: bool,
}

impl<'a> EvalParser<'a> {
    fn new(s: &'a [u8]) -> Self {
        Self {
            s,
            i: 0,
            last_i: 0,
            depth: 0,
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
        if self.depth >= 1024 {
            return (EvalErr::Syntax, 0);
        }
        self.depth += 1;
        let res = match self.lex() {
            EvalTok::Number(n) => (EvalErr::Ok, n),
            EvalTok::LeftP => {
                let (e0, mut v) = self.primary();
                let e1 = self.parse_expr(&mut v, e0, 1);
                if e1 >= EvalErr::Syntax {
                    self.depth -= 1;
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
        };
        self.depth -= 1;
        res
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
    let mut out = Vec::new();
    if !(1..=36).contains(&radix) {
        return out;
    }
    let mut value = v.unsigned_abs();
    if radix == 1 {
        out.resize(value.min(4096) as usize, b'1');
        out.resize(out.len() + min_width.saturating_sub(value as usize), b'0');
    } else {
        loop {
            out.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(value % radix) as usize]);
            value /= radix;
            if value == 0 {
                break;
            }
        }
        out.resize(min_width.max(out.len()), b'0');
    }
    if v < 0 {
        out.push(b'-');
    }
    out.reverse();
    out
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
    sys: &mut Sys,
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

fn open_with_search(
    sys: &mut Sys,
    state: &mut M4State,
    req: &[u8],
) -> Result<(Vec<u8>, Reader), i32> {
    let first_err = match sys.include_reader(req) {
        Ok(data) => return Ok((req.to_vec(), data)),
        Err(err) => err,
    };
    if req.starts_with(b"/") || state.traditional || req.is_empty() {
        return Err(first_err);
    }
    let mut path = Vec::new();
    for dir in &state.include_dirs {
        path.clear();
        path.extend_from_slice(dir);
        if !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(req);
        if let Ok(data) = sys.include_reader(&path) {
            if state.debug_flags & DBG_P != 0 {
                let mut msg = Vec::new();
                push_bytes!(msg, b"path search for `", req, b"' found `", &path, b'\'');
                state.debug_msg(sys, &msg);
            }
            return Ok((path, data));
        }
    }
    Err(first_err)
}

fn operand_error(verb: &[u8], operand: &[u8], err: i32) -> Vec<u8> {
    let mut msg = verb.to_vec();
    push_bytes!(msg, b" `", operand, b"': ");
    append_strerror(&mut msg, err);
    msg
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

fn format_m4(state: &mut M4State, sys: &mut Sys, fmt: &[u8], args: &[MacroValue]) -> Vec<u8> {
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
        const MAX_FMT_SPAN: usize = 1 << 20;
        let mut width: usize = 0;
        if j < fmt.len() && fmt[j] == b'*' {
            j += 1;
            let wv = args
                .get(arg_idx)
                .and_then(|v| parse_m4_i32(v.text()))
                .unwrap_or(0);
            arg_idx += 1;
            if wv < 0 {
                left_align = true;
            }
            width = (wv.unsigned_abs() as usize).min(MAX_FMT_SPAN);
        } else {
            while j < fmt.len() && fmt[j].is_ascii_digit() {
                width = width
                    .saturating_mul(10)
                    .saturating_add((fmt[j] - b'0') as usize)
                    .min(MAX_FMT_SPAN);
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
                    .and_then(|v| parse_m4_i32(v.text()))
                    .unwrap_or(0);
                arg_idx += 1;
                if pv >= 0 {
                    prec = Some((pv as usize).min(MAX_FMT_SPAN));
                }
            } else {
                let mut p = 0usize;
                while j < fmt.len() && fmt[j].is_ascii_digit() {
                    p = p
                        .saturating_mul(10)
                        .saturating_add((fmt[j] - b'0') as usize)
                        .min(MAX_FMT_SPAN);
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
        let val = args.get(arg_idx).map(MacroValue::text).unwrap_or(b"");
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
                let digits = format!("{}", v.unsigned_abs());
                let sign = if v < 0 {
                    Some(b'-')
                } else if plus_sign {
                    Some(b'+')
                } else if space_sign {
                    Some(b' ')
                } else {
                    None
                };
                let zpad = prec.unwrap_or(0).saturating_sub(digits.len());
                let mut s = Vec::with_capacity(usize::from(sign.is_some()) + zpad + digits.len());
                if let Some(ch) = sign {
                    s.push(ch);
                }
                s.resize(s.len() + zpad, b'0');
                s.extend_from_slice(digits.as_bytes());
                s
            }
            b'u' => {
                let digits = format!("{}", parse_m4_i32(val).unwrap_or(0) as u32);
                let zpad = prec.unwrap_or(0).saturating_sub(digits.len());
                let mut s = Vec::with_capacity(zpad + digits.len());
                s.resize(zpad, b'0');
                s.extend_from_slice(digits.as_bytes());
                s
            }
            b'x' => {
                let u = parse_m4_i32(val).unwrap_or(0) as u32;
                let digits = format!("{u:x}");
                let pref: &[u8] = if alt_form && u != 0 { b"0x" } else { b"" };
                let zpad = prec.unwrap_or(0).saturating_sub(digits.len());
                let mut s = Vec::with_capacity(pref.len() + zpad + digits.len());
                s.extend_from_slice(pref);
                s.resize(s.len() + zpad, b'0');
                s.extend_from_slice(digits.as_bytes());
                s
            }
            b'X' => {
                let u = parse_m4_i32(val).unwrap_or(0) as u32;
                let digits = format!("{u:X}");
                let pref: &[u8] = if alt_form && u != 0 { b"0X" } else { b"" };
                let zpad = prec.unwrap_or(0).saturating_sub(digits.len());
                let mut s = Vec::with_capacity(pref.len() + zpad + digits.len());
                s.extend_from_slice(pref);
                s.resize(s.len() + zpad, b'0');
                s.extend_from_slice(digits.as_bytes());
                s
            }
            b'o' => {
                let u = parse_m4_i32(val).unwrap_or(0) as u32;
                let digits = format!("{u:o}");
                let mut zpad = prec.unwrap_or(0).saturating_sub(digits.len());
                if alt_form && zpad == 0 && digits.as_bytes().first() != Some(&b'0') {
                    zpad = 1;
                }
                let mut s = Vec::with_capacity(zpad + digits.len());
                s.resize(zpad, b'0');
                s.extend_from_slice(digits.as_bytes());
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

fn builtin_groks_macro(id: Builtin) -> bool {
    matches!(id, Builtin::Define | Builtin::Pushdef | Builtin::Builtin | Builtin::Indir)
}

fn bad_argc_check(
    state: &mut M4State,
    sys: &mut Sys,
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

fn parse_numeric_arg(state: &mut M4State, sys: &mut Sys, macro_name: &[u8], arg: &[u8]) -> Option<i32> {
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
    sys: &mut Sys,
    me: &[u8],
    pattern: &[u8],
) -> Vec<u8> {
    let mut tmpl = pattern.to_vec();
    let start = tmpl.iter().rposition(|&b| b != b'X').map_or(0, |i| i + 1);
    tmpl.resize(tmpl.len().max(start + 6), b'X');
    let mut error = 17;
    for _ in 0..1024 {
        match fill_random_xs(&mut tmpl[start..], sys).and_then(|()| sys.create_private_file(&tmpl)) {
            Ok(()) => return [&state.lquote[..], &tmpl, &state.rquote].concat(),
            Err(17) => continue,
            Err(e) => {
                error = e;
                break;
            }
        }
    }
    let mut msg = me.to_vec();
    push_bytes!(msg, b": ", &operand_error(b"cannot create tempfile", pattern, error));
    state.warn(sys, &msg);
    Vec::new()
}

fn emit_debug(sys: &mut Sys, file: &Option<Option<i32>>, buffer: &mut Vec<u8>, bytes: &[u8]) {
    match file {
        None => emit_stderr(sys, bytes),
        Some(None) => {}
        Some(Some(_)) => buffer.extend_from_slice(bytes),
    }
}

fn dump_definitions(state: &mut M4State, sys: &mut Sys, args: &[MacroValue]) {
    let mut indices = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if state.macros.get(arg.text()).is_some_and(|stack| !stack.is_empty()) {
            indices.push(i);
        } else {
            let msg = format!("undefined macro `{}'", String::from_utf8_lossy(arg.text()));
            state.warn(sys, msg.as_bytes());
        }
    }
    indices.sort_unstable_by_key(|&i| args[i].text());

    let mut line = Vec::new();
    let mut dump = |name: &[u8], stack: &[MacroValue]| {
        let Some(def) = stack.last() else { return };
        line.clear();
        push_bytes!(line, name, b":\t");
        match def {
            MacroValue::Text(u) if state.debug_flags & DBG_Q != 0 => {
                push_bytes!(line, &state.lquote, u.as_ref(), &state.rquote);
            }
            MacroValue::Text(u) => line.extend_from_slice(u),
            MacroValue::Builtin(id) => {
                push_bytes!(line, b'<', id.name(), b'>');
            }
        }
        line.push(b'\n');
        emit_debug(sys, &state.debug_file, &mut state.debug_buf, &line);
    };
    if args.is_empty() {
        let mut entries: Vec<_> = state.macros.iter().collect();
        entries.sort_unstable_by_key(|(k, _)| *k);
        for (name, stack) in entries {
            dump(name, stack);
        }
    } else {
        for i in indices {
            let name = args[i].text();
            if let Some(stack) = state.macros.get(name) {
                dump(name, stack);
            }
        }
    }
}

fn eval_builtin(
    state: &mut M4State,
    sys: &mut Sys,
    out: &mut Vec<u8>,
    id: Builtin,
    call_name: &[u8],
    args: &[MacroValue],
    has_paren: bool,
) -> (Vec<u8>, Option<(Vec<u8>, Reader)>) {
    let a0 = args.first().map(MacroValue::text).unwrap_or(b"");
    let a1 = args.get(1).map(MacroValue::text).unwrap_or(b"");
    let a2 = args.get(2).map(MacroValue::text).unwrap_or(b"");
    match id {
        Builtin::Define | Builtin::Pushdef => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(2)) {
                return (Vec::new(), None);
            }
            if args.first().is_some_and(|a| a.builtin().is_some()) {
                let msg = format!(
                    "Warning: {}: invalid macro name ignored",
                    String::from_utf8_lossy(call_name)
                );
                state.warn(sys, msg.as_bytes());
                return (Vec::new(), None);
            }
            let def = if args.len() < 2 {
                MacroValue::empty_text()
            } else if let Some(bid) = args[1].builtin() {
                MacroValue::Builtin(bid)
            } else {
                state.check_macro_sequence(sys, a0, a1);
                args[1].clone()
            };
            if id == Builtin::Define {
                state.define(a0.to_vec(), def);
            } else {
                state.pushdef(a0.to_vec(), def);
            }
            (Vec::new(), None)
        }
        Builtin::Popdef => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            for a in args {
                state.popdef(a.text());
            }
            (Vec::new(), None)
        }
        Builtin::Undefine => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            for a in args {
                state.macros.remove(a.text());
            }
            (Vec::new(), None)
        }
        Builtin::Defn => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            let mut res = Vec::new();
            for a in args {
                if let Some(top) = state.macros.get(a.text()).and_then(|v| v.last()).cloned() {
                    match top {
                        MacroValue::Text(u) => {
                            push_bytes!(res, &state.lquote, u.as_ref(), &state.rquote);
                        }
                        MacroValue::Builtin(bid) => {
                            if args.len() != 1 {
                                let msg = format!(
                                    "Warning: cannot concatenate builtin `{}'",
                                    String::from_utf8_lossy(a.text())
                                );
                                state.warn(sys, msg.as_bytes());
                            } else {
                                state.pending_builtin_token = Some(bid);
                            }
                        }
                    }
                }
            }
            (res, None)
        }
        Builtin::Ifdef => {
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
        Builtin::Ifelse => {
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
                if args[idx].text() == args[idx + 1].text() {
                    return (args[idx + 2].text().to_vec(), None);
                }
                let rem = args.len() - idx;
                match rem {
                    3 => return (Vec::new(), None),
                    4 | 5 => return (args[idx + 3].text().to_vec(), None),
                    _ => idx += 3,
                }
            }
        }
        Builtin::Dnl => {
            if has_paren && bad_argc_check(state, sys, call_name, args.len(), 0, Some(0)) {
                return (Vec::new(), None);
            }
            eat_to_newline(state, sys);
            (Vec::new(), None)
        }
        Builtin::Eval => {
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
            let prefix: &[u8] = match err {
                EvalErr::Ok => return (format_radix_i32(v, radix, width), None),
                EvalErr::MissingRight => b"bad expression in eval (missing right parenthesis): ",
                EvalErr::Syntax => b"bad expression in eval: ",
                EvalErr::UnknownInput => b"bad expression in eval (bad input): ",
                EvalErr::ExcessInput => b"bad expression in eval (excess input): ",
                EvalErr::InvalidNumber => b"invalid number in eval: ",
                EvalErr::InvalidOperator => {
                    state.warning_exit.get_or_insert(1);
                    b"invalid operator in eval: "
                }
                EvalErr::DivZero => b"divide by zero in eval: ",
                EvalErr::ModZero => b"modulo by zero in eval: ",
                EvalErr::NegExp => b"negative exponent in eval: ",
            };
            state.warn(sys, &[prefix, a0].concat());
            (Vec::new(), None)
        }
        Builtin::Substr => {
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
        Builtin::Translit => {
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
            let mut map = [0u16; 256];
            for idx in 0..256 {
                map[idx] = idx as u16;
            }
            // First occurrence in `from` wins (matching `.position()`).
            for (pos, &c) in from.iter().enumerate().rev() {
                map[c as usize] = match to.get(pos) {
                    Some(&rep) => u16::from(rep),
                    None => 256,
                };
            }
            let mut out_v = Vec::with_capacity(a0.len());
            for &b in a0 {
                let m = map[b as usize];
                if m < 256 {
                    out_v.push(m as u8);
                }
            }
            (out_v, None)
        }
        Builtin::Regexp => {
            if bad_argc_check(state, sys, call_name, args.len(), 2, Some(3)) {
                return if args.len() == 1 {
                    (b"0".to_vec(), None)
                } else {
                    (Vec::new(), None)
                };
            }
            let Some(re) = state.pattern(sys, a1) else { return (Vec::new(), None) };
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
        Builtin::Patsubst => {
            if bad_argc_check(state, sys, call_name, args.len(), 2, Some(3)) {
                return if args.len() == 1 {
                    (a0.to_vec(), None)
                } else {
                    (Vec::new(), None)
                };
            }
            let Some(re) = state.pattern(sys, a1) else { return (Vec::new(), None) };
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
        Builtin::Format => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            (
                format_m4(state, sys, a0, if args.len() > 1 { &args[1..] } else { &[] }),
                None,
            )
        }
        Builtin::Include | Builtin::Sinclude => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            match open_with_search(sys, state, a0) {
                Ok((chosen, d)) => (Vec::new(), Some((chosen, d))),
                Err(e) => {
                    if id == Builtin::Include {
                        state.warn(sys, &operand_error(b"cannot open", a0, e));
                        if state.warning_exit.is_none() {
                            state.warning_exit = Some(1);
                        }
                    }
                    (Vec::new(), None)
                }
            }
        }
        Builtin::Len => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            (format!("{}", a0.len()).into_bytes(), None)
        }
        Builtin::Index => {
            let _ = bad_argc_check(state, sys, call_name, args.len(), 2, Some(2));
            if args.is_empty() {
                return (Vec::new(), None);
            }
            let res = if a1.is_empty() {
                0isize
            } else {
                rustbox_sedes::bytes::find(a0, a1)
                    .map(|p| p as isize)
                    .unwrap_or(-1)
            };
            (format!("{res}").into_bytes(), None)
        }
        Builtin::Incr => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            let Some(v) = parse_numeric_arg(state, sys, call_name, a0) else {
                return (Vec::new(), None);
            };
            (format!("{}", v.wrapping_add(1)).into_bytes(), None)
        }
        Builtin::Decr => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            let Some(v) = parse_numeric_arg(state, sys, call_name, a0) else {
                return (Vec::new(), None);
            };
            (format!("{}", v.wrapping_sub(1)).into_bytes(), None)
        }
        Builtin::Shift => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            let mut out_v = Vec::new();
            for (k, a) in args.iter().skip(1).enumerate() {
                if k > 0 {
                    out_v.push(b',');
                }
                push_bytes!(out_v, &state.lquote, a.text(), &state.rquote);
            }
            (out_v, None)
        }
        Builtin::Errprint => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            let mut msg = Vec::new();
            for (k, a) in args.iter().enumerate() {
                if k > 0 {
                    msg.push(b' ');
                }
                msg.extend_from_slice(a.text());
            }
            state.flush_debug_file(sys);
            emit_stderr(sys, &msg);
            (Vec::new(), None)
        }
        Builtin::Divert => {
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
        Builtin::Undivert => {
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
                    if a.text().is_empty() {
                        continue;
                    } else if let Some(k) = parse_strict_dec_i32(a.text()) {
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
                        match open_with_search(sys, state, a.text()).and_then(|(_, r)| read_contents(r)) {
                            Ok(d) => {
                                state.emit_bytes_at(out, &d, &cur_f, cur_l);
                            }
                            Err(e) => {
                                state.warn(sys, &operand_error(b"cannot undivert", a.text(), e));
                            }
                        }
                    }
                }
            }
            (Vec::new(), None)
        }
        Builtin::Divnum => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            (format!("{}", state.cur_div).into_bytes(), None)
        }
        Builtin::Changeword => {
            bad_argc_check(state, sys, call_name, args.len(), 0, Some(1));
            if a0.is_empty() || a0 == b"[_a-zA-Z][_a-zA-Z0-9]*" {
                state.word_regexp = None;
            } else {
                match compile_regex(a0, state.regex_syntax) {
                    Ok(re) => state.word_regexp = Some(re),
                    Err(_) => state.warn(sys, b"bad regular expression"),
                }
            }
            (Vec::new(), None)
        }
        Builtin::Changequote => {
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
        Builtin::Changecom => {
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
        Builtin::M4Exit => {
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
        Builtin::Dumpdef => {
            dump_definitions(state, sys, args);
            (Vec::new(), None)
        }
        Builtin::Builtin | Builtin::Indir => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, None) {
                return (Vec::new(), None);
            }
            if args[0].builtin().is_some() {
                let mut msg = b"Warning: ".to_vec();
                push_bytes!(msg, call_name, b": invalid macro name ignored");
                state.warn(sys, &msg);
                return (Vec::new(), None);
            }
            let rest = &args[1..];
            let target = if id == Builtin::Builtin {
                Builtin::from_name(a0)
            } else {
                match state.macros.get(a0).and_then(|stack| stack.last()) {
                    Some(MacroValue::Text(body)) => {
                        return (subst_user_macro(state, body, a0, rest), None);
                    }
                    value => value.and_then(MacroValue::builtin),
                }
            };
            let Some(target) = target else {
                let mut msg = if id == Builtin::Builtin { b"undefined builtin `".to_vec() } else { b"undefined macro `".to_vec() };
                push_bytes!(msg, a0, b'\'');
                state.warn(sys, &msg);
                return (Vec::new(), None);
            };
            eval_builtin(state, sys, out, target, a0, rest, !rest.is_empty())
        }
        Builtin::M4Wrap => {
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
                    text.extend_from_slice(a.text());
                }
            }
            let (wf, wl) = state.current_file_line();
            state.wraps.push((wf, wl, text));
            (Vec::new(), None)
        }
        Builtin::File => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            let mut out_v = state.lquote.clone();
            push_bytes!(out_v, state.current_file().as_ref(), &state.rquote);
            (out_v, None)
        }
        Builtin::Line => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            (format!("{}", state.current_line()).into_bytes(), None)
        }
        Builtin::Program => {
            if has_paren {
                let _ = bad_argc_check(state, sys, call_name, args.len(), 0, Some(0));
            }
            let mut out_v = state.lquote.clone();
            push_bytes!(out_v, &state.program_name, &state.rquote);
            (out_v, None)
        }
        Builtin::Debugmode => {
            if bad_argc_check(state, sys, call_name, args.len(), 0, Some(1)) {
                return (Vec::new(), None);
            }
            if args.is_empty() {
                state.debug_flags = 0;
            } else if let Some(flags) = change_debug_flags(state.debug_flags, a0) {
                state.debug_flags = flags;
                state.trace_buf.clear();
            } else {
                let mut msg = b"Debugmode: bad debug flags: `".to_vec();
                push_bytes!(msg, a0, b'\'');
                state.warn(sys, &msg);
            }
            (Vec::new(), None)
        }
        Builtin::Debugfile => {
            if bad_argc_check(state, sys, call_name, args.len(), 0, Some(1)) {
                return (Vec::new(), None);
            }
            state.set_debug_file(sys, args.first().map(MacroValue::text));
            (Vec::new(), None)
        }
        Builtin::Traceon => {
            if args.is_empty() {
                let keys: Vec<_> = state.macros.keys().cloned().collect();
                for k in keys {
                    state.traced.insert(k, ());
                }
            } else {
                for arg in args {
                    state.traced.insert(arg.text().to_vec(), ());
                }
            }
            (Vec::new(), None)
        }
        Builtin::Traceoff => {
            if args.is_empty() {
                state.traced.clear();
            } else {
                for arg in args {
                    state.traced.remove(arg.text());
                }
            }
            (Vec::new(), None)
        }
        Builtin::Syscmd | Builtin::Esyscmd => {
            state.sysval = 0;
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) || a0.is_empty() {
                return (Vec::new(), None);
            }
            state.flush_debug_file(sys);
            if write_stdout_checked(sys, &state.program_name, out, 1).is_err() {
                state.exit_requested = Some(1);
                out.clear();
                return (Vec::new(), None);
            }
            out.clear();
            // A leading dash in a command must not become a shell option.
            let cmd = [b" ".as_slice(), a0].concat();
            match sys.run_shell(&cmd, id == Builtin::Esyscmd) {
                Ok((code, captured)) => {
                    if id == Builtin::Syscmd && code == 127 {
                        emit_stderr(sys, b"m4: syscmd subprocess failed\n");
                    }
                    state.sysval = code;
                    (captured, None)
                }
                Err(e) => {
                    state.sysval = 127;
                    state.warn(sys, &operand_error(b"cannot run command", a0, e));
                    (Vec::new(), None)
                }
            }
        }
        Builtin::Sysval => (format!("{}", state.sysval).into_bytes(), None),
        Builtin::Maketemp => {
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
        Builtin::Mkstemp => {
            if bad_argc_check(state, sys, call_name, args.len(), 1, Some(1)) {
                return (Vec::new(), None);
            }
            (mkstemp_m4(state, sys, call_name, a0), None)
        }
    }
}

fn eat_to_newline(state: &mut M4State, sys: &mut Sys) {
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
        push_bytes!(tr, &data[..arglength], b"...");
    } else {
        tr.extend_from_slice(data);
    }
}

fn append_debug_location(buf: &mut Vec<u8>, flags: u16, file: &[u8], line: usize) {
    if flags & DBG_F != 0 { push_bytes!(buf, file, b':'); }
    if flags & DBG_L != 0 { buf.extend_from_slice(format!("{line}:").as_bytes()); }
}

impl M4State {
    fn trace_header(&mut self, id: u64, file: &[u8], line: usize, name: &[u8]) {
        let buf = &mut self.trace_buf;
        buf.extend_from_slice(b"m4trace:");
        append_debug_location(buf, self.debug_flags, file, line);
        buf.extend_from_slice(format!(" -{}- ", self.depth).as_bytes());
        if self.debug_flags & DBG_X != 0 { buf.extend_from_slice(format!("id {id}: ").as_bytes()); }
        buf.extend_from_slice(name);
    }

    fn trace_text(&mut self, text: &[u8]) {
        let quoted = self.debug_flags & DBG_Q != 0;
        if quoted { self.trace_buf.extend_from_slice(&self.lquote); }
        push_trace_slice(&mut self.trace_buf, text, self.arglength);
        if quoted { self.trace_buf.extend_from_slice(&self.rquote); }
    }

    fn flush_trace(&mut self, sys: &mut Sys) {
        self.trace_buf.push(b'\n');
        emit_debug(sys, &self.debug_file, &mut self.debug_buf, &self.trace_buf);
        self.trace_buf.clear();
    }
}

fn expand_macro_invocation(
    state: &mut M4State,
    sys: &mut Sys,
    out: &mut Vec<u8>,
    ident: &[u8],
) {
    let Some(def) = state.macros.get(ident).and_then(|s| s.last()).cloned() else {
        state.emit_bytes(out, ident);
        return;
    };
    // Identifier lookahead leaves the last contributing input chunk in place.
    let (loc_open_file, loc_open_line) = state.chunks.last()
        .map_or_else(|| state.current_file_line(), |ch| (ch.orig_file.clone(), ch.line));
    let has_paren = state.peek_byte() == Some(b'(')
        && !M4State::starts_at(&mut state.chunks, &state.bcom)
        && !M4State::starts_at(&mut state.chunks, &state.lquote);
    if !has_paren && let MacroValue::Builtin(id) = def && id.needs_parens() {
        state.emit_bytes_at(out, ident, &loc_open_file, loc_open_line);
        return;
    }
    state.depth += 1;
    let eff_limit = if state.nesting_limit == 0 {
        4096
    } else {
        state.nesting_limit.min(4096)
    };
    if state.depth > eff_limit {
        let mut msg = b"m4:".to_vec();
        msg.extend_from_slice(&loc_open_file);
        msg.extend_from_slice(
            format!(
                ":{}: recursion limit of {} exceeded, use -L<N> to change it\n",
                loc_open_line, eff_limit
            )
            .as_bytes(),
        );
        emit_stderr(sys, &msg);
        state.exit_requested = Some(1);
        state.depth -= 1;
        return;
    }
    state.call_id = state.call_id.wrapping_add(1);
    let call_id = state.call_id;
    let traced = state.debug_flags & DBG_T != 0 || state.traced.contains_key(ident);
    if traced && state.debug_flags & DBG_C != 0 {
        state.trace_header(call_id, &loc_open_file, loc_open_line, ident);
        state.trace_buf.extend_from_slice(b" ...");
        state.flush_trace(sys);
    }
    let groks = matches!(def, MacroValue::Builtin(bid) if builtin_groks_macro(bid));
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
    if traced {
        state.trace_header(call_id, &loc_open_file, loc_open_line, ident);
        if has_paren && state.debug_flags & DBG_A != 0 {
            state.trace_buf.push(b'(');
            for (i, arg) in args.iter().enumerate() {
                if i != 0 { state.trace_buf.extend_from_slice(b", "); }
                match arg {
                    MacroValue::Builtin(id) => push_bytes!(state.trace_buf, b'<', id.name(), b'>'),
                    MacroValue::Text(text) => state.trace_text(text),
                }
            }
            state.trace_buf.push(b')');
        }
        if state.debug_flags & DBG_C != 0 {
            state.trace_buf.extend_from_slice(b" -> ???");
            state.flush_trace(sys);
        }
    }
    state.pending_builtin_token = None;
    let (expanded, include) = match def {
        MacroValue::Builtin(id) => eval_builtin(state, sys, out, id, ident, &args, has_paren),
        MacroValue::Text(body) => (subst_user_macro(state, &body, ident, &args), None),
    };
    let token = state.pending_builtin_token.take();
    if state.exit_requested.is_none() {
        if let Some((path, data)) = include {
            state.push_file(sys, path, data);
            state.flush_pending_debug(sys);
        }
        if traced {
            if state.debug_flags & DBG_C != 0 {
                state.trace_header(call_id, &loc_open_file, loc_open_line, ident);
                if has_paren { state.trace_buf.extend_from_slice(b"(...)"); }
            }
            if state.debug_flags & DBG_E != 0 && token.is_none() && !expanded.is_empty() {
                state.trace_buf.extend_from_slice(b" -> ");
                state.trace_text(&expanded);
            }
            state.flush_trace(sys);
        }
        if let Some(id) = token { state.push_builtin_token(id, loc_open_file.clone(), loc_open_line); }
        if !expanded.is_empty() { state.push_text_at(expanded, loc_open_file, loc_open_line); }
    }
    state.call_file = saved_call.0;
    state.call_line = saved_call.1;
    state.depth = state.depth.saturating_sub(1);
}

fn process_stream(state: &mut M4State, sys: &mut Sys, out: &mut Vec<u8>) {
    let mut ident_buf = Vec::with_capacity(64);
    let mut lit_buf = Vec::with_capacity(256);
    loop {
        if state.interactive {
            if write_stdout_checked(sys, &state.program_name, out, 1).is_err() {
                state.exit_requested = Some(1);
            }
            out.clear();
            state.flush_debug_file(sys);
        } else if out.len() >= 65536 {
            if state.stdout_err.is_none()
                && let Err(e) = sys.write_stdout(out)
            {
                state.stdout_err = Some(e);
            }
            out.clear();
        }
        state.flush_pending_debug(sys);
        if state.exit_requested.is_some() {
            break;
        }
        if state.take_builtin_token().is_some() {
            continue;
        }
        // take_builtin_token already removed exhausted input chunks.
        let Some(top) = state.chunks.last() else {
            break;
        };
        let b = top.bytes[top.pos];
        // The source chunk may be exhausted while scanning the token.
        let (tok_file, tok_line) = top.token_location();
        if M4State::starts_at(&mut state.chunks, &state.bcom) {
            if let Some(c) = scan_comment_stream(state, sys) {
                state.emit_bytes_at(out, &c, &tok_file, tok_line);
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
            if !M4State::starts_at(&mut state.chunks, &state.lquote) {
                state.next_byte();
                state.emit_bytes_at(out, &[b], &tok_file, tok_line);
                continue;
            }
        } else if is_ident_start(b) {
            scan_ident_into(state, &mut ident_buf);
            if state.macros.contains_key(ident_buf.as_slice()) {
                expand_macro_invocation(state, sys, out, &ident_buf);
            } else {
                // GNU synclines keep the starting line and the final input file for a joined word.
                let file = state.chunks.last().map(|ch| ch.orig_file.clone()).unwrap_or(tok_file);
                state.emit_bytes_at(out, &ident_buf, &file, tok_line);
            }
            continue;
        }
        if M4State::starts_at(&mut state.chunks, &state.lquote) {
            if let Some(q) = scan_quoted_stream(state, sys) {
                state.emit_bytes_at(out, &q, &tok_file, tok_line);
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
            if top.is_file {
                advance_file_slice(&mut top.line, &mut top.pending_nl, &lit_buf);
            }
            top.pos += n;
            state.emit_bytes_at(out, &lit_buf, &tok_file, tok_line);
        } else if let Some(ch) = state.next_byte() {
            let one = [ch];
            state.emit_bytes(out, &one);
        }
    }
    state.flush_pending_debug(sys);
}

fn drain_m4_wraps(state: &mut M4State, sys: &mut Sys, out: &mut Vec<u8>) {
    while state.exit_requested.is_none() && !state.wraps.is_empty() {
        let wave = core::mem::take(&mut state.wraps);
        for (wf, wl, wrapped) in wave {
            if !wrapped.is_empty() {
                state.chunks.push(Chunk {
                    bytes: wrapped,
                    pos: 0,
                    is_file: false,
                    reader: None,
                    read_failed: false,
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

fn produce_frozen_state(state: &M4State, sys: &mut Sys, path: &[u8]) -> Result<(), Vec<u8>> {
    let fd = sys.open_write_target(path, false)
        .map_err(|e| format_error(&state.program_name, None, &operand_error(b"cannot open", path, e)))?;
    let written = write_frozen_records(state, sys, fd);
    written.and(sys.close_fd(fd))
        .map_err(|e| format_error(&state.program_name, Some(e), b"unable to create frozen state"))
}

fn write_frozen_records(state: &M4State, sys: &mut Sys, fd: i32) -> Result<(), i32> {
    const CHUNK: usize = 8192;
    let mut buf = b"# This is a frozen state file generated by Rustbox m4\nV1\n".to_vec();
    let mut append = |part: &[u8]| {
        if part.len() > CHUNK - buf.len() {
            sys.write_fd(fd, &buf)?;
            buf.clear();
            if part.len() >= CHUNK {
                return sys.write_fd(fd, part);
            }
        }
        buf.extend_from_slice(part);
        Ok(())
    };
    let mut record = |tag, number: isize, first: &[u8], second: &[u8]| {
        append(&[tag])?;
        append(format!("{number},{}\n", second.len()).as_bytes())?;
        append(first)?;
        append(second)?;
        append(b"\n")
    };
    if state.lquote != b"`" || state.rquote != b"'" {
        record(b'Q', state.lquote.len() as isize, &state.lquote, &state.rquote)?;
    }
    if state.bcom != b"#" || state.ecom != b"\n" {
        record(b'C', state.bcom.len() as isize, &state.bcom, &state.ecom)?;
    }
    let mut frozen_macros: Vec<_> = state.macros.iter().collect();
    frozen_macros.sort_unstable_by_key(|(k, _)| *k);
    for (name, stack) in frozen_macros {
        for def in stack {
            let (tag, body) = match def {
                MacroValue::Text(text) => (b'T', text.as_ref()),
                MacroValue::Builtin(id) => (b'F', id.name()),
            };
            record(tag, name.len() as isize, name, body)?;
        }
    }
    let mut last = 0;
    for (&number, data) in &state.diversions {
        if number > 0 && !data.is_empty() {
            record(b'D', number as isize, &[], data)?;
            last = number;
        }
    }
    if last != state.cur_div {
        record(b'D', state.cur_div as isize, &[], &[])?;
    }
    append(b"# End of frozen state file\n")?;
    sys.write_fd(fd, &buf)
}

fn reload_frozen_state(state: &mut M4State, sys: &mut Sys, path: &[u8]) -> Result<(), i32> {
    let bytes = match open_with_search(sys, state, path).and_then(|(_, r)| read_contents(r)) {
        Ok(bytes) => bytes,
        Err(e) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_error(&state.program_name, Some(e), &msg));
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
        let magnitude = i64::try_from(parse_u(p)?).ok()?;
        i32::try_from(if neg { -magnitude } else { magnitude }).ok()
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
        emit_stderr(sys, format!("m4: frozen file version {ver} greater than max supported of 1\n").as_bytes());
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
            if u0 > bytes.len() - pos {
                emit_stderr(sys, b"m4: premature end of frozen file\n");
                return Err(1);
            }
            let v = bytes[pos..pos + u0].to_vec();
            pos += u0;
            v
        };
        if n1 > bytes.len() - pos {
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
                state.pushdef(s0, MacroValue::from_vec(s1));
            }
            b'F' => {
                if let Some(bid) = Builtin::from_name(&s1) {
                    state.pushdef(s0, MacroValue::Builtin(bid));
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
    DebugFile(Option<Vec<u8>>),
    File(Vec<u8>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum M4Option {
    Short(u8),
    DebugFile,
    WarnSequence,
    RegexSyntax,
    Help,
    Version,
}

use M4Option::{DebugFile, Help, RegexSyntax as RegexSyntaxOption, Short, Version, WarnSequence};

const LONG_OPTIONS: &[(&[u8], M4Option)] = &[
    (b"arglength", Short(b'l')), (b"debug", Short(b'd')), (b"define", Short(b'D')),
    (b"error-output", Short(b'o')), (b"fatal-warnings", Short(b'E')),
    (b"freeze-state", Short(b'F')), (b"gnu", Short(b'g')), (b"hashsize", Short(b'H')),
    (b"include", Short(b'I')), (b"interactive", Short(b'i')), (b"nesting-limit", Short(b'L')),
    (b"prefix-builtins", Short(b'P')), (b"quiet", Short(b'Q')), (b"reload-state", Short(b'R')),
    (b"silent", Short(b'Q')), (b"synclines", Short(b's')), (b"trace", Short(b't')),
    (b"traditional", Short(b'G')), (b"undefine", Short(b'U')), (b"word-regexp", Short(b'W')),
    (b"debugfile", DebugFile), (b"diversions", Short(b'N')), (b"warn-macro-sequence", WarnSequence),
    (b"help", Help), (b"version", Version),
];

fn option_error(sys: &mut Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::new();
    push_bytes!(msg, prog, b": ", body, b"\nTry `", prog, b" --help' for more information.\n");
    emit_stderr(sys, &msg);
    1
}

fn run_m4(sys: &mut Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"m4");
    let mut opts = M4Options {
        program_name: prog.to_vec(),
        ..M4Options::default()
    };
    let mut debug_flags = 0;
    let mut actions: Vec<CliAction> = Vec::new();
    let mut argv = args.iter().copied().skip(1);
    while let Some(arg) = argv.next() {
        if arg == b"--" {
            actions.extend(argv.map(|file| CliAction::File(file.to_vec())));
            break;
        }
        if !arg.starts_with(b"-") || arg.len() == 1 {
            actions.push(CliAction::File(arg.to_vec()));
            continue;
        }

        let mut letters = &arg[1..];
        let mut long = letters.strip_prefix(b"-".as_slice());
        while !letters.is_empty() {
            let mut canonical = None;
            let (option, attached) = if let Some(raw) = long.take() {
                let (name, value) = raw.iter().position(|&b| b == b'=')
                    .map_or((raw, None), |i| (&raw[..i], Some(&raw[i + 1..])));
                // Preserve exact Rustbox extensions without changing GNU prefix resolution.
                let resolved = match name {
                    b"regexp-syntax" => Ok(RegexSyntaxOption),
                    _ => argmatch(name, LONG_OPTIONS),
                };
                let option = match resolved {
                    Ok(option) => option,
                    Err(err) => {
                        let mut body = Vec::new();
                        if err == ArgMatchError::Ambiguous {
                            push_bytes!(body, b"option '", arg, b"' is ambiguous; possibilities:");
                            for &(candidate, _) in LONG_OPTIONS {
                                if candidate.starts_with(name) {
                                    push_bytes!(body, b" '--", candidate, b'\'');
                                }
                            }
                        } else {
                            push_bytes!(body, b"unrecognized option '", arg, b'\'');
                        }
                        return option_error(sys, prog, &body);
                    }
                };
                canonical = Some(name);
                letters = &[];
                (option, value)
            } else {
                let ch = letters[0];
                letters = &letters[1..];
                (Short(ch), None)
            };

            let required = matches!(option, RegexSyntaxOption | Short(b'D' | b'U' | b'I' | b'F' |
                b'R' | b'W' | b'N' | b't' | b'l' | b'L' | b'o' | b'H' | b'B' | b'S' | b'T'));
            let optional = matches!(option, Short(b'd') | DebugFile | WarnSequence);
            let mut value = attached;
            if (required || optional) && !letters.is_empty() {
                value = Some(letters);
                letters = &[];
            }
            if required && value.is_none() {
                value = argv.next();
            }
            if (required && value.is_none()) || (!required && !optional && value.is_some()) {
                let mut body = Vec::new();
                if let Some(name) = canonical {
                    let full = LONG_OPTIONS.iter().find(|(key, opt)| *opt == option && key.starts_with(name))
                        .map_or(name, |&(key, _)| key);
                    push_bytes!(body, b"option '--", full);
                    body.extend_from_slice(if required { b"' requires an argument" } else { b"' doesn't allow an argument" });
                } else if let Short(ch) = option {
                    push_bytes!(body, b"option requires an argument -- '", ch, b'\'');
                }
                return option_error(sys, prog, &body);
            }
            let val = value.unwrap_or_default();
            match option {
                Help => {
                    let help = b" [OPTION]... [FILE]...\nExpand macros from files or stdin.\n\
-i, --interactive  unbuffer output and ignore interrupts\n\
-D NAME[=VALUE]  -U NAME  -I DIR  -P prefix builtins  -s sync lines\n\
-F, --freeze-state=FILE  -R, --reload-state=FILE  -L N nesting limit [1024]  -G traditional  -g GNU\n\
-d[FLAGS] debug  -t NAME trace  --debugfile[=FILE]  -l N trace length\n\
-W REGEXP word syntax  -Q quiet  -E fatal warnings  --warn-macro-sequence[=REGEXP]\n";
                    return emit_stdout_exit(sys, prog, &[b"Usage: ", prog, help].concat(), 1);
                }
                Version => return emit_stdout_exit(sys, prog, b"m4 (Rustbox) 0.1.0\n", 1),
                Short(b'i' | b'e') => {
                    if option == Short(b'e') {
                        emit_stderr(sys, &format_error(prog, None, b"warning: `m4 -e' is deprecated, use `-i' instead"));
                    }
                    opts.interactive = true;
                }
                Short(b'P') => opts.prefix_builtins = true,
                Short(b'g') => opts.traditional = false,
                Short(b'G') => opts.traditional = true,
                Short(b'E') => {
                    opts.fatal_warnings_stop = opts.fatal_warnings;
                    opts.fatal_warnings = true;
                }
                Short(b's') => actions.push(CliAction::Synclines),
                Short(b'Q') => opts.suppress_warnings = true,
                Short(b'd') => {
                    debug_flags = debug_mask(val).unwrap_or_else(|| {
                        let mut msg = b"bad debug flags: `".to_vec();
                        push_bytes!(msg, val, b'\'');
                        emit_stderr(sys, &format_error(prog, None, &msg));
                        0
                    });
                }
                DebugFile | Short(b'o') => actions.push(CliAction::DebugFile(value.map(<[u8]>::to_vec))),
                Short(b'D') => {
                    let (name, def) = val.iter().position(|&b| b == b'=')
                        .map_or((val, &b""[..]), |i| (&val[..i], &val[i + 1..]));
                    actions.push(CliAction::Define(name.to_vec(), def.to_vec()));
                }
                Short(b'U') => actions.push(CliAction::Undefine(val.to_vec())),
                Short(b'I') => {
                    if !opts.traditional {
                        opts.include_dirs.push(if val.is_empty() { b".".to_vec() } else { val.to_vec() });
                    }
                }
                Short(b'F') => opts.freeze_state = Some(val.to_vec()),
                Short(b'R') => opts.reload_state = Some(val.to_vec()),
                Short(b'W') => opts.word_regexp = Some(val.to_vec()),
                Short(b't') => actions.push(CliAction::Trace(val.to_vec())),
                Short(b'l') => opts.arglength = parse_m4_i32(val).unwrap_or(0).max(0) as usize,
                Short(b'L') => opts.nesting_limit = Some(parse_m4_i32(val).unwrap_or(0).max(0) as usize),
                WarnSequence => opts.warn_macro_sequence = Some(value.unwrap_or(DEFAULT_MACRO_SEQUENCE).to_vec()),
                RegexSyntaxOption => {
                    let Some(syntax) = parse_m4_regex_syntax(val) else {
                        let msg = format!("{}: unknown regexp syntax '{}'\n",
                            String::from_utf8_lossy(prog), String::from_utf8_lossy(val));
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    opts.regex_syntax = Some(syntax);
                }
                // Legacy sizing hints have no effect on variable-length storage.
                Short(b'N' | b'H' | b'B' | b'S' | b'T') => continue,
                Short(ch) => {
                    let mut body = Vec::new();
                    push_bytes!(body, b"invalid option -- '", ch, b'\'');
                    return option_error(sys, prog, &body);
                }
            }
        }
    }

    if !opts.traditional && let Some(m4path) = sys.env_var(b"M4PATH") {
        for dir in m4path.split(|&b| b == b':') {
            opts.include_dirs.push(if dir.is_empty() { b".".to_vec() } else { dir.to_vec() });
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

    if opts.interactive && let Err(e) = sys.ignore_interrupts() {
        emit_stderr(sys, &format_error(prog, Some(e), b"cannot ignore SIGINT"));
        return 1;
    }
    let mut state = M4State::new(&opts);
    state.debug_flags = debug_flags;
    if let Some(ref rf) = opts.reload_state {
        if let Err(rc) = reload_frozen_state(&mut state, sys, rf) {
            return rc;
        }
    }

    let mut out = Vec::new();
    if !actions.iter().any(|a| matches!(a, CliAction::File(_))) {
        actions.push(CliAction::File(b"-".to_vec()));
    }
    for act in actions {
        if state.exit_requested.is_some() {
            break;
        }
        match act {
            CliAction::Define(k, v) => {
                state.check_macro_sequence(sys, &k, &v);
                state.define(k, MacroValue::from_vec(v));
            }
            CliAction::Undefine(k) => {
                state.macros.remove(&k);
            }
            CliAction::Trace(t) => {
                state.traced.insert(t, ());
            }
            CliAction::Synclines => state.synclines = true,
            CliAction::DebugFile(path) => state.set_debug_file(sys, path.as_deref()),
            CliAction::File(f) => {
                let input = if f == b"-" {
                    Ok((b"stdin".to_vec(), Reader::stdin()))
                } else {
                    open_with_search(sys, &mut state, &f)
                };
                match input {
                    Ok((name, data)) => {
                        state.push_file(sys, name, data);
                        process_stream(&mut state, sys, &mut out);
                    }
                    Err(e) => {
                        emit_stderr(sys, &format_error(prog, None, &operand_error(b"cannot open", &f, e)));
                        state.warning_exit = Some(1);
                    }
                }
            }
        }
    }

    drain_m4_wraps(&mut state, sys, &mut out);
    state.set_debug_file(sys, None);

    let mut freeze_error = None;
    if state.exit_requested.is_none() {
        if let Some(path) = &opts.freeze_state {
            freeze_error = produce_frozen_state(&state, sys, path).err();
        } else {
            state.drain_diversions(&mut out);
        }
    }

    let written = match state.stdout_err {
        Some(e) => Err(e),
        None => sys.write_stdout(&out),
    };
    if let Some(msg) = &freeze_error {
        emit_stderr(sys, msg);
        state.warning_exit = Some(1);
    }
    if let Err(e) = written {
        emit_stderr(sys, &format_error(prog, freeze_error.is_none().then_some(e), b"write error"));
        return 1;
    }
    state.exit_requested.or(state.warning_exit).unwrap_or(0)
}
