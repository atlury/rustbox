// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, format_error};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_sys::Sys;

const ENOENT_ERRNO: i32 = 2;

const ED_HELP: &[u8] = b"\
Usage: ed [OPTION]... [FILE]
Edit text line by line.

  -p, --prompt=STRING    use STRING as an interactive prompt
  -s, --quiet, --silent  suppress diagnostics, byte counts and '!' prompt
  -                      equivalent to -s
      --help             display this help and exit
      --version          output version information and exit
";

const ED_VERSION: &[u8] = b"\
ed (rustbox) 1.0
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
";

const EX_HELP: &[u8] = b"\
Usage: ex [OPTION]... [FILE]...
Line-oriented text editor.

  -c, +COMMAND           execute COMMAND after loading initial file
  -r                     recover specified files
  -R                     set readonly option
  -s, -                  batch/silent mode (suppress prompts and messages)
  -t TAG                 edit file containing TAG
  -v                     start in visual (vi) mode
  -w SIZE                set window size
      --help             display this help and exit
      --version          output version information and exit
";

const EX_VERSION: &[u8] = b"\
ex (rustbox) 1.0
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
";

const VI_HELP: &[u8] = b"\
Usage: vi [OPTION]... [FILE]...
Screen-oriented (visual) text editor.

  -c, +COMMAND           execute ex COMMAND after loading initial file
  -r                     recover specified files
  -R                     set readonly option
  -t TAG                 edit file containing TAG
  -w SIZE                set window size
      --help             display this help and exit
      --version          output version information and exit
";

const VI_VERSION: &[u8] = b"\
vi (rustbox) 1.0
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirtyState {
    Unchanged,
    Changed,
    ChangedAndWarned,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RegMode {
    Line,
    Char,
}

#[derive(Clone)]
struct BufLine {
    id: u64,
    text: Vec<u8>,
    marked: bool,
}

#[derive(Clone)]
struct UndoSnapshot {
    lines: Vec<BufLine>,
    cur_line: usize,
    cur_col: usize,
}

#[derive(Clone)]
struct MarkPos {
    line_id: u64,
    col: usize,
}

#[derive(Clone)]
struct RegisterData {
    lines: Vec<Vec<u8>>,
    mode: RegMode,
}

impl Default for RegisterData {
    fn default() -> Self {
        Self {
            lines: Vec::new(),
            mode: RegMode::Line,
        }
    }
}

struct Registers {
    unnamed: RegisterData,
    named: [Option<RegisterData>; 26],
    numeric: [Option<RegisterData>; 9],
}

impl Default for Registers {
    fn default() -> Self {
        Self {
            unnamed: RegisterData::default(),
            named: core::array::from_fn(|_| None),
            numeric: core::array::from_fn(|_| None),
        }
    }
}

impl Registers {
    fn store(&mut self, reg: Option<u8>, data: RegisterData, is_delete_or_change: bool) {
        self.unnamed = data.clone();
        if let Some(ch) = reg {
            if ch.is_ascii_lowercase() {
                let idx = (ch - b'a') as usize;
                self.named[idx] = Some(data.clone());
            } else if ch.is_ascii_uppercase() {
                let idx = (ch - b'A') as usize;
                match &mut self.named[idx] {
                    Some(existing) => {
                        if data.mode == RegMode::Char && existing.mode == RegMode::Char {
                            if let Some(first) = data.lines.first() {
                                if let Some(last) = existing.lines.last_mut() {
                                    last.extend_from_slice(first);
                                } else {
                                    existing.lines.push(first.clone());
                                }
                                for l in data.lines.iter().skip(1) {
                                    existing.lines.push(l.clone());
                                }
                            }
                        } else {
                            existing.lines.extend(data.lines.iter().cloned());
                            existing.mode = data.mode;
                        }
                    }
                    None => {
                        self.named[idx] = Some(data.clone());
                    }
                }
            }
        }
        if is_delete_or_change && (data.mode == RegMode::Line || data.lines.len() > 1) {
            for i in (1..9).rev() {
                self.numeric[i] = self.numeric[i - 1].take();
            }
            self.numeric[0] = Some(data);
        }
    }

    fn get(&self, reg: Option<u8>) -> Option<&RegisterData> {
        match reg {
            None | Some(b'"') => {
                if self.unnamed.lines.is_empty() {
                    None
                } else {
                    Some(&self.unnamed)
                }
            }
            Some(ch) if ch.is_ascii_lowercase() => self.named[(ch - b'a') as usize].as_ref(),
            Some(ch) if ch.is_ascii_uppercase() => self.named[(ch - b'A') as usize].as_ref(),
            Some(ch) if (b'1'..=b'9').contains(&ch) => self.numeric[(ch - b'1') as usize].as_ref(),
            _ => None,
        }
    }
}

struct EditorBuffer {
    lines: Vec<BufLine>,
    cur_line: usize,
    cur_col: usize,
    next_id: u64,
    marks: [Option<MarkPos>; 26],
    prev_context: Option<MarkPos>,
    dirty: DirtyState,
    undo: Option<UndoSnapshot>,
}

impl Default for EditorBuffer {
    fn default() -> Self {
        Self {
            lines: Vec::new(),
            cur_line: 0,
            cur_col: 0,
            next_id: 1,
            marks: core::array::from_fn(|_| None),
            prev_context: None,
            dirty: DirtyState::Unchanged,
            undo: None,
        }
    }
}

impl EditorBuffer {
    fn new_line(&mut self, text: Vec<u8>) -> BufLine {
        let id = self.next_id;
        self.next_id += 1;
        BufLine {
            id,
            text,
            marked: false,
        }
    }

    fn snapshot(&self) -> UndoSnapshot {
        UndoSnapshot {
            lines: self.lines.clone(),
            cur_line: self.cur_line,
            cur_col: self.cur_col,
        }
    }

    fn save_undo(&mut self) {
        self.undo = Some(self.snapshot());
    }

    fn restore_undo(&mut self) -> Result<(), &'static [u8]> {
        let Some(prev) = self.undo.take() else {
            return Err(b"Nothing to undo");
        };
        let cur = self.snapshot();
        self.lines = prev.lines;
        self.cur_line = prev.cur_line.min(self.lines.len());
        if self.lines.is_empty() {
            self.cur_line = 0;
            self.cur_col = 0;
        } else {
            if self.cur_line == 0 {
                self.cur_line = 1;
            }
            let len = self.lines[self.cur_line - 1].text.len();
            self.cur_col = prev.cur_col.min(len);
        }
        self.undo = Some(cur);
        self.dirty = DirtyState::Changed;
        Ok(())
    }

    fn clear_marks(&mut self) {
        for m in &mut self.marks {
            *m = None;
        }
        self.prev_context = None;
    }

    fn set_mark(&mut self, ch: u8, line_1: usize, col: usize) -> Result<(), &'static [u8]> {
        if line_1 == 0 || line_1 > self.lines.len() {
            return Err(b"Invalid address");
        }
        let id = self.lines[line_1 - 1].id;
        if ch.is_ascii_lowercase() {
            self.marks[(ch - b'a') as usize] = Some(MarkPos { line_id: id, col });
            Ok(())
        } else if ch == b'\'' || ch == b'`' {
            self.prev_context = Some(MarkPos { line_id: id, col });
            Ok(())
        } else {
            Err(b"Invalid mark character")
        }
    }

    fn resolve_mark(&self, ch: u8) -> Result<(usize, usize), &'static [u8]> {
        let m = if ch.is_ascii_lowercase() {
            self.marks[(ch - b'a') as usize].as_ref()
        } else if ch == b'\'' || ch == b'`' {
            self.prev_context.as_ref()
        } else {
            return Err(b"Invalid mark character");
        };
        let Some(mp) = m else {
            return Err(b"Mark not set");
        };
        for (idx, line) in self.lines.iter().enumerate() {
            if line.id == mp.line_id {
                return Ok((idx + 1, mp.col));
            }
        }
        Err(b"Mark not found")
    }

    fn record_prev_context(&mut self) {
        if self.cur_line >= 1 && self.cur_line <= self.lines.len() {
            let id = self.lines[self.cur_line - 1].id;
            self.prev_context = Some(MarkPos {
                line_id: id,
                col: self.cur_col,
            });
        }
    }

    fn set_lines_from_bytes(&mut self, data: &[u8]) {
        self.lines.clear();
        self.clear_marks();
        let raw = split_text_lines(data);
        for line in raw {
            let bl = self.new_line(line);
            self.lines.push(bl);
        }
        self.cur_line = self.lines.len();
        self.cur_col = 0;
        self.dirty = DirtyState::Unchanged;
        self.undo = None;
    }

    fn insert_lines_after(&mut self, after_0: usize, new_lines: Vec<Vec<u8>>) -> usize {
        let count = new_lines.len();
        if count == 0 {
            return 0;
        }
        let pos = after_0.min(self.lines.len());
        let mut built = Vec::with_capacity(count);
        for text in new_lines {
            built.push(self.new_line(text));
        }
        self.lines.splice(pos..pos, built);
        pos + count
    }

    fn serialize_range(&self, start_1: usize, end_1: usize) -> Vec<u8> {
        let mut out = Vec::new();
        if start_1 == 0 || end_1 < start_1 || self.lines.is_empty() {
            return out;
        }
        let s = start_1.max(1) - 1;
        let e = end_1.min(self.lines.len()) - 1;
        for line in &self.lines[s..=e] {
            out.extend_from_slice(&line.text);
            out.push(b'\n');
        }
        out
    }

    fn line_len(&self, line_1: usize) -> usize {
        if line_1 >= 1 && line_1 <= self.lines.len() {
            self.lines[line_1 - 1].text.len()
        } else {
            0
        }
    }

    fn clamp_col_normal(&mut self) {
        if self.lines.is_empty() || self.cur_line == 0 {
            self.cur_line = 0;
            self.cur_col = 0;
            return;
        }
        if self.cur_line > self.lines.len() {
            self.cur_line = self.lines.len();
        }
        let len = self.lines[self.cur_line - 1].text.len();
        if len == 0 {
            self.cur_col = 0;
        } else if self.cur_col >= len {
            self.cur_col = len - 1;
        }
    }
}

fn split_text_lines(data: &[u8]) -> Vec<Vec<u8>> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            let end = if i > start && data[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            lines.push(data[start..end].to_vec());
            start = i + 1;
        }
    }
    if start < data.len() {
        let mut end = data.len();
        if end > start && data[end - 1] == b'\r' {
            end -= 1;
        }
        lines.push(data[start..end].to_vec());
    }
    lines
}

fn push_usize(out: &mut Vec<u8>, mut val: usize) {
    if val == 0 {
        out.push(b'0');
        return;
    }
    let mut tmp = [0u8; 24];
    let mut idx = 0;
    while val > 0 {
        tmp[idx] = b'0' + (val % 10) as u8;
        val /= 10;
        idx += 1;
    }
    while idx > 0 {
        idx -= 1;
        out.push(tmp[idx]);
    }
}

fn push_padded_number(out: &mut Vec<u8>, val: usize, width: usize) {
    let mut tmp = [0u8; 24];
    let mut idx = 0;
    let mut v = val;
    if v == 0 {
        tmp[0] = b'0';
        idx = 1;
    } else {
        while v > 0 {
            tmp[idx] = b'0' + (v % 10) as u8;
            v /= 10;
            idx += 1;
        }
    }
    for _ in idx..width {
        out.push(b' ');
    }
    while idx > 0 {
        idx -= 1;
        out.push(tmp[idx]);
    }
}

fn format_list_line(out: &mut Vec<u8>, line: &[u8]) {
    for &b in line {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x07 => out.extend_from_slice(b"\\a"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x0d => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x0b => out.extend_from_slice(b"\\v"),
            b'$' => out.extend_from_slice(b"\\$"),
            0x20..=0x7e => out.push(b),
            other => {
                out.push(b'\\');
                out.push(b'0' + (other >> 6));
                out.push(b'0' + ((other >> 3) & 7));
                out.push(b'0' + (other & 7));
            }
        }
    }
    out.extend_from_slice(b"$\n");
}

fn format_ed_number_line(out: &mut Vec<u8>, line_num: usize, line: &[u8]) {
    push_usize(out, line_num);
    out.push(b'\t');
    out.extend_from_slice(line);
    out.push(b'\n');
}

fn write_all_stdout(sys: &mut dyn Sys, data: &[u8]) -> Result<(), i32> {
    if data.is_empty() {
        return Ok(());
    }
    sys.write_stdout(data)?;
    sys.flush_stdout()
}

fn read_stdin_byte(sys: &mut dyn Sys) -> Result<Option<u8>, i32> {
    let mut buf = [0u8; 1];
    match sys.read_stdin(&mut buf) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(buf[0])),
        Err(e) => Err(e),
    }
}

fn read_stdin_line(sys: &mut dyn Sys) -> Result<Option<(Vec<u8>, bool)>, i32> {
    let mut line = Vec::new();
    loop {
        match read_stdin_byte(sys)? {
            None => {
                if line.is_empty() {
                    return Ok(None);
                }
                return Ok(Some((line, false)));
            }
            Some(b'\n') => return Ok(Some((line, true))),
            Some(b) => line.push(b),
        }
    }
}

fn read_file_bytes(sys: &dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    sys.read_file(path)
}

fn write_file_bytes(sys: &mut dyn Sys, path: &[u8], data: &[u8], append: bool) -> Result<(), i32> {
    let fd = match sys.open_write_target(path, append) {
        Ok(fd) => fd,
        Err(_) if !append => sys.open_create_mode(path, 0o666, true, false)?,
        Err(e) => return Err(e),
    };
    let res = sys.write_fd(fd, data);
    let _ = sys.close_fd(fd);
    res
}

fn run_shell_cmd(
    sys: &mut dyn Sys,
    shell: &[u8],
    cmd: &[u8],
    stdin_data: Option<&[u8]>,
) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
    let sh = if shell.is_empty() { b"/bin/sh" } else { shell };
    let argv: [&[u8]; 3] = [sh, b"-c", cmd];
    sys.fork_exec_stdio(sh, &argv, None, stdin_data, true, true, None)
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn skip_blanks(s: &[u8], mut pos: usize) -> usize {
    while pos < s.len() && is_blank(s[pos]) {
        pos += 1;
    }
    pos
}

/// Extract a BRE delimited by `delim`, respecting `\delim`, `\\`, and `[...]` bracket expressions.
/// Returns `(raw_pattern, next_pos_after_closing_delim, closed)`.
fn parse_delimited_re(s: &[u8], start: usize, delim: u8) -> (Vec<u8>, usize, bool) {
    let mut pat = Vec::new();
    let mut i = start;
    let mut in_bracket = false;
    let mut bracket_start = 0usize;
    while i < s.len() {
        let b = s[i];
        if in_bracket {
            if b == b'[' && i + 1 < s.len() && (s[i + 1] == b':' || s[i + 1] == b'.' || s[i + 1] == b'=') {
                let kind = s[i + 1];
                let mut k = i + 2;
                while k + 1 < s.len() && !(s[k] == kind && s[k + 1] == b']') {
                    k += 1;
                }
                if k + 1 < s.len() && s[k] == kind && s[k + 1] == b']' {
                    pat.extend_from_slice(&s[i..=k + 1]);
                    i = k + 2;
                    continue;
                }
            }
            if b == b']' && i > bracket_start {
                in_bracket = false;
            }
            pat.push(b);
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < s.len() {
            let next = s[i + 1];
            if next == delim {
                pat.push(delim);
            } else {
                pat.push(b'\\');
                pat.push(next);
            }
            i += 2;
            continue;
        }
        if b == delim {
            return (pat, i + 1, true);
        }
        if b == b'[' {
            in_bracket = true;
            bracket_start = if i + 1 < s.len() && s[i + 1] == b'^' {
                i + 2
            } else {
                i + 1
            };
        }
        pat.push(b);
        i += 1;
    }
    (pat, i, false)
}

/// Convert `nomagic` pattern into standard `magic` BRE if `magic == false`,
/// and expand unescaped `~` (or `\~` in `nomagic`) to `prev_repl` in `ex` mode.
fn prepare_re_pattern(
    raw: &[u8],
    magic: bool,
    expand_tilde: bool,
    prev_repl: Option<&[u8]>,
) -> Result<Vec<u8>, &'static [u8]> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_bracket = false;
    let mut bracket_start = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if in_bracket {
            if b == b']' && i > bracket_start {
                in_bracket = false;
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < raw.len() {
            let next = raw[i + 1];
            if !magic && (next == b'.' || next == b'*' || next == b'[') {
                out.push(next);
                if next == b'[' {
                    in_bracket = true;
                    bracket_start = if i + 2 < raw.len() && raw[i + 2] == b'^' {
                        i + 3
                    } else {
                        i + 2
                    };
                }
            } else if !magic && expand_tilde && next == b'~' {
                let repl = prev_repl.ok_or(b"No previous substitute" as &[u8])?;
                push_regex_escaped_literal(&mut out, repl);
            } else if magic && expand_tilde && next == b'~' {
                out.push(b'~');
            } else {
                out.push(b'\\');
                out.push(next);
            }
            i += 2;
            continue;
        }
        if magic && expand_tilde && b == b'~' {
            let repl = prev_repl.ok_or(b"No previous substitute" as &[u8])?;
            push_regex_escaped_literal(&mut out, repl);
            i += 1;
            continue;
        }
        if !magic && (b == b'.' || b == b'*' || b == b'[') {
            out.push(b'\\');
            out.push(b);
            i += 1;
            continue;
        }
        if magic && b == b'[' {
            in_bracket = true;
            bracket_start = if i + 1 < raw.len() && raw[i + 1] == b'^' {
                i + 2
            } else {
                i + 1
            };
        }
        out.push(b);
        i += 1;
    }
    Ok(out)
}

fn push_regex_escaped_literal(out: &mut Vec<u8>, lit: &[u8]) {
    for &b in lit {
        if matches!(b, b'.' | b'*' | b'[' | b'\\' | b'^' | b'$') {
            out.push(b'\\');
        }
        out.push(b);
    }
}

fn compile_editor_re(
    raw: &[u8],
    last_re: &mut Option<CompiledRegex>,
    ignore_case: bool,
    magic: bool,
    expand_tilde: bool,
    prev_repl: Option<&[u8]>,
) -> Result<CompiledRegex, &'static [u8]> {
    if raw.is_empty() {
        return last_re.clone().ok_or(b"No previous pattern" as &[u8]);
    }
    let prepared = prepare_re_pattern(raw, magic, expand_tilde, prev_repl)?;
    let re = compile_regex_icase(&prepared, RegexSyntax::PosixBasicNewline, ignore_case)
        .map_err(|_| &b"Invalid regular expression"[..])?;
    *last_re = Some(re.clone());
    Ok(re)
}

#[derive(Clone)]
struct SubstTemplate {
    raw_repl: Vec<u8>,
    is_ex_mode: bool,
    magic: bool,
}

#[derive(Clone)]
struct SavedSubst {
    re: CompiledRegex,
    repl: Vec<u8>,
    global: bool,
    nth: Option<usize>,
    magic: bool,
}

#[derive(Clone, Copy)]
enum SubstPrintFlag {
    None,
    Print,
    List,
    Number,
}

fn parse_subst_repl(s: &[u8], start: usize, delim: u8) -> (Vec<u8>, usize, bool) {
    let mut repl = Vec::new();
    let mut i = start;
    while i < s.len() {
        let b = s[i];
        if b == b'\\' && i + 1 < s.len() {
            let next = s[i + 1];
            if next == delim {
                repl.push(delim);
            } else if next == b'\n' || next == b'\r' {
                repl.push(b'\n');
            } else {
                repl.push(b'\\');
                repl.push(next);
            }
            i += 2;
            continue;
        }
        if b == delim {
            return (repl, i + 1, true);
        }
        repl.push(b);
        i += 1;
    }
    (repl, i, false)
}

fn expand_subst_repl(
    out: &mut Vec<u8>,
    repl: &[u8],
    line: &[u8],
    mstart: usize,
    mend: usize,
    caps: &[Option<(usize, usize)>],
    prev_repl: Option<&[u8]>,
    tmpl: &SubstTemplate,
) {
    let _ = prev_repl;
    let mut i = 0usize;
    let mut case_mode: u8 = 0; // 0=none, b'l'=lower1, b'u'=upper1, b'L'=lower_all, b'U'=upper_all

    let push_ch = |buf: &mut Vec<u8>, ch: u8, mode: &mut u8| {
        let c = match *mode {
            b'l' => {
                *mode = 0;
                ch.to_ascii_lowercase()
            }
            b'u' => {
                *mode = 0;
                ch.to_ascii_uppercase()
            }
            b'L' => ch.to_ascii_lowercase(),
            b'U' => ch.to_ascii_uppercase(),
            _ => ch,
        };
        buf.push(c);
    };

    let push_slice = |buf: &mut Vec<u8>, slice: &[u8], mode: &mut u8| {
        for &ch in slice {
            let c = match *mode {
                b'l' => {
                    *mode = 0;
                    ch.to_ascii_lowercase()
                }
                b'u' => {
                    *mode = 0;
                    ch.to_ascii_uppercase()
                }
                b'L' => ch.to_ascii_lowercase(),
                b'U' => ch.to_ascii_uppercase(),
                _ => ch,
            };
            buf.push(c);
        }
    };

    while i < repl.len() {
        let b = repl[i];
        if b == b'\\' && i + 1 < repl.len() {
            let next = repl[i + 1];
            match next {
                b'1'..=b'9' => {
                    let idx = (next - b'1') as usize;
                    if let Some(Some((cs, ce))) = caps.get(idx) {
                        push_slice(out, &line[*cs..*ce], &mut case_mode);
                    }
                    i += 2;
                    continue;
                }
                b'&' if tmpl.magic => {
                    push_ch(out, b'&', &mut case_mode);
                    i += 2;
                    continue;
                }
                b'&' if !tmpl.magic => {
                    push_slice(out, &line[mstart..mend], &mut case_mode);
                    i += 2;
                    continue;
                }
                b'~' if tmpl.is_ex_mode && tmpl.magic => {
                    push_ch(out, b'~', &mut case_mode);
                    i += 2;
                    continue;
                }
                b'~' if tmpl.is_ex_mode && !tmpl.magic => {
                    push_slice(out, &tmpl.raw_repl, &mut case_mode);
                    i += 2;
                    continue;
                }
                b'l' | b'u' | b'L' | b'U' if tmpl.is_ex_mode => {
                    case_mode = next;
                    i += 2;
                    continue;
                }
                b'e' | b'E' if tmpl.is_ex_mode => {
                    case_mode = 0;
                    i += 2;
                    continue;
                }
                other => {
                    push_ch(out, other, &mut case_mode);
                    i += 2;
                    continue;
                }
            }
        }
        if b == b'&' && tmpl.magic {
            push_slice(out, &line[mstart..mend], &mut case_mode);
            i += 1;
            continue;
        }
        if b == b'~' && tmpl.is_ex_mode && tmpl.magic {
            push_slice(out, &tmpl.raw_repl, &mut case_mode);
            i += 1;
            continue;
        }
        push_ch(out, b, &mut case_mode);
        i += 1;
    }
}

fn expand_ex_tilde_repl(raw: &[u8], prev_repl: Option<&[u8]>, magic: bool) -> Result<Vec<u8>, &'static [u8]> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            if !magic && raw[i + 1] == b'~' {
                let prev = prev_repl.ok_or(b"No previous substitute" as &[u8])?;
                out.extend_from_slice(prev);
            } else {
                out.push(b'\\');
                out.push(raw[i + 1]);
            }
            i += 2;
            continue;
        }
        if magic && raw[i] == b'~' {
            let prev = prev_repl.ok_or(b"No previous substitute" as &[u8])?;
            out.extend_from_slice(prev);
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    Ok(out)
}

fn apply_subst_to_line(
    line: &[u8],
    re: &CompiledRegex,
    repl: &[u8],
    global: bool,
    nth: Option<usize>,
    tmpl: &SubstTemplate,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(line.len());
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut matched_any = false;
    let mut last_nonempty_end: Option<usize> = None;

    while pos <= line.len() {
        let Some((ms, me, caps)) = re.find_next_captures(line, pos, true) else {
            out.extend_from_slice(&line[pos..]);
            break;
        };
        if ms == me && last_nonempty_end == Some(ms) {
            if ms < line.len() {
                out.push(line[ms]);
                pos = ms + 1;
                last_nonempty_end = None;
                continue;
            }
            break;
        }
        count += 1;
        let should_replace = if let Some(target) = nth {
            count == target
        } else {
            global || count == 1
        };

        out.extend_from_slice(&line[pos..ms]);
        if should_replace {
            matched_any = true;
            expand_subst_repl(&mut out, repl, line, ms, me, &caps, None, tmpl);
            if !global && (nth.is_none() || count == nth.unwrap_or(0)) {
                out.extend_from_slice(&line[me..]);
                break;
            }
        } else {
            out.extend_from_slice(&line[ms..me]);
        }

        if me > ms {
            pos = me;
            last_nonempty_end = Some(me);
        } else {
            if ms < line.len() {
                out.push(line[ms]);
                pos = ms + 1;
            } else {
                break;
            }
            last_nonempty_end = None;
        }
    }

    if matched_any { Some(out) } else { None }
}

fn search_buffer_re(
    buf: &EditorBuffer,
    re: &CompiledRegex,
    forward: bool,
    wrapscan: bool,
) -> Result<usize, &'static [u8]> {
    let n = buf.lines.len();
    if n == 0 {
        return Err(b"No match");
    }
    if forward {
        let start = if buf.cur_line >= n { 1 } else { buf.cur_line + 1 };
        if buf.cur_line < n {
            for idx in (buf.cur_line + 1)..=n {
                if re.has_match(&buf.lines[idx - 1].text) {
                    return Ok(idx);
                }
            }
        }
        if wrapscan {
            for idx in 1..=buf.cur_line.min(n) {
                if re.has_match(&buf.lines[idx - 1].text) {
                    return Ok(idx);
                }
            }
        }
        let _ = start;
    } else {
        if buf.cur_line > 1 {
            for idx in (1..buf.cur_line).rev() {
                if re.has_match(&buf.lines[idx - 1].text) {
                    return Ok(idx);
                }
            }
        }
        if wrapscan {
            let low = buf.cur_line.max(1);
            for idx in (low..=n).rev() {
                if re.has_match(&buf.lines[idx - 1].text) {
                    return Ok(idx);
                }
            }
        }
    }
    Err(b"No match")
}

fn parse_decimal(s: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    if pos >= s.len() || !s[pos].is_ascii_digit() {
        return None;
    }
    let mut val = 0usize;
    while pos < s.len() && s[pos].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(usize::from(s[pos] - b'0'));
        pos += 1;
    }
    Some((val, pos))
}

struct ParsedAddrs {
    addrs: Vec<usize>,
    next_pos: usize,
    saw_sep: bool,
}

fn parse_addresses(
    s: &[u8],
    start: usize,
    buf: &mut EditorBuffer,
    last_re: &mut Option<CompiledRegex>,
    ignore_case: bool,
    magic: bool,
    wrapscan: bool,
    allow_percent: bool,
) -> Result<ParsedAddrs, &'static [u8]> {
    let mut pos = skip_blanks(s, start);
    let mut addrs: Vec<usize> = Vec::new();
    let mut saw_sep = false;
    let orig_cur = buf.cur_line;

    if allow_percent && pos < s.len() && s[pos] == b'%' {
        pos += 1;
        if buf.lines.is_empty() {
            addrs.push(0);
            addrs.push(0);
        } else {
            addrs.push(1);
            addrs.push(buf.lines.len());
        }
        pos = skip_blanks(s, pos);
        return Ok(ParsedAddrs {
            addrs,
            next_pos: pos,
            saw_sep: true,
        });
    }

    let parse_single_addr = |s: &[u8],
                             mut p: usize,
                             buf: &mut EditorBuffer,
                             last_re: &mut Option<CompiledRegex>|
     -> Result<Option<(usize, usize)>, &'static [u8]> {
        p = skip_blanks(s, p);
        if p >= s.len() {
            return Ok(None);
        }
        let mut val: isize;
        match s[p] {
            b'.' => {
                val = buf.cur_line as isize;
                p += 1;
            }
            b'$' => {
                val = buf.lines.len() as isize;
                p += 1;
            }
            b'0'..=b'9' => {
                let (n, np) = parse_decimal(s, p).unwrap();
                val = n as isize;
                p = np;
            }
            b'\'' => {
                if p + 1 >= s.len() {
                    return Err(b"Invalid mark");
                }
                let (line_1, _) = buf.resolve_mark(s[p + 1])?;
                val = line_1 as isize;
                p += 2;
            }
            b'/' | b'?' => {
                let delim = s[p];
                let (raw_pat, np, _closed) = parse_delimited_re(s, p + 1, delim);
                let re = compile_editor_re(&raw_pat, last_re, ignore_case, magic, false, None)?;
                let found = search_buffer_re(buf, &re, delim == b'/', wrapscan)?;
                val = found as isize;
                p = np;
            }
            b'+' | b'-' => {
                val = buf.cur_line as isize;
            }
            _ => return Ok(None),
        }

        loop {
            p = skip_blanks(s, p);
            if p >= s.len() {
                break;
            }
            match s[p] {
                b'+' => {
                    p += 1;
                    p = skip_blanks(s, p);
                    if let Some((n, np)) = parse_decimal(s, p) {
                        val += n as isize;
                        p = np;
                    } else {
                        val += 1;
                    }
                }
                b'-' => {
                    p += 1;
                    p = skip_blanks(s, p);
                    if let Some((n, np)) = parse_decimal(s, p) {
                        val -= n as isize;
                        p = np;
                    } else {
                        val -= 1;
                    }
                }
                b'0'..=b'9' => {
                    let (n, np) = parse_decimal(s, p).unwrap();
                    val += n as isize;
                    p = np;
                }
                _ => break,
            }
        }

        if val < 0 || (val as usize) > buf.lines.len() {
            return Err(b"Invalid address");
        }
        Ok(Some((val as usize, p)))
    };

    if let Some((first, np)) = parse_single_addr(s, pos, buf, last_re)? {
        addrs.push(first);
        pos = np;
    }

    loop {
        pos = skip_blanks(s, pos);
        if pos >= s.len() || (s[pos] != b',' && s[pos] != b';') {
            break;
        }
        let sep = s[pos];
        saw_sep = true;
        pos += 1;
        if addrs.is_empty() {
            if sep == b',' {
                addrs.push(if buf.lines.is_empty() { 0 } else { 1 });
            } else {
                addrs.push(buf.cur_line);
            }
        }
        if sep == b';' {
            if let Some(&last) = addrs.last() {
                buf.cur_line = last;
            }
        }
        if let Some((next_a, np)) = parse_single_addr(s, pos, buf, last_re)? {
            addrs.push(next_a);
            pos = np;
        } else if addrs.len() == 1 {
            // Trailing ',' or ';' with omitted second address
            if allow_percent {
                // In ex: , or ; with omitted right side defaults to '.'
                addrs.push(buf.cur_line);
            } else if addrs[0] == 1 && s[..pos].ends_with(b",") && start_was_bare_comma(s, start, pos) {
                addrs.push(buf.lines.len());
            } else if buf.cur_line == addrs[0] && s[..pos].ends_with(b";") && start_was_bare_comma(s, start, pos) {
                addrs.push(buf.lines.len());
            } else {
                addrs.push(addrs[0]);
            }
        } else {
            // Bare `,` or `;` at start -> `1,$` or `.,$`
            addrs.push(buf.lines.len());
        }
    }

    // Handle bare `,` or `;` when no left address was given and no right address was given.
    if saw_sep && addrs.len() == 2 && start_was_bare_comma(s, start, pos) {
        if s[skip_blanks(s, start)] == b',' {
            addrs[0] = if buf.lines.is_empty() { 0 } else { 1 };
            addrs[1] = buf.lines.len();
        } else if s[skip_blanks(s, start)] == b';' {
            addrs[0] = orig_cur;
            addrs[1] = buf.lines.len();
        }
    }

    Ok(ParsedAddrs {
        addrs,
        next_pos: skip_blanks(s, pos),
        saw_sep,
    })
}

fn start_was_bare_comma(s: &[u8], start: usize, end: usize) -> bool {
    let p = skip_blanks(s, start);
    if p >= end {
        return false;
    }
    let ch = s[p];
    if ch != b',' && ch != b';' {
        return false;
    }
    let after = skip_blanks(s, p + 1);
    after >= end
}

fn expand_bang_cmd(
    raw: &[u8],
    filename: Option<&[u8]>,
    alt_filename: Option<&[u8]>,
    prev_cmd: Option<&[u8]>,
    allow_hash: bool,
) -> Result<(Vec<u8>, bool), &'static [u8]> {
    let mut out = Vec::with_capacity(raw.len());
    let mut changed = false;
    let mut i = 0usize;
    if raw.first() == Some(&b'!') {
        let prev = prev_cmd.ok_or(b"No previous command" as &[u8])?;
        out.extend_from_slice(prev);
        changed = true;
        i = 1;
    }
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            let next = raw[i + 1];
            if next == b'%' || next == b'#' || next == b'!' {
                out.push(next);
            } else {
                out.push(b'\\');
                out.push(next);
            }
            i += 2;
            continue;
        }
        if raw[i] == b'%' {
            let f = filename.ok_or(b"No current filename" as &[u8])?;
            out.extend_from_slice(f);
            changed = true;
            i += 1;
            continue;
        }
        if allow_hash && raw[i] == b'#' {
            let f = alt_filename.ok_or(b"No alternate filename" as &[u8])?;
            out.extend_from_slice(f);
            changed = true;
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    Ok((out, changed))
}

fn expand_filename_arg(
    raw: &[u8],
    filename: Option<&[u8]>,
    alt_filename: Option<&[u8]>,
    allow_hash: bool,
) -> Result<Vec<u8>, &'static [u8]> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            let next = raw[i + 1];
            if next == b'%' || (allow_hash && next == b'#') || next == b' ' || next == b'\t' {
                out.push(next);
            } else {
                out.push(b'\\');
                out.push(next);
            }
            i += 2;
            continue;
        }
        if raw[i] == b'%' {
            let f = filename.ok_or(b"No current filename" as &[u8])?;
            out.extend_from_slice(f);
            i += 1;
            continue;
        }
        if allow_hash && raw[i] == b'#' {
            let f = alt_filename.ok_or(b"No alternate filename" as &[u8])?;
            out.extend_from_slice(f);
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    Ok(out)
}

fn trim_trailing_blanks(s: &[u8]) -> &[u8] {
    let mut end = s.len();
    while end > 0 && is_blank(s[end - 1]) {
        end -= 1;
    }
    &s[..end]
}

// ============================================================================
// POSIX.1-2024 `ed`
// ============================================================================

struct EdState {
    buf: EditorBuffer,
    filename: Option<Vec<u8>>,
    prompt: Vec<u8>,
    prompt_on: bool,
    silent: bool,
    help_mode: bool,
    last_err: Option<&'static [u8]>,
    last_cmd_errored: bool,
    fatal_err: bool,
    quit: bool,
    last_re: Option<CompiledRegex>,
    prev_subst: Option<SavedSubst>,
    last_shell_cmd: Option<Vec<u8>>,
}

impl EdState {
    fn new(prompt: Option<Vec<u8>>, silent: bool) -> Self {
        let prompt_on = prompt.is_some();
        Self {
            buf: EditorBuffer::default(),
            filename: None,
            prompt: prompt.unwrap_or_else(|| b"*".to_vec()),
            prompt_on,
            silent,
            help_mode: false,
            last_err: None,
            last_cmd_errored: false,
            fatal_err: false,
            quit: false,
            last_re: None,
            prev_subst: None,
            last_shell_cmd: None,
        }
    }

    fn report_error(&mut self, sys: &mut dyn Sys, msg: &'static [u8]) {
        self.last_err = Some(msg);
        self.last_cmd_errored = true;
        let _ = write_all_stdout(sys, b"?\n");
        if self.help_mode {
            let mut full = msg.to_vec();
            full.push(b'\n');
            let _ = write_all_stdout(sys, &full);
        }
    }

    fn emit_count(&mut self, sys: &mut dyn Sys, count: usize) {
        if !self.silent {
            let mut out = Vec::new();
            push_usize(&mut out, count);
            out.push(b'\n');
            let _ = write_all_stdout(sys, &out);
        }
    }

    fn resolve_range(&self, addrs: &[usize], def1: usize, def2: usize, allow_zero: bool) -> Result<(usize, usize), &'static [u8]> {
        let (a1, a2) = match addrs.len() {
            0 => (def1, def2),
            1 => (addrs[0], addrs[0]),
            _ => (addrs[addrs.len() - 2], addrs[addrs.len() - 1]),
        };
        if !allow_zero && (a1 == 0 || a2 == 0) {
            return Err(b"Invalid address");
        }
        if a1 > a2 || a2 > self.buf.lines.len() {
            return Err(b"Invalid address");
        }
        Ok((a1, a2))
    }

    fn resolve_single(&self, addrs: &[usize], def: usize, allow_zero: bool) -> Result<usize, &'static [u8]> {
        let a = if addrs.is_empty() { def } else { addrs[addrs.len() - 1] };
        if (!allow_zero && a == 0) || a > self.buf.lines.len() {
            return Err(b"Invalid address");
        }
        Ok(a)
    }

    fn load_source(&mut self, sys: &mut dyn Sys, spec: &[u8], remember: bool) -> Result<usize, &'static [u8]> {
        let data = if let Some(cmd_raw) = spec.strip_prefix(b"!") {
            let (expanded, changed) = expand_bang_cmd(
                cmd_raw,
                self.filename.as_deref(),
                None,
                self.last_shell_cmd.as_deref(),
                false,
            )?;
            self.last_shell_cmd = Some(expanded.clone());
            if changed && !self.silent {
                let mut msg = expanded.clone();
                msg.push(b'\n');
                let _ = write_all_stdout(sys, &msg);
            }
            let (rc, stdout, stderr) = run_shell_cmd(sys, b"/bin/sh", &expanded, None)
                .map_err(|_| &b"Cannot execute shell command"[..])?;
            let _ = rc;
            if !stderr.is_empty() {
                let _ = sys.write_stderr(&stderr);
            }
            stdout
        } else {
            let path = expand_filename_arg(spec, self.filename.as_deref(), None, false)?;
            if remember {
                self.filename = Some(path.clone());
            }
            read_file_bytes(sys, &path).map_err(|_| &b"Cannot open input file"[..])?
        };
        let bytes = data.len();
        self.buf.set_lines_from_bytes(&data);
        Ok(bytes)
    }

    fn read_input_mode(&mut self, sys: &mut dyn Sys, preset: Option<&mut Vec<Vec<u8>>>) -> Result<Vec<Vec<u8>>, i32> {
        let mut lines = Vec::new();
        if let Some(queue) = preset {
            while !queue.is_empty() {
                let l = queue.remove(0);
                if l == b"." {
                    return Ok(lines);
                }
                lines.push(l);
            }
        }
        while let Some((line, _)) = read_stdin_line(sys)? {
            if line == b"." {
                break;
            }
            lines.push(line);
        }
        Ok(lines)
    }

    fn print_lines(&mut self, sys: &mut dyn Sys, a1: usize, a2: usize, mode: u8) -> Result<(), &'static [u8]> {
        if a1 == 0 || a2 == 0 || a1 > a2 || a2 > self.buf.lines.len() {
            return Err(b"Invalid address");
        }
        let mut out = Vec::new();
        for idx in a1..=a2 {
            let text = &self.buf.lines[idx - 1].text;
            match mode {
                b'l' => format_list_line(&mut out, text),
                b'n' => format_ed_number_line(&mut out, idx, text),
                _ => {
                    out.extend_from_slice(text);
                    out.push(b'\n');
                }
            }
        }
        let _ = write_all_stdout(sys, &out);
        self.buf.cur_line = a2;
        Ok(())
    }

    fn apply_print_suffix(&mut self, sys: &mut dyn Sys, suffix: Option<u8>) -> Result<(), &'static [u8]> {
        if let Some(s) = suffix {
            if self.buf.cur_line == 0 {
                return Err(b"Invalid address");
            }
            let cl = self.buf.cur_line;
            self.print_lines(sys, cl, cl, s)?;
        }
        Ok(())
    }

    fn exec_cmd(
        &mut self,
        sys: &mut dyn Sys,
        line: &[u8],
        in_global: bool,
        preset_input: Option<&mut Vec<Vec<u8>>>,
    ) -> Result<(), &'static [u8]> {
        let orig_cur = self.buf.cur_line;
        let parsed = parse_addresses(
            line,
            0,
            &mut self.buf,
            &mut self.last_re,
            false,
            true,
            true,
            false,
        );
        let parsed = match parsed {
            Ok(p) => p,
            Err(e) => {
                self.buf.cur_line = orig_cur;
                return Err(e);
            }
        };

        let mut pos = parsed.next_pos;
        if pos >= line.len() {
            // Bare newline or address-only
            if parsed.addrs.is_empty() && !parsed.saw_sep {
                if self.buf.cur_line >= self.buf.lines.len() {
                    self.buf.cur_line = orig_cur;
                    return Err(b"Invalid address");
                }
                let next = self.buf.cur_line + 1;
                return self.print_lines(sys, next, next, b'p');
            }
            let (a1, a2) = if parsed.saw_sep && parsed.addrs.len() >= 2 {
                self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)
            } else {
                let a = self.resolve_single(&parsed.addrs, self.buf.cur_line, false)?;
                Ok((a, a))
            }?;
            return self.print_lines(sys, a1, a2, b'p');
        }

        let cmd = line[pos];
        pos += 1;

        let parse_print_suffix = |rest: &[u8]| -> Result<Option<u8>, &'static [u8]> {
            let p = skip_blanks(rest, 0);
            if p >= rest.len() {
                return Ok(None);
            }
            if matches!(rest[p], b'p' | b'n' | b'l') {
                let p2 = skip_blanks(rest, p + 1);
                if p2 == rest.len() {
                    return Ok(Some(rest[p]));
                }
            }
            Err(b"Invalid command suffix")
        };

        match cmd {
            b'a' => {
                let suffix = parse_print_suffix(&line[pos..])?;
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, true)?;
                let text = self.read_input_mode(sys, preset_input).map_err(|_| &b"Input error"[..])?;
                if !text.is_empty() {
                    if !in_global {
                        self.buf.save_undo();
                    }
                    let last = self.buf.insert_lines_after(addr, text);
                    self.buf.cur_line = last;
                    self.buf.dirty = DirtyState::Changed;
                } else {
                    self.buf.cur_line = addr;
                }
                self.apply_print_suffix(sys, suffix)?;
            }
            b'i' => {
                let suffix = parse_print_suffix(&line[pos..])?;
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, true)?;
                let insert_after = if addr == 0 { 0 } else { addr - 1 };
                let text = self.read_input_mode(sys, preset_input).map_err(|_| &b"Input error"[..])?;
                if !text.is_empty() {
                    if !in_global {
                        self.buf.save_undo();
                    }
                    let last = self.buf.insert_lines_after(insert_after, text);
                    self.buf.cur_line = last;
                    self.buf.dirty = DirtyState::Changed;
                } else {
                    self.buf.cur_line = addr;
                }
                self.apply_print_suffix(sys, suffix)?;
            }
            b'c' => {
                let suffix = parse_print_suffix(&line[pos..])?;
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let text = self.read_input_mode(sys, preset_input).map_err(|_| &b"Input error"[..])?;
                if !in_global {
                    self.buf.save_undo();
                }
                self.buf.lines.drain((a1 - 1)..a2);
                if text.is_empty() {
                    self.buf.cur_line = if self.buf.lines.is_empty() {
                        0
                    } else if a1 <= self.buf.lines.len() {
                        a1
                    } else {
                        self.buf.lines.len()
                    };
                } else {
                    let last = self.buf.insert_lines_after(a1 - 1, text);
                    self.buf.cur_line = last;
                }
                self.buf.dirty = DirtyState::Changed;
                self.apply_print_suffix(sys, suffix)?;
            }
            b'd' => {
                let suffix = parse_print_suffix(&line[pos..])?;
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                if !in_global {
                    self.buf.save_undo();
                }
                self.buf.lines.drain((a1 - 1)..a2);
                self.buf.cur_line = if self.buf.lines.is_empty() {
                    0
                } else if a1 <= self.buf.lines.len() {
                    a1
                } else {
                    self.buf.lines.len()
                };
                self.buf.dirty = DirtyState::Changed;
                self.apply_print_suffix(sys, suffix)?;
            }
            b'e' | b'E' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                if cmd == b'e' && self.buf.dirty == DirtyState::Changed {
                    self.buf.dirty = DirtyState::ChangedAndWarned;
                    return Err(b"Warning: buffer modified");
                }
                let rest = trim_trailing_blanks(&line[skip_blanks(line, pos)..]);
                if rest.is_empty() && pos < line.len() && !is_blank(line[pos]) {
                    return Err(b"Invalid command suffix");
                }
                if !rest.is_empty() && pos < line.len() && !is_blank(line[pos]) {
                    return Err(b"Invalid command suffix");
                }
                let bytes = if rest.is_empty() {
                    let fname = self.filename.clone().ok_or(b"No current filename" as &[u8])?;
                    self.load_source(sys, &fname, false)?
                } else {
                    self.load_source(sys, rest, true)?
                };
                self.emit_count(sys, bytes);
            }
            b'f' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                let p = skip_blanks(line, pos);
                if p < line.len() && !is_blank(line[pos]) {
                    return Err(b"Invalid command suffix");
                }
                let rest = trim_trailing_blanks(&line[p..]);
                if !rest.is_empty() {
                    let path = expand_filename_arg(rest, self.filename.as_deref(), None, false)?;
                    self.filename = Some(path);
                }
                let Some(f) = &self.filename else {
                    return Err(b"No current filename");
                };
                let mut out = f.clone();
                out.push(b'\n');
                let _ = write_all_stdout(sys, &out);
            }
            b'g' | b'v' => {
                if in_global {
                    return Err(b"Cannot nest global commands");
                }
                let (a1, a2) = self.resolve_range(
                    &parsed.addrs,
                    if self.buf.lines.is_empty() { 0 } else { 1 },
                    self.buf.lines.len(),
                    false,
                )?;
                self.exec_global(sys, a1, a2, &line[pos..], cmd == b'g')?;
            }
            b'G' | b'V' => {
                if in_global {
                    return Err(b"Cannot nest global commands");
                }
                let (a1, a2) = self.resolve_range(
                    &parsed.addrs,
                    if self.buf.lines.is_empty() { 0 } else { 1 },
                    self.buf.lines.len(),
                    false,
                )?;
                self.exec_interactive_global(sys, a1, a2, &line[pos..], cmd == b'G')?;
            }
            b'h' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                let _ = parse_print_suffix(&line[pos..])?;
                if let Some(msg) = self.last_err {
                    let mut out = msg.to_vec();
                    out.push(b'\n');
                    let _ = write_all_stdout(sys, &out);
                }
            }
            b'H' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                let _ = parse_print_suffix(&line[pos..])?;
                self.help_mode = !self.help_mode;
                if self.help_mode {
                    if let Some(msg) = self.last_err {
                        let mut out = msg.to_vec();
                        out.push(b'\n');
                        let _ = write_all_stdout(sys, &out);
                    }
                }
            }
            b'j' => {
                let suffix = parse_print_suffix(&line[pos..])?;
                let def2 = if self.buf.cur_line < self.buf.lines.len() {
                    self.buf.cur_line + 1
                } else {
                    self.buf.cur_line
                };
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, def2, false)?;
                if a1 < a2 {
                    if !in_global {
                        self.buf.save_undo();
                    }
                    let mut joined = Vec::new();
                    for idx in a1..=a2 {
                        joined.extend_from_slice(&self.buf.lines[idx - 1].text);
                    }
                    let nl = self.buf.new_line(joined);
                    self.buf.lines.splice((a1 - 1)..a2, [nl]);
                    self.buf.cur_line = a1;
                    self.buf.dirty = DirtyState::Changed;
                }
                self.apply_print_suffix(sys, suffix)?;
            }
            b'k' => {
                if pos >= line.len() {
                    return Err(b"Invalid mark character");
                }
                let mark_ch = line[pos];
                let suffix = parse_print_suffix(&line[pos + 1..])?;
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, false)?;
                self.buf.set_mark(mark_ch, addr, 0)?;
                self.apply_print_suffix(sys, suffix)?;
            }
            b'l' | b'n' | b'p' => {
                let suffix = parse_print_suffix(&line[pos..])?;
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                self.print_lines(sys, a1, a2, cmd)?;
                if let Some(s) = suffix {
                    if s != cmd {
                        let cl = self.buf.cur_line;
                        self.print_lines(sys, cl, cl, s)?;
                    }
                }
            }
            b'm' => {
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let dp = parse_addresses(
                    line,
                    pos,
                    &mut self.buf,
                    &mut self.last_re,
                    false,
                    true,
                    true,
                    false,
                )?;
                let dest = self.resolve_single(&dp.addrs, self.buf.cur_line, true)?;
                let suffix = parse_print_suffix(&line[dp.next_pos..])?;
                if dest >= a1 && dest <= a2 {
                    return Err(b"Invalid destination");
                }
                if !in_global {
                    self.buf.save_undo();
                }
                let mut moved: Vec<BufLine> = self.buf.lines.drain((a1 - 1)..a2).collect();
                for l in &mut moved {
                    l.marked = false;
                }
                let count = moved.len();
                let insert_at = if dest > a2 { dest - count } else { dest };
                self.buf.lines.splice(insert_at..insert_at, moved);
                self.buf.cur_line = insert_at + count;
                self.buf.dirty = DirtyState::Changed;
                self.apply_print_suffix(sys, suffix)?;
            }
            b't' => {
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let dp = parse_addresses(
                    line,
                    pos,
                    &mut self.buf,
                    &mut self.last_re,
                    false,
                    true,
                    true,
                    false,
                )?;
                let dest = self.resolve_single(&dp.addrs, self.buf.cur_line, true)?;
                let suffix = parse_print_suffix(&line[dp.next_pos..])?;
                if !in_global {
                    self.buf.save_undo();
                }
                let copied: Vec<Vec<u8>> = self.buf.lines[(a1 - 1)..a2]
                    .iter()
                    .map(|l| l.text.clone())
                    .collect();
                let last = self.buf.insert_lines_after(dest, copied);
                self.buf.cur_line = last;
                self.buf.dirty = DirtyState::Changed;
                self.apply_print_suffix(sys, suffix)?;
            }
            b'P' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                let _ = parse_print_suffix(&line[pos..])?;
                self.prompt_on = !self.prompt_on;
            }
            b'q' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                if skip_blanks(line, pos) < line.len() {
                    return Err(b"Invalid command suffix");
                }
                if self.buf.dirty == DirtyState::Changed {
                    self.buf.dirty = DirtyState::ChangedAndWarned;
                    return Err(b"Warning: buffer modified");
                }
                self.quit = true;
            }
            b'Q' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                if skip_blanks(line, pos) < line.len() {
                    return Err(b"Invalid command suffix");
                }
                self.quit = true;
            }
            b'r' => {
                let addr = self.resolve_single(&parsed.addrs, self.buf.lines.len(), true)?;
                let p = skip_blanks(line, pos);
                if p < line.len() && !is_blank(line[pos]) {
                    return Err(b"Invalid command suffix");
                }
                let rest = trim_trailing_blanks(&line[p..]);
                let data = if let Some(cmd_raw) = rest.strip_prefix(b"!") {
                    let (expanded, changed) = expand_bang_cmd(
                        cmd_raw,
                        self.filename.as_deref(),
                        None,
                        self.last_shell_cmd.as_deref(),
                        false,
                    )?;
                    self.last_shell_cmd = Some(expanded.clone());
                    if changed && !self.silent {
                        let mut msg = expanded.clone();
                        msg.push(b'\n');
                        let _ = write_all_stdout(sys, &msg);
                    }
                    let (_, stdout, stderr) = run_shell_cmd(sys, b"/bin/sh", &expanded, None)
                        .map_err(|_| &b"Cannot execute shell command"[..])?;
                    if !stderr.is_empty() {
                        let _ = sys.write_stderr(&stderr);
                    }
                    stdout
                } else {
                    let path = if rest.is_empty() {
                        self.filename.clone().ok_or(b"No current filename" as &[u8])?
                    } else {
                        let expanded = expand_filename_arg(rest, self.filename.as_deref(), None, false)?;
                        if self.filename.is_none() {
                            self.filename = Some(expanded.clone());
                        }
                        expanded
                    };
                    read_file_bytes(sys, &path).map_err(|_| &b"Cannot open input file"[..])?
                };
                let bytes = data.len();
                let new_lines = split_text_lines(&data);
                if !new_lines.is_empty() {
                    if !in_global {
                        self.buf.save_undo();
                    }
                    let last = self.buf.insert_lines_after(addr, new_lines);
                    self.buf.cur_line = last;
                    self.buf.dirty = DirtyState::Changed;
                } else {
                    self.buf.cur_line = addr;
                }
                self.emit_count(sys, bytes);
            }
            b's' => {
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                self.exec_subst(sys, a1, a2, &line[pos..], in_global)?;
            }
            b'u' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                let suffix = parse_print_suffix(&line[pos..])?;
                self.buf.restore_undo()?;
                self.apply_print_suffix(sys, suffix)?;
            }
            b'w' | b'W' => {
                let append = cmd == b'W';
                let mut wq = false;
                if cmd == b'w' && pos < line.len() && line[pos] == b'q' {
                    wq = true;
                    pos += 1;
                }
                let p = skip_blanks(line, pos);
                if p < line.len() && !is_blank(line[pos]) {
                    return Err(b"Invalid command suffix");
                }
                let (a1, a2) = if self.buf.lines.is_empty() {
                    let a = self.resolve_single(&parsed.addrs, 0, true)?;
                    (a, a)
                } else {
                    self.resolve_range(&parsed.addrs, 1, self.buf.lines.len(), false)?
                };
                let payload = self.buf.serialize_range(a1, a2);
                let rest = trim_trailing_blanks(&line[p..]);
                if !append && rest.starts_with(b"!") {
                    let cmd_raw = &rest[1..];
                    let (expanded, changed) = expand_bang_cmd(
                        cmd_raw,
                        self.filename.as_deref(),
                        None,
                        self.last_shell_cmd.as_deref(),
                        false,
                    )?;
                    self.last_shell_cmd = Some(expanded.clone());
                    if changed && !self.silent {
                        let mut msg = expanded.clone();
                        msg.push(b'\n');
                        let _ = write_all_stdout(sys, &msg);
                    }
                    let (_, stdout, stderr) = run_shell_cmd(sys, b"/bin/sh", &expanded, Some(&payload))
                        .map_err(|_| &b"Cannot execute shell command"[..])?;
                    if !stdout.is_empty() {
                        let _ = write_all_stdout(sys, &stdout);
                    }
                    if !stderr.is_empty() {
                        let _ = sys.write_stderr(&stderr);
                    }
                    self.emit_count(sys, payload.len());
                } else {
                    let path = if rest.is_empty() {
                        self.filename.clone().ok_or(b"No current filename" as &[u8])?
                    } else {
                        let expanded = expand_filename_arg(rest, self.filename.as_deref(), None, false)?;
                        if self.filename.is_none() {
                            self.filename = Some(expanded.clone());
                        }
                        expanded
                    };
                    write_file_bytes(sys, &path, &payload, append)
                        .map_err(|_| &b"Cannot open output file"[..])?;
                    self.emit_count(sys, payload.len());
                    if (a1 <= 1 && a2 == self.buf.lines.len()) || self.buf.lines.is_empty() {
                        self.buf.dirty = DirtyState::Unchanged;
                    }
                }
                if wq {
                    self.quit = true;
                }
            }
            b'=' => {
                let _ = parse_print_suffix(&line[pos..])?;
                let addr = self.resolve_single(&parsed.addrs, self.buf.lines.len(), true)?;
                let mut out = Vec::new();
                push_usize(&mut out, addr);
                out.push(b'\n');
                let _ = write_all_stdout(sys, &out);
            }
            b'!' => {
                if !parsed.addrs.is_empty() {
                    return Err(b"Unexpected address");
                }
                let (expanded, changed) = expand_bang_cmd(
                    &line[pos..],
                    self.filename.as_deref(),
                    None,
                    self.last_shell_cmd.as_deref(),
                    false,
                )?;
                self.last_shell_cmd = Some(expanded.clone());
                if changed {
                    let mut msg = expanded.clone();
                    msg.push(b'\n');
                    let _ = write_all_stdout(sys, &msg);
                }
                let (_, stdout, stderr) = run_shell_cmd(sys, b"/bin/sh", &expanded, None)
                    .map_err(|_| &b"Cannot execute shell command"[..])?;
                if !stdout.is_empty() {
                    let _ = write_all_stdout(sys, &stdout);
                }
                if !stderr.is_empty() {
                    let _ = sys.write_stderr(&stderr);
                }
                if !self.silent {
                    let _ = write_all_stdout(sys, b"!\n");
                }
            }
            _ => {
                self.buf.cur_line = orig_cur;
                return Err(b"Unknown command");
            }
        }
        Ok(())
    }

    fn exec_subst(
        &mut self,
        sys: &mut dyn Sys,
        a1: usize,
        a2: usize,
        rest: &[u8],
        in_global: bool,
    ) -> Result<(), &'static [u8]> {
        let mut p = 0usize;
        let (re, repl, global, nth, print_flag) = if p >= rest.len() || matches!(rest[p], b' ' | b'\t' | b'g' | b'p' | b'l' | b'n' | b'0'..=b'9') {
            // Repeat previous substitution (`s` or `sg` / `sp` / `s2`, etc.)
            let prev = self.prev_subst.clone().ok_or(b"No previous substitution" as &[u8])?;
            let mut global = prev.global;
            let mut nth = prev.nth;
            let mut pflag = SubstPrintFlag::None;
            while p < rest.len() {
                if is_blank(rest[p]) {
                    p += 1;
                    continue;
                }
                match rest[p] {
                    b'g' => {
                        global = !global;
                        p += 1;
                    }
                    b'p' => {
                        pflag = SubstPrintFlag::Print;
                        p += 1;
                    }
                    b'l' => {
                        pflag = SubstPrintFlag::List;
                        p += 1;
                    }
                    b'n' => {
                        pflag = SubstPrintFlag::Number;
                        p += 1;
                    }
                    b'0'..=b'9' => {
                        let (n, np) = parse_decimal(rest, p).unwrap();
                        if n == 0 {
                            return Err(b"Invalid count");
                        }
                        nth = Some(n);
                        p = np;
                    }
                    _ => return Err(b"Invalid command suffix"),
                }
            }
            (prev.re, prev.repl, global, nth, pflag)
        } else {
            let delim = rest[p];
            if delim == b'\\' || delim == b'\n' {
                return Err(b"Invalid pattern delimiter");
            }
            let (raw_re, after_re, re_closed) = parse_delimited_re(rest, p + 1, delim);
            if !re_closed {
                return Err(b"Unmatched delimiter");
            }
            let (raw_repl, after_repl, repl_closed) = parse_subst_repl(rest, after_re, delim);
            let re = compile_editor_re(&raw_re, &mut self.last_re, false, true, false, None)?;
            let repl = if raw_repl == b"%" {
                self.prev_subst
                    .as_ref()
                    .map(|ps| ps.repl.clone())
                    .ok_or(b"No previous substitute" as &[u8])?
            } else {
                raw_repl
            };
            let mut global = false;
            let mut nth: Option<usize> = None;
            let mut pflag = if !repl_closed {
                SubstPrintFlag::Print
            } else {
                SubstPrintFlag::None
            };
            let mut fp = after_repl;
            while fp < rest.len() {
                if is_blank(rest[fp]) {
                    fp += 1;
                    continue;
                }
                match rest[fp] {
                    b'g' => {
                        global = true;
                        fp += 1;
                    }
                    b'p' => {
                        pflag = SubstPrintFlag::Print;
                        fp += 1;
                    }
                    b'l' => {
                        pflag = SubstPrintFlag::List;
                        fp += 1;
                    }
                    b'n' => {
                        pflag = SubstPrintFlag::Number;
                        fp += 1;
                    }
                    b'0'..=b'9' => {
                        let (n, np) = parse_decimal(rest, fp).unwrap();
                        if n == 0 {
                            return Err(b"Invalid count");
                        }
                        nth = Some(n);
                        fp = np;
                    }
                    _ => return Err(b"Invalid command suffix"),
                }
            }
            self.prev_subst = Some(SavedSubst {
                re: re.clone(),
                repl: repl.clone(),
                global,
                nth,
                magic: true,
            });
            (re, repl, global, nth, pflag)
        };

        let tmpl = SubstTemplate {
            raw_repl: repl.clone(),
            is_ex_mode: false,
            magic: true,
        };

        let mut new_lines: Vec<BufLine> = Vec::with_capacity(self.buf.lines.len());
        let mut changed = false;
        let mut last_changed_line = 0usize;

        if !in_global {
            self.buf.save_undo();
        }
        let undo_backup = if !in_global { self.buf.undo.clone() } else { None };

        for (idx0, bl) in self.buf.lines.iter().enumerate() {
            let ln = idx0 + 1;
            if ln >= a1 && ln <= a2 {
                if let Some(replaced) = apply_subst_to_line(&bl.text, &re, &repl, global, nth, &tmpl) {
                    changed = true;
                    // Split on `\n` if replacement contained escaped newline
                    let parts = split_text_lines_preserving_empty(&replaced);
                    for (pi, part) in parts.into_iter().enumerate() {
                        let id = if pi == 0 {
                            bl.id
                        } else {
                            let nid = self.buf.next_id;
                            self.buf.next_id += 1;
                            nid
                        };
                        new_lines.push(BufLine {
                            id,
                            text: part,
                            marked: false,
                        });
                        last_changed_line = new_lines.len();
                    }
                    continue;
                }
            }
            new_lines.push(bl.clone());
        }

        if !changed {
            if !in_global {
                self.buf.undo = undo_backup;
            }
            return Err(b"No match");
        }

        self.buf.lines = new_lines;
        self.buf.cur_line = last_changed_line;
        self.buf.dirty = DirtyState::Changed;

        match print_flag {
            SubstPrintFlag::Print => self.print_lines(sys, last_changed_line, last_changed_line, b'p')?,
            SubstPrintFlag::List => self.print_lines(sys, last_changed_line, last_changed_line, b'l')?,
            SubstPrintFlag::Number => {
                self.print_lines(sys, last_changed_line, last_changed_line, b'n')?
            }
            SubstPrintFlag::None => {}
        }
        Ok(())
    }

    fn exec_global(
        &mut self,
        sys: &mut dyn Sys,
        a1: usize,
        a2: usize,
        rest: &[u8],
        want_match: bool,
    ) -> Result<(), &'static [u8]> {
        if rest.is_empty() || is_blank(rest[0]) || rest[0] == b'\\' {
            return Err(b"Invalid pattern delimiter");
        }
        let delim = rest[0];
        let (raw_re, after_re, closed) = parse_delimited_re(rest, 1, delim);
        let re = compile_editor_re(&raw_re, &mut self.last_re, false, true, false, None)?;

        let mut cmd_lines: Vec<Vec<u8>> = Vec::new();
        if !closed {
            cmd_lines.push(b"p".to_vec());
        } else {
            let mut cur = rest[after_re..].to_vec();
            loop {
                if let Some(without_bs) = cur.strip_suffix(b"\\") {
                    cmd_lines.push(without_bs.to_vec());
                    match read_stdin_line(sys).map_err(|_| &b"Input error"[..])? {
                        Some((next_l, _)) => cur = next_l,
                        None => break,
                    }
                } else {
                    if !cur.is_empty() {
                        cmd_lines.push(cur);
                    }
                    break;
                }
            }
            if cmd_lines.is_empty() {
                cmd_lines.push(b"p".to_vec());
            }
        }

        for bl in &mut self.buf.lines {
            bl.marked = false;
        }
        let mut any_marked = false;
        for idx in a1..=a2 {
            let matched = re.has_match(&self.buf.lines[idx - 1].text);
            if matched == want_match {
                self.buf.lines[idx - 1].marked = true;
                any_marked = true;
            }
        }
        if !any_marked {
            return Ok(());
        }

        let prev_undo = self.buf.undo.clone();
        let prev_dirty = self.buf.dirty;
        self.buf.save_undo();
        let mut modified = false;

        loop {
            let Some(pos) = self.buf.lines.iter().position(|l| l.marked) else {
                break;
            };
            self.buf.lines[pos].marked = false;
            self.buf.cur_line = pos + 1;
            let mut idx = 0usize;
            while idx < cmd_lines.len() {
                let mut preset: Vec<Vec<u8>> = cmd_lines[idx + 1..].to_vec();
                let before_len = preset.len();
                let before_dirty = self.buf.dirty;
                self.buf.dirty = DirtyState::Unchanged;
                let res = self.exec_cmd(sys, &cmd_lines[idx], true, Some(&mut preset));
                let was_changed = self.buf.dirty == DirtyState::Changed;
                if was_changed {
                    modified = true;
                    self.buf.dirty = DirtyState::Changed;
                } else {
                    self.buf.dirty = if modified { DirtyState::Changed } else { prev_dirty };
                }
                res?;
                let consumed = before_len - preset.len();
                idx += 1 + consumed;
                let _ = before_dirty;
                if self.quit {
                    return Ok(());
                }
            }
        }

        if !modified {
            self.buf.undo = prev_undo;
        }
        Ok(())
    }

    fn exec_interactive_global(
        &mut self,
        sys: &mut dyn Sys,
        a1: usize,
        a2: usize,
        rest: &[u8],
        want_match: bool,
    ) -> Result<(), &'static [u8]> {
        if rest.is_empty() || is_blank(rest[0]) || rest[0] == b'\\' {
            return Err(b"Invalid pattern delimiter");
        }
        let delim = rest[0];
        let (raw_re, _after_re, _closed) = parse_delimited_re(rest, 1, delim);
        let re = compile_editor_re(&raw_re, &mut self.last_re, false, true, false, None)?;

        for bl in &mut self.buf.lines {
            bl.marked = false;
        }
        let mut any_marked = false;
        for idx in a1..=a2 {
            let matched = re.has_match(&self.buf.lines[idx - 1].text);
            if matched == want_match {
                self.buf.lines[idx - 1].marked = true;
                any_marked = true;
            }
        }
        if !any_marked {
            return Ok(());
        }

        let prev_undo = self.buf.undo.clone();
        self.buf.save_undo();
        let mut modified = false;
        let mut last_cmd: Option<Vec<u8>> = None;

        loop {
            let Some(pos) = self.buf.lines.iter().position(|l| l.marked) else {
                break;
            };
            self.buf.lines[pos].marked = false;
            self.buf.cur_line = pos + 1;
            let _ = self.print_lines(sys, pos + 1, pos + 1, b'p');
            let Some((cmd_line, _)) = read_stdin_line(sys).map_err(|_| &b"Input error"[..])? else {
                break;
            };
            if cmd_line.is_empty() {
                continue;
            }
            let effective = if cmd_line == b"&" {
                let Some(prev) = &last_cmd else {
                    self.report_error(sys, b"No previous command");
                    continue;
                };
                prev.clone()
            } else {
                last_cmd = Some(cmd_line.clone());
                cmd_line
            };
            let prev_dirty = self.buf.dirty;
            self.buf.dirty = DirtyState::Unchanged;
            match self.exec_cmd(sys, &effective, true, None) {
                Ok(()) => {
                    if self.buf.dirty == DirtyState::Changed {
                        modified = true;
                    } else {
                        self.buf.dirty = if modified { DirtyState::Changed } else { prev_dirty };
                    }
                    if self.quit {
                        return Ok(());
                    }
                }
                Err(msg) => {
                    self.buf.dirty = if modified { DirtyState::Changed } else { prev_dirty };
                    self.report_error(sys, msg);
                }
            }
        }

        if !modified {
            self.buf.undo = prev_undo;
        }
        Ok(())
    }
}

fn split_text_lines_preserving_empty(data: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            lines.push(data[start..i].to_vec());
            start = i + 1;
        }
    }
    lines.push(data[start..].to_vec());
    lines
}

pub fn run_ed(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut prompt: Option<Vec<u8>> = None;
    let mut silent = false;
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            operands.extend_from_slice(&args[idx + 1..]);
            break;
        }
        if arg == b"--help" {
            let _ = write_all_stdout(sys, ED_HELP);
            return 0;
        }
        if arg == b"--version" {
            let _ = write_all_stdout(sys, ED_VERSION);
            return 0;
        }
        if arg == b"--quiet" || arg == b"--silent" {
            silent = true;
            idx += 1;
            continue;
        }
        if let Some(p) = arg.strip_prefix(b"--prompt=") {
            prompt = Some(p.to_vec());
            idx += 1;
            continue;
        }
        if arg == b"--prompt" {
            idx += 1;
            if idx >= args.len() {
                let _ = sys.write_stderr(&format_error(program_name, None, b"option '--prompt' requires an argument"));
                return 1;
            }
            prompt = Some(args[idx].to_vec());
            idx += 1;
            continue;
        }
        if arg == b"-" {
            silent = true;
            idx += 1;
            continue;
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            if arg.starts_with(b"--") {
                let _ = sys.write_stderr(&format_error(program_name, None, b"unrecognized option"));
                return 1;
            }
            let mut k = 1usize;
            while k < arg.len() {
                match arg[k] {
                    b's' => {
                        silent = true;
                        k += 1;
                    }
                    b'p' => {
                        if k + 1 < arg.len() {
                            prompt = Some(arg[k + 1..].to_vec());
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let _ = sys.write_stderr(&format_error(program_name, None, b"option requires an argument -- 'p'"));
                                return 1;
                            }
                            prompt = Some(args[idx].to_vec());
                        }
                        break;
                    }
                    _ => {
                        let _ = sys.write_stderr(&format_error(program_name, None, b"invalid option"));
                        return 1;
                    }
                }
            }
            idx += 1;
            continue;
        }
        operands.push(arg);
        operands.extend_from_slice(&args[idx + 1..]);
        break;
    }

    if operands.len() > 1 {
        let _ = sys.write_stderr(&format_error(program_name, None, b"too many files"));
        return 1;
    }

    let mut st = EdState::new(prompt, silent);

    if let Some(&file) = operands.first() {
        if file.starts_with(b"!") {
            match st.load_source(sys, file, false) {
                Ok(n) => st.emit_count(sys, n),
                Err(msg) => {
                    let _ = sys.write_stderr(&format_error(program_name, None, msg));
                    return 1;
                }
            }
        } else {
            st.filename = Some(file.to_vec());
            match read_file_bytes(sys, file) {
                Ok(data) => {
                    let n = data.len();
                    st.buf.set_lines_from_bytes(&data);
                    st.emit_count(sys, n);
                }
                Err(e) if e == ENOENT_ERRNO => {
                    if !st.silent {
                        let mut msg = file.to_vec();
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        let _ = sys.write_stderr(&msg);
                    }
                }
                Err(e) => {
                    let mut msg = file.to_vec();
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    let _ = sys.write_stderr(&format_error(program_name, None, &msg));
                    return 1;
                }
            }
        }
    }

    loop {
        if st.prompt_on {
            let p = st.prompt.clone();
            let _ = write_all_stdout(sys, &p);
        }
        let line = match read_stdin_line(sys) {
            Ok(Some((l, _))) => l,
            Ok(None) => break,
            Err(_) => {
                st.fatal_err = true;
                break;
            }
        };
        match st.exec_cmd(sys, &line, false, None) {
            Ok(()) => {
                st.last_cmd_errored = false;
                if st.quit {
                    break;
                }
            }
            Err(msg) => {
                st.report_error(sys, msg);
            }
        }
    }

    if st.fatal_err || st.last_cmd_errored { 1 } else { 0 }
}

// ============================================================================
// POSIX.1-2024 `ex` and `vi` shared engine
// ============================================================================

#[derive(Clone)]
struct ExOptions {
    readonly: bool,
    number: bool,
    list: bool,
    ignorecase: bool,
    magic: bool,
    wrapscan: bool,
    autoindent: bool,
    autoprint: bool,
    autowrite: bool,
    prompt: bool,
    remap: bool,
    terse: bool,
    warn: bool,
    writeany: bool,
    tabstop: usize,
    shiftwidth: usize,
    window: usize,
    scroll: usize,
    shell: Vec<u8>,
    tags: Vec<u8>,
}

impl Default for ExOptions {
    fn default() -> Self {
        Self {
            readonly: false,
            number: false,
            list: false,
            ignorecase: false,
            magic: true,
            wrapscan: true,
            autoindent: false,
            autoprint: true,
            autowrite: false,
            prompt: true,
            remap: true,
            terse: false,
            warn: true,
            writeany: false,
            tabstop: 8,
            shiftwidth: 8,
            window: 24,
            scroll: 12,
            shell: b"/bin/sh".to_vec(),
            tags: b"tags".to_vec(),
        }
    }
}

struct ExViState {
    buf: EditorBuffer,
    current_file: Option<Vec<u8>>,
    alternate_file: Option<Vec<u8>>,
    arg_list: Vec<Vec<u8>>,
    arg_idx: usize,
    regs: Registers,
    opts: ExOptions,
    last_re: Option<CompiledRegex>,
    last_search_fwd: Option<bool>,
    prev_subst: Option<SavedSubst>,
    last_shell_cmd: Option<Vec<u8>>,
    maps_cmd: Vec<(Vec<u8>, Vec<u8>)>,
    maps_ins: Vec<(Vec<u8>, Vec<u8>)>,
    abbrevs: Vec<(Vec<u8>, Vec<u8>)>,
    silent: bool,
    visual_mode: bool,
    quit_requested: bool,
    switch_to_ex: bool,
    had_error: bool,
    last_quit_warned: bool,
    vi_last_find: Option<(u8, u8)>, // (cmd: f/F/t/T, char)
}

impl ExViState {
    fn new(silent: bool, visual_mode: bool, readonly: bool, window: Option<usize>, shell_env: Option<Vec<u8>>) -> Self {
        let mut opts = ExOptions::default();
        opts.readonly = readonly;
        if let Some(w) = window {
            opts.window = w.max(1);
            opts.scroll = (opts.window / 2).max(1);
        }
        if let Some(sh) = shell_env {
            if !sh.is_empty() {
                opts.shell = sh;
            }
        }
        Self {
            buf: EditorBuffer::default(),
            current_file: None,
            alternate_file: None,
            arg_list: Vec::new(),
            arg_idx: 0,
            regs: Registers::default(),
            opts,
            last_re: None,
            last_search_fwd: None,
            prev_subst: None,
            last_shell_cmd: None,
            maps_cmd: Vec::new(),
            maps_ins: Vec::new(),
            abbrevs: Vec::new(),
            silent,
            visual_mode,
            quit_requested: false,
            switch_to_ex: false,
            had_error: false,
            last_quit_warned: false,
            vi_last_find: None,
        }
    }

    fn emit_err(&mut self, sys: &mut dyn Sys, msg: &[u8]) {
        self.had_error = true;
        let mut out = msg.to_vec();
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        let _ = sys.write_stderr(&out);
    }

    fn set_current_file(&mut self, path: Vec<u8>) {
        if self.current_file.as_deref() != Some(path.as_slice()) {
            if let Some(prev) = self.current_file.take() {
                self.alternate_file = Some(prev);
            }
            self.current_file = Some(path);
        }
    }

    fn load_file(&mut self, sys: &mut dyn Sys, path: &[u8], report: bool) -> Result<(), &'static [u8]> {
        self.set_current_file(path.to_vec());
        match read_file_bytes(sys, path) {
            Ok(data) => {
                let bytes = data.len();
                self.buf.set_lines_from_bytes(&data);
                if self.buf.lines.is_empty() {
                    self.buf.cur_line = 0;
                } else if self.visual_mode {
                    self.buf.cur_line = 1;
                    self.buf.cur_col = first_non_blank_col(&self.buf.lines[0].text);
                } else {
                    self.buf.cur_line = self.buf.lines.len();
                    self.buf.cur_col = 0;
                }
                if !self.buf.lines.is_empty() {
                    self.buf.record_prev_context();
                }
                if report && !self.silent && !self.visual_mode {
                    let mut out = Vec::new();
                    out.push(b'"');
                    out.extend_from_slice(path);
                    out.extend_from_slice(b"\" ");
                    push_usize(&mut out, self.buf.lines.len());
                    out.extend_from_slice(b" lines, ");
                    push_usize(&mut out, bytes);
                    out.extend_from_slice(b" characters\n");
                    let _ = write_all_stdout(sys, &out);
                }
                Ok(())
            }
            Err(e) if e == ENOENT_ERRNO => {
                self.buf.set_lines_from_bytes(&[]);
                if report && !self.silent && !self.visual_mode {
                    let mut out = Vec::new();
                    out.push(b'"');
                    out.extend_from_slice(path);
                    out.extend_from_slice(b"\" [New File]\n");
                    let _ = write_all_stdout(sys, &out);
                }
                Ok(())
            }
            Err(_) => Err(b"Cannot open file"),
        }
    }

    fn resolve_range(&self, addrs: &[usize], def1: usize, def2: usize, allow_zero: bool) -> Result<(usize, usize), &'static [u8]> {
        let (a1, a2) = match addrs.len() {
            0 => (def1, def2),
            1 => (addrs[0], addrs[0]),
            _ => (addrs[addrs.len() - 2], addrs[addrs.len() - 1]),
        };
        if !allow_zero && (a1 == 0 || a2 == 0) {
            return Err(b"Invalid address");
        }
        if a1 > a2 || a2 > self.buf.lines.len() {
            return Err(b"Invalid address");
        }
        Ok((a1, a2))
    }

    fn resolve_single(&self, addrs: &[usize], def: usize, allow_zero: bool) -> Result<usize, &'static [u8]> {
        let a = if addrs.is_empty() { def } else { addrs[addrs.len() - 1] };
        if (!allow_zero && a == 0) || a > self.buf.lines.len() {
            return Err(b"Invalid address");
        }
        Ok(a)
    }

    fn print_ex_lines(&mut self, sys: &mut dyn Sys, a1: usize, a2: usize, num: bool, list: bool) -> Result<(), &'static [u8]> {
        if a1 == 0 || a2 == 0 || a1 > a2 || a2 > self.buf.lines.len() {
            return Err(b"Invalid address");
        }
        let use_num = num || self.opts.number;
        let use_list = list || self.opts.list;
        let mut out = Vec::new();
        for idx in a1..=a2 {
            let text = &self.buf.lines[idx - 1].text;
            if use_num {
                push_padded_number(&mut out, idx, 6);
                out.extend_from_slice(b"  ");
            }
            if use_list {
                format_list_line(&mut out, text);
            } else {
                out.extend_from_slice(text);
                out.push(b'\n');
            }
        }
        let _ = write_all_stdout(sys, &out);
        self.buf.cur_line = a2;
        Ok(())
    }

    fn exec_ex_script(&mut self, sys: &mut dyn Sys, script: &[u8]) -> Result<(), &'static [u8]> {
        for raw_line in split_text_lines(script) {
            self.exec_ex_line(sys, &raw_line)?;
            if self.quit_requested {
                break;
            }
        }
        Ok(())
    }

    fn exec_ex_line(&mut self, sys: &mut dyn Sys, line: &[u8]) -> Result<(), &'static [u8]> {
        let mut rest = line;
        loop {
            let p = skip_blanks(rest, 0);
            if p >= rest.len() {
                break;
            }
            let (cmd_slice, tail) = split_next_ex_command(&rest[p..]);
            self.exec_single_ex_cmd(sys, cmd_slice, tail)?;
            if self.quit_requested {
                break;
            }
            if let Some(after) = tail {
                if starts_input_text_cmd(cmd_slice) {
                    // Input text consumed by a/i/c until `.`
                    break;
                }
                rest = after;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn exec_single_ex_cmd(
        &mut self,
        sys: &mut dyn Sys,
        cmd_raw: &[u8],
        pipe_tail: Option<&[u8]>,
    ) -> Result<(), &'static [u8]> {
        let mut p = 0usize;
        while p < cmd_raw.len() && (cmd_raw[p] == b':' || is_blank(cmd_raw[p])) {
            p += 1;
        }
        if p >= cmd_raw.len() || cmd_raw[p] == b'"' {
            return Ok(());
        }

        let orig_cur = self.buf.cur_line;
        let parsed = parse_addresses(
            cmd_raw,
            p,
            &mut self.buf,
            &mut self.last_re,
            self.opts.ignorecase,
            self.opts.magic,
            self.opts.wrapscan,
            true,
        );
        let parsed = match parsed {
            Ok(v) => v,
            Err(e) => {
                self.buf.cur_line = orig_cur;
                return Err(e);
            }
        };

        let mut pos = parsed.next_pos;
        if pos >= cmd_raw.len() || cmd_raw[pos] == b'"' {
            if parsed.addrs.is_empty() {
                if self.buf.cur_line >= self.buf.lines.len() {
                    return Err(b"At end of file");
                }
                let next = self.buf.cur_line + 1;
                return self.print_ex_lines(sys, next, next, false, false);
            }
            let (a1, a2) = if parsed.saw_sep && parsed.addrs.len() >= 2 {
                self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?
            } else {
                let a = self.resolve_single(&parsed.addrs, self.buf.cur_line, false)?;
                if self.visual_mode {
                    self.buf.cur_line = a;
                    self.buf.cur_col = first_non_blank_col(&self.buf.lines[a - 1].text);
                    return Ok(());
                }
                (a, a)
            };
            return self.print_ex_lines(sys, a1, a2, false, false);
        }

        let (cmd_name, bang, next_pos) = parse_ex_cmd_name(cmd_raw, pos);
        pos = next_pos;

        match cmd_name {
            "append" => {
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, true)?;
                let text = read_ex_input_lines(sys, pipe_tail).map_err(|_| &b"Input error"[..])?;
                if !text.is_empty() {
                    self.buf.save_undo();
                    let last = self.buf.insert_lines_after(addr, text);
                    self.buf.cur_line = last;
                    self.buf.dirty = DirtyState::Changed;
                } else {
                    self.buf.cur_line = addr;
                }
            }
            "insert" => {
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, true)?;
                let insert_after = if addr == 0 { 0 } else { addr - 1 };
                let text = read_ex_input_lines(sys, pipe_tail).map_err(|_| &b"Input error"[..])?;
                if !text.is_empty() {
                    self.buf.save_undo();
                    let last = self.buf.insert_lines_after(insert_after, text);
                    self.buf.cur_line = last;
                    self.buf.dirty = DirtyState::Changed;
                } else {
                    self.buf.cur_line = addr;
                }
            }
            "change" => {
                let (mut a1, mut a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let rest = &cmd_raw[pos..];
                let rp = skip_blanks(rest, 0);
                if let Some((cnt, _)) = parse_decimal(rest, rp) {
                    if cnt > 0 {
                        a2 = (a2 + cnt - 1).min(self.buf.lines.len());
                    }
                }
                let text = read_ex_input_lines(sys, pipe_tail).map_err(|_| &b"Input error"[..])?;
                self.buf.save_undo();
                let removed: Vec<Vec<u8>> = self.buf.lines.drain((a1 - 1)..a2).map(|l| l.text).collect();
                self.regs.store(None, RegisterData { lines: removed, mode: RegMode::Line }, true);
                if text.is_empty() {
                    self.buf.cur_line = if self.buf.lines.is_empty() {
                        0
                    } else {
                        a1.min(self.buf.lines.len())
                    };
                } else {
                    let last = self.buf.insert_lines_after(a1 - 1, text);
                    self.buf.cur_line = last;
                }
                self.buf.dirty = DirtyState::Changed;
                a1 = self.buf.cur_line;
                let _ = a1;
            }
            "copy" | "t" => {
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let dp = parse_addresses(
                    cmd_raw,
                    pos,
                    &mut self.buf,
                    &mut self.last_re,
                    self.opts.ignorecase,
                    self.opts.magic,
                    self.opts.wrapscan,
                    true,
                )?;
                let dest = self.resolve_single(&dp.addrs, self.buf.cur_line, true)?;
                let flags = parse_ex_flags(&cmd_raw[dp.next_pos..]);
                self.buf.save_undo();
                let copied: Vec<Vec<u8>> = self.buf.lines[(a1 - 1)..a2].iter().map(|l| l.text.clone()).collect();
                let last = self.buf.insert_lines_after(dest, copied);
                self.buf.cur_line = last;
                self.buf.dirty = DirtyState::Changed;
                self.apply_ex_flags(sys, flags)?;
            }
            "move" => {
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let dp = parse_addresses(
                    cmd_raw,
                    pos,
                    &mut self.buf,
                    &mut self.last_re,
                    self.opts.ignorecase,
                    self.opts.magic,
                    self.opts.wrapscan,
                    true,
                )?;
                let dest = self.resolve_single(&dp.addrs, self.buf.cur_line, true)?;
                let flags = parse_ex_flags(&cmd_raw[dp.next_pos..]);
                if dest >= a1 && dest <= a2 {
                    return Err(b"Move into moved range");
                }
                self.buf.save_undo();
                let mut moved: Vec<BufLine> = self.buf.lines.drain((a1 - 1)..a2).collect();
                for l in &mut moved {
                    l.marked = false;
                }
                let count = moved.len();
                let insert_at = if dest > a2 { dest - count } else { dest };
                self.buf.lines.splice(insert_at..insert_at, moved);
                self.buf.cur_line = insert_at + count;
                self.buf.dirty = DirtyState::Changed;
                self.apply_ex_flags(sys, flags)?;
            }
            "delete" => {
                let (a1, mut a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let (reg, cnt, flags) = parse_reg_count_flags(&cmd_raw[pos..]);
                if let Some(c) = cnt {
                    if c > 0 {
                        a2 = (a2 + c - 1).min(self.buf.lines.len());
                    }
                }
                self.buf.save_undo();
                let removed: Vec<Vec<u8>> = self.buf.lines.drain((a1 - 1)..a2).map(|l| l.text).collect();
                self.regs.store(reg, RegisterData { lines: removed, mode: RegMode::Line }, true);
                self.buf.cur_line = if self.buf.lines.is_empty() {
                    0
                } else {
                    a1.min(self.buf.lines.len())
                };
                self.buf.dirty = DirtyState::Changed;
                self.apply_ex_flags(sys, flags)?;
            }
            "yank" => {
                let (a1, mut a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let (reg, cnt, _) = parse_reg_count_flags(&cmd_raw[pos..]);
                if let Some(c) = cnt {
                    if c > 0 {
                        a2 = (a2 + c - 1).min(self.buf.lines.len());
                    }
                }
                let yanked: Vec<Vec<u8>> = self.buf.lines[(a1 - 1)..a2].iter().map(|l| l.text.clone()).collect();
                self.regs.store(reg, RegisterData { lines: yanked, mode: RegMode::Line }, false);
            }
            "put" => {
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, true)?;
                let (reg, _, _) = parse_reg_count_flags(&cmd_raw[pos..]);
                let data = self.regs.get(reg).cloned().ok_or(b"Nothing in register" as &[u8])?;
                if !data.lines.is_empty() {
                    self.buf.save_undo();
                    let last = self.buf.insert_lines_after(addr, data.lines);
                    self.buf.cur_line = last;
                    self.buf.dirty = DirtyState::Changed;
                }
            }
            "edit" | "ex" => {
                if !bang && self.buf.dirty == DirtyState::Changed {
                    return Err(b"No write since last change");
                }
                let (plus_cmd, file_opt) = parse_plus_and_file(&cmd_raw[pos..]);
                let target = if let Some(f) = file_opt {
                    expand_filename_arg(f, self.current_file.as_deref(), self.alternate_file.as_deref(), true)?
                } else {
                    self.current_file.clone().ok_or(b"No current filename" as &[u8])?
                };
                self.load_file(sys, &target, true)?;
                if let Some(pc) = plus_cmd {
                    self.exec_ex_line(sys, &pc)?;
                }
            }
            "file" => {
                let rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                if !rest.is_empty() {
                    let path = expand_filename_arg(rest, self.current_file.as_deref(), self.alternate_file.as_deref(), true)?;
                    self.set_current_file(path);
                }
                let mut out = Vec::new();
                if let Some(f) = &self.current_file {
                    out.push(b'"');
                    out.extend_from_slice(f);
                    out.push(b'"');
                } else {
                    out.extend_from_slice(b"No file");
                }
                if self.buf.dirty != DirtyState::Unchanged {
                    out.extend_from_slice(b" [Modified]");
                }
                if self.opts.readonly {
                    out.extend_from_slice(b" [Readonly]");
                }
                if self.buf.lines.is_empty() {
                    out.extend_from_slice(b" --No lines in buffer--");
                } else {
                    out.extend_from_slice(b" line ");
                    push_usize(&mut out, self.buf.cur_line);
                    out.extend_from_slice(b" of ");
                    push_usize(&mut out, self.buf.lines.len());
                    out.extend_from_slice(b" --");
                    let pct = (self.buf.cur_line * 100) / self.buf.lines.len().max(1);
                    push_usize(&mut out, pct);
                    out.extend_from_slice(b"%--");
                }
                out.push(b'\n');
                let _ = write_all_stdout(sys, &out);
            }
            "args" => {
                let mut out = Vec::new();
                for (i, a) in self.arg_list.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    if i == self.arg_idx {
                        out.push(b'[');
                        out.extend_from_slice(a);
                        out.push(b']');
                    } else {
                        out.extend_from_slice(a);
                    }
                }
                out.push(b'\n');
                let _ = write_all_stdout(sys, &out);
            }
            "next" => {
                if !bang && self.buf.dirty == DirtyState::Changed {
                    if self.opts.autowrite && self.current_file.is_some() {
                        let f = self.current_file.clone().unwrap();
                        let data = self.buf.serialize_range(1, self.buf.lines.len());
                        write_file_bytes(sys, &f, &data, false).map_err(|_| &b"Write failed"[..])?;
                        self.buf.dirty = DirtyState::Unchanged;
                    } else {
                        return Err(b"No write since last change");
                    }
                }
                let (plus_cmd, rest) = parse_plus_and_file(&cmd_raw[pos..]);
                if let Some(files_raw) = rest {
                    let mut new_args = Vec::new();
                    for tok in split_shell_words(files_raw) {
                        new_args.push(tok);
                    }
                    if !new_args.is_empty() {
                        self.arg_list = new_args;
                        self.arg_idx = 0;
                    }
                } else if self.arg_idx + 1 < self.arg_list.len() {
                    self.arg_idx += 1;
                } else {
                    return Err(b"No more files to edit");
                }
                let target = self.arg_list[self.arg_idx].clone();
                self.load_file(sys, &target, true)?;
                if let Some(pc) = plus_cmd {
                    self.exec_ex_line(sys, &pc)?;
                }
            }
            "rewind" => {
                if !bang && self.buf.dirty == DirtyState::Changed {
                    if self.opts.autowrite && self.current_file.is_some() {
                        let f = self.current_file.clone().unwrap();
                        let data = self.buf.serialize_range(1, self.buf.lines.len());
                        write_file_bytes(sys, &f, &data, false).map_err(|_| &b"Write failed"[..])?;
                        self.buf.dirty = DirtyState::Unchanged;
                    } else {
                        return Err(b"No write since last change");
                    }
                }
                if self.arg_list.is_empty() {
                    return Err(b"No files in argument list");
                }
                self.arg_idx = 0;
                let target = self.arg_list[0].clone();
                self.load_file(sys, &target, true)?;
            }
            "global" | "vglobal" => {
                let want_match = if cmd_name == "global" { !bang } else { bang };
                let (a1, a2) = self.resolve_range(
                    &parsed.addrs,
                    if self.buf.lines.is_empty() { 0 } else { 1 },
                    self.buf.lines.len(),
                    false,
                )?;
                let p = skip_blanks(cmd_raw, pos);
                if p >= cmd_raw.len() || cmd_raw[p].is_ascii_alphanumeric() || cmd_raw[p] == b'\\' {
                    return Err(b"Invalid pattern delimiter");
                }
                let delim = cmd_raw[p];
                let (raw_re, after_re, closed) = parse_delimited_re(cmd_raw, p + 1, delim);
                let prev_repl = self.prev_subst.as_ref().map(|ps| ps.repl.as_slice());
                let re = compile_editor_re(
                    &raw_re,
                    &mut self.last_re,
                    self.opts.ignorecase,
                    self.opts.magic,
                    true,
                    prev_repl,
                )?;
                if self.last_search_fwd.is_none() {
                    self.last_search_fwd = Some(true);
                }
                let sub_cmds = if !closed || skip_blanks(cmd_raw, after_re) >= cmd_raw.len() {
                    b"print".to_vec()
                } else {
                    cmd_raw[after_re..].to_vec()
                };
                for bl in &mut self.buf.lines {
                    bl.marked = false;
                }
                let mut any = false;
                for idx in a1..=a2 {
                    if re.has_match(&self.buf.lines[idx - 1].text) == want_match {
                        self.buf.lines[idx - 1].marked = true;
                        any = true;
                    }
                }
                if !any {
                    return Ok(());
                }
                let prev_undo = self.buf.undo.clone();
                self.buf.save_undo();
                let mut modified = false;
                loop {
                    let Some(mpos) = self.buf.lines.iter().position(|l| l.marked) else {
                        break;
                    };
                    self.buf.lines[mpos].marked = false;
                    self.buf.cur_line = mpos + 1;
                    let prev_dirty = self.buf.dirty;
                    self.buf.dirty = DirtyState::Unchanged;
                    self.exec_ex_line(sys, &sub_cmds)?;
                    if self.buf.dirty == DirtyState::Changed {
                        modified = true;
                    } else {
                        self.buf.dirty = if modified { DirtyState::Changed } else { prev_dirty };
                    }
                    if self.quit_requested {
                        break;
                    }
                }
                if !modified {
                    self.buf.undo = prev_undo;
                }
            }
            "join" => {
                let def2 = if self.buf.cur_line < self.buf.lines.len() {
                    self.buf.cur_line + 1
                } else {
                    self.buf.cur_line
                };
                let (a1, mut a2) = if parsed.addrs.len() <= 1 {
                    let a = self.resolve_single(&parsed.addrs, self.buf.cur_line, false)?;
                    (a, (a + 1).min(self.buf.lines.len()))
                } else {
                    self.resolve_range(&parsed.addrs, self.buf.cur_line, def2, false)?
                };
                let (_, cnt, flags) = parse_reg_count_flags(&cmd_raw[pos..]);
                if let Some(c) = cnt {
                    if parsed.addrs.len() <= 1 {
                        a2 = (a1 + c).min(self.buf.lines.len());
                    } else if c > 0 {
                        a2 = (a2 + c - 1).min(self.buf.lines.len());
                    }
                }
                if a1 < a2 {
                    self.buf.save_undo();
                    let mut joined = self.buf.lines[a1 - 1].text.clone();
                    for idx in (a1 + 1)..=a2 {
                        let next_text = &self.buf.lines[idx - 1].text;
                        if bang {
                            joined.extend_from_slice(next_text);
                        } else {
                            let trimmed_start = skip_blanks(next_text, 0);
                            if !joined.is_empty() && !is_blank(*joined.last().unwrap()) && trimmed_start < next_text.len() {
                                joined.push(b' ');
                            }
                            joined.extend_from_slice(&next_text[trimmed_start..]);
                        }
                    }
                    let nl = self.buf.new_line(joined);
                    self.buf.lines.splice((a1 - 1)..a2, [nl]);
                    self.buf.cur_line = a1;
                    self.buf.dirty = DirtyState::Changed;
                }
                self.apply_ex_flags(sys, flags)?;
            }
            "list" | "number" | "print" | "#" => {
                let (a1, mut a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let (_, cnt, flags) = parse_reg_count_flags(&cmd_raw[pos..]);
                if let Some(c) = cnt {
                    if c > 0 {
                        a2 = (a2 + c - 1).min(self.buf.lines.len());
                    }
                }
                let is_num = cmd_name == "number" || cmd_name == "#" || flags.number;
                let is_list = cmd_name == "list" || flags.list;
                self.print_ex_lines(sys, a1, a2, is_num, is_list)?;
            }
            "mark" | "k" => {
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, false)?;
                let p = skip_blanks(cmd_raw, pos);
                if p >= cmd_raw.len() {
                    return Err(b"Invalid mark");
                }
                self.buf.set_mark(cmd_raw[p], addr, 0)?;
            }
            "map" => {
                let rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                let table = if bang { &mut self.maps_ins } else { &mut self.maps_cmd };
                if rest.is_empty() {
                    let mut out = Vec::new();
                    for (lhs, rhs) in table.iter() {
                        out.extend_from_slice(lhs);
                        out.push(b'\t');
                        out.extend_from_slice(rhs);
                        out.push(b'\n');
                    }
                    let _ = write_all_stdout(sys, &out);
                } else if let Some((lhs, rhs)) = split_map_pair(rest) {
                    if let Some(entry) = table.iter_mut().find(|(l, _)| l.as_slice() == lhs.as_slice()) {
                        entry.1 = rhs;
                    } else {
                        table.push((lhs, rhs));
                    }
                } else {
                    return Err(b"Missing rhs in map");
                }
            }
            "unmap" => {
                let rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                let table = if bang { &mut self.maps_ins } else { &mut self.maps_cmd };
                let Some(idx) = table.iter().position(|(l, _)| l.as_slice() == rest) else {
                    return Err(b"No such mapping");
                };
                table.remove(idx);
            }
            "abbreviate" => {
                let rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                if rest.is_empty() {
                    let mut out = Vec::new();
                    for (lhs, rhs) in &self.abbrevs {
                        out.extend_from_slice(lhs);
                        out.push(b'\t');
                        out.extend_from_slice(rhs);
                        out.push(b'\n');
                    }
                    let _ = write_all_stdout(sys, &out);
                } else if let Some((lhs, rhs)) = split_map_pair(rest) {
                    if let Some(entry) = self.abbrevs.iter_mut().find(|(l, _)| l.as_slice() == lhs.as_slice()) {
                        entry.1 = rhs;
                    } else {
                        self.abbrevs.push((lhs, rhs));
                    }
                }
            }
            "unabbreviate" => {
                let rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                let Some(idx) = self.abbrevs.iter().position(|(l, _)| l.as_slice() == rest) else {
                    return Err(b"No such abbreviation");
                };
                self.abbrevs.remove(idx);
            }
            "quit" => {
                if !bang && self.buf.dirty == DirtyState::Changed {
                    return Err(b"No write since last change");
                }
                if !bang && self.arg_idx + 1 < self.arg_list.len() && !self.last_quit_warned {
                    self.last_quit_warned = true;
                    return Err(b"More files to edit");
                }
                self.quit_requested = true;
            }
            "read" => {
                let addr = self.resolve_single(&parsed.addrs, self.buf.cur_line, true)?;
                let p = skip_blanks(cmd_raw, pos);
                let rest = trim_trailing_blanks(&cmd_raw[p..]);
                let is_bang_cmd = bang || rest.starts_with(b"!");
                let data = if is_bang_cmd {
                    let raw_c = rest.strip_prefix(b"!").unwrap_or(rest);
                    let (expanded, _) = expand_bang_cmd(
                        raw_c,
                        self.current_file.as_deref(),
                        self.alternate_file.as_deref(),
                        self.last_shell_cmd.as_deref(),
                        true,
                    )?;
                    self.last_shell_cmd = Some(expanded.clone());
                    let (_, mut stdout, stderr) = run_shell_cmd(sys, &self.opts.shell, &expanded, None)
                        .map_err(|_| &b"Cannot execute shell command"[..])?;
                    stdout.extend_from_slice(&stderr);
                    stdout
                } else {
                    let path = if rest.is_empty() {
                        self.current_file.clone().ok_or(b"No current filename" as &[u8])?
                    } else {
                        let exp = expand_filename_arg(rest, self.current_file.as_deref(), self.alternate_file.as_deref(), true)?;
                        if self.current_file.is_none() {
                            self.current_file = Some(exp.clone());
                        } else if self.current_file.as_deref() != Some(exp.as_slice()) {
                            self.alternate_file = Some(exp.clone());
                        }
                        exp
                    };
                    read_file_bytes(sys, &path).map_err(|_| &b"Cannot open input file"[..])?
                };
                let bytes = data.len();
                let new_lines = split_text_lines(&data);
                let nlines = new_lines.len();
                if !new_lines.is_empty() {
                    self.buf.save_undo();
                    let last = self.buf.insert_lines_after(addr, new_lines);
                    self.buf.cur_line = last;
                    self.buf.dirty = DirtyState::Changed;
                }
                if !self.silent && !self.visual_mode {
                    let mut out = Vec::new();
                    push_usize(&mut out, nlines);
                    out.extend_from_slice(b" lines, ");
                    push_usize(&mut out, bytes);
                    out.extend_from_slice(b" characters\n");
                    let _ = write_all_stdout(sys, &out);
                }
            }
            "set" => {
                let rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                self.exec_set(sys, rest)?;
            }
            "shell" => {
                let (_, stdout, stderr) = run_shell_cmd(sys, &self.opts.shell, b"", None)
                    .map_err(|_| &b"Cannot invoke shell"[..])?;
                if !stdout.is_empty() {
                    let _ = write_all_stdout(sys, &stdout);
                }
                if !stderr.is_empty() {
                    let _ = sys.write_stderr(&stderr);
                }
            }
            "source" => {
                let rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                if rest.is_empty() {
                    return Err(b"Missing filename");
                }
                let path = expand_filename_arg(rest, self.current_file.as_deref(), self.alternate_file.as_deref(), true)?;
                let data = read_file_bytes(sys, &path).map_err(|_| &b"Cannot open file"[..])?;
                self.exec_ex_script(sys, &data)?;
            }
            "substitute" | "&" | "~" => {
                let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                self.exec_ex_subst(sys, a1, a2, cmd_name, &cmd_raw[pos..])?;
            }
            "tag" => {
                if !bang && self.buf.dirty == DirtyState::Changed {
                    return Err(b"No write since last change");
                }
                let tagname = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                if tagname.is_empty() {
                    return Err(b"Missing tag name");
                }
                self.exec_tag(sys, tagname)?;
            }
            "undo" => {
                self.buf.restore_undo()?;
            }
            "version" => {
                let _ = write_all_stdout(sys, EX_VERSION);
            }
            "visual" => {
                if !parsed.addrs.is_empty() {
                    let a = self.resolve_single(&parsed.addrs, self.buf.cur_line, true)?;
                    if a >= 1 {
                        self.buf.cur_line = a;
                    }
                }
                self.visual_mode = true;
                self.switch_to_ex = false;
            }
            "write" | "wq" | "xit" => {
                let is_wq = cmd_name == "wq";
                let is_xit = cmd_name == "xit";
                if is_xit && self.buf.dirty != DirtyState::Changed {
                    if !bang && self.arg_idx + 1 < self.arg_list.len() && !self.last_quit_warned {
                        self.last_quit_warned = true;
                        return Err(b"More files to edit");
                    }
                    self.quit_requested = true;
                    return Ok(());
                }
                let (a1, a2) = if self.buf.lines.is_empty() {
                    (0, 0)
                } else {
                    self.resolve_range(&parsed.addrs, 1, self.buf.lines.len(), false)?
                };
                let mut rest = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                let mut append = false;
                if let Some(after_app) = rest.strip_prefix(b">>") {
                    append = true;
                    rest = trim_trailing_blanks(&after_app[skip_blanks(after_app, 0)..]);
                }
                let payload = self.buf.serialize_range(a1, a2);
                if rest.starts_with(b"!") {
                    let cmd_s = &rest[1..];
                    let (expanded, _) = expand_bang_cmd(
                        cmd_s,
                        self.current_file.as_deref(),
                        self.alternate_file.as_deref(),
                        self.last_shell_cmd.as_deref(),
                        true,
                    )?;
                    self.last_shell_cmd = Some(expanded.clone());
                    let (_, stdout, stderr) = run_shell_cmd(sys, &self.opts.shell, &expanded, Some(&payload))
                        .map_err(|_| &b"Cannot execute shell command"[..])?;
                    if !stdout.is_empty() {
                        let _ = write_all_stdout(sys, &stdout);
                    }
                    if !stderr.is_empty() {
                        let _ = sys.write_stderr(&stderr);
                    }
                } else {
                    if self.opts.readonly && !bang {
                        return Err(b"File is read only");
                    }
                    let path = if rest.is_empty() {
                        self.current_file.clone().ok_or(b"No current filename" as &[u8])?
                    } else {
                        let exp = expand_filename_arg(rest, self.current_file.as_deref(), self.alternate_file.as_deref(), true)?;
                        if self.current_file.is_none() {
                            self.current_file = Some(exp.clone());
                        } else if self.current_file.as_deref() != Some(exp.as_slice()) {
                            self.alternate_file = Some(exp.clone());
                        }
                        exp
                    };
                    write_file_bytes(sys, &path, &payload, append)
                        .map_err(|_| &b"Write failed"[..])?;
                    if (a1 <= 1 && a2 == self.buf.lines.len()) || self.buf.lines.is_empty() {
                        self.buf.dirty = DirtyState::Unchanged;
                    }
                    if !self.silent && !self.visual_mode {
                        let line_cnt = if self.buf.lines.is_empty() || a1 == 0 { 0 } else { a2 - a1 + 1 };
                        let mut out = Vec::new();
                        out.push(b'"');
                        out.extend_from_slice(&path);
                        out.extend_from_slice(b"\" ");
                        push_usize(&mut out, line_cnt);
                        out.extend_from_slice(b" lines, ");
                        push_usize(&mut out, payload.len());
                        out.extend_from_slice(b" characters\n");
                        let _ = write_all_stdout(sys, &out);
                    }
                }
                if is_wq || is_xit {
                    if !bang && self.arg_idx + 1 < self.arg_list.len() && !self.last_quit_warned {
                        self.last_quit_warned = true;
                        return Err(b"More files to edit");
                    }
                    self.quit_requested = true;
                }
            }
            ">" | "<" => {
                let shift_right = cmd_name == ">";
                let mut arrows = 1usize;
                while pos < cmd_raw.len() && cmd_raw[pos] == cmd_name.as_bytes()[0] {
                    arrows += 1;
                    pos += 1;
                }
                let (a1, mut a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                let (_, cnt, flags) = parse_reg_count_flags(&cmd_raw[pos..]);
                if let Some(c) = cnt {
                    if c > 0 {
                        a2 = (a2 + c - 1).min(self.buf.lines.len());
                    }
                }
                self.buf.save_undo();
                let amount = arrows * self.opts.shiftwidth;
                let yanked: Vec<Vec<u8>> = self.buf.lines[(a1 - 1)..a2].iter().map(|l| l.text.clone()).collect();
                self.regs.store(None, RegisterData { lines: yanked, mode: RegMode::Line }, false);
                for idx in a1..=a2 {
                    shift_line(&mut self.buf.lines[idx - 1].text, amount, shift_right, self.opts.tabstop);
                }
                self.buf.cur_line = a2;
                self.buf.dirty = DirtyState::Changed;
                self.apply_ex_flags(sys, flags)?;
            }
            "=" => {
                let addr = self.resolve_single(&parsed.addrs, self.buf.lines.len(), true)?;
                let mut out = Vec::new();
                push_usize(&mut out, addr);
                out.push(b'\n');
                let _ = write_all_stdout(sys, &out);
            }
            "!" => {
                let (expanded, changed) = expand_bang_cmd(
                    &cmd_raw[pos..],
                    self.current_file.as_deref(),
                    self.alternate_file.as_deref(),
                    self.last_shell_cmd.as_deref(),
                    true,
                )?;
                self.last_shell_cmd = Some(expanded.clone());
                if parsed.addrs.is_empty() {
                    if changed && !self.silent {
                        let mut msg = b"!".to_vec();
                        msg.extend_from_slice(&expanded);
                        msg.push(b'\n');
                        let _ = write_all_stdout(sys, &msg);
                    }
                    let (_, stdout, stderr) = run_shell_cmd(sys, &self.opts.shell, &expanded, None)
                        .map_err(|_| &b"Cannot execute shell command"[..])?;
                    if !stdout.is_empty() {
                        let _ = write_all_stdout(sys, &stdout);
                    }
                    if !stderr.is_empty() {
                        let _ = sys.write_stderr(&stderr);
                    }
                    if !self.silent && !self.visual_mode {
                        let _ = write_all_stdout(sys, b"!\n");
                    }
                } else {
                    let (a1, a2) = self.resolve_range(&parsed.addrs, self.buf.cur_line, self.buf.cur_line, false)?;
                    let input = self.buf.serialize_range(a1, a2);
                    let (_, mut stdout, stderr) = run_shell_cmd(sys, &self.opts.shell, &expanded, Some(&input))
                        .map_err(|_| &b"Cannot execute shell command"[..])?;
                    stdout.extend_from_slice(&stderr);
                    let new_lines = split_text_lines(&stdout);
                    self.buf.save_undo();
                    let removed: Vec<Vec<u8>> = self.buf.lines.drain((a1 - 1)..a2).map(|l| l.text).collect();
                    self.regs.store(None, RegisterData { lines: removed, mode: RegMode::Line }, true);
                    let last = self.buf.insert_lines_after(a1 - 1, new_lines);
                    self.buf.cur_line = if self.buf.lines.is_empty() {
                        0
                    } else if last > 0 {
                        last
                    } else {
                        a1.min(self.buf.lines.len())
                    };
                    self.buf.dirty = DirtyState::Changed;
                }
            }
            "preserve" | "recover" | "suspend" | "stop" | "cd" | "chdir" | "z" => {
                if cmd_name == "cd" || cmd_name == "chdir" {
                    let dir = trim_trailing_blanks(&cmd_raw[skip_blanks(cmd_raw, pos)..]);
                    if !dir.is_empty() {
                        sys.chdir(dir).map_err(|_| &b"Cannot change directory"[..])?;
                    }
                } else if cmd_name == "z" {
                    let addr = self.resolve_single(&parsed.addrs, (self.buf.cur_line + 1).min(self.buf.lines.len()), false)?;
                    let end = (addr + self.opts.window - 1).min(self.buf.lines.len());
                    self.print_ex_lines(sys, addr, end, false, false)?;
                }
            }
            _ => return Err(b"Not an editor command"),
        }
        Ok(())
    }

    fn apply_ex_flags(&mut self, sys: &mut dyn Sys, flags: ExFlags) -> Result<(), &'static [u8]> {
        if (flags.print || flags.list || flags.number) && self.buf.cur_line >= 1 {
            let cl = self.buf.cur_line;
            self.print_ex_lines(sys, cl, cl, flags.number, flags.list)?;
        }
        Ok(())
    }

    fn exec_ex_subst(
        &mut self,
        sys: &mut dyn Sys,
        a1: usize,
        mut a2: usize,
        cmd_name: &str,
        rest: &[u8],
    ) -> Result<(), &'static [u8]> {
        let mut p = skip_blanks(rest, 0);
        let use_prev = cmd_name == "&"
            || cmd_name == "~"
            || p >= rest.len()
            || rest[p].is_ascii_alphanumeric();

        let (re, repl, global, count_opt, flags, magic) = if use_prev {
            let prev = self.prev_subst.clone().ok_or(b"No previous substitution" as &[u8])?;
            let re = if cmd_name == "~" {
                self.last_re.clone().ok_or(b"No previous pattern" as &[u8])?
            } else {
                prev.re.clone()
            };
            let mut global = prev.global;
            let mut cnt = None;
            let mut flags = ExFlags::default();
            while p < rest.len() {
                if is_blank(rest[p]) {
                    p += 1;
                    continue;
                }
                match rest[p] {
                    b'g' => {
                        global = !global;
                        p += 1;
                    }
                    b'p' => {
                        flags.print = true;
                        p += 1;
                    }
                    b'l' => {
                        flags.list = true;
                        p += 1;
                    }
                    b'#' | b'n' => {
                        flags.number = true;
                        p += 1;
                    }
                    b'c' => {
                        p += 1;
                    }
                    b'0'..=b'9' => {
                        let (n, np) = parse_decimal(rest, p).unwrap();
                        cnt = Some(n);
                        p = np;
                    }
                    _ => return Err(b"Invalid substitute flag"),
                }
            }
            (re, prev.repl, global, cnt, flags, prev.magic)
        } else {
            let delim = rest[p];
            if delim == b'\\' || delim == b'"' {
                return Err(b"Invalid pattern delimiter");
            }
            let (raw_re, after_re, re_closed) = parse_delimited_re(rest, p + 1, delim);
            if !re_closed {
                return Err(b"Unmatched delimiter");
            }
            let (raw_repl, after_repl, _repl_closed) = parse_subst_repl(rest, after_re, delim);
            let prev_repl = self.prev_subst.as_ref().map(|ps| ps.repl.clone());
            let re = compile_editor_re(
                &raw_re,
                &mut self.last_re,
                self.opts.ignorecase,
                self.opts.magic,
                true,
                prev_repl.as_deref(),
            )?;
            let repl = if raw_repl == b"%" {
                prev_repl.ok_or(b"No previous substitute" as &[u8])?
            } else {
                expand_ex_tilde_repl(&raw_repl, prev_repl.as_deref(), self.opts.magic)?
            };
            let mut global = false;
            let mut cnt = None;
            let mut flags = ExFlags::default();
            let mut fp = after_repl;
            while fp < rest.len() {
                if is_blank(rest[fp]) {
                    fp += 1;
                    continue;
                }
                match rest[fp] {
                    b'g' => {
                        global = true;
                        fp += 1;
                    }
                    b'p' => {
                        flags.print = true;
                        fp += 1;
                    }
                    b'l' => {
                        flags.list = true;
                        fp += 1;
                    }
                    b'#' | b'n' => {
                        flags.number = true;
                        fp += 1;
                    }
                    b'c' => {
                        fp += 1;
                    }
                    b'0'..=b'9' => {
                        let (n, np) = parse_decimal(rest, fp).unwrap();
                        cnt = Some(n);
                        fp = np;
                    }
                    _ => return Err(b"Invalid substitute flag"),
                }
            }
            self.prev_subst = Some(SavedSubst {
                re: re.clone(),
                repl: repl.clone(),
                global,
                nth: None,
                magic: self.opts.magic,
            });
            (re, repl, global, cnt, flags, self.opts.magic)
        };

        if let Some(c) = count_opt {
            if c > 0 {
                a2 = (a2 + c - 1).min(self.buf.lines.len());
            }
        }
        if self.last_search_fwd.is_none() {
            self.last_search_fwd = Some(true);
        }

        let tmpl = SubstTemplate {
            raw_repl: repl.clone(),
            is_ex_mode: true,
            magic,
        };

        let undo_backup = self.buf.undo.clone();
        self.buf.save_undo();
        let mut new_lines = Vec::with_capacity(self.buf.lines.len());
        let mut changed = false;
        let mut last_changed_line = 0usize;

        for (idx0, bl) in self.buf.lines.iter().enumerate() {
            let ln = idx0 + 1;
            if ln >= a1 && ln <= a2 {
                if let Some(replaced) = apply_subst_to_line(&bl.text, &re, &repl, global, None, &tmpl) {
                    changed = true;
                    let parts = split_text_lines_preserving_empty(&replaced);
                    for (pi, part) in parts.into_iter().enumerate() {
                        let id = if pi == 0 {
                            bl.id
                        } else {
                            let nid = self.buf.next_id;
                            self.buf.next_id += 1;
                            nid
                        };
                        new_lines.push(BufLine {
                            id,
                            text: part,
                            marked: false,
                        });
                        last_changed_line = new_lines.len();
                    }
                    continue;
                }
            }
            new_lines.push(bl.clone());
        }

        if !changed {
            self.buf.undo = undo_backup;
            return Err(b"Substitute pattern match failed");
        }

        self.buf.lines = new_lines;
        self.buf.cur_line = last_changed_line;
        self.buf.dirty = DirtyState::Changed;
        self.apply_ex_flags(sys, flags)?;
        Ok(())
    }

    fn exec_set(&mut self, sys: &mut dyn Sys, rest: &[u8]) -> Result<(), &'static [u8]> {
        if rest.is_empty() {
            return Ok(());
        }
        if rest == b"all" {
            return Ok(());
        }
        for tok in split_shell_words(rest) {
            if tok.ends_with(b"?") {
                let name = &tok[..tok.len() - 1];
                let mut out = name.to_vec();
                match name {
                    b"readonly" | b"ro" => {
                        if !self.opts.readonly {
                            out = [b"no", name].concat();
                        }
                    }
                    b"number" | b"nu" => {
                        if !self.opts.number {
                            out = [b"no", name].concat();
                        }
                    }
                    b"ignorecase" | b"ic" => {
                        if !self.opts.ignorecase {
                            out = [b"no", name].concat();
                        }
                    }
                    b"magic" => {
                        if !self.opts.magic {
                            out = b"nomagic".to_vec();
                        }
                    }
                    b"wrapscan" | b"ws" => {
                        if !self.opts.wrapscan {
                            out = b"nowrapscan".to_vec();
                        }
                    }
                    b"tabstop" | b"ts" => {
                        out.push(b'=');
                        push_usize(&mut out, self.opts.tabstop);
                    }
                    b"shiftwidth" | b"sw" => {
                        out.push(b'=');
                        push_usize(&mut out, self.opts.shiftwidth);
                    }
                    b"window" | b"wi" => {
                        out.push(b'=');
                        push_usize(&mut out, self.opts.window);
                    }
                    _ => {}
                }
                out.push(b'\n');
                let _ = write_all_stdout(sys, &out);
                continue;
            }
            if let Some(eq_pos) = tok.iter().position(|&b| b == b'=') {
                let name = &tok[..eq_pos];
                let val = &tok[eq_pos + 1..];
                match name {
                    b"tabstop" | b"ts" => {
                        if let Some((n, np)) = parse_decimal(val, 0) {
                            if np == val.len() && n > 0 {
                                self.opts.tabstop = n;
                            }
                        }
                    }
                    b"shiftwidth" | b"sw" => {
                        if let Some((n, np)) = parse_decimal(val, 0) {
                            if np == val.len() && n > 0 {
                                self.opts.shiftwidth = n;
                            }
                        }
                    }
                    b"window" | b"wi" => {
                        if let Some((n, np)) = parse_decimal(val, 0) {
                            if np == val.len() && n > 0 {
                                self.opts.window = n;
                            }
                        }
                    }
                    b"scroll" | b"scr" => {
                        if let Some((n, np)) = parse_decimal(val, 0) {
                            if np == val.len() && n > 0 {
                                self.opts.scroll = n;
                            }
                        }
                    }
                    b"shell" | b"sh" => {
                        self.opts.shell = val.to_vec();
                    }
                    b"tags" => {
                        self.opts.tags = val.to_vec();
                    }
                    _ => return Err(b"Unknown option"),
                }
                continue;
            }
            let (neg, name) = if let Some(s) = tok.strip_prefix(b"no") {
                (true, s)
            } else {
                (false, tok.as_slice())
            };
            let v = !neg;
            match name {
                b"readonly" | b"ro" => self.opts.readonly = v,
                b"number" | b"nu" => self.opts.number = v,
                b"list" => self.opts.list = v,
                b"ignorecase" | b"ic" => self.opts.ignorecase = v,
                b"magic" => self.opts.magic = v,
                b"wrapscan" | b"ws" => self.opts.wrapscan = v,
                b"autoindent" | b"ai" => self.opts.autoindent = v,
                b"autoprint" | b"ap" => self.opts.autoprint = v,
                b"autowrite" | b"aw" => self.opts.autowrite = v,
                b"prompt" => self.opts.prompt = v,
                b"remap" => self.opts.remap = v,
                b"terse" => self.opts.terse = v,
                b"warn" => self.opts.warn = v,
                b"writeany" | b"wa" => self.opts.writeany = v,
                _ => return Err(b"Unknown option"),
            }
        }
        Ok(())
    }

    fn exec_tag(&mut self, sys: &mut dyn Sys, tagname: &[u8]) -> Result<(), &'static [u8]> {
        for tf in split_shell_words(&self.opts.tags) {
            let Ok(data) = read_file_bytes(sys, &tf) else {
                continue;
            };
            for line in split_text_lines(&data) {
                if line.starts_with(b"!") {
                    continue;
                }
                let mut parts = line.splitn(3, |&b| b == b'\t');
                let Some(tname) = parts.next() else { continue; };
                let Some(tfile) = parts.next() else { continue; };
                let Some(taddr) = parts.next() else { continue; };
                if tname == tagname {
                    if self.current_file.as_deref() != Some(tfile) {
                        self.load_file(sys, tfile, true)?;
                    }
                    let trimmed = taddr.split(|&b| b == b';').next().unwrap_or(taddr);
                    if let Some((n, _)) = parse_decimal(trimmed, 0) {
                        if n >= 1 && n <= self.buf.lines.len() {
                            self.buf.cur_line = n;
                            self.buf.cur_col = 0;
                            return Ok(());
                        }
                    } else if trimmed.starts_with(b"/") || trimmed.starts_with(b"?") {
                        let delim = trimmed[0];
                        let (raw, _, _) = parse_delimited_re(trimmed, 1, delim);
                        let re = compile_editor_re(
                            &raw,
                            &mut self.last_re,
                            self.opts.ignorecase,
                            false,
                            false,
                            None,
                        )?;
                        let found = search_buffer_re(&self.buf, &re, true, true)?;
                        self.buf.cur_line = found;
                        self.buf.cur_col = 0;
                        return Ok(());
                    }
                    return Err(b"Tag address not found");
                }
            }
        }
        Err(b"Tag not found")
    }
}

#[derive(Default, Clone, Copy)]
struct ExFlags {
    print: bool,
    number: bool,
    list: bool,
}

fn parse_ex_flags(s: &[u8]) -> ExFlags {
    let mut f = ExFlags::default();
    for &b in s {
        match b {
            b'p' => f.print = true,
            b'#' => f.number = true,
            b'l' => f.list = true,
            _ => {}
        }
    }
    f
}

fn parse_reg_count_flags(s: &[u8]) -> (Option<u8>, Option<usize>, ExFlags) {
    let mut p = skip_blanks(s, 0);
    let mut reg = None;
    let mut count = None;
    let mut flags = ExFlags::default();
    if p < s.len() && (s[p].is_ascii_alphabetic() || s[p] == b'"') {
        if s[p] == b'"' && p + 1 < s.len() {
            reg = Some(s[p + 1]);
            p = skip_blanks(s, p + 2);
        } else if !matches!(s[p], b'p' | b'l') {
            reg = Some(s[p]);
            p = skip_blanks(s, p + 1);
        }
    }
    if let Some((n, np)) = parse_decimal(s, p) {
        count = Some(n);
        p = skip_blanks(s, np);
    }
    if p < s.len() {
        flags = parse_ex_flags(&s[p..]);
    }
    (reg, count, flags)
}

fn parse_plus_and_file(s: &[u8]) -> (Option<Vec<u8>>, Option<&[u8]>) {
    let p = skip_blanks(s, 0);
    if p >= s.len() {
        return (None, None);
    }
    if s[p] == b'+' {
        let mut end = p + 1;
        while end < s.len() && !is_blank(s[end]) {
            if s[end] == b'\\' && end + 1 < s.len() {
                end += 2;
            } else {
                end += 1;
            }
        }
        let cmd = if end == p + 1 {
            b"$".to_vec()
        } else {
            s[p + 1..end].to_vec()
        };
        let rest_p = skip_blanks(s, end);
        let f = trim_trailing_blanks(&s[rest_p..]);
        let file = if f.is_empty() { None } else { Some(f) };
        (Some(cmd), file)
    } else {
        let f = trim_trailing_blanks(&s[p..]);
        (None, if f.is_empty() { None } else { Some(f) })
    }
}

fn split_shell_words(s: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        i = skip_blanks(s, i);
        if i >= s.len() {
            break;
        }
        let mut word = Vec::new();
        while i < s.len() && !is_blank(s[i]) {
            if s[i] == b'\\' && i + 1 < s.len() {
                word.push(s[i + 1]);
                i += 2;
            } else {
                word.push(s[i]);
                i += 1;
            }
        }
        out.push(word);
    }
    out
}

fn split_map_pair(s: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut i = skip_blanks(s, 0);
    let mut lhs = Vec::new();
    while i < s.len() && !is_blank(s[i]) {
        if s[i] == 0x16 && i + 1 < s.len() {
            lhs.push(s[i + 1]);
            i += 2;
        } else {
            lhs.push(s[i]);
            i += 1;
        }
    }
    i = skip_blanks(s, i);
    if lhs.is_empty() || i >= s.len() {
        return None;
    }
    let mut rhs = Vec::new();
    while i < s.len() {
        if s[i] == 0x16 && i + 1 < s.len() {
            rhs.push(s[i + 1]);
            i += 2;
        } else {
            rhs.push(s[i]);
            i += 1;
        }
    }
    Some((lhs, rhs))
}

fn shift_line(line: &mut Vec<u8>, amount: usize, right: bool, tabstop: usize) {
    if line.is_empty() {
        return;
    }
    let mut col = 0usize;
    let mut idx = 0usize;
    while idx < line.len() {
        match line[idx] {
            b' ' => col += 1,
            b'\t' => {
                let ts = tabstop.max(1);
                col += ts - (col % ts);
            }
            _ => break,
        }
        idx += 1;
    }
    let new_col = if right {
        col + amount
    } else {
        col.saturating_sub(amount)
    };
    let mut prefix = Vec::with_capacity(new_col);
    for _ in 0..new_col {
        prefix.push(b' ');
    }
    prefix.extend_from_slice(&line[idx..]);
    *line = prefix;
}

fn starts_input_text_cmd(cmd: &[u8]) -> bool {
    let mut p = skip_blanks(cmd, 0);
    while p < cmd.len() && (cmd[p] == b':' || is_blank(cmd[p])) {
        p += 1;
    }
    while p < cmd.len() && !cmd[p].is_ascii_alphabetic() {
        p += 1;
    }
    let start = p;
    while p < cmd.len() && cmd[p].is_ascii_alphabetic() {
        p += 1;
    }
    let word = &cmd[start..p];
    matches!(word, b"a" | b"ap" | b"app" | b"appe" | b"appen" | b"append"
        | b"i" | b"in" | b"ins" | b"inse" | b"inser" | b"insert"
        | b"c" | b"ch" | b"cha" | b"chan" | b"chang" | b"change")
}

fn read_ex_input_lines(sys: &mut dyn Sys, pipe_tail: Option<&[u8]>) -> Result<Vec<Vec<u8>>, i32> {
    let mut out = Vec::new();
    if let Some(tail) = pipe_tail {
        for part in tail.split(|&b| b == b'|') {
            if part == b"." {
                return Ok(out);
            }
            out.push(part.to_vec());
        }
        return Ok(out);
    }
    while let Some((line, _)) = read_stdin_line(sys)? {
        if line == b"." {
            break;
        }
        out.push(line);
    }
    Ok(out)
}

/// Split a single ex command at the first unescaped `|` (respecting regexes, `s///`, `g//`, and `!cmd`).
fn split_next_ex_command(s: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut i = 0usize;
    while i < s.len() && (s[i] == b':' || is_blank(s[i])) {
        i += 1;
    }
    // Check if `!` command or `g`/`v` (which consume `|` into their own command body)
    let mut in_bracket = false;
    let mut saw_alpha = false;
    let mut past_cmd_name = false;
    let mut alpha_buf = [0u8; 16];
    let mut alpha_len = 0usize;

    while i < s.len() {
        let b = s[i];
        if b == b'\\' && i + 1 < s.len() {
            i += 2;
            continue;
        }
        if in_bracket {
            if b == b']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_bracket = true;
            i += 1;
            continue;
        }
        if b == b'!' && !saw_alpha && !past_cmd_name {
            // Shell escape consumes whole rest of line
            return (s, None);
        }
        if b.is_ascii_alphabetic() {
            if !past_cmd_name {
                if !saw_alpha {
                    saw_alpha = true;
                }
                if alpha_len < alpha_buf.len() {
                    alpha_buf[alpha_len] = b;
                    alpha_len += 1;
                }
            }
            i += 1;
            continue;
        }
        // If command is `g`/`global`/`v`/`vglobal`, `|` belongs to the global command list
        if saw_alpha && !past_cmd_name && matches!(&alpha_buf[..alpha_len], b"g" | b"gl" | b"glo" | b"glob" | b"globa" | b"global" | b"v" | b"vg" | b"vgl" | b"vglo" | b"vglob" | b"vgloba" | b"vglobal") {
            return (s, None);
        }
        // If command is `s`/`substitute` and next non-blank is delimiter, skip pattern & repl!
        if saw_alpha && !past_cmd_name && matches!(&alpha_buf[..alpha_len], b"s" | b"su" | b"sub" | b"subs" | b"subst" | b"substi" | b"substit" | b"substitu" | b"substitut" | b"substitute") {
            let p = skip_blanks(s, i);
            if p < s.len() && !s[p].is_ascii_alphanumeric() && s[p] != b'|' && s[p] != b'"' {
                let delim = s[p];
                let (_, after_re, re_closed) = parse_delimited_re(s, p + 1, delim);
                if re_closed {
                    let (_, after_repl, _) = parse_subst_repl(s, after_re, delim);
                    i = after_repl;
                    saw_alpha = false;
                    past_cmd_name = true;
                    alpha_len = 0;
                    continue;
                }
            }
        }
        if saw_alpha {
            past_cmd_name = true;
        }
        if b == b'"' {
            return (&s[..i], None);
        }
        if b == b'|' {
            return (&s[..i], Some(&s[i + 1..]));
        }
        if b == b'/' || b == b'?' {
            let delim = b;
            let (_, np, _) = parse_delimited_re(s, i + 1, delim);
            i = np;
            continue;
        }
        i += 1;
    }
    (s, None)
}

fn parse_ex_cmd_name(s: &[u8], pos: usize) -> (&'static str, bool, usize) {
    if pos >= s.len() {
        return ("", false, pos);
    }
    if !s[pos].is_ascii_alphabetic() {
        let name = match s[pos] {
            b'#' => "#",
            b'&' => "&",
            b'~' => "~",
            b'>' => ">",
            b'<' => "<",
            b'=' => "=",
            b'!' => "!",
            _ => "",
        };
        return (name, false, pos + 1);
    }
    let mut end = pos;
    while end < s.len() && s[end].is_ascii_alphabetic() {
        end += 1;
    }
    let raw = &s[pos..end];
    // Special single-letter `k` followed by mark char: `kx` -> mark x
    if raw[0] == b'k' && raw.len() == 2 {
        return ("k", false, pos + 1);
    }
    // Check `wq` before `w`
    if raw == b"wq" {
        let bang = end < s.len() && s[end] == b'!';
        return ("wq", bang, end + usize::from(bang));
    }
    let name = resolve_ex_prefix(raw);
    let bang = end < s.len() && s[end] == b'!';
    (name, bang, end + usize::from(bang))
}

fn resolve_ex_prefix(raw: &[u8]) -> &'static str {
    // Ambiguity overrides from POSIX.1-2024 ex Table:
    match raw {
        b"a" => return "append",
        b"c" | b"ch" => return "change",
        b"e" => return "edit",
        b"ex" => return "ex",
        b"m" => return "move",
        b"ma" => return "mark",
        b"n" => return "next",
        b"p" | b"pr" => return "print",
        b"r" | b"re" => return "read",
        b"s" => return "substitute",
        b"t" => return "t",
        b"u" | b"un" => return "undo",
        b"v" => return "vglobal",
        b"w" => return "write",
        b"wq" => return "wq",
        b"k" => return "k",
        _ => {}
    }
    const CMDS: &[&str] = &[
        "abbreviate",
        "append",
        "args",
        "cd",
        "change",
        "chdir",
        "copy",
        "delete",
        "edit",
        "ex",
        "file",
        "global",
        "insert",
        "join",
        "list",
        "map",
        "mark",
        "move",
        "next",
        "number",
        "preserve",
        "print",
        "put",
        "quit",
        "read",
        "recover",
        "rewind",
        "set",
        "shell",
        "source",
        "stop",
        "substitute",
        "suspend",
        "tag",
        "unabbreviate",
        "undo",
        "unmap",
        "version",
        "vglobal",
        "visual",
        "write",
        "wq",
        "xit",
        "yank",
        "z",
    ];
    let mut matched: Option<&'static str> = None;
    for &c in CMDS {
        if c.as_bytes() == raw {
            return c;
        }
        if c.as_bytes().starts_with(raw) {
            if matched.is_some() {
                // Ambiguous prefix not in table -> fall back to first match
                return matched.unwrap();
            }
            matched = Some(c);
        }
    }
    matched.unwrap_or("")
}

struct ExViCli<'a> {
    init_cmds: Vec<&'a [u8]>,
    recover: bool,
    readonly: bool,
    silent: bool,
    tag: Option<&'a [u8]>,
    visual: bool,
    window: Option<usize>,
    files: Vec<&'a [u8]>,
}

fn parse_ex_vi_args<'a>(
    program_name: &[u8],
    args: &[&'a [u8]],
    is_vi: bool,
    sys: &mut dyn Sys,
) -> Result<Option<ExViCli<'a>>, i32> {
    let mut cli = ExViCli {
        init_cmds: Vec::new(),
        recover: false,
        readonly: false,
        silent: false,
        tag: None,
        visual: is_vi,
        window: None,
        files: Vec::new(),
    };
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            cli.files.extend_from_slice(&args[idx + 1..]);
            break;
        }
        if arg == b"--help" {
            let _ = write_all_stdout(sys, if is_vi { VI_HELP } else { EX_HELP });
            return Ok(None);
        }
        if arg == b"--version" {
            let _ = write_all_stdout(sys, if is_vi { VI_VERSION } else { EX_VERSION });
            return Ok(None);
        }
        if arg == b"-" && !is_vi {
            cli.silent = true;
            idx += 1;
            continue;
        }
        if arg.starts_with(b"+") {
            let cmd = if arg.len() == 1 { b"$".as_slice() } else { &arg[1..] };
            cli.init_cmds.push(cmd);
            idx += 1;
            continue;
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            if arg.starts_with(b"--") {
                let _ = sys.write_stderr(&format_error(program_name, None, b"unrecognized option"));
                return Err(1);
            }
            let mut k = 1usize;
            while k < arg.len() {
                match arg[k] {
                    b'r' => {
                        cli.recover = true;
                        k += 1;
                    }
                    b'R' => {
                        cli.readonly = true;
                        k += 1;
                    }
                    b's' if !is_vi => {
                        cli.silent = true;
                        k += 1;
                    }
                    b'v' if !is_vi => {
                        cli.visual = true;
                        k += 1;
                    }
                    b'c' => {
                        if k + 1 < arg.len() {
                            cli.init_cmds.push(&arg[k + 1..]);
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let _ = sys.write_stderr(&format_error(program_name, None, b"option requires an argument -- 'c'"));
                                return Err(1);
                            }
                            cli.init_cmds.push(args[idx]);
                        }
                        break;
                    }
                    b't' => {
                        if cli.tag.is_some() {
                            let _ = sys.write_stderr(&format_error(program_name, None, b"multiple -t options"));
                            return Err(1);
                        }
                        if k + 1 < arg.len() {
                            cli.tag = Some(&arg[k + 1..]);
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let _ = sys.write_stderr(&format_error(program_name, None, b"option requires an argument -- 't'"));
                                return Err(1);
                            }
                            cli.tag = Some(args[idx]);
                        }
                        break;
                    }
                    b'w' => {
                        let val = if k + 1 < arg.len() {
                            &arg[k + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let _ = sys.write_stderr(&format_error(program_name, None, b"option requires an argument -- 'w'"));
                                return Err(1);
                            }
                            args[idx]
                        };
                        let Some((n, np)) = parse_decimal(val, 0) else {
                            let _ = sys.write_stderr(&format_error(program_name, None, b"invalid window size"));
                            return Err(1);
                        };
                        if np != val.len() {
                            let _ = sys.write_stderr(&format_error(program_name, None, b"invalid window size"));
                            return Err(1);
                        }
                        cli.window = Some(n);
                        break;
                    }
                    _ => {
                        let _ = sys.write_stderr(&format_error(program_name, None, b"invalid option"));
                        return Err(1);
                    }
                }
            }
            idx += 1;
            continue;
        }
        cli.files.push(arg);
        cli.files.extend_from_slice(&args[idx + 1..]);
        break;
    }
    Ok(Some(cli))
}

fn init_ex_vi_state(
    cli: &ExViCli<'_>,
    sys: &mut dyn Sys,
) -> Result<ExViState, i32> {
    let shell_env = sys.env_var(b"SHELL");
    let mut st = ExViState::new(cli.silent, cli.visual, cli.readonly, cli.window, shell_env);
    for &f in &cli.files {
        st.arg_list.push(f.to_vec());
    }
    if let Some(exinit) = sys.env_var(b"EXINIT") {
        if let Err(msg) = st.exec_ex_script(sys, &exinit) {
            st.emit_err(sys, msg);
        }
    }
    if let Some(tag) = cli.tag {
        if let Err(msg) = st.exec_tag(sys, tag) {
            st.emit_err(sys, msg);
            return Err(1);
        }
    } else if let Some(first) = st.arg_list.first().cloned() {
        if let Err(msg) = st.load_file(sys, &first, true) {
            st.emit_err(sys, msg);
            return Err(1);
        }
    }
    for &cmd in &cli.init_cmds {
        if st.quit_requested {
            break;
        }
        if let Err(msg) = st.exec_ex_script(sys, cmd) {
            st.emit_err(sys, msg);
            if st.silent {
                return Err(1);
            }
        }
    }
    Ok(st)
}

fn run_ex_loop(st: &mut ExViState, sys: &mut dyn Sys) {
    while !st.quit_requested && !st.visual_mode {
        if !st.silent && st.opts.prompt {
            let _ = write_all_stdout(sys, b":");
        }
        let line = match read_stdin_line(sys) {
            Ok(Some((l, _))) => l,
            Ok(None) => break,
            Err(_) => {
                st.had_error = true;
                break;
            }
        };
        if let Err(msg) = st.exec_ex_line(sys, &line) {
            st.emit_err(sys, msg);
        }
    }
}

pub fn run_ex(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let cli = match parse_ex_vi_args(program_name, args, false, sys) {
        Ok(Some(c)) => c,
        Ok(None) => return 0,
        Err(code) => return code,
    };
    if cli.recover && cli.files.is_empty() && cli.tag.is_none() {
        return 0;
    }
    let mut st = match init_ex_vi_state(&cli, sys) {
        Ok(s) => s,
        Err(code) => return code,
    };
    while !st.quit_requested {
        if st.visual_mode && !st.silent {
            run_vi_loop(&mut st, sys);
            if st.switch_to_ex && !st.quit_requested {
                st.switch_to_ex = false;
                st.visual_mode = false;
                continue;
            }
            break;
        } else {
            run_ex_loop(&mut st, sys);
            if st.visual_mode && !st.quit_requested {
                continue;
            }
            break;
        }
    }
    if st.had_error && st.silent { 1 } else { 0 }
}

// ============================================================================
// POSIX.1-2024 `vi` visual mode engine
// ============================================================================

fn first_non_blank_col(line: &[u8]) -> usize {
    let p = skip_blanks(line, 0);
    if p >= line.len() && !line.is_empty() {
        line.len() - 1
    } else {
        p
    }
}

fn is_vi_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn vi_char_class(b: u8, bigword: bool) -> u8 {
    if is_blank(b) {
        0
    } else if bigword || is_vi_word_char(b) {
        1
    } else {
        2
    }
}

#[derive(Clone, Copy)]
struct Pos {
    line: usize, // 1-based
    col: usize,  // 0-based
}

fn move_word_forward(buf: &EditorBuffer, mut p: Pos, count: usize, bigword: bool) -> Pos {
    if buf.lines.is_empty() || p.line == 0 {
        return p;
    }
    for _ in 0..count {
        let line = &buf.lines[p.line - 1].text;
        if line.is_empty() {
            if p.line < buf.lines.len() {
                p.line += 1;
                p.col = skip_blanks(&buf.lines[p.line - 1].text, 0);
            }
            continue;
        }
        let start_cls = if p.col < line.len() { vi_char_class(line[p.col], bigword) } else { 0 };
        let mut c = p.col;
        if start_cls != 0 {
            while c < line.len() && vi_char_class(line[c], bigword) == start_cls {
                c += 1;
            }
        }
        while c < line.len() && is_blank(line[c]) {
            c += 1;
        }
        if c < line.len() {
            p.col = c;
        } else if p.line < buf.lines.len() {
            p.line += 1;
            let next_line = &buf.lines[p.line - 1].text;
            let nc = skip_blanks(next_line, 0);
            p.col = if nc >= next_line.len() { 0 } else { nc };
        } else {
            p.col = line.len().saturating_sub(1);
        }
    }
    p
}

fn move_word_backward(buf: &EditorBuffer, mut p: Pos, count: usize, bigword: bool) -> Pos {
    if buf.lines.is_empty() || p.line == 0 {
        return p;
    }
    for _ in 0..count {
        if p.col == 0 {
            if p.line > 1 {
                p.line -= 1;
                let prev = &buf.lines[p.line - 1].text;
                p.col = prev.len();
            } else {
                break;
            }
        }
        let line = &buf.lines[p.line - 1].text;
        if line.is_empty() {
            p.col = 0;
            continue;
        }
        let mut c = p.col.min(line.len());
        while c > 0 && is_blank(line[c - 1]) {
            c -= 1;
        }
        if c == 0 {
            if p.line > 1 {
                p.line -= 1;
                let prev = &buf.lines[p.line - 1].text;
                c = prev.len();
                while c > 0 && is_blank(prev[c - 1]) {
                    c -= 1;
                }
                if c == 0 {
                    p.col = 0;
                    continue;
                }
                let cls = vi_char_class(prev[c - 1], bigword);
                while c > 0 && vi_char_class(prev[c - 1], bigword) == cls {
                    c -= 1;
                }
                p.col = c;
            } else {
                p.col = 0;
            }
        } else {
            let cls = vi_char_class(line[c - 1], bigword);
            while c > 0 && vi_char_class(line[c - 1], bigword) == cls {
                c -= 1;
            }
            p.col = c;
        }
    }
    p
}

fn move_word_end(buf: &EditorBuffer, mut p: Pos, count: usize, bigword: bool) -> Pos {
    if buf.lines.is_empty() || p.line == 0 {
        return p;
    }
    for _ in 0..count {
        let mut line = &buf.lines[p.line - 1].text;
        let mut c = p.col + 1;
        loop {
            while c >= line.len() {
                if p.line >= buf.lines.len() {
                    p.col = line.len().saturating_sub(1);
                    return p;
                }
                p.line += 1;
                line = &buf.lines[p.line - 1].text;
                c = 0;
            }
            if !is_blank(line[c]) {
                break;
            }
            c += 1;
        }
        let cls = vi_char_class(line[c], bigword);
        while c + 1 < line.len() && vi_char_class(line[c + 1], bigword) == cls {
            c += 1;
        }
        p.col = c;
    }
    p
}

fn find_matching_delim(buf: &EditorBuffer, p: Pos) -> Option<Pos> {
    let line = &buf.lines.get(p.line.checked_sub(1)?)?.text;
    let mut start_col = p.col.min(line.len().saturating_sub(1));
    let pairs = [(b'(', b')'), (b'[', b']'), (b'{', b'}')];
    let mut match_pair = None;
    while start_col < line.len() {
        for &(o, c) in &pairs {
            if line[start_col] == o || line[start_col] == c {
                match_pair = Some((o, c, line[start_col] == o));
                break;
            }
        }
        if match_pair.is_some() {
            break;
        }
        start_col += 1;
    }
    let (open_ch, close_ch, forward) = match_pair?;
    let mut depth = 0usize;
    if forward {
        for l in p.line..=buf.lines.len() {
            let txt = &buf.lines[l - 1].text;
            let c0 = if l == p.line { start_col } else { 0 };
            for c in c0..txt.len() {
                if txt[c] == open_ch {
                    depth += 1;
                } else if txt[c] == close_ch {
                    depth -= 1;
                    if depth == 0 {
                        return Some(Pos { line: l, col: c });
                    }
                }
            }
        }
    } else {
        for l in (1..=p.line).rev() {
            let txt = &buf.lines[l - 1].text;
            if txt.is_empty() {
                continue;
            }
            let c0 = if l == p.line { start_col } else { txt.len() - 1 };
            for c in (0..=c0).rev() {
                if txt[c] == close_ch {
                    depth += 1;
                } else if txt[c] == open_ch {
                    depth -= 1;
                    if depth == 0 {
                        return Some(Pos { line: l, col: c });
                    }
                }
            }
        }
    }
    None
}

fn vi_find_char_in_line(line: &[u8], col: usize, count: usize, cmd: u8, target: u8) -> Option<usize> {
    if line.is_empty() {
        return None;
    }
    let mut rem = count.max(1);
    match cmd {
        b'f' | b't' => {
            for i in (col + 1)..line.len() {
                if line[i] == target {
                    rem -= 1;
                    if rem == 0 {
                        return Some(if cmd == b't' { i - 1 } else { i });
                    }
                }
            }
        }
        b'F' | b'T' => {
            for i in (0..col).rev() {
                if line[i] == target {
                    rem -= 1;
                    if rem == 0 {
                        return Some(if cmd == b'T' { i + 1 } else { i });
                    }
                }
            }
        }
        _ => {}
    }
    None
}

fn read_line_prompt_tty(sys: &mut dyn Sys, prompt_ch: u8) -> Result<Option<Vec<u8>>, i32> {
    let is_tty = sys.is_tty(1);
    if is_tty {
        let _ = write_all_stdout(sys, &[prompt_ch]);
    }
    let mut buf = Vec::new();
    loop {
        let Some(b) = read_stdin_byte(sys)? else {
            return Ok(if buf.is_empty() { None } else { Some(buf) });
        };
        match b {
            b'\n' | b'\r' => {
                if is_tty {
                    let _ = write_all_stdout(sys, b"\r\n");
                }
                return Ok(Some(buf));
            }
            0x1b => {
                return Ok(None);
            }
            0x08 | 0x7f => {
                if buf.pop().is_none() {
                    return Ok(None);
                }
                if is_tty {
                    let _ = write_all_stdout(sys, b"\x08 \x08");
                }
            }
            0x16 => {
                if let Some(lit) = read_stdin_byte(sys)? {
                    buf.push(lit);
                    if is_tty {
                        let _ = write_all_stdout(sys, &[lit]);
                    }
                }
            }
            other => {
                buf.push(other);
                if is_tty {
                    let _ = write_all_stdout(sys, &[other]);
                }
            }
        }
    }
}

fn vi_insert_loop(st: &mut ExViState, sys: &mut dyn Sys) -> Result<(), i32> {
    if st.buf.lines.is_empty() {
        let nl = st.buf.new_line(Vec::new());
        st.buf.lines.push(nl);
        st.buf.cur_line = 1;
        st.buf.cur_col = 0;
    }
    loop {
        let Some(b) = read_stdin_byte(sys)? else {
            break;
        };
        if b == 0x1b {
            if st.buf.cur_col > 0 {
                st.buf.cur_col -= 1;
            }
            st.buf.clamp_col_normal();
            break;
        }
        match b {
            b'\n' | b'\r' => {
                let cl = st.buf.cur_line;
                let col = st.buf.cur_col;
                let cur_text = &mut st.buf.lines[cl - 1].text;
                let split_at = col.min(cur_text.len());
                let right = cur_text.split_off(split_at);
                let mut indent = Vec::new();
                if st.opts.autoindent {
                    for &ch in cur_text.iter() {
                        if is_blank(ch) {
                            indent.push(ch);
                        } else {
                            break;
                        }
                    }
                }
                let indent_len = indent.len();
                indent.extend_from_slice(&right);
                let nl = st.buf.new_line(indent);
                st.buf.lines.insert(cl, nl);
                st.buf.cur_line = cl + 1;
                st.buf.cur_col = indent_len;
                st.buf.dirty = DirtyState::Changed;
            }
            0x08 | 0x7f => {
                let cl = st.buf.cur_line;
                let col = st.buf.cur_col;
                if col > 0 {
                    st.buf.lines[cl - 1].text.remove(col - 1);
                    st.buf.cur_col = col - 1;
                    st.buf.dirty = DirtyState::Changed;
                } else if cl > 1 {
                    let tail = st.buf.lines.remove(cl - 1).text;
                    let prev_len = st.buf.lines[cl - 2].text.len();
                    st.buf.lines[cl - 2].text.extend_from_slice(&tail);
                    st.buf.cur_line = cl - 1;
                    st.buf.cur_col = prev_len;
                    st.buf.dirty = DirtyState::Changed;
                }
            }
            0x16 => {
                if let Some(lit) = read_stdin_byte(sys)? {
                    let cl = st.buf.cur_line;
                    let col = st.buf.cur_col.min(st.buf.lines[cl - 1].text.len());
                    st.buf.lines[cl - 1].text.insert(col, lit);
                    st.buf.cur_col = col + 1;
                    st.buf.dirty = DirtyState::Changed;
                }
            }
            other => {
                let cl = st.buf.cur_line;
                let col = st.buf.cur_col.min(st.buf.lines[cl - 1].text.len());
                st.buf.lines[cl - 1].text.insert(col, other);
                st.buf.cur_col = col + 1;
                st.buf.dirty = DirtyState::Changed;
            }
        }
    }
    Ok(())
}

enum MotionResult {
    Lines(usize, usize),
    Chars { start: Pos, end: Pos, inclusive: bool },
}

fn eval_vi_motion(
    st: &mut ExViState,
    sys: &mut dyn Sys,
    cmd: u8,
    count: usize,
    explicit_count: bool,
    for_operator: bool,
) -> Result<Option<MotionResult>, &'static [u8]> {
    if st.buf.lines.is_empty() {
        return Err(b"Empty buffer");
    }
    let cl = st.buf.cur_line;
    let col = st.buf.cur_col;
    let cur_pos = Pos { line: cl, col };
    match cmd {
        b'h' | 0x08 => {
            let nc = col.saturating_sub(count);
            if for_operator {
                if col == 0 {
                    return Err(b"Nothing to left");
                }
                Ok(Some(MotionResult::Chars {
                    start: Pos { line: cl, col: nc },
                    end: Pos { line: cl, col },
                    inclusive: false,
                }))
            } else {
                st.buf.cur_col = nc;
                Ok(None)
            }
        }
        b'l' | b' ' => {
            let len = st.buf.line_len(cl);
            let max_c = len.saturating_sub(1);
            let nc = (col + count).min(max_c);
            if for_operator {
                if len == 0 {
                    return Err(b"Empty line");
                }
                let end_c = (col + count).min(len);
                Ok(Some(MotionResult::Chars {
                    start: cur_pos,
                    end: Pos { line: cl, col: end_c },
                    inclusive: false,
                }))
            } else {
                st.buf.cur_col = nc;
                Ok(None)
            }
        }
        b'j' | b'\n' | b'\r' | b'+' => {
            let nl = (cl + count).min(st.buf.lines.len());
            if for_operator {
                Ok(Some(MotionResult::Lines(cl, nl)))
            } else {
                st.buf.cur_line = nl;
                if matches!(cmd, b'\n' | b'\r' | b'+') {
                    st.buf.cur_col = first_non_blank_col(&st.buf.lines[nl - 1].text);
                } else {
                    st.buf.clamp_col_normal();
                }
                Ok(None)
            }
        }
        b'k' | b'-' => {
            let nl = cl.saturating_sub(count).max(1);
            if for_operator {
                Ok(Some(MotionResult::Lines(nl, cl)))
            } else {
                st.buf.cur_line = nl;
                if cmd == b'-' {
                    st.buf.cur_col = first_non_blank_col(&st.buf.lines[nl - 1].text);
                } else {
                    st.buf.clamp_col_normal();
                }
                Ok(None)
            }
        }
        b'0' => {
            if for_operator {
                if col == 0 {
                    return Err(b"Already at column 0");
                }
                Ok(Some(MotionResult::Chars {
                    start: Pos { line: cl, col: 0 },
                    end: cur_pos,
                    inclusive: false,
                }))
            } else {
                st.buf.cur_col = 0;
                Ok(None)
            }
        }
        b'^' => {
            let target = first_non_blank_col(&st.buf.lines[cl - 1].text);
            if for_operator {
                if target == col {
                    return Err(b"Empty motion");
                }
                let (s, e) = if target < col { (target, col) } else { (col, target) };
                Ok(Some(MotionResult::Chars {
                    start: Pos { line: cl, col: s },
                    end: Pos { line: cl, col: e },
                    inclusive: false,
                }))
            } else {
                st.buf.cur_col = target;
                Ok(None)
            }
        }
        b'$' => {
            let target_line = (cl + count - 1).min(st.buf.lines.len());
            let end_col = st.buf.line_len(target_line).saturating_sub(1);
            if for_operator {
                if count == 1 && st.buf.line_len(cl) == 0 {
                    return Err(b"Empty line");
                }
                Ok(Some(MotionResult::Chars {
                    start: cur_pos,
                    end: Pos { line: target_line, col: end_col },
                    inclusive: true,
                }))
            } else {
                st.buf.cur_line = target_line;
                st.buf.cur_col = end_col;
                Ok(None)
            }
        }
        b'w' | b'W' => {
            let np = move_word_forward(&st.buf, cur_pos, count, cmd == b'W');
            if for_operator {
                let end_p = if np.line > cl {
                    Pos {
                        line: np.line,
                        col: np.col,
                    }
                } else if np.col > col {
                    np
                } else {
                    Pos {
                        line: cl,
                        col: st.buf.line_len(cl),
                    }
                };
                Ok(Some(MotionResult::Chars {
                    start: cur_pos,
                    end: end_p,
                    inclusive: false,
                }))
            } else {
                st.buf.cur_line = np.line;
                st.buf.cur_col = np.col;
                st.buf.clamp_col_normal();
                Ok(None)
            }
        }
        b'b' | b'B' => {
            let np = move_word_backward(&st.buf, cur_pos, count, cmd == b'B');
            if for_operator {
                Ok(Some(MotionResult::Chars {
                    start: np,
                    end: cur_pos,
                    inclusive: false,
                }))
            } else {
                st.buf.cur_line = np.line;
                st.buf.cur_col = np.col;
                st.buf.clamp_col_normal();
                Ok(None)
            }
        }
        b'e' | b'E' => {
            let np = move_word_end(&st.buf, cur_pos, count, cmd == b'E');
            if for_operator {
                Ok(Some(MotionResult::Chars {
                    start: cur_pos,
                    end: np,
                    inclusive: true,
                }))
            } else {
                st.buf.cur_line = np.line;
                st.buf.cur_col = np.col;
                st.buf.clamp_col_normal();
                Ok(None)
            }
        }
        b'G' => {
            let target = if explicit_count {
                if count == 0 || count > st.buf.lines.len() {
                    return Err(b"Invalid line");
                }
                count
            } else {
                st.buf.lines.len()
            };
            st.buf.record_prev_context();
            if for_operator {
                let (a1, a2) = if cl <= target { (cl, target) } else { (target, cl) };
                Ok(Some(MotionResult::Lines(a1, a2)))
            } else {
                st.buf.cur_line = target;
                st.buf.cur_col = first_non_blank_col(&st.buf.lines[target - 1].text);
                Ok(None)
            }
        }
        b'g' => {
            let Ok(Some(next)) = read_stdin_byte(sys) else {
                return Err(b"Incomplete command");
            };
            if next != b'g' {
                return Err(b"Unknown command");
            }
            let target = if explicit_count {
                count.clamp(1, st.buf.lines.len())
            } else {
                1
            };
            st.buf.record_prev_context();
            if for_operator {
                let (a1, a2) = if cl <= target { (cl, target) } else { (target, cl) };
                Ok(Some(MotionResult::Lines(a1, a2)))
            } else {
                st.buf.cur_line = target;
                st.buf.cur_col = first_non_blank_col(&st.buf.lines[target - 1].text);
                Ok(None)
            }
        }
        b'%' => {
            let m = find_matching_delim(&st.buf, cur_pos).ok_or(b"No match" as &[u8])?;
            st.buf.record_prev_context();
            if for_operator {
                let (s, e) = if m.line < cl || (m.line == cl && m.col < col) {
                    (m, cur_pos)
                } else {
                    (cur_pos, m)
                };
                Ok(Some(MotionResult::Chars {
                    start: s,
                    end: e,
                    inclusive: true,
                }))
            } else {
                st.buf.cur_line = m.line;
                st.buf.cur_col = m.col;
                Ok(None)
            }
        }
        b'f' | b'F' | b't' | b'T' => {
            let Ok(Some(target)) = read_stdin_byte(sys) else {
                return Err(b"Incomplete command");
            };
            st.vi_last_find = Some((cmd, target));
            let nc = vi_find_char_in_line(&st.buf.lines[cl - 1].text, col, count, cmd, target)
                .ok_or(b"Char not found" as &[u8])?;
            if for_operator {
                if nc >= col {
                    Ok(Some(MotionResult::Chars {
                        start: cur_pos,
                        end: Pos { line: cl, col: nc },
                        inclusive: true,
                    }))
                } else {
                    Ok(Some(MotionResult::Chars {
                        start: Pos { line: cl, col: nc },
                        end: cur_pos,
                        inclusive: false,
                    }))
                }
            } else {
                st.buf.cur_col = nc;
                Ok(None)
            }
        }
        b';' | b',' => {
            let (orig_cmd, target) = st.vi_last_find.ok_or(b"No previous find" as &[u8])?;
            let eff_cmd = if cmd == b';' {
                orig_cmd
            } else {
                match orig_cmd {
                    b'f' => b'F',
                    b'F' => b'f',
                    b't' => b'T',
                    b'T' => b't',
                    other => other,
                }
            };
            let nc = vi_find_char_in_line(&st.buf.lines[cl - 1].text, col, count, eff_cmd, target)
                .ok_or(b"Char not found" as &[u8])?;
            if for_operator {
                if nc >= col {
                    Ok(Some(MotionResult::Chars {
                        start: cur_pos,
                        end: Pos { line: cl, col: nc },
                        inclusive: true,
                    }))
                } else {
                    Ok(Some(MotionResult::Chars {
                        start: Pos { line: cl, col: nc },
                        end: cur_pos,
                        inclusive: false,
                    }))
                }
            } else {
                st.buf.cur_col = nc;
                Ok(None)
            }
        }
        b'\'' | b'`' => {
            let Ok(Some(mch)) = read_stdin_byte(sys) else {
                return Err(b"Incomplete mark");
            };
            let (ml, mc) = st.buf.resolve_mark(mch)?;
            st.buf.record_prev_context();
            if for_operator {
                let (a1, a2) = if cl <= ml { (cl, ml) } else { (ml, cl) };
                Ok(Some(MotionResult::Lines(a1, a2)))
            } else {
                st.buf.cur_line = ml;
                st.buf.cur_col = if cmd == b'\'' {
                    first_non_blank_col(&st.buf.lines[ml - 1].text)
                } else {
                    mc
                };
                st.buf.clamp_col_normal();
                Ok(None)
            }
        }
        b'/' | b'?' => {
            let Ok(Some(pat_raw)) = read_line_prompt_tty(sys, cmd) else {
                return Ok(None);
            };
            let fwd = cmd == b'/';
            st.last_search_fwd = Some(fwd);
            let prev_repl = st.prev_subst.as_ref().map(|ps| ps.repl.as_slice());
            let re = compile_editor_re(
                &pat_raw,
                &mut st.last_re,
                st.opts.ignorecase,
                st.opts.magic,
                true,
                prev_repl,
            )?;
            let found = search_buffer_re(&st.buf, &re, fwd, st.opts.wrapscan)?;
            st.buf.record_prev_context();
            if for_operator {
                let (a1, a2) = if cl <= found { (cl, found) } else { (found, cl) };
                Ok(Some(MotionResult::Lines(a1, a2)))
            } else {
                st.buf.cur_line = found;
                st.buf.cur_col = re
                    .find_next_captures(&st.buf.lines[found - 1].text, 0, true)
                    .map(|(s, _, _)| s)
                    .unwrap_or(0);
                Ok(None)
            }
        }
        b'n' | b'N' => {
            let base_fwd = st.last_search_fwd.ok_or(b"No previous search pattern" as &[u8])?;
            let fwd = if cmd == b'n' { base_fwd } else { !base_fwd };
            let re = st.last_re.clone().ok_or(b"No previous search pattern" as &[u8])?;
            let found = search_buffer_re(&st.buf, &re, fwd, st.opts.wrapscan)?;
            st.buf.record_prev_context();
            if for_operator {
                let (a1, a2) = if cl <= found { (cl, found) } else { (found, cl) };
                Ok(Some(MotionResult::Lines(a1, a2)))
            } else {
                st.buf.cur_line = found;
                st.buf.cur_col = re
                    .find_next_captures(&st.buf.lines[found - 1].text, 0, true)
                    .map(|(s, _, _)| s)
                    .unwrap_or(0);
                Ok(None)
            }
        }
        _ => Err(b"Unknown motion"),
    }
}

fn delete_char_range(
    st: &mut ExViState,
    reg: Option<u8>,
    start: Pos,
    end: Pos,
    inclusive: bool,
    is_change: bool,
) {
    if start.line == end.line {
        let line = &mut st.buf.lines[start.line - 1].text;
        if line.is_empty() {
            return;
        }
        let s = start.col.min(line.len());
        let mut e = end.col;
        if inclusive && e < line.len() {
            e += 1;
        }
        e = e.min(line.len());
        if s >= e {
            return;
        }
        let removed: Vec<u8> = line.drain(s..e).collect();
        st.regs.store(reg, RegisterData { lines: vec![removed], mode: RegMode::Char }, true);
        st.buf.cur_line = start.line;
        st.buf.cur_col = s;
        if !is_change {
            st.buf.clamp_col_normal();
        }
        st.buf.dirty = DirtyState::Changed;
    } else if start.line < end.line {
        // Multi-line character range
        let mut removed_lines = Vec::new();
        let first_tail = {
            let first = &mut st.buf.lines[start.line - 1].text;
            let s = start.col.min(first.len());
            first.drain(s..).collect::<Vec<u8>>()
        };
        removed_lines.push(first_tail);
        for mid in (start.line + 1)..end.line {
            removed_lines.push(st.buf.lines[mid - 1].text.clone());
        }
        let last_rem = {
            let last = &mut st.buf.lines[end.line - 1].text;
            let mut e = end.col;
            if inclusive && e < last.len() {
                e += 1;
            }
            e = e.min(last.len());
            let head: Vec<u8> = last.drain(..e).collect();
            removed_lines.push(head);
            last.clone()
        };
        st.buf.lines[start.line - 1].text.extend_from_slice(&last_rem);
        st.buf.lines.drain(start.line..end.line);
        st.regs.store(reg, RegisterData { lines: removed_lines, mode: RegMode::Char }, true);
        st.buf.cur_line = start.line;
        st.buf.cur_col = start.col;
        if !is_change {
            st.buf.clamp_col_normal();
        }
        st.buf.dirty = DirtyState::Changed;
    }
}

fn yank_char_range(st: &mut ExViState, reg: Option<u8>, start: Pos, end: Pos, inclusive: bool) {
    if start.line == end.line {
        let line = &st.buf.lines[start.line - 1].text;
        let s = start.col.min(line.len());
        let mut e = end.col;
        if inclusive && e < line.len() {
            e += 1;
        }
        e = e.min(line.len());
        if s <= e {
            st.regs.store(reg, RegisterData { lines: vec![line[s..e].to_vec()], mode: RegMode::Char }, false);
        }
    } else if start.line < end.line {
        let mut yanked = Vec::new();
        let first = &st.buf.lines[start.line - 1].text;
        yanked.push(first[start.col.min(first.len())..].to_vec());
        for mid in (start.line + 1)..end.line {
            yanked.push(st.buf.lines[mid - 1].text.clone());
        }
        let last = &st.buf.lines[end.line - 1].text;
        let mut e = end.col;
        if inclusive && e < last.len() {
            e += 1;
        }
        e = e.min(last.len());
        yanked.push(last[..e].to_vec());
        st.regs.store(reg, RegisterData { lines: yanked, mode: RegMode::Char }, false);
    }
}

fn vi_render_tty(st: &ExViState, sys: &mut dyn Sys) {
    if !sys.is_tty(1) {
        return;
    }
    let rows = sys.tiocgwinsz_fd(1).map(|(r, _)| r as usize).unwrap_or(st.opts.window).max(3);
    let body_rows = rows - 1;
    let top_line = if st.buf.cur_line <= body_rows {
        1
    } else {
        st.buf.cur_line - body_rows + 1
    };
    let mut out = Vec::new();
    out.extend_from_slice(b"\x1b[H\x1b[2J");
    for r in 0..body_rows {
        let ln = top_line + r;
        if ln <= st.buf.lines.len() && !st.buf.lines.is_empty() {
            out.extend_from_slice(&st.buf.lines[ln - 1].text);
        } else {
            out.push(b'~');
        }
        out.extend_from_slice(b"\r\n");
    }
    let cur_row = if st.buf.cur_line >= top_line {
        (st.buf.cur_line - top_line) + 1
    } else {
        1
    };
    let cur_col = st.buf.cur_col + 1;
    out.extend_from_slice(b"\x1b[");
    push_usize(&mut out, cur_row);
    out.push(b';');
    push_usize(&mut out, cur_col);
    out.push(b'H');
    let _ = write_all_stdout(sys, &out);
}

fn run_vi_loop(st: &mut ExViState, sys: &mut dyn Sys) {
    let saved_termios = if sys.is_tty(0) {
        if let Ok(orig) = sys.tcgetattr_fd(0) {
            let mut raw = orig;
            // Clear ICANON (0x0002) and ECHO (0x0008) on Linux/POSIX termios
            raw.c_lflag &= !(0x0002 | 0x0008);
            raw.c_cc[6] = 1; // VMIN
            raw.c_cc[5] = 0; // VTIME
            let _ = sys.tcsetattr_fd(0, false, &raw);
            Some(orig)
        } else {
            None
        }
    } else {
        None
    };

    if !st.buf.lines.is_empty() && st.buf.cur_line == 0 {
        st.buf.cur_line = 1;
        st.buf.cur_col = first_non_blank_col(&st.buf.lines[0].text);
    }

    while !st.quit_requested && !st.switch_to_ex {
        vi_render_tty(st, sys);
        let mut reg: Option<u8> = None;
        let mut count: usize = 0;
        let mut explicit_count = false;

        let cmd = loop {
            let Ok(Some(b)) = read_stdin_byte(sys) else {
                if let Some(orig) = saved_termios {
                    let _ = sys.tcsetattr_fd(0, false, &orig);
                }
                return;
            };
            if b == b'"' && reg.is_none() && !explicit_count {
                if let Ok(Some(rch)) = read_stdin_byte(sys) {
                    reg = Some(rch);
                    continue;
                }
                break 0;
            }
            if b.is_ascii_digit() && (explicit_count || b != b'0') {
                explicit_count = true;
                count = count.saturating_mul(10).saturating_add(usize::from(b - b'0'));
                continue;
            }
            break b;
        };

        if cmd == 0 {
            break;
        }
        let eff_count = if explicit_count { count.max(1) } else { 1 };

        // Map ESC-[A/B/C/D arrow sequences to k/j/l/h
        let cmd = if cmd == 0x1b {
            match read_stdin_byte(sys) {
                Ok(Some(b'[')) | Ok(Some(b'O')) => match read_stdin_byte(sys) {
                    Ok(Some(b'A')) => b'k',
                    Ok(Some(b'B')) => b'j',
                    Ok(Some(b'C')) => b'l',
                    Ok(Some(b'D')) => b'h',
                    _ => continue,
                },
                Ok(None) => break,
                _ => continue,
            }
        } else {
            cmd
        };

        match cmd {
            b':' => {
                if let Ok(Some(ex_line)) = read_line_prompt_tty(sys, b':') {
                    if let Err(msg) = st.exec_ex_line(sys, &ex_line) {
                        st.emit_err(sys, msg);
                    }
                }
            }
            b'Q' => {
                st.switch_to_ex = true;
            }
            b'Z' => {
                if let Ok(Some(next)) = read_stdin_byte(sys) {
                    if next == b'Z' {
                        if let Err(msg) = st.exec_ex_line(sys, b"xit") {
                            st.emit_err(sys, msg);
                        }
                    } else if next == b'Q' {
                        st.quit_requested = true;
                    }
                }
            }
            b'i' => {
                st.buf.save_undo();
                let _ = vi_insert_loop(st, sys);
            }
            b'I' => {
                st.buf.save_undo();
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    let cl = st.buf.cur_line;
                    st.buf.cur_col = first_non_blank_col(&st.buf.lines[cl - 1].text);
                }
                let _ = vi_insert_loop(st, sys);
            }
            b'a' => {
                st.buf.save_undo();
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    let len = st.buf.line_len(st.buf.cur_line);
                    if st.buf.cur_col < len {
                        st.buf.cur_col += 1;
                    }
                }
                let _ = vi_insert_loop(st, sys);
            }
            b'A' => {
                st.buf.save_undo();
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    st.buf.cur_col = st.buf.line_len(st.buf.cur_line);
                }
                let _ = vi_insert_loop(st, sys);
            }
            b'o' => {
                st.buf.save_undo();
                let mut indent = Vec::new();
                if st.opts.autoindent && st.buf.cur_line >= 1 && st.buf.cur_line <= st.buf.lines.len() {
                    for &ch in &st.buf.lines[st.buf.cur_line - 1].text {
                        if is_blank(ch) {
                            indent.push(ch);
                        } else {
                            break;
                        }
                    }
                }
                let indent_len = indent.len();
                let pos = st.buf.cur_line.min(st.buf.lines.len());
                let nl = st.buf.new_line(indent);
                st.buf.lines.insert(pos, nl);
                st.buf.cur_line = pos + 1;
                st.buf.cur_col = indent_len;
                st.buf.dirty = DirtyState::Changed;
                let _ = vi_insert_loop(st, sys);
            }
            b'O' => {
                st.buf.save_undo();
                let mut indent = Vec::new();
                if st.opts.autoindent && st.buf.cur_line >= 1 && st.buf.cur_line <= st.buf.lines.len() {
                    for &ch in &st.buf.lines[st.buf.cur_line - 1].text {
                        if is_blank(ch) {
                            indent.push(ch);
                        } else {
                            break;
                        }
                    }
                }
                let indent_len = indent.len();
                let pos = st.buf.cur_line.saturating_sub(1).min(st.buf.lines.len());
                let nl = st.buf.new_line(indent);
                st.buf.lines.insert(pos, nl);
                st.buf.cur_line = pos + 1;
                st.buf.cur_col = indent_len;
                st.buf.dirty = DirtyState::Changed;
                let _ = vi_insert_loop(st, sys);
            }
            b'x' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    let cl = st.buf.cur_line;
                    let len = st.buf.line_len(cl);
                    if len > 0 {
                        st.buf.save_undo();
                        let s = st.buf.cur_col.min(len - 1);
                        let e = (s + eff_count).min(len);
                        let removed: Vec<u8> = st.buf.lines[cl - 1].text.drain(s..e).collect();
                        st.regs.store(reg, RegisterData { lines: vec![removed], mode: RegMode::Char }, true);
                        st.buf.clamp_col_normal();
                        st.buf.dirty = DirtyState::Changed;
                    }
                }
            }
            b'X' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 && st.buf.cur_col > 0 {
                    let cl = st.buf.cur_line;
                    st.buf.save_undo();
                    let e = st.buf.cur_col.min(st.buf.line_len(cl));
                    let s = e.saturating_sub(eff_count);
                    let removed: Vec<u8> = st.buf.lines[cl - 1].text.drain(s..e).collect();
                    st.regs.store(reg, RegisterData { lines: vec![removed], mode: RegMode::Char }, true);
                    st.buf.cur_col = s;
                    st.buf.clamp_col_normal();
                    st.buf.dirty = DirtyState::Changed;
                }
            }
            b'D' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    let cl = st.buf.cur_line;
                    let len = st.buf.line_len(cl);
                    if st.buf.cur_col < len {
                        st.buf.save_undo();
                        let removed: Vec<u8> = st.buf.lines[cl - 1].text.drain(st.buf.cur_col..).collect();
                        st.regs.store(reg, RegisterData { lines: vec![removed], mode: RegMode::Char }, true);
                        st.buf.clamp_col_normal();
                        st.buf.dirty = DirtyState::Changed;
                    }
                }
            }
            b'C' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    st.buf.save_undo();
                    let cl = st.buf.cur_line;
                    if st.buf.cur_col < st.buf.line_len(cl) {
                        let removed: Vec<u8> = st.buf.lines[cl - 1].text.drain(st.buf.cur_col..).collect();
                        st.regs.store(reg, RegisterData { lines: vec![removed], mode: RegMode::Char }, true);
                        st.buf.dirty = DirtyState::Changed;
                    }
                    let _ = vi_insert_loop(st, sys);
                }
            }
            b's' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    st.buf.save_undo();
                    let cl = st.buf.cur_line;
                    let len = st.buf.line_len(cl);
                    if len > 0 {
                        let s = st.buf.cur_col.min(len - 1);
                        let e = (s + eff_count).min(len);
                        let removed: Vec<u8> = st.buf.lines[cl - 1].text.drain(s..e).collect();
                        st.regs.store(reg, RegisterData { lines: vec![removed], mode: RegMode::Char }, true);
                        st.buf.cur_col = s;
                        st.buf.dirty = DirtyState::Changed;
                    }
                    let _ = vi_insert_loop(st, sys);
                }
            }
            b'S' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    st.buf.save_undo();
                    let cl = st.buf.cur_line;
                    let a2 = (cl + eff_count - 1).min(st.buf.lines.len());
                    let removed: Vec<Vec<u8>> = st.buf.lines.drain((cl - 1)..a2).map(|l| l.text).collect();
                    st.regs.store(reg, RegisterData { lines: removed, mode: RegMode::Line }, true);
                    let nl = st.buf.new_line(Vec::new());
                    st.buf.lines.insert(cl - 1, nl);
                    st.buf.cur_line = cl;
                    st.buf.cur_col = 0;
                    st.buf.dirty = DirtyState::Changed;
                    let _ = vi_insert_loop(st, sys);
                }
            }
            b'r' => {
                if let Ok(Some(ch)) = read_stdin_byte(sys) {
                    if ch != 0x1b && !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                        let cl = st.buf.cur_line;
                        let len = st.buf.line_len(cl);
                        if st.buf.cur_col + eff_count <= len {
                            st.buf.save_undo();
                            for c in st.buf.cur_col..(st.buf.cur_col + eff_count) {
                                st.buf.lines[cl - 1].text[c] = ch;
                            }
                            st.buf.cur_col = st.buf.cur_col + eff_count - 1;
                            st.buf.dirty = DirtyState::Changed;
                        }
                    }
                }
            }
            b'~' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    let cl = st.buf.cur_line;
                    let len = st.buf.line_len(cl);
                    if len > 0 {
                        st.buf.save_undo();
                        let end = (st.buf.cur_col + eff_count).min(len);
                        for c in st.buf.cur_col..end {
                            let b = st.buf.lines[cl - 1].text[c];
                            st.buf.lines[cl - 1].text[c] = if b.is_ascii_lowercase() {
                                b.to_ascii_uppercase()
                            } else if b.is_ascii_uppercase() {
                                b.to_ascii_lowercase()
                            } else {
                                b
                            };
                        }
                        st.buf.cur_col = end.min(len - 1);
                        st.buf.dirty = DirtyState::Changed;
                    }
                }
            }
            b'J' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line < st.buf.lines.len() {
                    st.buf.save_undo();
                    let cl = st.buf.cur_line;
                    let lines_to_join = if explicit_count { eff_count.max(2) } else { 2 };
                    let a2 = (cl + lines_to_join - 1).min(st.buf.lines.len());
                    let mut joined = st.buf.lines[cl - 1].text.clone();
                    let mut last_join_col = joined.len();
                    for idx in (cl + 1)..=a2 {
                        let next_t = &st.buf.lines[idx - 1].text;
                        let ts = skip_blanks(next_t, 0);
                        last_join_col = joined.len();
                        if !joined.is_empty() && !is_blank(*joined.last().unwrap()) && ts < next_t.len() {
                            joined.push(b' ');
                        }
                        joined.extend_from_slice(&next_t[ts..]);
                    }
                    let nl = st.buf.new_line(joined);
                    st.buf.lines.splice((cl - 1)..a2, [nl]);
                    st.buf.cur_line = cl;
                    st.buf.cur_col = last_join_col;
                    st.buf.clamp_col_normal();
                    st.buf.dirty = DirtyState::Changed;
                }
            }
            b'd' | b'y' | b'c' | b'>' | b'<' => {
                let op = cmd;
                let Ok(mut mcmd) = read_stdin_byte(sys) else {
                    break;
                };
                if mcmd.is_none() {
                    break;
                }
                let mut mcount = 0usize;
                let mut m_exp = false;
                let mut mch = mcmd.unwrap();
                while mch.is_ascii_digit() && (m_exp || mch != b'0') {
                    m_exp = true;
                    mcount = mcount.saturating_mul(10).saturating_add(usize::from(mch - b'0'));
                    mcmd = read_stdin_byte(sys).unwrap_or(None);
                    let Some(next) = mcmd else { break; };
                    mch = next;
                }
                let total_count = eff_count * if m_exp { mcount.max(1) } else { 1 };
                let motion = if mch == op {
                    let cl = st.buf.cur_line;
                    if cl == 0 || st.buf.lines.is_empty() {
                        Err(b"Empty buffer" as &[u8])
                    } else {
                        let a2 = (cl + total_count - 1).min(st.buf.lines.len());
                        Ok(Some(MotionResult::Lines(cl, a2)))
                    }
                } else {
                    eval_vi_motion(st, sys, mch, total_count, explicit_count || m_exp, true)
                };
                if let Ok(Some(mres)) = motion {
                    match op {
                        b'd' | b'c' => {
                            st.buf.save_undo();
                            match mres {
                                MotionResult::Lines(a1, a2) => {
                                    let removed: Vec<Vec<u8>> = st.buf.lines.drain((a1 - 1)..a2).map(|l| l.text).collect();
                                    st.regs.store(reg, RegisterData { lines: removed, mode: RegMode::Line }, true);
                                    if op == b'c' {
                                        let nl = st.buf.new_line(Vec::new());
                                        st.buf.lines.insert(a1 - 1, nl);
                                        st.buf.cur_line = a1;
                                        st.buf.cur_col = 0;
                                    } else {
                                        st.buf.cur_line = if st.buf.lines.is_empty() {
                                            0
                                        } else {
                                            a1.min(st.buf.lines.len())
                                        };
                                        st.buf.cur_col = if st.buf.cur_line >= 1 {
                                            first_non_blank_col(&st.buf.lines[st.buf.cur_line - 1].text)
                                        } else {
                                            0
                                        };
                                    }
                                    st.buf.dirty = DirtyState::Changed;
                                }
                                MotionResult::Chars { start, end, inclusive } => {
                                    delete_char_range(st, reg, start, end, inclusive, op == b'c');
                                }
                            }
                            if op == b'c' {
                                let _ = vi_insert_loop(st, sys);
                            }
                        }
                        b'y' => match mres {
                            MotionResult::Lines(a1, a2) => {
                                let yanked: Vec<Vec<u8>> = st.buf.lines[(a1 - 1)..a2].iter().map(|l| l.text.clone()).collect();
                                st.regs.store(reg, RegisterData { lines: yanked, mode: RegMode::Line }, false);
                            }
                            MotionResult::Chars { start, end, inclusive } => {
                                yank_char_range(st, reg, start, end, inclusive);
                            }
                        },
                        b'>' | b'<' => {
                            let (a1, a2) = match mres {
                                MotionResult::Lines(l1, l2) => (l1, l2),
                                MotionResult::Chars { start, end, .. } => (start.line.min(end.line), start.line.max(end.line)),
                            };
                            st.buf.save_undo();
                            for idx in a1..=a2 {
                                shift_line(&mut st.buf.lines[idx - 1].text, st.opts.shiftwidth, op == b'>', st.opts.tabstop);
                            }
                            st.buf.dirty = DirtyState::Changed;
                        }
                        _ => {}
                    }
                }
            }
            b'Y' => {
                if !st.buf.lines.is_empty() && st.buf.cur_line >= 1 {
                    let a1 = st.buf.cur_line;
                    let a2 = (a1 + eff_count - 1).min(st.buf.lines.len());
                    let yanked: Vec<Vec<u8>> = st.buf.lines[(a1 - 1)..a2].iter().map(|l| l.text.clone()).collect();
                    st.regs.store(reg, RegisterData { lines: yanked, mode: RegMode::Line }, false);
                }
            }
            b'p' | b'P' => {
                if let Some(rdata) = st.regs.get(reg).cloned() {
                    if !rdata.lines.is_empty() {
                        st.buf.save_undo();
                        let after = cmd == b'p';
                        if rdata.mode == RegMode::Line || st.buf.lines.is_empty() {
                            let insert_after = if st.buf.lines.is_empty() {
                                0
                            } else if after {
                                st.buf.cur_line
                            } else {
                                st.buf.cur_line - 1
                            };
                            for _ in 0..eff_count {
                                st.buf.insert_lines_after(insert_after, rdata.lines.clone());
                            }
                            st.buf.cur_line = insert_after + 1;
                            st.buf.cur_col = first_non_blank_col(&st.buf.lines[st.buf.cur_line - 1].text);
                        } else {
                            let cl = st.buf.cur_line;
                            let line_len = st.buf.line_len(cl);
                            let ins_col = if after {
                                (st.buf.cur_col + 1).min(line_len)
                            } else {
                                st.buf.cur_col.min(line_len)
                            };
                            let mut chunk = Vec::new();
                            for _ in 0..eff_count {
                                chunk.extend_from_slice(&rdata.lines[0]);
                            }
                            let added = chunk.len();
                            st.buf.lines[cl - 1].text.splice(ins_col..ins_col, chunk);
                            st.buf.cur_col = (ins_col + added).saturating_sub(1);
                            st.buf.clamp_col_normal();
                        }
                        st.buf.dirty = DirtyState::Changed;
                    }
                }
            }
            b'u' => {
                let _ = st.buf.restore_undo();
                st.buf.clamp_col_normal();
            }
            b'm' => {
                if let Ok(Some(mch)) = read_stdin_byte(sys) {
                    let _ = st.buf.set_mark(mch, st.buf.cur_line, st.buf.cur_col);
                }
            }
            0x07 => {
                // Ctrl-G: file status
                let _ = st.exec_ex_line(sys, b"file");
            }
            0x04 => {
                // Ctrl-D: scroll down
                if !st.buf.lines.is_empty() {
                    let amt = if explicit_count { eff_count } else { st.opts.scroll };
                    st.buf.cur_line = (st.buf.cur_line + amt).min(st.buf.lines.len());
                    st.buf.cur_col = first_non_blank_col(&st.buf.lines[st.buf.cur_line - 1].text);
                }
            }
            0x15 => {
                // Ctrl-U: scroll up
                if !st.buf.lines.is_empty() {
                    let amt = if explicit_count { eff_count } else { st.opts.scroll };
                    st.buf.cur_line = st.buf.cur_line.saturating_sub(amt).max(1);
                    st.buf.cur_col = first_non_blank_col(&st.buf.lines[st.buf.cur_line - 1].text);
                }
            }
            0x06 => {
                // Ctrl-F: page forward
                if !st.buf.lines.is_empty() {
                    let amt = eff_count * st.opts.window.saturating_sub(2).max(1);
                    st.buf.cur_line = (st.buf.cur_line + amt).min(st.buf.lines.len());
                    st.buf.cur_col = first_non_blank_col(&st.buf.lines[st.buf.cur_line - 1].text);
                }
            }
            0x02 => {
                // Ctrl-B: page backward
                if !st.buf.lines.is_empty() {
                    let amt = eff_count * st.opts.window.saturating_sub(2).max(1);
                    st.buf.cur_line = st.buf.cur_line.saturating_sub(amt).max(1);
                    st.buf.cur_col = first_non_blank_col(&st.buf.lines[st.buf.cur_line - 1].text);
                }
            }
            other => {
                let _ = eval_vi_motion(st, sys, other, eff_count, explicit_count, false);
            }
        }
    }

    if let Some(orig) = saved_termios {
        let _ = sys.tcsetattr_fd(0, false, &orig);
    }
}

pub fn run_vi(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let cli = match parse_ex_vi_args(program_name, args, true, sys) {
        Ok(Some(c)) => c,
        Ok(None) => return 0,
        Err(code) => return code,
    };
    if cli.recover && cli.files.is_empty() && cli.tag.is_none() {
        return 0;
    }
    let mut st = match init_ex_vi_state(&cli, sys) {
        Ok(s) => s,
        Err(code) => return code,
    };
    while !st.quit_requested {
        if st.visual_mode {
            run_vi_loop(&mut st, sys);
            if st.switch_to_ex && !st.quit_requested {
                st.switch_to_ex = false;
                st.visual_mode = false;
                continue;
            }
            break;
        } else {
            run_ex_loop(&mut st, sys);
            if st.visual_mode && !st.quit_requested {
                continue;
            }
            break;
        }
    }
    if st.had_error { 1 } else { 0 }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        BlkZoneInfo, FileKind, FileStat, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm,
        SchedUclampAttr, StatFsInfo, SyncMode, SyncStep, TermiosState, TimeoutOutcome, UtsName,
        WatchdogDevInfo,
    };

    /// Thin wrapper over `MockSys` that backs `open_write_target` / `open_create_mode` /
    /// `write_fd` / `close_fd` against `MockSys::files` so write tests work cleanly.
    #[derive(Default)]
    struct TestSys {
        mock: MockSys,
        open_writes: Vec<(i32, Vec<u8>, Vec<u8>, bool)>,
        next_fd: i32,
    }

    impl TestSys {
        fn with_mock(mock: MockSys) -> Self {
            Self {
                mock,
                open_writes: Vec::new(),
                next_fd: 100,
            }
        }
    }

    impl Sys for TestSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.mock.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.mock.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.mock.tty_name(fd) }
        fn link(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.mock.link(o, n) }
        fn unlink(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.unlink(p) }
        fn read_file(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_file(p) }
        fn geteuid(&self) -> u32 { self.mock.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.mock.env_vars() }
        fn env_var(&self, n: &[u8]) -> Option<Vec<u8>> { self.mock.env_var(n) }
        fn uname(&self) -> Result<UtsName, i32> { self.mock.uname() }
        fn sethostname(&mut self, n: &[u8]) -> Result<(), i32> { self.mock.sethostname(n) }
        fn get_niceness(&self) -> Result<i32, i32> { self.mock.get_niceness() }
        fn set_niceness(&mut self, v: i32) -> Result<(), i32> { self.mock.set_niceness(v) }
        fn execvp(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.mock.execvp(f, a) }
        fn nproc(&self, all: bool) -> usize { self.mock.nproc(all) }
        fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.readlink(p) }
        fn lstat_kind(&self, p: &[u8]) -> Result<FileKind, i32> { self.mock.lstat_kind(p) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.mock.getcwd() }
        fn nanosleep(&self, s: u64, ns: u32) -> Result<(), i32> { self.mock.nanosleep(s, ns) }
        fn sync_all(&mut self) { self.mock.sync_all() }
        fn sync_file(&mut self, p: &[u8], m: SyncMode) -> Result<(), (SyncStep, i32)> { self.mock.sync_file(p, m) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.mock.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.mock.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.mock.get_umask() }
        fn mkfifo(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.mkfifo(p, m) }
        fn mknod(&mut self, p: &[u8], km: u32, d: u64) -> Result<(), i32> { self.mock.mknod(p, km, d) }
        fn lchmod(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.lchmod(p, m) }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { self.mock.read_stdin(buf) }
        fn stat(&self, p: &[u8], f: bool) -> Result<FileStat, i32> { self.mock.stat(p, f) }
        fn statfs_namelen(&self, p: &[u8]) -> Result<usize, i32> { self.mock.statfs_namelen(p) }
        fn getuid(&self) -> u32 { self.mock.getuid() }
        fn getgid(&self) -> u32 { self.mock.getgid() }
        fn getegid(&self) -> u32 { self.mock.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.mock.getgroups() }
        fn getrandom(&mut self, b: &mut [u8]) -> Result<(), i32> { self.mock.getrandom(b) }
        fn create_file_excl(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.create_file_excl(p, m) }
        fn mkdir(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.mkdir(p, m) }
        fn rmdir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.rmdir(p) }
        fn open_truncate_target(&mut self, p: &[u8], nc: bool) -> Result<i32, i32> { self.mock.open_truncate_target(p, nc) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.mock.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, sz: i64) -> Result<(), i32> { self.mock.ftruncate_fd(fd, sz) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            if let Some(pos) = self.open_writes.iter().position(|(f, _, _, _)| *f == fd) {
                let (_, path, buf, append) = self.open_writes.remove(pos);
                if append {
                    let entry = self.mock.files.entry(path).or_default();
                    entry.extend_from_slice(&buf);
                } else {
                    self.mock.files.insert(path, buf);
                }
                return Ok(());
            }
            self.mock.close_fd(fd)
        }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.mock.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, p: i32, s: i32) -> Result<(), i32> { self.mock.kill_signal(p, s) }
        fn ignore_signal(&mut self, s: i32) { self.mock.ignore_signal(s) }
        fn open_file_read(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_file_read(p) }
        fn read_fd(&mut self, fd: i32, b: &mut [u8]) -> Result<usize, i32> { self.mock.read_fd(fd, b) }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            self.next_fd += 1;
            let fd = self.next_fd;
            self.open_writes.push((fd, path.to_vec(), Vec::new(), append));
            Ok(fd)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            if let Some((_, _, buf, _)) = self.open_writes.iter_mut().find(|(f, _, _, _)| *f == fd) {
                buf.extend_from_slice(data);
                return Ok(());
            }
            self.mock.write_fd(fd, data)
        }
        fn utimensat_path(&mut self, fd: Option<i32>, p: Option<&[u8]>, t: Option<[(i64, i64); 2]>, nd: bool) -> Result<(), i32> { self.mock.utimensat_path(fd, p, t, nd) }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_boottime_timespec() }
        fn chroot_dir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.chroot_dir(p) }
        fn chdir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.chdir(p) }
        fn setuid(&mut self, u: u32) -> Result<(), i32> { self.mock.setuid(u) }
        fn setgid(&mut self, g: u32) -> Result<(), i32> { self.mock.setgid(g) }
        fn setgroups(&mut self, g: &[u32]) -> Result<(), i32> { self.mock.setgroups(g) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, o: i64) -> Result<i64, i32> { self.mock.lseek_set(fd, o) }
        fn stdout_is_append(&self) -> bool { self.mock.stdout_is_append() }
        fn run_with_timeout(&mut self, c: &[u8], a: &[&[u8]], t: Option<(u64, u32)>, ka: Option<(u64, u32)>, ts: i32, fg: bool, vt: Option<&[u8]>, vk: Option<&[u8]>) -> TimeoutOutcome { self.mock.run_with_timeout(c, a, t, ka, ts, fg, vt, vk) }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.mock.linkat_follow(o, n, f) }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> { self.mock.symlink(t, l) }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], nr: bool) -> Result<(), i32> { self.mock.rename_noreplace(o, n, nr) }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.euidaccess(p, m) }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.mock.read_dir(p) }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.mock.open_shred_write(p, f) }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_dir_readonly(p) }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> { self.mock.fsync_fd(fd, d) }
        fn statfs_info(&self, p: &[u8]) -> Result<StatFsInfo, i32> { self.mock.statfs_info(p) }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.chmod_path(p, m) }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.mock.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, sc: &[u8], fe: &[u8], i: &[u8]) -> Result<i32, i32> { self.mock.run_filter_pipe(sc, fe, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.mock.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.mock.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.mock.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.mock.rename_exchange(o, n) }
        fn open_create_mode(&mut self, p: &[u8], m: u32, t: bool, e: bool) -> Result<i32, i32> { self.mock.open_create_mode(p, m, t, e) }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], ds: &[i32], is: &[i32], bs: &[i32]) -> i32 { self.mock.execvp_env_full(f, a, e, ds, is, bs) }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.mock.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, d: bool, s: &TermiosState) -> Result<(), i32> { self.mock.tcsetattr_fd(fd, d, s) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.mock.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> { self.mock.tiocswinsz_fd(fd, r, c) }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.mock.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> { self.mock.reboot_cad(h) }
        fn setpgid_self(&mut self, fg: bool) -> Result<(), (&'static [u8], i32)> { self.mock.setpgid_self(fg) }
        fn setsid_exec(&mut self, ff: bool, wc: bool, c: bool, f: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.mock.setsid_exec(ff, wc, c, f, a) }
        fn open_file_rdwr(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_file_rdwr(p) }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> { self.mock.pread_fd(fd, b, o) }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> { self.mock.fchmod_fd(fd, m) }
        fn pivot_root_paths(&mut self, n: &[u8], p: &[u8]) -> Result<(), i32> { self.mock.pivot_root_paths(n, p) }
        fn blkpg_part(&mut self, fd: i32, o: i32, p: i32, s: i64, l: i64) -> Result<(), i32> { self.mock.blkpg_part(fd, o, p, s, l) }
        fn fsfreeze_fd(&mut self, fd: i32, f: bool) -> Result<(), i32> { self.mock.fsfreeze_fd(fd, f) }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> { self.mock.getpriority_who(w, who) }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> { self.mock.setpriority_who(w, who, p) }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> { self.mock.ioprio_get(w, who) }
        fn ioprio_set(&mut self, w: i32, who: i32, i: i32) -> Result<(), i32> { self.mock.ioprio_set(w, who, i) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.mock.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.mock.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.mock.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.mock.cleanup_old_root_if_initramfs(cfd) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.mock.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.mock.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, rm: i32, bmaj: u64, bmin: u64) -> Result<(u64, u64), i32> { self.mock.raw_ioctl(fd, s, rm, bmaj, bmin) }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.mock.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> { self.mock.floppy_format_beg_end(fd, b) }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> { self.mock.floppy_format_track(fd, h, t) }
        fn getpid(&self) -> i32 { self.mock.getpid() }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> { self.mock.sched_getaffinity_bytes(p, m) }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> { self.mock.sched_setaffinity_bytes(p, m) }
        fn sched_getattr_pid(&self, p: i32) -> Result<SchedUclampAttr, i32> { self.mock.sched_getattr_pid(p) }
        fn sched_setattr_pid(&mut self, p: i32, a: &SchedUclampAttr) -> Result<(), i32> { self.mock.sched_setattr_pid(p, a) }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> { self.mock.pidfd_open_pid(p) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.mock.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, pfd: i32, c: u64) -> Result<i32, i32> { self.mock.pidfd_ns_ioctl(pfd, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, ns: i64) -> Result<i32, (&'static [u8], i32)> { self.mock.timerfd_open_monotonic(s, ns) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.mock.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, ep: i32, fd: i32, t: u64) -> Result<(), i32> { self.mock.epoll_add_in(ep, fd, t) }
        fn epoll_del_fd(&mut self, ep: i32, fd: i32) -> Result<(), i32> { self.mock.epoll_del_fd(ep, fd) }
        fn epoll_wait_one(&mut self, ep: i32) -> Result<u64, i32> { self.mock.epoll_wait_one(ep) }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> { self.mock.sysv_shmget(k, s, f) }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> { self.mock.sysv_msgget(k, f) }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> { self.mock.sysv_semget(k, n, f) }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> { self.mock.posix_mq_create(n, m) }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.swapoff_path(p) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, s: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_setsz(fd, s) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.mock.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.mock.open_blkdiscard_fd(p, f) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.mock.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> { self.mock.blkdev_discard_range(fd, a, s, l) }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_tunelp_fd(p) }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> { self.mock.ioctl_int_out(fd, r, i) }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> { self.mock.ioctl_val(fd, r, v) }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> { self.mock.faccessat_nofollow(p) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.mock.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, e: &[u8], a: &[u8], f: &[u8]) -> Result<i32, i32> { self.mock.run_editor_wait(e, a, f) }
        fn run_pty_replay(&mut self, s: &[u8], c: Option<&[u8]>, e: bool, st: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.mock.run_pty_replay(s, c, e, st) }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> { self.mock.prctl_sched_core(c, p, s) }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_wr_only_existing(p) }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_tty_wr_nonblock(p) }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_zcat_file(p) }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> { self.mock.set_stdin_nonblock(e, r) }
        fn blkpr_ioctl(&mut self, fd: i32, c: u8, k: u64, o: u64, pt: u32, f: u32) -> Result<i32, i32> { self.mock.blkpr_ioctl(fd, c, k, o, pt, f) }
        fn ldattach_run(&mut self, d: &[u8], ld: i32, sp: i32, b: u8, pa: u8, st: u8, si: u32, ci: u32, i: Option<&[u8]>, ps: u32, gm: u32, db: bool, pn: &[u8]) -> Result<(), (u8, i32)> { self.mock.ldattach_run(d, ld, sp, b, pa, st, si, ci, i, ps, gm, db, pn) }
        fn open_ro_flags(&mut self, p: &[u8], nb: bool) -> Result<i32, i32> { self.mock.open_ro_flags(p, nb) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, k: u8, iv: i64, np: bool) -> Result<u64, i32> { self.mock.blockdev_ioctl_typed(fd, ioc, k, iv, np) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.mock.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], mk: u8) -> Result<(i32, u8), i32> { self.mock.open_flock_file(p, mk) }
        fn acquire_file_lock(&mut self, fd: i32, o: bool, op: i32, nb: bool, st: i64, l: i64, t: Option<(i64, i64)>) -> Result<(), i32> { self.mock.acquire_file_lock(fd, o, op, nb, st, l, t) }
        fn fork_exec_wait_flock(&mut self, cf: Option<i32>, c: &[u8], a: &[&[u8]], p: &[u8]) -> Result<i32, i32> { self.mock.fork_exec_wait_flock(cf, c, a, p) }
        fn page_size(&self) -> usize { self.mock.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.mock.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, pm: bool) -> Result<(), i32> { self.mock.fallocate_fd(fd, m, o, l, pm) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.mock.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.mock.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, fs: u64, ps: usize) -> Result<u64, (u8, i32)> { self.mock.mincore_resident_pages(fd, fs, ps) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.mock.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.mock.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, pol: i32, pr: i32) -> Result<(), i32> { self.mock.sched_setscheduler_pid(p, pol, pr) }
        fn open_rfkill(&mut self, r: bool, n: bool) -> Result<i32, (u8, i32)> { self.mock.open_rfkill(r, n) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.mock.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.mock.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, nz: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.mock.blkzone_report_ioctl(fd, s, nz) }
        fn blkzone_range_ioctl(&mut self, fd: i32, op: u8, s: u64, ns: u64) -> Result<(), i32> { self.mock.blkzone_range_ioctl(fd, op, s, ns) }
        fn sysv_ipc_rmid(&mut self, k: u8, id: i32) -> Result<(), i32> { self.mock.sysv_ipc_rmid(k, id) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.mock.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, i: i32) -> Result<(i32, i32), i32> { self.mock.sysv_ipc_stat_id(k, i) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.mock.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, m: u64) -> Result<u64, i32> { self.mock.fitrim_ioctl(fd, s, l, m) }
        fn prlimit64_call(&mut self, p: i32, r: i32, nl: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.mock.prlimit64_call(p, r, nl) }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.mock.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.mock.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &RtcDateTime) -> Result<(), i32> { self.mock.rtc_wkalm_set(fd, e, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, a: bool) -> Result<(), i32> { self.mock.rtc_alarm_set(fd, dt, a) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.mock.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.mock.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, pt: i32) -> Result<i32, i32> { self.mock.wdctl_set_pretimeout(fd, pt) }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> { self.mock.wdctl_set_options(fd, f) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.mock.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.mock.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, pfd: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.mock.pidfd_send_sig(pfd, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.mock.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.mock.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, id: i32, c: i32) -> Result<(i32, [u8; 256]), i32> { self.mock.sysv_ipc_ctl_buf(k, id, c) }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_gettime_id(c) }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_getres_id(c) }
        fn unix_stream_call_uuidd(&mut self, sp: &[u8], r: &[u8], mr: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.mock.unix_stream_call_uuidd(sp, r, mr) }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> { self.mock.tioclinux_ioctl(fd, a) }
        fn klogctl_call(&mut self, st: i32, l: i32) -> Result<i32, i32> { self.mock.klogctl_call(st, l) }
        fn unix_socket_connect(&mut self, sp: &[u8], sm: u8) -> Result<i32, i32> { self.mock.unix_socket_connect(sp, sm) }
        fn setns_fd(&mut self, fd: i32, nt: i32) -> Result<(), i32> { self.mock.setns_fd(fd, nt) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.mock.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, f: &[u8], a: &[&[u8]], e: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.mock.fork_exec_wait_ns(f, a, e) }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> { self.mock.prctl_op(o, a2, a3, a4, a5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.mock.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresgid_ids(r, e, s) }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> { self.mock.capget_v3(p) }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> { self.mock.capset_v3(d) }
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], ft: Option<&[u8]>, f: u64, d: Option<&[u8]>) -> Result<(), i32> { self.mock.mount_fs(s, t, ft, f, d) }
        fn klogctl_read_buf(&mut self, st: i32, b: &mut [u8]) -> Result<usize, i32> { self.mock.klogctl_read_buf(st, b) }
        fn swapon_path(&mut self, p: &[u8], sf: i32) -> Result<(), i32> { self.mock.swapon_path(p, sf) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.mock.unshare_flags(f) }
        fn run_pty_script(&mut self, s: &[u8], c: Option<&[u8]>, ea: Option<&[&[u8]]>, e: bool, ofd: Option<i32>, mb: Option<u64>, fl: bool) -> Result<(i32, bool), (&'static [u8], i32)> { self.mock.run_pty_script(s, c, ea, e, ofd, mb, fl) }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> { self.mock.xattr_list(p, f) }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> { self.mock.xattr_get(p, n, f) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, f: bool) -> Result<(), i32> { self.mock.xattr_set(p, n, v, fl, f) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.mock.xattr_remove(p, n, f) }
        fn netlink_dump_routes(&self, fam: u8) -> Result<Vec<NetlinkRoute>, i32> { self.mock.netlink_dump_routes(fam) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], cs: bool, ss: bool) -> Result<(i32, Vec<u8>), i32> { self.mock.fork_exec_capture(f, a, e, cs, ss) }
    }

    #[test]
    fn ed_insert_subst_global_move_copy_undo_write_quit() {
        let mut sys = TestSys::default();
        sys.mock.stdin = b"\
0a
alpha
beta
gamma
.
1i
zero
.
,s/a\\(l\\)pha/A\\1PHA/
g/beta/s/beta/BETA/
2m$
1,2t0
u
w out.txt
q
"
        .to_vec();
        let rc = run_ed(b"ed", &[b"-s"], &mut sys);
        assert_eq!(rc, 0);
        let saved = sys.mock.files.get(b"out.txt".as_slice()).unwrap();
        assert_eq!(saved, b"zero\nBETA\ngamma\nAlPHA\n");
    }

    #[test]
    fn ed_prompt_help_and_dirty_quit() {
        let mut sys = TestSys::default();
        sys.mock.stdin = b"0i\nhello\n.\nH\nq\nq\n".to_vec();
        let rc = run_ed(b"ed", &[b"-p", b": "], &mut sys);
        assert_eq!(rc, 0);
        assert!(sys.mock.stdout.starts_with(b": "));
        assert!(sys.mock.stdout.windows(2).any(|w| w == b"?\n"));
        assert!(sys.mock.stdout.windows(15).any(|w| w == b"buffer modified"));
    }

    #[test]
    fn ed_marks_join_list_number_and_equals() {
        let mut mock = MockSys::default();
        mock.files.insert(b"doc".to_vec(), b"one\ntwo\nthree\n".to_vec());
        mock.stdin = b"2ka\n'an\n1,2j\n1l\n$=\nQ\n".to_vec();
        let mut sys = TestSys::with_mock(mock);
        let rc = run_ed(b"ed", &[b"-", b"doc"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"2\ttwo\nonetwo$\n2\n");
    }

    #[test]
    fn ex_silent_c_subst_and_wq() {
        let mut mock = MockSys::default();
        mock.files.insert(b"f.txt".to_vec(), b"foo 1\nfoo 2\nbar 3\n".to_vec());
        let mut sys = TestSys::with_mock(mock);
        let rc = run_ex(
            b"ex",
            &[b"-s", b"-c", b"%s/foo/baz/g | 3d | wq", b"f.txt"],
            &mut sys,
        );
        assert_eq!(rc, 0);
        assert_eq!(
            sys.mock.files.get(b"f.txt".as_slice()).unwrap(),
            b"baz 1\nbaz 2\n"
        );
    }

    #[test]
    fn ex_yank_put_global_and_stdin_eof() {
        let mut mock = MockSys::default();
        mock.files.insert(b"g.txt".to_vec(), b"keep\ndrop1\ndrop2\n".to_vec());
        mock.stdin = b"1ya a\ng/drop/d\n$pu a\n1,$p\nw\n".to_vec();
        let mut sys = TestSys::with_mock(mock);
        let rc = run_ex(b"ex", &[b"-s", b"g.txt"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"keep\nkeep\n");
        assert_eq!(
            sys.mock.files.get(b"g.txt".as_slice()).unwrap(),
            b"keep\nkeep\n"
        );
    }

    #[test]
    fn vi_c_q_exits_cleanly() {
        let mut sys = TestSys::default();
        let rc = run_vi(b"vi", &[b"-c", b"q"], &mut sys);
        assert_eq!(rc, 0);
    }

    #[test]
    fn vi_keystrokes_edit_and_zz() {
        let mut mock = MockSys::default();
        mock.files.insert(b"notes.txt".to_vec(), b"hello\nworld\n".to_vec());
        mock.stdin = b"jA!\x1bggitest \x1bZZ".to_vec();
        let mut sys = TestSys::with_mock(mock);
        let rc = run_vi(b"vi", &[b"notes.txt"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(
            sys.mock.files.get(b"notes.txt".as_slice()).unwrap(),
            b"test hello\nworld!\n"
        );
    }

    #[test]
    fn vi_dd_yy_p_undo_and_eof() {
        let mut mock = MockSys::default();
        mock.files.insert(b"v.txt".to_vec(), b"one\ntwo\nthree\n".to_vec());
        // Delete line 1, paste below line 2, undo paste, then EOF exits cleanly without ZZ
        mock.stdin = b"ddpu:w\n".to_vec();
        let mut sys = TestSys::with_mock(mock);
        let rc = run_vi(b"vi", &[b"v.txt"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(
            sys.mock.files.get(b"v.txt".as_slice()).unwrap(),
            b"two\nthree\n"
        );
    }

    #[test]
    fn ed_regex_address_subst_repeat_and_append_write() {
        let mut mock = MockSys::default();
        mock.files.insert(b"r.txt".to_vec(), b"cat 1\ndog 2\ncar 3\n".to_vec());
        mock.stdin = b"1;/ca.*/p\n??s/1/9/\n1s|cat|[&]|\n2s/dog/%/\n1W r.txt\nQ\n".to_vec();
        let mut sys = TestSys::with_mock(mock);
        let rc = run_ed(b"ed", &[b"-s", b"r.txt"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"cat 1\ndog 2\ncar 3\n");
        assert_eq!(
            sys.mock.files.get(b"r.txt".as_slice()).unwrap(),
            b"cat 1\ndog 2\ncar 3\n[cat] 9\n"
        );
    }

    #[test]
    fn ex_prefixes_shift_ic_and_next_rewind() {
        let mut mock = MockSys::default();
        mock.files.insert(b"a.txt".to_vec(), b"Hello\nWorld\n".to_vec());
        mock.files.insert(b"b.txt".to_vec(), b"Second\n".to_vec());
        let mut sys = TestSys::with_mock(mock);
        let rc = run_ex(
            b"ex",
            &[
                b"-s",
                b"-c",
                b"set ic sw=2 | %s/hello/hi/ | 1,2> | w | n | p | rew | q!",
                b"a.txt",
                b"b.txt",
            ],
            &mut sys,
        );
        assert_eq!(rc, 0);
        assert_eq!(
            sys.mock.files.get(b"a.txt".as_slice()).unwrap(),
            b"  hi\n  World\n"
        );
    }

    #[test]
    fn vi_motions_open_lines_and_zq() {
        let mut mock = MockSys::default();
        mock.files.insert(b"m.txt".to_vec(), b"  abc def\nxyz\n".to_vec());
        mock.stdin = b"^wDxoNEW\x1bOABOVE\x1bZZ".to_vec();
        let mut sys = TestSys::with_mock(mock);
        let rc = run_vi(b"vi", &[b"m.txt"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(
            sys.mock.files.get(b"m.txt".as_slice()).unwrap(),
            b"  abc\nABOVE\nNEW\nxyz\n"
        );
    }
}
