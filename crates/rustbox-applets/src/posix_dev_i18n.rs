// SPDX-License-Identifier: GPL-3.0-or-later

//! POSIX.1-2024 development analysis & internationalization utilities:
//! `ctags`, `cflow`, `cxref`, `gencat`, `xgettext`, `msgfmt`, `gettext`, and `ngettext`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, read_input_or_stdin,
    write_stdout_checked,
};

// ============================================================================
// Shared byte, path, numeric, and I/O helpers
// ============================================================================

fn emit_diag(sys: &mut dyn Sys, program_name: &[u8], errno: Option<i32>, msg: &[u8]) {
    let formatted = format_error(program_name, errno, msg);
    emit_stderr(sys, &formatted);
}

fn write_all_file(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = match sys.open_write_target(path, false) {
        Ok(fd) => fd,
        Err(_) => sys.open_create_mode(path, 0o666, true, false)?,
    };
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + 65536).min(data.len());
        if let Err(e) = sys.write_fd(fd, &data[offset..end]) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
        offset = end;
    }
    let _ = sys.close_fd(fd);
    Ok(())
}

fn write_output_target(
    sys: &mut dyn Sys,
    program_name: &[u8],
    target: &[u8],
    data: &[u8],
) -> Result<(), i32> {
    if target == b"-" {
        write_stdout_checked(sys, program_name, data, 1)
    } else if let Err(errno) = write_all_file(sys, target, data) {
        let mut msg = Vec::from(target);
        msg.extend_from_slice(b": cannot write file");
        emit_diag(sys, program_name, Some(errno), &msg);
        Err(1)
    } else {
        Ok(())
    }
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn trim_horiz_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn join_path(dir: &[u8], file: &[u8]) -> Vec<u8> {
    if dir.is_empty() || file.starts_with(b"/") {
        return file.to_vec();
    }
    let mut out = Vec::with_capacity(dir.len() + 1 + file.len());
    out.extend_from_slice(dir);
    if !dir.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(file);
    out
}

fn dirname_bytes(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(0) => b"/",
        Some(pos) => &path[..pos],
        None => b"",
    }
}

fn read_with_search_dirs(
    path: &[u8],
    dirs: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    if path == b"-" {
        return Ok((b"-".to_vec(), read_all_stdin(sys)?));
    }
    match sys.read_file(path) {
        Ok(data) => Ok((path.to_vec(), data)),
        Err(first_err) => {
            if !path.starts_with(b"/") {
                for dir in dirs {
                    let candidate = join_path(dir, path);
                    if let Ok(data) = sys.read_file(&candidate) {
                        return Ok((candidate, data));
                    }
                }
            }
            Err(first_err)
        }
    }
}

fn parse_u64_ascii(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_i64_ascii(bytes: &[u8]) -> Option<i64> {
    let s = trim_ascii_ws(bytes);
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if s[0] == b'-' {
        (true, &s[1..])
    } else if s[0] == b'+' {
        (false, &s[1..])
    } else {
        (false, s)
    };
    let mag = parse_u64_ascii(rest)?;
    if neg {
        if mag == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            i64::try_from(mag).ok().map(|v| -v)
        }
    } else {
        i64::try_from(mag).ok()
    }
}

fn parse_usize_ascii(bytes: &[u8]) -> Option<usize> {
    let val = parse_u64_ascii(bytes)?;
    usize::try_from(val).ok()
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn split_lines_raw(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        if data[i] == b'\n' {
            let mut end = i;
            if end > start && data[end - 1] == b'\r' {
                end -= 1;
            }
            lines.push(&data[start..end]);
            start = i + 1;
        }
        i += 1;
    }
    if start < data.len() {
        let mut end = data.len();
        if end > start && data[end - 1] == b'\r' {
            end -= 1;
        }
        lines.push(&data[start..end]);
    }
    lines
}

fn push_utf8_codepoint(out: &mut Vec<u8>, cp: u32) {
    if let Some(ch) = char::from_u32(cp) {
        let mut buf = [0u8; 4];
        let encoded = ch.encode_utf8(&mut buf);
        out.extend_from_slice(encoded.as_bytes());
    }
}

/// Unescape ISO C escape sequences. Returns `(bytes, halted_at_backslash_c)`.
fn unescape_c_bytes(raw: &[u8], allow_backslash_c: bool) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        if i + 1 >= raw.len() {
            out.push(b'\\');
            break;
        }
        let esc = raw[i + 1];
        if allow_backslash_c && esc == b'c' {
            return (out, true);
        }
        match esc {
            b'a' => {
                out.push(0x07);
                i += 2;
            }
            b'b' => {
                out.push(0x08);
                i += 2;
            }
            b'f' => {
                out.push(0x0c);
                i += 2;
            }
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            b'v' => {
                out.push(0x0b);
                i += 2;
            }
            b'\\' => {
                out.push(b'\\');
                i += 2;
            }
            b'\'' => {
                out.push(b'\'');
                i += 2;
            }
            b'"' => {
                out.push(b'"');
                i += 2;
            }
            b'?' => {
                out.push(b'?');
                i += 2;
            }
            b'0'..=b'7' => {
                let mut val = u32::from(esc - b'0');
                let mut j = i + 2;
                let mut count = 1usize;
                while j < raw.len() && count < 3 && (b'0'..=b'7').contains(&raw[j]) {
                    val = (val << 3) | u32::from(raw[j] - b'0');
                    j += 1;
                    count += 1;
                }
                out.push((val & 0xff) as u8);
                i = j;
            }
            b'x' => {
                let mut j = i + 2;
                let mut val = 0u32;
                let mut digits = 0usize;
                while j < raw.len() && raw[j].is_ascii_hexdigit() {
                    let d = match raw[j] {
                        b'0'..=b'9' => u32::from(raw[j] - b'0'),
                        b'a'..=b'f' => u32::from(raw[j] - b'a' + 10),
                        b'A'..=b'F' => u32::from(raw[j] - b'A' + 10),
                        _ => 0,
                    };
                    val = (val << 4) | d;
                    j += 1;
                    digits += 1;
                }
                if digits > 0 {
                    out.push((val & 0xff) as u8);
                    i = j;
                } else {
                    out.push(b'\\');
                    out.push(b'x');
                    i += 2;
                }
            }
            b'u' | b'U' => {
                let expected = if esc == b'u' { 4 } else { 8 };
                if i + 2 + expected <= raw.len() {
                    let mut cp = 0u32;
                    let mut ok = true;
                    for &h in &raw[i + 2..i + 2 + expected] {
                        let d = match h {
                            b'0'..=b'9' => u32::from(h - b'0'),
                            b'a'..=b'f' => u32::from(h - b'a' + 10),
                            b'A'..=b'F' => u32::from(h - b'A' + 10),
                            _ => {
                                ok = false;
                                break;
                            }
                        };
                        cp = (cp << 4) | d;
                    }
                    if ok {
                        push_utf8_codepoint(&mut out, cp);
                        i += 2 + expected;
                        continue;
                    }
                }
                out.push(b'\\');
                out.push(esc);
                i += 2;
            }
            b'\n' => {
                i += 2;
            }
            b'\r' => {
                if i + 2 < raw.len() && raw[i + 2] == b'\n' {
                    i += 3;
                } else {
                    out.push(b'\r');
                    i += 2;
                }
            }
            other => {
                out.push(b'\\');
                out.push(other);
                i += 2;
            }
        }
    }
    (out, false)
}

fn push_po_escaped(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for &b in bytes {
        match b {
            b'\\' => out.extend_from_slice(br"\\"),
            b'"' => out.extend_from_slice(br#"\""#),
            0x07 => out.extend_from_slice(br"\a"),
            0x08 => out.extend_from_slice(br"\b"),
            b'\t' => out.extend_from_slice(br"\t"),
            b'\n' => out.extend_from_slice(br"\n"),
            0x0b => out.extend_from_slice(br"\v"),
            0x0c => out.extend_from_slice(br"\f"),
            b'\r' => out.extend_from_slice(br"\r"),
            0x00..=0x1f | 0x7f => {
                out.push(b'\\');
                out.push(b'0' + (b >> 6));
                out.push(b'0' + ((b >> 3) & 7));
                out.push(b'0' + (b & 7));
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn is_c_keyword(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"auto"
            | b"break"
            | b"case"
            | b"char"
            | b"const"
            | b"continue"
            | b"default"
            | b"do"
            | b"double"
            | b"else"
            | b"enum"
            | b"extern"
            | b"float"
            | b"for"
            | b"goto"
            | b"if"
            | b"inline"
            | b"int"
            | b"long"
            | b"register"
            | b"restrict"
            | b"return"
            | b"short"
            | b"signed"
            | b"sizeof"
            | b"static"
            | b"struct"
            | b"switch"
            | b"typedef"
            | b"union"
            | b"unsigned"
            | b"void"
            | b"volatile"
            | b"while"
            | b"_Alignas"
            | b"_Alignof"
            | b"_Atomic"
            | b"_Bool"
            | b"_Complex"
            | b"_Generic"
            | b"_Imaginary"
            | b"_Noreturn"
            | b"_Static_assert"
            | b"_Thread_local"
            | b"typeof"
            | b"typeof_unqual"
            | b"alignas"
            | b"alignof"
            | b"bool"
            | b"constexpr"
            | b"false"
            | b"true"
            | b"nullptr"
            | b"static_assert"
            | b"thread_local"
            | b"__attribute__"
            | b"__extension__"
            | b"__inline"
            | b"__inline__"
            | b"__restrict"
            | b"__restrict__"
            | b"__typeof__"
            | b"__asm__"
            | b"asm"
    )
}

fn is_c_type_qualifier_or_storage(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"auto"
            | b"char"
            | b"const"
            | b"double"
            | b"enum"
            | b"extern"
            | b"float"
            | b"inline"
            | b"int"
            | b"long"
            | b"register"
            | b"restrict"
            | b"short"
            | b"signed"
            | b"static"
            | b"struct"
            | b"typedef"
            | b"union"
            | b"unsigned"
            | b"void"
            | b"volatile"
            | b"_Atomic"
            | b"_Bool"
            | b"_Complex"
            | b"_Imaginary"
            | b"_Noreturn"
            | b"_Thread_local"
            | b"bool"
            | b"constexpr"
            | b"thread_local"
            | b"__inline"
            | b"__inline__"
            | b"__restrict"
            | b"__restrict__"
    )
}

// ============================================================================
// Shared C Lexer & Light Preprocessor
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum CTokKind {
    Ident(Vec<u8>),
    StringLit(Vec<u8>),
    Punct(u8),
    Arrow,
    Number,
    CharLit,
    Preproc {
        directive: Vec<u8>,
        rest: Vec<u8>,
        defined_name: Option<Vec<u8>>,
        is_macro_with_args: bool,
    },
}

#[derive(Clone, Debug)]
struct CTok {
    kind: CTokKind,
    line: usize,
    preceding_comments: Vec<Vec<u8>>,
}

fn tokenize_c(data: &[u8]) -> Vec<CTok> {
    let mut toks = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut at_line_start = true;
    let mut pending_comments: Vec<Vec<u8>> = Vec::new();

    while i < data.len() {
        let b = data[i];

        // Line splice outside strings/directives
        if b == b'\\' && i + 1 < data.len() {
            if data[i + 1] == b'\n' {
                i += 2;
                line += 1;
                continue;
            }
            if data[i + 1] == b'\r' && i + 2 < data.len() && data[i + 2] == b'\n' {
                i += 3;
                line += 1;
                continue;
            }
        }

        if b == b'\n' {
            i += 1;
            line += 1;
            at_line_start = true;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' || b == 0x0b || b == 0x0c {
            i += 1;
            continue;
        }

        // Comments
        if b == b'/' && i + 1 < data.len() && data[i + 1] == b'/' {
            i += 2;
            let mut comment = Vec::new();
            while i < data.len() {
                if data[i] == b'\\' && i + 1 < data.len() && data[i + 1] == b'\n' {
                    i += 2;
                    line += 1;
                    continue;
                }
                if data[i] == b'\n' {
                    break;
                }
                if data[i] != b'\r' {
                    comment.push(data[i]);
                }
                i += 1;
            }
            pending_comments.push(comment);
            continue;
        }
        if b == b'/' && i + 1 < data.len() && data[i + 1] == b'*' {
            i += 2;
            let mut comment = Vec::new();
            while i < data.len() {
                if data[i] == b'*' && i + 1 < data.len() && data[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if data[i] == b'\n' {
                    line += 1;
                }
                if data[i] != b'\r' {
                    comment.push(data[i]);
                }
                i += 1;
            }
            pending_comments.push(comment);
            continue;
        }

        // Preprocessor directive at start of line
        if at_line_start && b == b'#' {
            let start_line = line;
            i += 1;
            let mut raw = Vec::new();
            while i < data.len() {
                if data[i] == b'\\' && i + 1 < data.len() {
                    if data[i + 1] == b'\n' {
                        i += 2;
                        line += 1;
                        raw.push(b' ');
                        continue;
                    }
                    if data[i + 1] == b'\r' && i + 2 < data.len() && data[i + 2] == b'\n' {
                        i += 3;
                        line += 1;
                        raw.push(b' ');
                        continue;
                    }
                }
                if data[i] == b'/' && i + 1 < data.len() && data[i + 1] == b'/' {
                    while i < data.len() && data[i] != b'\n' {
                        i += 1;
                    }
                    break;
                }
                if data[i] == b'/' && i + 1 < data.len() && data[i + 1] == b'*' {
                    i += 2;
                    while i < data.len() {
                        if data[i] == b'*' && i + 1 < data.len() && data[i + 1] == b'/' {
                            i += 2;
                            break;
                        }
                        if data[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                    raw.push(b' ');
                    continue;
                }
                if data[i] == b'\n' {
                    break;
                }
                if data[i] != b'\r' {
                    raw.push(data[i]);
                }
                i += 1;
            }
            let trimmed = trim_horiz_ws(&raw);
            let mut pos = 0usize;
            while pos < trimmed.len() && is_ident_cont(trimmed[pos]) {
                pos += 1;
            }
            let directive = trimmed[..pos].to_vec();
            let rest = trim_horiz_ws(&trimmed[pos..]).to_vec();
            let (defined_name, is_macro_with_args) = if directive == b"define" {
                let mut npos = 0usize;
                if !rest.is_empty() && is_ident_start(rest[0]) {
                    while npos < rest.len() && is_ident_cont(rest[npos]) {
                        npos += 1;
                    }
                }
                if npos > 0 {
                    let with_args = npos < rest.len() && rest[npos] == b'(';
                    (Some(rest[..npos].to_vec()), with_args)
                } else {
                    (None, false)
                }
            } else {
                (None, false)
            };
            toks.push(CTok {
                kind: CTokKind::Preproc {
                    directive,
                    rest,
                    defined_name,
                    is_macro_with_args,
                },
                line: start_line,
                preceding_comments: core::mem::take(&mut pending_comments),
            });
            at_line_start = false;
            continue;
        }

        at_line_start = false;

        // Wide/UTF string literal prefixes: L"...", u8"...", u"...", U"..."
        let str_prefix_len = if (b == b'L' || b == b'u' || b == b'U')
            && i + 1 < data.len()
            && data[i + 1] == b'"'
        {
            1
        } else if b == b'u' && i + 2 < data.len() && data[i + 1] == b'8' && data[i + 2] == b'"' {
            2
        } else {
            0
        };

        if b == b'"' || str_prefix_len > 0 {
            let start_line = line;
            i += str_prefix_len + 1;
            let mut raw = Vec::new();
            while i < data.len() {
                if data[i] == b'\\' && i + 1 < data.len() {
                    if data[i + 1] == b'\n' {
                        i += 2;
                        line += 1;
                        continue;
                    }
                    if data[i + 1] == b'\r' && i + 2 < data.len() && data[i + 2] == b'\n' {
                        i += 3;
                        line += 1;
                        continue;
                    }
                    raw.push(data[i]);
                    raw.push(data[i + 1]);
                    if data[i + 1] == b'\n' {
                        line += 1;
                    }
                    i += 2;
                    continue;
                }
                if data[i] == b'"' {
                    i += 1;
                    break;
                }
                if data[i] == b'\n' {
                    line += 1;
                }
                raw.push(data[i]);
                i += 1;
            }
            let (unescaped, _) = unescape_c_bytes(&raw, false);
            toks.push(CTok {
                kind: CTokKind::StringLit(unescaped),
                line: start_line,
                preceding_comments: core::mem::take(&mut pending_comments),
            });
            continue;
        }

        // Char literal (including L'...', u'...', U'...')
        let char_prefix_len = if (b == b'L' || b == b'u' || b == b'U')
            && i + 1 < data.len()
            && data[i + 1] == b'\''
        {
            1
        } else {
            0
        };
        if b == b'\'' || char_prefix_len > 0 {
            let start_line = line;
            i += char_prefix_len + 1;
            while i < data.len() {
                if data[i] == b'\\' && i + 1 < data.len() {
                    if data[i + 1] == b'\n' {
                        line += 1;
                    }
                    i += 2;
                    continue;
                }
                if data[i] == b'\'' {
                    i += 1;
                    break;
                }
                if data[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            toks.push(CTok {
                kind: CTokKind::CharLit,
                line: start_line,
                preceding_comments: core::mem::take(&mut pending_comments),
            });
            continue;
        }

        // Identifier
        if is_ident_start(b) {
            let start_line = line;
            let start = i;
            i += 1;
            while i < data.len() && is_ident_cont(data[i]) {
                i += 1;
            }
            toks.push(CTok {
                kind: CTokKind::Ident(data[start..i].to_vec()),
                line: start_line,
                preceding_comments: core::mem::take(&mut pending_comments),
            });
            continue;
        }

        // Number
        if b.is_ascii_digit() || (b == b'.' && i + 1 < data.len() && data[i + 1].is_ascii_digit()) {
            let start_line = line;
            while i < data.len()
                && (data[i].is_ascii_alphanumeric() || data[i] == b'_' || data[i] == b'.')
            {
                if (data[i] == b'e' || data[i] == b'E' || data[i] == b'p' || data[i] == b'P')
                    && i + 1 < data.len()
                    && (data[i + 1] == b'+' || data[i + 1] == b'-')
                {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            toks.push(CTok {
                kind: CTokKind::Number,
                line: start_line,
                preceding_comments: core::mem::take(&mut pending_comments),
            });
            continue;
        }

        // Arrow ->
        if b == b'-' && i + 1 < data.len() && data[i + 1] == b'>' {
            toks.push(CTok {
                kind: CTokKind::Arrow,
                line,
                preceding_comments: core::mem::take(&mut pending_comments),
            });
            i += 2;
            continue;
        }

        toks.push(CTok {
            kind: CTokKind::Punct(b),
            line,
            preceding_comments: core::mem::take(&mut pending_comments),
        });
        i += 1;
    }

    toks
}

#[derive(Clone, Debug)]
struct PreprocOpts {
    defines: BTreeMap<Vec<u8>, Vec<u8>>,
    includes: Vec<Vec<u8>>,
}

impl PreprocOpts {
    fn new() -> Self {
        Self {
            defines: BTreeMap::new(),
            includes: Vec::new(),
        }
    }

    fn apply_define(&mut self, spec: &[u8]) {
        if let Some(eq) = spec.iter().position(|&b| b == b'=') {
            let name = trim_ascii_ws(&spec[..eq]);
            if !name.is_empty() {
                self.defines.insert(name.to_vec(), spec[eq + 1..].to_vec());
            }
        } else {
            let name = trim_ascii_ws(spec);
            if !name.is_empty() {
                self.defines.insert(name.to_vec(), b"1".to_vec());
            }
        }
    }

    fn apply_undef(&mut self, name: &[u8]) {
        self.defines.remove(trim_ascii_ws(name));
    }
}

fn eval_simple_ifdef_cond(directive: &[u8], rest: &[u8], defines: &BTreeMap<Vec<u8>, Vec<u8>>) -> bool {
    let first_ident = {
        let mut s = trim_horiz_ws(rest);
        if s.starts_with(b"defined") {
            s = trim_horiz_ws(&s[7..]);
            if s.starts_with(b"(") {
                s = trim_horiz_ws(&s[1..]);
            }
        }
        let mut end = 0usize;
        while end < s.len() && is_ident_cont(s[end]) {
            end += 1;
        }
        &s[..end]
    };

    if directive == b"ifdef" {
        !first_ident.is_empty() && defines.contains_key(first_ident)
    } else if directive == b"ifndef" {
        first_ident.is_empty() || !defines.contains_key(first_ident)
    } else if directive == b"if" {
        let t = trim_horiz_ws(rest);
        if t == b"0" {
            false
        } else if t == b"1" {
            true
        } else if let Some(after_bang) = t.strip_prefix(b"!defined") {
            let mut s = trim_horiz_ws(after_bang);
            if s.starts_with(b"(") {
                s = trim_horiz_ws(&s[1..]);
            }
            let mut end = 0usize;
            while end < s.len() && is_ident_cont(s[end]) {
                end += 1;
            }
            !defines.contains_key(&s[..end])
        } else if let Some(after_def) = t.strip_prefix(b"defined") {
            let mut s = trim_horiz_ws(after_def);
            if s.starts_with(b"(") {
                s = trim_horiz_ws(&s[1..]);
            }
            let mut end = 0usize;
            while end < s.len() && is_ident_cont(s[end]) {
                end += 1;
            }
            defines.contains_key(&s[..end])
        } else {
            true
        }
    } else {
        true
    }
}

fn find_matching_paren(toks: &[CTok], open_idx: usize) -> Option<usize> {
    if open_idx >= toks.len() || toks[open_idx].kind != CTokKind::Punct(b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < toks.len() {
        match toks[i].kind {
            CTokKind::Punct(b'(') => depth += 1,
            CTokKind::Punct(b')') => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn find_matching_brace(toks: &[CTok], open_idx: usize) -> Option<usize> {
    if open_idx >= toks.len() || toks[open_idx].kind != CTokKind::Punct(b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < toks.len() {
        match toks[i].kind {
            CTokKind::Punct(b'{') => depth += 1,
            CTokKind::Punct(b'}') => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Skip optional `__attribute__((...))` or `asm(...)` after a function declarator's `)`.
fn skip_post_paren_attrs(toks: &[CTok], mut idx: usize) -> usize {
    while idx < toks.len() {
        if let CTokKind::Ident(ref id) = toks[idx].kind {
            if id == b"__attribute__" || id == b"__asm__" || id == b"asm" {
                idx += 1;
                if idx < toks.len() && toks[idx].kind == CTokKind::Punct(b'(') {
                    if let Some(close) = find_matching_paren(toks, idx) {
                        idx = close + 1;
                        continue;
                    }
                }
            } else if id == b"const" || id == b"volatile" || id == b"restrict" || id == b"noexcept" {
                idx += 1;
                continue;
            }
        }
        break;
    }
    idx
}

/// Check if `toks[open_paren_idx..]` looks like a K&R / ANSI function definition header ending in `{`.
/// Returns `Some(open_brace_idx)` if so.
fn detect_func_def_brace(toks: &[CTok], close_paren_idx: usize) -> Option<usize> {
    let mut j = skip_post_paren_attrs(toks, close_paren_idx + 1);
    if j >= toks.len() {
        return None;
    }
    match toks[j].kind {
        CTokKind::Punct(b'{') => return Some(j),
        // Prototype, variable decl, or initializer: never a function definition
        CTokKind::Punct(b';') | CTokKind::Punct(b'=') | CTokKind::Punct(b',') => return None,
        _ => {}
    }
    // K&R parameter declarations before `{`: sequence of declarations ending with `;` then `{`
    let mut steps = 0usize;
    while j < toks.len() && steps < 256 {
        match toks[j].kind {
            CTokKind::Punct(b'{') => return Some(j),
            CTokKind::Punct(b';') => {
                j += 1;
                if j < toks.len() && toks[j].kind == CTokKind::Punct(b'{') {
                    return Some(j);
                }
                continue;
            }
            CTokKind::Punct(b'=')
            | CTokKind::Punct(b'(')
            | CTokKind::Punct(b'}')
            | CTokKind::Preproc { .. } => return None,
            _ => {}
        }
        j += 1;
        steps += 1;
    }
    None
}

fn format_type_tokens(toks: &[CTok]) -> Vec<u8> {
    let mut out = Vec::new();
    for t in toks {
        let part: &[u8] = match &t.kind {
            CTokKind::Ident(id) => {
                if id == b"static" || id == b"extern" || id == b"inline" || id == b"__inline" || id == b"__inline__" {
                    continue;
                }
                id.as_slice()
            }
            CTokKind::Punct(b'*') => b"*",
            _ => continue,
        };
        if !out.is_empty() && part != b"*" {
            out.push(b' ');
        } else if !out.is_empty() && part == b"*" && !out.ends_with(b"*") {
            out.push(b' ');
        }
        out.extend_from_slice(part);
    }
    if out.is_empty() {
        b"int".to_vec()
    } else {
        out
    }
}

// ============================================================================
// 1. ctags
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct TagEntry {
    ident: Vec<u8>,
    file: Vec<u8>,
    line: usize,
    line_text: Vec<u8>,
    ex_cmd: Vec<u8>,
}

fn escape_vi_search(line_text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line_text.len() + 6);
    out.extend_from_slice(b"/^");
    for &b in line_text {
        if b == b'\\' || b == b'/' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.extend_from_slice(b"$/");
    out
}

fn extract_ctags_from_file(file: &[u8], data: &[u8]) -> Vec<TagEntry> {
    let lines = split_lines_raw(data);
    let toks = tokenize_c(data);
    let mut tags = Vec::new();

    let push_tag = |tags: &mut Vec<TagEntry>, ident: Vec<u8>, line_num: usize| {
        if ident.is_empty() || is_c_keyword(&ident) {
            return;
        }
        let line_text = lines
            .get(line_num.saturating_sub(1))
            .copied()
            .unwrap_or(b"")
            .to_vec();
        let ex_cmd = escape_vi_search(&line_text);
        tags.push(TagEntry {
            ident,
            file: file.to_vec(),
            line: line_num,
            line_text,
            ex_cmd,
        });
    };

    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut stmt_start = 0usize;

    while i < toks.len() {
        match &toks[i].kind {
            CTokKind::Preproc {
                directive,
                defined_name,
                ..
            } => {
                if directive == b"define" {
                    if let Some(name) = defined_name {
                        push_tag(&mut tags, name.clone(), toks[i].line);
                    }
                }
                i += 1;
                if brace_depth == 0 {
                    stmt_start = i;
                }
            }
            CTokKind::Punct(b'{') => {
                brace_depth += 1;
                i += 1;
            }
            CTokKind::Punct(b'}') => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
                if brace_depth == 0 {
                    // Wait: could be `typedef struct { ... } Name;` or `struct Foo { ... } var;`
                    // Keep stmt_start if previous statement started with typedef!
                    let is_typedef_stmt = stmt_start < toks.len()
                        && matches!(&toks[stmt_start].kind, CTokKind::Ident(id) if id == b"typedef");
                    if !is_typedef_stmt {
                        stmt_start = i;
                    }
                }
            }
            CTokKind::Punct(b';') => {
                if brace_depth == 0 {
                    // Check if statement was a `typedef ... Name;`
                    if stmt_start < i
                        && matches!(&toks[stmt_start].kind, CTokKind::Ident(id) if id == b"typedef")
                    {
                        if let Some((name, line_num)) = extract_typedef_name(&toks[stmt_start..i]) {
                            push_tag(&mut tags, name, line_num);
                        }
                    }
                    i += 1;
                    stmt_start = i;
                } else {
                    i += 1;
                }
            }
            CTokKind::Ident(id) if brace_depth == 0 && (id == b"struct" || id == b"union" || id == b"enum") => {
                if i + 2 < toks.len() {
                    if let CTokKind::Ident(ref tag_name) = toks[i + 1].kind {
                        if toks[i + 2].kind == CTokKind::Punct(b'{') {
                            push_tag(&mut tags, tag_name.clone(), toks[i + 1].line);
                        }
                    }
                }
                i += 1;
            }
            CTokKind::Ident(id) if brace_depth == 0 && !is_c_keyword(id) => {
                // Check if this identifier is followed by `(` and then `{` (top-level function definition)
                if i + 1 < toks.len() && toks[i + 1].kind == CTokKind::Punct(b'(') {
                    let is_typedef_stmt = stmt_start < toks.len()
                        && matches!(&toks[stmt_start].kind, CTokKind::Ident(tid) if tid == b"typedef");
                    if !is_typedef_stmt {
                        if let Some(close_p) = find_matching_paren(&toks, i + 1) {
                            if let Some(open_b) = detect_func_def_brace(&toks, close_p) {
                                push_tag(&mut tags, id.clone(), toks[i].line);
                                if let Some(close_b) = find_matching_brace(&toks, open_b) {
                                    i = close_b + 1;
                                    stmt_start = i;
                                    continue;
                                }
                            }
                        }
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    tags
}

fn extract_typedef_name(stmt: &[CTok]) -> Option<(Vec<u8>, usize)> {
    // Strip array brackets at the end: `typedef int arr[10];`
    let mut end = stmt.len();
    while end >= 2 && stmt[end - 1].kind == CTokKind::Punct(b']') {
        let mut depth = 0usize;
        let mut k = end - 1;
        let mut found = false;
        loop {
            match stmt[k].kind {
                CTokKind::Punct(b']') => depth += 1,
                CTokKind::Punct(b'[') => {
                    depth -= 1;
                    if depth == 0 {
                        end = k;
                        found = true;
                        break;
                    }
                }
                _ => {}
            }
            if k == 0 {
                break;
            }
            k -= 1;
        }
        if !found {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    // Function pointer typedef: `typedef int (*Callback)(int);`
    if stmt[end - 1].kind == CTokKind::Punct(b')') {
        // Find matching `(` for trailing parameter list
        let mut depth = 0usize;
        let mut k = end - 1;
        let mut param_open = None;
        loop {
            match stmt[k].kind {
                CTokKind::Punct(b')') => depth += 1,
                CTokKind::Punct(b'(') => {
                    depth -= 1;
                    if depth == 0 {
                        param_open = Some(k);
                        break;
                    }
                }
                _ => {}
            }
            if k == 0 {
                break;
            }
            k -= 1;
        }
        if let Some(po) = param_open {
            if po > 0 && stmt[po - 1].kind == CTokKind::Punct(b')') {
                // Inside `(*Name)`
                let mut m = po - 1;
                while m > 0 {
                    if let CTokKind::Ident(ref name) = stmt[m].kind {
                        if !is_c_keyword(name) {
                            return Some((name.clone(), stmt[m].line));
                        }
                    }
                    if stmt[m].kind == CTokKind::Punct(b'(') {
                        break;
                    }
                    m -= 1;
                }
            }
        }
    }
    if let CTokKind::Ident(ref name) = stmt[end - 1].kind {
        if !is_c_keyword(name) {
            return Some((name.clone(), stmt[end - 1].line));
        }
    }
    None
}

fn parse_existing_tags(data: &[u8]) -> Vec<TagEntry> {
    let mut out = Vec::new();
    for line in split_lines_raw(data) {
        if line.is_empty() || line.starts_with(b"!_TAG_") {
            continue;
        }
        let mut parts = line.splitn(3, |&b| b == b'\t');
        let Some(ident) = parts.next() else { continue };
        let Some(file) = parts.next() else { continue };
        let Some(ex_cmd) = parts.next() else { continue };
        if ident.is_empty() || file.is_empty() {
            continue;
        }
        out.push(TagEntry {
            ident: ident.to_vec(),
            file: file.to_vec(),
            line: 0,
            line_text: Vec::new(),
            ex_cmd: ex_cmd.to_vec(),
        });
    }
    out
}

pub fn run_ctags(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 6] = [
        OptSpec { long: "", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
        OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
        OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
        OptSpec { long: "", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut append_mode = false;
    let mut update_mode = false;
    let mut vgrind_mode = false;
    let mut suppress_warn = false;
    let mut index_mode = false;
    let mut tags_file: &[u8] = b"tags";

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let help = b"Usage: ctags [-a] [-f tagsfile] [-u] [-v] [-w] [-x] file...\n";
                return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let ver = b"ctags (rustbox)\n";
                return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => match val as u8 {
                b'a' => append_mode = true,
                b'f' => {
                    if let Some(a) = arg {
                        tags_file = a;
                    }
                }
                b'u' => update_mode = true,
                b'v' => vgrind_mode = true,
                b'w' => suppress_warn = true,
                b'x' => index_mode = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_diag(sys, program_name, None, b"no input files specified");
        return 1;
    }

    let mut all_tags = Vec::new();
    let mut exit_code = 0i32;

    if !index_mode && !vgrind_mode && (append_mode || update_mode) && tags_file != b"-" {
        if let Ok(existing_bytes) = sys.read_file(tags_file) {
            let existing = parse_existing_tags(&existing_bytes);
            for t in existing {
                if update_mode && parsed.operands.iter().any(|&f| f == t.file.as_slice()) {
                    continue;
                }
                all_tags.push(t);
            }
        }
    }

    for &file in &parsed.operands {
        match sys.read_file(file) {
            Ok(data) => {
                let mut file_tags = extract_ctags_from_file(file, &data);
                all_tags.append(&mut file_tags);
            }
            Err(errno) => {
                let mut msg = Vec::from(file);
                msg.extend_from_slice(b": cannot open file");
                emit_diag(sys, program_name, Some(errno), &msg);
                exit_code = 1;
            }
        }
    }

    all_tags.sort_by(|a, b| {
        a.ident
            .cmp(&b.ident)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.ex_cmd.cmp(&b.ex_cmd))
    });

    if !suppress_warn && !index_mode && !vgrind_mode {
        for pair in all_tags.windows(2) {
            if pair[0].ident == pair[1].ident && pair[0].file != pair[1].file {
                let mut msg = Vec::from(b"duplicate entry in files ".as_slice());
                msg.extend_from_slice(&pair[0].file);
                msg.extend_from_slice(b" and ");
                msg.extend_from_slice(&pair[1].file);
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(&pair[0].ident);
                emit_diag(sys, program_name, None, &msg);
            }
        }
    }

    all_tags.dedup_by(|a, b| a.ident == b.ident && a.file == b.file && a.ex_cmd == b.ex_cmd);

    let mut out = Vec::new();
    if index_mode {
        for t in &all_tags {
            out.extend_from_slice(&t.ident);
            out.extend_from_slice(format!(" {} ", t.line).as_bytes());
            out.extend_from_slice(&t.file);
            out.push(b' ');
            out.extend_from_slice(&t.line_text);
            out.push(b'\n');
        }
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
        return exit_code;
    }

    if vgrind_mode {
        for t in &all_tags {
            let page = t.line.saturating_sub(1) / 64 + 1;
            out.extend_from_slice(&t.ident);
            out.push(b' ');
            out.extend_from_slice(&t.file);
            out.extend_from_slice(format!(" {page}\n").as_bytes());
        }
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
        return exit_code;
    }

    for t in &all_tags {
        out.extend_from_slice(&t.ident);
        out.push(b'\t');
        out.extend_from_slice(&t.file);
        out.push(b'\t');
        out.extend_from_slice(&t.ex_cmd);
        out.push(b'\n');
    }

    if write_output_target(sys, program_name, tags_file, &out).is_err() {
        return 1;
    }
    exit_code
}

// ============================================================================
// 2 & 3. Shared C analyzer for cflow and cxref
// ============================================================================

#[derive(Clone, Debug)]
struct CFuncDef {
    name: Vec<u8>,
    ret_type: Vec<u8>,
    file: Vec<u8>,
    line: usize,
    calls: Vec<Vec<u8>>,
    data_refs: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct CVarDef {
    var_type: Vec<u8>,
    file: Vec<u8>,
    line: usize,
}

#[derive(Clone, Debug)]
struct XrefOcc {
    symbol: Vec<u8>,
    file: Vec<u8>,
    func: Vec<u8>,
    line: usize,
    is_def: bool,
}

#[derive(Default)]
struct CAnalysis {
    funcs: BTreeMap<Vec<u8>, CFuncDef>,
    func_order: Vec<Vec<u8>>,
    vars: BTreeMap<Vec<u8>, CVarDef>,
    xrefs: Vec<XrefOcc>,
}

fn strip_leading_storage_and_extract_var(stmt: &[CTok]) -> Option<(Vec<u8>, usize, Vec<u8>)> {
    // At file scope, check a non-function, non-typedef declaration like `int i;` or `static char *p = 0;`
    if stmt.is_empty() {
        return None;
    }
    if matches!(&stmt[0].kind, CTokKind::Ident(id) if id == b"typedef") {
        return None;
    }
    let eq_pos = stmt
        .iter()
        .position(|t| t.kind == CTokKind::Punct(b'='))
        .unwrap_or(stmt.len());
    let head = &stmt[..eq_pos];
    if head.is_empty() {
        return None;
    }
    // Ignore function prototypes (contains `(` before `[` / end, unless `(*fn)`)
    if head.iter().any(|t| t.kind == CTokKind::Punct(b'(')) {
        return None;
    }
    // Ignore bare `struct Foo { ... }` without declarator after `}`
    if head.last().map(|t| t.kind == CTokKind::Punct(b'}')).unwrap_or(false) {
        return None;
    }
    // Strip trailing `[...]`
    let mut end = head.len();
    while end >= 2 && head[end - 1].kind == CTokKind::Punct(b']') {
        let mut depth = 0usize;
        let mut k = end - 1;
        let mut matched = false;
        loop {
            match head[k].kind {
                CTokKind::Punct(b']') => depth += 1,
                CTokKind::Punct(b'[') => {
                    depth -= 1;
                    if depth == 0 {
                        end = k;
                        matched = true;
                        break;
                    }
                }
                _ => {}
            }
            if k == 0 {
                break;
            }
            k -= 1;
        }
        if !matched {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    if let CTokKind::Ident(ref name) = head[end - 1].kind {
        if !is_c_keyword(name) {
            let var_type = format_type_tokens(&head[..end - 1]);
            return Some((name.clone(), head[end - 1].line, var_type));
        }
    }
    None
}

fn analyze_c_source(
    file: &[u8],
    data: &[u8],
    preproc: &mut PreprocOpts,
    sys: &dyn Sys,
    out: &mut CAnalysis,
    include_depth: usize,
) {
    let toks = tokenize_c(data);
    let mut cond_stack: Vec<bool> = Vec::new();
    let is_active = |stack: &[bool]| stack.iter().all(|&b| b);

    // First pass: collect global var names and conditional blocks
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut stmt_start = 0usize;
    let mut current_func: Option<Vec<u8>> = None;
    let mut locals_stack: Vec<BTreeSet<Vec<u8>>> = Vec::new();

    // Helper to record xref
    let record_xref = |xrefs: &mut Vec<XrefOcc>,
                       sym: &[u8],
                       func: &[u8],
                       line: usize,
                       is_def: bool| {
        if sym.is_empty() || is_c_keyword(sym) {
            return;
        }
        xrefs.push(XrefOcc {
            symbol: sym.to_vec(),
            file: file.to_vec(),
            func: func.to_vec(),
            line,
            is_def,
        });
    };

    while i < toks.len() {
        if let CTokKind::Preproc {
            ref directive,
            ref rest,
            ref defined_name,
            ..
        } = toks[i].kind
        {
            if directive == b"ifdef" || directive == b"ifndef" || directive == b"if" {
                let active_parent = is_active(&cond_stack);
                let cond = if active_parent {
                    eval_simple_ifdef_cond(directive, rest, &preproc.defines)
                } else {
                    false
                };
                cond_stack.push(cond);
                i += 1;
                if brace_depth == 0 {
                    stmt_start = i;
                }
                continue;
            }
            if directive == b"else" {
                if let Some((last, rest)) = cond_stack.split_last_mut() {
                    let parent_active = rest.iter().all(|&b| b);
                    *last = parent_active && !*last;
                }
                i += 1;
                if brace_depth == 0 {
                    stmt_start = i;
                }
                continue;
            }
            if directive == b"endif" {
                cond_stack.pop();
                i += 1;
                if brace_depth == 0 {
                    stmt_start = i;
                }
                continue;
            }
            if !is_active(&cond_stack) {
                i += 1;
                continue;
            }
            if directive == b"define" {
                if let Some(name) = defined_name {
                    preproc.defines.insert(name.clone(), rest.clone());
                    record_xref(&mut out.xrefs, name, b"", toks[i].line, true);
                }
            } else if directive == b"undef" {
                let mut end = 0usize;
                while end < rest.len() && is_ident_cont(rest[end]) {
                    end += 1;
                }
                if end > 0 {
                    preproc.defines.remove(&rest[..end]);
                }
            } else if directive == b"include" && include_depth < 8 {
                let trimmed = trim_horiz_ws(rest);
                let (inc_name, is_local) = if trimmed.starts_with(b"\"") {
                    if let Some(endq) = trimmed[1..].iter().position(|&b| b == b'"') {
                        (Some(&trimmed[1..1 + endq]), true)
                    } else {
                        (None, false)
                    }
                } else if trimmed.starts_with(b"<") {
                    if let Some(endq) = trimmed[1..].iter().position(|&b| b == b'>') {
                        (Some(&trimmed[1..1 + endq]), false)
                    } else {
                        (None, false)
                    }
                } else {
                    (None, false)
                };
                if let Some(inc) = inc_name {
                    let mut loaded = None;
                    if is_local {
                        let base_dir = dirname_bytes(file);
                        let cand = join_path(base_dir, inc);
                        if let Ok(bytes) = sys.read_file(&cand) {
                            loaded = Some((cand, bytes));
                        }
                    }
                    if loaded.is_none() {
                        for dir in &preproc.includes {
                            let cand = join_path(dir, inc);
                            if let Ok(bytes) = sys.read_file(&cand) {
                                loaded = Some((cand, bytes));
                                break;
                            }
                        }
                    }
                    if let Some((inc_path, inc_bytes)) = loaded {
                        analyze_c_source(
                            &inc_path,
                            &inc_bytes,
                            preproc,
                            sys,
                            out,
                            include_depth + 1,
                        );
                    }
                }
            }
            i += 1;
            if brace_depth == 0 {
                stmt_start = i;
            }
            continue;
        }

        if !is_active(&cond_stack) {
            i += 1;
            continue;
        }

        match &toks[i].kind {
            CTokKind::Punct(b'{') => {
                brace_depth += 1;
                locals_stack.push(BTreeSet::new());
                i += 1;
            }
            CTokKind::Punct(b'}') => {
                brace_depth = brace_depth.saturating_sub(1);
                locals_stack.pop();
                if brace_depth == 0 {
                    current_func = None;
                    stmt_start = i + 1;
                }
                i += 1;
            }
            CTokKind::Punct(b';') => {
                if brace_depth == 0 {
                    // Check for global variable declaration (not typedef, not prototype)
                    if stmt_start < i {
                        if let Some((vname, vline, vtype)) =
                            strip_leading_storage_and_extract_var(&toks[stmt_start..i])
                        {
                            out.vars.entry(vname.clone()).or_insert(CVarDef {
                                var_type: vtype,
                                file: file.to_vec(),
                                line: vline,
                            });
                            record_xref(&mut out.xrefs, &vname, b"", vline, true);
                        } else if matches!(&toks[stmt_start].kind, CTokKind::Ident(id) if id == b"typedef") {
                            if let Some((tname, tline)) = extract_typedef_name(&toks[stmt_start..i]) {
                                record_xref(&mut out.xrefs, &tname, b"", tline, true);
                            }
                        }
                    }
                    i += 1;
                    stmt_start = i;
                } else {
                    i += 1;
                }
            }
            CTokKind::Ident(id) if brace_depth == 0 => {
                if (id == b"struct" || id == b"union" || id == b"enum")
                    && i + 2 < toks.len()
                    && toks[i + 2].kind == CTokKind::Punct(b'{')
                {
                    if let CTokKind::Ident(ref tag) = toks[i + 1].kind {
                        record_xref(&mut out.xrefs, tag, b"", toks[i + 1].line, true);
                    }
                }
                // Check for function definition
                if !is_c_keyword(id)
                    && i + 1 < toks.len()
                    && toks[i + 1].kind == CTokKind::Punct(b'(')
                    && !(stmt_start < toks.len()
                        && matches!(&toks[stmt_start].kind, CTokKind::Ident(tid) if tid == b"typedef"))
                {
                    if let Some(close_p) = find_matching_paren(&toks, i + 1) {
                        if let Some(open_b) = detect_func_def_brace(&toks, close_p) {
                            let ret_type = format_type_tokens(&toks[stmt_start..i]);
                            let fn_name = id.clone();
                            let fn_line = toks[i].line;
                            if !out.funcs.contains_key(&fn_name) {
                                out.func_order.push(fn_name.clone());
                                out.funcs.insert(
                                    fn_name.clone(),
                                    CFuncDef {
                                        name: fn_name.clone(),
                                        ret_type,
                                        file: file.to_vec(),
                                        line: fn_line,
                                        calls: Vec::new(),
                                        data_refs: Vec::new(),
                                    },
                                );
                            }
                            record_xref(&mut out.xrefs, &fn_name, &fn_name, fn_line, true);

                            // Collect parameter names as local definitions inside this function
                            let mut param_locals = BTreeSet::new();
                            let mut p = i + 2;
                            while p < close_p {
                                if let CTokKind::Ident(ref pid) = toks[p].kind {
                                    if !is_c_keyword(pid) {
                                        let next_is_sep = p + 1 == close_p
                                            || matches!(
                                                toks[p + 1].kind,
                                                CTokKind::Punct(b',')
                                                    | CTokKind::Punct(b'[')
                                                    | CTokKind::Punct(b')')
                                            );
                                        if next_is_sep {
                                            param_locals.insert(pid.clone());
                                            record_xref(
                                                &mut out.xrefs,
                                                pid,
                                                &fn_name,
                                                toks[p].line,
                                                true,
                                            );
                                        } else {
                                            record_xref(
                                                &mut out.xrefs,
                                                pid,
                                                &fn_name,
                                                toks[p].line,
                                                false,
                                            );
                                        }
                                    }
                                }
                                p += 1;
                            }

                            current_func = Some(fn_name);
                            brace_depth = 1;
                            locals_stack.push(param_locals);
                            i = open_b + 1;
                            continue;
                        }
                    }
                }
                i += 1;
            }
            CTokKind::Ident(id) if brace_depth > 0 => {
                let cur_fn = current_func.as_deref().unwrap_or(b"");
                // Skip struct/union member accesses `.field` or `->field`
                let is_member_access = i > 0
                    && matches!(
                        toks[i - 1].kind,
                        CTokKind::Punct(b'.') | CTokKind::Arrow
                    );

                if !is_c_keyword(id) && !is_member_access {
                    let is_call = i + 1 < toks.len() && toks[i + 1].kind == CTokKind::Punct(b'(');
                    let is_local_decl = !is_call
                        && i > 0
                        && matches!(toks[i - 1].kind, CTokKind::Ident(ref prev) if is_c_type_qualifier_or_storage(prev))
                        || (!is_call
                            && i >= 2
                            && toks[i - 1].kind == CTokKind::Punct(b'*')
                            && matches!(toks[i - 2].kind, CTokKind::Ident(ref prev) if is_c_type_qualifier_or_storage(prev)));

                    if is_local_decl {
                        if let Some(top) = locals_stack.last_mut() {
                            top.insert(id.clone());
                        }
                        record_xref(&mut out.xrefs, id, cur_fn, toks[i].line, true);
                    } else {
                        record_xref(&mut out.xrefs, id, cur_fn, toks[i].line, false);
                    }

                    if let Some(ref caller) = current_func {
                        if is_call {
                            if let Some(fdef) = out.funcs.get_mut(caller) {
                                if !fdef.calls.iter().any(|c| c == id) {
                                    fdef.calls.push(id.clone());
                                }
                            }
                        } else {
                            let is_shadowed = locals_stack.iter().any(|s| s.contains(id));
                            if !is_shadowed && out.vars.contains_key(id) {
                                if let Some(fdef) = out.funcs.get_mut(caller) {
                                    if !fdef.data_refs.iter().any(|r| r == id) {
                                        fdef.data_refs.push(id.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
}

fn cflow_symbol_allowed(name: &[u8], include_underscore: bool) -> bool {
    include_underscore || !name.starts_with(b"_")
}

fn format_cflow_line(ref_num: usize, depth: usize, name: &[u8], info: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("{ref_num}").as_bytes());
    if depth == 0 {
        out.push(b' ');
    } else {
        for _ in 0..depth {
            out.extend_from_slice(b"    ");
        }
    }
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(info);
    out.push(b'\n');
}

fn format_cflow_def(name: &[u8], analysis: &CAnalysis) -> Vec<u8> {
    if let Some(f) = analysis.funcs.get(name) {
        let mut info = Vec::new();
        info.extend_from_slice(&f.ret_type);
        info.extend_from_slice(b"(), <");
        info.extend_from_slice(&f.file);
        info.extend_from_slice(format!(" {}>", f.line).as_bytes());
        info
    } else if let Some(v) = analysis.vars.get(name) {
        let mut info = Vec::new();
        info.extend_from_slice(&v.var_type);
        info.extend_from_slice(b", <");
        info.extend_from_slice(&v.file);
        info.extend_from_slice(format!(" {}>", v.line).as_bytes());
        info
    } else {
        b"<>".to_vec()
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_cflow_forward(
    name: &[u8],
    depth: usize,
    max_depth: usize,
    include_data: bool,
    include_underscore: bool,
    analysis: &CAnalysis,
    ref_num: &mut usize,
    on_stack: &mut BTreeMap<Vec<u8>, usize>,
    visited_funcs: &mut BTreeSet<Vec<u8>>,
    out: &mut Vec<u8>,
) {
    if !cflow_symbol_allowed(name, include_underscore) {
        return;
    }
    let cur_ref = *ref_num;
    *ref_num += 1;

    let mut info = format_cflow_def(name, analysis);
    if let Some(&anc_ref) = on_stack.get(name) {
        info.extend_from_slice(format!(" (recursive: see {anc_ref})").as_bytes());
        format_cflow_line(cur_ref, depth, name, &info, out);
        return;
    }
    format_cflow_line(cur_ref, depth, name, &info, out);

    if let Some(fdef) = analysis.funcs.get(name) {
        visited_funcs.insert(name.to_vec());
        if depth + 1 >= max_depth {
            return;
        }
        on_stack.insert(name.to_vec(), cur_ref);
        for callee in &fdef.calls {
            emit_cflow_forward(
                callee,
                depth + 1,
                max_depth,
                include_data,
                include_underscore,
                analysis,
                ref_num,
                on_stack,
                visited_funcs,
                out,
            );
        }
        if include_data {
            for dref in &fdef.data_refs {
                if cflow_symbol_allowed(dref, include_underscore) {
                    let d_ref_num = *ref_num;
                    *ref_num += 1;
                    let d_info = format_cflow_def(dref, analysis);
                    format_cflow_line(d_ref_num, depth + 1, dref, &d_info, out);
                }
            }
        }
        on_stack.remove(name);
    }
}

fn emit_cflow_reverse(
    name: &[u8],
    depth: usize,
    max_depth: usize,
    include_underscore: bool,
    analysis: &CAnalysis,
    callers_map: &BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    ref_num: &mut usize,
    on_stack: &mut BTreeMap<Vec<u8>, usize>,
    out: &mut Vec<u8>,
) {
    if !cflow_symbol_allowed(name, include_underscore) {
        return;
    }
    let cur_ref = *ref_num;
    *ref_num += 1;
    let mut info = format_cflow_def(name, analysis);
    if let Some(&anc_ref) = on_stack.get(name) {
        info.extend_from_slice(format!(" (recursive: see {anc_ref})").as_bytes());
        format_cflow_line(cur_ref, depth, name, &info, out);
        return;
    }
    format_cflow_line(cur_ref, depth, name, &info, out);

    if depth + 1 >= max_depth {
        return;
    }
    if let Some(callers) = callers_map.get(name) {
        on_stack.insert(name.to_vec(), cur_ref);
        for caller in callers {
            emit_cflow_reverse(
                caller,
                depth + 1,
                max_depth,
                include_underscore,
                analysis,
                callers_map,
                ref_num,
                on_stack,
                out,
            );
        }
        on_stack.remove(name);
    }
}

pub fn run_cflow(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 6] = [
        OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
        OptSpec { long: "", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
        OptSpec { long: "", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
        OptSpec { long: "", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut reverse = false;
    let mut max_depth = usize::MAX;
    let mut include_data = false;
    let mut include_underscore = false;
    let mut preproc = PreprocOpts::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let help = b"Usage: cflow [-r] [-d num] [-i incl]... [-D name[=def]]... [-I dir]... [-U name]... file...\n";
                return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let ver = b"cflow (rustbox)\n";
                return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => match val as u8 {
                b'r' => reverse = true,
                b'd' => {
                    if let Some(a) = arg {
                        if let Some(n) = parse_i64_ascii(a) {
                            if n > 0 {
                                max_depth = usize::try_from(n).unwrap_or(usize::MAX);
                            }
                        } else {
                            emit_diag(sys, program_name, None, b"invalid depth");
                            return 1;
                        }
                    }
                }
                b'i' => {
                    if let Some(a) = arg {
                        for &ch in a {
                            match ch {
                                b'x' => include_data = true,
                                b'_' => include_underscore = true,
                                _ => {
                                    emit_diag(sys, program_name, None, b"invalid -i specification");
                                    return 1;
                                }
                            }
                        }
                    }
                }
                b'D' => {
                    if let Some(a) = arg {
                        preproc.apply_define(a);
                    }
                }
                b'I' => {
                    if let Some(a) = arg {
                        preproc.includes.push(a.to_vec());
                    }
                }
                b'U' => {
                    if let Some(a) = arg {
                        preproc.apply_undef(a);
                    }
                }
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_diag(sys, program_name, None, b"no input files specified");
        return 1;
    }

    let mut analysis = CAnalysis::default();
    let mut exit_code = 0i32;

    for &file in &parsed.operands {
        match sys.read_file(file) {
            Ok(data) => analyze_c_source(file, &data, &mut preproc, sys, &mut analysis, 0),
            Err(errno) => {
                let mut msg = Vec::from(file);
                msg.extend_from_slice(b": cannot open file");
                emit_diag(sys, program_name, Some(errno), &msg);
                exit_code = 1;
            }
        }
    }

    let mut out = Vec::new();
    let mut ref_num = 1usize;
    let mut on_stack = BTreeMap::new();

    if reverse {
        let mut all_symbols: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut callers_map: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();

        for fname in &analysis.func_order {
            if cflow_symbol_allowed(fname, include_underscore) {
                all_symbols.insert(fname.clone());
            }
            if let Some(fdef) = analysis.funcs.get(fname) {
                for callee in &fdef.calls {
                    if cflow_symbol_allowed(callee, include_underscore) {
                        all_symbols.insert(callee.clone());
                        let list = callers_map.entry(callee.clone()).or_default();
                        if !list.iter().any(|c| c == fname) {
                            list.push(fname.clone());
                        }
                    }
                }
                if include_data {
                    for dref in &fdef.data_refs {
                        if cflow_symbol_allowed(dref, include_underscore) {
                            all_symbols.insert(dref.clone());
                            let list = callers_map.entry(dref.clone()).or_default();
                            if !list.iter().any(|c| c == fname) {
                                list.push(fname.clone());
                            }
                        }
                    }
                }
            }
        }
        if include_data {
            for vname in analysis.vars.keys() {
                if cflow_symbol_allowed(vname, include_underscore) {
                    all_symbols.insert(vname.clone());
                }
            }
        }
        for list in callers_map.values_mut() {
            list.sort();
        }
        for sym in all_symbols {
            emit_cflow_reverse(
                &sym,
                0,
                max_depth,
                include_underscore,
                &analysis,
                &callers_map,
                &mut ref_num,
                &mut on_stack,
                &mut out,
            );
        }
    } else {
        // Compute all called functions so roots (like `main` and uncalled functions) come first
        let mut called_by_any: BTreeSet<Vec<u8>> = BTreeSet::new();
        for fdef in analysis.funcs.values() {
            for c in &fdef.calls {
                if c != &fdef.name {
                    called_by_any.insert(c.clone());
                }
            }
        }
        let mut roots = Vec::new();
        if analysis.funcs.contains_key(b"main".as_slice()) {
            roots.push(b"main".to_vec());
        }
        for fname in &analysis.func_order {
            if fname.as_slice() != b"main" && !called_by_any.contains(fname) {
                roots.push(fname.clone());
            }
        }
        let mut visited_funcs = BTreeSet::new();
        for r in roots {
            if !visited_funcs.contains(&r) {
                emit_cflow_forward(
                    &r,
                    0,
                    max_depth,
                    include_data,
                    include_underscore,
                    &analysis,
                    &mut ref_num,
                    &mut on_stack,
                    &mut visited_funcs,
                    &mut out,
                );
            }
        }
        // Any remaining functions in cyclic components
        for fname in &analysis.func_order {
            if !visited_funcs.contains(fname) {
                emit_cflow_forward(
                    fname,
                    0,
                    max_depth,
                    include_data,
                    include_underscore,
                    &analysis,
                    &mut ref_num,
                    &mut on_stack,
                    &mut visited_funcs,
                    &mut out,
                );
            }
        }
    }

    if write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    exit_code
}

// ============================================================================
// 3. cxref
// ============================================================================

fn append_padded_col(out: &mut Vec<u8>, text: &[u8], col_width: usize) {
    out.extend_from_slice(text);
    if text.len() < col_width {
        for _ in 0..(col_width - text.len()) {
            out.push(b' ');
        }
    } else {
        out.push(b' ');
    }
}

fn format_cxref_table(xrefs: &[XrefOcc], width: usize, out: &mut Vec<u8>) {
    // Group by (symbol, file, func) -> BTreeMap<line, is_def>
    let mut grouped: BTreeMap<(Vec<u8>, Vec<u8>, Vec<u8>), BTreeMap<usize, bool>> = BTreeMap::new();
    for occ in xrefs {
        let key = (occ.symbol.clone(), occ.file.clone(), occ.func.clone());
        let lines_map = grouped.entry(key).or_default();
        let entry = lines_map.entry(occ.line).or_insert(false);
        if occ.is_def {
            *entry = true;
        }
    }

    if grouped.is_empty() {
        return;
    }

    let c1 = (width / 4).clamp(12, 20);
    let c2 = (width / 4).clamp(12, 20);
    let c3 = (width / 4).clamp(12, 20);
    let line_col = c1 + c2 + c3;

    append_padded_col(out, b"SYMBOL", c1);
    append_padded_col(out, b"FILE", c2);
    append_padded_col(out, b"FUNCTION", c3);
    out.extend_from_slice(b"LINE\n");

    for ((sym, file, func), lines_map) in grouped {
        let mut row_prefix = Vec::new();
        append_padded_col(&mut row_prefix, &sym, c1);
        append_padded_col(&mut row_prefix, &file, c2);
        let func_disp: &[u8] = if func.is_empty() { b"--" } else { &func };
        append_padded_col(&mut row_prefix, func_disp, c3);

        let mut cur_col = row_prefix.len();
        out.extend_from_slice(&row_prefix);

        let mut first = true;
        for (line_num, is_def) in lines_map {
            let tok = if is_def {
                format!("*{line_num}")
            } else {
                format!("{line_num}")
            };
            let needed = if first { tok.len() } else { 1 + tok.len() };
            if !first && cur_col + needed > width {
                out.push(b'\n');
                for _ in 0..line_col {
                    out.push(b' ');
                }
                cur_col = line_col;
                out.extend_from_slice(tok.as_bytes());
                cur_col += tok.len();
            } else {
                if !first {
                    out.push(b' ');
                    cur_col += 1;
                }
                out.extend_from_slice(tok.as_bytes());
                cur_col += tok.len();
            }
            first = false;
        }
        out.push(b'\n');
    }
}

pub fn run_cxref(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 7] = [
        OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
        OptSpec { long: "", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
        OptSpec { long: "", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
        OptSpec { long: "", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut combined = false;
    let mut silent = false;
    let mut out_file: &[u8] = b"-";
    let mut width = 80usize;
    let mut preproc = PreprocOpts::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let help = b"Usage: cxref [-cs] [-o file] [-w num] [-D name[=def]]... [-I dir]... [-U name]... file...\n";
                return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let ver = b"cxref (rustbox)\n";
                return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => match val as u8 {
                b'c' => combined = true,
                b's' => silent = true,
                b'o' => {
                    if let Some(a) = arg {
                        out_file = a;
                    }
                }
                b'w' => {
                    if let Some(a) = arg {
                        if let Some(w) = parse_usize_ascii(a) {
                            width = if w < 51 { 80 } else { w };
                        } else {
                            emit_diag(sys, program_name, None, b"invalid width");
                            return 1;
                        }
                    }
                }
                b'D' => {
                    if let Some(a) = arg {
                        preproc.apply_define(a);
                    }
                }
                b'I' => {
                    if let Some(a) = arg {
                        preproc.includes.push(a.to_vec());
                    }
                }
                b'U' => {
                    if let Some(a) = arg {
                        preproc.apply_undef(a);
                    }
                }
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_diag(sys, program_name, None, b"no input files specified");
        return 1;
    }

    let mut out = Vec::new();
    let mut exit_code = 0i32;

    if combined {
        let mut analysis = CAnalysis::default();
        for &file in &parsed.operands {
            match sys.read_file(file) {
                Ok(data) => analyze_c_source(file, &data, &mut preproc, sys, &mut analysis, 0),
                Err(errno) => {
                    let mut msg = Vec::from(file);
                    msg.extend_from_slice(b": cannot open file");
                    emit_diag(sys, program_name, Some(errno), &msg);
                    exit_code = 1;
                }
            }
        }
        format_cxref_table(&analysis.xrefs, width, &mut out);
    } else {
        let mut first = true;
        for &file in &parsed.operands {
            match sys.read_file(file) {
                Ok(data) => {
                    let mut analysis = CAnalysis::default();
                    let mut local_pp = preproc.clone();
                    analyze_c_source(file, &data, &mut local_pp, sys, &mut analysis, 0);
                    if !first {
                        out.push(b'\n');
                    }
                    first = false;
                    if !silent {
                        out.extend_from_slice(file);
                        out.extend_from_slice(b":\n");
                    }
                    format_cxref_table(&analysis.xrefs, width, &mut out);
                }
                Err(errno) => {
                    let mut msg = Vec::from(file);
                    msg.extend_from_slice(b": cannot open file");
                    emit_diag(sys, program_name, Some(errno), &msg);
                    exit_code = 1;
                }
            }
        }
    }

    if write_output_target(sys, program_name, out_file, &out).is_err() {
        return 1;
    }
    exit_code
}

// ============================================================================
// 4. gencat
// ============================================================================

const CAT_MAGIC: u32 = 0x9604_088a;

fn gencat_unescape(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        if i + 1 >= raw.len() {
            break;
        }
        let esc = raw[i + 1];
        match esc {
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            b'v' => {
                out.push(0x0b);
                i += 2;
            }
            b'b' => {
                out.push(0x08);
                i += 2;
            }
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b'f' => {
                out.push(0x0c);
                i += 2;
            }
            b'\\' => {
                out.push(b'\\');
                i += 2;
            }
            b'0'..=b'7' => {
                let mut val = u32::from(esc - b'0');
                let mut j = i + 2;
                let mut cnt = 1usize;
                while j < raw.len() && cnt < 3 && (b'0'..=b'7').contains(&raw[j]) {
                    val = (val << 3) | u32::from(raw[j] - b'0');
                    j += 1;
                    cnt += 1;
                }
                out.push((val & 0xff) as u8);
                i = j;
            }
            other => {
                // POSIX XSI: backslash before any other char is ignored
                out.push(other);
                i += 2;
            }
        }
    }
    out
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_existing_catfile(data: &[u8], catalog: &mut BTreeMap<(u32, u32), Vec<u8>>) -> Result<(), ()> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() < 16 {
        return Err(());
    }
    let magic = read_u32_le(data, 0).ok_or(())?;
    if magic != CAT_MAGIC {
        return Err(());
    }
    let plane_size = read_u32_le(data, 4).ok_or(())? as usize;
    let plane_depth = read_u32_le(data, 8).ok_or(())? as usize;
    let name_size = read_u32_le(data, 12).ok_or(())? as usize;

    let slots = plane_size.checked_mul(plane_depth).ok_or(())?;
    let table_bytes = slots.checked_mul(12).ok_or(())?;
    let strings_start = 16usize.checked_add(table_bytes).ok_or(())?;
    if strings_start.checked_add(name_size).ok_or(())? > data.len() {
        return Err(());
    }
    let str_pool = &data[strings_start..strings_start + name_size];

    for idx in 0..slots {
        let base = 16 + idx * 12;
        let set_id = read_u32_le(data, base).ok_or(())?;
        let msg_id = read_u32_le(data, base + 4).ok_or(())?;
        let offset = read_u32_le(data, base + 8).ok_or(())? as usize;
        if set_id == 0 {
            continue;
        }
        if offset >= str_pool.len() {
            return Err(());
        }
        let end = str_pool[offset..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| offset + rel)
            .unwrap_or(str_pool.len());
        catalog.insert((set_id, msg_id), str_pool[offset..end].to_vec());
    }
    Ok(())
}

fn serialize_catfile(catalog: &BTreeMap<(u32, u32), Vec<u8>>) -> Vec<u8> {
    let count = catalog.len();
    let plane_size = count.max(1) as u32;
    let plane_depth = 1u32;

    let mut str_pool = Vec::new();
    let mut entries: Vec<(u32, u32, u32)> = Vec::with_capacity(count);
    for (&(set_id, msg_id), msg_bytes) in catalog {
        let off = str_pool.len() as u32;
        str_pool.extend_from_slice(msg_bytes);
        str_pool.push(0);
        entries.push((set_id, msg_id, off));
    }

    let mut out = Vec::with_capacity(16 + (plane_size as usize) * 12 + str_pool.len());
    out.extend_from_slice(&CAT_MAGIC.to_le_bytes());
    out.extend_from_slice(&plane_size.to_le_bytes());
    out.extend_from_slice(&plane_depth.to_le_bytes());
    out.extend_from_slice(&(str_pool.len() as u32).to_le_bytes());

    if entries.is_empty() {
        out.extend_from_slice(&[0u8; 12]);
    } else {
        for (set_id, msg_id, off) in entries {
            out.extend_from_slice(&set_id.to_le_bytes());
            out.extend_from_slice(&msg_id.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
        }
    }
    out.extend_from_slice(&str_pool);
    out
}

fn join_gencat_logical_lines(data: &[u8]) -> Vec<Vec<u8>> {
    let raw_lines = split_lines_raw(data);
    let mut logical = Vec::new();
    let mut i = 0usize;
    while i < raw_lines.len() {
        let mut cur = raw_lines[i].to_vec();
        while !cur.is_empty() {
            let mut bs = 0usize;
            for &b in cur.iter().rev() {
                if b == b'\\' {
                    bs += 1;
                } else {
                    break;
                }
            }
            if bs % 2 == 1 && i + 1 < raw_lines.len() {
                cur.pop();
                i += 1;
                cur.extend_from_slice(raw_lines[i]);
            } else {
                break;
            }
        }
        logical.push(cur);
        i += 1;
    }
    logical
}

fn parse_gencat_source(
    data: &[u8],
    catalog: &mut BTreeMap<(u32, u32), Vec<u8>>,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    let mut current_set: u32 = 1; // NL_SETD
    let mut quote_char: Option<u8> = None;

    for line_vec in join_gencat_logical_lines(data) {
        let line = line_vec.as_slice();
        if trim_horiz_ws(line).is_empty() {
            continue;
        }
        if line[0] == b'$' {
            if line.len() == 1 || line[1] == b' ' || line[1] == b'\t' {
                // Comment line
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"$set") {
                if rest.is_empty() || rest[0] == b' ' || rest[0] == b'\t' {
                    let arg = trim_horiz_ws(rest);
                    let mut end = 0usize;
                    while end < arg.len() && arg[end].is_ascii_digit() {
                        end += 1;
                    }
                    let Some(set_id) = parse_u64_ascii(&arg[..end]).and_then(|v| u32::try_from(v).ok()) else {
                        emit_diag(sys, program_name, None, b"invalid $set number");
                        return Err(());
                    };
                    if set_id == 0 {
                        emit_diag(sys, program_name, None, b"invalid $set number 0");
                        return Err(());
                    }
                    current_set = set_id;
                    continue;
                }
            }
            if let Some(rest) = line.strip_prefix(b"$delset") {
                if rest.is_empty() || rest[0] == b' ' || rest[0] == b'\t' {
                    let arg = trim_horiz_ws(rest);
                    let mut end = 0usize;
                    while end < arg.len() && arg[end].is_ascii_digit() {
                        end += 1;
                    }
                    let Some(set_id) = parse_u64_ascii(&arg[..end]).and_then(|v| u32::try_from(v).ok()) else {
                        emit_diag(sys, program_name, None, b"invalid $delset number");
                        return Err(());
                    };
                    let keys: Vec<(u32, u32)> = catalog
                        .keys()
                        .copied()
                        .filter(|&(s, _)| s == set_id)
                        .collect();
                    for k in keys {
                        catalog.remove(&k);
                    }
                    continue;
                }
            }
            if let Some(rest) = line.strip_prefix(b"$quote") {
                if rest.is_empty() || rest[0] == b' ' || rest[0] == b'\t' {
                    let mut s = rest;
                    while let Some(&b) = s.first() {
                        if b == b' ' || b == b'\t' {
                            s = &s[1..];
                        } else {
                            break;
                        }
                    }
                    quote_char = s.first().copied();
                    continue;
                }
            }
            continue;
        }

        // Message line: `m message-text` or `m` (delete)
        let trimmed_lead = {
            let mut k = 0usize;
            while k < line.len() && (line[k] == b' ' || line[k] == b'\t') {
                k += 1;
            }
            &line[k..]
        };
        let mut end = 0usize;
        while end < trimmed_lead.len() && trimmed_lead[end].is_ascii_digit() {
            end += 1;
        }
        if end == 0 {
            emit_diag(sys, program_name, None, b"invalid message line");
            return Err(());
        }
        let Some(msg_id) = parse_u64_ascii(&trimmed_lead[..end]).and_then(|v| u32::try_from(v).ok()) else {
            emit_diag(sys, program_name, None, b"invalid message number");
            return Err(());
        };
        if msg_id == 0 {
            emit_diag(sys, program_name, None, b"invalid message number 0");
            return Err(());
        }

        let after_num = &trimmed_lead[end..];
        if after_num.is_empty() {
            // No blank separator and no text -> delete existing message
            catalog.remove(&(current_set, msg_id));
            continue;
        }
        if after_num[0] != b' ' && after_num[0] != b'\t' {
            emit_diag(sys, program_name, None, b"invalid message separator");
            return Err(());
        }
        // Single blank separator consumed
        let mut raw_msg = &after_num[1..];
        if let Some(q) = quote_char {
            if raw_msg.len() >= 2 && raw_msg[0] == q {
                if let Some(last_q) = raw_msg[1..].iter().rposition(|&b| b == q) {
                    raw_msg = &raw_msg[1..1 + last_q];
                }
            }
        }
        let unescaped = gencat_unescape(raw_msg);
        catalog.insert((current_set, msg_id), unescaped);
    }
    Ok(())
}

pub fn run_gencat(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut idx = 0usize;
    let mut stop_opts = false;
    while idx < args.len() {
        let a = args[idx];
        if !stop_opts && a == b"--" {
            stop_opts = true;
            idx += 1;
            continue;
        }
        if !stop_opts && a == b"--help" {
            let help = b"Usage: gencat catfile msgfile...\n";
            return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
        }
        if !stop_opts && a == b"--version" {
            let ver = b"gencat (rustbox)\n";
            return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
        }
        operands.push(a);
        idx += 1;
    }

    if operands.len() < 2 {
        emit_diag(sys, program_name, None, b"missing operands");
        return 1;
    }

    let catfile = operands[0];
    let msgfiles = &operands[1..];

    let mut catalog: BTreeMap<(u32, u32), Vec<u8>> = BTreeMap::new();
    if catfile != b"-" {
        if let Ok(existing) = sys.read_file(catfile) {
            if parse_existing_catfile(&existing, &mut catalog).is_err() {
                emit_diag(sys, program_name, None, b"corrupt existing message catalog");
                return 1;
            }
        }
    }

    let mut exit_code = 0i32;
    for &msgfile in msgfiles {
        match read_input_or_stdin(msgfile, sys) {
            Ok(data) => {
                if parse_gencat_source(&data, &mut catalog, program_name, sys).is_err() {
                    exit_code = 1;
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(msgfile);
                msg.extend_from_slice(b": cannot open message file");
                emit_diag(sys, program_name, Some(errno), &msg);
                exit_code = 1;
            }
        }
    }

    if exit_code != 0 {
        return exit_code;
    }

    let encoded = serialize_catfile(&catalog);
    if write_output_target(sys, program_name, catfile, &encoded).is_err() {
        return 1;
    }
    0
}

// ============================================================================
// Shared PO & MO data structures (for xgettext, msgfmt, gettext, ngettext)
// ============================================================================

#[derive(Clone, Debug)]
struct PoEntry {
    msgctxt: Option<Vec<u8>>,
    msgid: Vec<u8>,
    msgid_plural: Option<Vec<u8>>,
    msgstr_singular: Vec<u8>,
    msgstr_plural: BTreeMap<usize, Vec<u8>>,
    flags: Vec<Vec<u8>>,
    translator_comments: Vec<Vec<u8>>,
    locations: Vec<(Vec<u8>, usize)>,
}

impl PoEntry {
    fn new(msgctxt: Option<Vec<u8>>, msgid: Vec<u8>) -> Self {
        Self {
            msgctxt,
            msgid,
            msgid_plural: None,
            msgstr_singular: Vec::new(),
            msgstr_plural: BTreeMap::new(),
            flags: Vec::new(),
            translator_comments: Vec::new(),
            locations: Vec::new(),
        }
    }

    fn is_fuzzy(&self) -> bool {
        self.flags.iter().any(|f| f == b"fuzzy")
    }

    fn is_untranslated(&self) -> bool {
        if self.msgid_plural.is_some() {
            self.msgstr_plural.is_empty() || self.msgstr_plural.values().all(|v| v.is_empty())
        } else {
            self.msgstr_singular.is_empty()
        }
    }
}

#[derive(Clone, Debug)]
struct PoDomainSection {
    domain: Vec<u8>,
    entries: Vec<PoEntry>,
}

fn parse_po_quoted_string(s: &[u8]) -> Option<Vec<u8>> {
    let t = trim_horiz_ws(s);
    if t.len() < 2 || t[0] != b'"' || t[t.len() - 1] != b'"' {
        return None;
    }
    let (unesc, _) = unescape_c_bytes(&t[1..t.len() - 1], false);
    Some(unesc)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PoTarget {
    None,
    MsgCtxt,
    MsgId,
    MsgIdPlural,
    MsgStr,
    MsgStrIdx(usize),
}

fn parse_po_sections(data: &[u8]) -> Result<Vec<PoDomainSection>, Vec<u8>> {
    let mut sections: Vec<PoDomainSection> = Vec::new();
    let mut cur_domain: Vec<u8> = b"messages".to_vec();
    let mut cur_entries: Vec<PoEntry> = Vec::new();

    let mut cur_entry: Option<PoEntry> = None;
    let mut cur_target = PoTarget::None;
    let mut pending_flags: Vec<Vec<u8>> = Vec::new();
    let mut pending_comments: Vec<Vec<u8>> = Vec::new();

    let flush_entry = |cur_entry: &mut Option<PoEntry>,
                       cur_entries: &mut Vec<PoEntry>,
                       cur_target: &mut PoTarget| {
        if let Some(entry) = cur_entry.take() {
            cur_entries.push(entry);
        }
        *cur_target = PoTarget::None;
    };

    for (line_idx, raw_line) in split_lines_raw(data).into_iter().enumerate() {
        let line = trim_horiz_ws(raw_line);
        if line.is_empty() {
            flush_entry(&mut cur_entry, &mut cur_entries, &mut cur_target);
            pending_flags.clear();
            pending_comments.clear();
            continue;
        }
        if line.starts_with(b"#~") {
            // Obsolete PO entry
            continue;
        }
        if line[0] == b'#' {
            if line.starts_with(b"#,") {
                for flag in line[2..].split(|&b| b == b',') {
                    let tf = trim_horiz_ws(flag);
                    if !tf.is_empty() {
                        pending_flags.push(tf.to_vec());
                    }
                }
            } else if let Some(after) = line.strip_prefix(b"#.") {
                pending_comments.push(trim_horiz_ws(after).to_vec());
            }
            continue;
        }

        if line.starts_with(b"\"") {
            let Some(chunk) = parse_po_quoted_string(line) else {
                return Err(format!("line {}: malformed string literal", line_idx + 1).into_bytes());
            };
            let Some(ref mut entry) = cur_entry else {
                return Err(format!("line {}: unexpected string continuation", line_idx + 1).into_bytes());
            };
            match cur_target {
                PoTarget::MsgCtxt => {
                    entry.msgctxt.get_or_insert_with(Vec::new).extend_from_slice(&chunk);
                }
                PoTarget::MsgId => entry.msgid.extend_from_slice(&chunk),
                PoTarget::MsgIdPlural => {
                    entry.msgid_plural.get_or_insert_with(Vec::new).extend_from_slice(&chunk);
                }
                PoTarget::MsgStr => entry.msgstr_singular.extend_from_slice(&chunk),
                PoTarget::MsgStrIdx(idx) => {
                    entry.msgstr_plural.entry(idx).or_default().extend_from_slice(&chunk);
                }
                PoTarget::None => {
                    return Err(format!("line {}: orphaned string continuation", line_idx + 1).into_bytes());
                }
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix(b"domain") {
            if rest.is_empty() || rest[0] == b' ' || rest[0] == b'\t' {
                flush_entry(&mut cur_entry, &mut cur_entries, &mut cur_target);
                pending_flags.clear();
                pending_comments.clear();
                let arg = trim_horiz_ws(rest);
                let dom = parse_po_quoted_string(arg).unwrap_or_else(|| arg.to_vec());
                if !cur_entries.is_empty() {
                    sections.push(PoDomainSection {
                        domain: cur_domain,
                        entries: core::mem::take(&mut cur_entries),
                    });
                }
                cur_domain = if dom.is_empty() { b"messages".to_vec() } else { dom };
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix(b"msgctxt") {
            if !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
                flush_entry(&mut cur_entry, &mut cur_entries, &mut cur_target);
                let Some(s) = parse_po_quoted_string(rest) else {
                    return Err(format!("line {}: invalid msgctxt string", line_idx + 1).into_bytes());
                };
                let mut e = PoEntry::new(Some(s), Vec::new());
                e.flags = core::mem::take(&mut pending_flags);
                e.translator_comments = core::mem::take(&mut pending_comments);
                cur_entry = Some(e);
                cur_target = PoTarget::MsgCtxt;
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix(b"msgid_plural") {
            if !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
                let Some(s) = parse_po_quoted_string(rest) else {
                    return Err(format!("line {}: invalid msgid_plural string", line_idx + 1).into_bytes());
                };
                let Some(ref mut entry) = cur_entry else {
                    return Err(format!("line {}: msgid_plural without msgid", line_idx + 1).into_bytes());
                };
                entry.msgid_plural = Some(s);
                cur_target = PoTarget::MsgIdPlural;
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix(b"msgid") {
            if !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
                let Some(s) = parse_po_quoted_string(rest) else {
                    return Err(format!("line {}: invalid msgid string", line_idx + 1).into_bytes());
                };
                // If cur_entry already exists and only had msgctxt (cur_target == MsgCtxt), attach msgid to it!
                if matches!(cur_target, PoTarget::MsgCtxt) {
                    if let Some(ref mut entry) = cur_entry {
                        entry.msgid = s;
                        cur_target = PoTarget::MsgId;
                        continue;
                    }
                }
                flush_entry(&mut cur_entry, &mut cur_entries, &mut cur_target);
                let mut e = PoEntry::new(None, s);
                e.flags = core::mem::take(&mut pending_flags);
                e.translator_comments = core::mem::take(&mut pending_comments);
                cur_entry = Some(e);
                cur_target = PoTarget::MsgId;
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix(b"msgstr[") {
            if let Some(close_br) = rest.iter().position(|&b| b == b']') {
                let idx_bytes = &rest[..close_br];
                let Some(plural_idx) = parse_usize_ascii(idx_bytes) else {
                    return Err(format!("line {}: invalid msgstr index", line_idx + 1).into_bytes());
                };
                let after = &rest[close_br + 1..];
                let Some(s) = parse_po_quoted_string(after) else {
                    return Err(format!("line {}: invalid msgstr[N] string", line_idx + 1).into_bytes());
                };
                let Some(ref mut entry) = cur_entry else {
                    return Err(format!("line {}: msgstr[N] without msgid", line_idx + 1).into_bytes());
                };
                entry.msgstr_plural.insert(plural_idx, s);
                cur_target = PoTarget::MsgStrIdx(plural_idx);
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix(b"msgstr") {
            if !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
                let Some(s) = parse_po_quoted_string(rest) else {
                    return Err(format!("line {}: invalid msgstr string", line_idx + 1).into_bytes());
                };
                let Some(ref mut entry) = cur_entry else {
                    return Err(format!("line {}: msgstr without msgid", line_idx + 1).into_bytes());
                };
                entry.msgstr_singular = s;
                cur_target = PoTarget::MsgStr;
                continue;
            }
        }

        return Err(format!("line {}: syntax error in .po file", line_idx + 1).into_bytes());
    }

    flush_entry(&mut cur_entry, &mut cur_entries, &mut cur_target);
    if !cur_entries.is_empty() || sections.is_empty() {
        sections.push(PoDomainSection {
            domain: cur_domain,
            entries: cur_entries,
        });
    }
    Ok(sections)
}

// ============================================================================
// 5. xgettext
// ============================================================================

#[derive(Clone, Debug)]
struct KeywordSpec {
    name: Vec<u8>,
    ctx_arg: Option<usize>, // 1-based
    id_arg: usize,          // 1-based
    plural_arg: Option<usize>,
}

fn parse_keyword_spec(spec: &[u8]) -> Option<KeywordSpec> {
    if spec.is_empty() {
        return None;
    }
    if let Some(colon) = spec.iter().position(|&b| b == b':') {
        let name = &spec[..colon];
        if name.is_empty() {
            return None;
        }
        let args_part = &spec[colon + 1..];
        let mut ctx_arg = None;
        let mut nums = Vec::new();
        for part in args_part.split(|&b| b == b',') {
            if let Some(prefix) = part.strip_suffix(b"c") {
                let n = parse_usize_ascii(prefix)?;
                if n == 0 {
                    return None;
                }
                ctx_arg = Some(n);
            } else {
                let n = parse_usize_ascii(part)?;
                if n == 0 {
                    return None;
                }
                nums.push(n);
            }
        }
        let id_arg = *nums.first()?;
        let plural_arg = nums.get(1).copied();
        if plural_arg == Some(id_arg) {
            return None;
        }
        Some(KeywordSpec {
            name: name.to_vec(),
            ctx_arg,
            id_arg,
            plural_arg,
        })
    } else {
        Some(KeywordSpec {
            name: spec.to_vec(),
            ctx_arg: None,
            id_arg: 1,
            plural_arg: None,
        })
    }
}

fn default_xgettext_keywords() -> Vec<KeywordSpec> {
    let specs = [
        b"gettext:1".as_slice(),
        b"_:1",
        b"gettext_noop:1",
        b"N_:1",
        b"gettext_l:1",
        b"dgettext:2",
        b"dgettext_l:2",
        b"dcgettext:2",
        b"dcgettext_l:2",
        b"ngettext:1,2",
        b"ngettext_l:1,2",
        b"dngettext:2,3",
        b"dngettext_l:2,3",
        b"dcngettext:2,3",
        b"dcngettext_l:2,3",
        b"pgettext:1c,2",
        b"dpgettext:2c,3",
        b"npgettext:1c,2,3",
        b"dnpgettext:2c,3,4",
    ];
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
        if let Some(k) = parse_keyword_spec(s) {
            out.push(k);
        }
    }
    out
}

fn collect_arg_string_literal(arg_toks: &[CTok]) -> Option<Vec<u8>> {
    if arg_toks.is_empty() {
        return None;
    }
    let mut buf = Vec::new();
    for t in arg_toks {
        match &t.kind {
            CTokKind::StringLit(s) => buf.extend_from_slice(s),
            _ => return None,
        }
    }
    Some(buf)
}

fn collect_matching_comments(comments: &[Vec<u8>], tag: Option<&[u8]>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for c in comments {
        for raw_line in c.split(|&b| b == b'\n') {
            let trimmed = trim_horiz_ws(raw_line);
            let trimmed = trimmed.strip_prefix(b"*").map(trim_horiz_ws).unwrap_or(trimmed);
            if trimmed.is_empty() {
                continue;
            }
            if let Some(t) = tag {
                if trimmed.starts_with(t) {
                    out.push(trimmed.to_vec());
                }
            } else {
                out.push(trimmed.to_vec());
            }
        }
    }
    out
}

fn collect_line_comments(toks: &[CTok], tok_idx: usize, tag: Option<&[u8]>) -> Vec<Vec<u8>> {
    let target_line = toks[tok_idx].line;
    let mut start = tok_idx;
    while start > 0 && toks[start - 1].line == target_line {
        start -= 1;
    }
    let mut out = Vec::new();
    for t in &toks[start..=tok_idx] {
        for line in collect_matching_comments(&t.preceding_comments, tag) {
            if !out.contains(&line) {
                out.push(line);
            }
        }
    }
    out
}

fn extract_from_c_tokens(
    file: &[u8],
    toks: &[CTok],
    extract_all: bool,
    keywords: &[KeywordSpec],
    add_comments: bool,
    comment_tag: Option<&[u8]>,
    entries: &mut Vec<PoEntry>,
    index_map: &mut BTreeMap<(Option<Vec<u8>>, Vec<u8>), usize>,
) {
    let mut push_extracted = |msgctxt: Option<Vec<u8>>,
                              msgid: Vec<u8>,
                              plural: Option<Vec<u8>>,
                              line: usize,
                              comments: Vec<Vec<u8>>| {
        let key = (msgctxt.clone(), msgid.clone());
        if let Some(&idx) = index_map.get(&key) {
            let existing = &mut entries[idx];
            if existing.msgid_plural.is_none() && plural.is_some() {
                existing.msgid_plural = plural;
            }
            if !existing.locations.iter().any(|(f, l)| f == file && *l == line) {
                existing.locations.push((file.to_vec(), line));
            }
            for c in comments {
                if !existing.translator_comments.contains(&c) {
                    existing.translator_comments.push(c);
                }
            }
        } else {
            let mut e = PoEntry::new(msgctxt, msgid);
            e.msgid_plural = plural;
            e.locations.push((file.to_vec(), line));
            e.translator_comments = comments;
            let idx = entries.len();
            entries.push(e);
            index_map.insert(key, idx);
        }
    };

    if extract_all {
        let mut i = 0usize;
        while i < toks.len() {
            if let CTokKind::StringLit(ref first_s) = toks[i].kind {
                let start_line = toks[i].line;
                let comments = if add_comments {
                    collect_line_comments(toks, i, comment_tag)
                } else {
                    Vec::new()
                };
                let mut combined = first_s.clone();
                let mut j = i + 1;
                while j < toks.len() {
                    if let CTokKind::StringLit(ref next_s) = toks[j].kind {
                        combined.extend_from_slice(next_s);
                        j += 1;
                    } else {
                        break;
                    }
                }
                if !combined.is_empty() {
                    push_extracted(None, combined, None, start_line, comments);
                }
                i = j;
                continue;
            }
            i += 1;
        }
        return;
    }

    let mut i = 0usize;
    while i < toks.len() {
        if let CTokKind::Ident(ref id) = toks[i].kind {
            if i + 1 < toks.len() && toks[i + 1].kind == CTokKind::Punct(b'(') {
                if let Some(kw) = keywords.iter().find(|k| &k.name == id) {
                    if let Some(close_p) = find_matching_paren(toks, i + 1) {
                        // Split arguments at paren/bracket/brace depth 0 inside `( ... )`
                        let mut arg_slices: Vec<&[CTok]> = Vec::new();
                        let mut arg_start = i + 2;
                        let mut pdepth = 0usize;
                        let mut k = i + 2;
                        while k < close_p {
                            match toks[k].kind {
                                CTokKind::Punct(b'(')
                                | CTokKind::Punct(b'[')
                                | CTokKind::Punct(b'{') => pdepth += 1,
                                CTokKind::Punct(b')')
                                | CTokKind::Punct(b']')
                                | CTokKind::Punct(b'}') => pdepth = pdepth.saturating_sub(1),
                                CTokKind::Punct(b',') if pdepth == 0 => {
                                    arg_slices.push(&toks[arg_start..k]);
                                    arg_start = k + 1;
                                }
                                _ => {}
                            }
                            k += 1;
                        }
                        if arg_start <= close_p && (arg_start < close_p || !arg_slices.is_empty()) {
                            arg_slices.push(&toks[arg_start..close_p]);
                        }

                        if let Some(id_slice) = arg_slices.get(kw.id_arg - 1) {
                            if let Some(msgid) = collect_arg_string_literal(id_slice) {
                                let msgctxt = kw
                                    .ctx_arg
                                    .and_then(|ca| arg_slices.get(ca - 1))
                                    .and_then(|s| collect_arg_string_literal(s));
                                let plural = kw
                                    .plural_arg
                                    .and_then(|pa| arg_slices.get(pa - 1))
                                    .and_then(|s| collect_arg_string_literal(s));
                                let comments = if add_comments {
                                    collect_line_comments(toks, i, comment_tag)
                                } else {
                                    Vec::new()
                                };
                                push_extracted(msgctxt, msgid, plural, toks[i].line, comments);
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

fn format_po_file(entries: &[PoEntry], include_locations: bool, include_header: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let has_header = entries.iter().any(|e| e.msgctxt.is_none() && e.msgid.is_empty());

    if include_header && !has_header {
        out.extend_from_slice(
            b"# SOME DESCRIPTIVE TITLE.\n\
msgid \"\"\n\
msgstr \"\"\n\
\"Content-Type: text/plain; charset=UTF-8\\n\"\n\
\"Content-Transfer-Encoding: 8bit\\n\"\n\
\"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n",
        );
    }

    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 || (include_header && !has_header) {
            out.push(b'\n');
        }
        for tc in &e.translator_comments {
            out.extend_from_slice(b"#. ");
            out.extend_from_slice(tc);
            out.push(b'\n');
        }
        if include_locations && !e.locations.is_empty() {
            out.extend_from_slice(b"#:");
            for (f, line) in &e.locations {
                out.push(b' ');
                out.extend_from_slice(f);
                out.extend_from_slice(format!(":{line}").as_bytes());
            }
            out.push(b'\n');
        }
        if !e.flags.is_empty() {
            out.extend_from_slice(b"#,");
            for (fi, f) in e.flags.iter().enumerate() {
                out.push(if fi == 0 { b' ' } else { b',' });
                if fi > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(f);
            }
            out.push(b'\n');
        }
        if let Some(ref ctx) = e.msgctxt {
            out.extend_from_slice(b"msgctxt ");
            push_po_escaped(&mut out, ctx);
            out.push(b'\n');
        }
        out.extend_from_slice(b"msgid ");
        push_po_escaped(&mut out, &e.msgid);
        out.push(b'\n');

        if let Some(ref pl) = e.msgid_plural {
            out.extend_from_slice(b"msgid_plural ");
            push_po_escaped(&mut out, pl);
            out.push(b'\n');
            if e.msgstr_plural.is_empty() {
                out.extend_from_slice(b"msgstr[0] \"\"\n");
                out.extend_from_slice(b"msgstr[1] \"\"\n");
            } else {
                for (pidx, pval) in &e.msgstr_plural {
                    out.extend_from_slice(format!("msgstr[{pidx}] ").as_bytes());
                    push_po_escaped(&mut out, pval);
                    out.push(b'\n');
                }
            }
        } else {
            out.extend_from_slice(b"msgstr ");
            push_po_escaped(&mut out, &e.msgstr_singular);
            out.push(b'\n');
        }
    }

    out
}

pub fn run_xgettext(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 13] = [
        OptSpec { long: "extract-all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "add-comments", short: Some(b'c'), arg_kind: OptArgKind::Optional, val: b'c' as i32 },
        OptSpec { long: "default-domain", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "directory", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
        OptSpec { long: "join-existing", short: Some(b'j'), arg_kind: OptArgKind::None, val: b'j' as i32 },
        OptSpec { long: "keyword", short: Some(b'k'), arg_kind: OptArgKind::Optional, val: b'k' as i32 },
        OptSpec { long: "", short: Some(b'K'), arg_kind: OptArgKind::Required, val: b'K' as i32 },
        OptSpec { long: "language", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
        OptSpec { long: "add-location", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output-dir", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "sort-output", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "exclude-file", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut extract_all = false;
    let mut add_comments = false;
    let mut comment_tag: Option<Vec<u8>> = None;
    let mut default_domain: &[u8] = b"messages";
    let mut search_dirs: Vec<Vec<u8>> = Vec::new();
    let mut join_existing = false;
    let mut keywords = default_xgettext_keywords();
    let mut add_location = false;
    let mut output_opt: Option<&[u8]> = None;
    let mut output_dir: Option<&[u8]> = None;
    let mut sort_output = false;
    let mut exclude_files: Vec<&[u8]> = Vec::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let help = b"Usage: xgettext [-ans] [-c [tag]] [-d name] [-D dir]... [-j] [-k [keywordspec]]... [-L language] [-o file] [-p dir] file...\n";
                return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let ver = b"xgettext (rustbox)\n";
                return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => match val as u8 {
                b'a' => extract_all = true,
                b'c' => {
                    add_comments = true;
                    if let Some(t) = arg {
                        if !t.is_empty() {
                            comment_tag = Some(t.to_vec());
                        }
                    }
                }
                b'd' => {
                    if let Some(a) = arg {
                        default_domain = a;
                    }
                }
                b'D' => {
                    if let Some(a) = arg {
                        search_dirs.push(a.to_vec());
                    }
                }
                b'j' => join_existing = true,
                b'k' | b'K' => match arg {
                    None | Some(b"") => {
                        keywords.clear();
                    }
                    Some(spec) => {
                        if let Some(kw) = parse_keyword_spec(spec) {
                            keywords.push(kw);
                        } else {
                            emit_diag(sys, program_name, None, b"invalid keyword specification");
                            return 1;
                        }
                    }
                },
                b'L' => {
                    if let Some(lang) = arg {
                        if !lang.eq_ignore_ascii_case(b"C") && !lang.eq_ignore_ascii_case(b"C++") {
                            let mut msg = Vec::from(b"language not supported: ".as_slice());
                            msg.extend_from_slice(lang);
                            emit_diag(sys, program_name, None, &msg);
                            return 1;
                        }
                    }
                }
                b'n' => add_location = true,
                b'o' => output_opt = arg,
                b'p' => output_dir = arg,
                b's' => sort_output = true,
                b'x' => {
                    if let Some(a) = arg {
                        exclude_files.push(a);
                    }
                }
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_diag(sys, program_name, None, b"no input file given");
        return 1;
    }

    let out_path: Vec<u8> = match output_opt {
        Some(b"-") => b"-".to_vec(),
        Some(p) => {
            if let Some(dir) = output_dir {
                join_path(dir, p)
            } else {
                p.to_vec()
            }
        }
        None => {
            let mut fname = Vec::from(default_domain);
            fname.extend_from_slice(b".po");
            if let Some(dir) = output_dir {
                join_path(dir, &fname)
            } else {
                fname
            }
        }
    };

    let mut excluded_ids: BTreeSet<Vec<u8>> = BTreeSet::new();
    for xfile in exclude_files {
        match sys.read_file(xfile) {
            Ok(data) => match parse_po_sections(&data) {
                Ok(secs) => {
                    for sec in secs {
                        for e in sec.entries {
                            excluded_ids.insert(e.msgid);
                        }
                    }
                }
                Err(err_msg) => {
                    emit_diag(sys, program_name, None, &err_msg);
                    return 1;
                }
            },
            Err(errno) => {
                let mut msg = Vec::from(xfile);
                msg.extend_from_slice(b": cannot open exclude file");
                emit_diag(sys, program_name, Some(errno), &msg);
                return 1;
            }
        }
    }

    let mut entries: Vec<PoEntry> = Vec::new();
    let mut index_map: BTreeMap<(Option<Vec<u8>>, Vec<u8>), usize> = BTreeMap::new();

    if join_existing && out_path != b"-" {
        if let Ok(existing_data) = sys.read_file(&out_path) {
            match parse_po_sections(&existing_data) {
                Ok(secs) => {
                    for sec in secs {
                        for e in sec.entries {
                            let key = (e.msgctxt.clone(), e.msgid.clone());
                            if !index_map.contains_key(&key) {
                                let idx = entries.len();
                                entries.push(e);
                                index_map.insert(key, idx);
                            }
                        }
                    }
                }
                Err(err_msg) => {
                    emit_diag(sys, program_name, None, &err_msg);
                    return 1;
                }
            }
        }
    }

    let mut exit_code = 0i32;
    for &file in &parsed.operands {
        match read_with_search_dirs(file, &search_dirs, sys) {
            Ok((_resolved, data)) => {
                let toks = tokenize_c(&data);
                extract_from_c_tokens(
                    file,
                    &toks,
                    extract_all,
                    &keywords,
                    add_comments,
                    comment_tag.as_deref(),
                    &mut entries,
                    &mut index_map,
                );
            }
            Err(errno) => {
                let mut msg = Vec::from(file);
                msg.extend_from_slice(b": cannot open file");
                emit_diag(sys, program_name, Some(errno), &msg);
                exit_code = 1;
            }
        }
    }

    if !excluded_ids.is_empty() {
        entries.retain(|e| !excluded_ids.contains(&e.msgid));
    }

    if sort_output {
        entries.sort_by(|a, b| {
            let a_hdr = a.msgctxt.is_none() && a.msgid.is_empty();
            let b_hdr = b.msgctxt.is_none() && b.msgid.is_empty();
            b_hdr
                .cmp(&a_hdr)
                .then_with(|| a.msgid.cmp(&b.msgid))
                .then_with(|| a.msgctxt.cmp(&b.msgctxt))
        });
    }

    let po_bytes = format_po_file(&entries, add_location, true);
    if write_output_target(sys, program_name, &out_path, &po_bytes).is_err() {
        return 1;
    }

    exit_code
}

// ============================================================================
// 6. msgfmt
// ============================================================================

const MO_MAGIC_LE: u32 = 0x9504_12de;
const MO_MAGIC_BE: u32 = 0xde12_0495;

fn mo_hash_string(s: &[u8]) -> u32 {
    let mut hval: u32 = 0;
    for &b in s {
        if b == 0 {
            break;
        }
        hval = (hval << 4).wrapping_add(u32::from(b));
        let g = hval & 0xf000_0000;
        if g != 0 {
            hval ^= g >> 24;
            hval ^= g;
        }
    }
    hval
}

fn is_prime(n: usize) -> bool {
    if n < 2 {
        return false;
    }
    if n == 2 || n == 3 {
        return true;
    }
    if n % 2 == 0 || n % 3 == 0 {
        return false;
    }
    let mut d = 5usize;
    while d * d <= n {
        if n % d == 0 || n % (d + 2) == 0 {
            return false;
        }
        d += 6;
    }
    true
}

fn next_prime(mut n: usize) -> usize {
    if n <= 3 {
        return 3;
    }
    if n % 2 == 0 {
        n += 1;
    }
    while !is_prime(n) {
        n += 2;
    }
    n
}

fn extract_c_format_specs(s: &[u8]) -> Vec<u8> {
    let mut specs = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        if s[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= s.len() {
            break;
        }
        if s[i] == b'%' {
            i += 1;
            continue;
        }
        // Flags
        while i < s.len() && matches!(s[i], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
            i += 1;
        }
        // Width
        if i < s.len() && s[i] == b'*' {
            specs.push(b'*');
            i += 1;
        } else {
            while i < s.len() && s[i].is_ascii_digit() {
                i += 1;
            }
        }
        // Precision
        if i < s.len() && s[i] == b'.' {
            i += 1;
            if i < s.len() && s[i] == b'*' {
                specs.push(b'*');
                i += 1;
            } else {
                while i < s.len() && s[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        // Length modifier
        while i < s.len() && matches!(s[i], b'h' | b'l' | b'j' | b'z' | b't' | b'L') {
            specs.push(s[i]);
            i += 1;
        }
        if i < s.len() {
            specs.push(s[i]);
            specs.push(b';');
            i += 1;
        }
    }
    specs
}

fn check_po_entry_validity(entry: &PoEntry, check_format_implicit: bool) -> Option<&'static [u8]> {
    if entry.msgid.is_empty() || entry.is_untranslated() {
        return None;
    }
    let check_nl = |orig: &[u8], trans: &[u8]| -> Option<&'static [u8]> {
        if orig.starts_with(b"\n") != trans.starts_with(b"\n") {
            return Some(b"msgid and msgstr mismatch on leading newline");
        }
        if orig.ends_with(b"\n") != trans.ends_with(b"\n") {
            return Some(b"msgid and msgstr mismatch on trailing newline");
        }
        None
    };

    let has_c_format = entry.flags.iter().any(|f| f == b"c-format");
    let has_no_c_format = entry.flags.iter().any(|f| f == b"no-c-format");
    let do_c_format = has_c_format || (check_format_implicit && !has_no_c_format);

    if let Some(ref plural) = entry.msgid_plural {
        for (&idx, trans) in &entry.msgstr_plural {
            let ref_src = if idx == 0 { &entry.msgid } else { plural };
            if let Some(err) = check_nl(ref_src, trans) {
                return Some(err);
            }
            if do_c_format
                && extract_c_format_specs(&entry.msgid) != extract_c_format_specs(trans)
                && extract_c_format_specs(plural) != extract_c_format_specs(trans)
            {
                return Some(b"format specifications in msgid and msgstr[N] do not match");
            }
        }
    } else {
        if let Some(err) = check_nl(&entry.msgid, &entry.msgstr_singular) {
            return Some(err);
        }
        if do_c_format
            && extract_c_format_specs(&entry.msgid) != extract_c_format_specs(&entry.msgstr_singular)
        {
            return Some(b"format specifications in msgid and msgstr do not match");
        }
    }
    None
}

fn compile_mo_bytes(entries: &[PoEntry]) -> Vec<u8> {
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
    for e in entries {
        let mut orig = Vec::new();
        if let Some(ref ctx) = e.msgctxt {
            orig.extend_from_slice(ctx);
            orig.push(0x04);
        }
        orig.extend_from_slice(&e.msgid);
        if let Some(ref pl) = e.msgid_plural {
            orig.push(0);
            orig.extend_from_slice(pl);
        }

        let mut trans = Vec::new();
        if e.msgid_plural.is_some() {
            let max_idx = e.msgstr_plural.keys().copied().max().unwrap_or(0);
            for k in 0..=max_idx {
                if k > 0 {
                    trans.push(0);
                }
                if let Some(val) = e.msgstr_plural.get(&k) {
                    trans.extend_from_slice(val);
                }
            }
        } else {
            trans.extend_from_slice(&e.msgstr_singular);
        }
        pairs.push((orig, trans));
    }

    // Sort lexicographically by original string bytes (unsigned strcmp order)
    pairs.sort_by(|a, b| a.0.cmp(&b.0));

    let n = pairs.len();
    let orig_table_off = 28usize;
    let trans_table_off = orig_table_off + n * 8;
    let hash_size = if n == 0 { 0usize } else { next_prime((n * 4) / 3 + 1) };
    let hash_table_off = if hash_size == 0 { 0usize } else { trans_table_off + n * 8 };
    let strings_start = trans_table_off + n * 8 + hash_size * 4;

    let mut orig_meta: Vec<(u32, u32)> = Vec::with_capacity(n);
    let mut trans_meta: Vec<(u32, u32)> = Vec::with_capacity(n);
    let mut orig_blob = Vec::new();
    let mut trans_blob = Vec::new();

    for (orig, _) in &pairs {
        orig_meta.push((orig.len() as u32, (strings_start + orig_blob.len()) as u32));
        orig_blob.extend_from_slice(orig);
        orig_blob.push(0);
    }

    let trans_start = strings_start + orig_blob.len();
    for (_, trans) in &pairs {
        trans_meta.push((trans.len() as u32, (trans_start + trans_blob.len()) as u32));
        trans_blob.extend_from_slice(trans);
        trans_blob.push(0);
    }

    let mut hash_table = vec![0u32; hash_size];
    if hash_size > 0 {
        for (idx, (orig, _)) in pairs.iter().enumerate() {
            let hval = mo_hash_string(orig) as usize;
            let mut pos = hval % hash_size;
            let incr = 1 + (hval % (hash_size - 2));
            while hash_table[pos] != 0 {
                pos = (pos + incr) % hash_size;
            }
            hash_table[pos] = (idx + 1) as u32;
        }
    }

    let total_len = trans_start + trans_blob.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&MO_MAGIC_LE.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // revision 0
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.extend_from_slice(&(orig_table_off as u32).to_le_bytes());
    out.extend_from_slice(&(trans_table_off as u32).to_le_bytes());
    out.extend_from_slice(&(hash_size as u32).to_le_bytes());
    out.extend_from_slice(&(hash_table_off as u32).to_le_bytes());

    for (len, off) in orig_meta {
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
    }
    for (len, off) in trans_meta {
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
    }
    for slot in hash_table {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    out.extend_from_slice(&orig_blob);
    out.extend_from_slice(&trans_blob);
    out
}

pub fn run_msgfmt(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_STATISTICS: i32 = 256;
    const SPECS: [OptSpec<'static>; 9] = [
        OptSpec { long: "check", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "check-format", short: None, arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "directory", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
        OptSpec { long: "use-fuzzy", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "output-file", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
        OptSpec { long: "statistics", short: None, arg_kind: OptArgKind::None, val: OPT_STATISTICS },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "check-header", short: None, arg_kind: OptArgKind::None, val: b'c' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut check = false;
    let mut use_fuzzy = false;
    let mut out_opt: Option<&[u8]> = None;
    let mut search_dirs: Vec<Vec<u8>> = Vec::new();
    let mut append_mo_suffix = false;
    let mut statistics = false;
    let mut verbose = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let help = b"Usage: msgfmt [-c] [-f] [-o outfile] [-D dir]... [--statistics] [-v] filename.po...\n";
                return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let ver = b"msgfmt (rustbox)\n";
                return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => match val {
                v if v == b'c' as i32 => check = true,
                v if v == b'f' as i32 => use_fuzzy = true,
                v if v == b'o' as i32 => out_opt = arg,
                v if v == b'D' as i32 => {
                    if let Some(a) = arg {
                        search_dirs.push(a.to_vec());
                    }
                }
                v if v == b'S' as i32 => append_mo_suffix = true,
                v if v == b'v' as i32 => verbose = true,
                OPT_STATISTICS => statistics = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_diag(sys, program_name, None, b"no input file given");
        return 1;
    }

    let mut domain_entries: BTreeMap<Vec<u8>, Vec<PoEntry>> = BTreeMap::new();
    let mut domain_seen_keys: BTreeMap<Vec<u8>, BTreeSet<(Option<Vec<u8>>, Vec<u8>)>> = BTreeMap::new();

    let mut translated_cnt = 0usize;
    let mut fuzzy_cnt = 0usize;
    let mut untranslated_cnt = 0usize;

    for &file in &parsed.operands {
        let data = match read_with_search_dirs(file, &search_dirs, sys) {
            Ok((_p, d)) => d,
            Err(errno) => {
                let mut msg = Vec::from(file);
                msg.extend_from_slice(b": error while opening file for reading");
                emit_diag(sys, program_name, Some(errno), &msg);
                return 1;
            }
        };

        let secs = match parse_po_sections(&data) {
            Ok(s) => s,
            Err(err_msg) => {
                emit_diag(sys, program_name, None, &err_msg);
                return 1;
            }
        };

        for sec in secs {
            let target_domain = if out_opt.is_some() {
                b"messages".to_vec()
            } else {
                sec.domain
            };
            let list = domain_entries.entry(target_domain.clone()).or_default();
            let seen = domain_seen_keys.entry(target_domain).or_default();

            for entry in sec.entries {
                let is_header = entry.msgctxt.is_none() && entry.msgid.is_empty();
                let key = (entry.msgctxt.clone(), entry.msgid.clone());
                if seen.contains(&key) {
                    if is_header {
                        // POSIX EXT#7: ignore subsequent headers when combining domains
                        continue;
                    }
                    emit_diag(sys, program_name, None, b"duplicate message definition");
                    return 1;
                }
                seen.insert(key);

                if entry.is_fuzzy() && !use_fuzzy {
                    if !is_header {
                        fuzzy_cnt += 1;
                    }
                    continue;
                }
                if entry.is_untranslated() {
                    if !is_header {
                        untranslated_cnt += 1;
                    }
                    continue;
                }
                if check {
                    if let Some(err_msg) = check_po_entry_validity(&entry, verbose) {
                        emit_diag(sys, program_name, None, err_msg);
                        return 1;
                    }
                }
                if !is_header {
                    translated_cnt += 1;
                }
                list.push(entry);
            }
        }
    }

    if let Some(out_file) = out_opt {
        let entries = domain_entries.remove(b"messages".as_slice()).unwrap_or_default();
        let mo_bytes = compile_mo_bytes(&entries);
        if write_output_target(sys, program_name, out_file, &mo_bytes).is_err() {
            return 1;
        }
    } else {
        if domain_entries.is_empty() {
            domain_entries.insert(b"messages".to_vec(), Vec::new());
        }
        for (dom, entries) in domain_entries {
            let mut fname = dom;
            if append_mo_suffix || !fname.ends_with(b".mo") {
                if !fname.ends_with(b".mo") {
                    fname.extend_from_slice(b".mo");
                }
            }
            let mo_bytes = compile_mo_bytes(&entries);
            if write_output_target(sys, program_name, &fname, &mo_bytes).is_err() {
                return 1;
            }
        }
    }

    if statistics || verbose {
        let msg_word = if translated_cnt == 1 { "message" } else { "messages" };
        let mut stat_line = format!("{translated_cnt} translated {msg_word}");
        if fuzzy_cnt > 0 {
            let fword = if fuzzy_cnt == 1 { "translation" } else { "translations" };
            stat_line.push_str(&format!(", {fuzzy_cnt} fuzzy {fword}"));
        }
        if untranslated_cnt > 0 {
            let uword = if untranslated_cnt == 1 { "message" } else { "messages" };
            stat_line.push_str(&format!(", {untranslated_cnt} untranslated {uword}"));
        }
        stat_line.push_str(".\n");
        emit_stderr(sys, stat_line.as_bytes());
    }

    0
}

// ============================================================================
// 7 & 8. gettext & ngettext (.mo reader + Plural-Forms evaluator)
// ============================================================================

struct MoCatalog<'a> {
    data: &'a [u8],
    big_endian: bool,
    num_strings: usize,
    orig_table_off: usize,
    trans_table_off: usize,
    hash_size: usize,
    hash_table_off: usize,
}

impl<'a> MoCatalog<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 28 {
            return None;
        }
        let magic_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let big_endian = if magic_le == MO_MAGIC_LE {
            false
        } else if magic_le == MO_MAGIC_BE {
            true
        } else {
            return None;
        };

        let read_u32 = |off: usize| -> Option<u32> {
            let s = data.get(off..off + 4)?;
            Some(if big_endian {
                u32::from_be_bytes([s[0], s[1], s[2], s[3]])
            } else {
                u32::from_le_bytes([s[0], s[1], s[2], s[3]])
            })
        };

        let rev = read_u32(4)?;
        if (rev >> 16) > 1 {
            return None;
        }
        let num_strings = read_u32(8)? as usize;
        let orig_table_off = read_u32(12)? as usize;
        let trans_table_off = read_u32(16)? as usize;
        let hash_size = read_u32(20)? as usize;
        let hash_table_off = read_u32(24)? as usize;

        let table_bytes = num_strings.checked_mul(8)?;
        if orig_table_off.checked_add(table_bytes)? > data.len() {
            return None;
        }
        if trans_table_off.checked_add(table_bytes)? > data.len() {
            return None;
        }
        if hash_size > 0 {
            let hbytes = hash_size.checked_mul(4)?;
            if hash_table_off.checked_add(hbytes)? > data.len() {
                return None;
            }
        }

        Some(Self {
            data,
            big_endian,
            num_strings,
            orig_table_off,
            trans_table_off,
            hash_size,
            hash_table_off,
        })
    }

    fn read_u32(&self, off: usize) -> Option<u32> {
        let s = self.data.get(off..off + 4)?;
        Some(if self.big_endian {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        })
    }

    fn orig_at(&self, idx: usize) -> Option<&'a [u8]> {
        if idx >= self.num_strings {
            return None;
        }
        let base = self.orig_table_off + idx * 8;
        let len = self.read_u32(base)? as usize;
        let off = self.read_u32(base + 4)? as usize;
        self.data.get(off..off.checked_add(len)?)
    }

    fn trans_at(&self, idx: usize) -> Option<&'a [u8]> {
        if idx >= self.num_strings {
            return None;
        }
        let base = self.trans_table_off + idx * 8;
        let len = self.read_u32(base)? as usize;
        let off = self.read_u32(base + 4)? as usize;
        self.data.get(off..off.checked_add(len)?)
    }

    fn lookup_index(&self, key: &[u8]) -> Option<usize> {
        fn orig_key_head(raw: &[u8]) -> &[u8] {
            match raw.iter().position(|&b| b == 0) {
                Some(pos) => &raw[..pos],
                None => raw,
            }
        }

        // Try hash table first when present and valid
        if self.hash_size > 2 {
            let hval = mo_hash_string(key) as usize;
            let mut pos = hval % self.hash_size;
            let incr = 1 + (hval % (self.hash_size - 2));
            let mut probes = 0usize;
            while probes < self.hash_size {
                let slot = self.read_u32(self.hash_table_off + pos * 4)? as usize;
                if slot == 0 {
                    break;
                }
                let idx = slot - 1;
                if let Some(orig) = self.orig_at(idx) {
                    if orig_key_head(orig) == key {
                        return Some(idx);
                    }
                }
                pos = (pos + incr) % self.hash_size;
                probes += 1;
            }
        }

        // Binary search fallback over sorted O table
        let mut lo = 0usize;
        let mut hi = self.num_strings;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let orig = self.orig_at(mid)?;
            let head = orig_key_head(orig);
            match head.cmp(key) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    fn lookup(&self, key: &[u8]) -> Option<&'a [u8]> {
        let idx = self.lookup_index(key)?;
        self.trans_at(idx)
    }
}

struct PluralExprParser<'a> {
    src: &'a [u8],
    pos: usize,
    n: u64,
}

impl<'a> PluralExprParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn starts_with(&mut self, s: &[u8]) -> bool {
        self.skip_ws();
        self.src[self.pos..].starts_with(s)
    }

    fn parse_ternary(&mut self) -> Option<u64> {
        let cond = self.parse_or()?;
        if self.peek() == Some(b'?') {
            self.pos += 1;
            let t_val = self.parse_ternary()?;
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            let f_val = self.parse_ternary()?;
            Some(if cond != 0 { t_val } else { f_val })
        } else {
            Some(cond)
        }
    }

    fn parse_or(&mut self) -> Option<u64> {
        let mut lhs = self.parse_and()?;
        while self.starts_with(b"||") {
            self.pos += 2;
            let rhs = self.parse_and()?;
            lhs = if lhs != 0 || rhs != 0 { 1 } else { 0 };
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<u64> {
        let mut lhs = self.parse_eq()?;
        while self.starts_with(b"&&") {
            self.pos += 2;
            let rhs = self.parse_eq()?;
            lhs = if lhs != 0 && rhs != 0 { 1 } else { 0 };
        }
        Some(lhs)
    }

    fn parse_eq(&mut self) -> Option<u64> {
        let mut lhs = self.parse_rel()?;
        loop {
            if self.starts_with(b"==") {
                self.pos += 2;
                let rhs = self.parse_rel()?;
                lhs = u64::from(lhs == rhs);
            } else if self.starts_with(b"!=") {
                self.pos += 2;
                let rhs = self.parse_rel()?;
                lhs = u64::from(lhs != rhs);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_rel(&mut self) -> Option<u64> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.starts_with(b"<=") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                lhs = u64::from(lhs <= rhs);
            } else if self.starts_with(b">=") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                lhs = u64::from(lhs >= rhs);
            } else if self.peek() == Some(b'<') {
                self.pos += 1;
                let rhs = self.parse_add()?;
                lhs = u64::from(lhs < rhs);
            } else if self.peek() == Some(b'>') {
                self.pos += 1;
                let rhs = self.parse_add()?;
                lhs = u64::from(lhs > rhs);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<u64> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.wrapping_add(rhs);
                }
                Some(b'-') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.wrapping_sub(rhs);
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<u64> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = lhs.wrapping_mul(rhs);
                }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = if rhs == 0 { 0 } else { lhs / rhs };
                }
                Some(b'%') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = if rhs == 0 { 0 } else { lhs % rhs };
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<u64> {
        match self.peek() {
            Some(b'!') => {
                self.pos += 1;
                let v = self.parse_unary()?;
                Some(u64::from(v == 0))
            }
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(b'-') => {
                self.pos += 1;
                let v = self.parse_unary()?;
                Some(0u64.wrapping_sub(v))
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Option<u64> {
        match self.peek()? {
            b'(' => {
                self.pos += 1;
                let v = self.parse_ternary()?;
                if self.peek() != Some(b')') {
                    return None;
                }
                self.pos += 1;
                Some(v)
            }
            b'n' => {
                self.pos += 1;
                Some(self.n)
            }
            b'0'..=b'9' => {
                let start = self.pos;
                while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                parse_u64_ascii(&self.src[start..self.pos])
            }
            _ => None,
        }
    }
}

fn eval_plural_forms(header: &[u8], n: u64) -> (usize, usize) {
    // Default English rule: nplurals=2; plural=(n != 1);
    let default_idx = usize::from(n != 1);
    let mut nplurals = 2usize;
    let mut plural_expr: Option<&[u8]> = None;

    for line in header.split(|&b| b == b'\n') {
        let line = trim_ascii_ws(line);
        let lower_prefix = line.get(..13).map(|p| p.eq_ignore_ascii_case(b"plural-forms:")).unwrap_or(false);
        if !lower_prefix {
            continue;
        }
        let rest = &line[13..];
        for part in rest.split(|&b| b == b';') {
            let t = trim_ascii_ws(part);
            if let Some(after) = t.strip_prefix(b"nplurals") {
                let a = trim_ascii_ws(after);
                if let Some(val) = a.strip_prefix(b"=") {
                    if let Some(np) = parse_usize_ascii(trim_ascii_ws(val)) {
                        nplurals = np.max(1);
                    }
                }
            } else if let Some(after) = t.strip_prefix(b"plural") {
                let a = trim_ascii_ws(after);
                if let Some(expr) = a.strip_prefix(b"=") {
                    plural_expr = Some(trim_ascii_ws(expr));
                }
            }
        }
    }

    let Some(expr) = plural_expr else {
        return (nplurals, default_idx);
    };
    let mut parser = PluralExprParser {
        src: expr,
        pos: 0,
        n,
    };
    if let Some(val) = parser.parse_ternary() {
        parser.skip_ws();
        if parser.pos == parser.src.len() {
            let idx = usize::try_from(val).unwrap_or(default_idx);
            if idx < nplurals {
                return (nplurals, idx);
            }
        }
    }
    (nplurals, default_idx)
}

fn expand_locale_variants(locale: &[u8]) -> Vec<Vec<u8>> {
    // Parse `lang[_TERRITORY][.codeset][@modifier]`
    let (base_mod, modifier) = match locale.iter().position(|&b| b == b'@') {
        Some(pos) => (&locale[..pos], Some(&locale[pos..])),
        None => (locale, None),
    };
    let (base_cs, codeset) = match base_mod.iter().position(|&b| b == b'.') {
        Some(pos) => (&base_mod[..pos], Some(&base_mod[pos..])),
        None => (base_mod, None),
    };
    let (lang, territory) = match base_cs.iter().position(|&b| b == b'_') {
        Some(pos) => (&base_cs[..pos], Some(&base_cs[pos..])),
        None => (base_cs, None),
    };

    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut push_uniq = |parts: &[Option<&[u8]>]| {
        let mut buf = Vec::new();
        for p in parts.iter().flatten() {
            buf.extend_from_slice(p);
        }
        if !buf.is_empty() && !out.contains(&buf) {
            out.push(buf);
        }
    };

    push_uniq(&[Some(lang), territory, codeset, modifier]);
    push_uniq(&[Some(lang), territory, codeset]);
    push_uniq(&[Some(lang), territory, modifier]);
    push_uniq(&[Some(lang), territory]);
    push_uniq(&[Some(lang), codeset, modifier]);
    push_uniq(&[Some(lang), codeset]);
    push_uniq(&[Some(lang), modifier]);
    push_uniq(&[Some(lang)]);
    out
}

fn resolve_locale_candidates(sys: &dyn Sys) -> Vec<Vec<u8>> {
    let effective = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_MESSAGES").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()));

    let Some(eff) = effective else {
        return Vec::new();
    };
    if eff == b"C" || eff == b"POSIX" {
        return Vec::new();
    }

    let mut cands = Vec::new();
    if let Some(lang_list) = sys.env_var(b"LANGUAGE").filter(|v| !v.is_empty()) {
        for item in lang_list.split(|&b| b == b':') {
            if item.is_empty() || item == b"C" || item == b"POSIX" {
                continue;
            }
            for v in expand_locale_variants(item) {
                if !cands.contains(&v) {
                    cands.push(v);
                }
            }
        }
    }
    for v in expand_locale_variants(&eff) {
        if !cands.contains(&v) {
            cands.push(v);
        }
    }
    cands
}

fn expand_nlspath_template(tpl: &[u8], domain: &[u8], locale: &[u8]) -> Vec<u8> {
    let (base_mod, _) = match locale.iter().position(|&b| b == b'@') {
        Some(p) => (&locale[..p], Some(&locale[p..])),
        None => (locale, None),
    };
    let (base_cs, codeset) = match base_mod.iter().position(|&b| b == b'.') {
        Some(p) => (&base_mod[..p], &base_mod[p + 1..]),
        None => (base_mod, b"".as_slice()),
    };
    let (lang, territory) = match base_cs.iter().position(|&b| b == b'_') {
        Some(p) => (&base_cs[..p], &base_cs[p + 1..]),
        None => (base_cs, b"".as_slice()),
    };

    let mut out = Vec::with_capacity(tpl.len() + domain.len() + locale.len());
    let mut i = 0usize;
    while i < tpl.len() {
        if tpl[i] == b'%' && i + 1 < tpl.len() {
            match tpl[i + 1] {
                b'N' => out.extend_from_slice(domain),
                b'L' => out.extend_from_slice(locale),
                b'l' => out.extend_from_slice(lang),
                b't' => out.extend_from_slice(territory),
                b'c' => out.extend_from_slice(codeset),
                b'%' => out.push(b'%'),
                other => {
                    out.push(b'%');
                    out.push(other);
                }
            }
            i += 2;
        } else {
            out.push(tpl[i]);
            i += 1;
        }
    }
    out
}

fn load_mo_catalog(domain: &[u8], sys: &dyn Sys) -> Option<Vec<u8>> {
    if domain.is_empty() {
        return None;
    }
    let locales = resolve_locale_candidates(sys);
    if locales.is_empty() {
        return None;
    }

    if let Some(nlspath) = sys.env_var(b"NLSPATH").filter(|v| !v.is_empty()) {
        for tpl in nlspath.split(|&b| b == b':') {
            if tpl.is_empty() {
                continue;
            }
            for loc in &locales {
                let candidate = expand_nlspath_template(tpl, domain, loc);
                if let Ok(bytes) = sys.read_file(&candidate) {
                    if MoCatalog::parse(&bytes).is_some() {
                        return Some(bytes);
                    }
                }
            }
        }
    }

    let domain_dir = sys
        .env_var(b"TEXTDOMAINDIR")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| b"/usr/share/locale".to_vec());

    for loc in &locales {
        let mut path = join_path(&domain_dir, loc);
        path.extend_from_slice(b"/LC_MESSAGES/");
        path.extend_from_slice(domain);
        path.extend_from_slice(b".mo");
        if let Ok(bytes) = sys.read_file(&path) {
            if MoCatalog::parse(&bytes).is_some() {
                return Some(bytes);
            }
        }
    }
    None
}

pub fn run_gettext(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 5] = [
        OptSpec { long: "domain", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
        OptSpec { long: "", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "shell-script", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut opt_domain: Option<&[u8]> = None;
    let mut expand_escapes = false;
    let mut suppress_newline = false;
    let mut shell_mode = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let help = b"Usage: gettext [OPTION] [[TEXTDOMAIN] MSGID]\n   or: gettext [OPTION] -s [MSGID]...\n";
                return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let ver = b"gettext (rustbox)\n";
                return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => match val as u8 {
                b'd' => opt_domain = arg,
                b'e' => expand_escapes = true,
                b'E' => expand_escapes = false,
                b'n' => suppress_newline = true,
                b's' => shell_mode = true,
                _ => {}
            },
        }
    }

    let (domain, msgids): (Vec<u8>, &[&[u8]]) = if shell_mode {
        let dom = opt_domain
            .map(|d| d.to_vec())
            .or_else(|| sys.env_var(b"TEXTDOMAIN"))
            .unwrap_or_default();
        (dom, &parsed.operands)
    } else {
        match parsed.operands.len() {
            0 => {
                emit_diag(sys, program_name, None, b"missing arguments");
                return 1;
            }
            1 => {
                let dom = opt_domain
                    .map(|d| d.to_vec())
                    .or_else(|| sys.env_var(b"TEXTDOMAIN"))
                    .unwrap_or_default();
                (dom, &parsed.operands[..1])
            }
            2 => (parsed.operands[0].to_vec(), &parsed.operands[1..2]),
            _ => {
                emit_diag(sys, program_name, None, b"too many arguments");
                return 1;
            }
        }
    };

    let mo_bytes = load_mo_catalog(&domain, sys);
    let mo = mo_bytes.as_deref().and_then(MoCatalog::parse);

    let mut out = Vec::new();
    let mut halted = false;

    for (idx, &raw_msgid) in msgids.iter().enumerate() {
        if shell_mode && idx > 0 {
            out.push(b' ');
        }
        let (key, stop_here) = if expand_escapes {
            unescape_c_bytes(raw_msgid, true)
        } else {
            (raw_msgid.to_vec(), false)
        };
        let translated = if !key.is_empty() {
            mo.as_ref().and_then(|cat| cat.lookup(&key)).unwrap_or(&key)
        } else {
            &key
        };
        out.extend_from_slice(translated);
        if stop_here {
            halted = true;
            break;
        }
    }

    if shell_mode && !suppress_newline && !halted {
        out.push(b'\n');
    }

    if write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    0
}

pub fn run_ngettext(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 5] = [
        OptSpec { long: "domain", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
        OptSpec { long: "", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "shell-script", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut opt_domain: Option<&[u8]> = None;
    let mut expand_escapes = false;
    let mut suppress_newline = false;
    let mut shell_mode = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let help = b"Usage: ngettext [OPTION] [TEXTDOMAIN] MSGID MSGID-PLURAL COUNT\n";
                return if write_stdout_checked(sys, program_name, help, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let ver = b"ngettext (rustbox)\n";
                return if write_stdout_checked(sys, program_name, ver, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => match val as u8 {
                b'd' => opt_domain = arg,
                b'e' => expand_escapes = true,
                b'E' => expand_escapes = false,
                b'n' => suppress_newline = true,
                b's' => shell_mode = true,
                _ => {}
            },
        }
    }

    let (domain, raw_msgid, raw_plural, raw_count) = match parsed.operands.len() {
        3 => {
            let dom = opt_domain
                .map(|d| d.to_vec())
                .or_else(|| sys.env_var(b"TEXTDOMAIN"))
                .unwrap_or_default();
            (dom, parsed.operands[0], parsed.operands[1], parsed.operands[2])
        }
        4 => (
            parsed.operands[0].to_vec(),
            parsed.operands[1],
            parsed.operands[2],
            parsed.operands[3],
        ),
        0..=2 => {
            emit_diag(sys, program_name, None, b"missing arguments");
            return 1;
        }
        _ => {
            emit_diag(sys, program_name, None, b"too many arguments");
            return 1;
        }
    };

    let Some(count) = parse_u64_ascii(raw_count) else {
        emit_diag(sys, program_name, None, b"invalid count argument");
        return 1;
    };

    let (msgid, stop_singular) = if expand_escapes {
        unescape_c_bytes(raw_msgid, true)
    } else {
        (raw_msgid.to_vec(), false)
    };
    let (msgid_plural, stop_plural) = if expand_escapes {
        unescape_c_bytes(raw_plural, true)
    } else {
        (raw_plural.to_vec(), false)
    };
    let stop_here = if count == 1 { stop_singular } else { stop_plural };

    let fallback: &[u8] = if count == 1 { &msgid } else { &msgid_plural };

    let mo_bytes = load_mo_catalog(&domain, sys);
    let mo = mo_bytes.as_deref().and_then(MoCatalog::parse);

    let result: &[u8] = if let Some(ref cat) = mo {
        if !msgid.is_empty() {
            if let Some(trans_raw) = cat.lookup(&msgid) {
                let header = cat.lookup(b"").unwrap_or(b"");
                let (_nplurals, plural_idx) = eval_plural_forms(header, count);
                let forms: Vec<&[u8]> = trans_raw.split(|&b| b == 0).collect();
                forms
                    .get(plural_idx)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(fallback)
            } else {
                fallback
            }
        } else {
            fallback
        }
    } else {
        fallback
    };

    let mut out = result.to_vec();
    if shell_mode && !suppress_newline && !stop_here {
        out.push(b'\n');
    }
    if write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    0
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

    #[derive(Default)]
    struct TestSys {
        mock: MockSys,
        open_writes: Vec<(i32, Vec<u8>, Vec<u8>)>,
        next_fd: i32,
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
            if let Some(pos) = self.open_writes.iter().position(|(f, _, _)| *f == fd) {
                let (_, path, buf) = self.open_writes.remove(pos);
                self.mock.files.insert(path, buf);
                return Ok(());
            }
            self.mock.close_fd(fd)
        }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.mock.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, p: i32, s: i32) -> Result<(), i32> { self.mock.kill_signal(p, s) }
        fn ignore_signal(&mut self, s: i32) { self.mock.ignore_signal(s) }
        fn open_file_read(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_file_read(p) }
        fn read_fd(&mut self, fd: i32, b: &mut [u8]) -> Result<usize, i32> { self.mock.read_fd(fd, b) }
        fn open_write_target(&mut self, path: &[u8], _append: bool) -> Result<i32, i32> {
            self.next_fd += 1;
            let fd = 100 + self.next_fd;
            self.open_writes.push((fd, path.to_vec(), Vec::new()));
            Ok(fd)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            if let Some((_, _, buf)) = self.open_writes.iter_mut().find(|(f, _, _)| *f == fd) {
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
        fn open_create_mode(&mut self, p: &[u8], _m: u32, trunc: bool, excl: bool) -> Result<i32, i32> {
            if excl && self.mock.files.contains_key(p) {
                return Err(17);
            }
            let init = if trunc || !self.mock.files.contains_key(p) {
                Vec::new()
            } else {
                self.mock.files.get(p).cloned().unwrap_or_default()
            };
            self.next_fd += 1;
            let fd = 100 + self.next_fd;
            self.open_writes.push((fd, p.to_vec(), init));
            Ok(fd)
        }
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
        fn ioprio_set(&mut self, w: i32, who: i32, ip: i32) -> Result<(), i32> { self.mock.ioprio_set(w, who, ip) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.mock.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.mock.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.mock.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, c: i32) -> Result<(), i32> { self.mock.cleanup_old_root_if_initramfs(c) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.mock.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.mock.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, r: i32, bm: u64, bn: u64) -> Result<(u64, u64), i32> { self.mock.raw_ioctl(fd, s, r, bm, bn) }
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
        fn pidfd_ns_ioctl(&self, p: i32, c: u64) -> Result<i32, i32> { self.mock.pidfd_ns_ioctl(p, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, ns: i64) -> Result<i32, (&'static [u8], i32)> { self.mock.timerfd_open_monotonic(s, ns) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.mock.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, e: i32, f: i32, t: u64) -> Result<(), i32> { self.mock.epoll_add_in(e, f, t) }
        fn epoll_del_fd(&mut self, e: i32, f: i32) -> Result<(), i32> { self.mock.epoll_del_fd(e, f) }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> { self.mock.epoll_wait_one(e) }
        fn sysv_shmget(&mut self, k: i32, s: usize, sf: i32) -> Result<i32, i32> { self.mock.sysv_shmget(k, s, sf) }
        fn sysv_msgget(&mut self, k: i32, mf: i32) -> Result<i32, i32> { self.mock.sysv_msgget(k, mf) }
        fn sysv_semget(&mut self, k: i32, ns: i32, sf: i32) -> Result<i32, i32> { self.mock.sysv_semget(k, ns, sf) }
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
        fn blkpr_ioctl(&mut self, fd: i32, c: u8, k: u64, ok: u64, pt: u32, f: u32) -> Result<i32, i32> { self.mock.blkpr_ioctl(fd, c, k, ok, pt, f) }
        fn ldattach_run(&mut self, d: &[u8], l: i32, s: i32, b: u8, p: u8, st: u8, si: u32, ci: u32, i: Option<&[u8]>, ps: u32, gm: u32, db: bool, pn: &[u8]) -> Result<(), (u8, i32)> { self.mock.ldattach_run(d, l, s, b, p, st, si, ci, i, ps, gm, db, pn) }
        fn open_ro_flags(&mut self, p: &[u8], nb: bool) -> Result<i32, i32> { self.mock.open_ro_flags(p, nb) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, k: u8, iv: i64, np: bool) -> Result<u64, i32> { self.mock.blockdev_ioctl_typed(fd, ioc, k, iv, np) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.mock.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], m: u8) -> Result<(i32, u8), i32> { self.mock.open_flock_file(p, m) }
        fn acquire_file_lock(&mut self, fd: i32, u: bool, op: i32, nb: bool, st: i64, l: i64, to: Option<(i64, i64)>) -> Result<(), i32> { self.mock.acquire_file_lock(fd, u, op, nb, st, l, to) }
        fn fork_exec_wait_flock(&mut self, cf: Option<i32>, c: &[u8], a: &[&[u8]], pn: &[u8]) -> Result<i32, i32> { self.mock.fork_exec_wait_flock(cf, c, a, pn) }
        fn page_size(&self) -> usize { self.mock.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.mock.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, p: bool) -> Result<(), i32> { self.mock.fallocate_fd(fd, m, o, l, p) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.mock.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.mock.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, fs: u64, ps: usize) -> Result<u64, (u8, i32)> { self.mock.mincore_resident_pages(fd, fs, ps) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.mock.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.mock.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, pol: i32, pr: i32) -> Result<(), i32> { self.mock.sched_setscheduler_pid(p, pol, pr) }
        fn open_rfkill(&mut self, r: bool, nb: bool) -> Result<i32, (u8, i32)> { self.mock.open_rfkill(r, nb) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.mock.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.mock.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, n: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.mock.blkzone_report_ioctl(fd, s, n) }
        fn blkzone_range_ioctl(&mut self, fd: i32, o: u8, s: u64, ns: u64) -> Result<(), i32> { self.mock.blkzone_range_ioctl(fd, o, s, ns) }
        fn sysv_ipc_rmid(&mut self, k: u8, id: i32) -> Result<(), i32> { self.mock.sysv_ipc_rmid(k, id) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.mock.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, idx: i32) -> Result<(i32, i32), i32> { self.mock.sysv_ipc_stat_id(k, idx) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.mock.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, ml: u64) -> Result<u64, i32> { self.mock.fitrim_ioctl(fd, s, l, ml) }
        fn prlimit64_call(&mut self, p: i32, r: i32, nl: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.mock.prlimit64_call(p, r, nl) }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.mock.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.mock.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &RtcDateTime) -> Result<(), i32> { self.mock.rtc_wkalm_set(fd, e, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, a: bool) -> Result<(), i32> { self.mock.rtc_alarm_set(fd, dt, a) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.mock.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.mock.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, p: i32) -> Result<i32, i32> { self.mock.wdctl_set_pretimeout(fd, p) }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> { self.mock.wdctl_set_options(fd, f) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.mock.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.mock.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, pf: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.mock.pidfd_send_sig(pf, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.mock.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.mock.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, id: i32, c: i32) -> Result<(i32, [u8; 256]), i32> { self.mock.sysv_ipc_ctl_buf(k, id, c) }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_gettime_id(c) }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_getres_id(c) }
        fn unix_stream_call_uuidd(&mut self, s: &[u8], r: &[u8], m: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.mock.unix_stream_call_uuidd(s, r, m) }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> { self.mock.tioclinux_ioctl(fd, a) }
        fn klogctl_call(&mut self, s: i32, l: i32) -> Result<i32, i32> { self.mock.klogctl_call(s, l) }
        fn unix_socket_connect(&mut self, s: &[u8], sm: u8) -> Result<i32, i32> { self.mock.unix_socket_connect(s, sm) }
        fn setns_fd(&mut self, fd: i32, n: i32) -> Result<(), i32> { self.mock.setns_fd(fd, n) }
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
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], ft: Option<&[u8]>, fl: u64, d: Option<&[u8]>) -> Result<(), i32> { self.mock.mount_fs(s, t, ft, fl, d) }
        fn klogctl_read_buf(&mut self, s: i32, b: &mut [u8]) -> Result<usize, i32> { self.mock.klogctl_read_buf(s, b) }
        fn swapon_path(&mut self, p: &[u8], sf: i32) -> Result<(), i32> { self.mock.swapon_path(p, sf) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.mock.unshare_flags(f) }
        fn run_pty_script(&mut self, s: &[u8], c: Option<&[u8]>, ea: Option<&[&[u8]]>, ec: bool, ofd: Option<i32>, mb: Option<u64>, fl: bool) -> Result<(i32, bool), (&'static [u8], i32)> { self.mock.run_pty_script(s, c, ea, ec, ofd, mb, fl) }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> { self.mock.xattr_list(p, f) }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> { self.mock.xattr_get(p, n, f) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, f: bool) -> Result<(), i32> { self.mock.xattr_set(p, n, v, fl, f) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.mock.xattr_remove(p, n, f) }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<NetlinkRoute>, i32> { self.mock.netlink_dump_routes(f) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], cs: bool, ss: bool) -> Result<(i32, Vec<u8>), i32> { self.mock.fork_exec_capture(f, a, e, cs, ss) }
    }

    #[test]
    fn ctags_vi_tags_and_x_index() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"demo.c".to_vec(),
            b"#define MAX_ITEMS 64\n\
#define SQR(x) ((x) * (x))\n\
struct Point {\n\
    int x;\n\
    int y;\n\
};\n\
typedef unsigned long ulong_t;\n\
int helper(int v) {\n\
    return SQR(v);\n\
}\n\
int main(void) {\n\
    return helper(2);\n\
}\n"
            .to_vec(),
        );

        assert_eq!(run_ctags(b"ctags", &[b"demo.c"], &mut sys), 0);
        let tags = sys.mock.files.get(b"tags".as_slice()).expect("tags file created");
        let tags_str = core::str::from_utf8(tags).expect("utf8");
        assert!(tags_str.contains("MAX_ITEMS\tdemo.c\t/^#define MAX_ITEMS 64$/\n"));
        assert!(tags_str.contains("Point\tdemo.c\t/^struct Point {$/\n"));
        assert!(tags_str.contains("SQR\tdemo.c\t/^#define SQR(x) ((x) * (x))$/\n"));
        assert!(tags_str.contains("helper\tdemo.c\t/^int helper(int v) {$/\n"));
        assert!(tags_str.contains("main\tdemo.c\t/^int main(void) {$/\n"));
        assert!(tags_str.contains("ulong_t\tdemo.c\t/^typedef unsigned long ulong_t;$/\n"));

        // Verify sorted order
        let names: Vec<&str> = tags_str
            .lines()
            .map(|l| l.split('\t').next().unwrap_or(""))
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);

        // Verify -x tabular output does not overwrite tagsfile and prints expected columns
        let mut sys_x = TestSys::default();
        sys_x.mock.files = sys.mock.files.clone();
        assert_eq!(run_ctags(b"ctags", &[b"-x", b"demo.c"], &mut sys_x), 0);
        let x_out = core::str::from_utf8(&sys_x.mock.stdout).expect("utf8");
        assert!(x_out.contains("helper 8 demo.c int helper(int v) {\n"));
        assert!(x_out.contains("main 11 demo.c int main(void) {\n"));
    }

    #[test]
    fn cflow_forward_depth_data_and_reverse() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"file.c".to_vec(),
            b"int i;\n\
int f();\n\
int g();\n\
int h();\n\
int\n\
main(void)\n\
{\n\
    f();\n\
    g();\n\
    f();\n\
}\n\
int\n\
f()\n\
{\n\
    i = h();\n\
}\n"
            .to_vec(),
        );

        assert_eq!(run_cflow(b"cflow", &[b"-i", b"x", b"file.c"], &mut sys), 0);
        assert_eq!(
            core::str::from_utf8(&sys.mock.stdout).expect("utf8"),
            "1 main: int(), <file.c 6>\n\
2    f: int(), <file.c 13>\n\
3        h: <>\n\
4        i: int, <file.c 1>\n\
5    g: <>\n"
        );

        // Depth limit -d 2 cuts off h and i
        let mut sys_d = TestSys::default();
        sys_d.mock.files = sys.mock.files.clone();
        assert_eq!(run_cflow(b"cflow", &[b"-d", b"2", b"-i", b"x", b"file.c"], &mut sys_d), 0);
        assert_eq!(
            core::str::from_utf8(&sys_d.mock.stdout).expect("utf8"),
            "1 main: int(), <file.c 6>\n\
2    f: int(), <file.c 13>\n\
3    g: <>\n"
        );

        // Reverse graph -r
        let mut sys_r = TestSys::default();
        sys_r.mock.files = sys.mock.files.clone();
        assert_eq!(run_cflow(b"cflow", &[b"-r", b"file.c"], &mut sys_r), 0);
        let rev_out = core::str::from_utf8(&sys_r.mock.stdout).expect("utf8");
        assert!(rev_out.contains("f: int(), <file.c 13>\n"));
        assert!(rev_out.contains("    main: int(), <file.c 6>\n"));
        assert!(rev_out.contains("h: <>\n"));
    }

    #[test]
    fn cxref_table_and_combined() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"a.c".to_vec(),
            b"#define SCALE 2\n\
int global_v;\n\
int calc(int x) {\n\
    int local_v = x * SCALE;\n\
    global_v = local_v;\n\
    return global_v;\n\
}\n"
            .to_vec(),
        );

        assert_eq!(run_cxref(b"cxref", &[b"-c", b"a.c"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.mock.stdout).expect("utf8");
        assert!(out.starts_with("SYMBOL"));
        assert!(out.contains("FILE"));
        assert!(out.contains("FUNCTION"));
        assert!(out.contains("LINE\n"));
        assert!(out.contains("SCALE"));
        assert!(out.contains("*1"));
        assert!(out.contains("calc"));
        assert!(out.contains("*3"));
        assert!(out.contains("local_v"));
        assert!(out.contains("*4"));
        assert!(out.contains("global_v"));
        assert!(out.contains("*2"));
    }

    #[test]
    fn gencat_create_merge_delset_and_stdout() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"msg1.src".to_vec(),
            b"$quote \"\n\
$set 1 initial set\n\
1 \"Hello\\n\"\n\
2 \"World  \"\n\
3 \"To be deleted\"\n\
$set 2\n\
1 \"Set two\"\n"
                .to_vec(),
        );
        assert_eq!(run_gencat(b"gencat", &[b"app.cat", b"msg1.src"], &mut sys), 0);
        assert!(sys.mock.files.contains_key(b"app.cat".as_slice()));

        // Merge msg2.src: replace 1.1, delete 1.3 (no separator), delete set 2
        sys.mock.files.insert(
            b"msg2.src".to_vec(),
            b"$set 1\n\
1 Updated\\tmsg\n\
3\n\
$delset 2\n"
                .to_vec(),
        );
        assert_eq!(run_gencat(b"gencat", &[b"app.cat", b"msg2.src"], &mut sys), 0);

        let cat_bytes = sys.mock.files.get(b"app.cat".as_slice()).expect("app.cat");
        let mut parsed = BTreeMap::new();
        parse_existing_catfile(cat_bytes, &mut parsed).expect("valid catalog");
        assert_eq!(parsed.get(&(1, 1)), Some(&b"Updated\tmsg".to_vec()));
        assert_eq!(parsed.get(&(1, 2)), Some(&b"World  ".to_vec()));
        assert_eq!(parsed.get(&(1, 3)), None);
        assert_eq!(parsed.get(&(2, 1)), None);

        // Test `-` for stdout
        let mut sys_out = TestSys::default();
        sys_out.mock.files.insert(b"msg1.src".to_vec(), b"1 hello\n".to_vec());
        assert_eq!(run_gencat(b"gencat", &[b"-", b"msg1.src"], &mut sys_out), 0);
        assert!(!sys_out.mock.stdout.is_empty());
        let mut stdout_cat = BTreeMap::new();
        parse_existing_catfile(&sys_out.mock.stdout, &mut stdout_cat).expect("valid stdout catalog");
        assert_eq!(stdout_cat.get(&(1, 1)), Some(&b"hello".to_vec()));
    }

    #[test]
    fn xgettext_msgfmt_gettext_ngettext_roundtrip() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"app.c".to_vec(),
            b"void greet(int count) {\n\
    puts(gettext(\"Hello, \" \"world!\\n\"));\n\
    puts(_(\"Goodbye\"));\n\
    printf(ngettext(\"%d item\", \"%d items\", count), count);\n\
    puts(dgettext(\"other\", \"Custom \" \"domain\"));\n\
    puts(custom_tr(42, \"Translated via -k\"));\n\
}\n"
            .to_vec(),
        );

        // 1. xgettext extracts into app.pot
        assert_eq!(
            run_xgettext(
                b"xgettext",
                &[b"-n", b"-kcustom_tr:2", b"-o", b"app.pot", b"app.c"],
                &mut sys
            ),
            0
        );
        let pot = sys.mock.files.get(b"app.pot".as_slice()).expect("app.pot");
        let pot_str = core::str::from_utf8(pot).expect("utf8");
        assert!(pot_str.contains("#: app.c:2\nmsgid \"Hello, world!\\n\"\n"));
        assert!(pot_str.contains("msgid \"Goodbye\"\n"));
        assert!(pot_str.contains("msgid \"%d item\"\nmsgid_plural \"%d items\"\n"));
        assert!(pot_str.contains("msgid \"Custom domain\"\n"));
        assert!(pot_str.contains("msgid \"Translated via -k\"\n"));

        // 2. Create translated .po with POSIX 4-form Plural-Forms and msgctxt
        let po_content = b"msgid \"\"\n\
msgstr \"\"\n\
\"Content-Type: text/plain; charset=UTF-8\\n\"\n\
\"Plural-Forms: nplurals=4; plural=n==1?0: (n>1&&n<=10)?1: (n==0)?2:3;\\n\"\n\
\n\
msgid \"Hello, world!\\n\"\n\
msgstr \"Bonjour, monde!\\n\"\n\
\n\
msgid \"Goodbye\"\n\
msgstr \"Au revoir\"\n\
\n\
msgid \"%d item\"\n\
msgid_plural \"%d items\"\n\
msgstr[0] \"1 (%d) objet\"\n\
msgstr[1] \"2..10 (%d) objets\"\n\
msgstr[2] \"aucun (%d) objet\"\n\
msgstr[3] \"plus de 10 (%d) objets\"\n\
\n\
#, fuzzy\n\
msgid \"Fuzzy ignored\"\n\
msgstr \"Should not appear\"\n\
\n\
msgctxt \"menu\"\n\
msgid \"Open\"\n\
msgstr \"Ouvrir\"\n";

        sys.mock.files.insert(b"fr.po".to_vec(), po_content.to_vec());

        // 3. msgfmt compiles fr.po -> /usr/share/locale/fr_FR/LC_MESSAGES/myapp.mo
        assert_eq!(
            run_msgfmt(
                b"msgfmt",
                &[
                    b"-c",
                    b"-v",
                    b"--statistics",
                    b"-o",
                    b"/usr/share/locale/fr_FR/LC_MESSAGES/myapp.mo",
                    b"fr.po",
                ],
                &mut sys
            ),
            0
        );
        let mo_bytes = sys
            .mock
            .files
            .get(b"/usr/share/locale/fr_FR/LC_MESSAGES/myapp.mo".as_slice())
            .expect("compiled .mo")
            .clone();
        let parsed_mo = MoCatalog::parse(&mo_bytes).expect("valid .mo");
        assert_eq!(parsed_mo.lookup(b"Hello, world!\n"), Some(b"Bonjour, monde!\n".as_slice()));
        assert_eq!(parsed_mo.lookup(b"Fuzzy ignored"), None);
        assert_eq!(parsed_mo.lookup(b"menu\x04Open"), Some(b"Ouvrir".as_slice()));
        let stats_err = core::str::from_utf8(&sys.mock.stderr).expect("utf8");
        assert!(stats_err.contains("4 translated messages, 1 fuzzy translation"));

        // 4. gettext lookups with LC_MESSAGES=fr_FR.UTF-8
        sys.mock.env.push((b"LC_MESSAGES".to_vec(), b"fr_FR.UTF-8".to_vec()));
        sys.mock.env.push((b"TEXTDOMAIN".to_vec(), b"myapp".to_vec()));

        sys.mock.stdout.clear();
        assert_eq!(run_gettext(b"gettext", &[b"-e", b"Hello, world!\\n"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"Bonjour, monde!\n");

        // Shell mode -s and -n
        sys.mock.stdout.clear();
        assert_eq!(run_gettext(b"gettext", &[b"-s", b"Goodbye"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"Au revoir\n");

        sys.mock.stdout.clear();
        assert_eq!(run_gettext(b"gettext", &[b"-sn", b"Goodbye"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"Au revoir");

        // Custom TEXTDOMAINDIR
        sys.mock.files.insert(
            b"/custom/loc/fr/LC_MESSAGES/altdom.mo".to_vec(),
            mo_bytes,
        );
        sys.mock.env.push((b"TEXTDOMAINDIR".to_vec(), b"/custom/loc".to_vec()));
        sys.mock.stdout.clear();
        assert_eq!(run_gettext(b"gettext", &[b"-d", b"altdom", b"Goodbye"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"Au revoir");

        // 5. ngettext plural form evaluation across all 4 Plural-Forms branches
        sys.mock.env.pop(); // restore default /usr/share/locale
        for (cnt, expected) in [
            (b"1".as_slice(), b"1 (%d) objet".as_slice()),
            (b"5".as_slice(), b"2..10 (%d) objets".as_slice()),
            (b"0".as_slice(), b"aucun (%d) objet".as_slice()),
            (b"42".as_slice(), b"plus de 10 (%d) objets".as_slice()),
        ] {
            sys.mock.stdout.clear();
            assert_eq!(
                run_ngettext(
                    b"ngettext",
                    &[b"-d", b"myapp", b"%d item", b"%d items", cnt],
                    &mut sys
                ),
                0
            );
            assert_eq!(sys.mock.stdout.as_slice(), expected);
        }

        // Fallback to C locale returns English singular/plural
        sys.mock.env.push((b"LC_ALL".to_vec(), b"C".to_vec()));
        sys.mock.stdout.clear();
        assert_eq!(
            run_ngettext(b"ngettext", &[b"%d item", b"%d items", b"1"], &mut sys),
            0
        );
        assert_eq!(sys.mock.stdout, b"%d item");
        sys.mock.stdout.clear();
        assert_eq!(
            run_ngettext(b"ngettext", &[b"%d item", b"%d items", b"3"], &mut sys),
            0
        );
        assert_eq!(sys.mock.stdout, b"%d items");
    }

    #[test]
    fn ctags_append_update_and_typedef_fnptr() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"one.c".to_vec(),
            b"typedef int (*cb_t)(int);\nvoid alpha(void) {}\n".to_vec(),
        );
        sys.mock.files.insert(
            b"two.c".to_vec(),
            b"void beta(void) {}\n".to_vec(),
        );
        assert_eq!(run_ctags(b"ctags", &[b"-f", b"my.tags", b"one.c"], &mut sys), 0);
        assert_eq!(run_ctags(b"ctags", &[b"-a", b"-w", b"-f", b"my.tags", b"two.c"], &mut sys), 0);
        let merged = core::str::from_utf8(sys.mock.files.get(b"my.tags".as_slice()).expect("my.tags"))
            .expect("utf8");
        assert!(merged.contains("alpha\tone.c\t"));
        assert!(merged.contains("beta\ttwo.c\t"));
        assert!(merged.contains("cb_t\tone.c\t"));

        // Update one.c: alpha -> gamma
        sys.mock.files.insert(
            b"one.c".to_vec(),
            b"void gamma_fn(void) {}\n".to_vec(),
        );
        assert_eq!(run_ctags(b"ctags", &[b"-u", b"-f", b"my.tags", b"one.c"], &mut sys), 0);
        let updated = core::str::from_utf8(sys.mock.files.get(b"my.tags".as_slice()).expect("my.tags"))
            .expect("utf8");
        assert!(!updated.contains("alpha\tone.c\t"));
        assert!(updated.contains("gamma_fn\tone.c\t"));
        assert!(updated.contains("beta\ttwo.c\t"));
    }

    #[test]
    fn cflow_cycle_ifdef_and_underscore() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"cyc.c".to_vec(),
            b"#ifdef USE_BAR\n\
void _priv(void) {}\n\
void bar(void) { _priv(); foo(); }\n\
#endif\n\
void foo(void) { bar(); }\n\
int main(void) { foo(); return 0; }\n"
                .to_vec(),
        );
        // Without -D USE_BAR and without -i _
        assert_eq!(run_cflow(b"cflow", &[b"cyc.c"], &mut sys), 0);
        let out_no_def = core::str::from_utf8(&sys.mock.stdout).expect("utf8");
        assert!(out_no_def.contains("bar: <>"));
        assert!(!out_no_def.contains("_priv"));

        // With -D USE_BAR and -i _
        sys.mock.stdout.clear();
        assert_eq!(
            run_cflow(b"cflow", &[b"-D", b"USE_BAR", b"-i", b"_", b"cyc.c"], &mut sys),
            0
        );
        let out_def = core::str::from_utf8(&sys.mock.stdout).expect("utf8");
        assert!(out_def.contains("_priv: void(), <cyc.c 2>"));
        assert!(out_def.contains("(recursive: see"));
    }

    #[test]
    fn cxref_width_wrapping_and_output_file() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"w.c".to_vec(),
            b"int many(int x) {\n\
    x = x + 1;\n\
    x = x + 2;\n\
    x = x + 3;\n\
    x = x + 4;\n\
    x = x + 5;\n\
    x = x + 6;\n\
    x = x + 7;\n\
    return x;\n\
}\n"
                .to_vec(),
        );
        assert_eq!(
            run_cxref(b"cxref", &[b"-s", b"-w", b"52", b"-o", b"out.xref", b"w.c"], &mut sys),
            0
        );
        let xref = core::str::from_utf8(sys.mock.files.get(b"out.xref".as_slice()).expect("out.xref"))
            .expect("utf8");
        assert!(!xref.starts_with("w.c:\n"));
        for line in xref.lines() {
            assert!(line.len() <= 52, "line exceeded width 52: {line}");
        }
    }

    #[test]
    fn gencat_line_continuation_and_octal() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"cont.src".to_vec(),
            b"$ comment line\n\
1 This line continues \\\n\
to the next line \\101\n\
2 \n"
                .to_vec(),
        );
        assert_eq!(run_gencat(b"gencat", &[b"-", b"cont.src"], &mut sys), 0);
        let mut cat = BTreeMap::new();
        parse_existing_catfile(&sys.mock.stdout, &mut cat).expect("valid cat");
        assert_eq!(cat.get(&(1, 1)), Some(&b"This line continues to the next line A".to_vec()));
        assert_eq!(cat.get(&(1, 2)), Some(&b"".to_vec()));
    }

    #[test]
    fn xgettext_all_join_comments_and_msgfmt_checks() {
        let mut sys = TestSys::default();
        sys.mock.files.insert(
            b"src.c".to_vec(),
            b"// TRANSLATORS: greeting\n\
void f(void) { puts(\"raw string\"); }\n"
                .to_vec(),
        );
        assert_eq!(
            run_xgettext(
                b"xgettext",
                &[b"-a", b"-cTRANSLATORS:", b"-p", b"po_dir", b"-d", b"ui", b"src.c"],
                &mut sys
            ),
            0
        );
        let po = core::str::from_utf8(
            sys.mock.files.get(b"po_dir/ui.po".as_slice()).expect("po_dir/ui.po"),
        )
        .expect("utf8");
        assert!(po.contains("#. TRANSLATORS: greeting\n"));
        assert!(po.contains("msgid \"raw string\"\n"));

        // msgfmt -c -v fails on mismatched %s format specifiers
        sys.mock.files.insert(
            b"bad.po".to_vec(),
            b"#, c-format\nmsgid \"val=%d\"\nmsgstr \"val=%s\"\n".to_vec(),
        );
        assert_eq!(run_msgfmt(b"msgfmt", &[b"-c", b"-v", b"-o", b"bad.mo", b"bad.po"], &mut sys), 1);

        // msgfmt -f includes fuzzy entry
        sys.mock.files.insert(
            b"fuz.po".to_vec(),
            b"#, fuzzy\nmsgid \"hi\"\nmsgstr \"salut\"\n".to_vec(),
        );
        assert_eq!(run_msgfmt(b"msgfmt", &[b"-f", b"-o", b"fuz.mo", b"fuz.po"], &mut sys), 0);
        let fuz_mo = MoCatalog::parse(sys.mock.files.get(b"fuz.mo".as_slice()).expect("fuz.mo"))
            .expect("valid fuz.mo");
        assert_eq!(fuz_mo.lookup(b"hi"), Some(b"salut".as_slice()));
    }
}
