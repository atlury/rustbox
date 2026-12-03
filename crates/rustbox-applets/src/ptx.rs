// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const FORMAT_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 18] = [
    OptSpec { long: "auto-reference", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "traditional", short: Some(b'G'), arg_kind: OptArgKind::None, val: b'G' as i32 },
    OptSpec { long: "flag-truncation", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
    OptSpec { long: "macro-name", short: Some(b'M'), arg_kind: OptArgKind::Required, val: b'M' as i32 },
    OptSpec { long: "", short: Some(b'O'), arg_kind: OptArgKind::None, val: b'O' as i32 },
    OptSpec { long: "right-side-refs", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "sentence-regexp", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "word-regexp", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
    OptSpec { long: "break-file", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "ignore-case", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "gap-size", short: Some(b'g'), arg_kind: OptArgKind::Required, val: b'g' as i32 },
    OptSpec { long: "ignore-file", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
    OptSpec { long: "only-file", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "references", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "typeset-mode", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "format", short: None, arg_kind: OptArgKind::Required, val: FORMAT_VAL },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Dumb,
    Roff,
    Tex,
}

#[derive(Clone)]
struct Occurrence {
    file_idx: usize,
    key_start: usize,
    key_size: usize,
    left: isize,
    right: isize,
    reference: isize,
    seq: usize,
}

#[derive(Default)]
struct OutputFields {
    tail: Option<(usize, usize)>,
    tail_trunc: bool,
    before: (usize, usize),
    before_trunc: bool,
    keyafter: (usize, usize),
    keyafter_trunc: bool,
    head: Option<(usize, usize)>,
    head_trunc: bool,
    ref_bytes: Vec<u8>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [INPUT]...   (without -G)\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " -G [OPTION]... [INPUT [OUTPUT]]\n",
            "Output a permuted index, including context, of the words in the input files.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -A, --auto-reference           output automatically generated references\n",
            "  -G, --traditional              behave more like System V 'ptx'\n",
            "  -F, --flag-truncation=STRING   use STRING for flagging line truncations.\n",
            "                                 The default is '/'\n",
            "  -M, --macro-name=STRING        macro name to use instead of 'xx'\n",
            "  -O, --format=roff              generate output as roff directives\n",
            "  -R, --right-side-refs          put references at right, not counted in -w\n",
            "  -S, --sentence-regexp=REGEXP   for end of lines or end of sentences\n",
            "  -T, --format=tex               generate output as TeX directives\n",
            "  -W, --word-regexp=REGEXP       use REGEXP to match each keyword\n",
            "  -b, --break-file=FILE          word break characters in this FILE\n",
            "  -f, --ignore-case              fold lower case to upper case for sorting\n",
            "  -g, --gap-size=NUMBER          gap size in columns between output fields\n",
            "  -i, --ignore-file=FILE         read ignore word list from FILE\n",
            "  -o, --only-file=FILE           read only word list from this FILE\n",
            "  -r, --references               first field of each line is a reference\n",
            "  -t, --typeset-mode             change the default width from 72 to 100\n",
            "  -w, --width=NUMBER             output width in columns, reference excluded\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "ptx");
    out
}

#[inline]
fn is_ptx_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn parse_ptx_positive_isize(raw: &[u8]) -> Option<isize> {
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= raw.len() {
        return None;
    }
    if raw[i] == b'-' {
        return None;
    }
    if raw[i] == b'+' {
        i += 1;
    }
    if i >= raw.len() {
        return None;
    }
    let (base, start) = if raw[i] == b'0' && i + 1 < raw.len() && matches!(raw[i + 1], b'x' | b'X') {
        if i + 2 >= raw.len() {
            return None;
        }
        (16isize, i + 2)
    } else if raw[i] == b'0' && i + 1 < raw.len() && raw[i + 1].is_ascii_digit() {
        (8isize, i)
    } else {
        (10isize, i)
    };
    let mut acc = 0isize;
    let mut saw_digit = false;
    for &b in &raw[start..] {
        let d = match b {
            b'0'..=b'7' => Some((b - b'0') as isize),
            b'8'..=b'9' if base >= 10 => Some((b - b'0') as isize),
            b'a'..=b'f' if base == 16 => Some((b - b'a' + 10) as isize),
            b'A'..=b'F' if base == 16 => Some((b - b'A' + 10) as isize),
            _ => None,
        }?;
        saw_digit = true;
        acc = acc.checked_mul(base)?.checked_add(d)?;
    }
    if !saw_digit || acc <= 0 {
        return None;
    }
    Some(acc)
}

fn unescape_string(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= raw.len() {
            // Trailing lone backslash is ignored per GNU ptx unescape_string.
            break;
        }
        match raw[i] {
            b'x' => {
                i += 1;
                let mut val = 0u8;
                let mut len = 0usize;
                while i < raw.len() && len < 3 && raw[i].is_ascii_hexdigit() {
                    let d = match raw[i] {
                        b'0'..=b'9' => raw[i] - b'0',
                        b'a'..=b'f' => raw[i] - b'a' + 10,
                        _ => raw[i] - b'A' + 10,
                    };
                    val = val.wrapping_mul(16).wrapping_add(d);
                    i += 1;
                    len += 1;
                }
                if len == 0 {
                    out.push(b'\\');
                    out.push(b'x');
                } else {
                    out.push(val);
                }
            }
            b'0' => {
                i += 1;
                let mut val = 0u8;
                let mut len = 0usize;
                while i < raw.len() && len < 3 && matches!(raw[i], b'0'..=b'7') {
                    val = val.wrapping_mul(8).wrapping_add(raw[i] - b'0');
                    i += 1;
                    len += 1;
                }
                out.push(val);
            }
            b'a' => {
                out.push(0x07);
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b'c' => break,
            b'f' => {
                out.push(0x0c);
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'v' => {
                out.push(0x0b);
                i += 1;
            }
            other => {
                out.push(b'\\');
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

fn compare_words(a: &[u8], b: &[u8], ignore_case: bool) -> Ordering {
    for (&x, &y) in a.iter().zip(b.iter()) {
        let cx = if ignore_case { x.to_ascii_uppercase() } else { x };
        let cy = if ignore_case { y.to_ascii_uppercase() } else { y };
        if cx != cy {
            return cx.cmp(&cy);
        }
    }
    a.len().cmp(&b.len())
}

fn compile_ptx_regex(
    pat: &[u8],
    ignore_case: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<CompiledRegex, i32> {
    let res = compile_regex_icase(pat, RegexSyntax::GnuDefault, ignore_case);
    res.map_err(|raw_msg| {
        let msg = if raw_msg == b"Unmatched [ or [^" {
            b"Invalid regular expression".as_slice()
        } else {
            raw_msg
        };
        let mut full = Vec::from(msg);
        full.extend_from_slice(b" (for regexp ");
        full.extend_from_slice(&quote_locale(pat, locale));
        full.push(b')');
        emit_stderr(sys, &format_error(program_name, None, &full));
        1
    })
}

fn digest_word_file(
    path: &[u8],
    ignore_case: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<Vec<u8>>, i32> {
    let data = read_input_or_stdin(path, sys).map_err(|errno| {
        emit_stderr(
            sys,
            &format_error(program_name, Some(errno), &quote_shell_escape_colon(path, locale)),
        );
        1
    })?;
    let mut words = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let start = i;
        while i < data.len() && data[i] != b'\n' {
            i += 1;
        }
        if i > start {
            words.push(data[start..i].to_vec());
        }
        if i < data.len() {
            i += 1;
        }
    }
    words.sort_by(|a, b| compare_words(a, b, ignore_case));
    Ok(words)
}

fn contains_word(words: &[Vec<u8>], target: &[u8], ignore_case: bool) -> bool {
    words
        .binary_search_by(|w| compare_words(w.as_slice(), target, ignore_case))
        .is_ok()
}

fn decimal_len(mut n: usize) -> usize {
    let mut len = 1usize;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

fn push_decimal(out: &mut Vec<u8>, mut n: usize) {
    let mut tmp = [0u8; 24];
    let mut len = 0usize;
    loop {
        tmp[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for idx in (0..len).rev() {
        out.push(tmp[idx]);
    }
}

fn skip_something(
    buf: &[u8],
    cursor: usize,
    limit: usize,
    word_re: Option<&CompiledRegex>,
    word_fastmap: &[bool; 256],
) -> usize {
    if cursor >= limit {
        return cursor;
    }
    if let Some(wre) = word_re {
        let count = wre.match_prefix(&buf[cursor..limit], true).unwrap_or(0);
        cursor + if count == 0 { 1 } else { count }
    } else if word_fastmap[usize::from(buf[cursor])] {
        let mut c = cursor;
        while c < limit && word_fastmap[usize::from(buf[c])] {
            c += 1;
        }
        c
    } else {
        cursor + 1
    }
}

fn skip_white_fwd(buf: &[u8], mut cursor: usize, limit: usize) -> usize {
    while cursor < limit && is_ptx_space(buf[cursor]) {
        cursor += 1;
    }
    cursor
}

fn skip_white_back(buf: &[u8], mut cursor: usize, start: usize) -> usize {
    while cursor > start && is_ptx_space(buf[cursor - 1]) {
        cursor -= 1;
    }
    cursor
}

fn skip_non_white_fwd(buf: &[u8], mut cursor: usize, limit: usize) -> usize {
    while cursor < limit && !is_ptx_space(buf[cursor]) {
        cursor += 1;
    }
    cursor
}

fn print_spaces(out: &mut Vec<u8>, count: isize) {
    if count > 0 {
        out.resize(out.len() + count as usize, b' ');
    }
}

fn print_field(out: &mut Vec<u8>, buf: &[u8], start: usize, end: usize, fmt: OutputFormat) {
    if start >= end {
        return;
    }
    for &ch in &buf[start..end] {
        if is_ptx_space(ch) {
            out.push(b' ');
            continue;
        }
        match fmt {
            OutputFormat::Dumb => out.push(ch),
            OutputFormat::Roff => {
                if ch == b'"' {
                    out.extend_from_slice(b"\"\"");
                } else {
                    out.push(ch);
                }
            }
            OutputFormat::Tex => match ch {
                b'$' | b'%' | b'&' | b'#' | b'_' => {
                    out.push(b'\\');
                    out.push(ch);
                }
                b'{' | b'}' => {
                    out.extend_from_slice(b"$\\");
                    out.push(ch);
                    out.push(b'$');
                }
                b'\\' => out.extend_from_slice(b"\\backslash{}"),
                _ => out.push(ch),
            },
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut auto_reference = false;
    let mut input_reference = false;
    let mut gnu_extensions = true;
    let mut macro_name: &[u8] = b"xx";
    let mut format: Option<OutputFormat> = None;
    let mut right_ref = false;
    let mut ignore_case = false;
    let mut gap_size: isize = 3;
    let mut line_width_opt: Option<isize> = None;
    let mut trunc_opt: Option<Vec<u8>> = Some(b"/".to_vec());
    let mut context_regex_opt: Option<Vec<u8>> = None;
    let mut word_regex_opt: Option<Vec<u8>> = None;
    let mut break_file: Option<&[u8]> = None;
    let mut ignore_file: Option<&[u8]> = None;
    let mut only_file: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors(
                    "ptx",
                    &[Author {
                        ascii: "F. Pinard",
                        utf8: "Fran\u{00e7}ois Pinard",
                    }],
                    locale,
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'A' as i32 => auto_reference = true,
                x if x == b'G' as i32 => gnu_extensions = false,
                x if x == b'b' as i32 => break_file = arg,
                x if x == b'f' as i32 => ignore_case = true,
                x if x == b'g' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(v) = parse_ptx_positive_isize(raw) else {
                        let mut msg = Vec::from(&b"invalid gap width: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    gap_size = v;
                }
                x if x == b'i' as i32 => ignore_file = arg,
                x if x == b'o' as i32 => only_file = arg,
                x if x == b'r' as i32 => input_reference = true,
                x if x == b't' as i32 => {
                    if line_width_opt.is_none() {
                        line_width_opt = Some(100);
                    }
                }
                x if x == b'w' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(v) = parse_ptx_positive_isize(raw) else {
                        let mut msg = Vec::from(&b"invalid line width: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    line_width_opt = Some(v);
                }
                x if x == b'F' as i32 => {
                    let u = unescape_string(arg.unwrap_or_default());
                    trunc_opt = if u.is_empty() { None } else { Some(u) };
                }
                x if x == b'M' as i32 => macro_name = arg.unwrap_or(b"xx"),
                x if x == b'O' as i32 => format = Some(OutputFormat::Roff),
                x if x == b'R' as i32 => right_ref = true,
                x if x == b'S' as i32 => {
                    context_regex_opt = Some(unescape_string(arg.unwrap_or_default()));
                }
                x if x == b'T' as i32 => format = Some(OutputFormat::Tex),
                x if x == b'W' as i32 => {
                    let u = unescape_string(arg.unwrap_or_default());
                    word_regex_opt = if u.is_empty() { None } else { Some(u) };
                }
                FORMAT_VAL => {
                    let s = arg.unwrap_or_default();
                    if s == b"roff" {
                        format = Some(OutputFormat::Roff);
                    } else if s == b"tex" {
                        format = Some(OutputFormat::Tex);
                    } else {
                        let mut msg = Vec::from(&b"invalid argument "[..]);
                        msg.extend_from_slice(&quote_locale(s, locale));
                        msg.extend_from_slice(b" for '--format'");
                        let mut err = format_error(program_name, None, &msg);
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                }
                _ => {}
            },
        }
    }

    let mut line_width = line_width_opt.unwrap_or(72);
    let out_fmt = format.unwrap_or(if gnu_extensions {
        OutputFormat::Dumb
    } else {
        OutputFormat::Roff
    });

    let mut input_files: Vec<&[u8]> = Vec::new();
    let mut output_file: Option<&[u8]> = None;
    if parsed.operands.is_empty() {
        input_files.push(b"-");
    } else if gnu_extensions {
        input_files.extend_from_slice(&parsed.operands);
    } else {
        input_files.push(parsed.operands[0]);
        if parsed.operands.len() > 1 {
            output_file = Some(parsed.operands[1]);
        }
        if parsed.operands.len() > 2 {
            let mut msg = Vec::from(&b"extra operand "[..]);
            msg.extend_from_slice(&quote_locale(parsed.operands[2], locale));
            let mut err = format_error(program_name, None, &msg);
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return 1;
        }
    }

    let context_pat: Option<Vec<u8>> = match context_regex_opt {
        Some(s) if s.is_empty() => None,
        Some(s) => Some(s),
        None if gnu_extensions && !input_reference => {
            Some(b"[.?!][]\"')}]*\\($\\|\t\\|  \\)[ \t\n]*".to_vec())
        }
        None => Some(b"\n".to_vec()),
    };
    let context_re = match context_pat {
        Some(pat) => match compile_ptx_regex(&pat, ignore_case, program_name, locale, sys) {
            Ok(re) => Some((pat, re)),
            Err(code) => return code,
        },
        None => None,
    };

    let word_re = match word_regex_opt {
        Some(ref pat) => match compile_ptx_regex(pat, ignore_case, program_name, locale, sys) {
            Ok(re) => Some(re),
            Err(code) => return code,
        },
        None => None,
    };

    let mut word_fastmap = [false; 256];
    if word_re.is_none() {
        if let Some(bf) = break_file {
            let data = match read_input_or_stdin(bf, sys) {
                Ok(d) => d,
                Err(errno) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape_colon(bf, locale)),
                    );
                    return 1;
                }
            };
            word_fastmap.fill(true);
            for &b in &data {
                word_fastmap[usize::from(b)] = false;
            }
            if !gnu_extensions {
                word_fastmap[usize::from(b' ')] = false;
                word_fastmap[usize::from(b'\t')] = false;
                word_fastmap[usize::from(b'\n')] = false;
            }
        } else if gnu_extensions {
            for b in 0..=255u8 {
                word_fastmap[usize::from(b)] = b.is_ascii_alphabetic();
            }
        } else {
            word_fastmap.fill(true);
            word_fastmap[usize::from(b' ')] = false;
            word_fastmap[usize::from(b'\t')] = false;
            word_fastmap[usize::from(b'\n')] = false;
        }
    }

    let ignore_words = match ignore_file {
        Some(path) => match digest_word_file(path, ignore_case, program_name, locale, sys) {
            Ok(w) if !w.is_empty() => Some(w),
            Ok(_) => None,
            Err(code) => return code,
        },
        None => None,
    };
    let only_words = match only_file {
        Some(path) => match digest_word_file(path, ignore_case, program_name, locale, sys) {
            Ok(w) if !w.is_empty() => Some(w),
            Ok(_) => None,
            Err(code) => return code,
        },
        None => None,
    };

    let mut file_buffers: Vec<Vec<u8>> = Vec::with_capacity(input_files.len());
    let mut file_names: Vec<Vec<u8>> = Vec::with_capacity(input_files.len());
    let mut file_line_counts: Vec<usize> = Vec::with_capacity(input_files.len());
    let mut occurs: Vec<Occurrence> = Vec::new();
    let mut total_line_count: usize = 0;
    let mut maximum_word_length: isize = 0;
    let mut reference_max_width: isize = 0;

    for (file_idx, &f) in input_files.iter().enumerate() {
        let data = match read_input_or_stdin(f, sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(f, locale)),
                );
                return 1;
            }
        };
        let disp_name = if f == b"-" || f.is_empty() {
            Vec::new()
        } else {
            f.to_vec()
        };

        let mut line_start = 0usize;
        let mut line_scan = 0usize;
        let mut reference_length = 0isize;
        if input_reference {
            line_scan = skip_non_white_fwd(&data, line_scan, data.len());
            reference_length = (line_scan - line_start) as isize;
            line_scan = skip_white_fwd(&data, line_scan, data.len());
        }

        let mut cursor = 0usize;
        while cursor < data.len() {
            let mut context_start = cursor;
            let mut next_context_start = data.len();
            if let Some((ref pat_bytes, ref cre)) = context_re {
                if let Some((_m_start, m_end, _)) = cre.find_next_captures(&data[cursor..], 0, true) {
                    if m_end == 0 || m_end == _m_start {
                        let mut msg =
                            Vec::from(&b"error: regular expression has a match of length zero: "[..]);
                        msg.extend_from_slice(&quote_locale(pat_bytes, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                    next_context_start = cursor + m_end;
                }
            }

            let context_end = skip_white_back(&data, next_context_start, context_start);
            while cursor < context_end {
                let (word_start, word_end) = if let Some(ref wre) = word_re {
                    let Some((m_start, m_end, _)) =
                        wre.find_next_captures(&data[cursor..context_end], 0, true)
                    else {
                        break;
                    };
                    (cursor + m_start, cursor + m_end)
                } else {
                    let mut scan = cursor;
                    while scan < context_end && !word_fastmap[usize::from(data[scan])] {
                        scan += 1;
                    }
                    if scan == context_end {
                        break;
                    }
                    let ws = scan;
                    while scan < context_end && word_fastmap[usize::from(data[scan])] {
                        scan += 1;
                    }
                    (ws, scan)
                };

                cursor = word_start;
                if word_end == word_start {
                    cursor += 1;
                    continue;
                }

                let key_size = word_end - word_start;
                cursor = word_end;
                if (key_size as isize) > maximum_word_length {
                    maximum_word_length = key_size as isize;
                }

                if input_reference {
                    while line_scan < word_start {
                        if data[line_scan] == b'\n' {
                            total_line_count += 1;
                            line_scan += 1;
                            line_start = line_scan;
                            line_scan = skip_non_white_fwd(&data, line_scan, data.len());
                            reference_length = (line_scan - line_start) as isize;
                        } else {
                            line_scan += 1;
                        }
                    }
                    if line_scan > word_start {
                        continue;
                    }
                }

                let key_slice = &data[word_start..word_end];
                if let Some(ref ig) = ignore_words {
                    if contains_word(ig, key_slice, ignore_case) {
                        continue;
                    }
                }
                if let Some(ref on) = only_words {
                    if !contains_word(on, key_slice, ignore_case) {
                        continue;
                    }
                }

                let reference = if auto_reference {
                    while line_scan < word_start {
                        if data[line_scan] == b'\n' {
                            total_line_count += 1;
                            line_scan += 1;
                            line_start = line_scan;
                            line_scan = skip_non_white_fwd(&data, line_scan, data.len());
                        } else {
                            line_scan += 1;
                        }
                    }
                    total_line_count as isize
                } else if input_reference {
                    if reference_length > reference_max_width {
                        reference_max_width = reference_length;
                    }
                    line_start as isize - word_start as isize
                } else {
                    0
                };

                if input_reference && line_start == context_start {
                    context_start = skip_non_white_fwd(&data, context_start, context_end);
                    context_start = skip_white_fwd(&data, context_start, context_end);
                }

                let seq = occurs.len();
                occurs.push(Occurrence {
                    file_idx,
                    key_start: word_start,
                    key_size,
                    left: context_start as isize - word_start as isize,
                    right: context_end as isize - word_start as isize,
                    reference,
                    seq,
                });
            }
            cursor = next_context_start;
        }

        total_line_count += 1;
        file_line_counts.push(total_line_count);
        file_buffers.push(data);
        file_names.push(disp_name);
    }

    occurs.sort_by(|a, b| {
        let wa = &file_buffers[a.file_idx][a.key_start..a.key_start + a.key_size];
        let wb = &file_buffers[b.file_idx][b.key_start..b.key_start + b.key_size];
        compare_words(wa, wb, ignore_case).then_with(|| a.seq.cmp(&b.seq))
    });

    if auto_reference {
        reference_max_width = 0;
        for file_idx in 0..input_files.len() {
            let mut line_ordinal = file_line_counts[file_idx] + 1;
            if file_idx > 0 {
                line_ordinal -= file_line_counts[file_idx - 1];
            }
            let rw = (decimal_len(line_ordinal) + file_names[file_idx].len()) as isize;
            if rw > reference_max_width {
                reference_max_width = rw;
            }
        }
        reference_max_width += 1;
    }

    if (auto_reference || input_reference) && !right_ref {
        line_width = (line_width - (reference_max_width + gap_size)).max(0);
    }

    let half_line_width: isize = line_width >> 1;
    let trunc_bytes: &[u8] = trunc_opt.as_deref().unwrap_or(&[]);
    let trunc_len: isize = trunc_bytes.len() as isize;
    let has_trunc = trunc_opt.is_some();
    let mut before_max_width: isize = half_line_width - gap_size;
    let mut keyafter_max_width: isize = half_line_width;
    if gnu_extensions {
        before_max_width -= 2 * trunc_len;
        keyafter_max_width -= 2 * trunc_len;
    } else {
        keyafter_max_width -= 2 * trunc_len + 1;
    }
    if before_max_width < 0 {
        before_max_width = 0;
    }

    let mut out = Vec::new();
    for occ in &occurs {
        let buf = &file_buffers[occ.file_idx];
        let mut fields = OutputFields::default();

        let keyafter_start = occ.key_start;
        let left_context_start = (keyafter_start as isize + occ.left) as usize;
        let right_context_end = (keyafter_start as isize + occ.right) as usize;

        let mut keyafter_end = keyafter_start + occ.key_size;
        let mut cursor = keyafter_end;
        let keyafter_limit = (keyafter_start as isize + keyafter_max_width).max(0) as usize;
        while cursor < right_context_end && cursor <= keyafter_limit {
            keyafter_end = cursor;
            cursor = skip_something(buf, cursor, right_context_end, word_re.as_ref(), &word_fastmap);
        }
        if cursor <= keyafter_limit {
            keyafter_end = cursor;
        }
        fields.keyafter_trunc = has_trunc && keyafter_end < right_context_end;
        keyafter_end = skip_white_back(buf, keyafter_end, keyafter_start);
        fields.keyafter = (keyafter_start, keyafter_end);

        let left_field_start = if -occ.left > half_line_width + maximum_word_length {
            let p = (keyafter_start as isize - (half_line_width + maximum_word_length)) as usize;
            skip_something(buf, p, keyafter_start, word_re.as_ref(), &word_fastmap)
        } else {
            left_context_start
        };

        let mut before_start = left_field_start;
        let before_end = skip_white_back(buf, keyafter_start, before_start);
        while (before_start as isize + before_max_width) < (before_end as isize) {
            before_start =
                skip_something(buf, before_start, before_end, word_re.as_ref(), &word_fastmap);
        }
        if has_trunc {
            let c = skip_white_back(buf, before_start, 0);
            fields.before_trunc = c > left_context_start;
        }
        before_start = skip_white_fwd(buf, before_start, buf.len());
        fields.before = (before_start, before_end);

        let before_signed_len = fields.before.1 as isize - fields.before.0 as isize;
        let tail_max_width = before_max_width - before_signed_len - gap_size;
        if tail_max_width > 0 {
            let t_start = skip_white_fwd(buf, keyafter_end, buf.len());
            let mut t_end = t_start;
            let mut c = t_end;
            let t_limit = t_start.saturating_add(tail_max_width as usize);
            while c < right_context_end && c < t_limit {
                t_end = c;
                c = skip_something(buf, c, right_context_end, word_re.as_ref(), &word_fastmap);
            }
            if c < t_limit {
                t_end = c;
            }
            if t_end > t_start {
                fields.keyafter_trunc = false;
                fields.tail_trunc = has_trunc && t_end < right_context_end;
            }
            t_end = skip_white_back(buf, t_end, t_start);
            fields.tail = Some((t_start, t_end));
        }

        let keyafter_signed_len = fields.keyafter.1 as isize - fields.keyafter.0 as isize;
        let head_max_width = keyafter_max_width - keyafter_signed_len - gap_size;
        if head_max_width > 0 {
            let h_end = skip_white_back(buf, before_start, 0);
            let mut h_start = left_field_start;
            while (h_start as isize + head_max_width) < (h_end as isize) {
                h_start = skip_something(buf, h_start, h_end, word_re.as_ref(), &word_fastmap);
            }
            if h_end > h_start {
                fields.before_trunc = false;
                fields.head_trunc = has_trunc && h_start > left_context_start;
            }
            h_start = skip_white_fwd(buf, h_start, h_end);
            fields.head = Some((h_start, h_end));
        }

        if auto_reference {
            let mut line_ordinal = occ.reference + 1;
            if occ.file_idx > 0 {
                line_ordinal -= file_line_counts[occ.file_idx - 1] as isize;
            }
            fields.ref_bytes.extend_from_slice(&file_names[occ.file_idx]);
            fields.ref_bytes.push(b':');
            push_decimal(&mut fields.ref_bytes, line_ordinal.max(0) as usize);
        } else if input_reference {
            let r_start = (keyafter_start as isize + occ.reference) as usize;
            let r_end = skip_non_white_fwd(buf, r_start, right_context_end);
            fields.ref_bytes.extend_from_slice(&buf[r_start..r_end]);
        }

        match out_fmt {
            OutputFormat::Roff => {
                out.push(b'.');
                out.extend_from_slice(macro_name);
                out.extend_from_slice(b" \"");
                if let Some((ts, te)) = fields.tail {
                    print_field(&mut out, buf, ts, te, out_fmt);
                }
                if fields.tail_trunc {
                    out.extend_from_slice(trunc_bytes);
                }
                out.extend_from_slice(b"\" \"");
                if fields.before_trunc {
                    out.extend_from_slice(trunc_bytes);
                }
                print_field(&mut out, buf, fields.before.0, fields.before.1, out_fmt);
                out.extend_from_slice(b"\" \"");
                print_field(&mut out, buf, fields.keyafter.0, fields.keyafter.1, out_fmt);
                if fields.keyafter_trunc {
                    out.extend_from_slice(trunc_bytes);
                }
                out.extend_from_slice(b"\" \"");
                if fields.head_trunc {
                    out.extend_from_slice(trunc_bytes);
                }
                if let Some((hs, he)) = fields.head {
                    print_field(&mut out, buf, hs, he, out_fmt);
                }
                out.push(b'"');
                if auto_reference || input_reference {
                    out.extend_from_slice(b" \"");
                    print_field(&mut out, &fields.ref_bytes, 0, fields.ref_bytes.len(), out_fmt);
                    out.push(b'"');
                }
                out.push(b'\n');
            }
            OutputFormat::Tex => {
                out.push(b'\\');
                out.extend_from_slice(macro_name);
                out.extend_from_slice(b" {");
                if let Some((ts, te)) = fields.tail {
                    print_field(&mut out, buf, ts, te, out_fmt);
                }
                out.extend_from_slice(b"}{");
                print_field(&mut out, buf, fields.before.0, fields.before.1, out_fmt);
                out.extend_from_slice(b"}{");
                let key_end = skip_something(
                    buf,
                    fields.keyafter.0,
                    fields.keyafter.1,
                    word_re.as_ref(),
                    &word_fastmap,
                );
                print_field(&mut out, buf, fields.keyafter.0, key_end, out_fmt);
                out.extend_from_slice(b"}{");
                print_field(&mut out, buf, key_end, fields.keyafter.1, out_fmt);
                out.extend_from_slice(b"}{");
                if let Some((hs, he)) = fields.head {
                    print_field(&mut out, buf, hs, he, out_fmt);
                }
                out.push(b'}');
                if auto_reference || input_reference {
                    out.push(b'{');
                    print_field(&mut out, &fields.ref_bytes, 0, fields.ref_bytes.len(), out_fmt);
                    out.push(b'}');
                }
                out.push(b'\n');
            }
            OutputFormat::Dumb => {
                let ref_len = fields.ref_bytes.len() as isize;
                if !right_ref {
                    if auto_reference {
                        print_field(&mut out, &fields.ref_bytes, 0, fields.ref_bytes.len(), out_fmt);
                        out.push(b':');
                        print_spaces(&mut out, reference_max_width + gap_size - ref_len - 1);
                    } else {
                        print_field(&mut out, &fields.ref_bytes, 0, fields.ref_bytes.len(), out_fmt);
                        print_spaces(&mut out, reference_max_width + gap_size - ref_len);
                    }
                }

                let before_len = fields.before.1 as isize - fields.before.0 as isize;
                let before_trunc_len = if fields.before_trunc { trunc_len } else { 0 };
                match fields.tail {
                    Some((ts, te)) if ts < te => {
                        let tail_len = te as isize - ts as isize;
                        let tail_trunc_len = if fields.tail_trunc { trunc_len } else { 0 };
                        print_field(&mut out, buf, ts, te, out_fmt);
                        if fields.tail_trunc {
                            out.extend_from_slice(trunc_bytes);
                        }
                        print_spaces(
                            &mut out,
                            half_line_width
                                - gap_size
                                - before_len
                                - before_trunc_len
                                - tail_len
                                - tail_trunc_len,
                        );
                    }
                    _ => {
                        print_spaces(
                            &mut out,
                            half_line_width - gap_size - before_len - before_trunc_len,
                        );
                    }
                }

                if fields.before_trunc {
                    out.extend_from_slice(trunc_bytes);
                }
                print_field(&mut out, buf, fields.before.0, fields.before.1, out_fmt);
                print_spaces(&mut out, gap_size);
                print_field(&mut out, buf, fields.keyafter.0, fields.keyafter.1, out_fmt);
                if fields.keyafter_trunc {
                    out.extend_from_slice(trunc_bytes);
                }

                let keyafter_len = fields.keyafter.1 as isize - fields.keyafter.0 as isize;
                let keyafter_trunc_len = if fields.keyafter_trunc { trunc_len } else { 0 };
                match fields.head {
                    Some((hs, he)) if hs < he => {
                        let head_len = he as isize - hs as isize;
                        let head_trunc_len = if fields.head_trunc { trunc_len } else { 0 };
                        print_spaces(
                            &mut out,
                            half_line_width
                                - keyafter_len
                                - keyafter_trunc_len
                                - head_len
                                - head_trunc_len,
                        );
                        if fields.head_trunc {
                            out.extend_from_slice(trunc_bytes);
                        }
                        print_field(&mut out, buf, hs, he, out_fmt);
                    }
                    _ => {
                        if (auto_reference || input_reference) && right_ref {
                            print_spaces(
                                &mut out,
                                half_line_width - keyafter_len - keyafter_trunc_len,
                            );
                        }
                    }
                }

                if (auto_reference || input_reference) && right_ref {
                    print_spaces(&mut out, gap_size);
                    print_field(&mut out, &fields.ref_bytes, 0, fields.ref_bytes.len(), out_fmt);
                }
                out.push(b'\n');
            }
        }
    }

    if let Some(op) = output_file {
        match sys.open_write_target(op, false) {
            Ok(fd) => {
                let wr = sys.write_fd(fd, &out);
                let _ = sys.close_fd(fd);
                if let Err(errno) = wr {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape_colon(op, locale)),
                    );
                    return 1;
                }
                return 0;
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(op, locale)),
                );
                return 1;
            }
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    0
}
