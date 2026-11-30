// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::{Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help, format_error, format_version_authors};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const FORMAT_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 17] = [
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
];

const EXTRA_FORMAT_SPECS: [OptSpec<'static>; 18] = [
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
    key_start: usize,
    key_end: usize,
    ctx_start: usize,
    ctx_end: usize,
    file_name: Vec<u8>,
    line_num: usize,
    seq: usize,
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

fn parse_pos_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0usize;
    for &b in s {
        v = v.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
    }
    Some(v)
}

fn normalize_ws(slice: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(slice.len());
    for &b in slice {
        if matches!(b, b'\n' | b'\t' | b'\r' | 0x0b | 0x0c) {
            out.push(b' ');
        } else {
            out.push(b);
        }
    }
    out
}

fn trim_ws_bounds(buf: &[u8], mut s: usize, mut e: usize) -> (usize, usize) {
    while s < e && buf[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && buf[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    (s, e)
}

fn compare_words(a: &[u8], b: &[u8], ignore_case: bool) -> Ordering {
    for (&x, &y) in a.iter().zip(b.iter()) {
        let cx = if ignore_case { x.to_ascii_lowercase() } else { x };
        let cy = if ignore_case { y.to_ascii_lowercase() } else { y };
        if cx != cy {
            return cx.cmp(&cy);
        }
    }
    a.len().cmp(&b.len())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let _ = SPECS;
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &EXTRA_FORMAT_SPECS,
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
    let mut gnu_extensions = true;
    let mut macro_name: &[u8] = b"xx";
    let mut format: Option<OutputFormat> = None;
    let mut right_ref = false;
    let mut ignore_case = false;
    let mut gap_size: usize = 3;
    let mut line_width: usize = 72;
    let mut trunc_str: &[u8] = b"/";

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
                x if x == b'F' as i32 => trunc_str = arg.unwrap_or_default(),
                x if x == b'M' as i32 => macro_name = arg.unwrap_or(b"xx"),
                x if x == b'O' as i32 => format = Some(OutputFormat::Roff),
                x if x == b'R' as i32 => right_ref = true,
                x if x == b'T' as i32 => format = Some(OutputFormat::Tex),
                x if x == b'f' as i32 => ignore_case = true,
                x if x == b'g' as i32 => {
                    gap_size = arg.and_then(parse_pos_usize).unwrap_or(3).max(1);
                }
                x if x == b't' as i32 => line_width = 100,
                x if x == b'w' as i32 => {
                    line_width = arg.and_then(parse_pos_usize).unwrap_or(72);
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

    let mut full_buf = Vec::new();
    let mut occurs: Vec<Occurrence> = Vec::new();
    let mut max_ref_width = 0usize;

    for &f in &input_files {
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
        let base_off = full_buf.len();
        full_buf.extend_from_slice(&data);
        let disp_name: &[u8] = if f == b"-" || f.is_empty() { b"" } else { f };
        let line_count = data.iter().filter(|&&b| b == b'\n').count() + 1;
        if auto_reference {
            let w = disp_name.len() + format!("{line_count}").len() + 1;
            if w > max_ref_width {
                max_ref_width = w;
            }
        }

        let is_word_byte = |b: u8| -> bool {
            if gnu_extensions {
                b.is_ascii_alphanumeric() || b == b'_'
            } else {
                !b.is_ascii_whitespace()
            }
        };

        let mut i = 0usize;
        let mut line_no = 1usize;
        let mut line_start = 0usize;
        while i < data.len() {
            while i < data.len() && !is_word_byte(data[i]) {
                if data[i] == b'\n' {
                    line_no += 1;
                    line_start = i + 1;
                }
                i += 1;
            }
            if i >= data.len() {
                break;
            }
            let w_start = i;
            while i < data.len() && is_word_byte(data[i]) {
                i += 1;
            }
            let w_end = i;
            let (ctx_s, ctx_e) = if !gnu_extensions {
                let le = data[line_start..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(data.len(), |off| line_start + off);
                (base_off + line_start, base_off + le)
            } else {
                (base_off, base_off + data.len())
            };
            let seq = occurs.len();
            occurs.push(Occurrence {
                key_start: base_off + w_start,
                key_end: base_off + w_end,
                ctx_start: ctx_s,
                ctx_end: ctx_e,
                file_name: disp_name.to_vec(),
                line_num: line_no,
                seq,
            });
        }
    }

    occurs.sort_by(|a, b| {
        let wa = &full_buf[a.key_start..a.key_end];
        let wb = &full_buf[b.key_start..b.key_end];
        compare_words(wa, wb, ignore_case).then_with(|| a.seq.cmp(&b.seq))
    });

    if auto_reference && !right_ref {
        line_width = line_width.saturating_sub(max_ref_width + gap_size);
    }
    let half_w = line_width >> 1;
    let trunc_len = if gnu_extensions { trunc_str.len() } else { 0 };
    let before_max = half_w.saturating_sub(gap_size).saturating_sub(2 * trunc_len);
    let keyafter_max = half_w.saturating_sub(2 * trunc_len);
    let _ = before_max;

    let mut out = Vec::new();
    for occ in &occurs {
        let (_, ka_end) = trim_ws_bounds(&full_buf, occ.key_start, occ.ctx_end.min(occ.key_start + keyafter_max));
        let keyafter = normalize_ws(&full_buf[occ.key_start..ka_end]);
        let (bf_start, bf_end) = trim_ws_bounds(&full_buf, occ.ctx_start, occ.key_start);
        let before = normalize_ws(&full_buf[bf_start..bf_end]);

        match out_fmt {
            OutputFormat::Roff => {
                out.push(b'.');
                out.extend_from_slice(macro_name);
                out.extend_from_slice(b" \"\" \"");
                out.extend_from_slice(&before);
                out.extend_from_slice(b"\" \"");
                out.extend_from_slice(&keyafter);
                out.extend_from_slice(b"\" \"\"");
                if auto_reference {
                    let rf = format!("{}:{}", String::from_utf8_lossy(&occ.file_name), occ.line_num);
                    out.extend_from_slice(b" \"");
                    out.extend_from_slice(rf.as_bytes());
                    out.push(b'"');
                }
                out.push(b'\n');
            }
            OutputFormat::Tex => {
                out.push(b'\\');
                out.extend_from_slice(macro_name);
                out.extend_from_slice(b" {}{");
                out.extend_from_slice(&before);
                out.extend_from_slice(b"}{");
                out.extend_from_slice(&full_buf[occ.key_start..occ.key_end]);
                out.extend_from_slice(b"}{");
                let after_slice = normalize_ws(&full_buf[occ.key_end..ka_end]);
                out.extend_from_slice(&after_slice);
                out.extend_from_slice(b"}{}\n");
            }
            OutputFormat::Dumb => {
                if !right_ref {
                    if auto_reference {
                        let rf = format!("{}:{}", String::from_utf8_lossy(&occ.file_name), occ.line_num);
                        out.extend_from_slice(rf.as_bytes());
                        out.push(b':');
                        let pad = (max_ref_width + gap_size).saturating_sub(rf.len() + 1);
                        out.resize(out.len() + pad, b' ');
                    } else {
                        out.resize(out.len() + gap_size, b' ');
                    }
                }
                let lead_spaces = half_w.saturating_sub(gap_size).saturating_sub(before.len());
                out.resize(out.len() + lead_spaces, b' ');
                out.extend_from_slice(&before);
                out.resize(out.len() + gap_size, b' ');
                out.extend_from_slice(&keyafter);
                if auto_reference && right_ref {
                    let rf = format!("{}:{}", String::from_utf8_lossy(&occ.file_name), occ.line_num);
                    let rpad = half_w.saturating_sub(keyafter.len()) + gap_size;
                    out.resize(out.len() + rpad, b' ');
                    out.extend_from_slice(rf.as_bytes());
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
