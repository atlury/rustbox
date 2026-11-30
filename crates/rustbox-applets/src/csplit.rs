// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

const SUPPRESS_MATCHED_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec { long: "digits", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "silent", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "keep-files", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "elide-empty-files", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "prefix", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "suffix-format", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "suppress-matched", short: None, arg_kind: OptArgKind::None, val: SUPPRESS_MATCHED_VAL },
];

struct Control {
    arg: Vec<u8>,
    offset: i64,
    lines_required: u64,
    repeat: u64,
    repeat_forever: bool,
    ignore: bool,
    regex: Option<CompiledRegex>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE PATTERN...\n",
            "Output pieces of FILE separated by PATTERN(s) to files 'xx00', 'xx01', ...,\n",
            "and output byte counts of each piece to standard output.\n\n",
            "Read standard input if FILE is -\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --suffix-format=FORMAT\n",
            "         use sprintf FORMAT instead of %02d\n",
            "  -f, --prefix=PREFIX\n",
            "         use PREFIX instead of 'xx'\n",
            "  -k, --keep-files\n",
            "         do not remove output files on errors\n",
            "      --suppress-matched\n",
            "         suppress the lines matching PATTERN\n",
            "  -n, --digits=DIGITS\n",
            "         use specified number of digits instead of 2\n",
            "  -s, --quiet, --silent\n",
            "         do not print counts of output file sizes\n",
            "  -z, --elide-empty-files\n",
            "         suppress empty output files\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nEach PATTERN may be:\n",
            "  INTEGER            copy up to but not including specified line number\n",
            "  /REGEXP/[OFFSET]   copy up to but not including a matching line\n",
            "  %REGEXP%[OFFSET]   skip to, but not including a matching line\n",
            "  {INTEGER}          repeat the previous pattern specified number of times\n",
            "  {*}                repeat the previous pattern as many times as possible\n\n",
            "A line OFFSET is an integer optionally preceded by '+' or '-'\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "csplit");
    out
}

#[derive(Clone)]
struct ParsedFormat {
    pre: Vec<u8>,
    post: Vec<u8>,
    alt: bool,
    left: bool,
    zero: bool,
    width: usize,
    prec: Option<usize>,
    conv: u8,
}

fn parse_suffix_format(
    program_name: &[u8],
    fmt: &[u8],
    sys: &mut dyn Sys,
) -> Result<ParsedFormat, i32> {
    let mut pre = Vec::new();
    let mut post = Vec::new();
    let mut found = None;
    let mut i = 0;
    while i < fmt.len() {
        if fmt[i] == b'%' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'%' {
                if found.is_none() {
                    pre.push(b'%');
                } else {
                    post.push(b'%');
                }
                i += 1;
                continue;
            }
            if found.is_some() {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"too many % conversion specifications in suffix"),
                );
                return Err(1);
            }
            let mut left = false;
            let mut zero = false;
            let mut thousands = false;
            let mut alt = false;
            while i < fmt.len() {
                match fmt[i] {
                    b'-' => left = true,
                    b'0' => zero = true,
                    b'\'' => thousands = true,
                    b'#' => alt = true,
                    _ => break,
                }
                i += 1;
            }
            let mut width = 0usize;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                width = width.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                i += 1;
            }
            let prec = if i < fmt.len() && fmt[i] == b'.' {
                i += 1;
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                    i += 1;
                }
                Some(p)
            } else {
                None
            };
            let Some(&conv) = fmt.get(i) else {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"missing conversion specifier in suffix"),
                );
                return Err(1);
            };
            i += 1;
            let compat_alt = matches!(conv, b'o' | b'x' | b'X');
            let compat_thous = matches!(conv, b'd' | b'i' | b'u');
            if !compat_alt && !compat_thous {
                let msg = if conv.is_ascii_graphic() {
                    format!("invalid conversion specifier in suffix: {}", conv as char)
                } else {
                    format!("invalid conversion specifier in suffix: \\{:03o}", conv)
                };
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return Err(1);
            }
            if (alt && !compat_alt) || (thousands && !compat_thous) {
                let bad_flag = if alt && !compat_alt { '#' } else { '\'' };
                let msg = format!(
                    "invalid flags in conversion specification: %{bad_flag}{}",
                    conv as char
                );
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return Err(1);
            }
            found = Some((alt, left, zero, width, prec, conv));
        } else {
            if found.is_none() {
                pre.push(fmt[i]);
            } else {
                post.push(fmt[i]);
            }
            i += 1;
        }
    }
    let Some((alt, left, zero, width, prec, conv)) = found else {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"missing % conversion specification in suffix"),
        );
        return Err(1);
    };
    Ok(ParsedFormat {
        pre,
        post,
        alt,
        left,
        zero,
        width,
        prec,
        conv,
    })
}

fn format_suffix_num(fmt: &ParsedFormat, num: usize) -> Vec<u8> {
    let raw_digits = match fmt.conv {
        b'o' => format!("{num:o}"),
        b'x' => format!("{num:x}"),
        b'X' => format!("{num:X}"),
        _ => format!("{num}"),
    };
    let mut core = if let Some(p) = fmt.prec {
        if raw_digits.len() < p {
            let mut s = "0".repeat(p - raw_digits.len());
            s.push_str(&raw_digits);
            s
        } else {
            raw_digits
        }
    } else {
        raw_digits
    };
    if fmt.alt && num != 0 {
        match fmt.conv {
            b'o' if !core.starts_with('0') => core.insert(0, '0'),
            b'x' => core.insert_str(0, "0x"),
            b'X' => core.insert_str(0, "0X"),
            _ => {}
        }
    }
    let mut out = fmt.pre.clone();
    if fmt.width > core.len() {
        let pad_len = fmt.width - core.len();
        if fmt.left {
            out.extend_from_slice(core.as_bytes());
            out.resize(out.len() + pad_len, b' ');
        } else {
            let pad_byte = if fmt.zero && fmt.prec.is_none() { b'0' } else { b' ' };
            out.resize(out.len() + pad_len, pad_byte);
            out.extend_from_slice(core.as_bytes());
        }
    } else {
        out.extend_from_slice(core.as_bytes());
    }
    out.extend_from_slice(&fmt.post);
    out
}

fn parse_i64_strict(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let s = core::str::from_utf8(bytes).ok()?;
    if s.chars().any(|c| c.is_ascii_whitespace()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_u64_strict(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.starts_with(b"+") || bytes.starts_with(b"-") {
        return None;
    }
    let s = core::str::from_utf8(bytes).ok()?;
    if s.chars().any(|c| c.is_ascii_whitespace()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn split_lines_keep_newline(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (idx, &b) in data.iter().enumerate() {
        if b == b'\n' {
            lines.push(&data[start..idx + 1]);
            start = idx + 1;
        }
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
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

    let mut prefix = b"xx".to_vec();
    let mut suffix_fmt: Option<ParsedFormat> = None;
    let mut digits = 2usize;
    let mut remove_files_on_error = true;
    let mut suppress_count = false;
    let mut elide_empty_files = false;
    let mut suppress_matched = false;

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
                let text = format_version("csplit", &["Stuart Kemp", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'f' as i32 => prefix = arg.unwrap_or_default().to_vec(),
                x if x == b'b' as i32 => match parse_suffix_format(program_name, arg.unwrap_or_default(), sys) {
                    Ok(pf) => suffix_fmt = Some(pf),
                    Err(c) => return c,
                },
                x if x == b'k' as i32 => remove_files_on_error = false,
                x if x == b'n' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(n) = parse_u64_strict(raw).and_then(|v| usize::try_from(v).ok()) else {
                        let mut msg = quote_locale(raw, locale);
                        msg.extend_from_slice(b": invalid number");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    digits = n;
                }
                x if x == b's' as i32 => suppress_count = true,
                x if x == b'z' as i32 => elide_empty_files = true,
                SUPPRESS_MATCHED_VAL => suppress_matched = true,
                _ => {}
            },
        }
    }

    if parsed.operands.len() < 2 {
        if parsed.operands.is_empty() {
            emit_stderr(sys, &format_missing_operand(program_name));
        } else {
            emit_stderr(
                sys,
                &format_missing_operand_after(program_name, parsed.operands[parsed.operands.len() - 1], locale),
            );
        }
        return 1;
    }

    let input_path = parsed.operands[0];
    let pat_args = &parsed.operands[1..];

    let data = if input_path == b"-" {
        match read_all_stdin(sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                return 1;
            }
        }
    } else {
        match sys.read_file(input_path) {
            Ok(d) => d,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(input_path, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        }
    };

    let mut controls: Vec<Control> = Vec::new();
    let mut last_line_val = 0u64;
    let mut pi = 0usize;
    while pi < pat_args.len() {
        let p = pat_args[pi];
        let mut ctrl = if p.starts_with(b"/") || p.starts_with(b"%") {
            let delim = p[0];
            let Some(rel_close) = p[1..].iter().rposition(|&b| b == delim) else {
                let msg = format!(
                    "{}: closing delimiter '{}' missing",
                    core::str::from_utf8(p).unwrap_or(""),
                    delim as char
                );
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return 1;
            };
            let close_idx = 1 + rel_close;
            let re = match compile_regex(&p[1..close_idx], RegexSyntax::PosixBasic) {
                Ok(r) => r,
                Err(errmsg) => {
                    let mut msg = quote_locale(p, locale);
                    msg.extend_from_slice(b": invalid regular expression: ");
                    msg.extend_from_slice(errmsg);
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                }
            };
            let offset = if close_idx + 1 < p.len() {
                let Some(off) = parse_i64_strict(&p[close_idx + 1..]) else {
                    let mut msg = quote_locale(p, locale);
                    msg.extend_from_slice(b": integer expected after delimiter");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                off
            } else {
                0
            };
            Control {
                arg: p.to_vec(),
                offset,
                lines_required: 0,
                repeat: 0,
                repeat_forever: false,
                ignore: delim == b'%',
                regex: Some(re),
            }
        } else {
            let Some(val) = parse_u64_strict(p) else {
                let mut msg = quote_locale(p, locale);
                msg.extend_from_slice(b": invalid pattern");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            };
            if val == 0 {
                let mut msg = p.to_vec();
                msg.extend_from_slice(b": line number must be greater than zero");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
            if val < last_line_val {
                let mut msg = Vec::from(&b"line number "[..]);
                msg.extend_from_slice(&quote_locale(p, locale));
                msg.extend_from_slice(
                    format!(" is smaller than preceding line number, {last_line_val}").as_bytes(),
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
            if val == last_line_val {
                let mut msg = Vec::from(&b"warning: line number "[..]);
                msg.extend_from_slice(&quote_locale(p, locale));
                msg.extend_from_slice(b" is the same as preceding line number");
                emit_stderr(sys, &format_error(program_name, None, &msg));
            }
            last_line_val = val;
            Control {
                arg: p.to_vec(),
                offset: 0,
                lines_required: val,
                repeat: 0,
                repeat_forever: false,
                ignore: false,
                regex: None,
            }
        };

        if pi + 1 < pat_args.len() && pat_args[pi + 1].starts_with(b"{") {
            pi += 1;
            let rstr = pat_args[pi];
            if !rstr.ends_with(b"}") {
                let mut msg = quote_locale(rstr, locale);
                msg.extend_from_slice(b": '}' is required in repeat count");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
            let inner = &rstr[1..rstr.len() - 1];
            if inner == b"*" {
                ctrl.repeat_forever = true;
            } else {
                let Some(rep) = parse_u64_strict(inner) else {
                    let mut msg = quote_locale(rstr, locale);
                    msg.extend_from_slice(b": integer required between '{' and '}'");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                ctrl.repeat = rep;
            }
        }
        controls.push(ctrl);
        pi += 1;
    }

    let lines = split_lines_keep_newline(&data);
    let total_lines = lines.len();
    let mut next_line_idx = 0usize; // 0-based index of first unremoved line (`first_available - 1`)
    let mut current_line = 0usize; // 1-based line cursor used for regex search
    let mut created_files: Vec<Vec<u8>> = Vec::new();
    let mut stdout_sizes = Vec::new();

    let make_name = |idx: usize| -> Vec<u8> {
        let mut name = prefix.clone();
        if let Some(pf) = &suffix_fmt {
            name.extend_from_slice(&format_suffix_num(pf, idx));
        } else {
            let s = format!("{idx:0width$}", width = digits);
            name.extend_from_slice(s.as_bytes());
        }
        name
    };

    let write_piece = |bytes: &[u8],
                       created: &mut Vec<Vec<u8>>,
                       sizes: &mut Vec<u8>,
                       sys: &mut dyn Sys|
     -> Result<(), i32> {
        if bytes.is_empty() && elide_empty_files {
            return Ok(());
        }
        let name = make_name(created.len());
        let fd = match sys.open_write_target(&name, false) {
            Ok(fd) => fd,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_locale(&name, locale)));
                return Err(1);
            }
        };
        if !bytes.is_empty() {
            if let Err(errno) = sys.write_fd(fd, bytes) {
                let _ = sys.close_fd(fd);
                let mut msg = Vec::from(&b"write error for "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&name, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                created.push(name);
                return Err(1);
            }
        }
        if let Err(errno) = sys.close_fd(fd) {
            emit_stderr(sys, &format_error(program_name, Some(errno), &quote_locale(&name, locale)));
            created.push(name);
            return Err(1);
        }
        created.push(name);
        if !suppress_count {
            sizes.extend_from_slice(format!("{}\n", bytes.len()).as_bytes());
        }
        Ok(())
    };

    let cleanup = |created: &[Vec<u8>], sys: &mut dyn Sys| {
        if remove_files_on_error {
            for name in created.iter().rev() {
                let _ = sys.unlink(name);
            }
        }
    };

    let mut finished_forever = false;
    for ctrl in &controls {
        let mut rep = 0u64;
        while ctrl.repeat_forever || rep <= ctrl.repeat {
            if let Some(re) = &ctrl.regex {
                let mut matched_line: Option<usize> = None;
                loop {
                    current_line += 1;
                    if current_line > total_lines {
                        break;
                    }
                    let raw_line = lines[current_line - 1];
                    let body = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
                    if re.has_match(body) {
                        matched_line = Some(current_line);
                        break;
                    }
                }
                let Some(mline) = matched_line else {
                    if ctrl.repeat_forever {
                        let mut rest = Vec::new();
                        if !ctrl.ignore {
                            while next_line_idx < total_lines {
                                rest.extend_from_slice(lines[next_line_idx]);
                                next_line_idx += 1;
                            }
                            if write_piece(&rest, &mut created_files, &mut stdout_sizes, sys).is_err() {
                                cleanup(&created_files, sys);
                                return 1;
                            }
                        }
                        finished_forever = true;
                        break;
                    } else {
                        if !ctrl.ignore {
                            let mut rest = Vec::new();
                            while next_line_idx < total_lines {
                                rest.extend_from_slice(lines[next_line_idx]);
                                next_line_idx += 1;
                            }
                            let _ = write_piece(&rest, &mut created_files, &mut stdout_sizes, sys);
                        }
                        let mut msg = quote_locale(&ctrl.arg, locale);
                        msg.extend_from_slice(b": match not found");
                        if rep > 0 {
                            msg.extend_from_slice(format!(" on repetition {rep}").as_bytes());
                        }
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        cleanup(&created_files, sys);
                        return 1;
                    }
                };

                let break_line_signed = (mline as i64).saturating_add(ctrl.offset);
                let first_avail = (next_line_idx + 1) as i64;
                if next_line_idx >= total_lines || break_line_signed < first_avail || break_line_signed > (total_lines as i64) + 1 {
                    let mut msg = quote_locale(&ctrl.arg, locale);
                    msg.extend_from_slice(b": line number out of range");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    cleanup(&created_files, sys);
                    return 1;
                }
                let count = (break_line_signed - first_avail) as usize;
                let mut piece = Vec::new();
                for _ in 0..count {
                    piece.extend_from_slice(lines[next_line_idx]);
                    next_line_idx += 1;
                }
                if !ctrl.ignore {
                    if write_piece(&piece, &mut created_files, &mut stdout_sizes, sys).is_err() {
                        cleanup(&created_files, sys);
                        return 1;
                    }
                }
                if ctrl.offset > 0 {
                    current_line = break_line_signed as usize;
                } else {
                    current_line = current_line.max(next_line_idx);
                }
                if suppress_matched && next_line_idx < total_lines {
                    next_line_idx += 1;
                    current_line = current_line.max(next_line_idx);
                }
            } else {
                let last_line_to_save = ctrl.lines_required.saturating_mul(rep + 1);
                if (suppress_matched && next_line_idx + 1 >= total_lines)
                    || next_line_idx >= total_lines
                {
                    let num_s = format!("{}", ctrl.lines_required);
                    let mut msg = quote_locale(num_s.as_bytes(), locale);
                    msg.extend_from_slice(b": line number out of range");
                    if rep > 0 {
                        msg.extend_from_slice(format!(" on repetition {rep}").as_bytes());
                    }
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    cleanup(&created_files, sys);
                    return 1;
                }
                let mut linenum = (next_line_idx + 1) as u64;
                let mut piece = Vec::new();
                while linenum < last_line_to_save {
                    if next_line_idx >= total_lines {
                        let num_s = format!("{}", ctrl.lines_required);
                        let mut msg = quote_locale(num_s.as_bytes(), locale);
                        msg.extend_from_slice(b": line number out of range");
                        if rep > 0 {
                            msg.extend_from_slice(format!(" on repetition {rep}").as_bytes());
                        }
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        cleanup(&created_files, sys);
                        return 1;
                    }
                    piece.extend_from_slice(lines[next_line_idx]);
                    next_line_idx += 1;
                    linenum += 1;
                }
                if write_piece(&piece, &mut created_files, &mut stdout_sizes, sys).is_err() {
                    cleanup(&created_files, sys);
                    return 1;
                }
                if suppress_matched && next_line_idx < total_lines {
                    next_line_idx += 1;
                }
                if !suppress_matched && next_line_idx + 1 >= total_lines && total_lines == 0 {
                    let num_s = format!("{}", ctrl.lines_required);
                    let mut msg = quote_locale(num_s.as_bytes(), locale);
                    msg.extend_from_slice(b": line number out of range");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    cleanup(&created_files, sys);
                    return 1;
                }
                current_line = current_line.max(next_line_idx);
            }
            rep += 1;
        }
        if finished_forever {
            break;
        }
    }

    if !finished_forever {
        let mut rest = Vec::new();
        while next_line_idx < total_lines {
            rest.extend_from_slice(lines[next_line_idx]);
            next_line_idx += 1;
        }
        if write_piece(&rest, &mut created_files, &mut stdout_sizes, sys).is_err() {
            cleanup(&created_files, sys);
            return 1;
        }
    }

    match write_stdout_checked(sys, program_name, &stdout_sizes, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
