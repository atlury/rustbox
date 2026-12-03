// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::wc_core::{WcCounts, count_wc_slice};
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin,
    write_stdout_checked,
};

fn count_wc_fd(
    fd: i32,
    is_stdin: bool,
    only_bytes: bool,
    locale: LocaleKind,
    posix: bool,
    print_linelen: bool,
    sys: &mut dyn Sys,
) -> Result<WcCounts, i32> {
    if only_bytes {
        let mut bytes: u64 = 0;
        let mut skip_read = false;
        if let Ok(st) = sys.fstat_fd(fd) {
            if (st.mode & 0o170000) == 0o100000 && st.size >= 0 {
                if let Ok(cur) = sys.lseek_cur(fd) {
                    let end_pos = st.size;
                    let page_size: i64 = 4096;
                    if end_pos % page_size != 0 {
                        bytes = if end_pos < cur { 0 } else { (end_pos - cur) as u64 };
                        if bytes == 0 || sys.lseek_set(fd, cur + bytes as i64).is_ok() {
                            skip_read = true;
                        } else {
                            bytes = 0;
                        }
                    } else {
                        let blk = st.blksize.clamp(512, 131_072);
                        let hi_pos = end_pos - (end_pos % (blk + 1));
                        if cur >= 0 && cur < hi_pos && sys.lseek_set(fd, hi_pos).is_ok() {
                            bytes = (hi_pos - cur) as u64;
                        }
                    }
                }
            }
        }
        if !skip_read {
            let mut buf = [0u8; 32768];
            loop {
                let n = if is_stdin {
                    sys.read_stdin(&mut buf)?
                } else {
                    sys.read_fd(fd, &mut buf)?
                };
                if n == 0 {
                    break;
                }
                bytes = bytes.saturating_add(n as u64);
            }
        }
        return Ok(WcCounts {
            bytes,
            ..WcCounts::default()
        });
    }

    let mut data = Vec::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = if is_stdin {
            sys.read_stdin(&mut buf)?
        } else {
            sys.read_fd(fd, &mut buf)?
        };
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    Ok(count_wc_slice(&data, locale, posix, print_linelen))
}

const DEBUG_VAL: i32 = 256;
const FILES0_FROM_VAL: i32 = 257;
const TOTAL_VAL: i32 = 258;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TotalMode {
    Auto,
    Always,
    Only,
    Never,
}

const TOTAL_ENTRIES: [(&[u8], TotalMode); 4] = [
    (b"auto", TotalMode::Auto),
    (b"always", TotalMode::Always),
    (b"only", TotalMode::Only),
    (b"never", TotalMode::Never),
];

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "chars", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "lines", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "files0-from", short: None, arg_kind: OptArgKind::Required, val: FILES0_FROM_VAL },
    OptSpec { long: "max-line-length", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "words", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "total", short: None, arg_kind: OptArgKind::Required, val: TOTAL_VAL },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [FILE]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... --files0-from=F\n",
            "Print newline, word, and byte counts for each FILE, and a total line if\n",
            "more than one FILE is specified.  A word is a nonempty sequence of non white\n",
            "space delimited by white space characters or by start or end of input.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "The options below may be used to select which counts are printed, always in\n",
            "the following order: newline, word, character, byte, maximum line length.\n",
            "  -c, --bytes\n",
            "         print the byte counts\n",
            "  -m, --chars\n",
            "         print the character counts\n",
            "  -l, --lines\n",
            "         print the newline counts\n",
            "      --debug\n",
            "         indicate what line count acceleration is used\n",
            "      --files0-from=F\n",
            "         read input from the files specified by\n",
            "         NUL-terminated names in file F;\n",
            "         If F is -, read names from standard input\n",
            "  -L, --max-line-length\n",
            "         print the maximum display width\n",
            "  -w, --words\n",
            "         print the word counts\n",
            "      --total=WHEN\n",
            "         when to print a line with total counts;\n",
            "         WHEN can be: auto, always, only, never\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "wc");
    out
}

fn decimal_digits(mut n: u64) -> usize {
    let mut d = 1usize;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

#[allow(clippy::too_many_arguments)]
fn append_counts_line(
    out: &mut Vec<u8>,
    c: WcCounts,
    width: usize,
    print_lines: bool,
    print_words: bool,
    print_chars: bool,
    print_bytes: bool,
    print_linelen: bool,
    label: Option<&[u8]>,
    locale: LocaleKind,
) {
    let mut first = true;
    let mut push_num = |n: u64| {
        if !first {
            out.push(b' ');
        }
        first = false;
        let s = format!("{n}");
        if s.len() < width {
            out.resize(out.len() + (width - s.len()), b' ');
        }
        out.extend_from_slice(s.as_bytes());
    };
    if print_lines {
        push_num(c.lines);
    }
    if print_words {
        push_num(c.words);
    }
    if print_chars {
        push_num(c.chars);
    }
    if print_bytes {
        push_num(c.bytes);
    }
    if print_linelen {
        push_num(c.max_line_length);
    }
    if let Some(name) = label {
        out.push(b' ');
        if name.contains(&b'\n') {
            out.extend_from_slice(&quote_shell_escape(name, locale));
        } else {
            out.extend_from_slice(name);
        }
    }
    out.push(b'\n');
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix = is_posixly_correct(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        posix,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut print_lines = false;
    let mut print_words = false;
    let mut print_chars = false;
    let mut print_bytes = false;
    let mut print_linelen = false;
    let mut debug = false;
    let mut files0_from: Option<&[u8]> = None;
    let mut total_mode = TotalMode::Auto;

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
                let text = format_version("wc", &["Paul Rubin", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'l' as i32 => print_lines = true,
                x if x == b'w' as i32 => print_words = true,
                x if x == b'm' as i32 => print_chars = true,
                x if x == b'c' as i32 => print_bytes = true,
                x if x == b'L' as i32 => print_linelen = true,
                DEBUG_VAL => debug = true,
                FILES0_FROM_VAL => files0_from = arg,
                TOTAL_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &TOTAL_ENTRIES) {
                        Ok(tm) => total_mode = tm,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--total",
                                    raw,
                                    &TOTAL_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                _ => {}
            },
        }
    }

    if !print_lines && !print_words && !print_chars && !print_bytes && !print_linelen {
        print_lines = true;
        print_words = true;
        print_bytes = true;
    }

    let mut ok = true;
    let mut owned_names: Vec<Vec<u8>> = Vec::new();
    let mut files0_preloaded = false;
    let mut files0_n_args = 0usize;
    let mut files0_streamed = false;
    if let Some(f0) = files0_from {
        if let Some(&extra) = parsed.operands.first() {
            let mut msg = Vec::from(&b"extra operand "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(extra, locale));
            let mut full = format_error(program_name, None, &msg);
            full.extend_from_slice(b"file operands cannot be combined with --files0-from\n");
            append_try_help(&mut full, program_name);
            emit_stderr(sys, &full);
            return 1;
        }
        let f0_st = if f0 == b"-" { sys.fstat_fd(0) } else { sys.stat(f0, true) };
        files0_preloaded = matches!(
            f0_st,
            Ok(st) if (st.mode & 0o170000) == 0o100000 && st.size >= 0 && (st.size as u64) <= 10 * 1024 * 1024
        );
        if files0_preloaded {
            let list_data = match read_input_or_stdin(f0, sys) {
                Ok(d) => d,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot open "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(f0, locale));
                    msg.extend_from_slice(b" for reading");
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return 1;
                }
            };
            let mut parts: Vec<&[u8]> = if list_data.is_empty() {
                Vec::new()
            } else {
                let mut v: Vec<&[u8]> = list_data.split(|&b| b == 0).collect();
                if list_data.ends_with(b"\0") {
                    v.pop();
                }
                v
            };
            for (idx, part) in parts.drain(..).enumerate() {
                files0_n_args += 1;
                if f0 == b"-" && part == b"-" {
                    let mut msg = Vec::from(
                        &b"when reading file names from standard input, no file name of "[..],
                    );
                    msg.extend_from_slice(&quote_shell_escape_always(part, locale));
                    msg.extend_from_slice(b" allowed");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                    continue;
                }
                if part.is_empty() {
                    let rec = idx + 1;
                    let mut prefix = quote_shell_escape(f0, locale);
                    prefix.extend_from_slice(format!(":{rec}: invalid zero-length file name").as_bytes());
                    emit_stderr(sys, &format_error(program_name, None, &prefix));
                    ok = false;
                    continue;
                }
                owned_names.push(part.to_vec());
            }
        } else {
            files0_streamed = true;
        }
    } else {
        for &op in &parsed.operands {
            owned_names.push(op.to_vec());
        }
    }

    let num_cols = usize::from(print_lines)
        + usize::from(print_words)
        + usize::from(print_chars)
        + usize::from(print_bytes)
        + usize::from(print_linelen);

    if debug && print_lines && num_cols == 1 && (!owned_names.is_empty() || files0_from.is_none()) {
        let (avx2, avx512) = sys.cpu_avx_support();
        if avx512 {
            emit_stderr(sys, &format_error(program_name, None, b"using avx512 hardware support"));
        } else {
            emit_stderr(sys, &format_error(program_name, None, b"avx512 support not detected"));
            if avx2 {
                emit_stderr(sys, &format_error(program_name, None, b"using avx2 hardware support"));
            } else {
                emit_stderr(sys, &format_error(program_name, None, b"avx2 support not detected"));
            }
        }
    }

    let mut total = WcCounts::default();
    let mut out = Vec::new();
    let only_bytes = print_bytes && !print_chars && !print_lines && !print_linelen && !print_words;

    if files0_streamed {
        let f0 = files0_from.unwrap();
        let mut reader = match InputReader::open(f0, sys) {
            Ok(r) => r,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(f0, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let count_one = |part: &[u8],
                             rec: usize,
                             ok: &mut bool,
                             total: &mut WcCounts,
                             out: &mut Vec<u8>,
                             sys: &mut dyn Sys| {
            if f0 == b"-" && part == b"-" {
                let mut msg = Vec::from(
                    &b"when reading file names from standard input, no file name of "[..],
                );
                msg.extend_from_slice(&quote_shell_escape_always(part, locale));
                msg.extend_from_slice(b" allowed");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                *ok = false;
                return;
            }
            if part.is_empty() {
                let mut prefix = quote_shell_escape(f0, locale);
                prefix.extend_from_slice(format!(":{rec}: invalid zero-length file name").as_bytes());
                emit_stderr(sys, &format_error(program_name, None, &prefix));
                *ok = false;
                return;
            }
            let data_res = if part == b"-" {
                count_wc_fd(0, true, only_bytes, locale, posix, print_linelen, sys)
            } else {
                match sys.open_file_read(part) {
                    Ok(fd) => {
                        let res = count_wc_fd(fd, false, only_bytes, locale, posix, print_linelen, sys);
                        let _ = sys.close_fd(fd);
                        res
                    }
                    Err(e) => Err(e),
                }
            };
            match data_res {
                Ok(c) => {
                    total.lines = total.lines.saturating_add(c.lines);
                    total.words = total.words.saturating_add(c.words);
                    total.chars = total.chars.saturating_add(c.chars);
                    total.bytes = total.bytes.saturating_add(c.bytes);
                    if c.max_line_length > total.max_line_length {
                        total.max_line_length = c.max_line_length;
                    }
                    if total_mode != TotalMode::Only {
                        append_counts_line(
                            out,
                            c,
                            1,
                            print_lines,
                            print_words,
                            print_chars,
                            print_bytes,
                            print_linelen,
                            Some(part),
                            locale,
                        );
                    }
                }
                Err(errno) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape(part, locale)),
                    );
                    *ok = false;
                }
            }
        };
        loop {
            while let Some(nul) = buf.iter().position(|&b| b == 0) {
                let part = buf[..nul].to_vec();
                buf.drain(..=nul);
                files0_n_args += 1;
                count_one(&part, files0_n_args, &mut ok, &mut total, &mut out, sys);
                if out.len() >= 4096 {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        reader.close(sys);
                        return code;
                    }
                    out.clear();
                }
            }
            match reader.read_chunk(&mut chunk, sys) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(errno) => {
                    reader.close(sys);
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape(f0, locale)),
                    );
                    return 1;
                }
            }
        }
        if !buf.is_empty() {
            files0_n_args += 1;
            count_one(&buf, files0_n_args, &mut ok, &mut total, &mut out, sys);
        }
        reader.close(sys);
    }

    let n_args = if files0_from.is_some() { files0_n_args } else { owned_names.len() };
    let is_unnamed_stdin = files0_from.is_none() && owned_names.is_empty();
    let targets: Vec<Option<Vec<u8>>> = if files0_streamed {
        Vec::new()
    } else if is_unnamed_stdin {
        alloc::vec![None]
    } else {
        owned_names.into_iter().map(Some).collect()
    };

    let number_width = if total_mode == TotalMode::Only {
        1
    } else if files0_from.is_some() && !files0_preloaded {
        1
    } else if targets.len() == 1 && num_cols == 1 {
        1
    } else if !targets.is_empty() {
        let mut minimum_width = 1usize;
        let mut reg_total = 0u64;
        for t in &targets {
            let st_res = match t {
                None => sys.fstat_fd(0),
                Some(p) if p.as_slice() == b"-" => sys.fstat_fd(0),
                Some(p) => sys.stat(p, true),
            };
            if let Ok(st) = st_res {
                if (st.mode & 0o170000) != 0o100000 {
                    minimum_width = 7;
                } else {
                    reg_total = reg_total.saturating_add(st.size.max(0) as u64);
                }
            }
        }
        decimal_digits(reg_total).max(minimum_width)
    } else {
        1
    };

    for t in &targets {
        if let Some(p) = t {
            if p.is_empty() {
                emit_stderr(sys, &format_error(program_name, None, b"invalid zero-length file name"));
                ok = false;
                continue;
            }
        }
        let is_stdin = matches!(t, None) || t.as_deref() == Some(b"-".as_slice());
        let data_res = if is_stdin {
            count_wc_fd(0, true, only_bytes, locale, posix, print_linelen, sys)
        } else {
            let path = t.as_deref().unwrap();
            match sys.open_file_read(path) {
                Ok(fd) => {
                    let res = count_wc_fd(fd, false, only_bytes, locale, posix, print_linelen, sys);
                    let _ = sys.close_fd(fd);
                    res
                }
                Err(e) => Err(e),
            }
        };
        match data_res {
            Ok(c) => {
                total.lines = total.lines.saturating_add(c.lines);
                total.words = total.words.saturating_add(c.words);
                total.chars = total.chars.saturating_add(c.chars);
                total.bytes = total.bytes.saturating_add(c.bytes);
                if c.max_line_length > total.max_line_length {
                    total.max_line_length = c.max_line_length;
                }
                if total_mode != TotalMode::Only {
                    append_counts_line(
                        &mut out,
                        c,
                        number_width,
                        print_lines,
                        print_words,
                        print_chars,
                        print_bytes,
                        print_linelen,
                        t.as_deref(),
                        locale,
                    );
                }
            }
            Err(errno) => {
                let disp = t.as_deref().unwrap_or(b"standard input");
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(disp, locale)),
                );
                ok = false;
            }
        }
        if out.len() >= 4096 {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
            out.clear();
        }
    }

    let show_total = match total_mode {
        TotalMode::Always | TotalMode::Only => true,
        TotalMode::Never => false,
        TotalMode::Auto => n_args > 1,
    };
    if show_total {
        let _ = quote_locale;
        let lbl = if total_mode == TotalMode::Only { None } else { Some(b"total".as_slice()) };
        append_counts_line(
            &mut out,
            total,
            number_width,
            print_lines,
            print_words,
            print_chars,
            print_bytes,
            print_linelen,
            lbl,
            locale,
        );
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
