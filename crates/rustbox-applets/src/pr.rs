// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const PAGES_VAL: i32 = 256;
const COLUMNS_VAL: i32 = 257;

const SPECS: [OptSpec<'static>; 21] = [
    OptSpec { long: "pages", short: None, arg_kind: OptArgKind::Required, val: PAGES_VAL },
    OptSpec { long: "columns", short: None, arg_kind: OptArgKind::Required, val: COLUMNS_VAL },
    OptSpec { long: "across", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "show-control-chars", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "double-space", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "date-format", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
    OptSpec { long: "expand-tabs", short: Some(b'e'), arg_kind: OptArgKind::Optional, val: b'e' as i32 },
    OptSpec { long: "form-feed", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "header", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "output-tabs", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "join-lines", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "merge", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "number-lines", short: Some(b'n'), arg_kind: OptArgKind::Optional, val: b'n' as i32 },
    OptSpec { long: "first-line-number", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "indent", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "no-file-warnings", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "separator", short: Some(b's'), arg_kind: OptArgKind::Optional, val: b's' as i32 },
    OptSpec { long: "sep-string", short: Some(b'S'), arg_kind: OptArgKind::Optional, val: b'S' as i32 },
    OptSpec { long: "omit-header", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
];

const EXTRA_SPECS: [OptSpec<'static>; 26] = [
    OptSpec { long: "pages", short: None, arg_kind: OptArgKind::Required, val: PAGES_VAL },
    OptSpec { long: "columns", short: None, arg_kind: OptArgKind::Required, val: COLUMNS_VAL },
    OptSpec { long: "across", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "show-control-chars", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "double-space", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "date-format", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
    OptSpec { long: "expand-tabs", short: Some(b'e'), arg_kind: OptArgKind::Optional, val: b'e' as i32 },
    OptSpec { long: "form-feed", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "header", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "output-tabs", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "join-lines", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "merge", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "number-lines", short: Some(b'n'), arg_kind: OptArgKind::Optional, val: b'n' as i32 },
    OptSpec { long: "first-line-number", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "indent", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "pause", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "no-file-warnings", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "separator", short: Some(b's'), arg_kind: OptArgKind::Optional, val: b's' as i32 },
    OptSpec { long: "sep-string", short: Some(b'S'), arg_kind: OptArgKind::Optional, val: b'S' as i32 },
    OptSpec { long: "omit-header", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "omit-pagination", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "show-nonprinting", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "page-width", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Paginate or columnate FILE(s) for printing.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n\n",
            "  +FIRST_PAGE[:LAST_PAGE], --pages=FIRST_PAGE[:LAST_PAGE]\n",
            "         begin [stop] printing with page FIRST_[LAST_]PAGE\n",
            "  -COLS, --columns=COLS\n",
            "         output COLS columns and print columns down, unless -a is used.\n",
            "         Balance number of lines in the columns on each page\n",
            "  -a, --across\n",
            "         print columns across rather than down, used together with -COLS\n",
            "  -c, --show-control-chars\n",
            "         use hat notation (^G) and octal backslash notation\n",
            "  -d, --double-space\n",
            "         double space the output\n",
            "  -D, --date-format=FORMAT\n",
            "         use FORMAT for the header date\n",
            "  -e[CHAR[WIDTH]], --expand-tabs[=CHAR[WIDTH]]\n",
            "         expand input CHARs (TABs) to tab WIDTH (8)\n",
            "  -F, -f, --form-feed\n",
            "         use form feeds instead of newlines to separate pages\n",
            "         (by a 3-line page header with -F or a 5-line header\n",
            "         and trailer without -F)\n",
            "  -h, --header=HEADER\n",
            "         use a centered HEADER instead of filename in page header,\n",
            "         -h \"\" prints a blank line, don't use -h\"\"\n",
            "  -i[CHAR[WIDTH]], --output-tabs[=CHAR[WIDTH]]\n",
            "         replace spaces with CHARs (TABs) to tab WIDTH (8)\n",
            "  -J, --join-lines\n",
            "         merge full lines, turns off -W line truncation,\n",
            "         no column alignment, --sep-string[=STRING] sets separators\n",
            "  -l, --length=PAGE_LENGTH\n",
            "         set the page length to PAGE_LENGTH (66) lines\n",
            "         (default number of lines of text 56, and with -F 63).\n",
            "         implies -t if PAGE_LENGTH <= 10\n",
            "  -m, --merge\n",
            "         print all files in parallel, one in each column,\n",
            "         truncate lines, but join lines of full length with -J\n",
            "  -n[SEP[DIGITS]], --number-lines[=SEP[DIGITS]]\n",
            "         number lines, use DIGITS (5) digits, then SEP (TAB),\n",
            "         default counting starts with 1st line of input file\n",
            "  -N, --first-line-number=NUMBER\n",
            "         start counting with NUMBER at 1st line of first\n",
            "         page printed (see +FIRST_PAGE)\n",
            "  -o, --indent=MARGIN\n",
            "         offset each line with MARGIN (zero) spaces, do not\n",
            "         affect -w or -W, MARGIN will be added to PAGE_WIDTH\n",
            "  -r, --no-file-warnings\n",
            "         omit warning when a file cannot be opened\n",
            "  -s[CHAR], --separator[=CHAR]\n",
            "         separate columns by a single character, default for CHAR\n",
            "         is the <TAB> character without -w and 'no char' with -w.\n",
            "         -s[CHAR] turns off line truncation of all 3 column\n",
            "         options (-COLS|-a -COLS|-m) except -w is set\n",
            "  -S[STRING], --sep-string[=STRING]\n",
            "         separate columns by STRING,\n",
            "         without -S: Default separator <TAB> with -J and <space>\n",
            "         otherwise (same as -S\" \"), no effect on column options\n",
            "  -t, --omit-header\n",
            "         omit page headers and trailers; implied if PAGE_LENGTH <= 10\n",
            "  -T, --omit-pagination\n",
            "         omit page headers and trailers,\n",
            "         eliminate any pagination by form feeds set in input files\n",
            "  -v, --show-nonprinting\n",
            "         use octal backslash notation\n",
            "  -w, --width=PAGE_WIDTH\n",
            "         set page width to PAGE_WIDTH (72) characters for\n",
            "         multiple text-column output only, -s[char] turns off (72)\n",
            "  -W, --page-width=PAGE_WIDTH\n",
            "         set page width to PAGE_WIDTH (72) characters always,\n",
            "         truncate lines, except -J option is set,\n",
            "         no interference with -S or -s\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "pr");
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

fn pad_spaces_tabified(out: &mut Vec<u8>, mut from_col: usize, to_col: usize, tabify: bool, tab_ch: u8, tab_w: usize) {
    if to_col <= from_col {
        return;
    }
    if tabify && tab_w > 0 {
        while from_col < to_col {
            let next_tab = ((from_col / tab_w) + 1) * tab_w;
            if next_tab <= to_col {
                out.push(tab_ch);
                from_col = next_tab;
            } else {
                out.push(b' ');
                from_col += 1;
            }
        }
    } else {
        out.resize(out.len() + (to_col - from_col), b' ');
    }
}

fn format_pr_header(date_sec: i64, title: &[u8], page_num: usize, width: usize, form_feed: bool) -> Vec<u8> {
    let (year, month, day, hour, min, _) = unix_to_ymd_hms_utc(date_sec);
    let left = format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}");
    let right = format!("Page {page_num}");
    let mut line = Vec::new();
    let avail = width
        .saturating_sub(left.len())
        .saturating_sub(title.len())
        .saturating_sub(right.len());
    let left_pad = avail / 2;
    let right_pad = avail - left_pad;
    line.extend_from_slice(left.as_bytes());
    line.resize(line.len() + left_pad, b' ');
    line.extend_from_slice(title);
    line.resize(line.len() + right_pad, b' ');
    line.extend_from_slice(right.as_bytes());

    let mut out = Vec::new();
    if form_feed {
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\n\n\n");
    } else {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\n\n\n");
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let _ = SPECS;
    let locale = current_locale(sys);

    // Pre-extract GNU pr +FIRST[:LAST] and -COLS before calling getopt_long.
    let mut columns_opt: Option<usize> = None;
    let mut first_page = 1usize;
    let mut last_page = usize::MAX;
    let mut forwarded: Vec<&[u8]> = Vec::with_capacity(args.len());
    let mut stop_special = false;
    for &a in args {
        if !stop_special && a == b"--" {
            stop_special = true;
            forwarded.push(a);
            continue;
        }
        if !stop_special && a.starts_with(b"+") && a.len() > 1 {
            let spec = &a[1..];
            if let Some(colon) = spec.iter().position(|&b| b == b':') {
                if let (Some(f), Some(l)) = (parse_pos_usize(&spec[..colon]), parse_pos_usize(&spec[colon + 1..])) {
                    first_page = f.max(1);
                    last_page = l;
                    continue;
                }
            } else if let Some(f) = parse_pos_usize(spec) {
                first_page = f.max(1);
                continue;
            }
        }
        if !stop_special && a.starts_with(b"-") && a.len() > 1 && a[1..].iter().all(|b| b.is_ascii_digit()) {
            if let Some(c) = parse_pos_usize(&a[1..]) {
                columns_opt = Some(c);
                continue;
            }
        }
        forwarded.push(a);
    }

    let parsed = match parse_getopt_long(
        program_name,
        &forwarded,
        &EXTRA_SPECS,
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

    let mut across = false;
    let mut double_space = false;
    let mut form_feed = false;
    let mut header_override: Option<&[u8]> = None;
    let mut join_lines = false;
    let mut page_length: usize = 66;
    let mut merge = false;
    let mut number_lines = false;
    let mut num_sep: u8 = b'\t';
    let mut num_digits: usize = 5;
    let mut start_line_num: usize = 1;
    let mut indent: usize = 0;
    let mut pause = false;
    let mut no_file_warn = false;
    let mut col_sep: Option<Vec<u8>> = None;
    let mut omit_header = false;
    let mut page_width: usize = 72;
    let mut width_explicit = false;
    let mut out_tab_char: u8 = b'\t';
    let mut out_tab_width: usize = 8;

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
                let text = format_version("pr", &["Pete TerMaat", "Roland Huebner"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                PAGES_VAL => {
                    let s = arg.unwrap_or_default();
                    let mut parse_pages_num = |part: &[u8]| -> Result<usize, ()> {
                        if part.is_empty() || !part[0].is_ascii_digit() {
                            let mut msg = Vec::from(&b"invalid --pages argument "[..]);
                            msg.extend_from_slice(&quote_locale(s, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return Err(());
                        }
                        let mut end = 0usize;
                        let mut v = 0usize;
                        let mut overflow = false;
                        while end < part.len() && part[end].is_ascii_digit() {
                            match v.checked_mul(10).and_then(|x| x.checked_add(usize::from(part[end] - b'0'))) {
                                Some(next) => v = next,
                                None => overflow = true,
                            }
                            end += 1;
                        }
                        if end < part.len() {
                            if overflow || part[end..].iter().any(|&b| b == b':') {
                                let mut msg = Vec::from(&b"invalid suffix in --pages argument "[..]);
                                msg.extend_from_slice(&quote_locale(s, locale));
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                            } else if part.len() > 20 || overflow {
                                let mut msg = Vec::from(&b"invalid suffix in --pages argument "[..]);
                                msg.extend_from_slice(&quote_locale(s, locale));
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                            } else {
                                let mut msg = Vec::from(&b"invalid page range "[..]);
                                msg.extend_from_slice(&quote_locale(s, locale));
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                            }
                            return Err(());
                        }
                        if overflow {
                            let mut msg = Vec::from(&b"--pages argument "[..]);
                            msg.extend_from_slice(&quote_locale(s, locale));
                            msg.extend_from_slice(b" too large");
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return Err(());
                        }
                        Ok(v)
                    };
                    if let Some(colon) = s.iter().position(|&b| b == b':') {
                        let Ok(f) = parse_pages_num(&s[..colon]) else { return 1; };
                        let Ok(l) = parse_pages_num(&s[colon + 1..]) else { return 1; };
                        if f == 0 || l < f {
                            let mut msg = Vec::from(&b"invalid page range "[..]);
                            msg.extend_from_slice(&quote_locale(s, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                        first_page = f;
                        last_page = l;
                    } else {
                        let Ok(f) = parse_pages_num(s) else { return 1; };
                        if f == 0 {
                            let mut msg = Vec::from(&b"invalid page range "[..]);
                            msg.extend_from_slice(&quote_locale(s, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                        first_page = f;
                    }
                }
                COLUMNS_VAL => {
                    let s = arg.unwrap_or_default();
                    let Some(c) = parse_pos_usize(s) else {
                        let mut msg = Vec::from(&b"invalid --columns argument "[..]);
                        msg.extend_from_slice(&quote_locale(s, locale));
                        let mut err = format_error(program_name, None, &msg);
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    };
                    columns_opt = Some(c);
                }
                x if x == b'a' as i32 => across = true,
                x if x == b'd' as i32 => double_space = true,
                x if x == b'f' as i32 => form_feed = true,
                x if x == b'h' as i32 => header_override = arg,
                x if x == b'i' as i32 => {
                    if let Some(s) = arg {
                        if let Some(&first) = s.first() {
                            if !first.is_ascii_digit() {
                                out_tab_char = first;
                                out_tab_width = parse_pos_usize(&s[1..]).unwrap_or(8);
                            } else {
                                out_tab_width = parse_pos_usize(s).unwrap_or(8);
                            }
                        }
                    }
                }
                x if x == b'J' as i32 => join_lines = true,
                x if x == b'l' as i32 => {
                    if let Some(s) = arg.and_then(parse_pos_usize) {
                        page_length = s;
                    }
                }
                x if x == b'm' as i32 => merge = true,
                x if x == b'n' as i32 => {
                    number_lines = true;
                    if let Some(s) = arg {
                        if let Some(&first) = s.first() {
                            if !first.is_ascii_digit() {
                                num_sep = first;
                                if s.len() > 1 {
                                    num_digits = parse_pos_usize(&s[1..]).unwrap_or(5);
                                }
                            } else {
                                num_digits = parse_pos_usize(s).unwrap_or(5);
                            }
                        }
                    }
                }
                x if x == b'N' as i32 => {
                    start_line_num = arg.and_then(parse_pos_usize).unwrap_or(1);
                }
                x if x == b'o' as i32 => {
                    indent = arg.and_then(parse_pos_usize).unwrap_or(0);
                }
                x if x == b'p' as i32 => pause = true,
                x if x == b'r' as i32 => no_file_warn = true,
                x if x == b's' as i32 => {
                    col_sep = Some(match arg {
                        Some(s) if !s.is_empty() => alloc::vec![s[0]],
                        _ => alloc::vec![b'\t'],
                    });
                }
                x if x == b'S' as i32 => {
                    col_sep = Some(arg.unwrap_or(b" ").to_vec());
                }
                x if x == b't' as i32 || x == b'T' as i32 => omit_header = true,
                x if x == b'w' as i32 => {
                    if let Some(w) = arg.and_then(parse_pos_usize) {
                        page_width = w;
                        width_explicit = true;
                    }
                }
                x if x == b'W' as i32 => {
                    if let Some(w) = arg.and_then(parse_pos_usize) {
                        page_width = w;
                    }
                }
                _ => {}
            },
        }
    }

    let columns = columns_opt.unwrap_or(1).max(1);
    let extremities = !omit_header && page_length > 10;
    let lines_per_header = if form_feed { 3 } else { 5 };
    let lines_per_footer = if form_feed { 0 } else { 5 };
    let mut lines_per_body = if extremities {
        page_length.saturating_sub(lines_per_header + lines_per_footer)
    } else {
        page_length
    };
    if double_space {
        lines_per_body = (lines_per_body / 2).max(1);
    }

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let tabify_output = columns > 1 && col_sep.is_none();
    let use_sep = col_sep.as_deref();
    let sep_len = use_sep.map_or(if columns > 1 { 1 } else { 0 }, |s| s.len());
    let useful = page_width.saturating_sub(columns.saturating_sub(1) * sep_len);
    let col_width = if columns > 1 { (useful / columns).max(1) } else { page_width };
    let _ = (merge, join_lines, width_explicit);

    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
    let mut out = Vec::new();
    let mut ok = true;

    for &f in &files {
        let data = match read_input_or_stdin(f, sys) {
            Ok(d) => d,
            Err(errno) => {
                if !no_file_warn {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape_colon(f, locale)),
                    );
                }
                ok = false;
                continue;
            }
        };
        if data.is_empty() {
            continue;
        }
        let mut lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
        if data.ends_with(b"\n") {
            lines.pop();
        }
        let title = header_override.unwrap_or(if f == b"-" { b"" } else { f });

        let total_per_page = lines_per_body * columns;
        let mut page_idx = 0usize;
        let mut offset = 0usize;
        while offset < lines.len() {
            page_idx += 1;
            if page_idx > last_page {
                break;
            }
            let chunk_end = (offset + total_per_page).min(lines.len());
            let page_lines = &lines[offset..chunk_end];
            offset = chunk_end;

            if page_idx < first_page {
                continue;
            }
            if pause && sys.is_tty(1) {
                emit_stderr(sys, b"\x07");
            }

            if extremities {
                let mtime_sec = if f == b"-" {
                    now_sec
                } else {
                    sys.stat(f, true).map_or(now_sec, |s| s.mtime_sec)
                };
                out.extend_from_slice(&format_pr_header(mtime_sec, title, page_idx, page_width, form_feed));
            }

            let rows = if columns == 1 {
                page_lines.len()
            } else if across {
                (page_lines.len() + columns - 1) / columns
            } else {
                // Balance down-columns on each page matching pr.c.
                ((page_lines.len() + columns - 1) / columns).min(lines_per_body)
            };

            let mut printed_body_rows = 0usize;
            for r in 0..rows {
                if indent > 0 {
                    out.resize(out.len() + indent, b' ');
                }
                let mut cur_col = 0usize;
                let mut active_cols_in_row = Vec::new();
                for c in 0..columns {
                    let item_idx = if columns == 1 {
                        r
                    } else if across {
                        r * columns + c
                    } else {
                        c * rows + r
                    };
                    if let Some(&l) = page_lines.get(item_idx) {
                        active_cols_in_row.push((c, item_idx, l));
                    }
                }
                for (pos, &(c, item_idx, l)) in active_cols_in_row.iter().enumerate() {
                    let target_col = c * (col_width + sep_len);
                    if let Some(sep) = use_sep {
                        if pos > 0 {
                            out.extend_from_slice(sep);
                        }
                    } else if target_col > cur_col {
                        pad_spaces_tabified(&mut out, cur_col, target_col, tabify_output, out_tab_char, out_tab_width);
                        cur_col = target_col;
                    }
                    let mut entry = Vec::new();
                    if number_lines {
                        let line_no = start_line_num + item_idx;
                        let ns = format!("{line_no:>width$}", width = num_digits);
                        entry.extend_from_slice(ns.as_bytes());
                        entry.push(num_sep);
                    }
                    entry.extend_from_slice(l);
                    out.extend_from_slice(&entry);
                    cur_col += entry.len();
                    let _ = pos;
                }
                out.push(b'\n');
                printed_body_rows += 1;
                if double_space {
                    out.push(b'\n');
                    printed_body_rows += 1;
                }
            }

            if extremities {
                let target_body_lines = if double_space { lines_per_body * 2 } else { lines_per_body };
                let pad_down = target_body_lines.saturating_sub(printed_body_rows) + lines_per_footer;
                if form_feed {
                    out.push(b'\x0c');
                } else {
                    out.resize(out.len() + pad_down, b'\n');
                }
            }
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
