// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::Sys;

use crate::common::{
    LineStream, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec { long: "header-numbering", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "body-numbering", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "footer-numbering", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "starting-line-number", short: Some(b'v'), arg_kind: OptArgKind::Required, val: b'v' as i32 },
    OptSpec { long: "line-increment", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
    OptSpec { long: "no-renumber", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "join-blank-lines", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "number-separator", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "number-width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "number-format", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "section-delimiter", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
];

#[derive(Clone)]
enum NumberStyle {
    All,
    NonEmpty,
    None,
    Regex(CompiledRegex),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NumberFormat {
    LeftNoLz,
    RightNoLz,
    RightLz,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Header,
    Body,
    Footer,
    Text,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Write each FILE to standard output, with line numbers added.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --body-numbering=STYLE      use STYLE for numbering body lines\n",
            "  -d, --section-delimiter=CC      use CC for logical page delimiters\n",
            "  -f, --footer-numbering=STYLE    use STYLE for numbering footer lines\n",
            "  -h, --header-numbering=STYLE    use STYLE for numbering header lines\n",
            "  -i, --line-increment=NUMBER     line number increment at each line\n",
            "  -l, --join-blank-lines=NUMBER   group of NUMBER empty lines counted as one\n",
            "  -n, --number-format=FORMAT      insert line numbers according to FORMAT\n",
            "  -p, --no-renumber               do not reset line numbers for each section\n",
            "  -s, --number-separator=STRING   add STRING after (possible) line number\n",
            "  -v, --starting-line-number=NUMBER  first line number for each section\n",
            "  -w, --number-width=NUMBER       use NUMBER columns for line numbers\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nDefault options are: -bt -d'\\:' -fn -hn -i1 -l1 -n'rn' -s<TAB> -v1 -w6\n\n",
            "CC are two delimiter characters used to construct logical page delimiters;\n",
            "a missing second character implies ':'.  As a GNU extension one can specify\n",
            "more than two characters, and also specifying the empty string (-d '')\n",
            "disables section matching.\n\n",
            "STYLE is one of:\n\n",
            "  a      number all lines\n",
            "  t      number only nonempty lines\n",
            "  n      number no lines\n",
            "  pBRE   number only lines that contain a match for the basic regular\n",
            "         expression, BRE\n\n",
            "FORMAT is one of:\n\n",
            "  ln     left justified, no leading zeros\n",
            "  rn     right justified, no leading zeros\n",
            "  rz     right justified, leading zeros\n\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "nl");
    out
}

fn parse_style(
    program_name: &[u8],
    raw: &[u8],
    label: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Option<NumberStyle> {
    match raw.first().copied() {
        Some(b'a') => Some(NumberStyle::All),
        Some(b't') => Some(NumberStyle::NonEmpty),
        Some(b'n') => Some(NumberStyle::None),
        Some(b'p') => match compile_regex(&raw[1..], RegexSyntax::PosixBasic) {
            Ok(re) => Some(NumberStyle::Regex(re)),
            Err(errmsg) => {
                emit_stderr(sys, &format_error(program_name, None, errmsg));
                None
            }
        },
        _ => {
            let mut msg = Vec::from(label);
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(&quote_locale(raw, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            None
        }
    }
}

fn parse_i64_range(
    program_name: &[u8],
    raw: &[u8],
    min: i64,
    max: i64,
    label: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Option<i64> {
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    let s = core::str::from_utf8(&raw[i..]).ok()?;
    let val = s.parse::<i64>().ok();
    match val {
        Some(v) if (min..=max).contains(&v) => Some(v),
        _ => {
            let mut msg = Vec::from(label);
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(&quote_locale(raw, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            None
        }
    }
}

fn format_line_number(
    out: &mut Vec<u8>,
    n: i64,
    width: usize,
    fmt: NumberFormat,
    sep: &[u8],
) {
    match fmt {
        NumberFormat::LeftNoLz => {
            let s = format!("{n}");
            out.extend_from_slice(s.as_bytes());
            for _ in s.len()..width {
                out.push(b' ');
            }
        }
        NumberFormat::RightNoLz => {
            let s = format!("{n}");
            for _ in s.len()..width {
                out.push(b' ');
            }
            out.extend_from_slice(s.as_bytes());
        }
        NumberFormat::RightLz => {
            if n < 0 {
                out.push(b'-');
                let mag = format!("{}", n.unsigned_abs());
                for _ in (mag.len() + 1)..width {
                    out.push(b'0');
                }
                out.extend_from_slice(mag.as_bytes());
            } else {
                let s = format!("{n}");
                for _ in s.len()..width {
                    out.push(b'0');
                }
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
    out.extend_from_slice(sep);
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

    let mut body_style = NumberStyle::NonEmpty;
    let mut header_style = NumberStyle::None;
    let mut footer_style = NumberStyle::None;
    let mut section_del: Vec<u8> = b"\\:".to_vec();
    let mut starting_line_number: i64 = 1;
    let mut page_incr: i64 = 1;
    let mut reset_numbers = true;
    let mut blank_join: i64 = 1;
    let mut separator_str: &[u8] = b"\t";
    let mut lineno_width: usize = 6;
    let mut lineno_format = NumberFormat::RightNoLz;
    let mut opt_ok = true;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("nl", &["Scott Bartram", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => {
                let a = arg.unwrap_or(b"");
                match *val as u8 {
                    b'h' => match parse_style(
                        program_name,
                        a,
                        b"invalid header numbering style",
                        locale,
                        sys,
                    ) {
                        Some(st) => header_style = st,
                        None => return 1,
                    },
                    b'b' => match parse_style(
                        program_name,
                        a,
                        b"invalid body numbering style",
                        locale,
                        sys,
                    ) {
                        Some(st) => body_style = st,
                        None => return 1,
                    },
                    b'f' => match parse_style(
                        program_name,
                        a,
                        b"invalid footer numbering style",
                        locale,
                        sys,
                    ) {
                        Some(st) => footer_style = st,
                        None => return 1,
                    },
                    b'v' => {
                        let Some(v) = parse_i64_range(
                            program_name,
                            a,
                            i64::MIN,
                            i64::MAX,
                            b"invalid starting line number",
                            locale,
                            sys,
                        ) else {
                            return 1;
                        };
                        starting_line_number = v;
                    }
                    b'i' => {
                        let Some(v) = parse_i64_range(
                            program_name,
                            a,
                            i64::MIN,
                            i64::MAX,
                            b"invalid line number increment",
                            locale,
                            sys,
                        ) else {
                            return 1;
                        };
                        page_incr = v;
                    }
                    b'p' => reset_numbers = false,
                    b'l' => {
                        let Some(v) = parse_i64_range(
                            program_name,
                            a,
                            1,
                            i64::MAX,
                            b"invalid line number of blank lines",
                            locale,
                            sys,
                        ) else {
                            return 1;
                        };
                        blank_join = v;
                    }
                    b's' => separator_str = a,
                    b'w' => {
                        let Some(v) = parse_i64_range(
                            program_name,
                            a,
                            1,
                            i32::MAX as i64,
                            b"invalid line number field width",
                            locale,
                            sys,
                        ) else {
                            return 1;
                        };
                        lineno_width = v as usize;
                    }
                    b'n' => {
                        if a == b"ln" {
                            lineno_format = NumberFormat::LeftNoLz;
                        } else if a == b"rn" {
                            lineno_format = NumberFormat::RightNoLz;
                        } else if a == b"rz" {
                            lineno_format = NumberFormat::RightLz;
                        } else {
                            let mut msg = Vec::from(&b"invalid line numbering format: "[..]);
                            msg.extend_from_slice(&quote_locale(a, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            opt_ok = false;
                        }
                    }
                    b'd' => {
                        let is_mb = matches!(locale, LocaleKind::Utf8 | LocaleKind::EucJp);
                        if is_mb {
                            let mut p = 0usize;
                            let mut n_chars = 0usize;
                            while p < a.len() && n_chars < 2 {
                                let m = scan_mcel(&a[p..], locale);
                                p += m.len;
                                n_chars += 1;
                            }
                            section_del.clear();
                            section_del.extend_from_slice(a);
                            if n_chars == 1 {
                                section_del.push(b':');
                            }
                        } else if a.len() == 1 {
                            section_del.clear();
                            section_del.push(a[0]);
                            section_del.push(b':');
                        } else {
                            section_del = a.to_vec();
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if !opt_ok {
        let mut msg = Vec::new();
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let sdel_len = section_del.len();
    let mut header_del = Vec::with_capacity(sdel_len * 3);
    header_del.extend_from_slice(&section_del);
    header_del.extend_from_slice(&section_del);
    header_del.extend_from_slice(&section_del);
    let body_del = &header_del[sdel_len..];
    let footer_del = &header_del[sdel_len * 2..];

    let no_line_prefix = vec![b' '; lineno_width + separator_str.len()];

    let mut line_no = starting_line_number;
    let mut line_no_overflow = false;
    let mut blank_lines: i64 = 0;
    let mut current_sec = Section::Body;

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut ok = true;
    let mut out = Vec::new();

    for &file in &files {
        let mut stream = match LineStream::open(file, sys) {
            Ok(s) => s,
            Err(errno) => {
                let q = quote_shell_escape(file, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                ok = false;
                continue;
            }
        };

        out.clear();
        let mut line_body = Vec::new();
        loop {
            let has_nl = match stream.next_record(b'\n', &mut line_body, sys) {
                Ok(Some(nl)) => nl,
                Ok(None) => break,
                Err(errno) => {
                    let q = quote_shell_escape(file, locale);
                    emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                    ok = false;
                    break;
                }
            };
            let sec = if line_body.len() >= sdel_len
                && line_body.starts_with(&section_del)
            {
                if line_body == header_del.as_slice() {
                    Section::Header
                } else if line_body == body_del {
                    Section::Body
                } else if line_body == footer_del {
                    Section::Footer
                } else {
                    Section::Text
                }
            } else {
                Section::Text
            };

            match sec {
                Section::Header | Section::Body | Section::Footer => {
                    current_sec = sec;
                    if reset_numbers {
                        line_no = starting_line_number;
                        line_no_overflow = false;
                    }
                    out.push(b'\n');
                }
                Section::Text => {
                    let style = match current_sec {
                        Section::Header => &header_style,
                        Section::Body | Section::Text => &body_style,
                        Section::Footer => &footer_style,
                    };
                    let non_empty = !line_body.is_empty();
                    let mut should_number = false;
                    match style {
                        NumberStyle::All => {
                            if blank_join > 1 {
                                if non_empty || {
                                    blank_lines += 1;
                                    blank_lines == blank_join
                                } {
                                    should_number = true;
                                    blank_lines = 0;
                                }
                            } else {
                                should_number = true;
                            }
                        }
                        NumberStyle::NonEmpty => {
                            should_number = non_empty;
                        }
                        NumberStyle::None => {}
                        NumberStyle::Regex(re) => {
                            should_number = re.has_match(&line_body);
                        }
                    }

                    if should_number {
                        if line_no_overflow {
                            stream.close(sys);
                            emit_stderr(
                                sys,
                                &format_error(program_name, None, b"line number overflow"),
                            );
                            return 1;
                        }
                        format_line_number(
                            &mut out,
                            line_no,
                            lineno_width,
                            lineno_format,
                            separator_str,
                        );
                        match line_no.checked_add(page_incr) {
                            Some(next) => line_no = next,
                            None => line_no_overflow = true,
                        }
                    } else {
                        out.extend_from_slice(&no_line_prefix);
                    }
                    out.extend_from_slice(&line_body);
                    if has_nl {
                        out.push(b'\n');
                    }
                }
            }

            if !out.is_empty() && (out.len() >= 4096 || !stream.has_buffered_record(b'\n')) {
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    stream.close(sys);
                    return code;
                }
                out.clear();
            }
        }
        stream.close(sys);

        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
            out.clear();
        }
    }

    if ok { 0 } else { 1 }
}
