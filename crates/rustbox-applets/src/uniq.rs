// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::quote_shell_escape;
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const GROUP_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 21] = [
    OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: b'2' as i32 },
    OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::None, val: b'4' as i32 },
    OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::None, val: b'5' as i32 },
    OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::None, val: b'6' as i32 },
    OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::None, val: b'7' as i32 },
    OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::None, val: b'8' as i32 },
    OptSpec { long: "", short: Some(b'9'), arg_kind: OptArgKind::None, val: b'9' as i32 },
    OptSpec { long: "count", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "repeated", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "all-repeated", short: None, arg_kind: OptArgKind::Optional, val: b'D' as i32 },
    OptSpec { long: "", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "group", short: None, arg_kind: OptArgKind::Optional, val: GROUP_VAL },
    OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "unique", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "skip-fields", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "skip-chars", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "check-chars", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum DelimitMethod {
    None,
    Prepend,
    Separate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupingMethod {
    None,
    Prepend,
    Append,
    Separate,
    Both,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SkipFieldType {
    None,
    Obsolete,
    New,
}

const DELIMIT_CANDS: &[(&[u8], DelimitMethod)] = &[
    (b"none", DelimitMethod::None),
    (b"prepend", DelimitMethod::Prepend),
    (b"separate", DelimitMethod::Separate),
];
const GROUP_CANDS: &[(&[u8], GroupingMethod)] = &[
    (b"prepend", GroupingMethod::Prepend),
    (b"append", GroupingMethod::Append),
    (b"separate", GroupingMethod::Separate),
    (b"both", GroupingMethod::Both),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [INPUT [OUTPUT]]\n",
            "Filter adjacent matching lines from INPUT (or standard input),\n",
            "writing to OUTPUT (or standard output).\n\n",
            "With no options, matching lines are merged to the first occurrence.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -c, --count\n",
            "         prefix lines by the number of occurrences\n",
            "  -d, --repeated\n",
            "         only print duplicate lines, one for each group\n",
            "  -D\n",
            "         print all duplicate lines\n",
            "      --all-repeated[=METHOD]\n",
            "         like -D, but allow separating groups with an empty line;\n",
            "         METHOD={none(default),prepend,separate}\n",
            "  -f, --skip-fields=N\n",
            "         avoid comparing the first N fields\n",
            "      --group[=METHOD]\n",
            "         show all items, separating groups with an empty line;\n",
            "         METHOD={separate(default),prepend,append,both}\n",
            "  -i, --ignore-case\n",
            "         ignore differences in case when comparing\n",
            "  -s, --skip-chars=N\n",
            "         avoid comparing the first N characters\n",
            "  -u, --unique\n",
            "         only print unique lines\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
            "  -w, --check-chars=N\n",
            "         compare no more than N characters in lines\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nA field is a run of blanks (usually spaces and/or TABs), then non-blank\n",
            "characters.  Fields are skipped before chars.\n\n",
            "'uniq' does not detect repeated lines unless they are adjacent.\n",
            "You may want to sort the input first, or use 'sort -u' without 'uniq'.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "uniq");
    out
}

fn parse_size_opt(
    program_name: &[u8],
    raw: &[u8],
    err_msg: &[u8],
    sys: &mut dyn Sys,
) -> Option<usize> {
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    let slice = &raw[i..];
    if slice.is_empty() || !slice.iter().all(|b| b.is_ascii_digit()) {
        let mut msg = Vec::from(raw);
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(err_msg);
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return None;
    }
    let mut val = 0usize;
    for &b in slice {
        val = val
            .saturating_mul(10)
            .saturating_add(usize::from(b - b'0'));
    }
    Some(val)
}

fn is_blank_or_nl(bytes: &[u8], pos: usize, locale: LocaleKind) -> (bool, usize) {
    if bytes[pos] == b'\n' {
        return (true, 1);
    }
    let m = scan_mcel(&bytes[pos..], locale);
    (m.is_sep, m.len)
}

fn find_field<'a>(
    line: &'a [u8],
    skip_fields: usize,
    skip_chars: usize,
    check_chars: usize,
    locale: LocaleKind,
) -> &'a [u8] {
    let body = if line.is_empty() {
        line
    } else {
        &line[..line.len() - 1]
    };
    let mut idx = 0usize;
    for _ in 0..skip_fields {
        if idx >= body.len() {
            break;
        }
        while idx < body.len() {
            let (is_b, len) = is_blank_or_nl(body, idx, locale);
            if !is_b {
                break;
            }
            idx += len;
        }
        while idx < body.len() {
            let (is_b, len) = is_blank_or_nl(body, idx, locale);
            if is_b {
                break;
            }
            idx += len;
        }
    }

    for _ in 0..skip_chars {
        if idx >= body.len() {
            break;
        }
        let m = scan_mcel(&body[idx..], locale);
        idx += m.len;
    }

    let rem = &body[idx..];
    if rem.len() <= check_chars {
        return rem;
    }
    if matches!(locale, LocaleKind::Posix | LocaleKind::Iso88591) {
        return &rem[..check_chars];
    }
    let mut end = 0usize;
    for _ in 0..check_chars {
        if end >= rem.len() {
            break;
        }
        end += scan_mcel(&rem[end..], locale).len;
    }
    &rem[..end]
}

fn fields_differ(a: &[u8], b: &[u8], ignore_case: bool) -> bool {
    if ignore_case {
        !a.eq_ignore_ascii_case(b)
    } else {
        a != b
    }
}

fn push_line_with_count(
    out: &mut Vec<u8>,
    line: &[u8],
    match_flag: bool,
    linecount: u64,
    output_unique: bool,
    output_first_repeated: bool,
    output_later_repeated: bool,
    count_occurrences: bool,
) {
    let should = if linecount == 0 {
        output_unique
    } else if !match_flag {
        output_first_repeated
    } else {
        output_later_repeated
    };
    if !should {
        return;
    }
    if count_occurrences {
        out.extend_from_slice(format!("{:>7} ", linecount + 1).as_bytes());
    }
    out.extend_from_slice(line);
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix = is_posixly_correct(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::ReturnInOrder,
        posix,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut skip_fields: usize = 0;
    let mut skip_chars: usize = 0;
    let mut check_chars: usize = usize::MAX;
    let mut count_occurrences = false;
    let mut output_unique = true;
    let mut output_first_repeated = true;
    let mut output_later_repeated = false;
    let mut ignore_case = false;
    let mut delimit_groups = DelimitMethod::None;
    let mut grouping = GroupingMethod::None;
    let mut delimiter: u8 = b'\n';
    let mut output_option_used = false;
    let mut skip_field_type = SkipFieldType::None;
    let mut files: Vec<&[u8]> = Vec::new();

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
                let text = format_version("uniq", &["Richard M. Stallman", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val {
                1 => {
                    let op = arg.unwrap_or(b"");
                    if op.starts_with(b"+") && files.is_empty() {
                        if op[1..].iter().all(|b| b.is_ascii_digit()) && op.len() > 1 {
                            let mut v = 0usize;
                            for &b in &op[1..] {
                                v = v.saturating_mul(10).saturating_add(usize::from(b - b'0'));
                            }
                            skip_chars = v;
                            continue;
                        }
                    }
                    if files.len() == 2 {
                        emit_stderr(sys, &format_extra_operand(program_name, op, locale));
                        return 1;
                    }
                    files.push(op);
                }
                x if (b'0' as i32..=b'9' as i32).contains(&x) => {
                    if skip_field_type == SkipFieldType::New {
                        skip_fields = 0;
                    }
                    skip_fields = skip_fields
                        .saturating_mul(10)
                        .saturating_add((x - b'0' as i32) as usize);
                    skip_field_type = SkipFieldType::Obsolete;
                }
                x if x == b'c' as i32 => {
                    count_occurrences = true;
                    output_option_used = true;
                }
                x if x == b'd' as i32 => {
                    output_unique = false;
                    output_option_used = true;
                }
                x if x == b'D' as i32 => {
                    output_unique = false;
                    output_later_repeated = true;
                    delimit_groups = match *arg {
                        None => DelimitMethod::None,
                        Some(a) => match argmatch(a, DELIMIT_CANDS) {
                            Ok(val) => val,
                            Err(err) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(
                                        program_name,
                                        b"--all-repeated",
                                        a,
                                        DELIMIT_CANDS,
                                        err,
                                        locale,
                                    ),
                                );
                                return 1;
                            }
                        },
                    };
                    output_option_used = true;
                }
                GROUP_VAL => {
                    grouping = match *arg {
                        None => GroupingMethod::Separate,
                        Some(a) => match argmatch(a, GROUP_CANDS) {
                            Ok(val) => val,
                            Err(err) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(
                                        program_name,
                                        b"--group",
                                        a,
                                        GROUP_CANDS,
                                        err,
                                        locale,
                                    ),
                                );
                                return 1;
                            }
                        },
                    };
                }
                x if x == b'f' as i32 => {
                    skip_field_type = SkipFieldType::New;
                    let Some(n) = parse_size_opt(
                        program_name,
                        arg.unwrap_or(b""),
                        b"invalid number of fields to skip",
                        sys,
                    ) else {
                        return 1;
                    };
                    skip_fields = n;
                }
                x if x == b'i' as i32 => ignore_case = true,
                x if x == b's' as i32 => {
                    let Some(n) = parse_size_opt(
                        program_name,
                        arg.unwrap_or(b""),
                        b"invalid number of bytes to skip",
                        sys,
                    ) else {
                        return 1;
                    };
                    skip_chars = n;
                }
                x if x == b'u' as i32 => {
                    output_first_repeated = false;
                    output_option_used = true;
                }
                x if x == b'w' as i32 => {
                    let Some(n) = parse_size_opt(
                        program_name,
                        arg.unwrap_or(b""),
                        b"invalid number of bytes to compare",
                        sys,
                    ) else {
                        return 1;
                    };
                    check_chars = n;
                }
                x if x == b'z' as i32 => delimiter = 0,
                _ => {}
            },
        }
    }

    for &op in &parsed.operands {
        if files.len() == 2 {
            emit_stderr(sys, &format_extra_operand(program_name, op, locale));
            return 1;
        }
        files.push(op);
    }

    if grouping != GroupingMethod::None && output_option_used {
        let mut msg = format_error(
            program_name,
            None,
            b"--group is mutually exclusive with -c/-d/-D/-u",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if grouping != GroupingMethod::None && count_occurrences {
        let mut msg = format_error(
            program_name,
            None,
            b"grouping and printing repeat counts is meaningless",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if count_occurrences && output_later_repeated {
        let mut msg = format_error(
            program_name,
            None,
            b"printing all duplicated lines and repeat counts is meaningless",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let infile = files.first().copied().unwrap_or(b"-");
    let outfile = files.get(1).copied().unwrap_or(b"-");

    let mut reader = match InputReader::open(infile, sys) {
        Ok(r) => r,
        Err(errno) => {
            let q = quote_shell_escape(infile, locale);
            emit_stderr(sys, &format_error(program_name, Some(errno), &q));
            return 1;
        }
    };
    let out_fd = if outfile == b"-" {
        None
    } else {
        match sys.open_write_target(outfile, false) {
            Ok(fd) => Some(fd),
            Err(errno) => {
                reader.close(sys);
                let q = quote_shell_escape(outfile, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        }
    };

    let flush_immediately = matches!(
        sys.env_var(b"_STDBUF_O").as_deref(),
        Some(b"L") | Some(b"0")
    ) || outfile == b"-";

    let emit_chunk = |out: &mut Vec<u8>, sys: &mut dyn Sys| -> Result<(), i32> {
        if out.is_empty() {
            return Ok(());
        }
        if let Some(fd) = out_fd {
            if let Err(errno) = sys.write_fd(fd, out) {
                let q = quote_shell_escape(outfile, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return Err(1);
            }
        } else {
            write_stdout_checked(sys, program_name, out, 1)?;
        }
        out.clear();
        Ok(())
    };

    let simple_mode = output_unique && output_first_repeated && !count_occurrences;
    let mut prev_line: Option<Vec<u8>> = None;
    let mut prev_field: Option<Vec<u8>> = None;
    let mut first_group_printed = false;
    let mut match_count: u64 = 0;
    let mut first_delimiter = true;

    let mut out = Vec::new();
    let mut carry = Vec::new();
    let mut chunk_buf = [0u8; 8192];
    let mut eof = false;

    loop {
        if !eof {
            match reader.read_chunk(&mut chunk_buf, sys) {
                Ok(0) => {
                    eof = true;
                    if !carry.is_empty() && carry[carry.len() - 1] != delimiter {
                        carry.push(delimiter);
                    }
                }
                Ok(n) => {
                    carry.extend_from_slice(&chunk_buf[..n]);
                }
                Err(errno) => {
                    if let Some(fd) = out_fd {
                        let _ = sys.close_fd(fd);
                    }
                    reader.close(sys);
                    let q = quote_shell_escape(infile, locale);
                    emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                    return 1;
                }
            }
        }

        let mut start = 0usize;
        while let Some(rel) = carry[start..].iter().position(|&b| b == delimiter) {
            let line = &carry[start..=start + rel];
            start += rel + 1;
            let this_field = find_field(line, skip_fields, skip_chars, check_chars, locale);

            if simple_mode {
                let new_group = match prev_field.as_deref() {
                    None => true,
                    Some(pf) => fields_differ(this_field, pf, ignore_case),
                };
                if new_group
                    && grouping != GroupingMethod::None
                    && (grouping == GroupingMethod::Prepend
                        || grouping == GroupingMethod::Both
                        || (first_group_printed
                            && (grouping == GroupingMethod::Append
                                || grouping == GroupingMethod::Separate)))
                {
                    out.push(delimiter);
                }
                if new_group || grouping != GroupingMethod::None {
                    out.extend_from_slice(line);
                    prev_field = Some(this_field.to_vec());
                    first_group_printed = true;
                }
            } else {
                match (&mut prev_line, &mut prev_field) {
                    (None, _) => {
                        prev_line = Some(line.to_vec());
                        prev_field = Some(this_field.to_vec());
                    }
                    (Some(pl), Some(pf)) => {
                        let is_match = !fields_differ(this_field, pf, ignore_case);
                        if is_match {
                            match_count += 1;
                        }
                        if delimit_groups != DelimitMethod::None {
                            if !is_match {
                                if match_count > 0 {
                                    first_delimiter = false;
                                }
                            } else if match_count == 1
                                && (delimit_groups == DelimitMethod::Prepend
                                    || (delimit_groups == DelimitMethod::Separate
                                        && !first_delimiter))
                            {
                                out.push(delimiter);
                            }
                        }
                        if !is_match || output_later_repeated {
                            push_line_with_count(
                                &mut out,
                                pl,
                                is_match,
                                match_count,
                                output_unique,
                                output_first_repeated,
                                output_later_repeated,
                                count_occurrences,
                            );
                            *pl = line.to_vec();
                            *pf = this_field.to_vec();
                            if !is_match {
                                match_count = 0;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if start > 0 {
            carry.drain(..start);
        }

        if flush_immediately || out.len() >= 65536 {
            if let Err(code) = emit_chunk(&mut out, sys) {
                if let Some(fd) = out_fd {
                    let _ = sys.close_fd(fd);
                }
                reader.close(sys);
                return code;
            }
        }

        if eof && carry.is_empty() {
            break;
        }
    }

    reader.close(sys);

    if simple_mode {
        if (grouping == GroupingMethod::Both || grouping == GroupingMethod::Append)
            && first_group_printed
        {
            out.push(delimiter);
        }
    } else if let Some(pl) = &prev_line {
        push_line_with_count(
            &mut out,
            pl,
            false,
            match_count,
            output_unique,
            output_first_repeated,
            output_later_repeated,
            count_occurrences,
        );
    }

    if let Err(code) = emit_chunk(&mut out, sys) {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        return code;
    }
    if let Some(fd) = out_fd {
        let _ = sys.close_fd(fd);
    }
    0
}
