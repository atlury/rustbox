// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "before", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "regex", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "separator", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Write each FILE to standard output, last line first.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --before             attach the separator before instead of after\n",
            "  -r, --regex              interpret the separator as a regular expression\n",
            "  -s, --separator=STRING   use STRING as the separator instead of newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nNon-seekable input is buffered to $TMPDIR, defaulting to /tmp.\n");
    append_ancillary_info(&mut out, "tac");
    out
}

fn find_literal_backward(hay: &[u8], limit: usize, sep: &[u8]) -> Option<(usize, usize)> {
    let slen = sep.len();
    if limit < slen || slen == 0 {
        return None;
    }
    let mut pos = limit - slen;
    loop {
        if &hay[pos..pos + slen] == sep {
            return Some((pos, pos + slen));
        }
        if pos == 0 {
            return None;
        }
        pos -= 1;
    }
}

fn reverse_records(
    data: &[u8],
    sep: &[u8],
    regex: Option<&CompiledRegex>,
    separator_ends_record: bool,
    out: &mut Vec<u8>,
) {
    let mut past_end = data.len();
    let mut i = data.len();
    let mut first_time = true;

    loop {
        let matched = if let Some(re) = regex {
            re.search_backward(data, i)
        } else {
            find_literal_backward(data, i, sep)
        };

        let Some((match_start, match_end)) = matched else {
            out.extend_from_slice(&data[..past_end]);
            break;
        };

        if separator_ends_record {
            if !first_time || match_end != past_end {
                out.extend_from_slice(&data[match_end..past_end]);
            }
            past_end = match_end;
            first_time = false;
            i = match_start;
        } else {
            out.extend_from_slice(&data[match_start..past_end]);
            past_end = match_start;
            i = match_start;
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

    let mut separator_ends_record = true;
    let mut use_regex = false;
    let mut separator: &[u8] = b"\n";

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
                let text = format_version("tac", &["Jay Lepreau", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'b' => separator_ends_record = false,
                b'r' => use_regex = true,
                b's' => separator = arg.unwrap_or(b""),
                _ => {}
            },
        }
    }

    let compiled_re = if use_regex {
        if separator.is_empty() {
            emit_stderr(
                sys,
                &format_error(program_name, None, b"separator cannot be empty"),
            );
            return 1;
        }
        match compile_regex(separator, RegexSyntax::GnuDefault) {
            Ok(re) => Some(re),
            Err(errmsg) => {
                emit_stderr(sys, &format_error(program_name, None, errmsg));
                return 1;
            }
        }
    } else {
        None
    };

    let lit_sep: &[u8] = if separator.is_empty() { b"\0" } else { separator };
    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut ok = true;
    let mut out = Vec::new();
    for &file in &files {
        match read_input_or_stdin(file, sys) {
            Ok(data) => {
                out.clear();
                reverse_records(
                    &data,
                    lit_sep,
                    compiled_re.as_ref(),
                    separator_ends_record,
                    &mut out,
                );
                if !out.is_empty() {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        return code;
                    }
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"failed to open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(file, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
    }

    if ok { 0 } else { 1 }
}
