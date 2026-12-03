// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_extra_operand, format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::path::basename_with_suffix;
use rustbox_core::quote::quote_with_style;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, resolve_quoting_style, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec {
        long: "multiple",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "suffix",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "zero",
        short: Some(b'z'),
        arg_kind: OptArgKind::None,
        val: b'z' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" NAME [SUFFIX]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " OPTION... NAME...\n",
        "Print NAME with any leading directory components removed.\n",
        "If specified, also remove a trailing SUFFIX.\n\n",
        "Mandatory arguments to long options are mandatory for short options too.\n",
        "  -a, --multiple\n",
        "         support multiple arguments and treat each as a NAME\n",
        "  -s, --suffix=SUFFIX\n",
        "         remove a trailing SUFFIX; implies -a\n",
        "  -z, --zero\n",
        "         end each output line with NUL, not newline\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nExamples:\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" /usr/bin/sort          -> \"sort\"\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" include/stdio.h .h     -> \"stdio\"\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -s .h include/stdio.h  -> \"stdio\"\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -a any/str1 any/str2   -> \"str1\" followed by \"str2\"\n");
    append_ancillary_info(&mut out, "basename");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut multiple = false;
    let mut use_nuls = false;
    let mut suffix: Option<&[u8]> = None;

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
                let text = format_version("basename", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'a' => multiple = true,
                b's' => {
                    suffix = *arg;
                    multiple = true;
                }
                b'z' => use_nuls = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    if !multiple {
        if parsed.operands.len() == 2 {
            suffix = Some(parsed.operands[1]);
        } else if parsed.operands.len() > 2 {
            emit_stderr(
                sys,
                &format_extra_operand(program_name, parsed.operands[2], locale),
            );
            return 1;
        }
    }

    let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, false);
    let count = if multiple { parsed.operands.len() } else { 1 };
    let term = if use_nuls { b'\0' } else { b'\n' };

    let mut out = Vec::new();
    let mut i = 0;
    while i < count {
        let base = basename_with_suffix(parsed.operands[i], suffix);
        if let Some(qs) = qstyle {
            out.extend_from_slice(&quote_with_style(base, qs, locale));
        } else {
            out.extend_from_slice(base);
        }
        out.push(term);
        i += 1;
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
