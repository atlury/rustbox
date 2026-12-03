// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::path::dirname_bytes;
use rustbox_core::quote::quote_with_style;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, resolve_quoting_style, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 1] = [OptSpec {
    long: "zero",
    short: Some(b'z'),
    arg_kind: OptArgKind::None,
    val: b'z' as i32,
}];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION] NAME...\n",
        "Output each NAME with its last non-slash component and trailing slashes\n",
        "removed; if NAME contains no /'s, output '.' (meaning the current directory).\n\n",
        "  -z, --zero\n",
        "         end each output line with NUL, not newline\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nExamples:\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" /usr/bin/          -> \"/usr\"\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" dir1/str dir2/str  -> \"dir1\" followed by \"dir2\"\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" stdio.h            -> \".\"\n");
    append_ancillary_info(&mut out, "dirname");
    out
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

    let mut use_nuls = false;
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
                let text = format_version("dirname", &["David MacKenzie", "Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if *val == b'z' as i32 => {
                use_nuls = true;
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, false);
    let term = if use_nuls { b'\0' } else { b'\n' };

    let mut out = Vec::new();
    for &operand in &parsed.operands {
        let dir = dirname_bytes(operand);
        if let Some(qs) = qstyle {
            out.extend_from_slice(&quote_with_style(dir, qs, locale));
        } else {
            out.extend_from_slice(dir);
        }
        out.push(term);
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
