// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{
    append_line, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const TTY_STDIN_NOTTY: i32 = 1;
const TTY_USAGE: i32 = 2;
const TTY_WRITE_ERROR: i32 = 3;
const TTY_TTYNAME_FAILURE: i32 = 4;

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec {
        long: "silent",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "quiet",
        short: None,
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION]...\n",
        "Print the file name of the terminal connected to standard input.\n\n",
        "  -s, --silent, --quiet\n",
        "         print nothing, only return an exit status\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "tty");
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
            return TTY_USAGE;
        }
    };

    let mut silent = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, TTY_WRITE_ERROR) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("tty", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, TTY_WRITE_ERROR) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if *val == b's' as i32 => {
                silent = true;
            }
            _ => {}
        }
    }

    if let Some(&first) = parsed.operands.first() {
        emit_stderr(sys, &format_extra_operand(program_name, first, locale));
        return TTY_USAGE;
    }

    if silent {
        return if sys.is_tty(0) { 0 } else { TTY_STDIN_NOTTY };
    }

    match sys.tty_name(0) {
        Ok(name) => {
            let mut out = Vec::with_capacity(name.len() + 1);
            append_line(&mut out, &name);
            match write_stdout_checked(sys, program_name, &out, TTY_WRITE_ERROR) {
                Ok(()) => 0,
                Err(code) => code,
            }
        }
        Err(errno) => {
            if sys.is_tty(0) {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"ttyname error"));
                return TTY_TTYNAME_FAILURE;
            }
            match write_stdout_checked(sys, program_name, b"not a tty\n", TTY_WRITE_ERROR) {
                Ok(()) => TTY_STDIN_NOTTY,
                Err(code) => code,
            }
        }
    }
}
