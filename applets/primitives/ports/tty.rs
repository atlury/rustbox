// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_extra_operand, format_version};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_sys::primitives::Sys;

use crate::common::{append_line, current_locale, emit_stderr, write_stdout_checked};

const TTY_STDIN_NOTTY: i32 = 1;
const TTY_USAGE: i32 = 2;
const TTY_WRITE_ERROR: i32 = 3;
const TTY_TTYNAME_FAILURE: i32 = 4;

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec::flag("silent", b's'),
    OptSpec::long_flag("quiet", b's' as i32),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPTION]...\n",
            "Print the file name of the terminal connected to standard input.\n\n",
            "  -s, --silent, --quiet\n",
            "         print nothing, only return an exit status\n",
        )
        .as_bytes(),
        b"",
        "tty",
    )
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        locale,
        TTY_USAGE,
        sys
    );

    let mut silent = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    TTY_WRITE_ERROR,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("tty", &["David MacKenzie"]),
                    TTY_WRITE_ERROR,
                );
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

    if let Some(errno) = sys.stdin_probe_error() {
        if !silent {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"standard input"),
            );
        }
        return TTY_TTYNAME_FAILURE;
    }

    if silent {
        return if sys.is_tty(0) { 0 } else { TTY_STDIN_NOTTY };
    }

    match sys.stdin_tty_name() {
        Ok(name) => {
            let mut out = Vec::with_capacity(name.len() + 1);
            append_line(&mut out, &name);
            crate::common::emit_stdout_exit(sys, program_name, &out, TTY_WRITE_ERROR)
        }
        Err(errno) => {
            if sys.is_tty(0) {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), b"ttyname error"),
                );
                return TTY_TTYNAME_FAILURE;
            }
            match write_stdout_checked(sys, program_name, b"not a tty\n", TTY_WRITE_ERROR) {
                Ok(()) => TTY_STDIN_NOTTY,
                Err(code) => code,
            }
        }
    }
}
