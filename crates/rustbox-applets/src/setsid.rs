// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr};

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec::flag("ctty", b'c'),
    OptSpec::flag("fork", b'f'),
    OptSpec::flag("wait", b'w'),
    OptSpec::short_flag(b'V'),
    OptSpec::short_flag(b'h'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <program> [<argument>...]\n\nRun a program in a new session.\n\nOptions:\n -c, --ctty     set the controlling terminal to the current one\n -f, --fork     always fork\n -w, --wait     wait program to exit, and use the same return\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see setsid(1).\n",
    );
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::StopAtFirstNonOpt, locale, 1, sys
    );

    let mut ctty = false;
    let mut force_fork = false;
    let mut wait_child = false;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_ul_version(program_name), 1);
            }
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_ul_version(program_name), 1);
            }
            OptEvent::Option { val, .. } if val == b'c' as i32 => ctty = true,
            OptEvent::Option { val, .. } if val == b'f' as i32 => force_fork = true,
            OptEvent::Option { val, .. } if val == b'w' as i32 => wait_child = true,
            OptEvent::Option { .. } => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no command specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    match sys.setsid_exec(force_fork, wait_child, ctty, parsed.operands[0], &parsed.operands) {
        Ok(code) => code,
        Err((b"exec", errno)) => {
            let (status, err) = format_ul_errexec(program_name, parsed.operands[0], errno);
            emit_stderr(sys, &err);
            status
        }
        Err((msg, errno)) => {
            emit_stderr(sys, &format_ul_warn(program_name, msg, errno));
            1
        }
    }
}
