// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_missing_operand, format_quoteaf, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{
    MODE_AND_CONTEXT_HELP, MODE_AND_CONTEXT_SPECS, current_locale, emit_stderr,
    is_posixly_correct, resolve_creation_mode, warn_ignoring_context, write_stdout_checked,
};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION]... NAME...\n",
        "Create named pipes (FIFOs) with the given NAMEs.\n\n",
    ).as_bytes());
    out.extend_from_slice(MODE_AND_CONTEXT_HELP);
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "mkfifo");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &MODE_AND_CONTEXT_SPECS,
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

    let mut specified_mode: Option<&[u8]> = None;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, arg } if val == b'm' as i32 => {
                specified_mode = arg;
            }
            OptEvent::Option { val, arg } if val == b'Z' as i32 => {
                warn_ignoring_context(program_name, arg, sys);
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("mkfifo", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let newmode = match resolve_creation_mode(program_name, specified_mode, sys) {
        Ok(m) => m,
        Err(code) => return code,
    };

    let mut exit_status = 0;
    for &name in &parsed.operands {
        if let Err(errno) = sys.mkfifo(name, newmode) {
            let mut msg = Vec::from(&b"cannot create fifo "[..]);
            msg.extend_from_slice(&format_quoteaf(name, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            exit_status = 1;
        } else if specified_mode.is_some() {
            if let Err(errno) = sys.lchmod(name, newmode) {
                let mut msg = Vec::from(&b"cannot set permissions of "[..]);
                msg.extend_from_slice(&format_quoteaf(name, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                exit_status = 1;
            }
        }
    }

    exit_status
}
