// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_missing_operand, format_quoteaf, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" FILE\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        b" OPTION\n\
Call the unlink function to remove the specified FILE.\n\n",
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "unlink");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_standard_options_scan_all(
        program_name,
        args,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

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
                let text = format_version("unlink", &["Michael Stone"]);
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
    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
        return 1;
    }

    let file = parsed.operands[0];
    if let Err(errno) = sys.unlink(file) {
        let mut msg = Vec::from(&b"cannot unlink "[..]);
        msg.extend_from_slice(&format_quoteaf(file, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return 1;
    }
    0
}
