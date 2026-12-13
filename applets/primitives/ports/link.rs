// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_missing_operand, format_missing_operand_after, format_quoteaf,
    format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_sys::primitives::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" FILE1 FILE2\n  or:  ",
        program_name
    );
    out.extend_from_slice(
        b" OPTION\n\
Call the link function to create a link named FILE2 to an existing FILE1.\n\n",
    );
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "link");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("link", &["Michael Stone"]),
                    1,
                );
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }
    if parsed.operands.len() == 1 {
        emit_stderr(
            sys,
            &format_missing_operand_after(program_name, parsed.operands[0], locale),
        );
        return 1;
    }
    if parsed.operands.len() > 2 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[2], locale),
        );
        return 1;
    }

    let file1 = parsed.operands[0];
    let file2 = parsed.operands[1];
    let mut files =
        match rustbox_sys::primitives::Files::new(sys, rustbox_sys::primitives::Job::Link) {
            Ok(files) => files,
            Err(error) => {
                emit_stderr(sys, error.as_bytes());
                return 1;
            }
        };
    if let Err(error) = files.prepare(&[file1], &[file2.to_vec()], &[], false, None) {
        emit_stderr(&mut files, error.as_bytes());
        return 1;
    }
    if let Err(errno) = files.linkat_follow(file1, file2, false) {
        let mut msg = Vec::from(&b"cannot create link "[..]);
        push_bytes!(
            msg,
            &format_quoteaf(file2, locale),
            b" to ",
            &format_quoteaf(file1, locale)
        );
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return 1;
    }
    0
}
