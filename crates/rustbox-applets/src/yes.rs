// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_core::yes::build_yes_buffer;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name, b" [STRING]...\n  or:  ", program_name);
    out.extend_from_slice(
        b" OPTION\n\
Repeatedly output a line with all specified STRING(s), or 'y'.\n\n",
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "yes");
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
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("yes", &["David MacKenzie"]), 1);
            }
            _ => {}
        }
    }

    let buf = build_yes_buffer(&parsed.operands);
    loop {
        if let Err(errno) = sys.write_stdout(&buf) {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"standard output"),
            );
            return 1;
        }
    }
}
