// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_only};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{append_line, current_locale, emit_stderr, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [NAME]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION\n",
            "Print or set the hostname of the current system.\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "hostname");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_standard_options_only(program_name, args, locale) {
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
                let text = format_version("hostname", &["Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
        return 1;
    }

    if let Some(&name) = parsed.operands.first() {
        if let Err(errno) = sys.sethostname(name) {
            let mut msg = Vec::from(&b"cannot set name to "[..]);
            msg.extend_from_slice(&quote_locale(name, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return 1;
        }
        return 0;
    }

    match sys.uname() {
        Ok(u) => {
            let mut out = Vec::with_capacity(u.nodename.len() + 1);
            append_line(&mut out, &u.nodename);
            match write_stdout_checked(sys, program_name, &out, 1) {
                Ok(()) => 0,
                Err(code) => code,
            }
        }
        Err(errno) => {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"cannot determine hostname"),
            );
            1
        }
    }
}
