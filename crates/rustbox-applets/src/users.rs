// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_core::quote::quote_with_style;
use rustbox_core::utmp::{UTMP_USER_PROCESS, parse_utmp_records};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION]... [FILE]\n",
        "Output who is currently logged in according to FILE.\n",
        "If FILE is not specified, use /var/run/utmp.  /var/log/wtmp as FILE is common.\n\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "users");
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
                let text = format_version("users", &["Joseph Arceneaux", "David MacKenzie"]);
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

    let default_utmp = parsed.operands.is_empty();
    let filename = parsed.operands.first().copied().unwrap_or(b"/var/run/utmp");

    let mut names: Vec<Vec<u8>> = Vec::new();
    match sys.read_file(filename) {
        Ok(bytes) => {
            for e in parse_utmp_records(&bytes) {
                if e.ut_type == UTMP_USER_PROCESS
                    && !e.user.is_empty()
                    && (!default_utmp || sys.process_exists(e.pid))
                {
                    names.push(e.user);
                }
            }
        }
        Err(errno) => {
            if errno != 2 {
                let q = quote_with_style(
                    filename,
                    rustbox_core::quote::QuotingStyle::ShellEscape,
                    locale,
                );
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        }
    }

    if names.is_empty() {
        return 0;
    }
    names.sort();
    let mut out = Vec::new();
    for (idx, name) in names.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(name);
    }
    out.push(b'\n');
    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
