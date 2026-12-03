// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_core::passwd::{lookup_uid_in_passwd, parse_loginuid};
use rustbox_sys::Sys;

use crate::common::{append_line, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        b" [OPTION]\n\
Print the user's login name.\n\n",
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "logname");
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
                let text = format_version("logname", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if let Some(&first) = parsed.operands.first() {
        emit_stderr(sys, &format_extra_operand(program_name, first, locale));
        return 1;
    }

    let uid_opt = sys
        .read_file(b"/proc/self/loginuid")
        .ok()
        .and_then(|bytes| parse_loginuid(&bytes));
    if let Some(uid) = uid_opt {
        if let Ok(passwd) = sys.read_file(b"/etc/passwd") {
            if let Some(name) = lookup_uid_in_passwd(&passwd, uid) {
                let mut out = Vec::with_capacity(name.len() + 1);
                append_line(&mut out, name);
                return match write_stdout_checked(sys, program_name, &out, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
        }
    }

    emit_stderr(sys, &format_error(program_name, None, b"no login name"));
    1
}
