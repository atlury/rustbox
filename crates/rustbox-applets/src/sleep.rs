// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_missing_operand, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_core::quote::quote_locale;
use rustbox_core::sleep::{add_sleep_durations, parse_sleep_duration_locale};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, locale_decimal_point, write_stdout_checked,
};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" NUMBER[SUFFIX]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " OPTION\n",
        "Pause for NUMBER seconds, where NUMBER is an integer or floating-point.\n",
        "SUFFIX may be 's','m','h', or 'd', for seconds, minutes, hours, days.\n",
        "With multiple arguments, pause for the sum of their values.\n\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "sleep");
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
                let text = format_version("sleep", &["Jim Meyering", "Paul Eggert"]);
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

    let dec_pt = locale_decimal_point(sys);
    let mut total = (0u64, 0u32);
    let mut ok = true;
    for &op in &parsed.operands {
        if let Some(d) = parse_sleep_duration_locale(op, dec_pt) {
            total = add_sleep_durations(total, d);
        } else {
            let mut msg = Vec::from(&b"invalid time interval "[..]);
            msg.extend_from_slice(&quote_locale(op, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            ok = false;
        }
    }

    if !ok {
        let mut try_msg = Vec::new();
        append_try_help(&mut try_msg, program_name);
        emit_stderr(sys, &try_msg);
        return 1;
    }

    if (total.0 > 0 || total.1 > 0) && let Err(errno) = sys.nanosleep(total.0, total.1) {
        emit_stderr(
            sys,
            &format_error(program_name, Some(errno), b"cannot read realtime clock"),
        );
        return 1;
    }
    0
}
