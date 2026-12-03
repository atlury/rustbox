// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_core::hostid::{format_hostid, hostid_from_file, hostid_from_hosts};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        b" [OPTION]\n\
Print the numeric identifier (in hexadecimal) for the current host.\n\n",
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "hostid");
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
                let text = format_version("hostid", &["Jim Meyering"]);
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

    let id = if let Ok(bytes) = sys.read_file(b"/etc/hostid") {
        hostid_from_file(&bytes).unwrap_or(0)
    } else if let (Ok(hostname), Ok(hosts)) = (
        sys.read_file(b"/proc/sys/kernel/hostname"),
        sys.read_file(b"/etc/hosts"),
    ) {
        hostid_from_hosts(&hosts, &hostname).unwrap_or(0)
    } else {
        0
    };

    let formatted = format_hostid(id);
    match write_stdout_checked(sys, program_name, &formatted, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
