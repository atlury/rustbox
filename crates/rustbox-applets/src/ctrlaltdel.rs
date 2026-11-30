// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, format_ul_warn, format_ul_warnx};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PROC_CTRL_ALT_DEL: &[u8] = b"/proc/sys/kernel/ctrl-alt-del";

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec {
        long: "",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" hard|soft\n\nSet the function of the Ctrl-Alt-Del combination.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see ctrlaltdel(8).\n",
    );
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { .. } => {}
        }
    }

    if parsed.operands.is_empty() {
        let data = match sys.read_file(PROC_CTRL_ALT_DEL) {
            Ok(d) => d,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot read "[..]);
                msg.extend_from_slice(PROC_CTRL_ALT_DEL);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        };
        let trimmed = core::str::from_utf8(&data).ok().map(str::trim);
        match trimmed.and_then(|s| s.parse::<u64>().ok()) {
            Some(0) => match write_stdout_checked(sys, program_name, b"soft\n", 1) {
                Ok(()) => 0,
                Err(code) => code,
            },
            Some(1) => match write_stdout_checked(sys, program_name, b"hard\n", 1) {
                Ok(()) => 0,
                Err(code) => code,
            },
            Some(v) => {
                let _ = write_stdout_checked(sys, program_name, b"implicit hard\n", 1);
                let msg = format!(
                    "unexpected value in {}: {}",
                    core::str::from_utf8(PROC_CTRL_ALT_DEL).unwrap_or(""),
                    v
                );
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                1
            }
            None => {
                emit_stderr(sys, &format_ul_warn(program_name, b"cannot read /proc/sys/kernel/ctrl-alt-del", 22));
                1
            }
        }
    } else {
        let arg = parsed.operands[0];
        let hard = if arg == b"hard" {
            true
        } else if arg == b"soft" {
            false
        } else {
            let mut msg = Vec::from(&b"unknown argument: "[..]);
            msg.extend_from_slice(arg);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return 1;
        };
        if let Err(errno) = sys.reboot_cad(hard) {
            emit_stderr(sys, &format_ul_warn(program_name, b"reboot", errno));
            return 1;
        }
        0
    }
}
