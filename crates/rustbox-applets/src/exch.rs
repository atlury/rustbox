// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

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
        b" [options] oldpath newpath\n\nAtomically exchanges paths between two files.\n\nOptions:\n -h, --help                   display this help\n -V, --version                display version\n\nFor more details see exch(1).\n",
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

    if parsed.operands.len() < 2 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"too few arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    if parsed.operands.len() > 2 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"too many arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let oldpath = parsed.operands[0];
    let newpath = parsed.operands[1];
    if let Err(errno) = sys.rename_exchange(oldpath, newpath) {
        let mut msg = Vec::from(&b"failed to exchange \""[..]);
        msg.extend_from_slice(oldpath);
        msg.extend_from_slice(b"\" and \"");
        msg.extend_from_slice(newpath);
        msg.push(b'"');
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 1;
    }

    0
}
