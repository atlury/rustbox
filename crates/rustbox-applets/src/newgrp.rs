// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::{lookup_group_record_by_name, lookup_passwd_by_uid};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "command",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "login",
        short: Some(b'l'),
        arg_kind: OptArgKind::None,
        val: b'l' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" <group> [[-c] <command>]\n\nLog in to a new group; optionally executing a shell command.\n\nOptions:\n -c, --command <command>  pass a command to the user's shell with -c\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see newgrp(1).\n",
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

    let mut command: Option<&[u8]> = None;
    let mut login_env = false;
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
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'c' as i32 => command = arg,
                x if x == b'l' as i32 => login_env = true,
                _ => {}
            },
        }
    }

    let uid = sys.getuid();
    let passwd_bytes = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let Some(pw) = lookup_passwd_by_uid(&passwd_bytes, uid) else {
        emit_stderr(sys, &format_ul_warnx(program_name, b"who are you?"));
        return 1;
    };

    let mut op_idx = 0usize;
    if parsed.operands.get(op_idx).copied() == Some(b"-") {
        login_env = true;
        op_idx += 1;
    }
    if op_idx >= parsed.operands.len() {
        if let Err(errno) = sys.setgid(pw.gid) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgid() failed", errno));
            return 1;
        }
    } else {
        let group_name = parsed.operands[op_idx];
        op_idx += 1;
        let group_bytes = sys.read_file(b"/etc/group").unwrap_or_default();
        let Some(gr) = lookup_group_record_by_name(&group_bytes, group_name) else {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no such group"));
            return 1;
        };
        let allowed = uid == 0 || gr.gid == pw.gid || gr.members.contains(&pw.name);
        if !allowed {
            emit_stderr(sys, &format_ul_warnx(program_name, b"permission denied"));
            return 1;
        }
        if let Err(errno) = sys.setgid(gr.gid) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgid() failed", errno));
            return 1;
        }
    }

    if let Err(errno) = sys.setuid(uid) {
        emit_stderr(sys, &format_ul_warn(program_name, b"setuid() failed", errno));
        return 1;
    }

    let shell = if !pw.shell.is_empty() {
        pw.shell
    } else {
        b"/bin/sh"
    };
    let cmd = command.or_else(|| parsed.operands.get(op_idx).copied());
    let errno = if let Some(c) = cmd {
        sys.execv_direct(shell, &[shell, b"-c", c])
    } else if login_env {
        sys.execv_direct(shell, &[shell, b"-l"])
    } else {
        sys.execv_direct(shell, &[shell])
    };
    let (_status, err) = format_ul_errexec(program_name, shell, errno);
    emit_stderr(sys, &err);
    127
}
