// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const IS_ALLOWED: i32 = 0;
const IS_NOT_ALLOWED: i32 = 1;
const MESG_EXIT_FAILURE: i32 = 2;
const S_IFMT: u32 = 0o170000;
const S_IFCHR: u32 = 0o020000;
const S_IWGRP: u32 = 0o020;
const S_IWOTH: u32 = 0o002;

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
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
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [y | n]\n\nControl write access of other users to your terminal.\n\nOptions:\n -v, --verbose  explain what is being done\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see mesg(1).\n",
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

    let mut verbose = false;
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
            OptEvent::Option { val, .. } if val == b'v' as i32 => verbose = true,
            OptEvent::Option { .. } => {}
        }
    }

    let mut term_fd = None;
    for fd in [0i32, 1, 2] {
        if sys.is_tty(fd) {
            term_fd = Some(fd);
            break;
        }
    }
    let Some(tfd) = term_fd else {
        if verbose {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no tty"));
        }
        return MESG_EXIT_FAILURE;
    };

    let tty = match sys.tty_name(tfd) {
        Ok(p) => p,
        Err(_) => {
            let p = format!("/proc/self/fd/{tfd}").into_bytes();
            if verbose {
                let mut msg = Vec::from(&b"ttyname() failed, attempting to go around using: "[..]);
                msg.extend_from_slice(&p);
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            }
            p
        }
    };

    if parsed.operands.is_empty() {
        let st = match sys.stat(&tty, true) {
            Ok(s) => s,
            Err(errno) => {
                let mut msg = Vec::from(&b"stat of "[..]);
                msg.extend_from_slice(&tty);
                msg.extend_from_slice(b" failed");
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return MESG_EXIT_FAILURE;
            }
        };
        if (st.mode & S_IFMT) != S_IFCHR {
            let mut msg = tty.clone();
            msg.extend_from_slice(b": not a character device");
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return MESG_EXIT_FAILURE;
        }
        if (st.mode & (S_IWGRP | S_IWOTH)) != 0 {
            let _ = write_stdout_checked(sys, program_name, b"is y\n", 1);
            return IS_ALLOWED;
        }
        let _ = write_stdout_checked(sys, program_name, b"is n\n", 1);
        return IS_NOT_ALLOWED;
    }

    let fd = match sys.open_file_read(&tty) {
        Ok(f) => f,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open "[..]);
            msg.extend_from_slice(&tty);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return MESG_EXIT_FAILURE;
        }
    };
    let st = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(errno) => {
            let _ = sys.close_fd(fd);
            let mut msg = Vec::from(&b"stat of "[..]);
            msg.extend_from_slice(&tty);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return MESG_EXIT_FAILURE;
        }
    };
    if (st.mode & S_IFMT) != S_IFCHR {
        let _ = sys.close_fd(fd);
        let mut msg = tty.clone();
        msg.extend_from_slice(b": not a character device");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return MESG_EXIT_FAILURE;
    }

    let arg = parsed.operands[0];
    let ret = match arg.first().copied() {
        Some(b'y' | b'Y') => {
            if let Err(errno) = sys.fchmod_fd(fd, (st.mode | S_IWGRP) & 0o7777) {
                let _ = sys.close_fd(fd);
                let mut msg = Vec::from(&b"change "[..]);
                msg.extend_from_slice(&tty);
                msg.extend_from_slice(b" mode failed");
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return MESG_EXIT_FAILURE;
            }
            if verbose {
                let _ = write_stdout_checked(
                    sys,
                    program_name,
                    b"write access to your terminal is allowed\n",
                    1,
                );
            }
            IS_ALLOWED
        }
        Some(b'n' | b'N') => {
            if let Err(errno) = sys.fchmod_fd(fd, (st.mode & !(S_IWGRP | S_IWOTH)) & 0o7777) {
                let _ = sys.close_fd(fd);
                let mut msg = Vec::from(&b"change "[..]);
                msg.extend_from_slice(&tty);
                msg.extend_from_slice(b" mode failed");
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return MESG_EXIT_FAILURE;
            }
            if verbose {
                let _ = write_stdout_checked(
                    sys,
                    program_name,
                    b"write access to your terminal is denied\n",
                    1,
                );
            }
            IS_NOT_ALLOWED
        }
        _ => {
            let _ = sys.close_fd(fd);
            let mut msg = Vec::from(&b"invalid argument: "[..]);
            msg.extend_from_slice(arg);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
    };
    let _ = sys.close_fd(fd);
    ret
}
