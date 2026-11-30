// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_pid_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PR_SCHED_CORE_GET: i32 = 0;
const PR_SCHED_CORE_CREATE: i32 = 1;
const PR_SCHED_CORE_SHARE_TO: i32 = 2;
const PR_SCHED_CORE_SHARE_FROM: i32 = 3;

const SCOPE_THREAD: i32 = 0;
const SCOPE_TGID: i32 = 1;
const SCOPE_PGID: i32 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cmd {
    Get,
    New,
    Copy,
}

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "source",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "dest",
        short: Some(b'd'),
        arg_kind: OptArgKind::Required,
        val: b'd' as i32,
    },
    OptSpec {
        long: "dest-type",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
    },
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
    out.extend_from_slice(b"\nUsage:\n");
    for suffix in [
        b" [get] [--source <PID>]\n".as_slice(),
        b" new [-t <TYPE>] --dest <PID>\n",
        b" new [-t <TYPE>] -- PROGRAM [ARGS...]\n",
        b" copy [--source <PID>] [-t <TYPE>] --dest <PID>\n",
        b" copy [--source <PID>] [-t <TYPE>] -- PROGRAM [ARGS...]\n\n",
    ] {
        out.extend_from_slice(b" ");
        out.extend_from_slice(short);
        out.extend_from_slice(suffix);
    }
    out.extend_from_slice(b"Manage core-scheduling cookies for tasks.\n\nFunctions:\n");
    out.extend_from_slice(b" get      retrieve the core-scheduling cookie of a PID\n");
    out.extend_from_slice(
        b" new      assign a new cookie to an existing PID,\n            or execute a program with a new cookie\n",
    );
    out.extend_from_slice(
        b" copy     copy the cookie from an existing PID to another PID,\n            or execute a program with that copied cookie\n\n",
    );
    out.extend_from_slice(b"Options:\n");
    out.extend_from_slice(
        b" -s, --source <PID>       which PID to get the cookie from; if this option\n                            is omitted, the PID of ",
    );
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" itself is used\n -d, --dest <PID>         which PID to modify the cookie of\n -t, --dest-type <TYPE>   type of the new or destination PID; can be one\n                            of: pid, tgid, pgid; default: tgid\n\n -v, --verbose      verbose\n -h, --help         display this help\n -V, --version      display version\n\nFor more details see coresched(1).\n",
    );
    out
}

fn bad_usage(program_name: &[u8], msg: &[u8], sys: &mut dyn Sys) -> i32 {
    emit_stderr(sys, &format_ul_warnx(program_name, msg));
    emit_stderr(sys, &format_ul_try_help(program_name));
    1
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

    let mut src: i32 = 0;
    let mut dest: i32 = 0;
    let mut scope: i32 = SCOPE_TGID;
    let mut verbose = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b's' as i32 => {
                    match parse_ul_pid_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid PID for -s/--source",
                    ) {
                        Ok(p) => src = p,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'd' as i32 => {
                    match parse_ul_pid_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid PID for -d/--dest",
                    ) {
                        Ok(p) => dest = p,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b't' as i32 => {
                    let v = arg.unwrap_or_default();
                    scope = if v == b"pid" {
                        SCOPE_THREAD
                    } else if v == b"tgid" {
                        SCOPE_TGID
                    } else if v == b"pgid" {
                        SCOPE_PGID
                    } else {
                        let mut msg = b"'".to_vec();
                        msg.extend_from_slice(v);
                        msg.extend_from_slice(
                            b"' is an invalid option. Must be one of pid/tgid/pgid",
                        );
                        return bad_usage(program_name, &msg, sys);
                    };
                }
                x if x == b'v' as i32 => verbose = true,
                _ => return 1,
            },
        }
    }

    let mut op_idx = 0usize;
    let cmd = if parsed.operands.is_empty() {
        Cmd::Get
    } else {
        let sub = parsed.operands[0];
        op_idx = 1;
        if sub == b"get" {
            Cmd::Get
        } else if sub == b"new" {
            Cmd::New
        } else if sub == b"copy" {
            Cmd::Copy
        } else {
            return bad_usage(program_name, b"Unknown function", sys);
        }
    };

    if cmd == Cmd::Get && dest != 0 {
        return bad_usage(program_name, b"get does not accept the --dest option", sys);
    }
    if cmd == Cmd::New && src != 0 {
        return bad_usage(program_name, b"new does not accept the --source option", sys);
    }
    if cmd != Cmd::New && src == 0 {
        src = sys.getpid();
    }

    let exec_args = &parsed.operands[op_idx..];
    if !exec_args.is_empty() {
        match cmd {
            Cmd::Get => return bad_usage(program_name, b"bad usage of the get function", sys),
            Cmd::New if dest != 0 => {
                return bad_usage(
                    program_name,
                    b"new requires either a -d/--dest or a command",
                    sys,
                );
            }
            Cmd::Copy if dest != 0 => {
                return bad_usage(
                    program_name,
                    b"copy requires either a -d/--dest or a command",
                    sys,
                );
            }
            _ => {}
        }
    } else {
        if cmd == Cmd::New && dest == 0 {
            return bad_usage(
                program_name,
                b"new requires either a -d/--dest or a command",
                sys,
            );
        }
        if cmd == Cmd::Copy && dest == 0 {
            return bad_usage(
                program_name,
                b"copy requires either a -d/--dest or a command",
                sys,
            );
        }
    }

    let self_pid = sys.getpid();
    if let Err(errno) = sys.prctl_sched_core(PR_SCHED_CORE_GET, self_pid, SCOPE_THREAD) {
        if errno == 22 || errno == 19 {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    b"Core scheduling is not supported on this system. Either SMT is unavailable or your kernel does not support CONFIG_SCHED_CORE.",
                ),
            );
            return 1;
        }
    }

    match cmd {
        Cmd::Get => match sys.prctl_sched_core(PR_SCHED_CORE_GET, src, SCOPE_THREAD) {
            Ok(cookie) => {
                let line = format!("cookie of PID {src} is 0x{cookie:x}\n");
                match write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                }
            }
            Err(errno) => {
                let msg = format!("Failed to get cookie from PID {src}");
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                1
            }
        },
        Cmd::New => {
            if !exec_args.is_empty() {
                let pid = sys.getpid();
                if let Err(errno) = sys.prctl_sched_core(PR_SCHED_CORE_CREATE, pid, scope) {
                    let msg = format!("Failed to create cookie for PID {pid}");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
                if verbose {
                    match sys.prctl_sched_core(PR_SCHED_CORE_GET, pid, SCOPE_THREAD) {
                        Ok(cookie) => {
                            let msg = format!("set cookie of PID {pid} to 0x{cookie:x}");
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        }
                        Err(errno) => {
                            let msg = format!("Failed to get cookie from PID {pid}");
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                            return 1;
                        }
                    }
                }
                let errno = sys.execvp(exec_args[0], exec_args);
                let (code, msg) = format_ul_errexec(program_name, exec_args[0], errno);
                emit_stderr(sys, &msg);
                code
            } else {
                if let Err(errno) = sys.prctl_sched_core(PR_SCHED_CORE_CREATE, dest, scope) {
                    let msg = format!("Failed to create cookie for PID {dest}");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
                if verbose {
                    match sys.prctl_sched_core(PR_SCHED_CORE_GET, dest, SCOPE_THREAD) {
                        Ok(cookie) => {
                            let msg = format!("set cookie of PID {dest} to 0x{cookie:x}");
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        }
                        Err(errno) => {
                            let msg = format!("Failed to get cookie from PID {dest}");
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                            return 1;
                        }
                    }
                }
                0
            }
        }
        Cmd::Copy => {
            if !exec_args.is_empty() {
                if let Err(errno) =
                    sys.prctl_sched_core(PR_SCHED_CORE_SHARE_FROM, src, SCOPE_THREAD)
                {
                    let msg = format!("Failed to pull cookie from PID {src}");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
                if verbose {
                    match sys.prctl_sched_core(PR_SCHED_CORE_GET, src, SCOPE_THREAD) {
                        Ok(cookie) => {
                            let msg = format!("set cookie of PID {src} to 0x{cookie:x}");
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        }
                        Err(errno) => {
                            let msg = format!("Failed to get cookie from PID {src}");
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                            return 1;
                        }
                    }
                }
                let errno = sys.execvp(exec_args[0], exec_args);
                let (code, msg) = format_ul_errexec(program_name, exec_args[0], errno);
                emit_stderr(sys, &msg);
                code
            } else {
                if let Err(errno) =
                    sys.prctl_sched_core(PR_SCHED_CORE_SHARE_FROM, src, SCOPE_THREAD)
                {
                    let msg = format!("Failed to pull cookie from PID {src}");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
                if let Err(errno) = sys.prctl_sched_core(PR_SCHED_CORE_SHARE_TO, dest, scope) {
                    let msg = format!("Failed to push cookie to PID {dest}");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
                if verbose {
                    match sys.prctl_sched_core(PR_SCHED_CORE_GET, src, SCOPE_THREAD) {
                        Ok(before) => {
                            let msg = format!(
                                "copied cookie 0x{before:x} from PID {src} to PID {dest}"
                            );
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        }
                        Err(errno) => {
                            let msg = format!("Failed to get cookie from PID {src}");
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                            return 1;
                        }
                    }
                }
                0
            }
        }
    }
}
