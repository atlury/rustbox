// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_pid_or_err, parse_ul_s32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "adjust",
        short: Some(b'n'),
        arg_kind: OptArgKind::Required,
        val: b'n' as i32,
    },
    OptSpec {
        long: "pid",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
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
    out.extend_from_slice(b" [options] -p pid\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [options] -n number -p pid\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] -n number [--] command [args...]]\n\nDisplay and adjust OOM-killer score.\n\nOptions:\n -n, --adjust <num>     specify the adjust score value\n -p, --pid <num>        process ID\n\n -h, --help             display this help\n -V, --version          display version\n\nFor more details see choom(1).\n",
    );
    out
}

fn proc_file_path(pid: i32, leaf: &str) -> Vec<u8> {
    if pid != 0 {
        format!("/proc/{pid}/{leaf}").into_bytes()
    } else {
        format!("/proc/self/{leaf}").into_bytes()
    }
}

fn read_proc_i32(sys: &dyn Sys, path: &[u8]) -> Result<i32, i32> {
    let data = sys.read_file(path)?;
    let s = core::str::from_utf8(&data).map_err(|_| 22)?;
    s.trim().parse::<i32>().map_err(|_| 22)
}

fn write_proc_i32(sys: &mut dyn Sys, path: &[u8], val: i32) -> Result<(), i32> {
    let fd = sys.open_truncate_target(path, true)?;
    let payload = format!("{val}\n");
    let res = sys.write_fd(fd, payload.as_bytes());
    let _ = sys.close_fd(fd);
    res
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

    let mut pid = 0i32;
    let mut adj = 0i32;
    let mut has_adj = false;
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
                x if x == b'p' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_pid_or_err(program_name, s, b"invalid PID argument") {
                        Ok(v) => pid = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'n' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_s32_or_err(program_name, s, b"invalid adjust argument") {
                        Ok(v) => {
                            adj = v;
                            has_adj = true;
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                _ => {}
            },
        }
    }

    if !parsed.operands.is_empty() && pid != 0 {
        let mut msg = Vec::from(&b"invalid argument: "[..]);
        msg.extend_from_slice(parsed.operands[0]);
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    if pid == 0 && parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no PID or COMMAND specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    if !parsed.operands.is_empty() && !has_adj {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"no OOM score adjust value specified"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let score_path = proc_file_path(pid, "oom_score");
    let adj_path = proc_file_path(pid, "oom_score_adj");

    if !has_adj {
        let score = match read_proc_i32(sys, &score_path) {
            Ok(v) => v,
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"failed to read OOM score value", errno));
                return 1;
            }
        };
        let cur_adj = match read_proc_i32(sys, &adj_path) {
            Ok(v) => v,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"failed to read OOM score adjust value", errno),
                );
                return 1;
            }
        };
        let out = format!(
            "pid {pid}'s current OOM score: {score}\npid {pid}'s current OOM score adjust value: {cur_adj}\n"
        );
        return match write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    if pid != 0 {
        let old = match read_proc_i32(sys, &adj_path) {
            Ok(v) => v,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"failed to read OOM score adjust value", errno),
                );
                return 1;
            }
        };
        if let Err(errno) = write_proc_i32(sys, &adj_path, adj) {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"failed to set score adjust value", errno),
            );
            return 1;
        }
        let out = format!("pid {pid}'s OOM score adjust value changed from {old} to {adj}\n");
        return match write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    if let Err(errno) = write_proc_i32(sys, &adj_path, adj) {
        emit_stderr(
            sys,
            &format_ul_warn(program_name, b"failed to set score adjust value", errno),
        );
        return 1;
    }

    let errno = sys.execvp_with_env(parsed.operands[0], &parsed.operands, &[]);
    let (status, err) = format_ul_errexec(program_name, parsed.operands[0], errno);
    emit_stderr(sys, &err);
    status
}
