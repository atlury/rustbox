// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
    ioprio_class, ioprio_data, ioprio_value, parse_ul_s32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const IOPRIO_CLASS_NONE: i32 = 0;
const IOPRIO_CLASS_RT: i32 = 1;
const IOPRIO_CLASS_BE: i32 = 2;
const IOPRIO_CLASS_IDLE: i32 = 3;
const IOPRIO_WHO_PROCESS: i32 = 1;
const IOPRIO_WHO_PGRP: i32 = 2;
const IOPRIO_WHO_USER: i32 = 3;

const TO_PRIO: [&str; 4] = ["none", "realtime", "best-effort", "idle"];

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec {
        long: "classdata",
        short: Some(b'n'),
        arg_kind: OptArgKind::Required,
        val: b'n' as i32,
    },
    OptSpec {
        long: "class",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "ignore",
        short: Some(b't'),
        arg_kind: OptArgKind::None,
        val: b't' as i32,
    },
    OptSpec {
        long: "pid",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
    OptSpec {
        long: "pgid",
        short: Some(b'P'),
        arg_kind: OptArgKind::Required,
        val: b'P' as i32,
    },
    OptSpec {
        long: "uid",
        short: Some(b'u'),
        arg_kind: OptArgKind::Required,
        val: b'u' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [options] -p <pid>...\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [options] -P <pgid>...\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [options] -u <uid>...\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <command>\n\nShow or change the I/O-scheduling class and priority of a process.\n\nOptions:\n -c, --class <class>    name or number of scheduling class,\n                          0: none, 1: realtime, 2: best-effort, 3: idle\n -n, --classdata <num>  priority (0..7) in the specified scheduling class,\n                          only for the realtime and best-effort classes\n -p, --pid <pid>...     act on these already running processes\n -P, --pgid <pgrp>...   act on already running processes in these groups\n -t, --ignore           ignore failures\n -u, --uid <uid>...     act on already running processes owned by these users\n\n -h, --help             display this help\n -V, --version          display version\n\nFor more details see ionice(1).\n",
    );
    out
}

fn parse_ioclass(s: &[u8]) -> Option<i32> {
    for (idx, name) in TO_PRIO.iter().enumerate() {
        if s.eq_ignore_ascii_case(name.as_bytes()) {
            return Some(idx as i32);
        }
    }
    None
}

fn ioprio_print(program_name: &[u8], pid: i32, who: i32, sys: &mut dyn Sys) -> Result<(), i32> {
    let ioprio = match sys.ioprio_get(who, pid) {
        Ok(v) => v,
        Err(errno) => {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"ioprio_get failed", errno),
            );
            return Err(1);
        }
    };
    let cls = ioprio_class(ioprio as u32) as usize;
    let name = TO_PRIO.get(cls).copied().unwrap_or("unknown");
    let line = if cls as i32 != IOPRIO_CLASS_IDLE {
        format!("{name}: prio {}\n", ioprio_data(ioprio as u32))
    } else {
        format!("{name}\n")
    };
    write_stdout_checked(sys, program_name, line.as_bytes(), 1)
}

fn ioprio_setid(
    program_name: &[u8],
    which: i32,
    ioclass: i32,
    data: i32,
    who: i32,
    tolerant: bool,
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    let val = ioprio_value(ioclass as u32, data as u32) as i32;
    if let Err(errno) = sys.ioprio_set(who, which, val) {
        if !tolerant {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"ioprio_set failed", errno),
            );
            return Err(());
        }
    }
    Ok(())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut data = 4i32;
    let mut set_flags = 0u8;
    let mut ioclass = IOPRIO_CLASS_BE;
    let mut which = 0i32;
    let mut who = 0i32;
    let mut tolerant = false;
    let mut invalid_msg: &[u8] = b"invalid argument";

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
                x if x == b'n' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_s32_or_err(program_name, s, b"invalid class data argument") {
                        Ok(v) => data = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                    set_flags |= 1;
                }
                x if x == b'c' as i32 => {
                    let s = arg.unwrap_or_default();
                    if s.first().is_some_and(u8::is_ascii_digit) {
                        match parse_ul_s32_or_err(program_name, s, b"invalid class argument") {
                            Ok(v) => ioclass = v,
                            Err(err) => {
                                emit_stderr(sys, &err);
                                return 1;
                            }
                        }
                    } else if let Some(c) = parse_ioclass(s) {
                        ioclass = c;
                    } else {
                        let mut msg = Vec::from(&b"unknown scheduling class: '"[..]);
                        msg.extend_from_slice(s);
                        msg.push(b'\'');
                        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                        return 1;
                    }
                    set_flags |= 2;
                }
                x if x == b'p' as i32 => {
                    if who != 0 {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                b"can handle only one of pid, pgid or uid at once",
                            ),
                        );
                        return 1;
                    }
                    invalid_msg = b"invalid PID argument";
                    match parse_ul_s32_or_err(program_name, arg.unwrap_or_default(), invalid_msg) {
                        Ok(v) => which = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                    who = IOPRIO_WHO_PROCESS;
                }
                x if x == b'P' as i32 => {
                    if who != 0 {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                b"can handle only one of pid, pgid or uid at once",
                            ),
                        );
                        return 1;
                    }
                    invalid_msg = b"invalid PGID argument";
                    match parse_ul_s32_or_err(program_name, arg.unwrap_or_default(), invalid_msg) {
                        Ok(v) => which = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                    who = IOPRIO_WHO_PGRP;
                }
                x if x == b'u' as i32 => {
                    if who != 0 {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                b"can handle only one of pid, pgid or uid at once",
                            ),
                        );
                        return 1;
                    }
                    invalid_msg = b"invalid UID argument";
                    match parse_ul_s32_or_err(program_name, arg.unwrap_or_default(), invalid_msg) {
                        Ok(v) => which = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                    who = IOPRIO_WHO_USER;
                }
                x if x == b't' as i32 => tolerant = true,
                _ => {}
            },
        }
    }

    match ioclass {
        IOPRIO_CLASS_NONE => {
            if (set_flags & 1) != 0 && !tolerant {
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, b"ignoring given class data for none class"),
                );
            }
            data = 0;
        }
        IOPRIO_CLASS_RT | IOPRIO_CLASS_BE => {}
        IOPRIO_CLASS_IDLE => {
            if (set_flags & 1) != 0 && !tolerant {
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, b"ignoring given class data for idle class"),
                );
            }
            data = 7;
        }
        _ => {
            if !tolerant {
                let msg = format!("unknown prio class {ioclass}");
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            }
        }
    }

    if set_flags == 0 && which == 0 && parsed.operands.is_empty() {
        if let Err(code) = ioprio_print(program_name, 0, IOPRIO_WHO_PROCESS, sys) {
            return code;
        }
        0
    } else if set_flags == 0 && who != 0 {
        if let Err(code) = ioprio_print(program_name, which, who, sys) {
            return code;
        }
        for &op in &parsed.operands {
            let id = match parse_ul_s32_or_err(program_name, op, invalid_msg) {
                Ok(v) => v,
                Err(err) => {
                    emit_stderr(sys, &err);
                    return 1;
                }
            };
            if let Err(code) = ioprio_print(program_name, id, who, sys) {
                return code;
            }
        }
        0
    } else if set_flags != 0 && who != 0 {
        if ioprio_setid(program_name, which, ioclass, data, who, tolerant, sys).is_err() {
            return 1;
        }
        for &op in &parsed.operands {
            let id = match parse_ul_s32_or_err(program_name, op, invalid_msg) {
                Ok(v) => v,
                Err(err) => {
                    emit_stderr(sys, &err);
                    return 1;
                }
            };
            if ioprio_setid(program_name, id, ioclass, data, who, tolerant, sys).is_err() {
                return 1;
            }
        }
        0
    } else if !parsed.operands.is_empty() {
        if ioprio_setid(
            program_name,
            0,
            ioclass,
            data,
            IOPRIO_WHO_PROCESS,
            tolerant,
            sys,
        )
        .is_err()
        {
            return 1;
        }
        let errno = sys.execvp(parsed.operands[0], &parsed.operands);
        let (status, err) = format_ul_errexec(program_name, parsed.operands[0], errno);
        emit_stderr(sys, &err);
        status
    } else {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        1
    }
}
