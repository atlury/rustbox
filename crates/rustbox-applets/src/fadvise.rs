// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
    parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "advice",
        short: Some(b'a'),
        arg_kind: OptArgKind::Required,
        val: b'a' as i32,
    },
    OptSpec {
        long: "fd",
        short: Some(b'd'),
        arg_kind: OptArgKind::Required,
        val: b'd' as i32,
    },
    OptSpec {
        long: "length",
        short: Some(b'l'),
        arg_kind: OptArgKind::Required,
        val: b'l' as i32,
    },
    OptSpec {
        long: "offset",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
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
    out.extend_from_slice(b" [options] file\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] --fd|-d file-descriptor\n\nOptions:\n -a, --advice <advice> applying advice to the file (default: \"dontneed\")\n -d, --fd <num>        applying advice to the file descriptor\n -l, --length <num>    length for range operations, in bytes\n -o, --offset <num>    offset for range operations, in bytes\n\n -h, --help            display this help\n -V, --version         display version\n\nAvailable values for advice:\n  normal\n  sequential\n  random\n  noreuse\n  willneeded\n  dontneed\n\nFor more details see fadvise(1).\n",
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

    let mut advice = 4i32; // POSIX_FADV_DONTNEED
    let mut fd = -1i32;
    let mut offset = 0i64;
    let mut len = 0i64;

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
                x if x == b'a' as i32 => {
                    let s = arg.unwrap_or_default();
                    advice = match s {
                        b"normal" => 0,
                        b"random" => 1,
                        b"sequential" => 2,
                        b"willneeded" => 3,
                        b"dontneed" => 4,
                        b"noreuse" => 5,
                        _ => {
                            let mut msg = Vec::from(&b"invalid advice argument: '"[..]);
                            msg.extend_from_slice(s);
                            msg.push(b'\'');
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                            return 1;
                        }
                    };
                }
                x if x == b'd' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_s32_or_err(program_name, s, b"invalid fd argument") {
                        Ok(v) => fd = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'l' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_size_or_err(program_name, s, b"invalid length") {
                        Ok(v) => len = v as i64,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'o' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_size_or_err(program_name, s, b"invalid offset") {
                        Ok(v) => offset = v as i64,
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

    if parsed.operands.is_empty() && fd == -1 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no file specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    if !parsed.operands.is_empty() && fd != -1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"specify either file descriptor or file name"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"specify one file descriptor or file name"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let mut do_close = false;
    if fd == -1 {
        let fname = parsed.operands[0];
        match sys.open_file_read(fname) {
            Ok(opened) => {
                fd = opened;
                do_close = true;
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(fname);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        }
    }

    let res = sys.fadvise_fd(fd, offset, len, advice);
    if do_close {
        let _ = sys.close_fd(fd);
    }
    if let Err(errno) = res {
        emit_stderr(sys, &format_ul_warn(program_name, b"failed to advise", errno));
        return 1;
    }
    0
}
