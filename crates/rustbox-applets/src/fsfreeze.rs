// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "freeze",
        short: Some(b'f'),
        arg_kind: OptArgKind::None,
        val: b'f' as i32,
    },
    OptSpec {
        long: "unfreeze",
        short: Some(b'u'),
        arg_kind: OptArgKind::None,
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
    out.extend_from_slice(
        b" [options] <mountpoint>\n\nSuspend access to a filesystem.\n\nOptions:\n -f, --freeze      freeze the filesystem\n -u, --unfreeze    unfreeze the filesystem\n\n -h, --help        display this help\n -V, --version     display version\n\nFor more details see fsfreeze(8).\n",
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

    let mut action: Option<bool> = None;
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
            OptEvent::Option { val, .. } if val == b'f' as i32 => {
                if action == Some(false) {
                    emit_stderr(
                        sys,
                        &format_ul_exclusive_err(program_name, b"unfreeze", b"freeze"),
                    );
                    return 1;
                }
                action = Some(true);
            }
            OptEvent::Option { val, .. } if val == b'u' as i32 => {
                if action == Some(true) {
                    emit_stderr(
                        sys,
                        &format_ul_exclusive_err(program_name, b"freeze", b"unfreeze"),
                    );
                    return 1;
                }
                action = Some(false);
            }
            OptEvent::Option { .. } => {}
        }
    }

    let Some(freeze) = action else {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"neither --freeze or --unfreeze specified"),
        );
        return 1;
    };
    if parsed.operands.is_empty() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"no filename specified"),
        );
        return 1;
    }
    if parsed.operands.len() != 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"unexpected number of arguments"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let path = parsed.operands[0];
    let fd = match sys.open_file_read(path) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = Vec::with_capacity(path.len() + 12);
            msg.extend_from_slice(b"cannot open ");
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let st = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(errno) => {
            let _ = sys.close_fd(fd);
            let mut msg = Vec::with_capacity(path.len() + 16);
            msg.extend_from_slice(b"stat of ");
            msg.extend_from_slice(path);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    if (st.mode & S_IFMT) != S_IFDIR {
        let _ = sys.close_fd(fd);
        let mut msg = Vec::with_capacity(path.len() + 20);
        msg.extend_from_slice(path);
        msg.extend_from_slice(b": is not a directory");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }

    let res = sys.fsfreeze_fd(fd, freeze);
    let _ = sys.close_fd(fd);
    if let Err(errno) = res {
        let mut msg = Vec::with_capacity(path.len() + 20);
        msg.extend_from_slice(path);
        msg.extend_from_slice(if freeze {
            b": freeze failed"
        } else {
            b": unfreeze failed"
        });
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 1;
    }

    0
}
