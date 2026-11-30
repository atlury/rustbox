// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const EXIT_NOTSUPP: i32 = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Discard = 0,
    Zeroout = 1,
    Secure = 2,
}

const SPECS: [OptSpec<'static>; 10] = [
    OptSpec {
        long: "force",
        short: Some(b'f'),
        arg_kind: OptArgKind::None,
        val: b'f' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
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
        long: "quiet",
        short: Some(b'q'),
        arg_kind: OptArgKind::None,
        val: b'q' as i32,
    },
    OptSpec {
        long: "secure",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "step",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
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
        long: "zeroout",
        short: Some(b'z'),
        arg_kind: OptArgKind::None,
        val: b'z' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <device>\n\nDiscard the content of sectors on a device.\n\nOptions:\n -f, --force         disable all checking\n -l, --length <num>  length of bytes to discard from the offset\n -o, --offset <num>  offset in bytes to discard from\n -p, --step <num>    size of the discard iterations within the offset\n -q, --quiet         suppress warning messages\n -s, --secure        perform secure discard\n -v, --verbose       print aligned length and offset\n -z, --zeroout       zero-fill rather than discard\n\n -h, --help          display this help\n -V, --version       display version\n\nArguments:\n Values for <num> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see blkdiscard(8).\n",
    );
    out
}

fn format_stats(act: Action, path: &[u8], start: u64, len: u64) -> Vec<u8> {
    let mut out = path.to_vec();
    match act {
        Action::Zeroout => {
            out.extend_from_slice(
                format!(": Zero-filled {len} bytes from the offset {start}\n").as_bytes(),
            );
        }
        Action::Discard | Action::Secure => {
            out.extend_from_slice(
                format!(": Discarded {len} bytes from the offset {start}\n").as_bytes(),
            );
        }
    }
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

    let mut force = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut act = Action::Discard;
    let mut range_start: u64 = 0;
    let mut range_len: u64 = u64::MAX;
    let mut step: u64 = 0;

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
                x if x == b'f' as i32 => force = true,
                x if x == b'q' as i32 => quiet = true,
                x if x == b'v' as i32 => verbose = true,
                x if x == b's' as i32 => act = Action::Secure,
                x if x == b'z' as i32 => act = Action::Zeroout,
                x if x == b'l' as i32 => {
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse length",
                    ) {
                        Ok(v) => range_len = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'o' as i32 => {
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse offset",
                    ) {
                        Ok(v) => range_start = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'p' as i32 => {
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse step",
                    ) {
                        Ok(v) => step = v,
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

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        return 1;
    }
    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"unexpected number of arguments"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let path = parsed.operands[0];
    let fd = match sys.open_blkdiscard_fd(path, force) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let st = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(errno) => {
            let _ = sys.close_fd(fd);
            let mut msg = b"stat of ".to_vec();
            msg.extend_from_slice(path);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };
    if (st.mode & 0o170000) != 0o060000 {
        let _ = sys.close_fd(fd);
        let mut msg = path.to_vec();
        msg.extend_from_slice(b": not a block device");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }

    let (blksize, secsize) = match sys.blkdev_geometry(fd) {
        Ok(v) => v,
        Err((suffix, errno)) => {
            let _ = sys.close_fd(fd);
            let mut msg = path.to_vec();
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(suffix);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    if secsize <= 0 {
        let _ = sys.close_fd(fd);
        return 1;
    }
    let sec_u64 = secsize as u64;

    if range_start % sec_u64 != 0 {
        let _ = sys.close_fd(fd);
        let mut msg = path.to_vec();
        msg.extend_from_slice(
            format!(": offset {range_start} is not aligned to sector size {secsize}").as_bytes(),
        );
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }
    if range_start > blksize {
        let _ = sys.close_fd(fd);
        let mut msg = path.to_vec();
        msg.extend_from_slice(b": offset is greater than device size");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }
    let end = match range_start.checked_add(range_len) {
        Some(e) if e <= blksize => e,
        _ => blksize,
    };
    let mut cur_len = if step > 0 { step } else { end - range_start };
    if cur_len % sec_u64 != 0 {
        let _ = sys.close_fd(fd);
        let mut msg = path.to_vec();
        msg.extend_from_slice(
            format!(": length {cur_len} is not aligned to sector size {secsize}").as_bytes(),
        );
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }

    if force && !quiet {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"Operation forced, data will be lost!"),
        );
    }

    let ioctl_name = match act {
        Action::Zeroout => b"BLKZEROOUT".as_slice(),
        Action::Secure => b"BLKSECDISCARD".as_slice(),
        Action::Discard => b"BLKDISCARD".as_slice(),
    };

    let stats_start = range_start;
    let mut stats_done: u64 = 0;
    let mut pos = range_start;
    while pos < end {
        if pos + cur_len > end {
            cur_len = end - pos;
        }
        if let Err(errno) = sys.blkdev_discard_range(fd, act as u8, pos, cur_len) {
            let _ = sys.close_fd(fd);
            let mut msg = ioctl_name.to_vec();
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(path);
            msg.extend_from_slice(b" ioctl failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return if errno == 95 { EXIT_NOTSUPP } else { 1 };
        }
        stats_done += cur_len;
        pos += cur_len;
    }

    if verbose && stats_done > 0 {
        let msg = format_stats(act, path, stats_start, stats_done);
        let _ = write_stdout_checked(sys, program_name, &msg, 1);
    }

    let _ = sys.close_fd(fd);
    0
}
