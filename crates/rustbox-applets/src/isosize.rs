// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, iso_le32,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const ISOSIZE_EXIT_ALLFAILED: i32 = 32;
const ISOSIZE_EXIT_SOMEOK: i32 = 64;

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "divisor",
        short: Some(b'd'),
        arg_kind: OptArgKind::Required,
        val: b'd' as i32,
    },
    OptSpec {
        long: "sectors",
        short: Some(b'x'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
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
        b" [options] <iso9660_image_file> ...\n\nShow the length of an ISO-9660 filesystem.\n\nOptions:\n -d, --divisor=<number>  divide the amount of bytes by <number>\n -x, --sectors           show sector count and size\n -h, --help              display this help\n -V, --version           display version\n\nFor more details see isosize(8).\n",
    );
    out
}

fn parse_divisor(arg: &[u8]) -> Result<i64, i32> {
    let mut s = arg;
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    let (neg, digits) = if let Some(r) = s.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, s)
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(0);
    }
    let limit = if neg { (i64::MAX as u64) + 1 } else { i64::MAX as u64 };
    let mut acc = 0u64;
    for &b in digits {
        let Some(next) = acc.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) else {
            return Err(34);
        };
        if next > limit {
            return Err(34);
        }
        acc = next;
    }
    if neg {
        if acc == (i64::MAX as u64) + 1 {
            Ok(i64::MIN)
        } else {
            Ok(-(acc as i64))
        }
    } else {
        Ok(acc as i64)
    }
}

fn emit_read_err(program_name: &[u8], filename: &[u8], last_errno: i32, sys: &mut dyn Sys) {
    let mut msg = Vec::with_capacity(16 + filename.len());
    msg.extend_from_slice(b"read error on ");
    msg.extend_from_slice(filename);
    if last_errno != 0 {
        emit_stderr(sys, &format_ul_warn(program_name, &msg, last_errno));
    } else {
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
    }
}

fn process_image(
    program_name: &[u8],
    ct: usize,
    filename: &[u8],
    xflag: bool,
    divisor: i64,
    last_errno: &mut i32,
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    let fd = match sys.open_file_read(filename) {
        Ok(fd) => fd,
        Err(errno) => {
            *last_errno = errno;
            let mut msg = Vec::with_capacity(14 + filename.len());
            msg.extend_from_slice(b"cannot open ");
            msg.extend_from_slice(filename);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return Err(());
        }
    };

    let mut label = [0u8; 8];
    let is_iso_ok = match sys.pread_fd(fd, &mut label, 0x8000) {
        Ok(8) => &label == b"\x01CD001\x01\x00",
        Ok(_) => false,
        Err(errno) => {
            *last_errno = errno;
            false
        }
    };
    if !is_iso_ok {
        let mut msg = Vec::with_capacity(filename.len() + 32);
        msg.extend_from_slice(filename);
        msg.extend_from_slice(b": might not be an ISO filesystem");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
    }

    let mut vol_space = [0u8; 8];
    match sys.pread_fd(fd, &mut vol_space, 0x8050) {
        Ok(8) => {}
        Ok(_) => {
            let _ = sys.close_fd(fd);
            emit_read_err(program_name, filename, *last_errno, sys);
            return Err(());
        }
        Err(errno) => {
            *last_errno = errno;
            let _ = sys.close_fd(fd);
            emit_read_err(program_name, filename, *last_errno, sys);
            return Err(());
        }
    }

    let mut blk_size = [0u8; 4];
    match sys.pread_fd(fd, &mut blk_size, 0x8080) {
        Ok(4) => {}
        Ok(_) => {
            let _ = sys.close_fd(fd);
            emit_read_err(program_name, filename, *last_errno, sys);
            return Err(());
        }
        Err(errno) => {
            *last_errno = errno;
            let _ = sys.close_fd(fd);
            emit_read_err(program_name, filename, *last_errno, sys);
            return Err(());
        }
    }
    let _ = sys.close_fd(fd);

    let nsecs_le = iso_le32([vol_space[0], vol_space[1], vol_space[2], vol_space[3]]);
    let nsecs_be = u32::from_be_bytes([vol_space[4], vol_space[5], vol_space[6], vol_space[7]]);
    if xflag && nsecs_le != nsecs_be {
        let msg = format!("733error: le={} be={}", nsecs_le as i32, nsecs_be as i32);
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
    }
    let nsecs = nsecs_le as i32;

    let ssize_le = u16::from_le_bytes([blk_size[0], blk_size[1]]);
    let ssize_be = u16::from_be_bytes([blk_size[2], blk_size[3]]);
    if xflag && ssize_le != ssize_be {
        let msg = format!("723error: le={} be={}", ssize_le as i32, ssize_be as i32);
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
    }
    let ssize = ssize_le as i32;

    let mut out = Vec::new();
    if ct > 1 {
        out.extend_from_slice(filename);
        out.extend_from_slice(b": ");
    }
    if xflag {
        out.extend_from_slice(format!("sector count: {nsecs}, sector size: {ssize}\n").as_bytes());
    } else {
        let product = (nsecs as i64).wrapping_mul(ssize as i64);
        if divisor == 0 {
            out.extend_from_slice(format!("{product}\n").as_bytes());
        } else if divisor == ssize as i64 {
            out.extend_from_slice(format!("{nsecs}\n").as_bytes());
        } else {
            out.extend_from_slice(format!("{}\n", product / divisor).as_bytes());
        }
    }
    let _ = write_stdout_checked(sys, program_name, &out, 1);
    Ok(())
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

    let mut divisor = 0i64;
    let mut xflag = false;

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
            OptEvent::Option { val, arg } if val == b'd' as i32 => {
                let s = arg.unwrap_or_default();
                match parse_divisor(s) {
                    Ok(v) => divisor = v,
                    Err(e) => {
                        let mut msg = Vec::from(&b"invalid divisor argument: '"[..]);
                        msg.extend_from_slice(s);
                        msg.push(b'\'');
                        if e != 0 {
                            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                        } else {
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                        }
                        return 1;
                    }
                }
            }
            OptEvent::Option { val, .. } if val == b'x' as i32 => xflag = true,
            OptEvent::Option { .. } => {}
        }
    }

    let ct = parsed.operands.len();
    if ct == 0 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let mut ct_err = 0usize;
    let mut last_errno = 0i32;
    for &file in &parsed.operands {
        if process_image(program_name, ct, file, xflag, divisor, &mut last_errno, sys).is_err() {
            ct_err += 1;
        }
    }

    if ct == ct_err {
        ISOSIZE_EXIT_ALLFAILED
    } else if ct_err > 0 {
        ISOSIZE_EXIT_SOMEOK
    } else {
        0
    }
}
