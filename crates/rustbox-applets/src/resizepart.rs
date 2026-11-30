// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_u32_or_err,
    parse_ul_u64_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const BLKPG_RESIZE_PARTITION: i32 = 3;
const S_IFMT: u32 = 0o170000;
const S_IFBLK: u32 = 0o060000;

const SPECS: [OptSpec<'static>; 2] = [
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
        b" <disk device> <partition number> <length>\n\nTell the kernel about the new size of a partition.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see resizepart(8).\n",
    );
    out
}

fn trim_ascii_u64(bytes: &[u8]) -> Option<u64> {
    let mut s = bytes;
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    core::str::from_utf8(s).ok()?.parse::<u64>().ok()
}

fn get_partition_start(fd: i32, partno: i32, sys: &dyn Sys) -> Result<u64, i32> {
    let st = sys.fstat_fd(fd)?;
    if (st.mode & S_IFMT) != S_IFBLK {
        return Err(0);
    }
    let major = ((st.rdev >> 8) & 0xfff) | (((st.rdev >> 32) & !0xfff) as u64);
    let minor = (st.rdev & 0xff) | (((st.rdev >> 12) & !0xff) as u64);
    let dev_dir = format!("/sys/dev/block/{major}:{minor}");
    let entries = sys.read_dir(dev_dir.as_bytes()).map_err(|_| 0i32)?;
    for (name, _) in entries {
        let mut p_part = dev_dir.as_bytes().to_vec();
        p_part.push(b'/');
        p_part.extend_from_slice(&name);
        p_part.extend_from_slice(b"/partition");
        if let Ok(pbytes) = sys.read_file(&p_part) {
            if trim_ascii_u64(&pbytes) == Some(partno as u64) {
                let mut p_start = dev_dir.as_bytes().to_vec();
                p_start.push(b'/');
                p_start.extend_from_slice(&name);
                p_start.extend_from_slice(b"/start");
                if let Ok(sbytes) = sys.read_file(&p_start) {
                    if let Some(v) = trim_ascii_u64(&sbytes) {
                        return Ok(v);
                    }
                }
            }
        }
    }
    Err(0)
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

    if parsed.operands.len() != 3 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let wholedisk = parsed.operands[0];
    let partno_arg = parsed.operands[1];
    let partno = match parse_ul_u32_or_err(
        program_name,
        partno_arg,
        b"invalid partition number argument",
    ) {
        Ok(n) => n as i32,
        Err(err) => {
            emit_stderr(sys, &err);
            return 1;
        }
    };

    let fd = match sys.open_file_read(wholedisk) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = Vec::with_capacity(wholedisk.len() + 12);
            msg.extend_from_slice(b"cannot open ");
            msg.extend_from_slice(wholedisk);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let start = match get_partition_start(fd, partno, sys) {
        Ok(s) => s,
        Err(errno) => {
            let _ = sys.close_fd(fd);
            let mut msg = Vec::with_capacity(wholedisk.len() + partno_arg.len() + 48);
            msg.extend_from_slice(wholedisk);
            msg.extend_from_slice(b": failed to get start of the partition number ");
            msg.extend_from_slice(partno_arg);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let length = match parse_ul_u64_or_err(program_name, parsed.operands[2], b"invalid length") {
        Ok(n) => n,
        Err(err) => {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &err);
            return 1;
        }
    };

    let res = sys.blkpg_part(
        fd,
        BLKPG_RESIZE_PARTITION,
        partno,
        start.wrapping_mul(512) as i64,
        length.wrapping_mul(512) as i64,
    );
    if let Err(errno) = res {
        let _ = sys.close_fd(fd);
        emit_stderr(
            sys,
            &format_ul_warn(program_name, b"failed to resize partition", errno),
        );
        return 1;
    }

    if let Err(errno) = sys.close_fd(fd) {
        emit_stderr(sys, &format_ul_warn(program_name, b"write failed", errno));
        return 1;
    }

    0
}
