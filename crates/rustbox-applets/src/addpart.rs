// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_u32_or_err,
    parse_ul_u64_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const BLKPG_ADD_PARTITION: i32 = 1;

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
        b" <disk device> <partition number> <start> <length>\n\nTell the kernel about the existence of a specified partition.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see addpart(8).\n",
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

    if parsed.operands.len() != 4 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let disk = parsed.operands[0];
    let fd = match sys.open_file_read(disk) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = Vec::with_capacity(disk.len() + 12);
            msg.extend_from_slice(b"cannot open ");
            msg.extend_from_slice(disk);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let partno = match parse_ul_u32_or_err(
        program_name,
        parsed.operands[1],
        b"invalid partition number argument",
    ) {
        Ok(n) => n,
        Err(err) => {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &err);
            return 1;
        }
    };
    let start = match parse_ul_u64_or_err(program_name, parsed.operands[2], b"invalid start argument") {
        Ok(n) => n,
        Err(err) => {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &err);
            return 1;
        }
    };
    let length = match parse_ul_u64_or_err(program_name, parsed.operands[3], b"invalid length") {
        Ok(n) => n,
        Err(err) => {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &err);
            return 1;
        }
    };

    let res = sys.blkpg_part(
        fd,
        BLKPG_ADD_PARTITION,
        partno as i32,
        start.wrapping_mul(512) as i64,
        length.wrapping_mul(512) as i64,
    );
    let _ = sys.close_fd(fd);
    if let Err(errno) = res {
        emit_stderr(
            sys,
            &format_ul_warn(program_name, b"failed to add partition", errno),
        );
        return 1;
    }

    0
}
