// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_size_or_err};
use rustbox_sys::Sys;

use crate::common::{
    DeviceLockMode, apply_device_lock, current_locale, emit_stderr, is_posixly_correct,
    parse_device_lock_mode, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec { long: "color", short: Some(b'L'), arg_kind: OptArgKind::Optional, val: b'L' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "lock", short: None, arg_kind: OptArgKind::Optional, val: 256 },
    OptSpec { long: "read-only", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "sector-size", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] <disk>\n\nDisplay or manipulate a disk partition table.\n\nOptions:\n -L, --color[=<when>]     colorize output (auto, always or never)\n                            colors are enabled by default\n -z, --zero               start with zeroed partition table\n     --lock[=<mode>]      use exclusive device lock (yes, no or nonblock)\n -r, --read-only          forced open cfdisk in read-only mode\n -b, --sector-size <size> physical and logical sector size\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see cfdisk(8).\n"
    )
    .into_bytes()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut lock_mode = DeviceLockMode::No;
    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                76 => {
                    if let Some(when) = arg {
                        if !matches!(when, b"auto" | b"always" | b"never") {
                            let msg = format!(
                                "{}: unsupported color mode: {}\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(when)
                            );
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    }
                }
                256 => match parse_device_lock_mode(arg) {
                    Ok(m) => lock_mode = m,
                    Err(_) => {
                        let msg = format!(
                            "{}: unsupported lock mode\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                98 => {
                    if let Err(err) = parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"invalid sector size argument") {
                        let _ = emit_stderr(sys, &err);
                        return 1;
                    }
                }
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    let Some(dev) = parsed.operands.first() else {
        let msg = format!("{}: no device specified\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    };

    match sys.open_file_read(dev) {
        Ok(fd) => {
            if let Err(e) = apply_device_lock(sys, fd, lock_mode) {
                let _ = sys.close_fd(fd);
                let msg = format_error(prog, Some(e), dev);
                let _ = emit_stderr(sys, &msg);
                return 1;
            }
            let _ = sys.close_fd(fd);
        }
        Err(e) => {
            let msg = format_error(prog, Some(e), dev);
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    if !sys.is_tty(0) {
        let msg = format!(
            "{}: interactive terminal required\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }
    // N35: Never exit 0 without running an interactive partition-table UI.
    let msg = format!(
        "{}: interactive curses partition editor is not supported in this build (ENOTSUP); use fdisk or sfdisk\n",
        String::from_utf8_lossy(prog)
    );
    let _ = emit_stderr(sys, msg.as_bytes());
    1
}
