// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_octal_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const EXIT_RAW_ACCESS: i32 = 3;
const EXIT_RAW_IOCTL: i32 = 4;
const RAW_NR_MINORS: i32 = 8192;
const RAW_MAJOR: u64 = 162;
const S_IFMT: u32 = 0o170000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "query",
        short: Some(b'q'),
        arg_kind: OptArgKind::None,
        val: b'q' as i32,
    },
    OptSpec {
        long: "all",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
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
    out.extend_from_slice(b" /dev/raw/rawN <major> <minor>\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" /dev/raw/rawN /dev/<blockdevice>\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" -q /dev/raw/rawN\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" -qa\n\nBind a raw character device to a block device.\n\nOptions:\n -q, --query    set query mode\n -a, --all      query all raw devices\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see raw(8).\n",
    );
    out
}

fn gnu_dev_major(rdev: u64) -> u64 {
    ((rdev & 0xfff00) >> 8) | ((rdev & 0xffff_f000_0000_0000) >> 32)
}

fn gnu_dev_minor(rdev: u64) -> u64 {
    (rdev & 0xff) | ((rdev & 0x0000_0fff_fff0_0000) >> 12)
}

fn parse_raw_minor(s: &[u8]) -> Option<i32> {
    let rest = s.strip_prefix(b"/dev/raw/raw")?;
    let digits_end = rest
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits_end == 0 {
        return None;
    }
    core::str::from_utf8(&rest[..digits_end]).ok()?.parse::<i32>().ok()
}

fn open_raw_ctl(program_name: &[u8], sys: &mut dyn Sys) -> Result<i32, i32> {
    if let Ok(fd) = sys.open_file_rdwr(b"/dev/raw/rawctl") {
        return Ok(fd);
    }
    match sys.open_file_rdwr(b"/dev/rawctl") {
        Ok(fd) => Ok(fd),
        Err(errno) => {
            emit_stderr(
                sys,
                &format_ul_warn(
                    program_name,
                    b"Cannot open master raw device '/dev/raw/rawctl'",
                    errno,
                ),
            );
            Err(EXIT_RAW_ACCESS)
        }
    }
}

fn query_raw(
    program_name: &[u8],
    master_fd: i32,
    mut minor_raw: i32,
    raw_name: Option<&[u8]>,
    quiet: bool,
    has_worked: &mut bool,
    sys: &mut dyn Sys,
) -> i32 {
    if let Some(rn) = raw_name {
        let st = match sys.stat(rn, true) {
            Ok(s) => s,
            Err(errno) => {
                let mut msg = Vec::from(&b"Cannot locate raw device '"[..]);
                msg.extend_from_slice(rn);
                msg.push(b'\'');
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return EXIT_RAW_ACCESS;
            }
        };
        if (st.mode & S_IFMT) != S_IFCHR {
            let mut msg = Vec::from(&b"Raw device '"[..]);
            msg.extend_from_slice(rn);
            msg.extend_from_slice(b"' is not a character dev");
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return EXIT_RAW_ACCESS;
        }
        if gnu_dev_major(st.rdev) != RAW_MAJOR {
            let mut msg = Vec::from(&b"Device '"[..]);
            msg.extend_from_slice(rn);
            msg.extend_from_slice(b"' is not a raw dev");
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return EXIT_RAW_ACCESS;
        }
        minor_raw = gnu_dev_minor(st.rdev) as i32;
    }

    let (bmaj, bmin) = match sys.raw_ioctl(master_fd, false, minor_raw, 0, 0) {
        Ok(pair) => pair,
        Err(errno) => {
            if quiet && errno == ENODEV {
                return 3;
            }
            if *has_worked && errno == EINVAL {
                return 0;
            }
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"Error querying raw device", errno),
            );
            return EXIT_RAW_IOCTL;
        }
    };
    *has_worked = true;
    if quiet && bmaj == 0 && bmin == 0 {
        return 0;
    }
    let line = format!(
        "/dev/raw/raw{}:  bound to major {}, minor {}\n",
        minor_raw, bmaj as i32, bmin as i32
    );
    let _ = write_stdout_checked(sys, program_name, line.as_bytes(), 1);
    0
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

    let mut do_query = false;
    let mut do_query_all = false;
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
            OptEvent::Option { val, .. } if val == b'q' as i32 => do_query = true,
            OptEvent::Option { val, .. } if val == b'a' as i32 => do_query_all = true,
            OptEvent::Option { .. } => {}
        }
    }

    let master_fd = match open_raw_ctl(program_name, sys) {
        Ok(fd) => fd,
        Err(code) => return code,
    };

    if do_query_all {
        if !parsed.operands.is_empty() {
            let _ = sys.close_fd(master_fd);
            emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
        let mut has_worked = false;
        for i in 1..RAW_NR_MINORS {
            let _ = query_raw(program_name, master_fd, i, None, true, &mut has_worked, sys);
        }
        let _ = sys.close_fd(master_fd);
        return 0;
    }

    if parsed.operands.is_empty() {
        let _ = sys.close_fd(master_fd);
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let raw_name = parsed.operands[0];
    let Some(raw_minor) = parse_raw_minor(raw_name) else {
        let _ = sys.close_fd(master_fd);
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    };
    if raw_minor == 0 {
        let _ = sys.close_fd(master_fd);
        let mut msg = Vec::from(&b"Device '"[..]);
        msg.extend_from_slice(raw_name);
        msg.extend_from_slice(b"' is the control raw device (use raw<N> where <N> is greater than zero)");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return EXIT_RAW_ACCESS;
    }

    if do_query {
        let mut has_worked = false;
        let rc = query_raw(
            program_name,
            master_fd,
            raw_minor,
            Some(raw_name),
            false,
            &mut has_worked,
            sys,
        );
        let _ = sys.close_fd(master_fd);
        return rc;
    }

    let rest = &parsed.operands[1..];
    let (block_major, block_minor) = match rest.len() {
        1 => {
            let block_name = rest[0];
            let st = match sys.stat(block_name, true) {
                Ok(s) => s,
                Err(errno) => {
                    let _ = sys.close_fd(master_fd);
                    let mut msg = Vec::from(&b"Cannot locate block device '"[..]);
                    msg.extend_from_slice(block_name);
                    msg.push(b'\'');
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                    return EXIT_RAW_ACCESS;
                }
            };
            if (st.mode & S_IFMT) != S_IFBLK {
                let _ = sys.close_fd(master_fd);
                let mut msg = Vec::from(&b"Device '"[..]);
                msg.extend_from_slice(block_name);
                msg.extend_from_slice(b"' is not a block device");
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                return EXIT_RAW_ACCESS;
            }
            (gnu_dev_major(st.rdev), gnu_dev_minor(st.rdev))
        }
        2 => {
            let maj = match parse_ul_octal_or_err(program_name, rest[0], b"failed to parse argument") {
                Ok(v) => v as u64,
                Err(err) => {
                    let _ = sys.close_fd(master_fd);
                    emit_stderr(sys, &err);
                    return 1;
                }
            };
            let min = match parse_ul_octal_or_err(program_name, rest[1], b"failed to parse argument") {
                Ok(v) => v as u64,
                Err(err) => {
                    let _ = sys.close_fd(master_fd);
                    emit_stderr(sys, &err);
                    return 1;
                }
            };
            (maj, min)
        }
        _ => {
            let _ = sys.close_fd(master_fd);
            emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
    };

    let res = sys.raw_ioctl(master_fd, true, raw_minor, block_major, block_minor);
    let _ = sys.close_fd(master_fd);
    match res {
        Ok((bmaj, bmin)) => {
            let line = format!(
                "/dev/raw/raw{}:  bound to major {}, minor {}\n",
                raw_minor, bmaj as i32, bmin as i32
            );
            match write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                Ok(()) => 0,
                Err(code) => code,
            }
        }
        Err(errno) => {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"Error setting raw device", errno),
            );
            EXIT_RAW_IOCTL
        }
    }
}
