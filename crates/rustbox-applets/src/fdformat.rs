// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_u32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SECTOR_SIZE: usize = 512;
const FD_FILL_BYTE: u8 = 0xF6;
const S_IFMT: u32 = 0o170000;
const S_IFBLK: u32 = 0o060000;

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "from",
        short: Some(b'f'),
        arg_kind: OptArgKind::Required,
        val: b'f' as i32,
    },
    OptSpec {
        long: "to",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
    },
    OptSpec {
        long: "repair",
        short: Some(b'r'),
        arg_kind: OptArgKind::Required,
        val: b'r' as i32,
    },
    OptSpec {
        long: "no-verify",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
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
        b" [options] <device>\n\nDo a low-level formatting of a floppy disk.\n\nOptions:\n -f, --from <N>    start at the track N (default 0)\n -t, --to <N>      stop at the track N\n -r, --repair <N>  try to repair tracks failed during\n                     the verification (max N retries)\n -n, --no-verify   disable the verification after the format\n\n -h, --help        display this help\n -V, --version     display version\n\nFor more details see fdformat(8).\n",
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

    let mut verify = true;
    let mut repair = 0u32;
    let mut track_from = 0u32;
    let mut track_to = 0u32;
    let mut has_to = false;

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
                x if x == b'f' as i32 => {
                    match parse_ul_u32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid argument - from",
                    ) {
                        Ok(n) => track_from = n,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b't' as i32 => {
                    match parse_ul_u32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid argument - to",
                    ) {
                        Ok(n) => {
                            has_to = true;
                            track_to = n;
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'r' as i32 => {
                    match parse_ul_u32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid argument - repair",
                    ) {
                        Ok(n) => repair = n,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'n' as i32 => verify = false,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let dev = parsed.operands[0];
    let st = match sys.stat(dev, true) {
        Ok(s) => s,
        Err(errno) => {
            let mut msg = Vec::from(&b"stat of "[..]);
            msg.extend_from_slice(dev);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };
    if (st.mode & S_IFMT) != S_IFBLK {
        let mut msg = dev.to_vec();
        msg.extend_from_slice(b": not a block device");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }

    let ctrl = match sys.open_file_rdwr(dev) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open "[..]);
            msg.extend_from_slice(dev);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let param = match sys.floppy_get_prm(ctrl) {
        Ok(p) => p,
        Err(errno) => {
            let _ = sys.close_fd(ctrl);
            emit_stderr(
                sys,
                &format_ul_warn(
                    program_name,
                    b"could not determine current format type",
                    errno,
                ),
            );
            return 1;
        }
    };

    let sides = if param.head == 2 { "Double" } else { "Single" };
    let header = format!(
        "{sides}-sided, {} tracks, {} sec/track. Total capacity {} kB.\n",
        param.track,
        param.sect,
        param.size >> 1
    );
    let _ = write_stdout_checked(sys, program_name, header.as_bytes(), 1);

    if !has_to {
        track_to = param.track.saturating_sub(1);
    }
    if track_from >= param.track {
        let _ = sys.close_fd(ctrl);
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                b"user defined start track exceeds the medium specific maximum",
                0,
            ),
        );
        return 1;
    }
    if track_to >= param.track {
        let _ = sys.close_fd(ctrl);
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                b"user defined end track exceeds the medium specific maximum",
                0,
            ),
        );
        return 1;
    }
    if track_from > track_to {
        let _ = sys.close_fd(ctrl);
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                b"user defined start track exceeds the user defined end track",
                0,
            ),
        );
        return 1;
    }

    let _ = write_stdout_checked(sys, program_name, b"Formatting ... ", 1);
    if let Err(errno) = sys.floppy_format_beg_end(ctrl, true) {
        let _ = sys.close_fd(ctrl);
        emit_stderr(sys, &format_ul_warn(program_name, b"ioctl: FDFMTBEG", errno));
        return 1;
    }
    for track in track_from..=track_to {
        for head in 0..param.head {
            let s = format!("{track:3}/{head}\x08\x08\x08\x08\x08");
            let _ = write_stdout_checked(sys, program_name, s.as_bytes(), 1);
            if let Err(errno) = sys.floppy_format_track(ctrl, head, track) {
                let _ = sys.close_fd(ctrl);
                emit_stderr(sys, &format_ul_warn(program_name, b"ioctl: FDFMTTRK", errno));
                return 1;
            }
        }
    }
    if let Err(errno) = sys.floppy_format_beg_end(ctrl, false) {
        let _ = sys.close_fd(ctrl);
        emit_stderr(sys, &format_ul_warn(program_name, b"ioctl: FDFMTEND", errno));
        return 1;
    }
    let _ = write_stdout_checked(sys, program_name, b"     \x08\x08\x08\x08\x08done\n", 1);

    if verify {
        let track_size = (param.sect as usize).saturating_mul(SECTOR_SIZE);
        let mut data = vec![0u8; track_size];
        let _ = write_stdout_checked(sys, program_name, b"Verifying ... ", 1);
        let _ = sys.lseek_set(
            ctrl,
            ((track_from as i64) * (param.head as i64)) * ((param.sect as i64) * 512),
        );
        for track in track_from..=track_to {
            for head in 0..param.head {
                let s = format!("{track:3}\x08\x08\x08");
                let _ = write_stdout_checked(sys, program_name, s.as_bytes(), 1);
                let mut retries_left = repair;
                loop {
                    let read_bytes = sys.read_fd(ctrl, &mut data).unwrap_or(0);
                    if read_bytes != track_size {
                        if retries_left > 0 {
                            let _ = sys.floppy_format_beg_end(ctrl, true);
                            let _ = sys.floppy_format_track(ctrl, head, track);
                            let _ = sys.floppy_format_beg_end(ctrl, false);
                            let _ = sys.lseek_set(
                                ctrl,
                                ((track as i64) * (param.head as i64) + (head as i64))
                                    * ((param.sect as i64) * 512),
                            );
                            retries_left -= 1;
                            if retries_left > 0 {
                                continue;
                            }
                        }
                        let _ = sys.close_fd(ctrl);
                        emit_stderr(
                            sys,
                            format!(
                                "Problem reading track/head {track}/{head}, expected {track_size}, read {read_bytes}\n"
                            )
                            .as_bytes(),
                        );
                        return 1;
                    }
                    if data.iter().any(|&b| b != FD_FILL_BYTE) {
                        if retries_left > 0 {
                            let _ = sys.floppy_format_beg_end(ctrl, true);
                            let _ = sys.floppy_format_track(ctrl, head, track);
                            let _ = sys.floppy_format_beg_end(ctrl, false);
                            let _ = sys.lseek_set(
                                ctrl,
                                ((track as i64) * (param.head as i64) + (head as i64))
                                    * ((param.sect as i64) * 512),
                            );
                            retries_left -= 1;
                            if retries_left > 0 {
                                continue;
                            }
                        }
                        let msg = format!(
                            "bad data in track/head {track}/{head}\nContinuing ... "
                        );
                        let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
                    }
                    break;
                }
            }
        }
        let _ = write_stdout_checked(sys, program_name, b"done\n", 1);
    }

    if let Err(errno) = sys.close_fd(ctrl) {
        emit_stderr(sys, &format_ul_warn(program_name, b"close failed", errno));
        return 1;
    }
    0
}
