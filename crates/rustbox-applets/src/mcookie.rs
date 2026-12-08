// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::digest::md5;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, hex_encode_lower, parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec {
        long: "file",
        short: Some(b'f'),
        arg_kind: OptArgKind::Required,
        val: b'f' as i32,
    },
    OptSpec {
        long: "max-size",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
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
    out.extend_from_slice(
        b" [options]\n\nGenerate magic cookies for xauth.\n\nOptions:\n -f, --file <file>     use file as a cookie seed\n -m, --max-size <num>  limit how much is read from seed files\n -v, --verbose         explain what is being done\n\n -h, --help            display this help\n -V, --version         display version\n\nArguments:\n Values for <num> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see mcookie(1).\n",
    );
    out
}

fn read_seed_fd(sys: &mut dyn Sys, fd: i32, wanted: u64, dst: &mut Vec<u8>) -> u64 {
    let mut count = 0u64;
    let mut buf = [0u8; 4096];
    while count < wanted {
        let take = ((wanted - count) as usize).min(buf.len());
        match sys.read_fd(fd, &mut buf[..take]) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                dst.extend_from_slice(&buf[..n]);
                count += n as u64;
            }
        }
    }
    dst.push(0);
    count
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

    let mut files: Vec<&[u8]> = Vec::new();
    let mut maxsz = 0u64;
    let mut verbose = false;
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
                x if x == b'v' as i32 => verbose = true,
                x if x == b'f' as i32 => {
                    if let Some(f) = arg {
                        files.push(f);
                    }
                }
                x if x == b'm' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_size_or_err(program_name, s, b"failed to parse length") {
                        Ok(v) => maxsz = v,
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

    if maxsz != 0 && files.is_empty() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"--max-size ignored when used without --file"),
        );
    }

    let wanted = if maxsz != 0 { maxsz } else { 4096 };
    let mut seed = Vec::new();
    for &fname in &files {
        let count = if fname == b"-" {
            read_seed_fd(sys, 0, wanted, &mut seed)
        } else {
            match sys.open_file_read(fname) {
                Ok(fd) => {
                    let c = read_seed_fd(sys, fd, wanted, &mut seed);
                    if let Err(errno) = sys.close_fd(fd) {
                        let mut msg = Vec::from(&b"closing "[..]);
                        msg.extend_from_slice(fname);
                        msg.extend_from_slice(b" failed");
                        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                        return 1;
                    }
                    c
                }
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot open "[..]);
                    msg.extend_from_slice(fname);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                    continue;
                }
            }
        };
        if verbose {
            let noun = if count == 1 { "byte" } else { "bytes" };
            let mut msg = format!("Got {count} {noun} from ").into_bytes();
            msg.extend_from_slice(fname);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
        }
    }

    let mut rand_buf = [0u8; 128];
    let mut got_entropy = false;
    let mut entropy_src: &[u8] = b"getrandom";
    let mut last_errno = 0i32;
    match sys.getrandom(&mut rand_buf) {
        Ok(()) => got_entropy = true,
        Err(errno) => {
            last_errno = errno;
            if let Ok(fd) = sys.open_file_read(b"/dev/urandom") {
                let mut filled = 0usize;
                let mut urand_ok = true;
                while filled < rand_buf.len() {
                    match sys.read_fd(fd, &mut rand_buf[filled..]) {
                        Ok(0) => {
                            urand_ok = false;
                            break;
                        }
                        Ok(n) => filled += n,
                        Err(e) => {
                            last_errno = e;
                            urand_ok = false;
                            break;
                        }
                    }
                }
                let _ = sys.close_fd(fd);
                if urand_ok && filled == rand_buf.len() {
                    got_entropy = true;
                    entropy_src = b"/dev/urandom";
                }
            }
        }
    }
    if !got_entropy {
        emit_stderr(
            sys,
            &format_ul_warn(program_name, b"cannot obtain cryptographic randomness", last_errno),
        );
        return 1;
    }
    seed.extend_from_slice(&rand_buf);
    if verbose {
        let mut msg = Vec::from(&b"Got 128 bytes from "[..]);
        msg.extend_from_slice(entropy_src);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
    }

    let digest = md5(&seed);
    let mut out = hex_encode_lower(&digest);
    out.push(b'\n');
    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
