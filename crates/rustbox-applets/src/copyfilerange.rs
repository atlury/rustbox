// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, format_ul_warn, format_ul_warnx};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "ranges",
        short: Some(b'r'),
        arg_kind: OptArgKind::Required,
        val: b'r' as i32,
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
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

struct RangeItem<'a> {
    in_filename: &'a [u8],
    out_filename: &'a [u8],
    in_st_size: i64,
    in_fd: i32,
    out_fd: i32,
    in_offset: i64,
    out_offset: i64,
    length: u64,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <source> <destination> <range>...\n\nCopy the specified range(s) from source to destination file.\n\nOptions:\n -r, --ranges <file>     read ranges separated by newlines from this file\n -v, --verbose           verbose mode\n\n -h, --help              display this help\n -V, --version           display version\n\nArguments:\n <range> is of the form <source_offset>:<destination_offset>:<length>,\n with all values in bytes. If <length> is 0, as much data as available\n is copied. When an offset is omitted, the last file position is used.\n\nFor more details see copyfilerange(1).\n",
    );
    out
}

fn parse_strtosize(arg: &[u8]) -> Option<u64> {
    let mut s = arg;
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    let digits_start = s.strip_prefix(b"+").unwrap_or(s);
    let digit_len = digits_start
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digit_len == 0 {
        return None;
    }
    let mut base = 0u64;
    for &b in &digits_start[..digit_len] {
        base = base.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    let suffix = &digits_start[digit_len..];
    let mult: u64 = match suffix {
        b"" => 1,
        b"K" | b"k" | b"KiB" | b"kiB" => 1024u64,
        b"M" | b"m" | b"MiB" => 1024u64.pow(2),
        b"G" | b"g" | b"GiB" => 1024u64.pow(3),
        b"T" | b"t" | b"TiB" => 1024u64.pow(4),
        b"P" | b"p" | b"PiB" => 1024u64.pow(5),
        b"E" | b"e" | b"EiB" => 1024u64.pow(6),
        b"KB" => 1000u64,
        b"MB" => 1000u64.pow(2),
        b"GB" => 1000u64.pow(3),
        b"TB" => 1000u64.pow(4),
        b"PB" => 1000u64.pow(5),
        b"EB" => 1000u64.pow(6),
        _ => return None,
    };
    base.checked_mul(mult)
}

fn parse_range(str_bytes: &[u8], range: &mut RangeItem<'_>) -> Result<(), ()> {
    let c1 = str_bytes.iter().position(|&b| b == b':').ok_or(())?;
    let p1 = &str_bytes[..c1];
    if !p1.is_empty() {
        let tmp = parse_strtosize(p1).ok_or(())?;
        if tmp >= i64::MAX as u64 {
            return Err(());
        }
        range.in_offset = tmp as i64;
    }

    let rest1 = &str_bytes[c1 + 1..];
    let c2 = rest1.iter().position(|&b| b == b':').ok_or(())?;
    let p2 = &rest1[..c2];
    if !p2.is_empty() {
        let tmp = parse_strtosize(p2).ok_or(())?;
        if tmp >= i64::MAX as u64 {
            return Err(());
        }
        range.out_offset = tmp as i64;
    }

    let p3 = &rest1[c2 + 1..];
    if !p3.is_empty() {
        let tmp = parse_strtosize(p3).ok_or(())?;
        if tmp >= i64::MAX as u64 {
            return Err(());
        }
        range.length = tmp;
    } else {
        range.length = 0;
    }
    Ok(())
}

fn handle_range(
    program_name: &[u8],
    range_str: &[u8],
    range: &mut RangeItem<'_>,
    verbose: bool,
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    if parse_range(range_str, range).is_err() {
        let mut msg = Vec::from(&b"invalid range format: "[..]);
        msg.extend_from_slice(range_str);
        msg.push(b'\n');
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return Err(());
    }

    if range.length == 0 {
        range.length = (range.in_st_size - range.in_offset) as u64;
    }

    if range.in_offset > range.in_st_size {
        let mut msg = range.in_filename.to_vec();
        msg.extend_from_slice(
            format!(
                " offset {} is beyond file size of {}",
                range.in_offset, range.in_st_size
            )
            .as_bytes(),
        );
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return Err(());
    }

    let mut remaining = range.length;
    while remaining > 0 {
        let chunk = remaining.min(usize::MAX as u64) as usize;
        if verbose {
            let mut line = Vec::from(&b"copy_file_range "[..]);
            line.extend_from_slice(range.in_filename);
            line.extend_from_slice(b" to ");
            line.extend_from_slice(range.out_filename);
            line.extend_from_slice(
                format!(" {}:{}:{chunk}\n", range.in_offset, range.out_offset).as_bytes(),
            );
            let _ = write_stdout_checked(sys, program_name, &line, 1);
        }
        let copied = match sys.copy_file_range_fd(
            range.in_fd,
            &mut range.in_offset,
            range.out_fd,
            &mut range.out_offset,
            chunk,
        ) {
            Ok(n) => n,
            Err(errno) => {
                let mut msg = format!(
                    "failed to copy range {}:{}:{} from ",
                    range.in_offset, range.out_offset, range.length
                )
                .into_bytes();
                msg.extend_from_slice(range.in_filename);
                msg.extend_from_slice(b" to ");
                msg.extend_from_slice(range.out_filename);
                msg.extend_from_slice(format!(" with {remaining} remaining: ").as_bytes());
                append_strerror(&mut msg, errno);
                msg.push(b'\n');
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                return Err(());
            }
        };
        if copied == 0 {
            break;
        }
        remaining -= copied as u64;
    }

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

    let mut verbose = false;
    let mut range_files: Vec<&[u8]> = Vec::new();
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
                x if x == b'r' as i32 => {
                    if let Some(p) = arg {
                        range_files.push(p);
                    }
                }
                _ => {}
            },
        }
    }

    if parsed.operands.len() < 2 || (parsed.operands.len() == 2 && range_files.is_empty()) {
        emit_stderr(sys, &format_ul_warnx(program_name, b"too few arguments"));
        return 1;
    }

    let in_filename = parsed.operands[0];
    let out_filename = parsed.operands[1];

    let in_fd = match sys.open_file_read(in_filename) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open source "[..]);
            msg.extend_from_slice(in_filename);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };
    let in_st_size = match sys.fstat_fd(in_fd) {
        Ok(st) => st.size,
        Err(errno) => {
            let _ = sys.close_fd(in_fd);
            let mut msg = Vec::from(&b"cannot determine size of source file "[..]);
            msg.extend_from_slice(in_filename);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };
    let out_fd = match sys.open_create_mode(out_filename, 0o666, false, false) {
        Ok(fd) => fd,
        Err(errno) => {
            let _ = sys.close_fd(in_fd);
            let mut msg = Vec::from(&b"cannot open destination "[..]);
            msg.extend_from_slice(out_filename);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let mut range = RangeItem {
        in_filename,
        out_filename,
        in_st_size,
        in_fd,
        out_fd,
        in_offset: 0,
        out_offset: 0,
        length: 0,
    };

    for &rf in &range_files {
        let content = match sys.read_file(rf) {
            Ok(d) => d,
            Err(errno) => {
                let _ = sys.close_fd(in_fd);
                let _ = sys.close_fd(out_fd);
                let mut msg = Vec::from(&b"cannot open range file "[..]);
                msg.extend_from_slice(rf);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        };
        if !content.is_empty() {
            let trimmed_eof = content.strip_suffix(b"\n").unwrap_or(&content);
            for raw_line in trimmed_eof.split(|&b| b == b'\n') {
                let mut line = raw_line;
                while let Some(&b) = line.first() {
                    if b.is_ascii_whitespace() {
                        line = &line[1..];
                    } else {
                        break;
                    }
                }
                while let Some(&b) = line.last() {
                    if b.is_ascii_whitespace() {
                        line = &line[..line.len() - 1];
                    } else {
                        break;
                    }
                }
                if line.is_empty() {
                    let _ = sys.close_fd(in_fd);
                    let _ = sys.close_fd(out_fd);
                    let mut msg = Vec::from(&b"Empty line in range file "[..]);
                    msg.extend_from_slice(rf);
                    msg.extend_from_slice(b" is not allowed");
                    emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                    return 1;
                }
                if handle_range(program_name, line, &mut range, verbose, sys).is_err() {
                    let _ = sys.close_fd(in_fd);
                    let _ = sys.close_fd(out_fd);
                    return 1;
                }
            }
        }
    }

    for &rarg in &parsed.operands[2..] {
        if handle_range(program_name, rarg, &mut range, verbose, sys).is_err() {
            let _ = sys.close_fd(in_fd);
            let _ = sys.close_fd(out_fd);
            return 1;
        }
    }

    let _ = sys.close_fd(in_fd);
    let _ = sys.close_fd(out_fd);
    0
}
