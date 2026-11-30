// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::util_linux::{format_ul_version, parse_ul_s32_or_err};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("pg");
    format!(
        "\nUsage:\n {prog} [options] [+line] [+/pattern/] [files]\n\n\
         Browse pagewise through text files.\n\n\
         Options:\n \
         -number      lines per page\n \
         -c           clear screen before displaying\n \
         -e           do not pause at end of a file\n \
         -f           do not split long lines\n \
         -n           terminate command with new line\n \
         -p <prompt>  specify prompt\n \
         -r           disallow shell escape\n \
         -s           print messages to stdout\n \
         +number      start at the given line\n \
         +/pattern/   start at the line containing pattern\n\n \
         -h, --help     display this help\n \
         -V, --version  display version\n\n\
         For more details see pg(1).\n",
        prog = prog
    )
    .into_bytes()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("pg");
    let mut sflag = false;
    let mut i = 0usize;
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut end_opts = false;

    while i < args.len() {
        let arg = args[i];
        if !end_opts && arg == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && arg == b"--help" {
            let h = help_text(program_name);
            return match write_stdout_checked(sys, program_name, &h, 1) {
                Ok(()) => 0,
                Err(c) => c,
            };
        }
        if !end_opts && arg == b"--version" {
            let v = format_ul_version(program_name);
            return match write_stdout_checked(sys, program_name, &v, 1) {
                Ok(()) => 0,
                Err(c) => c,
            };
        }
        if !end_opts && arg.starts_with(b"-") && arg.len() > 1 {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                match c {
                    b'0'..=b'9' => {
                        if let Err(e) = parse_ul_s32_or_err(
                            program_name,
                            &arg[j..],
                            b"failed to parse number of lines per page",
                        ) {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                        break;
                    }
                    b'h' => {
                        let h = help_text(program_name);
                        return match write_stdout_checked(sys, program_name, &h, 1) {
                            Ok(()) => 0,
                            Err(code) => code,
                        };
                    }
                    b'V' => {
                        let v = format_ul_version(program_name);
                        return match write_stdout_checked(sys, program_name, &v, 1) {
                            Ok(()) => 0,
                            Err(code) => code,
                        };
                    }
                    b'c' | b'e' | b'f' | b'n' | b'r' => {}
                    b's' => sflag = true,
                    b'p' => {
                        if j + 1 < arg.len() {
                            break;
                        } else if i + 1 < args.len() {
                            i += 1;
                            break;
                        } else {
                            emit_stderr(
                                sys,
                                format!("{prog}: option requires an argument -- p\n").as_bytes(),
                            );
                            return 1;
                        }
                    }
                    _ => {
                        emit_stderr(
                            sys,
                            format!("{prog}: invalid option -- '{}'\n", char::from(c)).as_bytes(),
                        );
                        return 1;
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        if !end_opts && arg.starts_with(b"+") {
            if arg.len() == 1 {
                emit_stderr(sys, format!("{prog}: option requires an argument -- +\n").as_bytes());
                return 1;
            }
            if arg[1].is_ascii_digit() {
                if let Err(e) = parse_ul_s32_or_err(
                    program_name,
                    &arg[1..],
                    b"failed to parse number of lines per page",
                ) {
                    emit_stderr(sys, &e);
                    return 1;
                }
                i += 1;
                continue;
            }
            if arg[1] == b'/' {
                i += 1;
                continue;
            }
            emit_stderr(
                sys,
                format!("{prog}: invalid option -- {}\n", String::from_utf8_lossy(arg)).as_bytes(),
            );
            return 1;
        }
        end_opts = true;
        operands.push(arg);
        i += 1;
    }

    let mut status = 0;
    if operands.is_empty() {
        let mut buf = [0u8; 4096];
        loop {
            match sys.read_stdin(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(c) = write_stdout_checked(sys, program_name, &buf[..n], 1) {
                        return c;
                    }
                }
                Err(_) => break,
            }
        }
        return 0;
    }

    let multi = operands.len() > 1;
    for (idx, &file) in operands.iter().enumerate() {
        if idx > 0 && multi {
            let hdr = format!("(Next file: {})\n", String::from_utf8_lossy(file));
            if sflag {
                let _ = write_stdout_checked(sys, program_name, hdr.as_bytes(), 1);
            } else {
                emit_stderr(sys, hdr.as_bytes());
            }
        }
        if file == b"-" {
            let mut buf = [0u8; 4096];
            loop {
                match sys.read_stdin(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(c) = write_stdout_checked(sys, program_name, &buf[..n], 1) {
                            return c;
                        }
                    }
                    Err(_) => break,
                }
            }
            continue;
        }
        let fd = match sys.open_file_read(file) {
            Ok(f) => f,
            Err(e) => {
                let mut m = Vec::from(&b"cannot open "[..]);
                m.extend_from_slice(file);
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                status += 1;
                continue;
            }
        };
        let mut buf = [0u8; 4096];
        loop {
            match sys.read_fd(fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(c) = write_stdout_checked(sys, program_name, &buf[..n], 1) {
                        let _ = sys.close_fd(fd);
                        return c;
                    }
                }
                Err(_) => {
                    status += 1;
                    break;
                }
            }
        }
        let _ = sys.close_fd(fd);
    }

    status.min(255)
}
