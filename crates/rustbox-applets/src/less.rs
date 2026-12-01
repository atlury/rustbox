// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, write_stdout_checked};

const LESS_VERSION: &[u8] = b"\
less 710 (POSIX regular expressions)
Copyright (C) 1984-2026  Mark Nudelman

less comes with NO WARRANTY, to the extent permitted by law.
For information about the terms of redistribution,
see the file named README in the less distribution.
Home page: https://greenwoodsoftware.com/less
";

const LESSECHO_VERSION: &[u8] = b"1.15\n";

const LESSECHO_USAGE: &[u8] =
    b"usage: lessecho [-ox] [-cx] [-pn] [-dn] [-mx] [-nn] [-ex] [-fn] [-a] file ...\n";

// Verbatim summary output of `less --help` (less 710).
const LESS_HELP: &[u8] = include_bytes!("less_help.txt");

fn read_stdin_all(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

pub fn run_less(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut files: Vec<&[u8]> = Vec::new();
    let mut end_of_opts = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i];
        if !end_of_opts && a == b"--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if !end_of_opts && a == b"--version" {
            return match write_stdout_checked(sys, program_name, LESS_VERSION, 1) {
                Ok(()) => 0,
                Err(c) => c,
            };
        }
        if !end_of_opts && a == b"--help" {
            return match write_stdout_checked(sys, program_name, LESS_HELP, 1) {
                Ok(()) => 0,
                Err(c) => c,
            };
        }
        if !end_of_opts && a.starts_with(b"--") {
            let valid_long = matches!(
                a,
                b"--quit-at-eof"
                    | b"--QUIT-AT-EOF"
                    | b"--squeeze-blank-lines"
                    | b"--chop-long-lines"
                    | b"--quit-if-one-screen"
                    | b"--no-init"
                    | b"--raw-control-chars"
                    | b"--RAW-CONTROL-CHARS"
                    | b"--ignore-case"
                    | b"--IGNORE-CASE"
                    | b"--LINE-NUMBERS"
                    | b"--quiet"
                    | b"--QUIET"
                    | b"--silent"
                    | b"--SILENT"
                    | b"--dumb"
                    | b"--force"
                    | b"--show-preproc-error"
                    | b"--show-preproc-errors"
            ) || a.starts_with(b"--pattern=");
            if !valid_long {
                let mut msg = Vec::new();
                msg.extend_from_slice(b"There is no ");
                msg.extend_from_slice(a);
                msg.extend_from_slice(b" option (\"less --help\" for help)\n");
                emit_stderr(sys, &msg);
                return 0;
            }
            i += 1;
            continue;
        }
        if !end_of_opts && a.len() > 1 && a[0] == b'-' {
            let mut j = 1usize;
            while j < a.len() {
                match a[j] {
                    b'V' => {
                        return match write_stdout_checked(sys, program_name, LESS_VERSION, 1) {
                            Ok(()) => 0,
                            Err(c) => c,
                        };
                    }
                    b'?' => {
                        return match write_stdout_checked(sys, program_name, LESS_HELP, 1) {
                            Ok(()) => 0,
                            Err(c) => c,
                        };
                    }
                    b'p' | b'P' | b'x' | b'z' | b'b' | b'h' | b'j' | b'k' | b'o' | b'O' | b't'
                    | b'T' | b'y' => {
                        if j + 1 >= a.len() && i + 1 < args.len() {
                            i += 1;
                        }
                        break;
                    }
                    b's' | b'S' | b'F' | b'X' | b'e' | b'E' | b'i' | b'I' | b'N' | b'q' | b'Q'
                    | b'r' | b'R' | b'c' | b'd' | b'f' | b'g' | b'G' | b'L' | b'm' | b'M' | b'n'
                    | b'u' | b'U' | b'w' | b'W' | b'~' | b'a' | b'A' | b'B' | b'J' | b'K' => {
                        j += 1;
                    }
                    other => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(b"There is no ");
                        msg.push(other);
                        msg.extend_from_slice(b" option (\"less --help\" for help)\n");
                        emit_stderr(sys, &msg);
                        return 0;
                    }
                }
            }
            i += 1;
            continue;
        }
        if !end_of_opts && a.starts_with(b"+") {
            if a == b"+" && i + 1 < args.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        files.push(a);
        i += 1;
    }

    if files.is_empty() {
        let data = read_stdin_all(sys);
        if let Err(c) = write_stdout_checked(sys, program_name, &data, 1) {
            return c;
        }
        return finish_stdout(sys, program_name, 0, 1);
    }

    let mut exit_code = 0;
    for path in files {
        if path == b"-" {
            let data = read_stdin_all(sys);
            if let Err(c) = write_stdout_checked(sys, program_name, &data, 1) {
                return c;
            }
        } else {
            match sys.read_file(path) {
                Ok(data) => {
                    if let Err(c) = write_stdout_checked(sys, program_name, &data, 1) {
                        return c;
                    }
                }
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(path);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    exit_code = 1;
                }
            }
        }
    }
    finish_stdout(sys, program_name, exit_code, 1)
}

fn parse_lessecho_num(s: &[u8]) -> Option<u8> {
    let text = core::str::from_utf8(s).ok()?;
    let val = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else if let Some(oct) = text.strip_prefix('0') {
        if oct.is_empty() {
            0
        } else {
            u32::from_str_radix(oct, 8).ok()?
        }
    } else {
        text.parse::<u32>().ok()?
    };
    u8::try_from(val).ok()
}

pub fn run_lessecho(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut open_q = b'"';
    let mut close_q = b'"';
    let mut esc_ch: Option<u8> = Some(b'\\');
    let mut quote_all = false;
    let mut meta: Vec<u8> = Vec::new();
    let mut files: Vec<&[u8]> = Vec::new();
    let mut end_opts = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !end_opts && a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a == b"--version" {
            return match write_stdout_checked(sys, program_name, LESSECHO_VERSION, 1) {
                Ok(()) => 0,
                Err(c) => c,
            };
        }
        if !end_opts && (a == b"-?" || a == b"--help") {
            emit_stderr(sys, LESSECHO_USAGE);
            return 0;
        }
        if !end_opts && a == b"-a" {
            quote_all = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with(b"--") {
            emit_stderr(sys, b"Invalid option after --\n");
            return 1;
        }
        if !end_opts && a.len() >= 2 && a[0] == b'-' {
            let opt = a[1];
            let val_bytes = if a.len() > 2 {
                &a[2..]
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                emit_stderr(sys, LESSECHO_USAGE);
                return 1;
            };
            match opt {
                b'o' => {
                    if let Some(&c) = val_bytes.first() {
                        open_q = c;
                    }
                }
                b'c' => {
                    if let Some(&c) = val_bytes.first() {
                        close_q = c;
                    }
                }
                b'p' => {
                    if let Some(c) = parse_lessecho_num(val_bytes) {
                        open_q = c;
                    }
                }
                b'd' => {
                    if let Some(c) = parse_lessecho_num(val_bytes) {
                        close_q = c;
                    }
                }
                b'm' => {
                    for &c in val_bytes {
                        meta.push(c);
                    }
                }
                b'n' => {
                    if let Some(c) = parse_lessecho_num(val_bytes) {
                        meta.push(c);
                    }
                }
                b'e' => {
                    if val_bytes.first() == Some(&b'-') {
                        esc_ch = None;
                    } else if let Some(&c) = val_bytes.first() {
                        esc_ch = Some(c);
                    }
                }
                b'f' => {
                    if let Some(c) = parse_lessecho_num(val_bytes) {
                        let _ = c;
                    }
                }
                _ => {
                    emit_stderr(sys, LESSECHO_USAGE);
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        files.push(a);
        i += 1;
    }

    let mut out = Vec::new();
    for (idx, &arg) in files.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        let has_meta = arg.iter().any(|b| meta.contains(b));
        let needs_quote = quote_all || (has_meta && esc_ch.is_none());
        if needs_quote {
            out.push(open_q);
            for &b in arg {
                if let Some(esc) = esc_ch {
                    if b == open_q || b == close_q || b == esc || meta.contains(&b) {
                        out.push(esc);
                    }
                }
                out.push(b);
            }
            out.push(close_q);
        } else if has_meta {
            for &b in arg {
                if let Some(esc) = esc_ch {
                    if meta.contains(&b) || b == esc {
                        out.push(esc);
                    }
                }
                out.push(b);
            }
        } else {
            out.extend_from_slice(arg);
        }
    }
    out.push(b'\n');
    if let Err(c) = write_stdout_checked(sys, program_name, &out, 1) {
        return c;
    }
    finish_stdout(sys, program_name, 0, 1)
}
