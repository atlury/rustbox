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

// Verbatim summary output of `less --help` (less 710).
const LESS_HELP: &[u8] = include_bytes!("less_help.txt");

use crate::common::read_stdin_lossy as read_stdin_all;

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
                push_bytes!(msg, b"There is no ", a, b" option (\"less --help\" for help)\n");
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
                    push_bytes!(msg, path, b": ");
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
