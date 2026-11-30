// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::util_linux::{format_ul_version, format_ul_warn};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked};

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec {
        long: "zero",
        short: Some(b'0'),
        arg_kind: OptArgKind::None,
        val: b'0' as i32,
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
        b" [options] [<file> ...]\n\nReverse lines characterwise.\n\nOptions:\n -0, --zero     use the NUL byte as line separator\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see rev(1).\n",
    );
    out
}

pub fn reverse_lines(data: &[u8], sep: u8, utf8: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut start = 0usize;
    while start < data.len() {
        let (end, has_sep) = match data[start..].iter().position(|&b| b == sep) {
            Some(rel) => (start + rel, true),
            None => (data.len(), false),
        };
        let slice = &data[start..end];
        if !utf8 {
            out.extend(slice.iter().rev().copied());
        } else {
            let mut spans: Vec<(usize, usize)> = Vec::new();
            let mut p = 0usize;
            while p < slice.len() {
                if let Some((_, len)) = decode_utf8_char(&slice[p..]) {
                    spans.push((p, p + len));
                    p += len;
                } else {
                    spans.push((p, p + 1));
                    p += 1;
                }
            }
            for &(s, e) in spans.iter().rev() {
                out.extend_from_slice(&slice[s..e]);
            }
        }
        if has_sep {
            out.push(sep);
            start = end + 1;
        } else {
            break;
        }
    }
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

    let mut sep = b'\n';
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
            OptEvent::Option { val, .. } if val == b'0' as i32 => sep = b'\0',
            OptEvent::Option { .. } => {}
        }
    }

    let utf8 = locale == LocaleKind::Utf8;
    let mut rval = 0i32;
    if parsed.operands.is_empty() {
        match read_input_or_stdin(b"-", sys) {
            Ok(data) => {
                let out = reverse_lines(&data, sep, utf8);
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
            }
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"stdin", errno));
                return 1;
            }
        }
        return 0;
    }

    for &file in &parsed.operands {
        match sys.read_file(file) {
            Ok(data) => {
                let out = reverse_lines(&data, sep, utf8);
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(file);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                rval = 1;
            }
        }
    }

    rval
}
