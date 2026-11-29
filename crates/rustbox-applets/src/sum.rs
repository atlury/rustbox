// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape;
use rustbox_core::sum::{bsd_sum, format_bsd_line, format_sysv_line, sysv_sum};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec {
        long: "",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "sysv",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Print or check BSD (16-bit) checksums.\n",
            "Legacy interface to the cksum(1) utility.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n",
            "  -r\n",
            "         use BSD sum algorithm (the default), use 1K blocks\n",
            "  -s, --sysv\n",
            "         use System V sum algorithm, use 512 bytes blocks\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "sum");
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

    let mut sysv_mode = false;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'r' as i32 => sysv_mode = false,
            OptEvent::Option { val, .. } if val == b's' as i32 => sysv_mode = true,
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("sum", &["Kayvan Aghaiepour", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    let has_args = !parsed.operands.is_empty();
    let files: Vec<&[u8]> = if has_args {
        parsed.operands
    } else {
        alloc::vec![b"-".as_slice()]
    };

    let mut ok = true;
    for file in files {
        match read_input_or_stdin(file, sys) {
            Ok(data) => {
                let display = if has_args { Some(file) } else { None };
                let line = if sysv_mode {
                    let (ck, len) = sysv_sum(&data);
                    format_sysv_line(ck, len, display)
                } else {
                    let (ck, len) = bsd_sum(&data);
                    format_bsd_line(ck, len, display)
                };
                if let Err(code) = write_stdout_checked(sys, program_name, &line, 1) {
                    return code;
                }
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(file, locale)),
                );
                ok = false;
            }
        }
    }
    if ok { 0 } else { 1 }
}
