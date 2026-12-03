// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_version_authors,
};
use rustbox_core::factor::{factorize, format_factors_line, parse_factor_decimal};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const AUTHORS: &[Author] = &[
    Author {
        ascii: "Paul Rubin",
        utf8: "Paul Rubin",
    },
    Author {
        ascii: "Torbjorn Granlund",
        utf8: "Torbjörn Granlund",
    },
    Author {
        ascii: "Niels Moller",
        utf8: "Niels Möller",
    },
];

const DEV_DEBUG_VAL: i32 = 128;

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec {
        long: "exponents",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "-debug",
        short: None,
        arg_kind: OptArgKind::None,
        val: DEV_DEBUG_VAL,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION] [NUMBER]...\n",
            "Print the prime factors of each specified integer NUMBER.  If none\n",
            "are specified on the command line, read them from standard input.\n\n",
            "  -h, --exponents\n",
            "         print repeated factors in form p^e unless e is 1\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "factor");
    out
}

fn process_token(
    tok: &[u8],
    exponents: bool,
    program_name: &[u8],
    locale: rustbox_core::locale::LocaleKind,
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
) -> bool {
    let Some(n) = parse_factor_decimal(tok) else {
        let mut msg = quote_locale(tok, locale);
        msg.extend_from_slice(b" is not a valid positive integer");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    };
    let factors = factorize(&n);
    format_factors_line(&n, &factors, exponents, out);
    true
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

    let mut exponents = false;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                exponents = true;
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors("factor", AUTHORS, locale);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    let mut out = Vec::new();
    let mut ok = true;

    if parsed.operands.is_empty() {
        let mut chunk = [0u8; 4096];
        let mut tok_buf: Vec<u8> = Vec::new();
        loop {
            let n = match sys.read_stdin(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"error reading input"));
                    return 1;
                }
            };
            for &b in &chunk[..n] {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                    if !tok_buf.is_empty() {
                        let c_tok = tok_buf.split(|&x| x == 0).next().unwrap_or(&tok_buf);
                        if !process_token(c_tok, exponents, program_name, locale, sys, &mut out) {
                            ok = false;
                        }
                        tok_buf.clear();
                        if out.len() >= 4096 {
                            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                                return code;
                            }
                            out.clear();
                        }
                    }
                } else {
                    tok_buf.push(b);
                }
            }
            if !out.is_empty() {
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
                out.clear();
            }
        }
        if !tok_buf.is_empty() {
            let c_tok = tok_buf.split(|&x| x == 0).next().unwrap_or(&tok_buf);
            if !process_token(c_tok, exponents, program_name, locale, sys, &mut out) {
                ok = false;
            }
        }
    } else {
        for &op in &parsed.operands {
            if !process_token(op, exponents, program_name, locale, sys, &mut out) {
                ok = false;
            }
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }

    if ok { 0 } else { 1 }
}
