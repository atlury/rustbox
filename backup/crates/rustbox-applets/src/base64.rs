// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::base64::{self, Base64Decoder};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, read_input_or_stdin, write_stdout_checked};

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec::flag("decode", b'd'),
    OptSpec::flag("ignore-garbage", b'i'),
    OptSpec::req("wrap", b'w'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" [OPTION]... [FILE]\nBase64 encode or decode FILE, or standard input, to standard output.\n\n",
        b"With no FILE, or when FILE is -, read standard input.\n\n",
        b"Mandatory arguments to long options are mandatory for short options too.\n",
        b"  -d, --decode          decode data\n",
        b"  -i, --ignore-garbage  when decoding, ignore non-alphabet characters\n",
        b"  -w, --wrap=COLS       wrap encoded lines after COLS character (default 76).\n",
        b"                        Use 0 to disable line wrapping\n",
        HELP_OPTION_DESCRIPTION,
        VERSION_OPTION_DESCRIPTION,
    );
    append_ancillary_info(&mut out, "base64");
    out
}

fn parse_wrap_cols(arg: &[u8]) -> Option<usize> {
    let rest = arg.trim_ascii_start();
    if rest.is_empty() || rest[0] == b'-' {
        return None;
    }
    let rest = rest.strip_prefix(b"+").unwrap_or(rest);
    if rest.is_empty() || !rest.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in rest {
        match acc.checked_mul(10).and_then(|v| v.checked_add(i64::from(b - b'0'))) {
            Some(next) => acc = next,
            None => return Some(0),
        }
    }
    Some(usize::try_from(acc).unwrap_or(0))
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys
    );

    let mut decode = false;
    let mut ignore_garbage = false;
    let mut wrap_col: usize = 76;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'd' as i32 => decode = true,
            OptEvent::Option { val, .. } if val == b'i' as i32 => ignore_garbage = true,
            OptEvent::Option { val, arg } if val == b'w' as i32 => {
                let val_bytes = arg.unwrap_or_default();
                let Some(cols) = parse_wrap_cols(val_bytes) else {
                    let mut msg = Vec::from(&b"invalid wrap size: "[..]);
                    msg.extend_from_slice(&quote_locale(val_bytes, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                wrap_col = cols;
            }
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("base64", &["Simon Josefsson"]),
                    1,
                );
            }
            _ => {}
        }
    }

    if parsed.operands.len() > 1 {
        emit_stderr(sys, &format_extra_operand(program_name, parsed.operands[1], locale));
        return 1;
    }

    let infile = parsed.operands.first().copied().unwrap_or(b"-");
    let input = match read_input_or_stdin(infile, sys) {
        Ok(data) => data,
        Err(errno) => {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), &quote_shell_escape(infile, locale)),
            );
            return 1;
        }
    };

    if decode {
        let mut decoded = Vec::new();
        let mut decoder = Base64Decoder::new();
        let ok = decoder.feed(&input, ignore_garbage, &mut decoded) && decoder.finalize(&mut decoded);
        if !decoded.is_empty() && let Err(code) = write_stdout_checked(sys, program_name, &decoded, 1) {
            return code;
        }
        if !ok {
            emit_stderr(sys, &format_error(program_name, None, b"invalid input"));
            return 1;
        }
        0
    } else {
        let encoded = base64::encode_raw(&input);
        let mut out = Vec::with_capacity(encoded.len() + encoded.len() / 64 + 2);
        let mut col = 0usize;
        base64::wrap_encoded(&encoded, wrap_col, &mut col, &mut out);
        if wrap_col > 0 && col > 0 {
            out.push(b'\n');
        }
        if !out.is_empty() && let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
        0
    }
}
