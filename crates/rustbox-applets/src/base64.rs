// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::base32::{self, Base32Decoder};
use rustbox_core::base64::{self, Base64Decoder};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BaseVariant {
    Base32,
    Base64,
}

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec {
        long: "decode",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "ignore-garbage",
        short: Some(b'i'),
        arg_kind: OptArgKind::None,
        val: b'i' as i32,
    },
    OptSpec {
        long: "wrap",
        short: Some(b'w'),
        arg_kind: OptArgKind::Required,
        val: b'w' as i32,
    },
];

fn help_text(variant: BaseVariant, program_name: &[u8]) -> Vec<u8> {
    let (title, prog_str) = match variant {
        BaseVariant::Base32 => ("Base32", "base32"),
        BaseVariant::Base64 => ("Base64", "base64"),
    };
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [FILE]\n");
    out.extend_from_slice(title.as_bytes());
    out.extend_from_slice(
        concat!(
            " encode or decode FILE, or standard input, to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -d, --decode\n",
            "         decode data\n",
            "  -i, --ignore-garbage\n",
            "         when decoding, ignore non-alphabet characters\n",
            "  -w, --wrap=COLS\n",
            "         wrap encoded lines after COLS character (default 76).\n",
            "         Use 0 to disable line wrapping\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nThe data are encoded as described for the ");
    out.extend_from_slice(prog_str.as_bytes());
    out.extend_from_slice(b" alphabet in RFC 4648.\nWhen decoding, the input may contain newlines in addition to the bytes of\nthe formal ");
    out.extend_from_slice(prog_str.as_bytes());
    out.extend_from_slice(b" alphabet.  Use --ignore-garbage to attempt to recover\nfrom any other non-alphabet bytes in the encoded stream.\n");
    append_ancillary_info(&mut out, prog_str);
    out
}

pub(crate) fn parse_wrap_cols(arg: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < arg.len() && arg[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &arg[i..];
    if rest.is_empty() || rest[0] == b'-' {
        return None;
    }
    let rest = rest.strip_prefix(b"+").unwrap_or(rest);
    if rest.is_empty() || !rest[0].is_ascii_digit() {
        return None;
    }
    let mut overflow = false;
    let mut acc: i64 = 0;
    for &b in rest {
        if !b.is_ascii_digit() {
            return None;
        }
        match acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(i64::from(b - b'0')))
        {
            Some(next) => acc = next,
            None => overflow = true,
        }
    }
    if overflow {
        Some(0)
    } else {
        Some(usize::try_from(acc).unwrap_or(0))
    }
}

pub(crate) fn run_base_variant(
    variant: BaseVariant,
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> i32 {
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

    let mut decode = false;
    let mut ignore_garbage = false;
    let mut wrap_col: usize = 76;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'd' as i32 => {
                decode = true;
            }
            OptEvent::Option { val, .. } if val == b'i' as i32 => {
                ignore_garbage = true;
            }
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
                let text = help_text(variant, program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let prog_str = match variant {
                    BaseVariant::Base32 => "base32",
                    BaseVariant::Base64 => "base64",
                };
                let text = format_version(prog_str, &["Simon Josefsson"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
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
        let ok = match variant {
            BaseVariant::Base32 => {
                let mut decoder = Base32Decoder::new();
                decoder.feed(&input, ignore_garbage, &mut decoded)
                    && decoder.finalize(&mut decoded)
            }
            BaseVariant::Base64 => {
                let mut decoder = Base64Decoder::new();
                decoder.feed(&input, ignore_garbage, &mut decoded)
                    && decoder.finalize(&mut decoded)
            }
        };
        if !decoded.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &decoded, 1) {
                return code;
            }
        }
        if !ok {
            emit_stderr(sys, &format_error(program_name, None, b"invalid input"));
            return 1;
        }
        0
    } else {
        let encoded = match variant {
            BaseVariant::Base32 => base32::encode_raw(&input),
            BaseVariant::Base64 => base64::encode_raw(&input),
        };
        let mut out = Vec::with_capacity(encoded.len() + encoded.len() / 64 + 2);
        let mut col = 0usize;
        base64::wrap_encoded(&encoded, wrap_col, &mut col, &mut out);
        if wrap_col > 0 && col > 0 {
            out.push(b'\n');
        }
        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
        }
        0
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_base_variant(BaseVariant::Base64, program_name, args, sys)
}
