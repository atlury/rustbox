// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::basenc_codec::{BasencMode, decode, encode_raw, wrap_encoded};
use rustbox_core::diag::{
    append_try_help, format_error, format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::Sys;

use crate::base64::parse_wrap_cols;
use crate::common::{
    InputReader, current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin,
    write_stdout_checked,
};

const BASE64_VAL: i32 = 256;
const BASE64URL_VAL: i32 = 257;
const BASE58_VAL: i32 = 258;
const BASE32_VAL: i32 = 259;
const BASE32HEX_VAL: i32 = 260;
const BASE16_VAL: i32 = 261;
const BASE2MSBF_VAL: i32 = 262;
const BASE2LSBF_VAL: i32 = 263;
const Z85_VAL: i32 = 264;

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec { long: "base64", short: None, arg_kind: OptArgKind::None, val: BASE64_VAL },
    OptSpec { long: "base64url", short: None, arg_kind: OptArgKind::None, val: BASE64URL_VAL },
    OptSpec { long: "base58", short: None, arg_kind: OptArgKind::None, val: BASE58_VAL },
    OptSpec { long: "base32", short: None, arg_kind: OptArgKind::None, val: BASE32_VAL },
    OptSpec { long: "base32hex", short: None, arg_kind: OptArgKind::None, val: BASE32HEX_VAL },
    OptSpec { long: "base16", short: None, arg_kind: OptArgKind::None, val: BASE16_VAL },
    OptSpec { long: "base2msbf", short: None, arg_kind: OptArgKind::None, val: BASE2MSBF_VAL },
    OptSpec { long: "base2lsbf", short: None, arg_kind: OptArgKind::None, val: BASE2LSBF_VAL },
    OptSpec { long: "z85", short: None, arg_kind: OptArgKind::None, val: Z85_VAL },
    OptSpec { long: "decode", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "ignore-garbage", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "wrap", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]\n",
            "basenc encode or decode FILE, or standard input, to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "      --base64\n",
            "         same as base64(1) program (RFC4648 section 4)\n",
            "      --base64url\n",
            "         file- and url-safe base64 (RFC4648 section 5)\n",
            "      --base58\n",
            "         visually unambiguous base58 encoding\n",
            "      --base32\n",
            "         same as base32(1) program (RFC4648 section 6)\n",
            "      --base32hex\n",
            "         extended hex alphabet base32 (RFC4648 section 7)\n",
            "      --base16\n",
            "         hex encoding (RFC4648 section 8)\n",
            "      --base2msbf\n",
            "         bit string with most significant bit (msb) first\n",
            "      --base2lsbf\n",
            "         bit string with least significant bit (lsb) first\n",
            "  -d, --decode\n",
            "         decode data\n",
            "  -i, --ignore-garbage\n",
            "         when decoding, ignore non-alphabet characters\n",
            "  -w, --wrap=COLS\n",
            "         wrap encoded lines after COLS character (default 76).\n",
            "         Use 0 to disable line wrapping\n",
            "      --z85\n",
            "         ascii85-like encoding (ZeroMQ spec:32/Z85);\n",
            "         when encoding, input length must be a multiple of 4;\n",
            "         when decoding, input length must be a multiple of 5\n",
            "      --help\n",
            "         display this help and exit\n",
            "      --version\n",
            "         output version information and exit\n\n",
            "When decoding, the input may contain newlines in addition to the bytes of\n",
            "the formal alphabet.  Use --ignore-garbage to attempt to recover\n",
            "from any other non-alphabet bytes in the encoded stream.\n\n",
            "Report bugs to: <bug-coreutils@gnu.org>.\n",
            "GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n",
            "General help using GNU software: <https://www.gnu.org/gethelp/>\n",
            "Full documentation <https://www.gnu.org/software/coreutils/basenc>\n",
            "or available locally via: info '(coreutils) basenc invocation'\n",
        )
        .as_bytes(),
    );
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

    let mut mode: Option<BasencMode> = None;
    let mut do_decode = false;
    let mut ignore_garbage = false;
    let mut wrap_col: usize = 76;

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
                let text = format_version("basenc", &["Simon Josefsson", "Assaf Gordon"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                BASE64_VAL => mode = Some(BasencMode::Base64),
                BASE64URL_VAL => mode = Some(BasencMode::Base64Url),
                BASE58_VAL => mode = Some(BasencMode::Base58),
                BASE32_VAL => mode = Some(BasencMode::Base32),
                BASE32HEX_VAL => mode = Some(BasencMode::Base32Hex),
                BASE16_VAL => mode = Some(BasencMode::Base16),
                BASE2MSBF_VAL => mode = Some(BasencMode::Base2Msbf),
                BASE2LSBF_VAL => mode = Some(BasencMode::Base2Lsbf),
                Z85_VAL => mode = Some(BasencMode::Z85),
                x if x == b'd' as i32 => do_decode = true,
                x if x == b'i' as i32 => ignore_garbage = true,
                x if x == b'w' as i32 => {
                    let val_bytes = arg.unwrap_or_default();
                    let Some(cols) = parse_wrap_cols(val_bytes) else {
                        let mut msg = Vec::from(&b"invalid wrap size: "[..]);
                        msg.extend_from_slice(&quote_locale(val_bytes, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    wrap_col = cols;
                }
                _ => {}
            },
        }
    }

    let Some(mode) = mode else {
        let mut err = format_error(program_name, None, b"missing encoding type");
        append_try_help(&mut err, program_name);
        emit_stderr(sys, &err);
        return 1;
    };

    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
        return 1;
    }

    let infile = parsed.operands.first().copied().unwrap_or(b"-");
    if do_decode {
        let input = match read_input_or_stdin(infile, sys) {
            Ok(data) => data,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(infile, locale)),
                );
                return 1;
            }
        };
        let (decoded, ok) = decode(mode, &input, ignore_garbage);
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
    } else if mode == BasencMode::Base58 {
        let input = match read_input_or_stdin(infile, sys) {
            Ok(data) => data,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(infile, locale)),
                );
                return 1;
            }
        };
        let encoded = encode_raw(mode, &input).unwrap_or_else(|p| p);
        let out = wrap_encoded(&encoded, wrap_col);
        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
        }
        0
    } else {
        let mut reader = match InputReader::open(infile, sys) {
            Ok(r) => r,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(infile, locale)),
                );
                return 1;
            }
        };
        const ENC_BLOCK: usize = 30720;
        let mut pending = Vec::with_capacity(ENC_BLOCK);
        let mut read_buf = [0u8; 8192];
        let mut out_buf = Vec::with_capacity(65536);
        let mut col_pos = 0usize;
        let push_wrapped = |dst: &mut Vec<u8>, src: &[u8], col: &mut usize| {
            if wrap_col == 0 {
                dst.extend_from_slice(src);
                return;
            }
            for &b in src {
                dst.push(b);
                *col += 1;
                if *col == wrap_col {
                    dst.push(b'\n');
                    *col = 0;
                }
            }
        };

        loop {
            match reader.read_chunk(&mut read_buf, sys) {
                Ok(0) => break,
                Ok(n) => {
                    pending.extend_from_slice(&read_buf[..n]);
                    while pending.len() >= ENC_BLOCK {
                        let tail = pending.split_off(ENC_BLOCK);
                        let enc = encode_raw(mode, &pending).unwrap_or_else(|p| p);
                        pending = tail;
                        push_wrapped(&mut out_buf, &enc, &mut col_pos);
                        if !out_buf.is_empty() {
                            if let Err(code) = write_stdout_checked(sys, program_name, &out_buf, 1) {
                                reader.close(sys);
                                return code;
                            }
                            out_buf.clear();
                        }
                    }
                }
                Err(errno) => {
                    reader.close(sys);
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape_colon(infile, locale)),
                    );
                    return 1;
                }
            }
        }
        reader.close(sys);

        match encode_raw(mode, &pending) {
            Ok(encoded) => {
                push_wrapped(&mut out_buf, &encoded, &mut col_pos);
                if wrap_col > 0 && col_pos > 0 {
                    out_buf.push(b'\n');
                }
                if !out_buf.is_empty() {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out_buf, 1) {
                        return code;
                    }
                }
                0
            }
            Err(_) => {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"invalid input (length must be multiple of 4 characters)",
                    ),
                );
                1
            }
        }
    }
}
