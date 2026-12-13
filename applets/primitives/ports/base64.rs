// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::base_encoding::{Base64Decoder, wrap_encoded};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::digest::encode_base64_std;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::quote_locale;
use rustbox_sys::{primitives::Sys, stream};

use crate::common::{current_locale, emit_stderr};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Base64,
    Base64Url,
    Base32,
    Base32Hex,
    Base16,
    Lsb,
    Msb,
    Z85,
    Base58,
}
const FORMATS: [Format; 9] = [
    Format::Base64,
    Format::Base64Url,
    Format::Base32,
    Format::Base32Hex,
    Format::Base16,
    Format::Lsb,
    Format::Msb,
    Format::Z85,
    Format::Base58,
];
const SPECS: [OptSpec<'static>; 12] = [
    OptSpec::flag("decode", b'd'),
    OptSpec::flag("ignore-garbage", b'i'),
    OptSpec::req("wrap", b'w'),
    OptSpec::long_flag("base64", 256),
    OptSpec::long_flag("base64url", 257),
    OptSpec::long_flag("base32", 258),
    OptSpec::long_flag("base32hex", 259),
    OptSpec::long_flag("base16", 260),
    OptSpec::long_flag("base2lsbf", 261),
    OptSpec::long_flag("base2msbf", 262),
    OptSpec::long_flag("z85", 263),
    OptSpec::long_flag("base58", 264),
];
fn label(name: &[u8]) -> &'static str {
    match name {
        b"base64" => "base64",
        b"base32" => "base32",
        _ => "basenc",
    }
}
fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" [OPTION]... [FILE]\n",
        program_name,
        b" encode or decode FILE, or standard input, to standard output.\n\n",
        b"With no FILE, or when FILE is -, read standard input.\n\n",
        b"Mandatory arguments to long options are mandatory for short options too.\n",
        b"  -d, --decode          decode data\n",
        b"  -i, --ignore-garbage  when decoding, ignore non-alphabet characters\n",
        b"  -w, --wrap=COLS       wrap encoded lines after COLS character (default 76).\n",
        b"                        Use 0 to disable line wrapping\n",
        HELP_OPTION_DESCRIPTION,
        VERSION_OPTION_DESCRIPTION,
    );
    if program_name == b"basenc" {
        out.extend_from_slice(b"Select one encoding: --base64 --base64url --base58 --base32 --base32hex --base16 --base2lsbf --base2msbf --z85\n");
    }
    append_ancillary_info(&mut out, label(program_name));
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
        match acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(i64::from(b - b'0')))
        {
            Some(next) => acc = next,
            None => return Some(0),
        }
    }
    Some(usize::try_from(acc).unwrap_or(0))
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        if program_name == b"basenc" {
            &SPECS[..]
        } else {
            &SPECS[..3]
        },
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

    let mut format = match program_name {
        b"base32" => Some(Format::Base32),
        b"base64" => Some(Format::Base64),
        _ => None,
    };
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
            OptEvent::Option {
                val: v @ 256..=264, ..
            } => format = Some(FORMATS[(v - 256) as usize]),
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version(label(program_name), &["Simon Josefsson"]),
                    1,
                );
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

    let Some(format) = format else {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"missing encoding type"),
        );
        return 1;
    };
    let infile = parsed.operands.first().copied().unwrap_or(b"-");
    let result = transform(format, infile, decode, ignore_garbage, wrap_col);
    match result {
        Ok(()) => 0,
        Err(error) => {
            emit_stderr(sys, &format_error(program_name, None, error.as_bytes()));
            1
        }
    }
}

const Z85: &[u8; 85] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
impl Format {
    fn base32(self) -> Option<&'static base32::Encoding> {
        match self {
            Self::Base32 => Some(&base32::RFC4648),
            Self::Base32Hex => Some(&base32::RFC4648_HEX),
            _ => None,
        }
    }
    fn encode(self, input: &[u8]) -> Result<Vec<u8>, alloc::string::String> {
        if let Some(enc) = self.base32() {
            return Ok(enc.encode(input).into_bytes());
        }
        match self {
            Self::Base64 | Self::Base64Url => {
                let mut bytes = encode_base64_std(input);
                if self == Self::Base64Url {
                    for b in &mut bytes {
                        *b = match *b {
                            b'+' => b'-',
                            b'/' => b'_',
                            c => c,
                        };
                    }
                }
                Ok(bytes)
            }
            Self::Base16 => Ok(rustbox_core::digest::encode_hex_upper(input)),
            Self::Msb | Self::Lsb => {
                let mut out = Vec::with_capacity(input.len() * 8);
                for &byte in input {
                    let bits = if self == Self::Lsb {
                        byte.reverse_bits()
                    } else {
                        byte
                    };
                    for shift in (0..8).rev() {
                        out.push(b'0' + ((bits >> shift) & 1));
                    }
                }
                Ok(out)
            }
            Self::Z85 => {
                let mut out = Vec::with_capacity(input.len() / 4 * 5);
                let (words, tail) = input.as_chunks::<4>();
                if !tail.is_empty() {
                    return Err("invalid input (length must be multiple of 4 characters)".into());
                }
                for &word in words {
                    let mut value = u32::from_be_bytes(word);
                    let mut block = [0; 5];
                    for b in block.iter_mut().rev() {
                        *b = Z85[(value % 85) as usize];
                        value /= 85;
                    }
                    out.extend(block);
                }
                Ok(out)
            }
            _ => unreachable!(),
        }
    }
}
#[derive(Default)]
struct GroupDecoder {
    value: u32,
    used: u8,
}
impl GroupDecoder {
    fn update(
        &mut self,
        format: Format,
        input: &[u8],
        ignore: bool,
        eof: bool,
        out: &mut Vec<u8>,
    ) -> bool {
        let (radix, len) = match format {
            Format::Base16 => (16, 2),
            Format::Z85 => (85, 5),
            _ => (2, 8),
        };
        for &b in input {
            if b == b'\n' {
                continue;
            }
            let digit = match format {
                Format::Base16 => (b as char).to_digit(16),
                Format::Z85 => Z85.iter().position(|&c| c == b).map(|n| n as u32),
                _ => b.checked_sub(b'0').filter(|&n| n < 2).map(u32::from),
            };
            let Some(digit) = digit else {
                // GNU passes NUL through the Z85 garbage filter, then rejects it.
                if ignore && !(format == Format::Z85 && b == 0) {
                    continue;
                }
                return false;
            };
            let Some(value) = self
                .value
                .checked_mul(radix)
                .and_then(|n| n.checked_add(digit))
            else {
                return false;
            };
            self.value = value;
            self.used += 1;
            if self.used == len {
                match format {
                    Format::Z85 => out.extend(value.to_be_bytes()),
                    Format::Lsb => out.push((value as u8).reverse_bits()),
                    _ => out.push(value as u8),
                }
                self.value = 0;
                self.used = 0;
            }
        }
        !eof || self.used == 0
    }
}
fn transform(
    format: Format,
    name: &[u8],
    decode: bool,
    ignore: bool,
    width: usize,
) -> Result<(), alloc::string::String> {
    let files = stream::confine(&[name])?;
    let reader = crate::filter_input(&files[0])?;
    if format == Format::Base58 {
        let mut base58 = rustbox_core::base58::Base58::new(decode);
        let mut buf = [0; 8192];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            base58.update(&buf[..n], ignore)?;
        }
        let bytes = base58.finish()?;
        if decode || width == 0 {
            return rustbox_sys::write_fd(1, &bytes);
        }
        let mut column = 0;
        let mut output = Vec::new();
        for chunk in bytes.chunks(8192) {
            output.clear();
            wrap_encoded(chunk, width, &mut column, &mut output);
            rustbox_sys::write_fd(1, &output)?;
        }
        if column != 0 {
            rustbox_sys::write_fd(1, b"\n")?;
        }
        return Ok(());
    }
    if decode {
        decode_stream(format, reader, ignore)
    } else {
        encode_stream(format, reader, width)
    }
}

fn encode_stream(
    format: Format,
    reader: stream::Reader,
    width: usize,
) -> Result<(), alloc::string::String> {
    let quantum = match format {
        Format::Base32 | Format::Base32Hex => 5,
        Format::Base64 | Format::Base64Url => 3,
        Format::Z85 => 4,
        _ => 1,
    };
    let mut buf = [0; 30720];
    let mut pending = 0;
    let mut col = 0;
    let mut out = Vec::new();
    loop {
        let n = reader.read(&mut buf[pending..])?;
        let end = pending + n;
        // GNU validates the complete final Z85 input block before writing it.
        if format == Format::Z85 && n != 0 && end < buf.len() {
            pending = end;
            continue;
        }
        let count = if n == 0 { end } else { end - end % quantum };
        out.clear();
        wrap_encoded(&format.encode(&buf[..count])?, width, &mut col, &mut out);
        if n == 0 && width != 0 && col != 0 {
            out.push(b'\n');
        }
        rustbox_sys::write_fd(1, &out)?;
        if n == 0 {
            return Ok(());
        }
        buf.copy_within(count..end, 0);
        pending = end - count;
    }
}

fn decode_stream(
    format: Format,
    reader: stream::Reader,
    ignore: bool,
) -> Result<(), alloc::string::String> {
    let mut buf = [0; 8192];
    let mut out = Vec::new();
    let mut decoder64 = Base64Decoder::new();
    let mut decoder32 = Decoder32::default();
    let mut groups = GroupDecoder::default();
    loop {
        let mut n = 0;
        let mut eof = false;
        // GNU validates the URL alphabet before decoding each 5600-character block.
        let block = if format == Format::Base64Url {
            5600
        } else {
            buf.len()
        };
        while n < block {
            let read = reader.read(&mut buf[n..block])?;
            if read == 0 {
                eof = true;
                break;
            }
            if format != Format::Base64Url {
                n = read;
                break;
            }
            let mut keep = n;
            for i in n..n + read {
                let b = buf[i];
                if !ignore || b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=') {
                    buf[keep] = match b {
                        b'+' | b'/' => return Err("invalid input".into()),
                        b'-' => b'+',
                        b'_' => b'/',
                        c => c,
                    };
                    keep += 1;
                }
            }
            n = keep;
        }
        out.clear();
        let ok = if let Some(enc) = format.base32() {
            decoder32.feed(enc, &buf[..n], ignore, eof, &mut out)
        } else if matches!(format, Format::Base64 | Format::Base64Url) {
            decoder64.feed(&buf[..n], ignore, &mut out) && (!eof || decoder64.finalize(&mut out))
        } else {
            groups.update(format, &buf[..n], ignore, eof, &mut out)
        };
        rustbox_sys::write_fd(1, &out)?;
        if !ok {
            return Err("invalid input".into());
        }
        if eof {
            return Ok(());
        }
    }
}

#[derive(Default)]
struct Decoder32 {
    block: [u8; 8],
    len: usize,
}

impl Decoder32 {
    fn feed(
        &mut self,
        enc: &base32::Encoding,
        input: &[u8],
        ignore: bool,
        eof: bool,
        out: &mut Vec<u8>,
    ) -> bool {
        for &b in input {
            if b == b'\n' || (ignore && b != b'=' && !enc.alphabet().contains(&b)) {
                continue;
            }
            // The GNU base32hex decoder translates its alphabet, then passes
            // remaining bytes through to its RFC 4648 decoder. In strict mode
            // this gives W through Z their RFC 4648 values.
            self.block[self.len] = if enc.alphabet()[0] == b'0' {
                enc.alphabet()
                    .iter()
                    .position(|&v| v == b)
                    .map_or(b, |i| base32::RFC4648.alphabet()[i])
            } else {
                b
            };
            self.len += 1;
            if self.len == 8 {
                self.len = 0;
                if !self.emit(out) {
                    return false;
                }
            }
        }
        if eof && self.len != 0 {
            if self.block[..self.len].contains(&b'=') {
                return false;
            }
            self.block[self.len..].fill(b'=');
            return self.emit(out);
        }
        true
    }

    fn emit(&self, out: &mut Vec<u8>) -> bool {
        let enc = &base32::RFC4648;
        // GNU emits complete bytes preceding malformed padding or an invalid symbol.
        let n = self
            .block
            .iter()
            .position(|c| !enc.alphabet().contains(c))
            .unwrap_or(8);
        let mut group = self.block;
        group[n..].fill(enc.alphabet()[0]);
        let mut decoded = [0; 5];
        let Ok(text) = core::str::from_utf8(&group) else {
            return false;
        };
        if enc.decode_buf(text, &mut decoded).is_err() {
            return false;
        }
        let bytes = &decoded[..n * 5 / 8];
        out.extend_from_slice(bytes);
        if n == 8 {
            return true;
        }
        let mut canonical = [0; 8];
        enc.encode_buf(bytes, &mut canonical)
            .is_ok_and(|encoded| encoded == self.block)
    }
}
