// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::extfloat80::{ExtFloat80, bf16_to_f32, dtoastr, f16_to_f32, ftoastr, ldtoastr, od_pad_at};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, locale_decimal_point, write_stdout_checked,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddressRadix {
    Octal,
    Decimal,
    Hex,
    None,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

const ENDIAN_ENTRIES: [(&[u8], Endian); 2] = [
    (b"little", Endian::Little),
    (b"big", Endian::Big),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutFmt {
    NamedChar,
    Char,
    SignedDec(usize),
    UnsignedDec(usize),
    Octal(usize),
    Hex(usize),
    FloatF16,
    FloatBf16,
    FloatF32,
    FloatF64,
    FloatF80,
}

#[derive(Clone, Copy)]
struct TSpec {
    fmt: OutFmt,
    datum_width: usize,
    field_width: usize,
    hexl_trailer: bool,
}

const TRADITIONAL_VAL: i32 = 256;
const ENDIAN_VAL: i32 = 257;

const SPECS: [OptSpec<'static>; 24] = [
    OptSpec { long: "skip-bytes", short: Some(b'j'), arg_kind: OptArgKind::Required, val: b'j' as i32 },
    OptSpec { long: "address-radix", short: Some(b'A'), arg_kind: OptArgKind::Required, val: b'A' as i32 },
    OptSpec { long: "read-bytes", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "format", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "output-duplicates", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "strings", short: Some(b'S'), arg_kind: OptArgKind::Optional, val: b'S' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Optional, val: b'w' as i32 },
    OptSpec { long: "traditional", short: None, arg_kind: OptArgKind::None, val: TRADITIONAL_VAL },
    OptSpec { long: "endian", short: None, arg_kind: OptArgKind::Required, val: ENDIAN_VAL },
    OptSpec { long: "", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "", short: Some(b'o'), arg_kind: OptArgKind::None, val: b'o' as i32 },
    OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [FILE]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [-abcdfilosx]... [FILE] [[+]OFFSET[.][b]]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " --traditional [OPTION]... [FILE] [[+]OFFSET[.][b] [+][LABEL][.][b]]\n",
            "\nWrite an unambiguous representation, octal bytes by default,\n",
            "of FILE to standard output.  With more than one FILE argument,\n",
            "concatenate them in the listed order to form the input.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "If first and second call formats both apply, the second format is assumed\n",
            "if the last operand begins with + or (if there are 2 operands) a digit.\n",
            "An OFFSET operand means -j OFFSET.  LABEL is the pseudo-address\n",
            "at first byte printed, incremented when dump is progressing.\n",
            "For OFFSET and LABEL, a 0x or 0X prefix indicates hexadecimal;\n",
            "suffixes may be . for octal and b for multiply by 512.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -A, --address-radix=RADIX\n",
            "         output format for file offsets;\n",
            "         RADIX is one of [doxn], for Decimal, Octal, Hex or None\n",
            "      --endian={big|little}\n",
            "         swap input bytes according the specified order\n",
            "  -j, --skip-bytes=BYTES\n",
            "         skip BYTES input bytes first\n",
            "  -N, --read-bytes=BYTES\n",
            "         limit dump to BYTES input bytes\n",
            "  -S BYTES, --strings[=BYTES]\n",
            "         show only NUL terminated strings\n",
            "         of at least BYTES (default 3) printable characters\n",
            "  -t, --format=TYPE\n",
            "         select output format or formats\n",
            "  -v, --output-duplicates\n",
            "         do not use * to mark line suppression\n",
            "  -w[BYTES], --width[=BYTES]\n",
            "         output BYTES bytes per output line;\n",
            "         32 is implied when BYTES is not specified\n",
            "      --traditional\n",
            "         accept arguments in third form above\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\n\nTraditional format specifications may be intermixed; they accumulate:\n",
            "  -a   same as -t a,  select named characters, ignoring high-order bit\n",
            "  -b   same as -t o1, select octal bytes\n",
            "  -c   same as -t c,  select printable characters or backslash escapes\n",
            "  -d   same as -t u2, select unsigned decimal 2-byte units\n",
            "  -f   same as -t fF, select floats\n",
            "  -i   same as -t dI, select decimal ints\n",
            "  -l   same as -t dL, select decimal longs\n",
            "  -o   same as -t o2, select octal 2-byte units\n",
            "  -s   same as -t d2, select decimal 2-byte units\n",
            "  -x   same as -t x2, select hexadecimal 2-byte units\n",
            "\n\nTYPE is made up of one or more of these specifications:\n",
            "  a          named character, ignoring high-order bit\n",
            "  c          printable character or backslash escape\n",
            "  d[SIZE]    signed decimal, SIZE bytes per integer\n",
            "  f[SIZE]    floating point, SIZE bytes per float\n",
            "  o[SIZE]    octal, SIZE bytes per integer\n",
            "  u[SIZE]    unsigned decimal, SIZE bytes per integer\n",
            "  x[SIZE]    hexadecimal, SIZE bytes per integer\n\n",
            "SIZE is a number.  For TYPE in [doux], SIZE may also be C for\n",
            "sizeof(char), S for sizeof(short), I for sizeof(int) or L for\n",
            "sizeof(long).  If TYPE is f, SIZE may also be B for Brain 16 bit,\n",
            "H for Half precision float, F for sizeof(float), D for sizeof(double),\n",
            "or L for sizeof(long double).\n\n",
            "Adding a z suffix to any type displays printable characters at the end of\n",
            "each output line.\n\n",
            "\nBYTES is hex with 0x or 0X prefix, and may have a multiplier suffix:\n",
            "  b    512\n",
            "  KB   1000\n",
            "  K    1024\n",
            "  MB   1000*1000\n",
            "  M    1024*1024\n",
            "and so on for G, T, P, E, Z, Y, R, Q.\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "od");
    out
}

fn decode_type_string(
    s_orig: &[u8],
    specs: &mut Vec<TSpec>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let mut s = s_orig;
    if s.is_empty() {
        let mut msg = Vec::from(&b"invalid type string "[..]);
        msg.extend_from_slice(&quote_locale(s_orig, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }
    while !s.is_empty() {
        let c = s[0];
        s = &s[1..];
        let (fmt, datum_width, field_width) = match c {
            b'a' => (OutFmt::NamedChar, 1, 3),
            b'c' => (OutFmt::Char, 1, 3),
            b'd' | b'o' | b'u' | b'x' => {
                let size = match s.first().copied() {
                    Some(b'C') => { s = &s[1..]; 1 }
                    Some(b'S') => { s = &s[1..]; 2 }
                    Some(b'I') => { s = &s[1..]; 4 }
                    Some(b'L') => { s = &s[1..]; 8 }
                    Some(b) if b.is_ascii_digit() => {
                        let mut v = 0usize;
                        let mut k = 0usize;
                        while k < s.len() && s[k].is_ascii_digit() {
                            v = v.saturating_mul(10).saturating_add(usize::from(s[k] - b'0'));
                            k += 1;
                        }
                        s = &s[k..];
                        if !matches!(v, 1 | 2 | 4 | 8) {
                            let mut msg = Vec::from(&b"invalid type string "[..]);
                            msg.extend_from_slice(&quote_locale(s_orig, locale));
                            msg.extend_from_slice(
                                format!(";\nthis system doesn't provide a {v}-byte integral type").as_bytes(),
                            );
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return false;
                        }
                        v
                    }
                    _ => 4,
                };
                match c {
                    b'd' => (OutFmt::SignedDec(size), size, match size { 1 => 4, 2 => 6, 4 => 11, _ => 20 }),
                    b'u' => (OutFmt::UnsignedDec(size), size, match size { 1 => 3, 2 => 5, 4 => 10, _ => 20 }),
                    b'o' => (OutFmt::Octal(size), size, (8 * size + 2) / 3),
                    _ => (OutFmt::Hex(size), size, 2 * size),
                }
            }
            b'f' => {
                let (fmt, dw, fw) = match s.first().copied() {
                    Some(b'B') => { s = &s[1..]; (OutFmt::FloatBf16, 2, 15) }
                    Some(b'H') => { s = &s[1..]; (OutFmt::FloatF16, 2, 15) }
                    Some(b'F') => { s = &s[1..]; (OutFmt::FloatF32, 4, 15) }
                    Some(b'D') => { s = &s[1..]; (OutFmt::FloatF64, 8, 24) }
                    Some(b'L') => { s = &s[1..]; (OutFmt::FloatF80, 16, 29) }
                    Some(b) if b.is_ascii_digit() => {
                        let mut v = 0usize;
                        let mut k = 0usize;
                        while k < s.len() && s[k].is_ascii_digit() {
                            v = v.saturating_mul(10).saturating_add(usize::from(s[k] - b'0'));
                            k += 1;
                        }
                        s = &s[k..];
                        match v {
                            2 => (OutFmt::FloatF16, 2, 15),
                            4 => (OutFmt::FloatF32, 4, 15),
                            8 => (OutFmt::FloatF64, 8, 24),
                            16 => (OutFmt::FloatF80, 16, 29),
                            _ => {
                                let mut msg = Vec::from(&b"invalid type string "[..]);
                                msg.extend_from_slice(&quote_locale(s_orig, locale));
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                                return false;
                            }
                        }
                    }
                    _ => (OutFmt::FloatF64, 8, 24),
                };
                (fmt, dw, fw)
            }
            other => {
                let mut msg = Vec::from(format!("invalid character '{}' in type string ", char::from(other)).as_bytes());
                msg.extend_from_slice(&quote_locale(s_orig, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return false;
            }
        };
        let hexl = s.first() == Some(&b'z');
        if hexl {
            s = &s[1..];
        }
        specs.push(TSpec { fmt, datum_width, field_width, hexl_trailer: hexl });
    }
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TradOffset {
    Ok(u64),
    Overflow,
    NotOffset,
}

fn parse_traditional_offset(raw: &[u8]) -> TradOffset {
    let mut s = raw.strip_prefix(b"+").unwrap_or(raw);
    if s.is_empty() || !s[0].is_ascii_digit() {
        return TradOffset::NotOffset;
    }
    let mut mult = 1u128;
    if let Some(rest) = s.strip_suffix(b"b").or_else(|| s.strip_suffix(b"B")) {
        // Check if it looks like hex `0x...b` vs suffix `b`:
        if !(rest.starts_with(b"0x") || rest.starts_with(b"0X")) || rest.ends_with(b".") {
            mult = 512;
            s = rest;
        }
    }
    let radix = if s.starts_with(b"0x") || s.starts_with(b"0X") {
        s = &s[2..];
        16u128
    } else if s.ends_with(b".") {
        s = &s[..s.len() - 1];
        10u128
    } else {
        8u128
    };
    if s.is_empty() {
        return TradOffset::NotOffset;
    }
    let mut overflow = false;
    let mut val = 0u128;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => u128::from(b - b'0'),
            b'a'..=b'f' => u128::from(b - b'a' + 10),
            b'A'..=b'F' => u128::from(b - b'A' + 10),
            _ => return TradOffset::NotOffset,
        };
        if d >= radix {
            return TradOffset::NotOffset;
        }
        match val.checked_mul(radix).and_then(|v| v.checked_add(d)) {
            Some(next) if next <= i64::MAX as u128 => val = next,
            _ => overflow = true,
        }
    }
    if overflow {
        return TradOffset::Overflow;
    }
    match val.checked_mul(mult) {
        Some(total) if total <= i64::MAX as u128 => TradOffset::Ok(total as u64),
        _ => TradOffset::Overflow,
    }
}

fn format_addr(out: &mut Vec<u8>, radix: AddressRadix, addr: u64) {
    match radix {
        AddressRadix::Octal => out.extend_from_slice(format!("{addr:07o}").as_bytes()),
        AddressRadix::Decimal => out.extend_from_slice(format!("{addr:07}").as_bytes()),
        AddressRadix::Hex => out.extend_from_slice(format!("{addr:06x}").as_bytes()),
        AddressRadix::None => {}
    }
}

const CHAR_NAME: [&[u8]; 33] = [
    b"nul", b"soh", b"stx", b"etx", b"eot", b"enq", b"ack", b"bel",
    b"bs", b"ht", b"nl", b"vt", b"ff", b"cr", b"so", b"si",
    b"dle", b"dc1", b"dc2", b"dc3", b"dc4", b"nak", b"syn", b"etb",
    b"can", b"em", b"sub", b"esc", b"fs", b"gs", b"rs", b"us", b"sp",
];

fn read_ordered_bytes<const N: usize>(slice: &[u8], endian: Endian) -> [u8; N] {
    let mut buf = [0u8; N];
    let n = slice.len().min(N);
    if endian == Endian::Big {
        for i in 0..N {
            buf[i] = *slice.get(N - 1 - i).unwrap_or(&0);
        }
    } else {
        buf[..n].copy_from_slice(&slice[..n]);
    }
    buf
}

fn is_od_print(b: u8, locale: LocaleKind) -> bool {
    (0x20..=0x7e).contains(&b) || (locale == LocaleKind::Iso88591 && b >= 0xa0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OdStrtolErr {
    Invalid,
    InvalidSuffix,
    Overflow,
}

fn od_suffix_factor(tail: &[u8], valid_suffixes: &[u8]) -> Option<u128> {
    if tail.is_empty() {
        return Some(1);
    }
    let sfx = tail[0];
    if !valid_suffixes.contains(&sfx) || sfx == b'0' {
        return None;
    }
    if sfx == b'b' {
        return if tail.len() == 1 { Some(512) } else { None };
    }
    let exp: u32 = match sfx {
        b'K' | b'k' => 1,
        b'M' | b'm' => 2,
        b'G' => 3,
        b'T' => 4,
        b'P' => 5,
        b'E' => 6,
        b'Z' => 7,
        b'Y' => 8,
        b'R' => 9,
        b'Q' => 10,
        _ => return None,
    };
    let (base, ok_len): (u128, bool) = match tail.len() {
        1 => (1024, true),
        2 if tail[1] == b'B' || tail[1] == b'D' => (1000, true),
        3 if tail[1] == b'i' && tail[2] == b'B' => (1024, true),
        _ => (0, false),
    };
    if !ok_len {
        return None;
    }
    base.checked_pow(exp)
}

fn parse_od_xstr2nonneg(
    raw: &[u8],
    radix_zero: bool,
    valid_suffixes: &[u8],
) -> Result<u64, OdStrtolErr> {
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &raw[i..];
    if rest.is_empty() || rest[0] == b'-' {
        return Err(OdStrtolErr::Invalid);
    }
    let rest = rest.strip_prefix(b"+").unwrap_or(rest);
    if rest.is_empty() {
        return Err(OdStrtolErr::Invalid);
    }

    let (radix, digits_slice): (u128, &[u8]) = if radix_zero
        && (rest.starts_with(b"0x") || rest.starts_with(b"0X"))
        && rest.get(2).is_some_and(|b| b.is_ascii_hexdigit())
    {
        (16, &rest[2..])
    } else if radix_zero && rest.starts_with(b"0") {
        (8, &rest[1..])
    } else {
        (10, rest)
    };

    let digit_val = |b: u8| -> Option<u128> {
        let v = match b {
            b'0'..=b'9' => u128::from(b - b'0'),
            b'a'..=b'f' => u128::from(b - b'a' + 10),
            b'A'..=b'F' => u128::from(b - b'A' + 10),
            _ => return None,
        };
        if v < radix { Some(v) } else { None }
    };

    let mut pos = 0usize;
    let mut val = 0u128;
    let mut overflow = false;
    while pos < digits_slice.len() {
        let Some(d) = digit_val(digits_slice[pos]) else {
            break;
        };
        match val.checked_mul(radix).and_then(|v| v.checked_add(d)) {
            Some(next) if next <= i64::MAX as u128 => val = next,
            _ => overflow = true,
        }
        pos += 1;
    }

    let had_digits = pos > 0 || (radix == 8 && rest.starts_with(b"0"));
    let tail = &digits_slice[pos..];
    if !had_digits {
        if tail.is_empty() || !valid_suffixes.contains(&b'0') || !valid_suffixes.contains(&tail[0]) || tail[0] == b'0' {
            return Err(OdStrtolErr::Invalid);
        }
        val = 1;
    }

    let Some(factor) = od_suffix_factor(tail, valid_suffixes) else {
        if overflow {
            // Even when overflowed, gnulib reports InvalidSuffix if tail != '\0'.
            return Err(OdStrtolErr::InvalidSuffix);
        }
        return Err(OdStrtolErr::InvalidSuffix);
    };
    if tail.len() == 1 && !had_digits {
        // e.g. bare multiplier without digits like "b", already set val = 1 above
    }
    if overflow {
        return Err(OdStrtolErr::Overflow);
    }
    match val.checked_mul(factor) {
        Some(total) if total <= i64::MAX as u128 => Ok(total as u64),
        _ => Err(OdStrtolErr::Overflow),
    }
}

fn emit_od_xstrtol_fatal(
    program_name: &[u8],
    opt: u8,
    raw: &[u8],
    err: OdStrtolErr,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> i32 {
    let q = quote_locale(raw, locale);
    let mut msg = match err {
        OdStrtolErr::Invalid => format!("invalid -{} argument ", char::from(opt)).into_bytes(),
        OdStrtolErr::InvalidSuffix => {
            format!("invalid suffix in -{} argument ", char::from(opt)).into_bytes()
        }
        OdStrtolErr::Overflow => format!("-{} argument ", char::from(opt)).into_bytes(),
    };
    msg.extend_from_slice(&q);
    if err == OdStrtolErr::Overflow {
        msg.extend_from_slice(b" too large");
    }
    emit_stderr(sys, &format_error(program_name, None, &msg));
    1
}

fn render_field(
    out: &mut Vec<u8>,
    fmt: OutFmt,
    chunk: &[u8],
    adjusted_width: usize,
    endian: Endian,
    dec_pt: u8,
    locale: LocaleKind,
) {
    let txt: Vec<u8> = match fmt {
        OutFmt::NamedChar => {
            let mc = chunk[0] & 0x7f;
            if mc == 127 {
                b"del".to_vec()
            } else if mc <= 32 {
                CHAR_NAME[usize::from(mc)].to_vec()
            } else {
                vec![mc]
            }
        }
        OutFmt::Char => match chunk[0] {
            0 => b"\\0".to_vec(),
            7 => b"\\a".to_vec(),
            8 => b"\\b".to_vec(),
            9 => b"\\t".to_vec(),
            10 => b"\\n".to_vec(),
            11 => b"\\v".to_vec(),
            12 => b"\\f".to_vec(),
            13 => b"\\r".to_vec(),
            b if is_od_print(b, locale) => vec![b],
            b => format!("{b:03o}").into_bytes(),
        },
        OutFmt::SignedDec(sz) => match sz {
            1 => format!("{}", chunk[0] as i8).into_bytes(),
            2 => format!("{}", i16::from_le_bytes(read_ordered_bytes::<2>(chunk, endian))).into_bytes(),
            4 => format!("{}", i32::from_le_bytes(read_ordered_bytes::<4>(chunk, endian))).into_bytes(),
            _ => format!("{}", i64::from_le_bytes(read_ordered_bytes::<8>(chunk, endian))).into_bytes(),
        },
        OutFmt::UnsignedDec(sz) => match sz {
            1 => format!("{}", chunk[0]).into_bytes(),
            2 => format!("{}", u16::from_le_bytes(read_ordered_bytes::<2>(chunk, endian))).into_bytes(),
            4 => format!("{}", u32::from_le_bytes(read_ordered_bytes::<4>(chunk, endian))).into_bytes(),
            _ => format!("{}", u64::from_le_bytes(read_ordered_bytes::<8>(chunk, endian))).into_bytes(),
        },
        OutFmt::Octal(sz) => {
            let v: u64 = match sz {
                1 => u64::from(chunk[0]),
                2 => u64::from(u16::from_le_bytes(read_ordered_bytes::<2>(chunk, endian))),
                4 => u64::from(u32::from_le_bytes(read_ordered_bytes::<4>(chunk, endian))),
                _ => u64::from_le_bytes(read_ordered_bytes::<8>(chunk, endian)),
            };
            let w = (8 * sz + 2) / 3;
            format!("{v:0>w$o}", w = w).into_bytes()
        }
        OutFmt::Hex(sz) => {
            let v: u64 = match sz {
                1 => u64::from(chunk[0]),
                2 => u64::from(u16::from_le_bytes(read_ordered_bytes::<2>(chunk, endian))),
                4 => u64::from(u32::from_le_bytes(read_ordered_bytes::<4>(chunk, endian))),
                _ => u64::from_le_bytes(read_ordered_bytes::<8>(chunk, endian)),
            };
            let w = 2 * sz;
            format!("{v:0>w$x}", w = w).into_bytes()
        }
        OutFmt::FloatF16 => {
            let bits = u16::from_le_bytes(read_ordered_bytes::<2>(chunk, endian));
            ftoastr(f16_to_f32(bits), dec_pt)
        }
        OutFmt::FloatBf16 => {
            let bits = u16::from_le_bytes(read_ordered_bytes::<2>(chunk, endian));
            ftoastr(bf16_to_f32(bits), dec_pt)
        }
        OutFmt::FloatF32 => {
            let bits = u32::from_le_bytes(read_ordered_bytes::<4>(chunk, endian));
            ftoastr(f32::from_bits(bits), dec_pt)
        }
        OutFmt::FloatF64 => {
            let bits = u64::from_le_bytes(read_ordered_bytes::<8>(chunk, endian));
            dtoastr(f64::from_bits(bits), dec_pt)
        }
        OutFmt::FloatF80 => {
            let b16 = read_ordered_bytes::<16>(chunk, endian);
            let mut b10 = [0u8; 10];
            b10.copy_from_slice(&b16[0..10]);
            ldtoastr(ExtFloat80::from_x87_bytes10_le(b10), dec_pt)
        }
    };
    if txt.len() < adjusted_width {
        out.resize(out.len() + (adjusted_width - txt.len()), b' ');
    }
    out.extend_from_slice(&txt);
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let dec_pt = locale_decimal_point(sys);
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

    let mut addr_radix = AddressRadix::Octal;
    let mut endian = Endian::Little;
    let mut skip_bytes = 0u64;
    let mut read_limit: Option<u64> = None;
    let mut dup = false;
    let mut width_bytes_opt: Option<usize> = None;
    let mut strings_min: Option<usize> = None;
    let mut traditional = false;
    let mut specs: Vec<TSpec> = Vec::new();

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
                let text = format_version("od", &["Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'A' as i32 => {
                    let a = arg.unwrap_or_default();
                    if a.len() != 1 {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid address radix"));
                        return 1;
                    }
                    addr_radix = match a[0] {
                        b'd' => AddressRadix::Decimal,
                        b'o' => AddressRadix::Octal,
                        b'x' => AddressRadix::Hex,
                        b'n' => AddressRadix::None,
                        other => {
                            let mut full = format_error(
                                program_name,
                                None,
                                format!("invalid output address radix '{}'; it must be one character from [doxn]", char::from(other)).as_bytes(),
                            );
                            append_try_help(&mut full, program_name);
                            emit_stderr(sys, &full);
                            return 1;
                        }
                    };
                }
                ENDIAN_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &ENDIAN_ENTRIES) {
                        Ok(e) => endian = e,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--endian",
                                    raw,
                                    &ENDIAN_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                x if x == b'j' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_od_xstr2nonneg(raw, true, b"bEGKkMmPQRTYZ0") {
                        Ok(v) => skip_bytes = v,
                        Err(e) => return emit_od_xstrtol_fatal(program_name, b'j', raw, e, locale, sys),
                    }
                }
                x if x == b'N' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_od_xstr2nonneg(raw, true, b"bEGKkMmPQRTYZ0") {
                        Ok(v) => read_limit = Some(v),
                        Err(e) => return emit_od_xstrtol_fatal(program_name, b'N', raw, e, locale, sys),
                    }
                }
                x if x == b'S' as i32 => {
                    let v = if let Some(raw) = arg {
                        match parse_od_xstr2nonneg(raw, true, b"bEGKkMmPQRTYZ0") {
                            Ok(n) if n < i64::MAX as u64 => n as usize,
                            Ok(_) => {
                                return emit_od_xstrtol_fatal(
                                    program_name,
                                    b'S',
                                    raw,
                                    OdStrtolErr::Overflow,
                                    locale,
                                    sys,
                                );
                            }
                            Err(e) => {
                                return emit_od_xstrtol_fatal(program_name, b'S', raw, e, locale, sys);
                            }
                        }
                    } else {
                        3
                    };
                    strings_min = Some(v);
                }
                x if x == b't' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if !decode_type_string(raw, &mut specs, program_name, locale, sys) {
                        return 1;
                    }
                }
                x if x == b'v' as i32 => dup = true,
                x if x == b'w' as i32 => {
                    let w = if let Some(raw) = arg {
                        match parse_od_xstr2nonneg(raw, false, b"") {
                            Ok(0) => {
                                return emit_od_xstrtol_fatal(
                                    program_name,
                                    b'w',
                                    raw,
                                    OdStrtolErr::Invalid,
                                    locale,
                                    sys,
                                );
                            }
                            Ok(n) => match usize::try_from(n) {
                                Ok(u) => u,
                                Err(_) => {
                                    return emit_od_xstrtol_fatal(
                                        program_name,
                                        b'w',
                                        raw,
                                        OdStrtolErr::Overflow,
                                        locale,
                                        sys,
                                    );
                                }
                            },
                            Err(e) => {
                                return emit_od_xstrtol_fatal(program_name, b'w', raw, e, locale, sys);
                            }
                        }
                    } else {
                        32
                    };
                    width_bytes_opt = Some(w);
                }
                TRADITIONAL_VAL => traditional = true,
                x if x == b'a' as i32 => { decode_type_string(b"a", &mut specs, program_name, locale, sys); }
                x if x == b'b' as i32 => { decode_type_string(b"o1", &mut specs, program_name, locale, sys); }
                x if x == b'c' as i32 => { decode_type_string(b"c", &mut specs, program_name, locale, sys); }
                x if x == b'd' as i32 => { decode_type_string(b"u2", &mut specs, program_name, locale, sys); }
                x if x == b'e' as i32 || x == b'F' as i32 => { decode_type_string(b"fD", &mut specs, program_name, locale, sys); }
                x if x == b'f' as i32 => { decode_type_string(b"fF", &mut specs, program_name, locale, sys); }
                x if x == b'h' as i32 || x == b'x' as i32 => { decode_type_string(b"x2", &mut specs, program_name, locale, sys); }
                x if x == b'H' as i32 => { decode_type_string(b"x4", &mut specs, program_name, locale, sys); }
                x if x == b'i' as i32 => { decode_type_string(b"dI", &mut specs, program_name, locale, sys); }
                x if x == b'l' as i32 || x == b'L' as i32 => { decode_type_string(b"dL", &mut specs, program_name, locale, sys); }
                x if x == b'o' as i32 => { decode_type_string(b"o2", &mut specs, program_name, locale, sys); }
                x if x == b's' as i32 => { decode_type_string(b"d2", &mut specs, program_name, locale, sys); }
                _ => {}
            },
        }
    }

    let mut files: Vec<&[u8]> = Vec::new();
    let mut pseudo_offset: Option<u64> = None;
    let ops = &parsed.operands;
    let parse_off_checked = |arg: &[u8], sys: &mut dyn Sys| -> Result<Option<u64>, i32> {
        match parse_traditional_offset(arg) {
            TradOffset::Ok(v) => Ok(Some(v)),
            TradOffset::NotOffset => Ok(None),
            TradOffset::Overflow => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(34), &quote_shell_escape(arg, locale)),
                );
                Err(1)
            }
        }
    };
    let looks_traditional = traditional
        || !parsed.events.iter().any(|ev| {
            matches!(ev, OptEvent::Option { val, .. } if !matches!(*val, x if x == TRADITIONAL_VAL))
        }) && !ops.is_empty()
            && (ops.last().unwrap().starts_with(b"+")
                || (ops.len() == 2 && ops[1].first().is_some_and(|b| b.is_ascii_digit())));
    if looks_traditional {
        match ops.len() {
            0 => {}
            1 => match parse_off_checked(ops[0], sys) {
                Ok(Some(off)) => skip_bytes = off,
                Ok(None) => files.push(ops[0]),
                Err(code) => return code,
            },
            2 => match parse_off_checked(ops[0], sys) {
                Ok(Some(off)) => {
                    skip_bytes = off;
                    match parse_off_checked(ops[1], sys) {
                        Ok(Some(po)) => pseudo_offset = Some(po),
                        Ok(None) => files.extend_from_slice(ops),
                        Err(code) => return code,
                    }
                }
                Ok(None) => match parse_off_checked(ops[1], sys) {
                    Ok(Some(off)) => {
                        files.push(ops[0]);
                        skip_bytes = off;
                    }
                    Ok(None) => files.extend_from_slice(ops),
                    Err(code) => return code,
                },
                Err(code) => return code,
            },
            3 => {
                files.push(ops[0]);
                match parse_off_checked(ops[1], sys) {
                    Ok(Some(off)) => skip_bytes = off,
                    Ok(None) => {}
                    Err(code) => return code,
                }
                match parse_off_checked(ops[2], sys) {
                    Ok(po) => pseudo_offset = po,
                    Err(code) => return code,
                }
            }
            _ => files.extend_from_slice(ops),
        }
    } else {
        files.extend_from_slice(ops);
    }

    if specs.is_empty() && strings_min.is_none() {
        decode_type_string(b"oS", &mut specs, program_name, locale, sys);
    }

    struct OdStream<'a> {
        files: Vec<&'a [u8]>,
        next_idx: usize,
        cur: Option<(i32, bool, &'a [u8])>,
        skip_rem: u64,
        read_rem: Option<u64>,
        ok: bool,
        any_input_ok: bool,
        hit_limit: bool,
        program_name: &'a [u8],
        locale: LocaleKind,
    }

    impl<'a> OdStream<'a> {
        fn open_next(&mut self, sys: &mut dyn Sys) -> bool {
            while self.next_idx < self.files.len() {
                let f = self.files[self.next_idx];
                self.next_idx += 1;
                let (fd, is_stdin, name) = if f == b"-" {
                    (0, true, b"standard input".as_slice())
                } else {
                    match sys.open_file_read(f) {
                        Ok(fd) => (fd, false, f),
                        Err(errno) => {
                            emit_stderr(
                                sys,
                                &format_error(
                                    self.program_name,
                                    Some(errno),
                                    &quote_shell_escape(f, self.locale),
                                ),
                            );
                            self.ok = false;
                            continue;
                        }
                    }
                };
                if self.skip_rem > 0 {
                    if let (Ok(st), Ok(cur)) = (sys.fstat_fd(fd), sys.lseek_cur(fd)) {
                        let blksize = if st.blksize > 0 { st.blksize.max(512) } else { 512 };
                        if (st.mode & 0o170000) == 0o100000 && blksize < st.size && cur >= 0 {
                            let avail = (st.size - cur).max(0) as u64;
                            let adv = avail.min(self.skip_rem);
                            if adv > 0 && sys.lseek_set(fd, cur + adv as i64).is_ok() {
                                self.skip_rem -= adv;
                                self.any_input_ok = true;
                            }
                        }
                    }
                    let mut discard = [0u8; 8192];
                    let mut file_done = false;
                    while self.skip_rem > 0 {
                        let want = usize::try_from(self.skip_rem)
                            .unwrap_or(discard.len())
                            .min(discard.len());
                        let r = if is_stdin {
                            sys.read_stdin(&mut discard[..want])
                        } else {
                            sys.read_fd(fd, &mut discard[..want])
                        };
                        match r {
                            Ok(0) => {
                                self.any_input_ok = true;
                                file_done = true;
                                break;
                            }
                            Ok(n) => {
                                self.any_input_ok = true;
                                self.skip_rem -= n as u64;
                            }
                            Err(errno) => {
                                emit_stderr(
                                    sys,
                                    &format_error(
                                        self.program_name,
                                        Some(errno),
                                        &quote_shell_escape(name, self.locale),
                                    ),
                                );
                                self.ok = false;
                                file_done = true;
                                break;
                            }
                        }
                    }
                    if file_done {
                        if !is_stdin {
                            let _ = sys.close_fd(fd);
                        }
                        continue;
                    }
                }
                self.any_input_ok = true;
                self.cur = Some((fd, is_stdin, name));
                return true;
            }
            false
        }

        fn read_bytes(&mut self, dst: &mut [u8], sys: &mut dyn Sys) -> usize {
            let mut got = 0usize;
            while got < dst.len() {
                if matches!(self.read_rem, Some(0)) {
                    self.hit_limit = true;
                    break;
                }
                if self.cur.is_none() && !self.open_next(sys) {
                    break;
                }
                let (fd, is_stdin, name) = self.cur.unwrap();
                let rem_limit = self
                    .read_rem
                    .map_or(dst.len() - got, |r| usize::try_from(r).unwrap_or(dst.len() - got).min(dst.len() - got));
                let r = if is_stdin {
                    sys.read_stdin(&mut dst[got..got + rem_limit])
                } else {
                    sys.read_fd(fd, &mut dst[got..got + rem_limit])
                };
                match r {
                    Ok(0) => {
                        self.any_input_ok = true;
                        if !is_stdin {
                            let _ = sys.close_fd(fd);
                        }
                        self.cur = None;
                    }
                    Ok(n) => {
                        self.any_input_ok = true;
                        got += n;
                        if let Some(ref mut rem) = self.read_rem {
                            *rem -= n as u64;
                            if *rem == 0 {
                                self.hit_limit = true;
                                break;
                            }
                        }
                    }
                    Err(errno) => {
                        emit_stderr(
                            sys,
                            &format_error(
                                self.program_name,
                                Some(errno),
                                &quote_shell_escape(name, self.locale),
                            ),
                        );
                        self.ok = false;
                        if !is_stdin {
                            let _ = sys.close_fd(fd);
                        }
                        self.cur = None;
                    }
                }
            }
            got
        }

        fn close(&mut self, sys: &mut dyn Sys) {
            if let Some((fd, is_stdin, _)) = self.cur.take() {
                if !is_stdin {
                    let _ = sys.close_fd(fd);
                }
            }
        }
    }

    let in_files: Vec<&[u8]> = if files.is_empty() {
        vec![b"-".as_slice()]
    } else {
        files
    };
    let mut od_in = OdStream {
        files: in_files,
        next_idx: 0,
        cur: None,
        skip_rem: skip_bytes,
        read_rem: read_limit,
        ok: true,
        any_input_ok: false,
        hit_limit: false,
        program_name,
        locale,
    };

    let mut out = Vec::new();
    let addr_base = pseudo_offset.unwrap_or(skip_bytes);

    if let Some(min_len) = strings_min {
        let mut chunk = [0u8; 4096];
        let mut offset = 0u64;
        let mut str_start = 0u64;
        let mut cur_str: Vec<u8> = Vec::new();
        loop {
            let n = od_in.read_bytes(&mut chunk, sys);
            if n == 0 {
                if !od_in.any_input_ok && offset == 0 {
                    od_in.close(sys);
                    return 1;
                }
                break;
            }
            for &b in &chunk[..n] {
                if is_od_print(b, locale) {
                    if cur_str.is_empty() {
                        str_start = offset;
                    }
                    cur_str.push(b);
                } else {
                    if b == 0 && cur_str.len() >= min_len {
                        if addr_radix != AddressRadix::None {
                            format_addr(&mut out, addr_radix, addr_base + str_start);
                            out.push(b' ');
                        }
                        out.extend_from_slice(&cur_str);
                        out.push(b'\n');
                        if out.len() >= 4096 {
                            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                                od_in.close(sys);
                                return code;
                            }
                            out.clear();
                        }
                    }
                    cur_str.clear();
                }
                offset += 1;
            }
        }
        if od_in.hit_limit && cur_str.len() >= min_len {
            if addr_radix != AddressRadix::None {
                format_addr(&mut out, addr_radix, addr_base + str_start);
                out.push(b' ');
            }
            out.extend_from_slice(&cur_str);
            out.push(b'\n');
        }
        od_in.close(sys);
        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
        }
        return i32::from(!od_in.ok);
    }

    let mut max_dw = 1usize;
    for sp in &specs {
        // lcm of datum_width
        let mut a = max_dw;
        let mut b = sp.datum_width;
        while b != 0 {
            let t = a % b;
            a = b;
            b = t;
        }
        max_dw = (max_dw / a) * sp.datum_width;
    }
    let bytes_per_block = if let Some(w) = width_bytes_opt {
        if w % max_dw == 0 { w } else { ((w / max_dw).max(1)) * max_dw }
    } else {
        16usize.max(max_dw)
    };

    let max_line_w = specs
        .iter()
        .map(|sp| (bytes_per_block / sp.datum_width) * (sp.field_width + 1))
        .max()
        .unwrap_or(0);
    let pad_widths: Vec<usize> = specs
        .iter()
        .map(|sp| max_line_w - (bytes_per_block / sp.datum_width) * sp.field_width)
        .collect();
    let addr_pad_len = match addr_radix {
        AddressRadix::Octal | AddressRadix::Decimal => 7,
        AddressRadix::Hex => 6,
        AddressRadix::None => 0,
    };

    let mut offset = 0u64;
    let mut block_buf = vec![0u8; bytes_per_block];
    let mut prev_block: Option<Vec<u8>> = None;
    let mut prev_star = false;
    loop {
        let n = od_in.read_bytes(&mut block_buf, sys);
        if n == 0 {
            if !od_in.any_input_ok && offset == 0 {
                od_in.close(sys);
                return 1;
            }
            break;
        }
        let block = &block_buf[..n];
        if !dup && block.len() == bytes_per_block && prev_block.as_deref() == Some(block) {
            if !prev_star {
                out.extend_from_slice(b"*\n");
                prev_star = true;
            }
            offset += n as u64;
            continue;
        }
        prev_star = false;
        prev_block = if block.len() == bytes_per_block {
            Some(block.to_vec())
        } else {
            None
        };
        for (idx, sp) in specs.iter().enumerate() {
            if idx == 0 {
                format_addr(&mut out, addr_radix, addr_base + offset);
            } else {
                out.resize(out.len() + addr_pad_len, b' ');
            }
            let fields = bytes_per_block / sp.datum_width;
            let blank = (bytes_per_block - block.len()) / sp.datum_width;
            let total_pad = pad_widths[idx];
            let mut pad_remaining = total_pad;
            let mut pos = 0usize;
            for i in (blank + 1..=fields).rev() {
                let next_pad = od_pad_at(fields, i - 1, total_pad);
                let adj = (pad_remaining - next_pad) + sp.field_width;
                let c_end = (pos + sp.datum_width).min(block.len());
                render_field(&mut out, sp.fmt, &block[pos..c_end], adj, endian, dec_pt, locale);
                pad_remaining = next_pad;
                pos += sp.datum_width;
            }
            if sp.hexl_trailer {
                out.resize(out.len() + blank * sp.field_width + od_pad_at(fields, blank, total_pad), b' ');
                out.extend_from_slice(b"  >");
                for &b in block {
                    out.push(if is_od_print(b, locale) { b } else { b'.' });
                }
                out.push(b'<');
            }
            out.push(b'\n');
        }
        offset += n as u64;
        if out.len() >= 4096 {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                od_in.close(sys);
                return code;
            }
            out.clear();
        }
    }
    od_in.close(sys);

    if addr_radix != AddressRadix::None && (offset > 0 || traditional || skip_bytes > 0) {
        format_addr(&mut out, addr_radix, addr_base + offset);
        out.push(b'\n');
    } else if addr_radix != AddressRadix::None && offset == 0 {
        format_addr(&mut out, addr_radix, addr_base);
        out.push(b'\n');
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!od_in.ok)
}
