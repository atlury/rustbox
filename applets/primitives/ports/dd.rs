// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{Author, append_try_help, format_error, format_version_authors};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_sys::primitives::{
    AlignedBuf, DD_O_APPEND, DD_O_CREAT, DD_O_DIRECT, DD_O_DIRECTORY, DD_O_DSYNC, DD_O_EXCL,
    DD_O_NOATIME, DD_O_NOCTTY, DD_O_NOFOLLOW, DD_O_NONBLOCK, DD_O_SYNC, DD_O_TRUNC, FileStat, Sys,
};

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const DEFAULT_BLOCKSIZE: usize = 512;
const IO_BUFSIZE: i64 = 128 * 1024;
const NS_PER_SEC: i128 = 1_000_000_000;

const EINTR_ERR: i32 = 4;
const EINVAL_ERR: i32 = 22;
const ESPIPE_ERR: i32 = 29;
const EOVERFLOW_ERR: i32 = 75;
const ENOSPC_ERR: i32 = 28;

const C_ASCII: u32 = 1 << 0;
const C_EBCDIC: u32 = 1 << 1;
const C_IBM: u32 = 1 << 2;
const C_BLOCK: u32 = 1 << 3;
const C_UNBLOCK: u32 = 1 << 4;
const C_LCASE: u32 = 1 << 5;
const C_UCASE: u32 = 1 << 6;
const C_SPARSE: u32 = 1 << 7;
const C_SWAB: u32 = 1 << 8;
const C_NOERROR: u32 = 1 << 9;
const C_NOCREAT: u32 = 1 << 10;
const C_EXCL: u32 = 1 << 11;
const C_NOTRUNC: u32 = 1 << 12;
const C_SYNC: u32 = 1 << 13;
const C_FDATASYNC: u32 = 1 << 14;
const C_FSYNC: u32 = 1 << 15;
const C_TWOBUFS: u32 = 1 << 16;

const P_FULLBLOCK: u32 = 1 << 20;
const P_NOCACHE: u32 = 1 << 21;
const P_COUNT_BYTES: u32 = 1 << 22;
const P_SKIP_BYTES: u32 = 1 << 23;
const P_SEEK_BYTES: u32 = 1 << 24;

#[rustfmt::skip]
static ASCII_TO_EBCDIC: [u8; 256] = [
    0o000, 0o001, 0o002, 0o003, 0o067, 0o055, 0o056, 0o057,
    0o026, 0o005, 0o045, 0o013, 0o014, 0o015, 0o016, 0o017,
    0o020, 0o021, 0o022, 0o023, 0o074, 0o075, 0o062, 0o046,
    0o030, 0o031, 0o077, 0o047, 0o034, 0o035, 0o036, 0o037,
    0o100, 0o132, 0o177, 0o173, 0o133, 0o154, 0o120, 0o175,
    0o115, 0o135, 0o134, 0o116, 0o153, 0o140, 0o113, 0o141,
    0o360, 0o361, 0o362, 0o363, 0o364, 0o365, 0o366, 0o367,
    0o370, 0o371, 0o172, 0o136, 0o114, 0o176, 0o156, 0o157,
    0o174, 0o301, 0o302, 0o303, 0o304, 0o305, 0o306, 0o307,
    0o310, 0o311, 0o321, 0o322, 0o323, 0o324, 0o325, 0o326,
    0o327, 0o330, 0o331, 0o342, 0o343, 0o344, 0o345, 0o346,
    0o347, 0o350, 0o351, 0o255, 0o340, 0o275, 0o232, 0o155,
    0o171, 0o201, 0o202, 0o203, 0o204, 0o205, 0o206, 0o207,
    0o210, 0o211, 0o221, 0o222, 0o223, 0o224, 0o225, 0o226,
    0o227, 0o230, 0o231, 0o242, 0o243, 0o244, 0o245, 0o246,
    0o247, 0o250, 0o251, 0o300, 0o117, 0o320, 0o137, 0o007,
    0o040, 0o041, 0o042, 0o043, 0o044, 0o025, 0o006, 0o027,
    0o050, 0o051, 0o052, 0o053, 0o054, 0o011, 0o012, 0o033,
    0o060, 0o061, 0o032, 0o063, 0o064, 0o065, 0o066, 0o010,
    0o070, 0o071, 0o072, 0o073, 0o004, 0o024, 0o076, 0o341,
    0o101, 0o102, 0o103, 0o104, 0o105, 0o106, 0o107, 0o110,
    0o111, 0o121, 0o122, 0o123, 0o124, 0o125, 0o126, 0o127,
    0o130, 0o131, 0o142, 0o143, 0o144, 0o145, 0o146, 0o147,
    0o150, 0o151, 0o160, 0o161, 0o162, 0o163, 0o164, 0o165,
    0o166, 0o167, 0o170, 0o200, 0o212, 0o213, 0o214, 0o215,
    0o216, 0o217, 0o220, 0o152, 0o233, 0o234, 0o235, 0o236,
    0o237, 0o240, 0o252, 0o253, 0o254, 0o112, 0o256, 0o257,
    0o260, 0o261, 0o262, 0o263, 0o264, 0o265, 0o266, 0o267,
    0o270, 0o271, 0o272, 0o273, 0o274, 0o241, 0o276, 0o277,
    0o312, 0o313, 0o314, 0o315, 0o316, 0o317, 0o332, 0o333,
    0o334, 0o335, 0o336, 0o337, 0o352, 0o353, 0o354, 0o355,
    0o356, 0o357, 0o372, 0o373, 0o374, 0o375, 0o376, 0o377,
];

#[rustfmt::skip]
static ASCII_TO_IBM: [u8; 256] = [
    0o000, 0o001, 0o002, 0o003, 0o067, 0o055, 0o056, 0o057,
    0o026, 0o005, 0o045, 0o013, 0o014, 0o015, 0o016, 0o017,
    0o020, 0o021, 0o022, 0o023, 0o074, 0o075, 0o062, 0o046,
    0o030, 0o031, 0o077, 0o047, 0o034, 0o035, 0o036, 0o037,
    0o100, 0o132, 0o177, 0o173, 0o133, 0o154, 0o120, 0o175,
    0o115, 0o135, 0o134, 0o116, 0o153, 0o140, 0o113, 0o141,
    0o360, 0o361, 0o362, 0o363, 0o364, 0o365, 0o366, 0o367,
    0o370, 0o371, 0o172, 0o136, 0o114, 0o176, 0o156, 0o157,
    0o174, 0o301, 0o302, 0o303, 0o304, 0o305, 0o306, 0o307,
    0o310, 0o311, 0o321, 0o322, 0o323, 0o324, 0o325, 0o326,
    0o327, 0o330, 0o331, 0o342, 0o343, 0o344, 0o345, 0o346,
    0o347, 0o350, 0o351, 0o255, 0o340, 0o275, 0o137, 0o155,
    0o171, 0o201, 0o202, 0o203, 0o204, 0o205, 0o206, 0o207,
    0o210, 0o211, 0o221, 0o222, 0o223, 0o224, 0o225, 0o226,
    0o227, 0o230, 0o231, 0o242, 0o243, 0o244, 0o245, 0o246,
    0o247, 0o250, 0o251, 0o300, 0o117, 0o320, 0o241, 0o007,
    0o040, 0o041, 0o042, 0o043, 0o044, 0o025, 0o006, 0o027,
    0o050, 0o051, 0o052, 0o053, 0o054, 0o011, 0o012, 0o033,
    0o060, 0o061, 0o032, 0o063, 0o064, 0o065, 0o066, 0o010,
    0o070, 0o071, 0o072, 0o073, 0o004, 0o024, 0o076, 0o341,
    0o101, 0o102, 0o103, 0o104, 0o105, 0o106, 0o107, 0o110,
    0o111, 0o121, 0o122, 0o123, 0o124, 0o125, 0o126, 0o127,
    0o130, 0o131, 0o142, 0o143, 0o144, 0o145, 0o146, 0o147,
    0o150, 0o151, 0o160, 0o161, 0o162, 0o163, 0o164, 0o165,
    0o166, 0o167, 0o170, 0o200, 0o212, 0o213, 0o214, 0o215,
    0o216, 0o217, 0o220, 0o232, 0o233, 0o234, 0o235, 0o236,
    0o237, 0o240, 0o252, 0o253, 0o254, 0o255, 0o256, 0o257,
    0o260, 0o261, 0o262, 0o263, 0o264, 0o265, 0o266, 0o267,
    0o270, 0o271, 0o272, 0o273, 0o274, 0o275, 0o276, 0o277,
    0o312, 0o313, 0o314, 0o315, 0o316, 0o317, 0o332, 0o333,
    0o334, 0o335, 0o336, 0o337, 0o352, 0o353, 0o354, 0o355,
    0o356, 0o357, 0o372, 0o373, 0o374, 0o375, 0o376, 0o377,
];

#[rustfmt::skip]
static EBCDIC_TO_ASCII: [u8; 256] = [
    0o000, 0o001, 0o002, 0o003, 0o234, 0o011, 0o206, 0o177,
    0o227, 0o215, 0o216, 0o013, 0o014, 0o015, 0o016, 0o017,
    0o020, 0o021, 0o022, 0o023, 0o235, 0o205, 0o010, 0o207,
    0o030, 0o031, 0o222, 0o217, 0o034, 0o035, 0o036, 0o037,
    0o200, 0o201, 0o202, 0o203, 0o204, 0o012, 0o027, 0o033,
    0o210, 0o211, 0o212, 0o213, 0o214, 0o005, 0o006, 0o007,
    0o220, 0o221, 0o026, 0o223, 0o224, 0o225, 0o226, 0o004,
    0o230, 0o231, 0o232, 0o233, 0o024, 0o025, 0o236, 0o032,
    0o040, 0o240, 0o241, 0o242, 0o243, 0o244, 0o245, 0o246,
    0o247, 0o250, 0o325, 0o056, 0o074, 0o050, 0o053, 0o174,
    0o046, 0o251, 0o252, 0o253, 0o254, 0o255, 0o256, 0o257,
    0o260, 0o261, 0o041, 0o044, 0o052, 0o051, 0o073, 0o176,
    0o055, 0o057, 0o262, 0o263, 0o264, 0o265, 0o266, 0o267,
    0o270, 0o271, 0o313, 0o054, 0o045, 0o137, 0o076, 0o077,
    0o272, 0o273, 0o274, 0o275, 0o276, 0o277, 0o300, 0o301,
    0o302, 0o140, 0o072, 0o043, 0o100, 0o047, 0o075, 0o042,
    0o303, 0o141, 0o142, 0o143, 0o144, 0o145, 0o146, 0o147,
    0o150, 0o151, 0o304, 0o305, 0o306, 0o307, 0o310, 0o311,
    0o312, 0o152, 0o153, 0o154, 0o155, 0o156, 0o157, 0o160,
    0o161, 0o162, 0o136, 0o314, 0o315, 0o316, 0o317, 0o320,
    0o321, 0o345, 0o163, 0o164, 0o165, 0o166, 0o167, 0o170,
    0o171, 0o172, 0o322, 0o323, 0o324, 0o133, 0o326, 0o327,
    0o330, 0o331, 0o332, 0o333, 0o334, 0o335, 0o336, 0o337,
    0o340, 0o341, 0o342, 0o343, 0o344, 0o135, 0o346, 0o347,
    0o173, 0o101, 0o102, 0o103, 0o104, 0o105, 0o106, 0o107,
    0o110, 0o111, 0o350, 0o351, 0o352, 0o353, 0o354, 0o355,
    0o175, 0o112, 0o113, 0o114, 0o115, 0o116, 0o117, 0o120,
    0o121, 0o122, 0o356, 0o357, 0o360, 0o361, 0o362, 0o363,
    0o134, 0o237, 0o123, 0o124, 0o125, 0o126, 0o127, 0o130,
    0o131, 0o132, 0o364, 0o365, 0o366, 0o367, 0o370, 0o371,
    0o060, 0o061, 0o062, 0o063, 0o064, 0o065, 0o066, 0o067,
    0o070, 0o071, 0o372, 0o373, 0o374, 0o375, 0o376, 0o377,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusLevel {
    Default,
    None,
    Noxfer,
    Progress,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPERAND]...\n",
            "  or:  @PROG@ OPTION\n",
            "Copy a file, converting and formatting according to the operands.\n\n",
            "  bs=BYTES        read and write up to BYTES bytes at a time (default: 512);\n",
            "                  overrides ibs and obs\n",
            "  cbs=BYTES       convert BYTES bytes at a time\n",
            "  conv=CONVS      convert the file as per the comma separated symbol list\n",
            "  count=N         copy only N input blocks\n",
            "  ibs=BYTES       read up to BYTES bytes at a time (default: 512)\n",
            "  if=FILE         read from FILE instead of stdin\n",
            "  iflag=FLAGS     read as per the comma separated symbol list\n",
            "  obs=BYTES       write BYTES bytes at a time (default: 512)\n",
            "  of=FILE         write to FILE instead of stdout\n",
            "  oflag=FLAGS     write as per the comma separated symbol list\n",
            "  seek=N          (or oseek=N) skip N obs-sized blocks at start of output\n",
            "  skip=N          (or iseek=N) skip N ibs-sized blocks at start of input\n",
            "  status=LEVEL    The LEVEL of information to print to stderr;\n",
            "                  'none' suppresses everything but error messages,\n",
            "                  'noxfer' suppresses the final transfer statistics,\n",
            "                  'progress' shows periodic transfer statistics\n\n",
            "N and BYTES may be followed by the following multiplicative suffixes:\n",
            "c=1, w=2, b=512, kB=1000, K=1024, MB=1000*1000, M=1024*1024, xM=M,\n",
            "GB=1000*1000*1000, G=1024*1024*1024, and so on for T, P, E, Z, Y, R, Q.\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n",
            "If N ends in 'B', it counts bytes not blocks.\n\n",
        )
        .as_bytes(),
        b"",
        "dd",
    )
}

fn format_usage_fail(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    append_try_help(&mut out, program_name);
    out
}

fn human_bytes_dd(bytes: u128, base_1024: bool, from_mul: u128, to_div: u128) -> (Vec<u8>, bool) {
    let base: u128 = if base_1024 { 1024 } else { 1000 };
    let letters = b" KMGTPEZYRQ";
    let divisor_unit = to_div.max(1);
    let total = bytes.saturating_mul(from_mul);

    let mut pow_unit: u128 = 1;
    let mut exp = 0usize;
    while exp + 1 < letters.len() {
        let Some(next_pow) = pow_unit.checked_mul(base) else {
            break;
        };
        let Some(den) = divisor_unit.checked_mul(next_pow) else {
            break;
        };
        if total < den {
            break;
        }
        pow_unit = next_pow;
        exp += 1;
    }

    let den = divisor_unit.saturating_mul(pow_unit).max(1);
    if exp == 0 {
        let q = (total + den / 2) / den;
        return (format!("{q} B").into_bytes(), false);
    }

    let tenths = (total.saturating_mul(10) + den / 2) / den;
    if tenths < 100 {
        let s = if !base_1024 && exp == 1 {
            b"kB".to_vec()
        } else if base_1024 {
            vec_unit(letters[exp], true)
        } else {
            vec_unit(letters[exp], false)
        };
        let mut out = format!("{}.{}{} ", tenths / 10, tenths % 10, "").into_bytes();
        out.extend_from_slice(&s);
        return (out, true);
    }
    let whole = (tenths + 5) / 10;
    let mut out = format!("{whole} ").into_bytes();
    if !base_1024 && exp == 1 {
        out.extend_from_slice(b"kB");
    } else if base_1024 {
        out.extend_from_slice(&vec_unit(letters[exp], true));
    } else {
        out.extend_from_slice(&vec_unit(letters[exp], false));
    }
    (out, true)
}

fn vec_unit(letter: u8, iec: bool) -> Vec<u8> {
    if iec {
        let mut v = Vec::with_capacity(3);
        v.push(letter);
        v.push(b'i');
        v.push(b'B');
        v
    } else {
        let mut v = Vec::with_capacity(2);
        v.push(letter);
        v.push(b'B');
        v
    }
}

fn format_delta_g(delta_ns: i128) -> Vec<u8> {
    if delta_ns <= 0 {
        return b"0 s".to_vec();
    }
    let secs = (delta_ns as f64) / 1e9_f64;
    // Match printf("%g s", delta_s) for common timescales
    let s = if !(1e-4..1e6).contains(&secs) {
        format!("{secs:.6e}")
    } else {
        let mut tmp = format!("{secs:.6}");
        if tmp.contains('.') {
            while tmp.ends_with('0') {
                tmp.pop();
            }
            if tmp.ends_with('.') {
                tmp.pop();
            }
        }
        tmp
    };
    let mut out = s.into_bytes();
    out.extend_from_slice(b" s");
    out
}

#[derive(Clone, Copy)]
enum IntParseErr {
    Ok,
    Invalid,
    Overflow,
}

fn parse_dd_single_factor(s: &[u8]) -> (u64, usize, bool, IntParseErr) {
    // Parse <digits>[optional suffix][optional B], return (val, consumed, has_B, err)
    if s.is_empty() || !s[0].is_ascii_digit() {
        return (0, 0, false, IntParseErr::Invalid);
    }
    let mut i = 0usize;
    let mut val = 0u64;
    let mut ov = false;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = u64::from(s[i] - b'0');
        match val.checked_mul(10).and_then(|v| v.checked_add(d)) {
            Some(next) => val = next,
            None => ov = true,
        }
        i += 1;
    }
    if i == s.len() {
        return if ov || val > i64::MAX as u64 {
            (i64::MAX as u64, i, false, IntParseErr::Overflow)
        } else {
            (val, i, false, IntParseErr::Ok)
        };
    }

    if s[i] == b'B' {
        return (
            if ov || val > i64::MAX as u64 { i64::MAX as u64 } else { val },
            i + 1,
            true,
            if ov || val > i64::MAX as u64 { IntParseErr::Overflow } else { IntParseErr::Ok },
        );
    }

    if s[i] == b'x' {
        return (
            if ov || val > i64::MAX as u64 { i64::MAX as u64 } else { val },
            i,
            false,
            if ov || val > i64::MAX as u64 { IntParseErr::Overflow } else { IntParseErr::Ok },
        );
    }

    let suffix_ch = s[i];
    let rest = &s[i..];
    let (base, exp, sfx_len): (u128, u32, Option<usize>) = match suffix_ch {
        b'b' => (512, 1, Some(1)),
        b'c' => (1, 1, Some(1)),
        b'w' => (2, 1, Some(1)),
        b'K' | b'k' | b'M' | b'G' | b'T' | b'P' | b'E' | b'Z' | b'Y' | b'R' | b'Q' => {
            let exp = match suffix_ch {
                b'K' | b'k' => 1,
                b'M' => 2,
                b'G' => 3,
                b'T' => 4,
                b'P' => 5,
                b'E' => 6,
                b'Z' => 7,
                b'Y' => 8,
                b'R' => 9,
                b'Q' => 10,
                _ => 0,
            };
            if rest.len() >= 3 && rest[1] == b'i' && rest[2] == b'B' {
                (1024, exp, Some(3))
            } else if rest.len() >= 2 && rest[1] == b'B' {
                (1000, exp, Some(2))
            } else if rest.len() >= 2 && rest[1] == b'D' {
                (1000, exp, Some(2))
            } else {
                (1024, exp, Some(1))
            }
        }
        _ => return (0, i, false, IntParseErr::Invalid),
    };

    let mut consumed = i + sfx_len.unwrap();
    let has_b = if consumed < s.len() && s[consumed] == b'B' && s[consumed - 1] != b'B' {
        consumed += 1;
        true
    } else {
        false
    };

    let mut mult = 1u128;
    let mut mult_ov = ov;
    if !mult_ov {
        for _ in 0..exp {
            match mult.checked_mul(base) {
                Some(next) => mult = next,
                None => {
                    mult_ov = true;
                    break;
                }
            }
        }
    }
    let final_res = if mult_ov {
        None
    } else {
        u128::from(val).checked_mul(mult).and_then(|v| i64::try_from(v).ok())
    };
    match final_res {
        Some(v) => (v as u64, consumed, has_b, IntParseErr::Ok),
        None => (i64::MAX as u64, consumed, has_b, IntParseErr::Overflow),
    }
}

fn parse_dd_integer(
    raw: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
) -> (u64, bool, IntParseErr) {
    let mut s = raw;
    let mut result: i64 = 1;
    let mut overflow = false;
    let mut warn_zero = false;
    let mut any_has_b = false;
    let final_err;

    loop {
        let (n, consumed, has_b, err) = parse_dd_single_factor(s);
        any_has_b |= has_b;
        let tail = &s[consumed..];
        let multiply = !tail.is_empty() && tail[0] == b'x';

        if multiply && s.starts_with(b"0x") {
            warn_zero = true;
        }

        if !multiply && !tail.is_empty() {
            final_err = IntParseErr::Invalid;
            break;
        }
        if matches!(err, IntParseErr::Invalid) {
            final_err = IntParseErr::Invalid;
            break;
        }
        if matches!(err, IntParseErr::Overflow) {
            overflow = true;
        }

        if n == 0 {
            result = 0;
        } else if result != 0 {
            match result.checked_mul(n as i64) {
                Some(prod) => result = prod,
                None => overflow = true,
            }
        }

        if !multiply {
            final_err = IntParseErr::Ok;
            break;
        }
        s = &tail[1..];
        if s.is_empty() {
            final_err = IntParseErr::Invalid;
            break;
        }
    }

    if matches!(final_err, IntParseErr::Ok) {
        if result == 0 {
            if warn_zero {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"warning: '0x' is a zero multiplier; use '00x' if that is intended",
                    ),
                );
            }
            return (0, any_has_b, IntParseErr::Ok);
        }
        if overflow {
            return (i64::MAX as u64, any_has_b, IntParseErr::Overflow);
        }
        return (result as u64, any_has_b, IntParseErr::Ok);
    }
    let _ = quote_locale(raw, locale);
    (0, any_has_b, final_err)
}

fn parse_conv_symbol(sym: &[u8]) -> Option<u32> {
    match sym {
        b"ascii" => Some(C_ASCII | C_UNBLOCK | C_TWOBUFS),
        b"ebcdic" => Some(C_EBCDIC | C_BLOCK | C_TWOBUFS),
        b"ibm" => Some(C_IBM | C_BLOCK | C_TWOBUFS),
        b"block" => Some(C_BLOCK | C_TWOBUFS),
        b"unblock" => Some(C_UNBLOCK | C_TWOBUFS),
        b"lcase" => Some(C_LCASE | C_TWOBUFS),
        b"ucase" => Some(C_UCASE | C_TWOBUFS),
        b"sparse" => Some(C_SPARSE),
        b"swab" => Some(C_SWAB | C_TWOBUFS),
        b"noerror" => Some(C_NOERROR),
        b"nocreat" => Some(C_NOCREAT),
        b"excl" => Some(C_EXCL),
        b"notrunc" => Some(C_NOTRUNC),
        b"sync" => Some(C_SYNC),
        b"fdatasync" => Some(C_FDATASYNC),
        b"fsync" => Some(C_FSYNC),
        _ => None,
    }
}

fn parse_flag_symbol(sym: &[u8]) -> Option<u32> {
    match sym {
        b"append" => Some(DD_O_APPEND),
        b"direct" => Some(DD_O_DIRECT),
        b"directory" => Some(DD_O_DIRECTORY),
        b"dsync" => Some(DD_O_DSYNC),
        b"noatime" => Some(DD_O_NOATIME),
        b"nocache" => Some(P_NOCACHE),
        b"noctty" => Some(DD_O_NOCTTY),
        b"nofollow" => Some(DD_O_NOFOLLOW),
        b"nonblock" => Some(DD_O_NONBLOCK),
        b"sync" => Some(DD_O_SYNC),
        b"fullblock" => Some(P_FULLBLOCK),
        b"count_bytes" => Some(P_COUNT_BYTES),
        b"skip_bytes" => Some(P_SKIP_BYTES),
        b"seek_bytes" => Some(P_SEEK_BYTES),
        _ => None,
    }
}

fn parse_symbol_list<F>(
    raw: &[u8],
    exclusive: bool,
    err_label: &[u8],
    lookup: F,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
) -> Result<u32, i32>
where
    F: Fn(&[u8]) -> Option<u32>,
{
    let mut val = 0u32;
    for part in raw.split(|&b| b == b',') {
        let Some(bits) = lookup(part) else {
            let mut msg = Vec::from(err_label);
            push_bytes!(msg, b": ", &quote_locale(part, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            emit_stderr(sys, &format_usage_fail(program_name));
            return Err(1);
        };
        if exclusive {
            val = bits;
        } else {
            val |= bits;
        }
    }
    Ok(val)
}

struct DdState<'a> {
    program_name: &'a [u8],
    locale: LocaleKind,
    in_file: &'a [u8],
    out_file: &'a [u8],
    in_fd: i32,
    out_fd: i32,
    ibs: usize,
    obs: usize,
    cbs: usize,
    conv: u32,
    in_flags: u32,
    out_flags: u32,
    status: StatusLevel,
    skip_records: i64,
    skip_bytes: usize,
    seek_records: i64,
    seek_bytes: usize,
    max_records: i64,
    max_bytes: usize,
    r_full: u64,
    r_partial: u64,
    w_full: u64,
    w_partial: u64,
    w_bytes: u64,
    reported_w_bytes: u64,
    r_truncate: u64,
    partread: usize,
    prev_nread: Option<usize>,
    warn_partial_read: bool,
    input_seekable: bool,
    input_seek_errno: i32,
    input_offset: i64,
    output_offset: Option<i64>,
    i_nocache: bool,
    o_nocache: bool,
    i_nocache_eof: bool,
    o_nocache_eof: bool,
    i_pending: i64,
    o_pending: i64,
    final_op_was_seek: bool,
    page_size: usize,
    start_ns: i128,
    next_ns: i128,
    progress_len: usize,
    trans_table: [u8; 256],
    translation_needed: bool,
    newline_ch: u8,
    space_ch: u8,
    col: usize,
    pending_spaces: usize,
    oc: usize,
    ibuf: Option<AlignedBuf>,
    obuf: Option<AlignedBuf>,
    shared_one_buf: bool,
    cleaned: bool,
}

impl<'a> DdState<'a> {
    fn now_ns(sys: &Sys) -> i128 {
        match sys.clock_boottime_timespec() {
            Ok((s, ns)) => (s as i128) * NS_PER_SEC + (ns as i128),
            Err(_) => 0,
        }
    }

    fn diagnose(&self, sys: &mut Sys, errno: Option<i32>, msg: &[u8]) {
        emit_stderr(sys, &format_error(self.program_name, errno, msg));
    }

    fn diagnose_mem(&self, sys: &mut Sys, label: &[u8], sz: usize) {
        let (iec, _) = human_bytes_dd(sz as u128, true, 1, 1);
        let mut msg = Vec::new();
        push_bytes!(msg,
            b"memory exhausted by ", label, b" of size ", format!("{sz} bytes (").as_bytes(), &iec
        );
        msg.push(b')');
        self.diagnose(sys, None, &msg);
    }

    fn alloc_ibuf(&mut self, sys: &mut Sys) -> Result<(), i32> {
        if self.ibuf.is_some() {
            return Ok(());
        }
        let extra = usize::from((self.conv & C_SWAB) != 0);
        let Some(need) = self.ibs.checked_add(extra) else {
            self.diagnose_mem(sys, b"input buffer", self.ibs);
            return Err(1);
        };
        let Some(buf) = AlignedBuf::try_new(need, self.page_size) else {
            self.diagnose_mem(sys, b"input buffer", self.ibs);
            return Err(1);
        };
        self.ibuf = Some(buf);
        Ok(())
    }

    fn alloc_obuf(&mut self, sys: &mut Sys) -> Result<(), i32> {
        if self.obuf.is_some() || (self.shared_one_buf && self.ibuf.is_some()) {
            return Ok(());
        }
        if (self.conv & C_TWOBUFS) != 0 {
            let Some(buf) = AlignedBuf::try_new(self.obs, self.page_size) else {
                self.diagnose_mem(sys, b"output buffer", self.obs);
                return Err(1);
            };
            self.obuf = Some(buf);
        } else {
            self.alloc_ibuf(sys)?;
            self.shared_one_buf = true;
        }
        Ok(())
    }

    fn advance_input_offset(&mut self, offset: i64) {
        if self.input_offset >= 0 {
            match self.input_offset.checked_add(offset) {
                Some(next) => self.input_offset = next,
                None => self.input_offset = -1,
            }
        }
    }

    fn print_xfer_stats(&mut self, progress_ns: Option<i128>, sys: &mut Sys) {
        let now = progress_ns.unwrap_or_else(|| Self::now_ns(sys));
        let delta_ns = now - self.start_ns;
        let (si, si_has_pfx) = human_bytes_dd(self.w_bytes as u128, false, 1, 1);
        let (iec, iec_has_pfx) = human_bytes_dd(self.w_bytes as u128, true, 1, 1);

        let bps: Vec<u8> = if delta_ns > 0 {
            let (mut rate, _) =
                human_bytes_dd(self.w_bytes as u128, false, NS_PER_SEC as u128, delta_ns as u128);
            rate.extend_from_slice(b"/s");
            rate
        } else {
            b"Infinity B/s".to_vec()
        };

        let delta_str: Vec<u8> = if progress_ns.is_some() {
            let secs = if delta_ns > 0 { (delta_ns + NS_PER_SEC / 2) / NS_PER_SEC } else { 0 };
            format!("{secs} s").into_bytes()
        } else {
            format_delta_g(delta_ns)
        };

        let mut line = Vec::new();
        if progress_ns.is_some() {
            line.push(b'\r');
        }
        if !si_has_pfx {
            let noun = if self.w_bytes == 1 { "byte" } else { "bytes" };
            line.extend_from_slice(format!("{} {noun} copied, ", self.w_bytes).as_bytes());
        } else if !iec_has_pfx {
            push_bytes!(line, format!("{} bytes (", self.w_bytes).as_bytes(), &si, b") copied, ");
        } else {
            push_bytes!(line,
                format!("{} bytes (", self.w_bytes).as_bytes(), &si, b", ", &iec, b") copied, "
            );
        }
        push_bytes!(line, &delta_str, b", ", &bps);

        let stats_len = line.len().saturating_sub(usize::from(progress_ns.is_some()));
        if progress_ns.is_some() {
            if stats_len < self.progress_len {
                line.extend(core::iter::repeat_n(b' ', self.progress_len - stats_len));
            }
            self.progress_len = stats_len;
        } else {
            line.push(b'\n');
        }
        emit_stderr(sys, &line);
        self.reported_w_bytes = self.w_bytes;
    }

    fn print_stats(&mut self, sys: &mut Sys) {
        if self.status == StatusLevel::None {
            return;
        }
        if self.progress_len > 0 {
            emit_stderr(sys, b"\n");
            self.progress_len = 0;
        }
        let mut s = format!(
            "{}+{} records in\n{}+{} records out\n",
            self.r_full, self.r_partial, self.w_full, self.w_partial
        )
        .into_bytes();
        if self.r_truncate != 0 {
            let noun = if self.r_truncate == 1 {
                "truncated record"
            } else {
                "truncated records"
            };
            s.extend_from_slice(format!("{} {noun}\n", self.r_truncate).as_bytes());
        }
        emit_stderr(sys, &s);
        if self.status == StatusLevel::Noxfer {
            return;
        }
        self.print_xfer_stats(None, sys);
    }

    fn process_signals(&mut self, sys: &mut Sys) {
        let count = sys.dd_take_sigusr1();
        for _ in 0..count {
            self.print_stats(sys);
        }
    }

    fn synchronize_output(&mut self, sys: &mut Sys) -> i32 {
        let mask = self.conv;
        self.conv &= !(C_FDATASYNC | C_FSYNC);
        let mut exit_status = 0i32;
        let mut try_fsync = (mask & C_FSYNC) != 0;

        if (mask & C_FDATASYNC) != 0 {
            loop {
                self.process_signals(sys);
                match sys.fsync_fd(self.out_fd, true) {
                    Ok(()) => break,
                    Err(EINTR_ERR) => continue,
                    Err(e) => {
                        if e != 38 && e != EINVAL_ERR {
                            let mut msg = Vec::from(&b"fdatasync failed for "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                            self.diagnose(sys, Some(e), &msg);
                            exit_status = 1;
                        }
                        try_fsync = true;
                        break;
                    }
                }
            }
        }
        if try_fsync {
            loop {
                self.process_signals(sys);
                match sys.fsync_fd(self.out_fd, false) {
                    Ok(()) => break,
                    Err(EINTR_ERR) => continue,
                    Err(e) => {
                        let mut msg = Vec::from(&b"fsync failed for "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                        self.diagnose(sys, Some(e), &msg);
                        return 1;
                    }
                }
            }
        }
        exit_status
    }

    fn cleanup(&mut self, sys: &mut Sys) -> Result<(), i32> {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        let sync_status = self.synchronize_output(sys);
        if sync_status != 0 {
            return Err(sync_status);
        }
        if self.in_fd > 2 {
            if let Err(e) = sys.close_fd(self.in_fd) {
                let mut msg = Vec::from(&b"closing input file "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(self.in_file, self.locale));
                self.diagnose(sys, Some(e), &msg);
                return Err(1);
            }
        }
        if self.out_fd > 2 {
            if let Err(e) = sys.close_fd(self.out_fd) {
                let mut msg = Vec::from(&b"closing output file "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                self.diagnose(sys, Some(e), &msg);
                return Err(1);
            }
        }
        Ok(())
    }

    fn cache_round(&mut self, is_in: bool, len: i64) -> i64 {
        let pending = if is_in { &mut self.i_pending } else { &mut self.o_pending };
        if len != 0 {
            let c_pending = pending.saturating_add(len);
            *pending = c_pending % IO_BUFSIZE;
            c_pending - *pending
        } else {
            *pending
        }
    }

    fn invalidate_cache(&mut self, is_in: bool, len: i64, sys: &mut Sys) -> Result<(), i32> {
        let nocache_eof = if is_in { self.i_nocache_eof } else { self.o_nocache_eof };
        let fd = if is_in { self.in_fd } else { self.out_fd };
        let mut clen = self.cache_round(is_in, len);
        if len != 0 && clen == 0 {
            return Ok(());
        } else if len == 0 && clen == 0 && !nocache_eof {
            return Ok(());
        }
        let mut pending = if len != 0 { self.cache_round(is_in, 0) } else { 0 };

        let mut offset = if is_in {
            if self.input_seekable {
                self.input_offset
            } else {
                return Err(ESPIPE_ERR);
            }
        } else {
            match self.output_offset {
                Some(-1) => -1,
                None => {
                    let pos = match sys.lseek_cur(fd) {
                        Ok(p) => p,
                        Err(_) => -1,
                    };
                    self.output_offset = Some(pos);
                    pos
                }
                Some(prev) => {
                    if len != 0 {
                        let next = prev + clen + pending;
                        self.output_offset = Some(next);
                        next
                    } else {
                        prev
                    }
                }
            }
        };

        if offset < 0 {
            return Err(ESPIPE_ERR);
        }
        if len == 0 && clen != 0 && nocache_eof {
            pending = clen;
            clen = 0;
        }
        offset = offset - clen - pending;
        if clen == 0 && self.page_size > 0 {
            offset -= offset % (self.page_size as i64);
        }
        // POSIX_FADV_DONTNEED = 4
        sys.fadvise_fd(fd, offset, clen, 4)
    }

    fn ifstat_retry(&mut self, fd: i32, sys: &mut Sys) -> Result<FileStat, i32> {
        loop {
            self.process_signals(sys);
            match sys.fstat_fd(fd) {
                Ok(s) => return Ok(s),
                Err(EINTR_ERR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn iftruncate_retry(&mut self, fd: i32, size: i64, sys: &mut Sys) -> Result<(), i32> {
        loop {
            self.process_signals(sys);
            match sys.ftruncate_fd(fd, size) {
                Ok(()) => return Ok(()),
                Err(EINTR_ERR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn iread_once(&mut self, len: usize, sys: &mut Sys) -> Result<usize, i32> {
        self.process_signals(sys);
        let fd = self.in_fd;
        let mut res = {
            let ib = self.ibuf.as_mut().unwrap().as_mut_slice();
            sys.read_fd(fd, &mut ib[..len])
        };
        if res == Err(EINVAL_ERR)
            && self.prev_nread.is_some_and(|p| p > 0 && p < len)
            && (self.in_flags & DD_O_DIRECT) != 0
        {
            res = Ok(0);
        }
        if let Ok(n) = res {
            if n > 0 && n < len {
                self.process_signals(sys);
            }
            if n > 0 && self.warn_partial_read {
                if let Some(prev) = self.prev_nread {
                    if prev > 0 && prev < len && self.status != StatusLevel::None {
                        let noun = if prev == 1 { "byte" } else { "bytes" };
                        let msg = format!(
                            "warning: partial read ({prev} {noun}); suggest iflag=fullblock"
                        )
                        .into_bytes();
                        self.diagnose(sys, None, &msg);
                        self.warn_partial_read = false;
                    }
                }
            }
            self.prev_nread = Some(n);
        } else {
            self.prev_nread = None;
        }
        res
    }

    fn iread_fullblock_into_ibuf(&mut self, total: usize, sys: &mut Sys) -> Result<usize, i32> {
        let mut nread = 0usize;
        while nread < total {
            self.process_signals(sys);
            let res = {
                let ib = self.ibuf.as_mut().unwrap().as_mut_slice();
                sys.read_fd(self.in_fd, &mut ib[nread..total])
            };
            let ncurr = match res {
                Ok(n) => n,
                Err(EINVAL_ERR)
                    if self.prev_nread.is_some_and(|p| p > 0 && p < (total - nread))
                        && (self.in_flags & DD_O_DIRECT) != 0 =>
                {
                    0
                }
                Err(e) => {
                    self.prev_nread = None;
                    return Err(e);
                }
            };
            self.prev_nread = Some(ncurr);
            if ncurr == 0 {
                break;
            }
            nread += ncurr;
        }
        Ok(nread)
    }

    fn read_input_block(&mut self, len: usize, sys: &mut Sys) -> Result<usize, i32> {
        if (self.in_flags & P_FULLBLOCK) != 0 {
            self.iread_fullblock_into_ibuf(len, sys)
        } else {
            self.iread_once(len, sys)
        }
    }

    fn iwrite_slice(&mut self, buf: &[u8], sys: &mut Sys) -> (usize, i32) {
        let size = buf.len();
        let mut total_written = 0usize;
        let mut last_errno = 0i32;

        if (self.out_flags & DD_O_DIRECT) != 0 && size < self.obs {
            if let Err(e) = sys.dd_clear_direct(self.out_fd) {
                if self.status != StatusLevel::None {
                    let mut msg = Vec::from(&b"failed to turn off O_DIRECT: "[..]);
                    msg.extend_from_slice(&quote_shell_escape(self.out_file, self.locale));
                    self.diagnose(sys, Some(e), &msg);
                }
            }
            self.o_nocache_eof = true;
            let _ = self.invalidate_cache(false, 0, sys);
            self.conv |= C_FSYNC;
        }

        while total_written < size {
            self.process_signals(sys);
            self.final_op_was_seek = false;

            if (self.conv & C_SPARSE) != 0 && buf.iter().all(|&b| b == 0) {
                if let Ok(cur) = sys.lseek_cur(self.out_fd) {
                    if let Some(target) = cur.checked_add(size as i64) {
                        if sys.lseek_set(self.out_fd, target).is_ok() {
                            self.final_op_was_seek = true;
                            total_written = size;
                            break;
                        }
                    }
                }
                self.conv &= !C_SPARSE;
            }

            match sys.write_fd_partial(self.out_fd, &buf[total_written..]) {
                Ok(0) => {
                    last_errno = ENOSPC_ERR;
                    break;
                }
                Ok(n) => total_written += n,
                Err(EINTR_ERR) => continue,
                Err(e) => {
                    last_errno = e;
                    break;
                }
            }
        }

        if self.o_nocache && total_written > 0 {
            let _ = self.invalidate_cache(false, total_written as i64, sys);
        }
        (total_written, last_errno)
    }

    fn write_output(&mut self, sys: &mut Sys) -> Result<(), i32> {
        let len = self.obs;
        let buf_box = if self.shared_one_buf {
            self.ibuf.take().unwrap()
        } else {
            self.obuf.take().unwrap()
        };
        let (nwritten, errno) = self.iwrite_slice(&buf_box.as_slice()[..len], sys);
        if self.shared_one_buf {
            self.ibuf = Some(buf_box);
        } else {
            self.obuf = Some(buf_box);
        }
        self.w_bytes += nwritten as u64;
        if nwritten != len {
            let mut msg = Vec::from(&b"writing to "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
            self.diagnose(sys, Some(errno), &msg);
            if nwritten != 0 {
                self.w_partial += 1;
            }
            return Err(1);
        }
        self.w_full += 1;
        self.oc = 0;
        Ok(())
    }

    fn output_char(&mut self, c: u8, sys: &mut Sys) -> Result<(), i32> {
        if self.shared_one_buf {
            self.ibuf.as_mut().unwrap().as_mut_slice()[self.oc] = c;
        } else {
            self.obuf.as_mut().unwrap().as_mut_slice()[self.oc] = c;
        }
        self.oc += 1;
        if self.oc >= self.obs {
            self.write_output(sys)?;
        }
        Ok(())
    }

    fn copy_simple(&mut self, buf: &[u8], sys: &mut Sys) -> Result<(), i32> {
        let mut off = 0usize;
        let mut rem = buf.len();
        while rem > 0 {
            let nfree = rem.min(self.obs - self.oc);
            if self.shared_one_buf {
                self.ibuf.as_mut().unwrap().as_mut_slice()[self.oc..self.oc + nfree]
                    .copy_from_slice(&buf[off..off + nfree]);
            } else {
                self.obuf.as_mut().unwrap().as_mut_slice()[self.oc..self.oc + nfree]
                    .copy_from_slice(&buf[off..off + nfree]);
            }
            rem -= nfree;
            off += nfree;
            self.oc += nfree;
            if self.oc >= self.obs {
                self.write_output(sys)?;
            }
        }
        Ok(())
    }

    fn copy_with_block(&mut self, buf: &[u8], sys: &mut Sys) -> Result<(), i32> {
        for &b in buf {
            if b == self.newline_ch {
                if self.col < self.cbs {
                    for _ in self.col..self.cbs {
                        self.output_char(self.space_ch, sys)?;
                    }
                }
                self.col = 0;
            } else {
                if self.col == self.cbs {
                    self.r_truncate += 1;
                } else if self.col < self.cbs {
                    self.output_char(b, sys)?;
                }
                self.col += 1;
            }
        }
        Ok(())
    }

    fn copy_with_unblock(&mut self, buf: &[u8], sys: &mut Sys) -> Result<(), i32> {
        let mut i = 0usize;
        while i < buf.len() {
            let c = buf[i];
            if self.col >= self.cbs {
                self.col = 0;
                self.pending_spaces = 0;
                self.output_char(self.newline_ch, sys)?;
                continue;
            }
            self.col += 1;
            if c == self.space_ch {
                self.pending_spaces += 1;
            } else {
                while self.pending_spaces > 0 {
                    self.output_char(self.space_ch, sys)?;
                    self.pending_spaces -= 1;
                }
                self.output_char(c, sys)?;
            }
            i += 1;
        }
        Ok(())
    }

    fn skip_op(
        &mut self,
        is_in: bool,
        mut records: i64,
        blocksize: usize,
        bytes: &mut usize,
        sys: &mut Sys,
    ) -> Result<i64, i32> {
        let fd = if is_in { self.in_fd } else { self.out_fd };
        let file = if is_in { self.in_file } else { self.out_file };

        let seek_offset = records
            .checked_mul(blocksize as i64)
            .and_then(|v| v.checked_add(*bytes as i64));

        let mut lseek_errno = EOVERFLOW_ERR;
        if let Some(mut offset) = seek_offset {
            match sys.lseek_cur(fd).and_then(|cur| {
                cur.checked_add(offset)
                    .ok_or(EOVERFLOW_ERR)
                    .and_then(|target| sys.lseek_set(fd, target))
            }) {
                Ok(_) => {
                    if is_in {
                        let st = self.ifstat_retry(fd, sys).map_err(|e| {
                            let mut msg = Vec::from(&b"cannot fstat "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(file, self.locale));
                            self.diagnose(sys, Some(e), &msg);
                            1
                        })?;
                        let usable = (st.st_mode & 0o170000) == 0o100000
                            || (st.st_mode & 0o170000) == 0o120000;
                        if usable && st.st_size > 0 && self.input_offset >= 0
                            && (st.st_size - self.input_offset) < offset
                        {
                            records = (offset - st.st_size) / (blocksize as i64);
                            offset = st.st_size - self.input_offset;
                        } else {
                            records = 0;
                        }
                        self.advance_input_offset(offset);
                    } else {
                        records = 0;
                        *bytes = 0;
                    }
                    return Ok(records);
                }
                Err(e) => {
                    lseek_errno = e;
                }
            }
        }

        if sys.lseek_end(fd).is_ok() {
            let mut msg = quote_shell_escape(file, self.locale);
            msg.extend_from_slice(if is_in { b": cannot skip" } else { b": cannot seek" });
            self.diagnose(sys, Some(lseek_errno), &msg);
            return Err(1);
        }

        if is_in {
            self.alloc_ibuf(sys)?;
        } else {
            self.alloc_obuf(sys)?;
        }

        loop {
            let read_len = if records != 0 { blocksize } else { *bytes };
            self.process_signals(sys);
            let res = if is_in {
                if (self.in_flags & P_FULLBLOCK) != 0 {
                    self.iread_fullblock_into_ibuf(read_len, sys)
                } else {
                    self.iread_once(read_len, sys)
                }
            } else {
                let slice = if self.shared_one_buf {
                    &mut self.ibuf.as_mut().unwrap().as_mut_slice()[..read_len]
                } else {
                    &mut self.obuf.as_mut().unwrap().as_mut_slice()[..read_len]
                };
                sys.read_fd(fd, slice)
            };
            match res {
                Err(e) => {
                    if is_in {
                        let mut msg = Vec::from(&b"error reading "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(file, self.locale));
                        self.diagnose(sys, Some(e), &msg);
                        if (self.conv & C_NOERROR) != 0 {
                            self.print_stats(sys);
                        }
                    } else {
                        let mut msg = quote_shell_escape(file, self.locale);
                        msg.extend_from_slice(b": cannot seek");
                        self.diagnose(sys, Some(lseek_errno), &msg);
                    }
                    return Err(1);
                }
                Ok(0) => break,
                Ok(n) => {
                    if is_in {
                        self.advance_input_offset(n as i64);
                    }
                    if records != 0 {
                        records -= 1;
                    } else {
                        *bytes = 0;
                    }
                }
            }
            if records == 0 && *bytes == 0 {
                break;
            }
        }
        Ok(records)
    }

    fn advance_input_after_read_error(&mut self, nbytes: usize, sys: &mut Sys) -> bool {
        let mut last_errno = self.input_seek_errno;
        if !self.input_seekable {
            if self.input_seek_errno == ESPIPE_ERR {
                return true;
            }
        } else {
            self.advance_input_offset(nbytes as i64);
            if self.input_offset < 0 {
                let mut msg = Vec::from(&b"offset overflow while reading file "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(self.in_file, self.locale));
                self.diagnose(sys, None, &msg);
                return false;
            }
            match sys.lseek_cur(self.in_fd) {
                Ok(offset) if offset >= 0 => {
                    if offset == self.input_offset {
                        return true;
                    }
                    let diff = self.input_offset - offset;
                    if !(0..=nbytes as i64).contains(&diff) && self.status != StatusLevel::None {
                        self.diagnose(sys, None, b"warning: invalid file offset after failed read");
                    }
                    match sys.lseek_set(self.in_fd, offset + diff) {
                        Ok(_) => return true,
                        Err(e) => last_errno = e,
                    }
                }
                Ok(_) => last_errno = 0,
                Err(e) => last_errno = e,
            }
        }
        let mut msg = quote_shell_escape(self.in_file, self.locale);
        msg.extend_from_slice(b": cannot seek");
        self.diagnose(sys, Some(last_errno), &msg);
        false
    }

    fn dd_copy(&mut self, sys: &mut Sys) -> i32 {
        let mut exit_status = 0i32;

        if self.skip_records != 0 || self.skip_bytes != 0 {
            let us_bytes = self
                .skip_records
                .checked_mul(self.ibs as i64)
                .and_then(|v| v.checked_add(self.skip_bytes as i64));
            let offset0 = self.input_offset;
            let mut sb = self.skip_bytes;
            let Ok(us_blocks) = self.skip_op(true, self.skip_records, self.ibs, &mut sb, sys) else { return 1; };
            self.skip_bytes = sb;
            let insufficient = us_blocks != 0
                || (self.input_offset >= 0
                    && us_bytes.is_none_or(|want| want != self.input_offset - offset0));
            if insufficient && self.status != StatusLevel::None {
                let mut msg = quote_shell_escape(self.in_file, self.locale);
                msg.extend_from_slice(b": cannot skip to specified offset");
                self.diagnose(sys, None, &msg);
            }
        }

        if self.seek_records != 0 || self.seek_bytes != 0 {
            let mut bytes = self.seek_bytes;
            let Ok(mut write_records) = self.skip_op(false, self.seek_records, self.obs, &mut bytes, sys) else { return 1; };
            if write_records != 0 || bytes != 0 {
                self.alloc_obuf(sys).ok();
                let zlen = if write_records != 0 { self.obs } else { bytes };
                let zeros = vec![0u8; zlen];
                while write_records != 0 || bytes != 0 {
                    let sz = if write_records != 0 { self.obs } else { bytes };
                    let (nw, err) = self.iwrite_slice(&zeros[..sz], sys);
                    if nw != sz {
                        let mut msg = Vec::from(&b"writing to "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                        self.diagnose(sys, Some(err), &msg);
                        return 1;
                    }
                    if write_records != 0 {
                        write_records -= 1;
                    } else {
                        bytes = 0;
                    }
                }
            }
        }

        if self.max_records == 0 && self.max_bytes == 0 {
            return exit_status;
        }

        if self.alloc_ibuf(sys).is_err() || self.alloc_obuf(sys).is_err() {
            return 1;
        }
        let mut saved_byte: Option<u8> = None;

        loop {
            if self.status == StatusLevel::Progress {
                let progress_time = Self::now_ns(sys);
                if self.next_ns <= progress_time {
                    self.print_xfer_stats(Some(progress_time), sys);
                    self.next_ns += NS_PER_SEC;
                }
            }

            if self.r_partial + self.r_full >= (self.max_records as u64) + u64::from(self.max_bytes != 0) {
                break;
            }

            if (self.conv & C_SYNC) != 0 && (self.conv & C_NOERROR) != 0 {
                let pad = if (self.conv & (C_BLOCK | C_UNBLOCK)) != 0 { b' ' } else { 0u8 };
                self.ibuf.as_mut().unwrap().as_mut_slice()[..self.ibs].fill(pad);
            }

            let want = if self.r_partial + self.r_full >= self.max_records as u64 {
                self.max_bytes
            } else {
                self.ibs
            };

            let nread_res = self.read_input_block(want, sys);
            let mut n_bytes_read = match nread_res {
                Ok(0) => {
                    self.i_nocache_eof |= self.i_nocache;
                    self.o_nocache_eof |= self.o_nocache && (self.conv & C_NOTRUNC) == 0;
                    break;
                }
                Ok(n) => {
                    self.advance_input_offset(n as i64);
                    if self.i_nocache {
                        let _ = self.invalidate_cache(true, n as i64, sys);
                    }
                    n
                }
                Err(e) => {
                    if (self.conv & C_NOERROR) == 0 || self.status != StatusLevel::None {
                        let mut msg = Vec::from(&b"error reading "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(self.in_file, self.locale));
                        self.diagnose(sys, Some(e), &msg);
                    }
                    if (self.conv & C_NOERROR) != 0 {
                        self.print_stats(sys);
                        let bad_portion = self.ibs - self.partread;
                        let _ = self.invalidate_cache(true, bad_portion as i64, sys);
                        if !self.advance_input_after_read_error(bad_portion, sys) {
                            exit_status = 1;
                            self.input_seekable = false;
                            self.input_seek_errno = ESPIPE_ERR;
                        }
                        if (self.conv & C_SYNC) != 0 && self.partread == 0 {
                            0
                        } else {
                            continue;
                        }
                    } else {
                        exit_status = 1;
                        break;
                    }
                }
            };

            if n_bytes_read < self.ibs {
                self.r_partial += 1;
                self.partread = n_bytes_read;
                if (self.conv & C_SYNC) != 0 {
                    if (self.conv & C_NOERROR) == 0 {
                        let pad = if (self.conv & (C_BLOCK | C_UNBLOCK)) != 0 { b' ' } else { 0u8 };
                        self.ibuf.as_mut().unwrap().as_mut_slice()[n_bytes_read..self.ibs].fill(pad);
                    }
                    n_bytes_read = self.ibs;
                }
            } else {
                self.r_full += 1;
                self.partread = 0;
            }

            if (self.conv & C_TWOBUFS) == 0 {
                let ibuf_box = self.ibuf.take().unwrap();
                let (nw, errno) = self.iwrite_slice(&ibuf_box.as_slice()[..n_bytes_read], sys);
                self.ibuf = Some(ibuf_box);
                self.w_bytes += nw as u64;
                if nw != n_bytes_read {
                    let mut msg = Vec::from(&b"error writing "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                    self.diagnose(sys, Some(errno), &msg);
                    if nw != 0 {
                        self.w_partial += 1;
                    }
                    return 1;
                } else if n_bytes_read == self.ibs {
                    self.w_full += 1;
                } else {
                    self.w_partial += 1;
                }
                continue;
            }

            if self.translation_needed {
                let ib = self.ibuf.as_mut().unwrap().as_mut_slice();
                for b in &mut ib[..n_bytes_read] {
                    *b = self.trans_table[*b as usize];
                }
            }

            let step_res = if (self.conv & C_SWAB) != 0 {
                let prev = saved_byte.take();
                if !self.shared_one_buf && prev.is_none() {
                    let mut ibuf_box = self.ibuf.take().unwrap();
                    let even_len = n_bytes_read & !1usize;
                    if (n_bytes_read & 1) != 0 {
                        saved_byte = Some(ibuf_box.as_slice()[n_bytes_read - 1]);
                    }
                    {
                        let slice = &mut ibuf_box.as_mut_slice()[..even_len];
                        let mut chunks = slice.chunks_exact_mut(8);
                        for chunk in &mut chunks {
                            let w = u64::from_ne_bytes(chunk.try_into().unwrap());
                            let swapped = ((w & 0x00FF_00FF_00FF_00FF) << 8)
                                | ((w >> 8) & 0x00FF_00FF_00FF_00FF);
                            chunk.copy_from_slice(&swapped.to_ne_bytes());
                        }
                        for pair in chunks.into_remainder().chunks_exact_mut(2) {
                            pair.swap(0, 1);
                        }
                    }
                    let slice = &ibuf_box.as_slice()[..even_len];
                    let r = if even_len == 0 {
                        Ok(())
                    } else if (self.conv & C_BLOCK) != 0 {
                        self.copy_with_block(slice, sys)
                    } else if (self.conv & C_UNBLOCK) != 0 {
                        self.copy_with_unblock(slice, sys)
                    } else {
                        self.copy_simple(slice, sys)
                    };
                    self.ibuf = Some(ibuf_box);
                    r
                } else {
                    let ib = self.ibuf.as_ref().unwrap().as_slice();
                    let mut v = Vec::with_capacity(n_bytes_read + 1);
                    let mut rem_slice = &ib[..n_bytes_read];
                    let mut new_saved = None;
                    if prev.is_none() == ((rem_slice.len() & 1) != 0) && !rem_slice.is_empty() {
                        new_saved = Some(rem_slice[rem_slice.len() - 1]);
                        rem_slice = &rem_slice[..rem_slice.len() - 1];
                    }
                    if let Some(p) = prev {
                        if !rem_slice.is_empty() {
                            v.push(rem_slice[0]);
                            v.push(p);
                            rem_slice = &rem_slice[1..];
                        } else {
                            v.push(p);
                        }
                    }
                    for pair in rem_slice.chunks_exact(2) {
                        v.push(pair[1]);
                        v.push(pair[0]);
                    }
                    saved_byte = new_saved;
                    if (self.conv & C_BLOCK) != 0 {
                        self.copy_with_block(&v, sys)
                    } else if (self.conv & C_UNBLOCK) != 0 {
                        self.copy_with_unblock(&v, sys)
                    } else {
                        self.copy_simple(&v, sys)
                    }
                }
            } else if !self.shared_one_buf {
                let ibuf_box = self.ibuf.take().unwrap();
                let slice = &ibuf_box.as_slice()[..n_bytes_read];
                let r = if (self.conv & C_BLOCK) != 0 {
                    self.copy_with_block(slice, sys)
                } else if (self.conv & C_UNBLOCK) != 0 {
                    self.copy_with_unblock(slice, sys)
                } else {
                    self.copy_simple(slice, sys)
                };
                self.ibuf = Some(ibuf_box);
                r
            } else {
                let work = self.ibuf.as_ref().unwrap().as_slice()[..n_bytes_read].to_vec();
                if (self.conv & C_BLOCK) != 0 {
                    self.copy_with_block(&work, sys)
                } else if (self.conv & C_UNBLOCK) != 0 {
                    self.copy_with_unblock(&work, sys)
                } else {
                    self.copy_simple(&work, sys)
                }
            };
            if step_res.is_err() {
                return 1;
            }
        }

        if let Some(sc) = saved_byte {
            let single = [sc];
            let res = if (self.conv & C_BLOCK) != 0 {
                self.copy_with_block(&single, sys)
            } else if (self.conv & C_UNBLOCK) != 0 {
                self.copy_with_unblock(&single, sys)
            } else {
                self.output_char(sc, sys)
            };
            if res.is_err() {
                return 1;
            }
        }

        if (self.conv & C_BLOCK) != 0 && self.col > 0 {
            for _ in self.col..self.cbs {
                if self.output_char(self.space_ch, sys).is_err() {
                    return 1;
                }
            }
        }

        if self.col > 0 && (self.conv & C_UNBLOCK) != 0 && self.output_char(self.newline_ch, sys).is_err() {
            return 1;
        }

        if self.oc != 0 {
            let oc_len = self.oc;
            let buf_box = if self.shared_one_buf {
                self.ibuf.take().unwrap()
            } else {
                self.obuf.take().unwrap()
            };
            let (nw, errno) = self.iwrite_slice(&buf_box.as_slice()[..oc_len], sys);
            if self.shared_one_buf {
                self.ibuf = Some(buf_box);
            } else {
                self.obuf = Some(buf_box);
            }
            self.w_bytes += nw as u64;
            if nw != 0 {
                self.w_partial += 1;
            }
            if nw != oc_len {
                let mut msg = Vec::from(&b"error writing "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                self.diagnose(sys, Some(errno), &msg);
                return 1;
            }
        }

        if self.final_op_was_seek {
            let st = match self.ifstat_retry(self.out_fd, sys) {
                Ok(s) => s,
                Err(e) => {
                    let mut msg = Vec::from(&b"cannot fstat "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                    self.diagnose(sys, Some(e), &msg);
                    return 1;
                }
            };
            if (st.st_mode & 0o170000) == 0o100000 {
                if let Ok(off) = sys.lseek_cur(self.out_fd) {
                    if off >= 0 && st.st_size < off {
                        if let Err(ft_err) = self.iftruncate_retry(self.out_fd, off, sys) {
                            let mut msg = format!("failed to truncate to {off} bytes in output file ").into_bytes();
                            msg.extend_from_slice(&quote_shell_escape_always(self.out_file, self.locale));
                            self.diagnose(sys, Some(ft_err), &msg);
                            return 1;
                        }
                    }
                }
            }
        }

        if (self.conv & (C_FDATASYNC | C_FSYNC)) != 0
            && self.status == StatusLevel::Progress
            && self.reported_w_bytes < self.w_bytes
        {
            self.print_xfer_stats(None, sys);
        }

        exit_status
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let posix_env = is_posixly_correct(sys);
    let page_size = sys.page_size().max(4096);

    // Handle GNU standard options across args (`parse_gnu_standard_options_only` with `scan_all = true`)
    let parsed = match parse_getopt_long(program_name, args, &[], GetoptMode::Permute, posix_env, locale) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                let text = format_version_authors(
                    "dd",
                    &[
                        Author { ascii: "Paul Rubin", utf8: "Paul Rubin" },
                        Author { ascii: "David MacKenzie", utf8: "David MacKenzie" },
                        Author { ascii: "Stuart Kemp", utf8: "Stuart Kemp" },
                    ],
                    locale,
                );
                return crate::common::emit_stdout_exit(sys, program_name, &text, 1);
            }
            OptEvent::Option { .. } => {}
        }
    }

    sys.dd_install_sigusr1(!posix_env);

    let mut input_file_opt: Option<&[u8]> = None;
    let mut output_file_opt: Option<&[u8]> = None;
    let mut ibs = 0usize;
    let mut obs = 0usize;
    let mut bs = 0usize;
    let mut cbs = 0usize;
    let mut conv = 0u32;
    let mut iflag_bits = 0u32;
    let mut oflag_bits = 0u32;
    let mut status = StatusLevel::Default;
    let mut count: i64 = i64::MAX;
    let mut skip: i64 = 0;
    let mut seek: i64 = 0;
    let mut count_b = false;
    let mut skip_b = false;
    let mut seek_b = false;

    let max_blocksize = ((i64::MAX as usize) - 1).min(isize::MAX as usize - 1);

    for &op in &parsed.operands {
        let Some(eq) = op.iter().position(|&b| b == b'=') else {
            let mut msg = Vec::from(&b"unrecognized operand "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(op, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            emit_stderr(sys, &format_usage_fail(program_name));
            return 1;
        };
        let key = &op[..eq];
        let val = &op[eq + 1..];

        match key {
            b"if" => input_file_opt = Some(val),
            b"of" => output_file_opt = Some(val),
            b"conv" => match parse_symbol_list(val, false, b"invalid conversion", parse_conv_symbol, program_name, locale, sys) {
                Ok(v) => conv |= v,
                Err(c) => return c,
            },
            b"iflag" => match parse_symbol_list(val, false, b"invalid input flag", parse_flag_symbol, program_name, locale, sys) {
                Ok(v) => iflag_bits |= v,
                Err(c) => return c,
            },
            b"oflag" => match parse_symbol_list(val, false, b"invalid output flag", parse_flag_symbol, program_name, locale, sys) {
                Ok(v) => oflag_bits |= v,
                Err(c) => return c,
            },
            b"status" => {
                match parse_symbol_list(
                    val,
                    true,
                    b"invalid status level",
                    |s| match s {
                        b"none" => Some(1),
                        b"noxfer" => Some(2),
                        b"progress" => Some(3),
                        _ => None,
                    },
                    program_name,
                    locale,
                    sys,
                ) {
                    Ok(1) => status = StatusLevel::None,
                    Ok(2) => status = StatusLevel::Noxfer,
                    Ok(3) => status = StatusLevel::Progress,
                    Ok(_) => {}
                    Err(c) => return c,
                }
            }
            b"ibs" | b"obs" | b"bs" | b"cbs" | b"skip" | b"iseek" | b"seek" | b"oseek" | b"count" => {
                let (n, has_b, mut err) = parse_dd_integer(val, program_name, locale, sys);
                let (n_min, n_max): (u64, u64) = match key {
                    b"ibs" | b"obs" | b"bs" => (1, max_blocksize as u64),
                    b"cbs" => (1, max_blocksize as u64),
                    _ => (0, i64::MAX as u64),
                };
                if matches!(err, IntParseErr::Ok) {
                    if n < n_min {
                        err = IntParseErr::Invalid;
                    } else if n > n_max {
                        err = IntParseErr::Overflow;
                    }
                }
                match err {
                    IntParseErr::Ok => {}
                    IntParseErr::Overflow => {
                        let mut msg = Vec::from(&b"invalid number: "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                        emit_stderr(sys, &format_error(program_name, Some(EOVERFLOW_ERR), &msg));
                        return 1;
                    }
                    IntParseErr::Invalid => {
                        let mut msg = Vec::from(&b"invalid number: "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                }
                match key {
                    b"ibs" => ibs = n as usize,
                    b"obs" => obs = n as usize,
                    b"bs" => bs = n as usize,
                    b"cbs" => cbs = n as usize,
                    b"skip" | b"iseek" => {
                        skip = n as i64;
                        skip_b = has_b;
                    }
                    b"seek" | b"oseek" => {
                        seek = n as i64;
                        seek_b = has_b;
                    }
                    b"count" => {
                        count = n as i64;
                        count_b = has_b;
                    }
                    _ => {}
                }
            }
            _ => {
                let mut msg = Vec::from(&b"unrecognized operand "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(op, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                emit_stderr(sys, &format_usage_fail(program_name));
                return 1;
            }
        }
    }

    if bs != 0 {
        ibs = bs;
        obs = bs;
    } else {
        conv |= C_TWOBUFS;
    }
    if ibs == 0 {
        ibs = DEFAULT_BLOCKSIZE;
    }
    if obs == 0 {
        obs = DEFAULT_BLOCKSIZE;
    }
    if cbs == 0 {
        conv &= !(C_BLOCK | C_UNBLOCK);
    }

    if (oflag_bits & P_FULLBLOCK) != 0 {
        let mut msg = Vec::from(&b"invalid output flag: "[..]);
        msg.extend_from_slice(&quote_locale(b"fullblock", locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        emit_stderr(sys, &format_usage_fail(program_name));
        return 1;
    }

    if skip_b {
        iflag_bits |= P_SKIP_BYTES;
    }
    let (skip_records, skip_bytes) = if (iflag_bits & P_SKIP_BYTES) != 0 && skip != 0 {
        (skip / (ibs as i64), (skip % (ibs as i64)) as usize)
    } else {
        (skip, 0)
    };

    if count_b {
        iflag_bits |= P_COUNT_BYTES;
    }
    let (max_records, max_bytes) = if (iflag_bits & P_COUNT_BYTES) != 0 && count != i64::MAX {
        (count / (ibs as i64), (count % (ibs as i64)) as usize)
    } else {
        (count, 0)
    };

    if seek_b {
        oflag_bits |= P_SEEK_BYTES;
    }
    let (seek_records, seek_bytes) = if (oflag_bits & P_SEEK_BYTES) != 0 && seek != 0 {
        (seek / (obs as i64), (seek % (obs as i64)) as usize)
    } else {
        (seek, 0)
    };

    let warn_partial_read = (conv & C_TWOBUFS) == 0
        && (iflag_bits & P_FULLBLOCK) == 0
        && (skip_records != 0
            || (max_records > 0 && max_records < i64::MAX)
            || ((iflag_bits | oflag_bits) & DD_O_DIRECT) != 0);

    let in_flags = iflag_bits;
    if (conv & (C_ASCII | C_EBCDIC | C_IBM)).count_ones() > 1 {
        emit_stderr(sys, &format_error(program_name, None, b"cannot combine any two of {ascii,ebcdic,ibm}"));
        return 1;
    }
    if (conv & (C_BLOCK | C_UNBLOCK)).count_ones() > 1 {
        emit_stderr(sys, &format_error(program_name, None, b"cannot combine block and unblock"));
        return 1;
    }
    if (conv & (C_LCASE | C_UCASE)).count_ones() > 1 {
        emit_stderr(sys, &format_error(program_name, None, b"cannot combine lcase and ucase"));
        return 1;
    }
    if (conv & (C_EXCL | C_NOCREAT)).count_ones() > 1 {
        emit_stderr(sys, &format_error(program_name, None, b"cannot combine excl and nocreat"));
        return 1;
    }
    if ((in_flags & DD_O_DIRECT) != 0 && (in_flags & P_NOCACHE) != 0)
        || ((oflag_bits & DD_O_DIRECT) != 0 && (oflag_bits & P_NOCACHE) != 0)
    {
        emit_stderr(sys, &format_error(program_name, None, b"cannot combine direct and nocache"));
        return 1;
    }

    let i_nocache = (in_flags & P_NOCACHE) != 0;
    let i_nocache_eof = i_nocache && max_records == 0 && max_bytes == 0;
    let o_nocache = (oflag_bits & P_NOCACHE) != 0;
    let o_nocache_eof = o_nocache && max_records == 0 && max_bytes == 0;

    let clean_iflags = in_flags & !(P_FULLBLOCK | P_NOCACHE | P_COUNT_BYTES | P_SKIP_BYTES | P_SEEK_BYTES);
    let clean_oflags = oflag_bits & !(P_NOCACHE | P_COUNT_BYTES | P_SKIP_BYTES | P_SEEK_BYTES);

    let mut trans_table = [0u8; 256];
    for (i, slot) in trans_table.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut translation_needed = false;
    if (conv & C_ASCII) != 0 {
        for slot in &mut trans_table {
            *slot = EBCDIC_TO_ASCII[*slot as usize];
        }
        translation_needed = true;
    }
    if (conv & C_UCASE) != 0 {
        for slot in &mut trans_table {
            *slot = slot.to_ascii_uppercase();
        }
        translation_needed = true;
    } else if (conv & C_LCASE) != 0 {
        for slot in &mut trans_table {
            *slot = slot.to_ascii_lowercase();
        }
        translation_needed = true;
    }
    let mut newline_ch = b'\n';
    let mut space_ch = b' ';
    if (conv & C_EBCDIC) != 0 {
        for slot in &mut trans_table {
            *slot = ASCII_TO_EBCDIC[*slot as usize];
        }
        newline_ch = ASCII_TO_EBCDIC[b'\n' as usize];
        space_ch = ASCII_TO_EBCDIC[b' ' as usize];
        translation_needed = true;
    } else if (conv & C_IBM) != 0 {
        for slot in &mut trans_table {
            *slot = ASCII_TO_IBM[*slot as usize];
        }
        newline_ch = ASCII_TO_IBM[b'\n' as usize];
        space_ch = ASCII_TO_IBM[b' ' as usize];
        translation_needed = true;
    }

    let in_file = input_file_opt.unwrap_or(b"standard input");
    let in_fd = if let Some(path) = input_file_opt {
        match sys.open_dd_input_flags(path, clean_iflags) {
            Ok(fd) => fd,
            Err(e) => {
                let mut msg = Vec::from(&b"failed to open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return 1;
            }
        }
    } else {
        if let Err(e) = sys.dd_set_fd_flags(0, clean_iflags) {
            let mut msg = Vec::from(&b"setting flags for "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(in_file, locale));
            emit_stderr(sys, &format_error(program_name, Some(e), &msg));
            return 1;
        }
        0
    };

    let (input_seekable, input_offset, input_seek_errno) = match sys.lseek_cur(in_fd) {
        Ok(pos) if pos >= 0 => (true, pos, 0),
        Ok(_) => (false, 0, ESPIPE_ERR),
        Err(e) => (false, 0, e),
    };

    let out_file = output_file_opt.unwrap_or(b"standard output");
    let out_fd = if let Some(path) = output_file_opt {
        let mut open_opts = clean_oflags;
        if (conv & C_NOCREAT) == 0 {
            open_opts |= DD_O_CREAT;
        }
        if (conv & C_EXCL) != 0 {
            open_opts |= DD_O_EXCL;
        }
        if seek_records == 0 && (conv & C_NOTRUNC) == 0 {
            open_opts |= DD_O_TRUNC;
        }
        let trunc_size = seek_records
            .checked_mul(obs as i64)
            .and_then(|v| v.checked_add(seek_bytes as i64));
        if trunc_size.is_none() && (conv & C_NOTRUNC) == 0 {
            let msg = format!(
                "offset too large: cannot truncate to a length of seek={seek_records} ({obs}-byte) blocks"
            )
            .into_bytes();
            emit_stderr(sys, &format_error(program_name, None, &msg));
            if in_fd > 2 {
                let _ = sys.close_fd(in_fd);
            }
            return 1;
        }
        let fd = match sys.open_dd_output_flags(path, open_opts, seek_records != 0) {
            Ok(f) => f,
            Err(e) => {
                let mut msg = Vec::from(&b"failed to open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                if in_fd > 2 {
                    let _ = sys.close_fd(in_fd);
                }
                return 1;
            }
        };
        if seek_records != 0 && (conv & C_NOTRUNC) == 0 {
            let size = trunc_size.unwrap();
            let ftrunc_res = loop {
                match sys.ftruncate_fd(fd, size) {
                    Ok(()) => break Ok(()),
                    Err(EINTR_ERR) => continue,
                    Err(e) => break Err(e),
                }
            };
            if let Err(ft_err) = ftrunc_res {
                let fst_res = loop {
                    match sys.fstat_fd(fd) {
                        Ok(s) => break Ok(s),
                        Err(EINTR_ERR) => continue,
                        Err(e) => break Err(e),
                    }
                };
                match fst_res {
                    Err(st_err) => {
                        let mut msg = Vec::from(&b"cannot fstat "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                        emit_stderr(sys, &format_error(program_name, Some(st_err), &msg));
                        if in_fd > 2 {
                            let _ = sys.close_fd(in_fd);
                        }
                        if fd > 2 {
                            let _ = sys.close_fd(fd);
                        }
                        return 1;
                    }
                    Ok(st) => {
                        let kind = st.st_mode & 0o170000;
                        if kind == 0o100000 || kind == 0o040000 {
                            let mut msg = format!("failed to truncate to {size} bytes in output file ").into_bytes();
                            msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                            emit_stderr(sys, &format_error(program_name, Some(ft_err), &msg));
                            if in_fd > 2 {
                                let _ = sys.close_fd(in_fd);
                            }
                            if fd > 2 {
                                let _ = sys.close_fd(fd);
                            }
                            return 1;
                        }
                    }
                }
            }
        }
        fd
    } else {
        if let Err(e) = sys.dd_set_fd_flags(1, clean_oflags) {
            let mut msg = Vec::from(&b"setting flags for "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(out_file, locale));
            emit_stderr(sys, &format_error(program_name, Some(e), &msg));
            if in_fd > 2 {
                let _ = sys.close_fd(in_fd);
            }
            return 1;
        }
        1
    };

    if let Err(e)=sys.seal_transfer(rustbox_sys::primitives::Access::Dd){emit_stderr(sys,e.as_bytes());return 1}
    let start_ns = DdState::now_ns(sys);
    let mut st = DdState {
        program_name,
        locale,
        in_file,
        out_file,
        in_fd,
        out_fd,
        ibs,
        obs,
        cbs,
        conv,
        in_flags,
        out_flags: oflag_bits,
        status,
        skip_records,
        skip_bytes,
        seek_records,
        seek_bytes,
        max_records,
        max_bytes,
        r_full: 0,
        r_partial: 0,
        w_full: 0,
        w_partial: 0,
        w_bytes: 0,
        reported_w_bytes: 0,
        r_truncate: 0,
        partread: 0,
        prev_nread: None,
        warn_partial_read,
        input_seekable,
        input_seek_errno,
        input_offset,
        output_offset: None,
        i_nocache,
        o_nocache,
        i_nocache_eof,
        o_nocache_eof,
        i_pending: 0,
        o_pending: 0,
        final_op_was_seek: false,
        page_size,
        start_ns,
        next_ns: start_ns + NS_PER_SEC,
        progress_len: 0,
        trans_table,
        translation_needed,
        newline_ch,
        space_ch,
        col: 0,
        pending_spaces: 0,
        oc: 0,
        ibuf: None,
        obuf: None,
        shared_one_buf: false,
        cleaned: false,
    };

    let copy_status = st.dd_copy(sys);
    let sync_status = st.synchronize_output(sys);
    let mut exit_status = copy_status | sync_status;

    if max_records == 0 && max_bytes == 0 {
        if st.i_nocache {
            if let Err(e) = st.invalidate_cache(true, 0, sys) {
                let mut msg = Vec::from(&b"failed to discard cache for: "[..]);
                msg.extend_from_slice(&quote_shell_escape(st.in_file, locale));
                st.diagnose(sys, Some(e), &msg);
                exit_status = 1;
            }
        }
        if st.o_nocache {
            if let Err(e) = st.invalidate_cache(false, 0, sys) {
                let mut msg = Vec::from(&b"failed to discard cache for: "[..]);
                msg.extend_from_slice(&quote_shell_escape(st.out_file, locale));
                st.diagnose(sys, Some(e), &msg);
                exit_status = 1;
            }
        }
    } else {
        if st.i_nocache || st.i_nocache_eof {
            let _ = st.invalidate_cache(true, 0, sys);
        }
        if st.o_nocache || st.o_nocache_eof {
            let _ = st.invalidate_cache(false, 0, sys);
        }
    }

    st.process_signals(sys);
    if let Err(c) = st.cleanup(sys) {
        return c;
    }
    st.print_stats(sys);
    exit_status
}
