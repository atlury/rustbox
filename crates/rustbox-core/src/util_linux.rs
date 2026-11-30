// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use crate::diag::{append_strerror, short_program_name};
use crate::digest::{md5, sha1};

pub fn format_ul_version(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::with_capacity(short.len() + 24);
    out.extend_from_slice(short);
    out.extend_from_slice(b" from util-linux 2.42.4\n");
    out
}

pub fn format_ul_try_help(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::with_capacity(short.len() + 40);
    out.extend_from_slice(b"Try '");
    out.extend_from_slice(short);
    out.extend_from_slice(b" --help' for more information.\n");
    out
}

pub fn format_ul_warnx(program_name: &[u8], msg: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::with_capacity(short.len() + msg.len() + 4);
    out.extend_from_slice(short);
    out.extend_from_slice(b": ");
    out.extend_from_slice(msg);
    out.push(b'\n');
    out
}

pub fn format_ul_warn(program_name: &[u8], msg: &[u8], errno: i32) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::with_capacity(short.len() + msg.len() + 40);
    out.extend_from_slice(short);
    out.extend_from_slice(b": ");
    out.extend_from_slice(msg);
    out.extend_from_slice(b": ");
    append_strerror(&mut out, errno);
    out.push(b'\n');
    out
}

pub fn format_ul_errexec(program_name: &[u8], cmd: &[u8], errno: i32) -> (i32, Vec<u8>) {
    let short = short_program_name(program_name);
    let mut msg = Vec::with_capacity(18 + cmd.len());
    msg.extend_from_slice(b"failed to execute ");
    msg.extend_from_slice(cmd);
    let status = if errno == 2 { 127 } else { 126 };
    (status, format_ul_warn(short, &msg, errno))
}

fn format_parse_err(program_name: &[u8], errmsg: &[u8], arg: &[u8], errno: Option<i32>) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut msg = Vec::with_capacity(errmsg.len() + arg.len() + 8);
    msg.extend_from_slice(errmsg);
    msg.extend_from_slice(b": '");
    msg.extend_from_slice(arg);
    msg.push(b'\'');
    match errno {
        Some(e) => format_ul_warn(short, &msg, e),
        None => format_ul_warnx(short, &msg),
    }
}

fn trim_leading_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

pub fn parse_ul_u64_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<u64, Vec<u8>> {
    let s = trim_leading_ws(arg);
    if s.is_empty() {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let digits = s.strip_prefix(b"+").unwrap_or(s);
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let mut val = 0u64;
    for &b in digits {
        let Some(next) = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
        else {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        };
        val = next;
    }
    Ok(val)
}

pub fn parse_ul_s32_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<i32, Vec<u8>> {
    let s = trim_leading_ws(arg);
    let (neg, digits) = if let Some(rest) = s.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, s)
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let limit = if neg { (i32::MAX as u64) + 1 } else { i32::MAX as u64 };
    let mut mag = 0u64;
    for &b in digits {
        let Some(next) = mag
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
        else {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        };
        if next > limit {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        }
        mag = next;
    }
    if neg {
        if mag == (i32::MAX as u64) + 1 {
            Ok(i32::MIN)
        } else {
            Ok(-(mag as i32))
        }
    } else {
        Ok(mag as i32)
    }
}

pub fn parse_ul_pid_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<i32, Vec<u8>> {
    let v = parse_ul_s32_or_err(program_name, arg, errmsg)?;
    if v <= 0 {
        return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
    }
    Ok(v)
}

pub fn parse_ul_size_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<u64, Vec<u8>> {
    let s = trim_leading_ws(arg);
    let digits_start = s.strip_prefix(b"+").unwrap_or(s);
    let digit_len = digits_start
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digit_len == 0 {
        return Err(format_parse_err(program_name, errmsg, arg, Some(22)));
    }
    let mut base = 0u64;
    for &b in &digits_start[..digit_len] {
        let Some(next) = base
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
        else {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        };
        base = next;
    }
    let suffix = &digits_start[digit_len..];
    let mult: u64 = match suffix {
        b"" => 1,
        b"K" | b"KiB" => 1024u64,
        b"M" | b"MiB" => 1024u64.pow(2),
        b"G" | b"GiB" => 1024u64.pow(3),
        b"T" | b"TiB" => 1024u64.pow(4),
        b"P" | b"PiB" => 1024u64.pow(5),
        b"E" | b"EiB" => 1024u64.pow(6),
        b"KB" => 1000u64,
        b"MB" => 1000u64.pow(2),
        b"GB" => 1000u64.pow(3),
        b"TB" => 1000u64.pow(4),
        b"PB" => 1000u64.pow(5),
        b"EB" => 1000u64.pow(6),
        _ => return Err(format_parse_err(program_name, errmsg, arg, Some(22))),
    };
    base.checked_mul(mult)
        .ok_or_else(|| format_parse_err(program_name, errmsg, arg, Some(34)))
}

#[inline]
pub fn colrm_tab_advance(ct: u64) -> u64 {
    ct.wrapping_add(8) & !7
}

#[inline]
pub fn colrm_keep_before(first: u64, ct: u64) -> bool {
    first == 0 || ct < first
}

#[inline]
pub fn ul_hex_enc_nibble(x: u8) -> u8 {
    let v = x & 15;
    if v < 10 { v + 48 } else { (v - 10) + 97 }
}

pub fn hex_encode_lower(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(ul_hex_enc_nibble(b >> 4));
        out.push(ul_hex_enc_nibble(b));
    }
    out
}

pub fn format_ul_exclusive_err(program_name: &[u8], opt_a: &[u8], opt_b: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut msg = Vec::with_capacity(opt_a.len() + opt_b.len() + 36);
    msg.extend_from_slice(b"options --");
    msg.extend_from_slice(opt_a);
    msg.extend_from_slice(b" and --");
    msg.extend_from_slice(opt_b);
    msg.extend_from_slice(b" cannot be combined");
    format_ul_warnx(short, &msg)
}

pub fn parse_ul_u32_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<u32, Vec<u8>> {
    let v = parse_ul_u64_or_err(program_name, arg, errmsg)?;
    if v > u32::MAX as u64 {
        return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
    }
    Ok(v as u32)
}

pub fn parse_ul_octal_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<i64, Vec<u8>> {
    let mut s = trim_leading_ws(arg);
    if s.is_empty() {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let mut neg = false;
    if let Some(rest) = s.strip_prefix(b"-") {
        neg = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix(b"+") {
        s = rest;
    }
    if s.is_empty() {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let (radix, digits) = if let Some(rest) = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")) {
        if rest.is_empty() {
            return Err(format_parse_err(program_name, errmsg, arg, None));
        }
        (16u64, rest)
    } else if s.starts_with(b"0") {
        (8u64, s)
    } else {
        (10u64, s)
    };
    let limit = if neg {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    let mut acc = 0u64;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            b'A'..=b'F' => (b - b'A' + 10) as u64,
            _ => return Err(format_parse_err(program_name, errmsg, arg, None)),
        };
        if d >= radix {
            return Err(format_parse_err(program_name, errmsg, arg, None));
        }
        let Some(next) = acc.checked_mul(radix).and_then(|v| v.checked_add(d)) else {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        };
        if next > limit {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        }
        acc = next;
    }
    if neg {
        if acc == (i64::MAX as u64) + 1 {
            Ok(i64::MIN)
        } else {
            Ok(-(acc as i64))
        }
    } else {
        Ok(acc as i64)
    }
}

#[inline]
pub fn uuid_stamp_ver(b6: u8, ver: u8) -> u8 {
    (b6 & 0x0f) | ((ver & 0x0f) << 4)
}

#[inline]
pub fn uuid_stamp_var(b8: u8) -> u8 {
    (b8 & 0x3f) | 0x80
}

#[inline]
pub fn iso_le32(b: [u8; 4]) -> u32 {
    u32::from_le_bytes(b)
}

#[inline]
pub fn ioprio_value(cls: u32, data: u32) -> u32 {
    ((cls & 0x7) << 13) | (data & 0x1fff)
}

#[inline]
pub fn ioprio_class(p: u32) -> u32 {
    (p >> 13) & 0x7
}

#[inline]
pub fn ioprio_data(p: u32) -> u32 {
    p & 0x1fff
}

pub const UUID_NS_DNS: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
    0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];
pub const UUID_NS_URL: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1,
    0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];
pub const UUID_NS_OID: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x12, 0x9d, 0xad, 0x11, 0xd1,
    0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];
pub const UUID_NS_X500: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x14, 0x9d, 0xad, 0x11, 0xd1,
    0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

fn hex_nibble_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn uuid_namespace_alias(alias: &[u8]) -> Option<[u8; 16]> {
    match alias {
        b"dns" => Some(UUID_NS_DNS),
        b"url" => Some(UUID_NS_URL),
        b"oid" => Some(UUID_NS_OID),
        b"x500" => Some(UUID_NS_X500),
        _ => None,
    }
}

pub fn uuid_parse(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() != 36 {
        return None;
    }
    if s[8] != b'-' || s[13] != b'-' || s[18] != b'-' || s[23] != b'-' {
        return None;
    }
    let mut out = [0u8; 16];
    let mut si = 0usize;
    for byte in &mut out {
        if matches!(si, 8 | 13 | 18 | 23) {
            si += 1;
        }
        let hi = hex_nibble_val(s[si])?;
        let lo = hex_nibble_val(s[si + 1])?;
        *byte = (hi << 4) | lo;
        si += 2;
    }
    Some(out)
}

pub fn uuid_unparse_lower(uu: &[u8; 16]) -> [u8; 36] {
    let mut out = [b'-'; 36];
    let mut oi = 0usize;
    for (idx, &b) in uu.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            oi += 1;
        }
        out[oi] = ul_hex_enc_nibble(b >> 4);
        out[oi + 1] = ul_hex_enc_nibble(b);
        oi += 2;
    }
    out
}

pub fn uuid_v3_md5(ns: &[u8; 16], name: &[u8]) -> [u8; 16] {
    let mut msg = Vec::with_capacity(16 + name.len());
    msg.extend_from_slice(ns);
    msg.extend_from_slice(name);
    let mut uu = md5(&msg);
    uu[6] = uuid_stamp_ver(uu[6], 3);
    uu[8] = uuid_stamp_var(uu[8]);
    uu
}

pub fn uuid_v5_sha1(ns: &[u8; 16], name: &[u8]) -> [u8; 16] {
    let mut msg = Vec::with_capacity(16 + name.len());
    msg.extend_from_slice(ns);
    msg.extend_from_slice(name);
    let digest = sha1(&msg);
    let mut uu = [0u8; 16];
    uu.copy_from_slice(&digest[..16]);
    uu[6] = uuid_stamp_ver(uu[6], 5);
    uu[8] = uuid_stamp_var(uu[8]);
    uu
}

pub fn uuid_v4_random(mut uu: [u8; 16]) -> [u8; 16] {
    uu[6] = uuid_stamp_ver(uu[6], 4);
    uu[8] = uuid_stamp_var(uu[8]);
    uu
}

pub fn uuid_v1_time(secs: i64, nsec: i64, clock_seq: u16, node: [u8; 6]) -> [u8; 16] {
    const GREGORIAN_OFFSET: u64 = 0x01B2_1DD2_1381_4000;
    let ticks = (secs.max(0) as u64)
        .wrapping_mul(10_000_000)
        .wrapping_add((nsec.max(0) as u64) / 100)
        .wrapping_add(GREGORIAN_OFFSET);
    let time_low = (ticks & 0xffff_ffff) as u32;
    let time_mid = ((ticks >> 32) & 0xffff) as u16;
    let time_hi = ((ticks >> 48) & 0x0fff) as u16 | 0x1000;
    let mut uu = [0u8; 16];
    uu[0..4].copy_from_slice(&time_low.to_be_bytes());
    uu[4..6].copy_from_slice(&time_mid.to_be_bytes());
    uu[6..8].copy_from_slice(&time_hi.to_be_bytes());
    uu[8] = uuid_stamp_var(((clock_seq >> 8) & 0xff) as u8);
    uu[9] = (clock_seq & 0xff) as u8;
    uu[10..16].copy_from_slice(&node);
    uu[10] |= 0x01; // multicast bit for synthetic node ID
    uu
}

pub fn uuid_v6_time(secs: i64, nsec: i64, clock_seq: u16, node: [u8; 6]) -> [u8; 16] {
    const GREGORIAN_OFFSET: u64 = 0x01B2_1DD2_1381_4000;
    let ticks = (secs.max(0) as u64)
        .wrapping_mul(10_000_000)
        .wrapping_add((nsec.max(0) as u64) / 100)
        .wrapping_add(GREGORIAN_OFFSET);
    let time_high = ((ticks >> 28) & 0xffff_ffff) as u32;
    let time_mid = ((ticks >> 12) & 0xffff) as u16;
    let time_low = (ticks & 0x0fff) as u16 | 0x6000;
    let mut uu = [0u8; 16];
    uu[0..4].copy_from_slice(&time_high.to_be_bytes());
    uu[4..6].copy_from_slice(&time_mid.to_be_bytes());
    uu[6..8].copy_from_slice(&time_low.to_be_bytes());
    uu[8] = uuid_stamp_var(((clock_seq >> 8) & 0xff) as u8);
    uu[9] = (clock_seq & 0xff) as u8;
    uu[10..16].copy_from_slice(&node);
    uu[10] |= 0x01;
    uu
}

pub fn uuid_v7_time(secs: i64, nsec: i64, rand10: [u8; 10]) -> [u8; 16] {
    let ms = (secs.max(0) as u64)
        .wrapping_mul(1000)
        .wrapping_add((nsec.max(0) as u64) / 1_000_000);
    let mut uu = [0u8; 16];
    let ms_bytes = ms.to_be_bytes();
    uu[0..6].copy_from_slice(&ms_bytes[2..8]);
    uu[6..16].copy_from_slice(&rand10);
    uu[6] = uuid_stamp_ver(uu[6], 7);
    uu[8] = uuid_stamp_var(uu[8]);
    uu
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_util_linux_numbers_and_sizes() {
        assert_eq!(parse_ul_u64_or_err(b"colrm", b"12", b"bad"), Ok(12));
        assert_eq!(
            parse_ul_u64_or_err(b"colrm", b"abc", b"invalid first argument"),
            Err(b"colrm: invalid first argument: 'abc'\n".to_vec())
        );
        assert_eq!(
            parse_ul_pid_or_err(b"choom", b"0", b"invalid PID argument"),
            Err(b"choom: invalid PID argument: '0': Numerical result out of range\n".to_vec())
        );
        assert_eq!(parse_ul_size_or_err(b"mcookie", b"2KiB", b"bad"), Ok(2048));
        assert_eq!(
            parse_ul_size_or_err(b"mcookie", b"invalid", b"failed to parse length"),
            Err(b"mcookie: failed to parse length: 'invalid': Invalid argument\n".to_vec())
        );
        assert_eq!(hex_encode_lower(&[0x00, 0x9f, 0xff]), b"009fff");
        let v5 = uuid_v5_sha1(&UUID_NS_DNS, b"rustbox");
        assert_eq!(&uuid_unparse_lower(&v5), b"f1ffa7a3-7100-5393-b1e2-3607516ac302");
        assert_eq!(
            format_ul_exclusive_err(b"/usr/bin/uuidgen", b"md5", b"sha1"),
            b"uuidgen: options --md5 and --sha1 cannot be combined\n"
        );
    }
}
