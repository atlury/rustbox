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

#[inline]
pub fn bits_apply_and(acc: u64, mask: u64) -> u64 {
    acc & mask
}

#[inline]
pub fn bits_apply_or(acc: u64, mask: u64) -> u64 {
    acc | mask
}

#[inline]
pub fn bits_apply_xor(acc: u64, mask: u64) -> u64 {
    acc ^ mask
}

#[inline]
pub fn bits_apply_clear(acc: u64, mask: u64) -> u64 {
    acc & !mask
}

#[inline]
pub fn nibble_at(word: u64, nib: u64) -> u64 {
    (word >> ((nib & 15) << 2)) & 0xf
}

#[inline]
pub fn colcrt_rub(col: usize, n: usize) -> usize {
    col.saturating_sub(n)
}

#[inline]
pub fn cpuset_nbits(width: usize) -> usize {
    let words = width.div_ceil(64).max(1);
    words * 64
}

#[inline]
fn hex_char_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[inline]
pub fn bitset_get(words: &[u64], bit: usize) -> bool {
    let w = bit / 64;
    w < words.len() && ((words[w] >> (bit % 64)) & 1) != 0
}

#[inline]
pub fn bitset_set(words: &mut [u64], bit: usize) {
    let w = bit / 64;
    if w < words.len() {
        words[w] |= 1u64 << (bit % 64);
    }
}

pub fn bitset_clear(words: &mut [u64], bit: usize) {
    let w = bit / 64;
    if w < words.len() {
        words[w] &= !(1u64 << (bit % 64));
    }
}

pub fn cpumask_parse(mut s: &[u8], nbits: usize) -> Result<Vec<u64>, ()> {
    let mut words = alloc::vec![0u64; nbits.div_ceil(64).max(1)];
    if s.len() > 1 && s.starts_with(b"0x") {
        s = &s[2..];
    }
    let mut idx = s.len();
    let mut cpu = 0usize;
    while idx > 0 {
        idx -= 1;
        if s[idx] == b',' {
            if idx == 0 {
                return Err(());
            }
            idx -= 1;
        }
        let val = hex_char_val(s[idx]).ok_or(())?;
        for b in 0..4usize {
            if (val & (1 << b)) != 0 && cpu + b < nbits {
                bitset_set(&mut words, cpu + b);
            }
        }
        cpu += 4;
    }
    Ok(words)
}

fn parse_dec_u32_prefix(s: &[u8]) -> Option<(u32, usize)> {
    if s.is_empty() || !s[0].is_ascii_digit() {
        return None;
    }
    let mut idx = 0usize;
    let mut val = 0u64;
    while idx < s.len() && s[idx].is_ascii_digit() {
        val = val.wrapping_mul(10).wrapping_add((s[idx] - b'0') as u64);
        idx += 1;
    }
    Some((val as u32, idx))
}

pub fn cpulist_parse(s: &[u8], nbits: usize, fail: bool) -> (Vec<u64>, i32) {
    let mut words = alloc::vec![0u64; nbits.div_ceil(64).max(1)];
    if s.is_empty() {
        return (words, 1);
    }
    for tok in s.split(|&b| b == b',') {
        let Some((mut a, used_a)) = parse_dec_u32_prefix(tok) else {
            return (words, 1);
        };
        let mut rest = &tok[used_a..];
        let mut b = a;
        let mut stride = 1u32;
        if let Some(after_dash) = rest.strip_prefix(b"-") {
            let Some((b_val, used_b)) = parse_dec_u32_prefix(after_dash) else {
                return (words, 1);
            };
            b = b_val;
            rest = &after_dash[used_b..];
            if let Some(after_colon) = rest.strip_prefix(b":") {
                let Some((s_val, used_s)) = parse_dec_u32_prefix(after_colon) else {
                    return (words, 1);
                };
                if s_val == 0 {
                    return (words, 1);
                }
                stride = s_val;
                rest = &after_colon[used_s..];
            }
        }
        if !rest.is_empty() || a > b {
            return (words, 1);
        }
        while a <= b {
            if (a as usize) >= nbits {
                if fail {
                    return (words, 2);
                } else {
                    break;
                }
            }
            bitset_set(&mut words, a as usize);
            match a.checked_add(stride) {
                Some(next) => a = next,
                None => break,
            }
        }
    }
    (words, 0)
}

fn format_cpu_mask(words: &[u64], nbits: usize, padded: bool) -> Vec<u8> {
    let digits = nbits.div_ceil(4).max(1);
    let mut out = Vec::new();
    for nib in (0..digits).rev() {
        let bit = nib * 4;
        let word = words.get(bit / 64).copied().unwrap_or(0);
        let width = (nbits - bit).min(4);
        let val = ((word >> (bit % 64)) & ((1 << width) - 1)) as u8;
        if padded || val != 0 || !out.is_empty() || nib == 0 {
            out.push(ul_hex_enc_nibble(val));
        }
    }
    out
}

pub fn cpumask_create_raw(words: &[u64], nbits: usize) -> Vec<u8> {
    format_cpu_mask(words, nbits, true)
}

pub fn cpumask_create(words: &[u64], nbits: usize) -> Vec<u8> {
    format_cpu_mask(words, nbits, false)
}

fn find_next_bit(words: &[u64], start: usize, nbits: usize) -> usize {
    let mut i = start;
    while i < nbits {
        if bitset_get(words, i) {
            return i;
        }
        i += 1;
    }
    nbits
}

fn append_usize_dec(out: &mut Vec<u8>, mut v: usize) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    let start = out.len();
    while v > 0 {
        out.push(b'0' + (v % 10) as u8);
        v /= 10;
    }
    out[start..].reverse();
}

pub fn cpulist_create(words: &[u64], nbits: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut next = 0usize;
    loop {
        let a = find_next_bit(words, next, nbits);
        if a >= nbits {
            break;
        }
        next = find_next_bit(words, a + 1, nbits);
        if next == nbits {
            append_usize_dec(&mut out, a);
            out.push(b',');
        } else {
            let mut b = next;
            let s = b - a;
            loop {
                next = find_next_bit(words, b + 1, nbits);
                if next < nbits && next - b == s {
                    b = next;
                } else {
                    break;
                }
            }
            if b - a == s {
                append_usize_dec(&mut out, a);
                out.push(b',');
                next = b;
            } else if s == 1 {
                append_usize_dec(&mut out, a);
                out.push(b'-');
                append_usize_dec(&mut out, b);
                out.push(b',');
            } else {
                append_usize_dec(&mut out, a);
                out.push(b'-');
                append_usize_dec(&mut out, b);
                out.push(b':');
                append_usize_dec(&mut out, s);
                out.push(b',');
            }
        }
    }
    if out.last() == Some(&b',') {
        out.pop();
    }
    out
}

pub fn parse_ul_pid_str(s: &[u8], allow_zero: bool, allow_neg: bool) -> Result<(i32, u64), i32> {
    if s.is_empty() {
        return Err(22);
    }
    let trimmed = trim_leading_ws(s);
    if trimmed.is_empty() {
        return Err(22);
    }
    let (neg, digits_start) = if let Some(r) = trimmed.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, trimmed)
    };
    let dlen = digits_start.iter().take_while(|b| b.is_ascii_digit()).count();
    if dlen == 0 {
        return Err(22);
    }
    let limit = if neg { (i32::MAX as u64) + 1 } else { i32::MAX as u64 };
    let mut mag = 0u64;
    for &b in &digits_start[..dlen] {
        let Some(nxt) = mag.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) else {
            return Err(34);
        };
        if nxt > limit {
            return Err(34);
        }
        mag = nxt;
    }
    let pid = if neg {
        if mag == (i32::MAX as u64) + 1 {
            i32::MIN
        } else {
            -(mag as i32)
        }
    } else {
        mag as i32
    };
    if pid == 0 && !allow_zero {
        return Err(34);
    }
    if pid < 0 && !allow_neg {
        return Err(34);
    }
    let rest = &digits_start[dlen..];
    if rest.is_empty() {
        return Ok((pid, 0));
    }
    if let Some(ino_s) = rest.strip_prefix(b":") {
        if pid <= 0 {
            return Err(22);
        }
        let ino_trimmed = trim_leading_ws(ino_s);
        let ino_digits = ino_trimmed.strip_prefix(b"+").unwrap_or(ino_trimmed);
        if ino_digits.is_empty() || !ino_digits.iter().all(|b| b.is_ascii_digit()) {
            return Err(22);
        }
        let mut ino = 0u64;
        for &b in ino_digits {
            ino = ino
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as u64))
                .ok_or(34)?;
        }
        if ino == 0 {
            return Err(34);
        }
        return Ok((pid, ino));
    }
    Err(22)
}

pub fn parse_ul_s64_range_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
    min: i64,
    max: i64,
) -> Result<i64, Vec<u8>> {
    let s = trim_leading_ws(arg);
    let (neg, digits) = if let Some(r) = s.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, s)
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let limit = if neg { (i64::MAX as u64) + 1 } else { i64::MAX as u64 };
    let mut mag = 0u64;
    for &b in digits {
        let Some(nxt) = mag.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) else {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        };
        if nxt > limit {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        }
        mag = nxt;
    }
    let val = if neg {
        if mag == (i64::MAX as u64) + 1 {
            i64::MIN
        } else {
            -(mag as i64)
        }
    } else {
        mag as i64
    };
    if val < min || val > max {
        return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
    }
    Ok(val)
}

pub fn parse_ul_timespec_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<(i64, i64), Vec<u8>> {
    let s = trim_leading_ws(arg);
    if s.is_empty() {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let s = s.strip_prefix(b"+").unwrap_or(s);
    let (int_part, frac_part) = match s.iter().position(|&b| b == b'.') {
        Some(pos) => (&s[..pos], Some(&s[pos + 1..])),
        None => (s, None),
    };
    if int_part.is_empty() && frac_part.map(|f| f.is_empty()).unwrap_or(true) {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    if !int_part.iter().all(|b| b.is_ascii_digit()) {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let mut sec = 0i64;
    for &b in int_part {
        sec = sec
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as i64))
            .ok_or_else(|| format_parse_err(program_name, errmsg, arg, Some(34)))?;
    }
    let mut nsec = 0i64;
    if let Some(frac) = frac_part {
        if !frac.iter().all(|b| b.is_ascii_digit()) {
            return Err(format_parse_err(program_name, errmsg, arg, None));
        }
        let mut mul = 100_000_000i64;
        for &b in frac {
            if mul > 0 {
                nsec += ((b - b'0') as i64) * mul;
                mul /= 10;
            }
        }
    }
    Ok((sec, nsec))
}

#[inline]
pub fn uuid_variant_code(b8: u8) -> u8 {
    if (b8 & 0x80) == 0 {
        0
    } else if (b8 & 0x40) == 0 {
        1
    } else if (b8 & 0x20) == 0 {
        2
    } else {
        3
    }
}

#[inline]
pub fn uuid_version_nibble(b6: u8) -> u8 {
    (b6 >> 4) & 0x0f
}

#[inline]
pub fn scols_column_width(wmax: usize, hdr_len: usize, whint: usize, no_header: bool) -> usize {
    let wmin = if no_header || hdr_len == 0 { 1 } else { hdr_len };
    let w = if wmax <= wmin {
        wmin
    } else if whint >= 1 && wmax < whint && wmin < whint {
        whint
    } else {
        wmax
    };
    if wmax == 0 && no_header && wmin == 1 && w <= 1 {
        0
    } else {
        w
    }
}

/// Escape a string according to RFC 8259 Section 7 for embedding inside JSON double quotes.
pub fn scols_escape_json(s: &str) -> alloc::string::String {
    use core::fmt::Write;
    let mut out = alloc::string::String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || is_unsafe_terminal_char(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Return a double-quoted RFC 8259 JSON string literal for `s`.
pub fn scols_quote_json(s: &str) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(s.len() + 2);
    out.push('"');
    out.push_str(&scols_escape_json(s));
    out.push('"');
    out
}

/// Append a double-quoted RFC 8259 JSON string for raw bytes, optionally lowercasing ASCII,
/// escaping ASCII controls (`0x00..=0x1f`, `0x7f`), C1/bidi terminal controls, and non-UTF-8 bytes.
pub fn scols_push_json_bytes(out: &mut alloc::vec::Vec<u8>, bytes: &[u8], lowercase_ascii: bool) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let push_u16_esc = |out: &mut alloc::vec::Vec<u8>, v: u16| {
        out.extend_from_slice(b"\\u");
        out.push(HEX[usize::from((v >> 12) & 0x0f)]);
        out.push(HEX[usize::from((v >> 8) & 0x0f)]);
        out.push(HEX[usize::from((v >> 4) & 0x0f)]);
        out.push(HEX[usize::from(v & 0x0f)]);
    };
    let push_valid_str = |out: &mut alloc::vec::Vec<u8>, s: &str| {
        for ch in s.chars() {
            let c = ch as u32;
            match c {
                0x22 => out.extend_from_slice(b"\\\""),
                0x5c => out.extend_from_slice(b"\\\\"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x09 => out.extend_from_slice(b"\\t"),
                0x0a => out.extend_from_slice(b"\\n"),
                0x0c => out.extend_from_slice(b"\\f"),
                0x0d => out.extend_from_slice(b"\\r"),
                0x00..=0x1f | 0x7f => push_u16_esc(out, c as u16),
                0x20..=0x7e => {
                    let b = ch as u8;
                    out.push(if lowercase_ascii { b.to_ascii_lowercase() } else { b });
                }
                _ if is_unsafe_terminal_char(ch) && c <= 0xffff => push_u16_esc(out, c as u16),
                _ => {
                    let mut tmp = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
            }
        }
    };
    out.push(b'"');
    let mut rem = bytes;
    while !rem.is_empty() {
        match core::str::from_utf8(rem) {
            Ok(s) => {
                push_valid_str(out, s);
                break;
            }
            Err(e) => {
                let (valid, after) = rem.split_at(e.valid_up_to());
                push_valid_str(out, core::str::from_utf8(valid).unwrap_or(""));
                let err_len = e.error_len().unwrap_or(after.len()).max(1);
                let (bad, rest) = after.split_at(err_len.min(after.len()));
                for &b in bad {
                    push_u16_esc(out, u16::from(b));
                }
                rem = rest;
            }
        }
    }
    out.push(b'"');
}

fn is_unsafe_terminal_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Escape ASCII C0/DEL, Unicode C1, bidi overrides, and line/paragraph separators as `\xHH`
/// for safe aligned table cells.
pub fn scols_escape_safe_text(s: &str) -> alloc::string::String {
    use core::fmt::Write;
    let mut out = alloc::string::String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            let _ = write!(out, "\\x{:02x}", code as u8);
        } else if is_unsafe_terminal_char(ch) {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                let _ = write!(out, "\\x{b:02x}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Render a libsmartcols-style aligned or `--raw` table.
pub fn scols_render_table(
    headers: &[&str],
    right: &[bool],
    whints: &[usize],
    rows: &[alloc::vec::Vec<alloc::string::String>],
    noheadings: bool,
    raw: bool,
) -> alloc::string::String {
    use core::fmt::Write;
    let ncols = headers.len();
    let mut out = alloc::string::String::new();
    if raw {
        if !noheadings {
            for (ci, h) in headers.iter().enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                out.push_str(&scols_escape_raw(h));
            }
            out.push('\n');
        }
        for row in rows {
            for (ci, cell) in row.iter().take(ncols).enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                out.push_str(&scols_escape_raw(cell));
            }
            out.push('\n');
        }
        return out;
    }

    let safe_headers: alloc::vec::Vec<alloc::string::String> =
        headers.iter().map(|h| scols_escape_safe_text(h)).collect();
    let safe_rows: alloc::vec::Vec<alloc::vec::Vec<alloc::string::String>> = rows
        .iter()
        .map(|r| {
            r.iter()
                .take(ncols)
                .map(|cell| scols_escape_safe_text(cell))
                .collect()
        })
        .collect();

    let widths: alloc::vec::Vec<usize> = (0..ncols)
        .map(|ci| {
            let wmax = safe_rows
                .iter()
                .map(|r| r.get(ci).map(|s| s.chars().count()).unwrap_or(0))
                .max()
                .unwrap_or(0);
            let whint = whints.get(ci).copied().unwrap_or(0);
            scols_column_width(wmax, safe_headers[ci].chars().count(), whint, noheadings)
        })
        .collect();

    if !noheadings {
        let mut line = alloc::string::String::new();
        for (ci, h) in safe_headers.iter().enumerate() {
            if ci > 0 {
                line.push(' ');
            }
            let r_align = right.get(ci).copied().unwrap_or(false);
            if ci + 1 == ncols && !r_align {
                line.push_str(h);
            } else if r_align {
                let _ = write!(line, "{h:>w$}", w = widths[ci]);
            } else {
                let _ = write!(line, "{h:<w$}", w = widths[ci]);
            }
        }
        out.push_str(line.trim_end_matches(' '));
        out.push('\n');
    }

    for row in &safe_rows {
        let mut line = alloc::string::String::new();
        for ci in 0..ncols {
            if ci > 0 {
                line.push(' ');
            }
            let cell = row.get(ci).map(alloc::string::String::as_str).unwrap_or("");
            let r_align = right.get(ci).copied().unwrap_or(false);
            let clen = cell.chars().count();
            let pad = widths[ci].saturating_sub(clen);
            if ci + 1 == ncols && (!r_align || cell.is_empty()) {
                line.push_str(cell);
            } else if r_align {
                for _ in 0..pad {
                    line.push(' ');
                }
                line.push_str(cell);
            } else {
                line.push_str(cell);
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        out.push_str(line.trim_end_matches(' '));
        out.push('\n');
    }
    out
}

/// Render a libsmartcols-style JSON array object (`{\n   "<root>": [\n ... ]}`).
pub fn scols_render_json_table(
    root_key: &str,
    headers: &[&str],
    numeric: &[bool],
    rows: &[alloc::vec::Vec<alloc::string::String>],
) -> alloc::string::String {
    scols_render_json_rows(root_key, headers, numeric, rows, false)
}

/// Literal columns contain numbers or booleans formatted by the caller.
pub fn scols_render_json_rows(
    root_key: &str,
    headers: &[&str],
    literal_columns: &[bool],
    rows: &[alloc::vec::Vec<alloc::string::String>],
    null_empty: bool,
) -> alloc::string::String {
    let columns: Vec<_> = headers.iter().enumerate().map(|(i, name)| {
        let kind = if literal_columns.get(i) == Some(&true) { JsonKind::Literal } else { JsonKind::Text };
        JsonColumn::new(name, kind)
    }).collect();
    let mut out = Vec::new();
    let _ = scols_write_json(root_key, &columns, rows.len(), &|_| 0, null_empty,
        &mut |r, c| rows[r].get(c).map_or(&[][..], |s| s.as_bytes()).into(),
        &mut |chunk| { out.extend_from_slice(chunk); Ok(()) });
    alloc::string::String::from_utf8(out).unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JsonKind { Text, Literal, StringArray }

pub struct JsonColumn {
    key: Vec<u8>,
    kind: JsonKind,
}

impl JsonColumn {
    pub fn new(name: &str, kind: JsonKind) -> Self {
        let mut key = Vec::new();
        scols_push_json_bytes(&mut key, name.as_bytes(), true);
        key.extend_from_slice(b": ");
        Self { key, kind }
    }
}

fn json_indent(out: &mut Vec<u8>, spaces: usize) {
    out.resize(out.len() + spaces, b' ');
}

/// Render rows in preorder. A child follows its parent at the next depth.
/// Flush completed rows and closing brackets incrementally, including deep forests.
pub fn scols_write_json<'a>(
    root: &str,
    columns: &[JsonColumn],
    count: usize,
    depth_at: &dyn Fn(usize) -> usize,
    null_empty: bool,
    cell: &mut dyn FnMut(usize, usize) -> alloc::borrow::Cow<'a, [u8]>,
    write: &mut dyn FnMut(&[u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut out = Vec::from(b"{\n   ".as_slice());
    scols_push_json_bytes(&mut out, root.as_bytes(), false);
    out.extend_from_slice(b": [\n");
    let mut depth = 0;
    let mut first = true;
    for row in 0..count {
        let indent = 6 + 6 * depth;
        if first { json_indent(&mut out, indent); }
        out.extend_from_slice(b"{\n");
        let next = if row + 1 < count { depth_at(row + 1).min(depth + 1) } else { 0 };
        for (i, column) in columns.iter().enumerate() {
            json_indent(&mut out, indent + 3);
            out.extend_from_slice(&column.key);
            let value = cell(row, i);
            if column.kind == JsonKind::StringArray {
                out.push(b'[');
                if !value.is_empty() {
                    out.push(b'\n');
                    json_indent(&mut out, indent + 7);
                    scols_push_json_bytes(&mut out, &value, false);
                    out.push(b'\n');
                    json_indent(&mut out, indent + 3);
                }
                out.push(b']');
            } else if null_empty && value.is_empty() {
                out.extend_from_slice(b"null");
            } else if column.kind == JsonKind::Literal {
                out.extend_from_slice(&value);
            } else {
                scols_push_json_bytes(&mut out, &value, false);
            }
            if i + 1 < columns.len() || next > depth { out.push(b','); }
            out.push(b'\n');
        }
        first = next > depth;
        if first {
            json_indent(&mut out, indent + 3);
            out.extend_from_slice(b"\"children\": [\n");
        } else {
            json_indent(&mut out, indent);
            out.push(b'}');
            while depth > next {
                depth -= 1;
                out.push(b'\n');
                json_indent(&mut out, 9 + 6 * depth);
                out.extend_from_slice(b"]\n");
                json_indent(&mut out, 6 + 6 * depth);
                out.push(b'}');
                if out.len() >= 16384 { write(&out)?; out.clear(); }
            }
            if row + 1 < count { out.push(b','); }
        }
        depth = next;
        if out.len() >= 16384 { write(&out)?; out.clear(); }
    }
    out.extend_from_slice(b"\n   ]\n}\n");
    write(&out)
}

/// Escape raw bytes for libsmartcols `--pairs` / `--export` double-quoted shell assignments.
/// Encodes `"`, `\`, `$`, `` ` ``, and ASCII control/DEL bytes as `\xHH`.
pub fn scols_escape_pairs_bytes(bytes: &[u8]) -> alloc::vec::Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = alloc::vec::Vec::with_capacity(bytes.len());
    for &b in bytes {
        if matches!(b, b'"' | b'\\' | b'$' | b'`') || b < 0x20 || b == 0x7f {
            out.push(b'\\');
            out.push(b'x');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        } else {
            out.push(b);
        }
    }
    out
}

/// Convert a column header into a shell-safe identifier for `--export` / `-y` (`scols_shellvar_name`).
pub fn scols_shellvar_name(name: &str) -> alloc::string::String {
    if name.is_empty() {
        return alloc::string::String::new();
    }
    let mut out = alloc::string::String::with_capacity(name.len() + 4);
    if !name.as_bytes()[0].is_ascii_alphabetic() {
        out.push('_');
    }
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    if name.ends_with('%') {
        out.push_str("PCT");
    }
    out
}

/// Render rows in libsmartcols `--pairs` / `--export` `KEY="VALUE"` format.
pub fn scols_render_pairs(
    headers: &[&str],
    rows: &[alloc::vec::Vec<alloc::string::String>],
) -> alloc::string::String {
    let mut out = alloc::string::String::new();
    for row in rows {
        for (ci, col) in headers.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let val = row.get(ci).map(alloc::string::String::as_str).unwrap_or("");
            out.push_str(col);
            out.push_str("=\"");
            out.push_str(&scols_escape_pairs(val));
            out.push('"');
        }
        out.push('\n');
    }
    out
}

/// Escape a UTF-8 string for libsmartcols `--pairs` / `--export` double-quoted shell assignments.
pub fn scols_escape_pairs(s: &str) -> alloc::string::String {
    use core::fmt::Write;
    let mut out = alloc::string::String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if matches!(ch, '"' | '\\' | '$' | '`') || code < 0x20 || code == 0x7f {
            let _ = write!(out, "\\x{:02x}", code as u8);
        } else if is_unsafe_terminal_char(ch) {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                let _ = write!(out, "\\x{b:02x}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escape a string for libsmartcols `--raw` whitespace-delimited output.
pub fn scols_escape_raw(s: &str) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b == b'\\' || b == b' ' || b == b'\t' || b < 0x20 || b == 0x7f {
            out.push_str(&alloc::format!("\\x{b:02x}"));
        } else if b < 0x80 {
            out.push(b as char);
        } else {
            // Preserve valid UTF-8 sequences below via char loop fallback
            return scols_escape_raw_utf8(s);
        }
    }
    out
}

fn scols_escape_raw_utf8(s: &str) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if ch == '\\' || ch == ' ' || ch == '\t' || code < 0x20 || code == 0x7f {
            out.push_str(&alloc::format!("\\x{:02x}", code as u8));
        } else if is_unsafe_terminal_char(ch) {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&alloc::format!("\\x{b:02x}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn uuid_extract_unix_usec(uu: &[u8; 16]) -> Option<(i64, u32)> {
    const GREGORIAN_OFFSET: u64 = 0x01B2_1DD2_1381_4000;
    if uuid_variant_code(uu[8]) != 1 {
        return None;
    }
    let ver = uuid_version_nibble(uu[6]);
    match ver {
        1 => {
            let time_low = u64::from(u32::from_be_bytes([uu[0], uu[1], uu[2], uu[3]]));
            let time_mid = u64::from(u16::from_be_bytes([uu[4], uu[5]]));
            let time_hi = u64::from(u16::from_be_bytes([uu[6], uu[7]]) & 0x0fff);
            let ticks = (time_hi << 48) | (time_mid << 32) | time_low;
            let unix_ticks = ticks.wrapping_sub(GREGORIAN_OFFSET) as i64;
            let sec = unix_ticks / 10_000_000;
            let usec_signed = ((unix_ticks % 10_000_000) / 10) as i32;
            let usec = (usec_signed.wrapping_mul(1000) as u32) / 1000;
            Some((sec, usec))
        }
        6 => {
            let time_high = u64::from(u32::from_be_bytes([uu[0], uu[1], uu[2], uu[3]]));
            let time_mid = u64::from(u16::from_be_bytes([uu[4], uu[5]]));
            let time_low = u64::from(u16::from_be_bytes([uu[6], uu[7]]) & 0x0fff);
            let ticks = (time_high << 28) | (time_mid << 12) | time_low;
            let unix_ticks = ticks.wrapping_sub(GREGORIAN_OFFSET) as i64;
            let sec = unix_ticks / 10_000_000;
            let usec_signed = ((unix_ticks % 10_000_000) / 10) as i32;
            let usec = (usec_signed.wrapping_mul(1000) as u32) / 1000;
            Some((sec, usec))
        }
        7 => {
            let ms = u64::from_be_bytes([0, 0, uu[0], uu[1], uu[2], uu[3], uu[4], uu[5]]);
            let sec = (ms / 1000) as i64;
            let usec = ((ms % 1000) * 1000) as u32;
            Some((sec, usec))
        }
        _ => None,
    }
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m as u64 - 3 } else { m as u64 + 9 };
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

#[inline]
pub fn weekday_from_days(days: i64) -> usize {
    (days + 4).rem_euclid(7) as usize
}

pub fn utc_parts_from_unix(sec: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = sec.div_euclid(86400);
    let rem = sec.rem_euclid(86400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let s = rem % 60;
    let (year, month, day) = civil_from_days(days);
    let wday = weekday_from_days(days);
    (year, month, day, hour, min, s, wday)
}

pub fn format_utc_iso_usec(sec: i64, usec: u32, sep: u8) -> Vec<u8> {
    let (year, month, day, hour, min, s, _) = utc_parts_from_unix(sec);
    let sep_ch = sep as char;
    alloc::format!(
        "{year:04}-{month:02}-{day:02}{sep_ch}{hour:02}:{min:02}:{s:02},{usec:06}+00:00"
    )
    .into_bytes()
}

pub fn parse_ul_f64_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<f64, Vec<u8>> {
    let s_trimmed = trim_leading_ws(arg);
    if s_trimmed.is_empty() {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let Ok(s) = core::str::from_utf8(s_trimmed) else {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    };
    let s_no_nl = s.trim_end();
    if let Ok(v) = s_no_nl.parse::<f64>() {
        if v.is_finite() {
            return Ok(v);
        }
    }
    Err(format_parse_err(program_name, errmsg, arg, None))
}

#[inline]
pub fn mode_file_type(m: u32) -> u32 {
    m & 0o170000
}

pub fn xstrmode_bytes(mode: u32) -> [u8; 10] {
    let ftype = match mode_file_type(mode) {
        0o040000 => b'd',
        0o120000 => b'l',
        0o020000 => b'c',
        0o060000 => b'b',
        0o140000 => b's',
        0o010000 => b'p',
        0o100000 => b'-',
        _ => b'?',
    };
    [
        ftype,
        if (mode & 0o400) != 0 { b'r' } else { b'-' },
        if (mode & 0o200) != 0 { b'w' } else { b'-' },
        if (mode & 0o4000) != 0 {
            if (mode & 0o100) != 0 { b's' } else { b'S' }
        } else if (mode & 0o100) != 0 {
            b'x'
        } else {
            b'-'
        },
        if (mode & 0o040) != 0 { b'r' } else { b'-' },
        if (mode & 0o020) != 0 { b'w' } else { b'-' },
        if (mode & 0o2000) != 0 {
            if (mode & 0o010) != 0 { b's' } else { b'S' }
        } else if (mode & 0o010) != 0 {
            b'x'
        } else {
            b'-'
        },
        if (mode & 0o004) != 0 { b'r' } else { b'-' },
        if (mode & 0o002) != 0 { b'w' } else { b'-' },
        if (mode & 0o1000) != 0 {
            if (mode & 0o001) != 0 { b't' } else { b'T' }
        } else if (mode & 0o001) != 0 {
            b'x'
        } else {
            b'-'
        },
    ]
}

#[inline]
pub fn bswap32(x: u32) -> u32 {
    x.swap_bytes()
}

#[inline]
pub fn profile_upper_half(x: u32) -> bool {
    (x & 0xffff_0000) != 0
}

#[inline]
pub fn profile_lower_half(x: u32) -> bool {
    (x & 0x0000_ffff) != 0
}

#[inline]
pub fn ctrl_caret_char(b: u8) -> u8 {
    b ^ 0x40
}

pub fn fputs_careful_append(
    out: &mut Vec<u8>,
    s: &[u8],
    ctrl: u8,
    cr_lf: bool,
    soft_width: usize,
) {
    let mut col: isize = 0;
    let sw = soft_width as isize;
    for &b in s {
        if b == b'\t' {
            col += (7 - col.rem_euclid(8)) - 1;
        } else if b == b'\r' {
            col = -1;
        } else if b == 0x07 {
            col -= 1;
        }

        if (sw > 0 && col >= sw) || b == b'\n' {
            if sw > 0 {
                let pad = (sw - col).max(0) as usize;
                out.resize(out.len() + pad, b' ');
                col = 0;
            }
            if cr_lf {
                out.extend_from_slice(b"\r\n");
            } else {
                out.push(b'\n');
            }
            if b == b'\n' {
                continue;
            }
        }

        if (0x20..=0x7e).contains(&b) || matches!(b, 0x07 | b'\t' | b'\r') {
            out.push(b);
            col += 1;
        } else if !b.is_ascii() {
            out.extend_from_slice(alloc::format!("\\{b:3o}").as_bytes());
            col += 4;
        } else {
            out.push(ctrl);
            out.push(ctrl_caret_char(b));
            col += 2;
        }
    }
}

pub fn format_ctime_utc(sec: i64) -> Vec<u8> {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day, hour, min, s, wday) = utc_parts_from_unix(sec);
    let wname = WDAYS.get(wday).copied().unwrap_or("???");
    let mname = MONTHS.get((month as usize).saturating_sub(1)).copied().unwrap_or("???");
    alloc::format!("{wname} {mname} {day:2} {hour:02}:{min:02}:{s:02} {year}").into_bytes()
}

#[inline]
pub fn bfs_default_inodes(total_blocks: u64) -> u64 {
    (8u64.saturating_mul(total_blocks / 800)).clamp(48, 512)
}

#[inline]
pub fn bfs_inode_blocks(inodes: u64) -> u64 {
    inodes.saturating_mul(64).div_ceil(512)
}

#[inline]
pub fn col_tab_advance(col: usize) -> usize {
    (col | 7) + 1
}

#[inline]
pub fn col_tab_count(last_col: usize, this_col: usize) -> usize {
    this_col / 8 - last_col / 8
}

#[inline]
pub fn col_tab_rem_spaces(this_col: usize) -> usize {
    this_col % 8
}

#[inline]
pub fn mincore_resident_bit(b: u8) -> bool {
    (b & 1) != 0
}

pub fn ul_size_to_human(
    bytes: u64,
    three_letter: bool,
    space_before_suffix: bool,
    two_digits: bool,
) -> Vec<u8> {
    let mut shft = 10u32;
    while shft <= 60 {
        if bytes < (1u64 << shft) {
            break;
        }
        shft += 10;
    }
    let exp = shft - 10;
    const LETTERS: &[u8; 7] = b"BKMGTPE";
    let c = LETTERS[if exp > 0 { (exp / 10) as usize } else { 0 }];
    let mut dec = if exp > 0 { bytes >> exp } else { bytes };
    let frac_rem = if exp > 0 { bytes & ((1u64 << exp) - 1) } else { 0 };

    let mut suffix = Vec::with_capacity(4);
    if space_before_suffix {
        suffix.push(b' ');
    }
    suffix.push(c);
    if three_letter && c != b'B' {
        suffix.extend_from_slice(b"iB");
    }

    let mut frac = 0u64;
    if frac_rem != 0 {
        let f3 = if frac_rem >= u64::MAX / 1000 {
            ((frac_rem / 1024) * 1000) >> (exp - 10)
        } else {
            (frac_rem * 1000) >> exp
        };
        frac = if two_digits {
            (f3 + 5) / 10
        } else {
            ((f3 + 50) / 100) * 10
        };
        if frac == 100 {
            dec += 1;
            frac = 0;
        }
    }

    let mut out = if frac != 0 {
        let mut s = alloc::format!("{dec}.{frac:02}").into_bytes();
        if s.last() == Some(&b'0') {
            s.pop();
        }
        s
    } else {
        alloc::format!("{dec}").into_bytes()
    };
    out.extend_from_slice(&suffix);
    out
}

#[inline]
pub fn pers_type(p: u32) -> u32 {
    p & 0x00ff
}

#[inline]
pub fn pers_options(p: u32) -> u32 {
    p & !0x00ff
}

#[inline]
pub fn pers_clear_opt(opts: u32, flag: u32) -> u32 {
    opts & !flag
}

#[inline]
pub fn pers_combine(dom: u32, opts: u32) -> u32 {
    dom | opts
}

/// Parse a base-16 signed integer clamped like `str2num_or_err(s, 16, errmsg, 0, INT_MAX)`.
pub fn parse_ul_hex_s32_or_err(
    program_name: &[u8],
    arg: &[u8],
    errmsg: &[u8],
) -> Result<i32, Vec<u8>> {
    let s = trim_leading_ws(arg);
    let (neg, after_sign) = if let Some(rest) = s.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, s)
    };
    let digits = after_sign
        .strip_prefix(b"0x")
        .or_else(|| after_sign.strip_prefix(b"0X"))
        .unwrap_or(after_sign);
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(format_parse_err(program_name, errmsg, arg, None));
    }
    let mut mag = 0u64;
    let max_mag = if neg {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    for &b in digits {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            _ => (b - b'A' + 10) as u64,
        };
        let Some(next) = mag.checked_mul(16).and_then(|v| v.checked_add(digit)) else {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        };
        if next > max_mag {
            return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
        }
        mag = next;
    }
    let val = if neg {
        if mag == (i64::MAX as u64) + 1 {
            i64::MIN
        } else {
            -(mag as i64)
        }
    } else {
        mag as i64
    };
    if val > i32::MAX as i64 {
        return Err(format_parse_err(program_name, errmsg, arg, Some(34)));
    }
    Ok(val as i32)
}

#[inline]
pub const fn fd_to_clockid(fd: u32) -> u32 {
    ((!fd) << 3) | 3
}

#[inline]
pub const fn clockid_to_fd(clk: u32) -> u32 {
    (!clk) >> 3
}

#[inline]
pub const fn seccomp_ret_errno(err: u32) -> u32 {
    0x0005_0000 | (err & 0xffff)
}

#[inline]
pub const fn seccomp_errno_data(ret: u32) -> u32 {
    ret & 0xffff
}

#[inline]
pub const fn seccomp_action_class(ret: u32) -> u32 {
    ret & 0xffff_0000
}

#[inline]
pub const fn minix_map_blocks(count: u32) -> u32 {
    count.wrapping_add(8191) >> 13
}

#[inline]
pub const fn syslog_make_pri(facility: u32, level: u32) -> u32 {
    ((facility & 0x03ff) << 3) | (level & 7)
}

#[inline]
pub const fn syslog_pri_facility(pri: u32) -> u32 {
    pri >> 3
}

#[inline]
pub const fn syslog_pri_level(pri: u32) -> u32 {
    pri & 7
}

#[inline]
pub const fn column_next_tab_stop(col: u32) -> u32 {
    col.wrapping_add(8) & 0xffff_fff8
}

#[inline]
pub const fn cap_word_index(cap: u32) -> u32 {
    cap >> 5
}

#[inline]
pub const fn cap_bit_mask(cap: u32) -> u32 {
    1u32 << (cap & 31)
}

#[inline]
pub const fn cal_center_lead(width: u32, len: u32) -> u32 {
    width.wrapping_sub(len).wrapping_add(1) >> 1
}

#[inline]
pub const fn cal_center_trail(width: u32, len: u32) -> u32 {
    width.wrapping_sub(len) >> 1
}

#[inline]
pub const fn dmesg_kmsg_pack(fac: u32, pri: u32) -> u32 {
    (fac << 3) | (pri & 7)
}

#[inline]
pub const fn dmesg_kmsg_fac(faclev: u32) -> u32 {
    faclev >> 3
}

#[inline]
pub const fn dmesg_kmsg_pri(faclev: u32) -> u32 {
    faclev & 7
}

#[inline]
pub const fn fsck_merge_status(s1: u32, s2: u32) -> u32 {
    s1 | s2
}

#[inline]
pub const fn mount_strip_magic(flags: u32) -> u32 {
    if (flags & 0xffff_0000) == 0xc0ed_0000 {
        flags & 0x0000_ffff
    } else {
        flags
    }
}

#[inline]
pub const fn swap_make_flags(prio: u32, discard: u32) -> u32 {
    0x8000 | (prio & 0x7fff) | (discard & 0x7_0000)
}

#[inline]
pub const fn swap_extract_prio(flags: u32) -> u32 {
    flags & 0x7fff
}

#[inline]
pub const fn swap_has_prefer(flags: u32) -> bool {
    (flags & 0x8000) != 0
}

#[inline]
pub const fn chfn_restrict_bit(code: u8) -> u32 {
    match code {
        b'f' => 1,
        b'r' => 2,
        b'w' => 4,
        b'h' => 8,
        _ => 0,
    }
}

#[inline]
pub const fn unshare_merge_clone(acc: u32, flag: u32) -> u32 {
    acc | flag
}

#[inline]
pub const fn linux_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)) as u32
}

#[inline]
pub const fn linux_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & 0xffff_ff00)) as u32
}

#[inline]
pub const fn linux_makedev(maj: u32, min: u32) -> u64 {
    let maj64 = maj as u64;
    let min64 = min as u64;
    ((maj64 & 0xffff_f000) << 32)
        | ((maj64 & 0xfff) << 8)
        | ((min64 & 0xffff_ff00) << 12)
        | (min64 & 0xff)
}

#[inline]
pub const fn lsfd_file_type_bits(mode: u32) -> u32 {
    mode & 0xf000
}

#[inline]
pub const fn mbr_part_bootable(status: u8) -> bool {
    (status & 0x80) != 0
}

#[inline]
pub const fn mbr_set_bootable(status: u8, boot: bool) -> u8 {
    if boot {
        status | 0x80
    } else {
        status & 0x7f
    }
}

/// Decodes octal escapes (`\040`, `\011`, `\012`, `\134`, etc.) used in
/// `/etc/fstab` and `/proc/self/mountinfo`.
pub fn decode_fstab_octal(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && (b'0'..=b'3').contains(&raw[i + 1])
            && (b'0'..=b'7').contains(&raw[i + 2])
            && (b'0'..=b'7').contains(&raw[i + 3])
        {
            let val = ((raw[i + 1] - b'0') << 6)
                | ((raw[i + 2] - b'0') << 3)
                | (raw[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FstabEntry {
    pub spec: Vec<u8>,
    pub mountpoint: Vec<u8>,
    pub fstype: Vec<u8>,
    pub options: Vec<u8>,
    pub freq: i32,
    pub passno: i32,
}

impl FstabEntry {
    pub fn has_option(&self, opt: &[u8]) -> bool {
        self.options.split(|&b| b == b',').any(|tok| tok == opt)
    }

    pub fn option_value(&self, key: &[u8]) -> Option<&[u8]> {
        for tok in self.options.split(|&b| b == b',') {
            if let Some(rest) = tok.strip_prefix(key) {
                if let Some(val) = rest.strip_prefix(b"=") {
                    return Some(val);
                }
            }
        }
        None
    }
}

/// Parses `/etc/fstab` records with octal escape decoding, preserving raw Unix bytes.
/// Effective non-root mount/umount grants after left-to-right fstab option precedence (F01).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FstabUserGrants {
    pub user: bool,
    pub users: bool,
    pub owner: bool,
    pub group: bool,
}

impl FstabUserGrants {
    #[inline]
    pub const fn any(&self) -> bool {
        self.user || self.users || self.owner || self.group
    }
}

/// Evaluate effective fstab user grants left-to-right per util-linux `libmount/src/optlist.c`:
/// later `nouser`/`nousers`/`noowner`/`nogroup` cancel earlier grants.
pub fn fstab_effective_user_grants(options: &[u8]) -> FstabUserGrants {
    let mut g = FstabUserGrants::default();
    for tok in options.split(|&b| b == b',') {
        match tok {
            b"user" => g.user = true,
            b"nouser" => g.user = false,
            b"users" => g.users = true,
            b"nousers" => g.users = false,
            b"owner" => g.owner = true,
            b"noowner" => g.owner = false,
            b"group" => g.group = true,
            b"nogroup" => g.group = false,
            _ => {}
        }
    }
    g
}

pub fn parse_fstab_entries(raw: &[u8]) -> Vec<FstabEntry> {
    fstab_entries(raw).collect()
}

pub fn fstab_entries(raw: &[u8]) -> impl Iterator<Item = FstabEntry> {
    raw.split(|&b| b == b'\n').filter_map(fstab_entry)
}

// Keep one decoder for both collecting and streaming table consumers.
#[inline(never)]
fn fstab_entry(line: &[u8]) -> Option<FstabEntry> {
    let trimmed = trim_leading_ws(line);
    if trimmed.is_empty() || trimmed.starts_with(b"#") {
        return None;
    }
    let mut cols = trimmed
        .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
        .filter(|c| !c.is_empty());
    let spec = decode_fstab_octal(cols.next()?);
    let mountpoint = decode_fstab_octal(cols.next()?);
    let fstype = decode_fstab_octal(cols.next()?);
    let options = decode_fstab_octal(cols.next().unwrap_or(b"defaults"));
    let mut next_number = || cols.next().and_then(|field| core::str::from_utf8(field).ok())
        .and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
    let freq = next_number();
    let passno = next_number();
    Some(FstabEntry {
        spec,
        mountpoint,
        fstype,
        options,
        freq,
        passno,
    })
}

/// Decodes octal escapes in an `/etc/fstab` or `/proc/self/mountinfo` token into a UTF-8 `String`.
pub fn decode_fstab_octal_lossy(s: &str) -> alloc::string::String {
    alloc::string::String::from_utf8_lossy(&decode_fstab_octal(s.as_bytes())).into_owned()
}

/// Canonical parsed record from `/proc/self/mountinfo` (preserving raw byte paths).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfoRecord {
    pub id: u64,
    pub parent_id: u64,
    pub dev_maj_min: Option<(u32, u32)>,
    pub maj_min_raw: Vec<u8>,
    pub fsroot: Vec<u8>,
    pub target: Vec<u8>,
    pub vfs_opts: Vec<u8>,
    pub opt_fields: Vec<Vec<u8>>,
    pub fstype: Vec<u8>,
    pub source: Vec<u8>,
    pub fs_opts: Vec<u8>,
}

/// Parse `/proc/self/mountinfo` bytes into structured `MountInfoRecord` entries.
/// Preserves empty `source` fields (e.g. `" - tmpfs  rw"` when mounted with `source == ""`).
pub fn parse_mountinfo_records(raw: &[u8]) -> Vec<MountInfoRecord> {
    mountinfo_records(raw).collect()
}

pub fn mountinfo_records(raw: &[u8]) -> impl Iterator<Item = MountInfoRecord> {
    raw.split(|&b| b == b'\n').filter_map(mountinfo_record)
}

#[inline(never)]
fn mountinfo_record(raw_line: &[u8]) -> Option<MountInfoRecord> {
    let mut line = raw_line;
    while matches!(line.first(), Some(b' ' | b'\t')) {
        line = &line[1..];
    }
    while matches!(line.last(), Some(b'\r')) {
        line = &line[..line.len() - 1];
    }
    if line.is_empty() {
        return None;
    }
    // Extract first 6 mandatory whitespace-separated fields, then locate `" - "` after field 6.
    let mut head: Vec<&[u8]> = Vec::with_capacity(8);
    let mut pos = 0usize;
    let mut sep_after: Option<usize> = None;
    while pos < line.len() {
        while pos < line.len() && matches!(line[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= line.len() {
            break;
        }
        let start = pos;
        while pos < line.len() && !matches!(line[pos], b' ' | b'\t') {
            pos += 1;
        }
        let tok = &line[start..pos];
        if head.len() >= 6 && tok == b"-" {
            if pos < line.len() && line[pos] == b' ' {
                sep_after = Some(pos + 1);
            }
            break;
        }
        head.push(tok);
    }
    let tail_pos = sep_after?;
    if head.len() < 6 {
        return None;
    }
    let tail = &line[tail_pos..];
    let sp1 = tail.iter().position(|&b| b == b' ')?;
    let fstype_raw = &tail[..sp1];
    let after_ft = &tail[sp1 + 1..];
    let (source_raw, fs_opts_raw) = match after_ft.iter().position(|&b| b == b' ') {
        Some(sp2) => (&after_ft[..sp2], &after_ft[sp2 + 1..]),
        None => (after_ft, &b""[..]),
    };
    let id = core::str::from_utf8(head[0]).ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let parent_id = core::str::from_utf8(head[1]).ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let dev_maj_min = head[2]
        .iter()
        .position(|&b| b == b':')
        .and_then(|c| {
            let maj = core::str::from_utf8(&head[2][..c]).ok()?.parse::<u32>().ok()?;
            let min = core::str::from_utf8(&head[2][c + 1..]).ok()?.parse::<u32>().ok()?;
            Some((maj, min))
        });
    Some(MountInfoRecord {
        id,
        parent_id,
        dev_maj_min,
        maj_min_raw: head[2].to_vec(),
        fsroot: decode_fstab_octal(head[3]),
        target: decode_fstab_octal(head[4]),
        vfs_opts: head[5].to_vec(),
        opt_fields: head[6..].iter().map(|c| c.to_vec()).collect(),
        fstype: decode_fstab_octal(fstype_raw),
        source: decode_fstab_octal(source_raw),
        fs_opts: fs_opts_raw.to_vec(),
    })
}

/// Match a filesystem type against a comma-separated `-t [no]type1,type2` filter.
pub fn matches_fstype_filter(fstype: &[u8], filter: Option<&[u8]>) -> bool {
    let Some(spec) = filter else {
        return true;
    };
    if spec.is_empty() {
        return true;
    }
    let (negate_all, rest) = if let Some(r) = spec.strip_prefix(b"no") {
        (true, r)
    } else {
        (false, spec)
    };
    let mut matched = false;
    for tok in rest.split(|&b| b == b',').filter(|t| !t.is_empty()) {
        if !negate_all {
            if let Some(nt) = tok.strip_prefix(b"no") {
                if fstype == nt {
                    return false;
                }
                continue;
            }
        }
        if fstype == tok {
            matched = true;
        }
    }
    if negate_all { !matched } else { matched }
}

/// Match a mount option string against a comma-separated `-O [no]opt1,opt2` filter.
pub fn matches_mount_opts_filter(opts: &[u8], filter: Option<&[u8]>) -> bool {
    let Some(spec) = filter else {
        return true;
    };
    for req in spec.split(|&b| b == b',').filter(|t| !t.is_empty()) {
        let (neg, key) = if let Some(k) = req.strip_prefix(b"no") {
            (true, k)
        } else {
            (false, req)
        };
        let has = opts.split(|&b| b == b',').any(|o| o == key);
        if neg == has {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_mask_formats_exact_bit_width() {
        let words = [0, u64::MAX];
        for (width, top) in [(65, "1"), (66, "3"), (67, "7"), (68, "f")] {
            assert_eq!(cpumask_create(&words, width), alloc::format!("{top}0000000000000000").as_bytes());
        }
        assert_eq!(cpumask_create_raw(&[1], 9), b"001");
        assert_eq!(cpumask_create(&[1], 9), b"1");
        assert_eq!(cpumask_create_raw(&[u64::MAX], 0), b"0");
    }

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
        let (w, rc) = cpulist_parse(b"1,6,7,9-11,13-15", 64, true);
        assert_eq!(rc, 0);
        assert_eq!(cpumask_create(&w, 64), b"eec2");
        assert_eq!(cpulist_create(&w, 64), b"1,6,7,9-11,13-15");
        assert_eq!(cpumask_parse(b"0xeec2", 64).unwrap(), w);
        let pre_epoch_v1 = [
            0xbf, 0x2e, 0xb1, 0x10, 0xd7, 0x88, 0x10, 0x03, 0xaa, 0x59, 0xce, 0x1e, 0x9e, 0x29, 0x36, 0x41,
        ];
        let (sec, usec) = uuid_extract_unix_usec(&pre_epoch_v1).unwrap();
        assert_eq!(sec, -12_111_152_074);
        assert_eq!(usec, 3_611_398);
        let fstab = parse_fstab_entries(
            b"# comment\n/dev/sda1 /mnt/my\\040disk ext4 rw,noauto,user 0 2\n/swapfile none swap sw,pri=5,noauto 0 0\n",
        );
        assert_eq!(fstab.len(), 2);
        assert_eq!(fstab[0].mountpoint, b"/mnt/my disk");
        assert!(fstab[0].has_option(b"noauto"));
        assert!(fstab[0].has_option(b"user"));
        assert_eq!(fstab[1].option_value(b"pri"), Some(b"5".as_slice()));
    }

    #[test]
    fn scols_table_and_json_helpers() {
        let mut jb = alloc::vec::Vec::new();
        scols_push_json_bytes(&mut jb, b"A\"\\\n\x01", true);
        assert_eq!(jb, b"\"a\\\"\\\\\\n\\u0001\"");
        assert_eq!(scols_quote_json("x\"y\x07"), "\"x\\\"y\\u0007\"");

        let rows = alloc::vec![alloc::vec![alloc::string::String::from("a\"b"), alloc::string::String::from("42")]];
        let json = scols_render_json_table("items", &["NAME", "NUM"], &[false, true], &rows);
        assert!(json.contains("\"name\": \"a\\\"b\","));
        assert!(json.contains("\"num\": 42\n"));

        let tbl = scols_render_table(&["NAME", "NUM"], &[false, true], &[], &rows, false, false);
        assert_eq!(tbl, "NAME NUM\na\"b   42\n");
        let raw = scols_render_table(&["NAME", "NUM"], &[false, true], &[], &rows, true, true);
        assert_eq!(raw, "a\"b 42\n");

        // Rows with empty trailing cells must not emit trailing spaces (libsmartcols parity)
        let sparse = alloc::vec![alloc::vec![
            alloc::string::String::from("r1"),
            alloc::string::String::new(),
            alloc::string::String::new(),
        ]];
        let trimmed = scols_render_table(
            &["RANGE", "CONFIGURED", "ZONES"],
            &[false, true, false],
            &[],
            &sparse,
            false,
            false,
        );
        assert_eq!(trimmed, "RANGE CONFIGURED ZONES\nr1\n");

        // DEL (0x7f), Unicode C1 (\u{009b} CSI), bidi RLO (\u{202e}), and raw invalid UTF-8 (\xff)
        // must all be escaped in scols_push_json_bytes, scols_render_json_table, and scols_render_table!
        let mut jb2 = alloc::vec::Vec::new();
        scols_push_json_bytes(&mut jb2, "a\x7f\u{009b}\u{202e}".as_bytes(), false);
        assert_eq!(jb2, b"\"a\\u007f\\u009b\\u202e\"");
        let mut jb_bad = alloc::vec::Vec::new();
        scols_push_json_bytes(&mut jb_bad, b"x\xffy", false);
        assert_eq!(jb_bad, b"\"x\\u00ffy\"");

        let evil_rows = alloc::vec![alloc::vec![alloc::string::String::from("v\x1b[31m\u{202e}")]];
        let evil_tbl = scols_render_table(&["H\x1b[2J"], &[false], &[], &evil_rows, false, false);
        assert!(!evil_tbl.contains('\x1b') && !evil_tbl.contains('\u{202e}'));
        let evil_json = scols_render_json_table("r\"k\x1b", &["C\"1\u{009b}"], &[false], &evil_rows);
        assert!(!evil_json.contains('\x1b') && !evil_json.contains('\u{009b}') && !evil_json.contains('\u{202e}'));

        // parse_mountinfo_records must preserve empty `source` (" - tmpfs  rw,inode64")
        let mi = parse_mountinfo_records(
            b"45 1 0:38 / /mnt/tmp rw,relatime shared:1 - tmpfs  rw,inode64\n",
        );
        assert_eq!(mi.len(), 1);
        assert_eq!(mi[0].fstype, b"tmpfs");
        assert_eq!(mi[0].source, b"");
        assert_eq!(mi[0].fs_opts, b"rw,inode64");
    }
}
