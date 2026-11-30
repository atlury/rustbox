// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use crate::diag::{append_strerror, short_program_name};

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
    }
}
