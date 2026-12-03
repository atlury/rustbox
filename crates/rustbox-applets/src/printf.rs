// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_error, format_missing_operand, format_version,
};
use rustbox_core::eucjp_jis0208::decode_eucjp_char;
use rustbox_core::extfloat80::{ExtFloat80, FloatConv, FloatFormatSpec, format_extfloat, parse_f80};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, locale_decimal_point, write_stdout_checked,
};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" FORMAT [ARGUMENT]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION\n",
            "Print ARGUMENT(s) according to FORMAT, or execute according to OPTION:\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nFORMAT controls the output as in C printf.  Interpreted sequences are:\n\n",
            "  \\\"      double quote\n",
            "  \\\\      backslash\n",
            "  \\a      alert (bell)\n",
            "  \\b      backspace\n",
            "  \\c      produce no further output\n",
            "  \\e      escape\n",
            "  \\f      form feed\n",
            "  \\n      new line\n",
            "  \\r      carriage return\n",
            "  \\t      horizontal tab\n",
            "  \\v      vertical tab\n",
            "  \\NNN    byte with octal value NNN (1 to 3 digits)\n",
            "  \\xHH    byte with hexadecimal value HH (1 to 2 digits)\n",
            "  \\uHHHH  Unicode (ISO/IEC 10646) character with hex value HHHH (4 digits)\n",
            "  \\UHHHHHHHH  Unicode character with hex value HHHHHHHH (8 digits)\n\n",
            "  %%      a single %\n",
            "  %b      ARGUMENT as a string with '\\' escapes interpreted,\n",
            "          except that octal escapes should have a leading 0 like \\0NNN\n",
            "  %q      ARGUMENT is printed in a format that can be reused as shell input,\n",
            "          escaping non-printable characters with the POSIX $'' syntax\n\n",
            "and all C printf(3) format specifications ending with one of diouxXfaAeEgGcs,\n",
            "with ARGUMENTs converted to proper type first.\n",
            "FORMAT is reused to convert all specified arguments.\n",
            "The following table shows supported conversion specifiers,\n",
            "with examples including usage of width, precision, and flags.\n\n",
            "  CONVERSION  Shell format example        Output\n",
            "  %s          '[%10s]' 'left pad'         [  left pad]\n",
            "  %s          '[%-10s]' 'right pad'       [right pad ]\n",
            "  %c %s       '%c %.3s' un unibyte        u uni\n\n",
            "  %d %i       \"%'d ;%04i\" 1234 '-1'       1,234 ;-001\n",
            "  %o          '%#o' $((2#110100100))      0644\n",
            "  %u          '%u' 0xFFFFFFFF             4294967295\n",
            "  %x          '0x%08x' 11259375           0x00abcdef\n\n",
            "  %a %f       '%1$a %1$f' 0.0009765625    0x8p-13 0.000977\n",
            "  %e %f       '%1$e %1$f' 123.456789      1.234568e+02 123.456789\n",
            "  %g          '%1$g %1$.2g' 1.2345678e3   1234.57 1.2e+03\n\n",
            "  %b          '%bfoo' 'bar\\cbaz' qux      bar\n",
            "  %q          '%q ' 'a' \\;b $'c\\n'        a ';b' 'c'$'\\n'\n",
        )
        .as_bytes(),
    );
    append_usage_builtin_warning(&mut out, "printf");
    append_ancillary_info(&mut out, "printf");
    out
}

fn push_utf8_cp(out: &mut Vec<u8>, cp: u32) {
    if let Some(ch) = char::from_u32(cp) {
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn emit_escape(out: &mut Vec<u8>, fmt: &[u8], i: usize, percent_b: bool) -> (usize, bool) {
    if i >= fmt.len() {
        out.push(b'\\');
        return (i, false);
    }
    let c = fmt[i];
    match c {
        b'a' => { out.push(0x07); (i + 1, false) }
        b'b' => { out.push(0x08); (i + 1, false) }
        b'c' => (i + 1, true),
        b'e' => { out.push(0x1b); (i + 1, false) }
        b'f' => { out.push(0x0c); (i + 1, false) }
        b'n' => { out.push(b'\n'); (i + 1, false) }
        b'r' => { out.push(b'\r'); (i + 1, false) }
        b't' => { out.push(b'\t'); (i + 1, false) }
        b'v' => { out.push(0x0b); (i + 1, false) }
        b'\\' | b'"' => { out.push(c); (i + 1, false) }
        b'x' => {
            let mut val = 0u8;
            let mut k = i + 1;
            let mut cnt = 0;
            while k < fmt.len() && cnt < 2 {
                let Some(d) = hex_val(fmt[k]) else { break; };
                val = (val << 4) | (d as u8);
                k += 1;
                cnt += 1;
            }
            if cnt > 0 { out.push(val); (k, false) } else { out.extend_from_slice(b"\\x"); (i + 1, false) }
        }
        b'0'..=b'7' => {
            let mut k = i;
            if percent_b && fmt[k] == b'0' {
                k += 1;
            }
            let mut val = 0u32;
            let mut cnt = 0;
            while k < fmt.len() && cnt < 3 && (b'0'..=b'7').contains(&fmt[k]) {
                val = val * 8 + u32::from(fmt[k] - b'0');
                k += 1;
                cnt += 1;
            }
            out.push((val & 0xff) as u8);
            (k, false)
        }
        b'u' | b'U' => {
            let need = if c == b'u' { 4 } else { 8 };
            let mut val = 0u32;
            let mut k = i + 1;
            let mut cnt = 0;
            while k < fmt.len() && cnt < need {
                let Some(d) = hex_val(fmt[k]) else { break; };
                val = (val << 4) | d;
                k += 1;
                cnt += 1;
            }
            if cnt == need {
                push_utf8_cp(out, val);
                (k, false)
            } else {
                out.push(b'\\');
                out.push(c);
                (i + 1, false)
            }
        }
        _ => {
            out.push(b'\\');
            out.push(c);
            (i + 1, false)
        }
    }
}

fn char_constant_value(arg: &[u8], locale: LocaleKind) -> Option<(u32, &[u8])> {
    if arg.len() < 2 || (arg[0] != b'\'' && arg[0] != b'"') {
        return None;
    }
    let rest = &arg[1..];
    match locale {
        LocaleKind::Utf8 => {
            if let Some((ch, len)) = decode_utf8_char(rest) {
                Some((u32::from(ch), &rest[len..]))
            } else {
                Some((u32::from(rest[0]), &rest[1..]))
            }
        }
        LocaleKind::EucJp => {
            if let Some((cp, len)) = decode_eucjp_char(rest) {
                Some((cp, &rest[len..]))
            } else {
                Some((u32::from(rest[0]), &rest[1..]))
            }
        }
        LocaleKind::Posix | LocaleKind::Iso88591 | LocaleKind::Gb18030 => Some((u32::from(rest[0]), &rest[1..])),
    }
}

fn emit_cfcc_warning(
    rem: &[u8],
    posix: bool,
    program_name: &[u8],
    sys: &mut dyn Sys,
) {
    if !rem.is_empty() && !posix {
        let mut msg = Vec::from(&b"warning: "[..]);
        msg.extend_from_slice(rem);
        msg.extend_from_slice(b": character(s) following character constant have been ignored");
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }
}

fn emit_numeric_err(raw: &[u8], msg: &[u8], program_name: &[u8], locale: LocaleKind, sys: &mut dyn Sys) {
    let mut full = quote_locale(raw, locale);
    full.extend_from_slice(b": ");
    full.extend_from_slice(msg);
    emit_stderr(sys, &format_error(program_name, None, &full));
}

fn parse_imax(
    arg: &[u8],
    posix: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
    exit_code: &mut i32,
) -> i64 {
    if let Some((cp, rem)) = char_constant_value(arg, locale) {
        emit_cfcc_warning(rem, posix, program_name, sys);
        return i64::from(cp);
    }
    if arg.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    while i < arg.len() && arg[i].is_ascii_whitespace() {
        i += 1;
    }
    let neg = if i < arg.len() && (arg[i] == b'+' || arg[i] == b'-') {
        let n = arg[i] == b'-';
        i += 1;
        n
    } else {
        false
    };
    let (radix, dig_start) = if arg[i..].starts_with(b"0x") || arg[i..].starts_with(b"0X") {
        (16u128, i + 2)
    } else if arg[i..].starts_with(b"0") {
        (8u128, i)
    } else {
        (10u128, i)
    };
    let mut val = 0u128;
    let mut k = dig_start;
    let mut saw = false;
    while k < arg.len() {
        let d = match arg[k] {
            b'0'..=b'9' => u128::from(arg[k] - b'0'),
            b'a'..=b'f' => u128::from(arg[k] - b'a' + 10),
            b'A'..=b'F' => u128::from(arg[k] - b'A' + 10),
            _ => break,
        };
        if d >= radix {
            break;
        }
        saw = true;
        val = val.saturating_mul(radix).saturating_add(d);
        k += 1;
    }
    if !saw {
        emit_numeric_err(arg, b"expected a numeric value", program_name, locale, sys);
        *exit_code = 1;
        return 0;
    }
    if k < arg.len() {
        emit_numeric_err(arg, b"value not completely converted", program_name, locale, sys);
        *exit_code = 1;
    }
    if neg {
        -(val.min(i64::MAX as u128 + 1) as i128) as i64
    } else {
        val.min(i64::MAX as u128) as i64
    }
}

fn parse_umax(
    arg: &[u8],
    posix: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
    exit_code: &mut i32,
) -> u64 {
    if let Some((cp, rem)) = char_constant_value(arg, locale) {
        emit_cfcc_warning(rem, posix, program_name, sys);
        return u64::from(cp);
    }
    if arg.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    while i < arg.len() && arg[i].is_ascii_whitespace() {
        i += 1;
    }
    let neg = if i < arg.len() && (arg[i] == b'+' || arg[i] == b'-') {
        let n = arg[i] == b'-';
        i += 1;
        n
    } else {
        false
    };
    let (radix, dig_start) = if arg[i..].starts_with(b"0x") || arg[i..].starts_with(b"0X") {
        (16u128, i + 2)
    } else if arg[i..].starts_with(b"0") {
        (8u128, i)
    } else {
        (10u128, i)
    };
    let mut val = 0u128;
    let mut k = dig_start;
    let mut saw = false;
    while k < arg.len() {
        let d = match arg[k] {
            b'0'..=b'9' => u128::from(arg[k] - b'0'),
            b'a'..=b'f' => u128::from(arg[k] - b'a' + 10),
            b'A'..=b'F' => u128::from(arg[k] - b'A' + 10),
            _ => break,
        };
        if d >= radix {
            break;
        }
        saw = true;
        val = val.saturating_mul(radix).saturating_add(d);
        k += 1;
    }
    if !saw {
        emit_numeric_err(arg, b"expected a numeric value", program_name, locale, sys);
        *exit_code = 1;
        return 0;
    }
    if k < arg.len() {
        emit_numeric_err(arg, b"value not completely converted", program_name, locale, sys);
        *exit_code = 1;
    }
    let u = val.min(u64::MAX as u128) as u64;
    if neg { u.wrapping_neg() } else { u }
}

fn parse_ldbl(
    arg: &[u8],
    posix: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
    exit_code: &mut i32,
) -> ExtFloat80 {
    if let Some((cp, rem)) = char_constant_value(arg, locale) {
        emit_cfcc_warning(rem, posix, program_name, sys);
        return ExtFloat80::from_u64(u64::from(cp));
    }
    if arg.is_empty() {
        return ExtFloat80::Zero { neg: false };
    }
    match parse_f80(arg, b'.') {
        Some(p) => {
            if p.consumed < arg.len() {
                emit_numeric_err(arg, b"value not completely converted", program_name, locale, sys);
                *exit_code = 1;
            }
            p.value
        }
        None => {
            emit_numeric_err(arg, b"expected a numeric value", program_name, locale, sys);
            *exit_code = 1;
            ExtFloat80::Zero { neg: false }
        }
    }
}

fn format_int_field(
    out: &mut Vec<u8>,
    val: i128,
    radix: u32,
    upper: bool,
    signed: bool,
    left: bool,
    plus: bool,
    space: bool,
    alt: bool,
    zero: bool,
    width: Option<usize>,
    prec: Option<usize>,
) {
    let neg = signed && val < 0;
    let abs_v = if neg { (-val) as u128 } else { val as u128 };
    let digits = if abs_v == 0 && prec == Some(0) {
        Vec::new()
    } else {
        match radix {
            8 => format!("{abs_v:o}").into_bytes(),
            16 => if upper { format!("{abs_v:X}") } else { format!("{abs_v:x}") }.into_bytes(),
            _ => format!("{abs_v}").into_bytes(),
        }
    };
    let mut prefix: Vec<u8> = Vec::new();
    if neg {
        prefix.push(b'-');
    } else if signed && plus {
        prefix.push(b'+');
    } else if signed && space {
        prefix.push(b' ');
    }
    let mut body = Vec::new();
    if alt && abs_v != 0 {
        if radix == 16 {
            prefix.extend_from_slice(if upper { b"0X" } else { b"0x" });
        } else if radix == 8 && digits.first() != Some(&b'0') {
            body.push(b'0');
        }
    } else if alt && radix == 8 && prec == Some(0) {
        body.push(b'0');
    }
    let p_zeros = prec.unwrap_or(0).saturating_sub(digits.len() + body.len());
    body.resize(body.len() + p_zeros, b'0');
    body.extend_from_slice(&digits);

    let w = width.unwrap_or(0);
    let total = prefix.len() + body.len();
    let pad = w.saturating_sub(total);
    if left {
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&body);
        out.resize(out.len() + pad, b' ');
    } else if zero && prec.is_none() {
        out.extend_from_slice(&prefix);
        out.resize(out.len() + pad, b'0');
        out.extend_from_slice(&body);
    } else {
        out.resize(out.len() + pad, b' ');
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&body);
    }
}

fn parse_pos_or_uint(fmt: &[u8], i: &mut usize) -> Option<(u64, bool)> {
    let start = *i;
    let mut v = 0u64;
    while *i < fmt.len() && fmt[*i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add(u64::from(fmt[*i] - b'0'));
        if v > i32::MAX as u64 {
            v = (i32::MAX as u64) + 1;
        }
        *i += 1;
    }
    if *i == start {
        return None;
    }
    let is_pos = *i < fmt.len() && fmt[*i] == b'$';
    if is_pos {
        *i += 1;
    }
    Some((v, is_pos))
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix = is_posixly_correct(sys);
    let dec_pt = locale_decimal_point(sys);

    let mut arg_start = 0usize;
    if args.len() == 1 {
        if args[0] == b"--help" {
            let text = help_text(program_name);
            return match write_stdout_checked(sys, program_name, &text, 1) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
        if args[0] == b"--version" {
            let text = format_version("printf", &["David MacKenzie"]);
            return match write_stdout_checked(sys, program_name, &text, 1) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
    }
    if args.get(arg_start) == Some(&b"--".as_slice()) {
        arg_start += 1;
    }
    if arg_start >= args.len() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let fmt = args[arg_start];
    let operands = &args[arg_start + 1..];
    let mut out = Vec::new();
    let mut exit_code = 0i32;
    let mut seq_idx = 0usize;
    let mut max_used = 0usize;

    loop {
        let cycle_start = seq_idx;
        let mut i = 0usize;
        let mut stop_all = false;
        let mut used_positional = false;

        while i < fmt.len() {
            if fmt[i] == b'\\' {
                let (next_i, stop) = emit_escape(&mut out, fmt, i + 1, false);
                i = next_i;
                if stop {
                    stop_all = true;
                    break;
                }
                continue;
            }
            if fmt[i] != b'%' {
                out.push(fmt[i]);
                i += 1;
                continue;
            }
            let dir_start = i;
            i += 1;
            if i < fmt.len() && fmt[i] == b'%' {
                out.push(b'%');
                i += 1;
                continue;
            }

            let mut explicit_arg_idx: Option<usize> = None;
            let saved = i;
            if let Some((pos_n, is_pos)) = parse_pos_or_uint(fmt, &mut i) {
                if is_pos && pos_n >= 1 {
                    explicit_arg_idx = Some(pos_n as usize - 1);
                    used_positional = true;
                } else {
                    i = saved;
                }
            }

            let mut left = false;
            let mut plus = false;
            let mut space = false;
            let mut alt = false;
            let mut zero = false;
            while i < fmt.len() {
                match fmt[i] {
                    b'-' => left = true,
                    b'+' => plus = true,
                    b' ' => space = true,
                    b'#' => alt = true,
                    b'0' => zero = true,
                    b'\'' | b'I' => {}
                    _ => break,
                }
                i += 1;
            }

            let mut width: Option<usize> = None;
            if i < fmt.len() && fmt[i] == b'*' {
                i += 1;
                let wi = if let Some((pn, true)) = parse_pos_or_uint(fmt, &mut i) {
                    used_positional = true;
                    pn.saturating_sub(1) as usize
                } else {
                    let k = seq_idx;
                    seq_idx += 1;
                    k
                };
                max_used = max_used.max(wi + 1);
                let raw_w = operands.get(cycle_start + wi).copied().unwrap_or(b"0");
                let wv = parse_imax(raw_w, posix, program_name, locale, sys, &mut exit_code);
                if wv < 0 {
                    left = true;
                    width = Some((-wv) as usize);
                } else {
                    width = Some(wv as usize);
                }
            } else if let Some((wval, false)) = parse_pos_or_uint(fmt, &mut i) {
                if wval > i32::MAX as u64 {
                    emit_stderr(sys, &format_error(program_name, None, b"write error"));
                    return 1;
                }
                width = Some(wval as usize);
            }

            let mut prec: Option<usize> = None;
            if i < fmt.len() && fmt[i] == b'.' {
                i += 1;
                if i < fmt.len() && fmt[i] == b'*' {
                    i += 1;
                    let pi = if let Some((pn, true)) = parse_pos_or_uint(fmt, &mut i) {
                        used_positional = true;
                        pn.saturating_sub(1) as usize
                    } else {
                        let k = seq_idx;
                        seq_idx += 1;
                        k
                    };
                    max_used = max_used.max(pi + 1);
                    let raw_p = operands.get(cycle_start + pi).copied().unwrap_or(b"0");
                    let pv = parse_imax(raw_p, posix, program_name, locale, sys, &mut exit_code);
                    if pv >= 0 {
                        prec = Some(pv as usize);
                    }
                } else if let Some((pval, false)) = parse_pos_or_uint(fmt, &mut i) {
                    if pval > i32::MAX as u64 {
                        emit_stderr(sys, &format_error(program_name, None, b"write error"));
                        return 1;
                    }
                    prec = Some(pval as usize);
                } else {
                    prec = Some(0);
                }
            }

            while i < fmt.len() && matches!(fmt[i], b'l' | b'h' | b'L' | b'j' | b'z' | b't') {
                i += 1;
            }
            if i >= fmt.len() {
                emit_stderr(sys, &format_error(program_name, None, b"invalid conversion specification"));
                return 1;
            }
            let conv = fmt[i];
            i += 1;
            let _ = dir_start;

            let a_idx = if let Some(idx) = explicit_arg_idx {
                idx
            } else {
                let k = seq_idx;
                seq_idx += 1;
                k
            };
            max_used = max_used.max(a_idx + 1);
            let arg = operands.get(if explicit_arg_idx.is_some() { cycle_start + a_idx } else { a_idx }).copied().unwrap_or(b"");

            match conv {
                b'b' => {
                    let mut k = 0usize;
                    let mut tmp = Vec::new();
                    while k < arg.len() {
                        if arg[k] == b'\\' {
                            let (nk, stop) = emit_escape(&mut tmp, arg, k + 1, true);
                            k = nk;
                            if stop {
                                stop_all = true;
                                break;
                            }
                        } else {
                            tmp.push(arg[k]);
                            k += 1;
                        }
                    }
                    out.extend_from_slice(&tmp);
                    if stop_all {
                        break;
                    }
                }
                b'q' => {
                    out.extend_from_slice(&quote_shell_escape(arg, locale));
                }
                b'c' => {
                    let b = arg.first().copied().unwrap_or(0);
                    let w = width.unwrap_or(0);
                    let pad = w.saturating_sub(1);
                    if left {
                        out.push(b);
                        out.resize(out.len() + pad, b' ');
                    } else {
                        out.resize(out.len() + pad, b' ');
                        out.push(b);
                    }
                }
                b's' => {
                    let s = match prec {
                        Some(p) => &arg[..arg.len().min(p)],
                        None => arg,
                    };
                    let w = width.unwrap_or(0);
                    let pad = w.saturating_sub(s.len());
                    if left {
                        out.extend_from_slice(s);
                        out.resize(out.len() + pad, b' ');
                    } else {
                        out.resize(out.len() + pad, b' ');
                        out.extend_from_slice(s);
                    }
                }
                b'd' | b'i' => {
                    let v = if arg.is_empty() && a_idx >= operands.len() {
                        0
                    } else {
                        parse_imax(arg, posix, program_name, locale, sys, &mut exit_code)
                    };
                    format_int_field(&mut out, i128::from(v), 10, false, true, left, plus, space, alt, zero, width, prec);
                }
                b'u' | b'o' | b'x' | b'X' => {
                    let v = if arg.is_empty() && a_idx >= operands.len() {
                        0
                    } else {
                        parse_umax(arg, posix, program_name, locale, sys, &mut exit_code)
                    };
                    let radix = match conv { b'o' => 8, b'x' | b'X' => 16, _ => 10 };
                    format_int_field(&mut out, i128::from(v), radix, conv == b'X', false, left, plus, space, alt, zero, width, prec);
                }
                b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                    let v = if arg.is_empty() && a_idx >= operands.len() {
                        ExtFloat80::Zero { neg: false }
                    } else {
                        parse_ldbl(arg, posix, program_name, locale, sys, &mut exit_code)
                    };
                    let fc = match conv {
                        b'f' | b'F' => FloatConv::F,
                        b'e' | b'E' => FloatConv::E,
                        b'g' | b'G' => FloatConv::G,
                        _ => FloatConv::A,
                    };
                    let formatted = format_extfloat(
                        v,
                        &FloatFormatSpec {
                            conv: fc,
                            upper: conv.is_ascii_uppercase(),
                            left_justify: left,
                            plus,
                            space,
                            alt_form: alt,
                            zero_pad: zero,
                            width,
                            prec,
                            dec_pt,
                        },
                    );
                    out.extend_from_slice(&formatted);
                }
                other => {
                    emit_stderr(
                        sys,
                        &format_error(
                            program_name,
                            None,
                            format!("%{}: invalid conversion specification", char::from(other)).as_bytes(),
                        ),
                    );
                    return 1;
                }
            }
        }

        if stop_all || used_positional || max_used <= cycle_start || max_used >= operands.len() {
            break;
        }
        seq_idx = max_used;
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    exit_code
}
