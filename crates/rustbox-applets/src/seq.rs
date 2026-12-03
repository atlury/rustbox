// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_extra_operand, format_missing_operand, format_version,
};
use rustbox_core::extfloat80::{ExtFloat80, FloatConv, FloatFormatSpec, format_extfloat, parse_f80};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, locale_decimal_point, write_stdout_checked,
};

const SEQ_FAST_STEP_LIMIT: u64 = 200;

struct StdoutChunkWriter<'a, 'b> {
    sys: &'b mut dyn Sys,
    program_name: &'a [u8],
    buf: Vec<u8>,
}

impl<'a, 'b> StdoutChunkWriter<'a, 'b> {
    fn new(sys: &'b mut dyn Sys, program_name: &'a [u8]) -> Self {
        Self {
            sys,
            program_name,
            buf: Vec::with_capacity(8192),
        }
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), i32> {
        let mut off = 0usize;
        while off < data.len() {
            let space = 8192usize.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_buf()?;
                continue;
            }
            let take = (data.len() - off).min(space);
            self.buf.extend_from_slice(&data[off..off + take]);
            off += take;
            if self.buf.len() >= 8192 {
                self.flush_buf()?;
            }
        }
        Ok(())
    }

    fn flush_buf(&mut self) -> Result<(), i32> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let res = self.sys.write_stdout(&self.buf);
        self.buf.clear();
        if let Err(errno) = res {
            let msg = format_error(self.program_name, Some(errno), b"write error");
            let _ = self.sys.write_stderr(&msg);
            return Err(1);
        }
        Ok(())
    }

    fn finish(mut self) -> i32 {
        if let Err(c) = self.flush_buf() {
            return c;
        }
        if let Err(errno) = self.sys.flush_stdout() {
            let msg = format_error(self.program_name, Some(errno), b"write error");
            let _ = self.sys.write_stderr(&msg);
            return 1;
        }
        0
    }
}

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "format", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "separator", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "equal-width", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
];

#[derive(Clone, Copy)]
struct Operand {
    value: ExtFloat80,
    width: usize,
    precision: Option<i32>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... LAST\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... FIRST LAST\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FIRST INCREMENT LAST\n",
            "Print numbers from FIRST to LAST, in steps of INCREMENT.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -f, --format=FORMAT\n",
            "         use printf style floating-point FORMAT\n",
            "  -s, --separator=STRING\n",
            "         use STRING to separate numbers (default: \\n)\n",
            "  -w, --equal-width\n",
            "         equalize width by padding with leading zeroes\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nIf FIRST or INCREMENT is omitted, it defaults to 1.  That is, an\n",
            "omitted INCREMENT defaults to 1 even when LAST is smaller than FIRST.\n",
            "The sequence of numbers ends when the sum of the current number and\n",
            "INCREMENT would become greater than LAST.\n",
            "FIRST, INCREMENT, and LAST are interpreted as floating point values.\n",
            "INCREMENT is usually positive if FIRST is smaller than LAST, and\n",
            "INCREMENT is usually negative if FIRST is greater than LAST.\n",
            "INCREMENT must not be 0; none of FIRST, INCREMENT and LAST may be NaN.\n",
            "FORMAT must be suitable for printing one argument of type 'double';\n",
            "it defaults to %.PRECf if FIRST, INCREMENT, and LAST are all fixed point\n",
            "decimal numbers with maximum precision PREC, and to %g otherwise.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "seq");
    out
}

fn scan_arg(
    raw: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Option<Operand> {
    let parsed = match parse_f80(raw, b'.') {
        Some(p) if p.consumed == raw.len() => p,
        _ => {
            let mut msg = Vec::from(&b"invalid floating point argument: "[..]);
            msg.extend_from_slice(&quote_locale(raw, locale));
            let mut full = format_error(program_name, None, &msg);
            append_try_help(&mut full, program_name);
            emit_stderr(sys, &full);
            return None;
        }
    };
    if parsed.value.is_nan() {
        let mut msg = Vec::from(&b"invalid "[..]);
        msg.extend_from_slice(&quote_locale(b"not-a-number", locale));
        msg.extend_from_slice(b" argument: ");
        msg.extend_from_slice(&quote_locale(raw, locale));
        let mut full = format_error(program_name, None, &msg);
        append_try_help(&mut full, program_name);
        emit_stderr(sys, &full);
        return None;
    }
    let mut arg = raw;
    while !arg.is_empty() && (arg[0].is_ascii_whitespace() || arg[0] == b'+') {
        arg = &arg[1..];
    }
    let dec_pos = arg.iter().position(|&b| b == b'.');
    let is_hex = arg.iter().any(|&b| b == b'x' || b == b'X');
    let mut width = 0usize;
    let mut precision = if dec_pos.is_none() && !arg.contains(&b'p') && !arg.contains(&b'P') {
        Some(0i32)
    } else {
        None
    };

    if !is_hex && parsed.value.is_finite() {
        width = arg.len();
        let mut fraction_len = 0usize;
        if let Some(dp) = dec_pos {
            let after_dp = &arg[dp + 1..];
            fraction_len = after_dp.iter().position(|&b| b == b'e' || b == b'E').unwrap_or(after_dp.len());
            precision = Some(fraction_len as i32);
            if fraction_len == 0 {
                width = width.saturating_sub(1);
            } else if dp == 0 || !arg[dp - 1].is_ascii_digit() {
                width += 1;
            }
        }
        if let Some(ep) = arg.iter().position(|&b| b == b'e' || b == b'E') {
            let mut e_val: i128 = 0;
            let mut ei = ep + 1;
            let eneg = if ei < arg.len() && (arg[ei] == b'-' || arg[ei] == b'+') {
                let n = arg[ei] == b'-';
                ei += 1;
                n
            } else {
                false
            };
            while ei < arg.len() && arg[ei].is_ascii_digit() {
                e_val = e_val.saturating_mul(10).saturating_add(i128::from(arg[ei] - b'0'));
                if e_val > i64::MAX as i128 + 1 {
                    e_val = i64::MAX as i128 + 1;
                }
                ei += 1;
            }
            let exponent = if eneg { -e_val } else { e_val };
            if let Some(cp) = precision {
                let cur_p = i128::from(cp);
                let new_p = if exponent < 0 {
                    cur_p + (-exponent)
                } else {
                    cur_p - cur_p.min(exponent)
                };
                precision = if new_p >= i128::from(i32::MAX) {
                    None
                } else {
                    Some(new_p as i32)
                };
            }
            width = width.saturating_sub(arg.len() - ep);
            if exponent < 0 {
                if let Some(dp) = dec_pos {
                    if ep == dp + 1 {
                        width += 1;
                    }
                } else {
                    width += 1;
                }
                let add = usize::try_from((-exponent).max(0)).unwrap_or(usize::MAX);
                width = width.saturating_add(add);
            } else {
                if dec_pos.is_some() && precision == Some(0) && fraction_len > 0 {
                    width = width.saturating_sub(1);
                }
                let rem = (exponent - i128::from((fraction_len as i64).min(exponent as i64))).max(0);
                let add = usize::try_from(rem).unwrap_or(usize::MAX);
                width = width.saturating_add(add);
            }
        }
    }
    Some(Operand {
        value: parsed.value,
        width,
        precision,
    })
}

struct SeqFormat {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    spec: FloatFormatSpec,
}

fn parse_seq_format(
    raw: &[u8],
    dec_pt: u8,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Option<SeqFormat> {
    let mut i = 0usize;
    let mut prefix = Vec::new();
    while i < raw.len() {
        if raw[i] == b'%' {
            if raw.get(i + 1) == Some(&b'%') {
                prefix.push(b'%');
                i += 2;
                continue;
            }
            break;
        }
        prefix.push(raw[i]);
        i += 1;
    }
    if i >= raw.len() {
        let mut msg = Vec::from(&b"format "[..]);
        msg.extend_from_slice(&quote_locale(raw, locale));
        msg.extend_from_slice(b" has no % directive");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return None;
    }
    i += 1;
    let mut left = false;
    let mut plus = false;
    let mut space = false;
    let mut alt = false;
    let mut zero = false;
    while i < raw.len() {
        match raw[i] {
            b'-' => left = true,
            b'+' => plus = true,
            b'#' => alt = true,
            b'0' => zero = true,
            b' ' => space = true,
            b'\'' => {}
            _ => break,
        }
        i += 1;
    }
    let mut width = None;
    let ws = i;
    while i < raw.len() && raw[i].is_ascii_digit() {
        i += 1;
    }
    if i > ws {
        let mut w = 0usize;
        for &b in &raw[ws..i] {
            w = w.saturating_mul(10).saturating_add(usize::from(b - b'0'));
        }
        width = Some(w);
    }
    let mut prec = None;
    if raw.get(i) == Some(&b'.') {
        i += 1;
        let ps = i;
        while i < raw.len() && raw[i].is_ascii_digit() {
            i += 1;
        }
        let mut p = 0usize;
        for &b in &raw[ps..i] {
            p = p.saturating_mul(10).saturating_add(usize::from(b - b'0'));
        }
        prec = Some(p);
    }
    if raw.get(i) == Some(&b'L') {
        i += 1;
    }
    if i >= raw.len() {
        let mut msg = Vec::from(&b"format "[..]);
        msg.extend_from_slice(&quote_locale(raw, locale));
        msg.extend_from_slice(b" ends in %");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return None;
    }
    let conv_b = raw[i];
    i += 1;
    let conv = match conv_b {
        b'f' | b'F' => FloatConv::F,
        b'e' | b'E' => FloatConv::E,
        b'g' | b'G' => FloatConv::G,
        b'a' | b'A' => FloatConv::A,
        other => {
            let mut msg = Vec::from(&b"format "[..]);
            msg.extend_from_slice(&quote_locale(raw, locale));
            msg.extend_from_slice(format!(" has unknown %{} directive", char::from(other)).as_bytes());
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return None;
        }
    };
    let mut suffix = Vec::new();
    while i < raw.len() {
        if raw[i] == b'%' {
            if raw.get(i + 1) == Some(&b'%') {
                suffix.push(b'%');
                i += 2;
                continue;
            }
            let mut msg = Vec::from(&b"format "[..]);
            msg.extend_from_slice(&quote_locale(raw, locale));
            msg.extend_from_slice(b" has too many % directives");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return None;
        }
        suffix.push(raw[i]);
        i += 1;
    }
    Some(SeqFormat {
        prefix,
        suffix,
        spec: FloatFormatSpec {
            conv,
            upper: conv_b.is_ascii_uppercase(),
            left_justify: left,
            plus,
            space,
            alt_form: alt,
            zero_pad: zero,
            width,
            prec,
            dec_pt,
        },
    })
}

fn trim_leading_zeros_bytes(s: &[u8]) -> &[u8] {
    let mut i = 0usize;
    while i < s.len() && s[i] == b'0' {
        i += 1;
    }
    if i == s.len() && !s.is_empty() {
        &s[s.len() - 1..]
    } else {
        &s[i..]
    }
}

fn is_plain_uint(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| b.is_ascii_digit())
}

fn incr_decimal(buf: &mut Vec<u8>) {
    let mut i = buf.len();
    while i > 0 {
        i -= 1;
        if buf[i] < b'9' {
            buf[i] += 1;
            return;
        }
        buf[i] = b'0';
    }
    buf.insert(0, b'1');
}

fn is_pos_inf_arg(s: &[u8]) -> bool {
    let s = s.strip_prefix(b"+").unwrap_or(s);
    s.eq_ignore_ascii_case(b"inf") || s.eq_ignore_ascii_case(b"infinity")
}

fn parse_fast_step(s: &[u8]) -> Option<u64> {
    if !is_plain_uint(s) {
        return None;
    }
    let trimmed = trim_leading_zeros_bytes(s);
    if trimmed == b"0" || trimmed.len() > 3 {
        return None;
    }
    let mut v = 0u64;
    for &b in trimmed {
        v = v * 10 + u64::from(b - b'0');
    }
    (v >= 1 && v <= SEQ_FAST_STEP_LIMIT).then_some(v)
}

fn run_seq_fast(
    first_dec: &[u8],
    last_dec: Option<&[u8]>,
    step_val: u64,
    separator: &[u8],
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> i32 {
    let mut cur = trim_leading_zeros_bytes(first_dec).to_vec();
    let target = last_dec.map(trim_leading_zeros_bytes);
    let cmp_dec = |a: &[u8], b: &[u8]| a.len().cmp(&b.len()).then_with(|| a.cmp(b));
    let mut writer = StdoutChunkWriter::new(sys, program_name);
    let mut first_printed = false;
    while target.is_none_or(|t| cmp_dec(&cur, t) != core::cmp::Ordering::Greater) {
        if first_printed {
            if let Err(c) = writer.write_bytes(separator) {
                return c;
            }
        }
        if let Err(c) = writer.write_bytes(&cur) {
            return c;
        }
        first_printed = true;
        for _ in 0..step_val {
            incr_decimal(&mut cur);
        }
    }
    if first_printed {
        if let Err(c) = writer.write_bytes(b"\n") {
            return c;
        }
    }
    writer.finish()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let dec_pt = locale_decimal_point(sys);

    let posix = is_posixly_correct(sys);
    let mut format_opt: Option<&[u8]> = None;
    let mut separator: &[u8] = b"\n";
    let mut equal_width = false;
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut idx = 0usize;

    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            operands.extend_from_slice(&args[idx + 1..]);
            break;
        }
        if !a.starts_with(b"-")
            || a == b"-"
            || (a.len() >= 2 && (a[1].is_ascii_digit() || a[1] == b'.'))
        {
            operands.extend_from_slice(&args[idx..]);
            break;
        }
        let needs_next_arg = if a.starts_with(b"--") {
            !a.contains(&b'=')
                && a.len() > 2
                && (b"format".starts_with(&a[2..]) || b"separator".starts_with(&a[2..]))
        } else {
            // Short option cluster without inline arg where `-f` or `-s` appears last (`-wf`, `-s`, `-f`)
            let mut k = 1usize;
            let mut takes_next = false;
            while k < a.len() {
                if a[k] == b'f' || a[k] == b's' {
                    takes_next = k + 1 == a.len();
                    break;
                }
                if a[k] != b'w' {
                    break;
                }
                k += 1;
            }
            takes_next
        };
        let step_end = if needs_next_arg && idx + 1 < args.len() {
            idx + 2
        } else {
            idx + 1
        };
        let parsed = match parse_getopt_long(
            program_name,
            &args[idx..step_end],
            &SPECS,
            GetoptMode::StopAtFirstNonOpt,
            posix,
            locale,
        ) {
            Ok(p) => p,
            Err(err) => {
                emit_stderr(sys, &err.stderr);
                return 1;
            }
        };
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
                    let text = format_version("seq", &["Ulrich Drepper"]);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                OptEvent::Option { val, arg } => {
                    if val == b'w' as i32 {
                        equal_width = true;
                    } else if val == b'f' as i32 {
                        format_opt = arg;
                    } else if val == b's' as i32 {
                        separator = arg.unwrap_or(b"");
                    }
                }
            }
        }
        let _ = posix;
        idx = step_end;
    }

    if operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }
    if operands.len() > 3 {
        emit_stderr(sys, &format_extra_operand(program_name, operands[3], locale));
        return 1;
    }

    let format_ok_for_fast = format_opt.is_none() && !equal_width && separator.len() == 1;
    if format_ok_for_fast {
        let s1_raw = if operands.len() == 1 { b"1".as_slice() } else { operands[0] };
        let step_ok = match operands.len() {
            1 | 2 => Some(1u64),
            3 => parse_fast_step(operands[1]),
            _ => None,
        };
        let s2_raw = operands[operands.len() - 1];
        if let Some(step_val) = step_ok {
            if is_plain_uint(s1_raw) && is_plain_uint(s2_raw) {
                return run_seq_fast(s1_raw, Some(s2_raw), step_val, separator, program_name, sys);
            }
        }
    }

    let mut first = Operand {
        value: ExtFloat80::from_u64(1),
        width: 1,
        precision: Some(0),
    };
    let mut step = Operand {
        value: ExtFloat80::from_u64(1),
        width: 1,
        precision: Some(0),
    };

    let last = match scan_arg(operands[operands.len() - 1], program_name, locale, sys) {
        Some(o) => o,
        None => return 1,
    };
    if operands.len() >= 2 {
        first = match scan_arg(operands[0], program_name, locale, sys) {
            Some(o) => o,
            None => return 1,
        };
    }
    if operands.len() == 3 {
        step = match scan_arg(operands[1], program_name, locale, sys) {
            Some(o) => o,
            None => return 1,
        };
        if step.value.is_zero() {
            let mut msg = Vec::from(&b"invalid Zero increment value: "[..]);
            msg.extend_from_slice(&quote_locale(operands[1], locale));
            let mut full = format_error(program_name, None, &msg);
            append_try_help(&mut full, program_name);
            emit_stderr(sys, &full);
            return 1;
        }
    }

    if format_opt.is_some() && equal_width {
        let mut full = format_error(
            program_name,
            None,
            b"format string may not be specified when printing equal width strings",
        );
        append_try_help(&mut full, program_name);
        emit_stderr(sys, &full);
        return 1;
    }

    // Second fast-path chance for e.g. `1e1`, hex ints, or `inf` end value (`seq.c:673`).
    if format_ok_for_fast
        && first.precision == Some(0)
        && step.precision == Some(0)
        && last.precision == Some(0)
        && first.value.is_finite()
        && !first.value.is_neg()
        && !last.value.is_neg()
        && !step.value.is_neg()
        && !step.value.is_zero()
    {
        let int_spec = FloatFormatSpec {
            conv: FloatConv::F,
            upper: false,
            left_justify: false,
            plus: false,
            space: false,
            alt_form: false,
            zero_pad: false,
            width: None,
            prec: Some(0),
            dec_pt: b'.',
        };
        let step_txt = format_extfloat(step.value, &int_spec);
        if let Some(step_val) = parse_fast_step(&step_txt) {
            let user_start = if operands.len() == 1 { b"1".as_slice() } else { operands[0] };
            let s1_buf;
            let s1: &[u8] = if is_plain_uint(user_start) {
                user_start
            } else {
                s1_buf = format_extfloat(first.value, &int_spec);
                &s1_buf
            };
            let s2_buf;
            let s2_opt: Option<&[u8]> = if !last.value.is_finite() && is_pos_inf_arg(operands[operands.len() - 1]) || !last.value.is_finite() {
                None
            } else {
                s2_buf = format_extfloat(last.value, &int_spec);
                Some(s2_buf.as_slice())
            };
            if !s1.starts_with(b"-") && s2_opt.is_none_or(|s| !s.starts_with(b"-")) {
                return run_seq_fast(s1, s2_opt, step_val, separator, program_name, sys);
            }
        }
    }

    let mut default_eq_spec = None;
    if format_opt.is_none()
        && let (Some(fp), Some(sp), Some(lp)) = (first.precision, step.precision, last.precision)
    {
        let prec = fp.max(sp);
        let eq_width_ok = if equal_width {
            let mut fw = (first.width as isize + (prec - fp) as isize).max(0) as usize;
            let mut lw = (last.width as isize + (prec - lp) as isize).max(0) as usize;
            if lp != 0 && prec == 0 {
                lw = lw.saturating_sub(1);
            }
            if lp == 0 && prec != 0 {
                lw += 1;
            }
            if fp == 0 && prec != 0 {
                fw += 1;
            }
            let w = fw.max(lw);
            if w <= i32::MAX as usize {
                Some(Some(w))
            } else {
                None
            }
        } else {
            Some(None)
        };
        if let Some(width) = eq_width_ok {
            default_eq_spec = Some(SeqFormat {
                prefix: Vec::new(),
                suffix: Vec::new(),
                spec: FloatFormatSpec {
                    conv: FloatConv::F,
                    upper: false,
                    left_justify: false,
                    plus: false,
                    space: false,
                    alt_form: false,
                    zero_pad: equal_width,
                    width,
                    prec: Some(prec.max(0) as usize),
                    dec_pt,
                },
            });
        }
    }

    let seq_fmt = if let Some(raw_f) = format_opt {
        match parse_seq_format(raw_f, dec_pt, program_name, locale, sys) {
            Some(sf) => sf,
            None => return 1,
        }
    } else if let Some(sf) = default_eq_spec {
        sf
    } else {
        SeqFormat {
            prefix: Vec::new(),
            suffix: Vec::new(),
            spec: FloatFormatSpec {
                conv: FloatConv::G,
                upper: false,
                left_justify: false,
                plus: false,
                space: false,
                alt_form: false,
                zero_pad: false,
                width: None,
                prec: None,
                dec_pt,
            },
        }
    };

    let format_num = |val: ExtFloat80| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&seq_fmt.prefix);
        buf.extend_from_slice(&format_extfloat(val, &seq_fmt.spec));
        buf.extend_from_slice(&seq_fmt.suffix);
        buf
    };
    let c_num_eq_last = |val: ExtFloat80| -> Option<Vec<u8>> {
        let mut c_spec = seq_fmt.spec;
        c_spec.dec_pt = b'.';
        let txt = format_extfloat(val, &c_spec);
        parse_f80(&txt, b'.')
            .filter(|p| p.value.ieee_eq(last.value))
            .map(|_| txt)
    };

    let mut writer = StdoutChunkWriter::new(sys, program_name);
    let step_neg = step.value.is_neg();
    let out_of_range = |x: ExtFloat80| {
        if step_neg { x.lt_ieee(last.value) } else { last.value.lt_ieee(x) }
    };

    if !out_of_range(first.value) {
        let mut x = first.value;
        let mut i = 1u64;
        loop {
            let x0 = x;
            let num_bytes = format_num(x);
            if let Err(c) = writer.write_bytes(&num_bytes) {
                return c;
            }
            if out_of_range(x) {
                break;
            }
            x = first.value.add(ExtFloat80::from_u64(i).mul(step.value));
            i += 1;
            if out_of_range(x) {
                let extra = match c_num_eq_last(x) {
                    Some(x_txt) => {
                        let mut c_spec = seq_fmt.spec;
                        c_spec.dec_pt = b'.';
                        format_extfloat(x0, &c_spec) != x_txt
                    }
                    None => false,
                };
                if !extra {
                    break;
                }
            }
            if let Err(c) = writer.write_bytes(separator) {
                return c;
            }
        }
        if let Err(c) = writer.write_bytes(b"\n") {
            return c;
        }
    }

    writer.finish()
}
