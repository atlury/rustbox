// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::numfmt_scale::{
    InvalidMode, NumParseError, NumfmtConfig, NumericLocale, RoundMethod, ScaleKind,
    format_one_number, parse_numfmt_format, parse_unit_size,
};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

const DEBUG_VAL: i32 = 256;
const DEV_DEBUG_VAL: i32 = 270;
const FIELD_VAL: i32 = 257;
const FORMAT_VAL: i32 = 258;
const FROM_VAL: i32 = 259;
const FROM_UNIT_VAL: i32 = 260;
const GROUPING_VAL: i32 = 261;
const HEADER_VAL: i32 = 262;
const INVALID_VAL: i32 = 263;
const PADDING_VAL: i32 = 264;
const ROUND_VAL: i32 = 265;
const SUFFIX_VAL: i32 = 266;
const UNIT_SEP_VAL: i32 = 267;
const TO_VAL: i32 = 268;
const TO_UNIT_VAL: i32 = 269;

const SPECS: [OptSpec<'static>; 17] = [
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "-debug", short: None, arg_kind: OptArgKind::None, val: DEV_DEBUG_VAL },
    OptSpec { long: "delimiter", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "field", short: None, arg_kind: OptArgKind::Required, val: FIELD_VAL },
    OptSpec { long: "format", short: None, arg_kind: OptArgKind::Required, val: FORMAT_VAL },
    OptSpec { long: "from", short: None, arg_kind: OptArgKind::Required, val: FROM_VAL },
    OptSpec { long: "from-unit", short: None, arg_kind: OptArgKind::Required, val: FROM_UNIT_VAL },
    OptSpec { long: "grouping", short: None, arg_kind: OptArgKind::None, val: GROUPING_VAL },
    OptSpec { long: "header", short: None, arg_kind: OptArgKind::Optional, val: HEADER_VAL },
    OptSpec { long: "invalid", short: None, arg_kind: OptArgKind::Required, val: INVALID_VAL },
    OptSpec { long: "padding", short: None, arg_kind: OptArgKind::Required, val: PADDING_VAL },
    OptSpec { long: "round", short: None, arg_kind: OptArgKind::Required, val: ROUND_VAL },
    OptSpec { long: "suffix", short: None, arg_kind: OptArgKind::Required, val: SUFFIX_VAL },
    OptSpec { long: "unit-separator", short: None, arg_kind: OptArgKind::Required, val: UNIT_SEP_VAL },
    OptSpec { long: "to", short: None, arg_kind: OptArgKind::Required, val: TO_VAL },
    OptSpec { long: "to-unit", short: None, arg_kind: OptArgKind::Required, val: TO_UNIT_VAL },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

const SCALE_FROM_ENTRIES: [(&[u8], ScaleKind); 5] = [
    (b"none", ScaleKind::None),
    (b"auto", ScaleKind::Auto),
    (b"si", ScaleKind::Si),
    (b"iec", ScaleKind::Iec),
    (b"iec-i", ScaleKind::IecI),
];

const SCALE_TO_ENTRIES: [(&[u8], ScaleKind); 4] = [
    (b"none", ScaleKind::None),
    (b"si", ScaleKind::Si),
    (b"iec", ScaleKind::Iec),
    (b"iec-i", ScaleKind::IecI),
];

const ROUND_ENTRIES: [(&[u8], RoundMethod); 5] = [
    (b"up", RoundMethod::Up),
    (b"down", RoundMethod::Down),
    (b"from-zero", RoundMethod::FromZero),
    (b"towards-zero", RoundMethod::TowardsZero),
    (b"nearest", RoundMethod::Nearest),
];

const INVALID_ENTRIES: [(&[u8], InvalidMode); 4] = [
    (b"abort", InvalidMode::Abort),
    (b"fail", InvalidMode::Fail),
    (b"warn", InvalidMode::Warn),
    (b"ignore", InvalidMode::Ignore),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [NUMBER]...\n",
            "Reformat NUMBER(s), or the numbers from standard input if none are specified.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "      --debug\n",
            "         print warnings about invalid input\n",
            "  -d, --delimiter=X\n",
            "         use X instead of whitespace for field delimiter\n",
            "      --field=FIELDS\n",
            "         replace the numbers in these input fields (default=1);\n",
            "         see FIELDS below for details\n",
            "      --format=FORMAT\n",
            "         use printf style floating-point FORMAT;\n",
            "         see FORMAT below for details\n",
            "      --from=UNIT\n",
            "         auto-scale input numbers to UNITs; default is 'none';\n",
            "         see UNIT below for details\n",
            "      --from-unit=N\n",
            "         specify the input unit size (instead of the default 1)\n",
            "      --grouping\n",
            "         use locale-defined grouping of digits, e.g. 1,000,000.\n",
            "         This has no effect in the C/POSIX locale\n",
            "      --header[=N]\n",
            "         print (without converting) the first N header lines;\n",
            "         N defaults to 1 if not specified\n",
            "      --invalid=MODE\n",
            "         failure mode for invalid numbers;\n",
            "         MODE can be: abort (default), fail, warn, ignore\n",
            "      --padding=N\n",
            "         pad the output to N characters;\n",
            "         positive N will right-align, negative N will left-align;\n",
            "         padding is ignored if the output is wider than N;\n",
            "         the default is to automatically pad if a whitespace is found\n",
            "      --round=METHOD\n",
            "         use METHOD for rounding when scaling; METHOD can be:\n",
            "         up, down, from-zero (default), towards-zero, nearest\n",
            "      --suffix=SUFFIX\n",
            "         add SUFFIX to output numbers,\n",
            "         and accept an optional SUFFIX in input numbers\n",
            "      --unit-separator=SEP\n",
            "         insert SEP between number and unit on output,\n",
            "         and accept an optional SEP in input numbers\n",
            "      --to=UNIT\n",
            "         auto-scale output numbers to UNITs; see UNIT below\n",
            "      --to-unit=N\n",
            "         the output unit size (instead of the default 1)\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nUNIT options:\n",
            "  none       no auto-scaling is done; suffixes will trigger an error\n",
            "  auto       accept optional single/two letter suffix:\n",
            "               1K = 1000, 1k = 1000,\n",
            "               1Ki = 1024,\n",
            "               1M = 1000000,\n",
            "               1Mi = 1048576,\n",
            "  si         accept optional single letter suffix:\n",
            "               1k = 1000, 1K = 1000,\n",
            "               1M = 1000000,\n",
            "               ...\n",
            "  iec        accept optional single letter suffix:\n",
            "               1K = 1024, 1k = 1024,\n",
            "               1M = 1048576,\n",
            "               ...\n",
            "  iec-i      accept optional two-letter suffix:\n",
            "               1Ki = 1024, 1ki = 1024,\n",
            "               1Mi = 1048576,\n",
            "               ...\n\n",
            "FIELDS supports cut(1) style field ranges:\n",
            "  N    N'th field, counted from 1\n",
            "  N-   from N'th field, to end of line\n",
            "  N-M  from N'th to M'th field (inclusive)\n",
            "  -M   from first to M'th field (inclusive)\n",
            "  -    all fields\n",
            "Multiple fields/ranges can be separated with commas\n\n",
            "FORMAT must be suitable for printing one floating-point argument '%f'.\n",
            "Optional quote (%'f) will enable --grouping (if supported by current locale).\n",
            "Optional width value (%10f) will pad output. Optional zero (%010f) width\n",
            "will zero pad the number. Optional negative values (%-10f) will left align.\n",
            "Optional precision (%.1f) will override the input determined precision.\n\n",
            "Exit status is 0 if all input numbers were successfully converted.\n",
            "By default, ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " will stop at the first conversion error with exit status 2.\n",
            "With --invalid='fail' a warning is printed for each conversion error\n",
            "and the exit status is 2.  With --invalid='warn' each conversion error is\n",
            "diagnosed, but the exit status is 0.  With --invalid='ignore' conversion\n",
            "errors are not diagnosed and the exit status is 0.\n\n",
            "Examples:\n  $ ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --to=si 1000\n            -> \"1.0k\"\n  $ ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --to=iec 2048\n           -> \"2.0K\"\n  $ ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --to=iec-i 4096\n           -> \"4.0Ki\"\n  $ echo 1K | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --from=si\n           -> \"1000\"\n  $ echo 1K | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --from=iec\n           -> \"1024\"\n  $ df -B1 | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 2-4 --to=si\n  $ ls -l  | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 5 --to=iec\n  $ ls -lh | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 5 --from=iec --padding=10\n  $ ls -lh | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 5 --from=iec --format %10f\n");
    append_ancillary_info(&mut out, "numfmt");
    out
}

fn parse_field_ranges(raw: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut ranges = Vec::new();
    let parse_num = |s: &[u8]| -> Option<usize> {
        if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut v = 0usize;
        for &b in s {
            v = v.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
        }
        if v == 0 { None } else { Some(v) }
    };
    for part in raw.split(|&b| b == b',' || b == b' ') {
        if part.is_empty() {
            continue;
        }
        if let Some(dash) = part.iter().position(|&b| b == b'-') {
            let lo = if dash == 0 { 1 } else { parse_num(&part[..dash])? };
            let hi = if dash + 1 == part.len() {
                usize::MAX
            } else {
                parse_num(&part[dash + 1..])?
            };
            if lo > hi {
                return None;
            }
            ranges.push((lo, hi));
        } else {
            let n = parse_num(part)?;
            ranges.push((n, n));
        }
    }
    if ranges.is_empty() { None } else { Some(ranges) }
}

fn field_selected(idx_1based: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(lo, hi)| idx_1based >= lo && idx_1based <= hi)
}

fn parse_signed_isize(raw: &[u8]) -> Option<isize> {
    if raw.is_empty() {
        return None;
    }
    let (neg, rest) = if raw[0] == b'-' {
        (true, &raw[1..])
    } else if raw[0] == b'+' {
        (false, &raw[1..])
    } else {
        (false, raw)
    };
    if rest.is_empty() || !rest.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: isize = 0;
    for &b in rest {
        v = v.checked_mul(10)?.checked_add(isize::from(b - b'0'))?;
    }
    Some(if neg { -v } else { v })
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let num_locale = NumericLocale::from_env_vars(
        sys.env_var(b"LC_ALL").as_deref(),
        sys.env_var(b"LC_NUMERIC").as_deref(),
        sys.env_var(b"LANG").as_deref(),
        locale,
    );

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

    let mut cfg = NumfmtConfig {
        from_scale: ScaleKind::None,
        from_unit: 1,
        to_scale: ScaleKind::None,
        to_unit: 1,
        round: RoundMethod::FromZero,
        suffix: None,
        unit_sep: None,
        grouping: false,
        padding: 0,
        format: None,
        invalid: InvalidMode::Abort,
        locale: num_locale,
    };
    let mut fields: Vec<(usize, usize)> = alloc::vec![(1, 1)];
    let mut delim: Option<u8> = None;
    let mut header_lines: usize = 0;
    let mut eol: u8 = b'\n';
    let mut _debug = false;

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
                let text = format_version("numfmt", &["Assaf Gordon"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                DEBUG_VAL | DEV_DEBUG_VAL => _debug = true,
                x if x == b'd' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if raw.len() != 1 {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"the delimiter must be a single character"),
                        );
                        return 1;
                    }
                    delim = Some(raw[0]);
                }
                FIELD_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Some(r) = parse_field_ranges(raw) else {
                        let mut msg = Vec::from(&b"invalid field value "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    fields = r;
                }
                FORMAT_VAL => {
                    let raw = arg.unwrap_or_default();
                    match parse_numfmt_format(raw) {
                        Ok(f) => cfg.format = Some(f),
                        Err(e) => {
                            emit_stderr(sys, &format_error(program_name, None, &e));
                            return 1;
                        }
                    }
                }
                FROM_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SCALE_FROM_ENTRIES) {
                        Ok(s) => cfg.from_scale = s,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--from",
                                    raw,
                                    &SCALE_FROM_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                FROM_UNIT_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Some(u) = parse_unit_size(raw) else {
                        let mut msg = Vec::from(&b"invalid unit size: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    cfg.from_unit = u;
                }
                TO_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SCALE_TO_ENTRIES) {
                        Ok(s) => cfg.to_scale = s,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--to",
                                    raw,
                                    &SCALE_TO_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                TO_UNIT_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Some(u) = parse_unit_size(raw) else {
                        let mut msg = Vec::from(&b"invalid unit size: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    cfg.to_unit = u;
                }
                ROUND_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &ROUND_ENTRIES) {
                        Ok(r) => cfg.round = r,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--round",
                                    raw,
                                    &ROUND_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                INVALID_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &INVALID_ENTRIES) {
                        Ok(im) => cfg.invalid = im,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--invalid",
                                    raw,
                                    &INVALID_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                GROUPING_VAL => cfg.grouping = true,
                HEADER_VAL => {
                    if let Some(raw) = arg {
                        let Some(v) = parse_signed_isize(raw).filter(|&x| x > 0) else {
                            let mut msg = Vec::from(&b"invalid header value "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        };
                        header_lines = v as usize;
                    } else {
                        header_lines = 1;
                    }
                }
                PADDING_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Some(p) = parse_signed_isize(raw).filter(|&x| x != 0) else {
                        let mut msg = Vec::from(&b"invalid padding value "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    cfg.padding = p;
                }
                SUFFIX_VAL => cfg.suffix = arg.map(|s| s.to_vec()),
                UNIT_SEP_VAL => cfg.unit_sep = arg.map(|s| s.to_vec()),
                x if x == b'z' as i32 => eol = 0,
                _ => {}
            },
        }
    }

    if cfg.format.is_some() && cfg.padding != 0 {
        let _ = append_try_help;
    }

    let diagnose_err = |sys: &mut dyn Sys, err: NumParseError, raw: &[u8]| {
        if cfg.invalid == InvalidMode::Ignore {
            return;
        }
        let prefix: &[u8] = match err {
            NumParseError::InvalidNumber => b"invalid number: ",
            NumParseError::InvalidSuffix | NumParseError::ValidButForbiddenSuffix => {
                b"invalid suffix in input: "
            }
            NumParseError::MissingISuffix => b"missing 'i' suffix in input: ",
            NumParseError::Overflow => b"value too large to be converted: ",
        };
        let mut msg = Vec::from(prefix);
        msg.extend_from_slice(&quote_locale(raw, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
    };

    let mut out = Vec::new();
    let mut exit_code = 0i32;

    if !parsed.operands.is_empty() {
        for &op in &parsed.operands {
            match format_one_number(op.trim_ascii_start(), &cfg) {
                Ok(fmt) => {
                    out.extend_from_slice(&fmt);
                    out.push(eol);
                }
                Err(e) => {
                    diagnose_err(sys, e, op);
                    match cfg.invalid {
                        InvalidMode::Abort => {
                            if !out.is_empty() {
                                let _ = write_stdout_checked(sys, program_name, &out, 1);
                            }
                            return 2;
                        }
                        InvalidMode::Fail => {
                            exit_code = 2;
                            out.extend_from_slice(op);
                            out.push(eol);
                        }
                        InvalidMode::Warn | InvalidMode::Ignore => {
                            out.extend_from_slice(op);
                            out.push(eol);
                        }
                    }
                }
            }
        }
    } else {
        let data = match read_all_stdin(sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"standard input"));
                return 1;
            }
        };
        let mut lines: Vec<&[u8]> = data.split(|&b| b == eol).collect();
        if lines.last() == Some(&b"".as_slice()) {
            lines.pop();
        }
        for (lidx, line) in lines.into_iter().enumerate() {
            if lidx < header_lines {
                out.extend_from_slice(line);
                out.push(eol);
                continue;
            }
            if let Some(dch) = delim {
                for (fidx, tok) in line.split(|&b| b == dch).enumerate() {
                    if fidx > 0 {
                        out.push(dch);
                    }
                    if field_selected(fidx + 1, &fields) {
                        match format_one_number(tok, &cfg) {
                            Ok(fmt) => out.extend_from_slice(&fmt),
                            Err(e) => {
                                diagnose_err(sys, e, tok);
                                match cfg.invalid {
                                    InvalidMode::Abort => {
                                        if !out.is_empty() {
                                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                                        }
                                        return 2;
                                    }
                                    InvalidMode::Fail => {
                                        exit_code = 2;
                                        out.extend_from_slice(tok);
                                    }
                                    InvalidMode::Warn | InvalidMode::Ignore => {
                                        out.extend_from_slice(tok);
                                    }
                                }
                            }
                        }
                    } else {
                        out.extend_from_slice(tok);
                    }
                }
                out.push(eol);
            } else {
                let mut i = 0usize;
                let mut fnum = 0usize;
                loop {
                    let field_start = i;
                    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
                        i += 1;
                    }
                    let ws_len = i - field_start;
                    let tok_start = i;
                    while i < line.len() && line[i] != b' ' && line[i] != b'\t' {
                        i += 1;
                    }
                    let tok_end = i;
                    fnum += 1;
                    let raw_field = &line[field_start..tok_end];
                    let tok = &line[tok_start..tok_end];
                    if field_selected(fnum, &fields) {
                        let mut field_cfg = cfg.clone();
                        if field_cfg.padding == 0 && (ws_len > 0 || fnum > 1) {
                            field_cfg.padding = isize::try_from(raw_field.len()).unwrap_or(0);
                        }
                        match format_one_number(tok, &field_cfg) {
                            Ok(fmt) => out.extend_from_slice(&fmt),
                            Err(e) => {
                                diagnose_err(sys, e, tok);
                                match cfg.invalid {
                                    InvalidMode::Abort => {
                                        if !out.is_empty() {
                                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                                        }
                                        return 2;
                                    }
                                    InvalidMode::Fail => {
                                        exit_code = 2;
                                        out.extend_from_slice(raw_field);
                                    }
                                    InvalidMode::Warn | InvalidMode::Ignore => {
                                        out.extend_from_slice(raw_field);
                                    }
                                }
                            }
                        }
                    } else {
                        out.extend_from_slice(raw_field);
                    }
                    if tok_end >= line.len() {
                        break;
                    }
                    out.push(b' ');
                    i = tok_end + 1;
                    if i >= line.len() {
                        break;
                    }
                }
                out.push(eol);
            }
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    exit_code
}
