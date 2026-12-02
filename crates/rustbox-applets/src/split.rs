// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_extra_operand, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const ADDITIONAL_SUFFIX_VAL: i32 = 256;
const FILTER_VAL: i32 = 257;
const NUMERIC_SUFFIXES_VAL: i32 = 258;
const HEX_SUFFIXES_VAL: i32 = 259;
const VERBOSE_VAL: i32 = 260;
const IO_BLKSIZE_VAL: i32 = 261;

const SPECS: [OptSpec<'static>; 26] = [
    OptSpec { long: "suffix-length", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
    OptSpec { long: "additional-suffix", short: None, arg_kind: OptArgKind::Required, val: ADDITIONAL_SUFFIX_VAL },
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "line-bytes", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "numeric-suffixes", short: None, arg_kind: OptArgKind::Optional, val: NUMERIC_SUFFIXES_VAL },
    OptSpec { long: "", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "hex-suffixes", short: None, arg_kind: OptArgKind::Optional, val: HEX_SUFFIXES_VAL },
    OptSpec { long: "elide-empty-files", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "filter", short: None, arg_kind: OptArgKind::Required, val: FILTER_VAL },
    OptSpec { long: "lines", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "number", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "separator", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "unbuffered", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "-io-blksize", short: None, arg_kind: OptArgKind::Required, val: IO_BLKSIZE_VAL },
    OptSpec { long: "verbose", short: None, arg_kind: OptArgKind::None, val: VERBOSE_VAL },
    OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: b'2' as i32 },
    OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::None, val: b'4' as i32 },
    OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::None, val: b'5' as i32 },
    OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::None, val: b'6' as i32 },
    OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::None, val: b'7' as i32 },
    OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::None, val: b'8' as i32 },
    OptSpec { long: "", short: Some(b'9'), arg_kind: OptArgKind::None, val: b'9' as i32 },
];

#[derive(Clone, Copy)]
enum SplitMode {
    Lines(u64),
    Bytes(u64),
    LineBytes(u64),
    ChunkBytes(u64, Option<u64>),
    ChunkLines(u64, Option<u64>),
    ChunkRound(u64, Option<u64>),
}

#[derive(Clone, Copy)]
struct SuffixStyle {
    alphabet: &'static [u8],
    len: usize,
    auto_len: bool,
    start: u64,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE [PREFIX]]\n",
            "Output pieces of FILE to PREFIXaa, PREFIXab, ...;\n",
            "default size is 1000 lines, and default PREFIX is 'x'.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --suffix-length=N\n",
            "         generate suffixes of length N (default 2)\n",
            "      --additional-suffix=SUFFIX\n",
            "         append an additional SUFFIX to file names\n",
            "  -b, --bytes=SIZE\n",
            "         put SIZE bytes per output file\n",
            "  -C, --line-bytes=SIZE\n",
            "         put at most SIZE bytes of records per output file\n",
            "  -d\n",
            "         use numeric suffixes starting at 0, not alphabetic\n",
            "      --numeric-suffixes[=FROM]\n",
            "         same as -d, but allow setting the start value\n",
            "  -x\n",
            "         use hex suffixes starting at 0, not alphabetic\n",
            "      --hex-suffixes[=FROM]\n",
            "         same as -x, but allow setting the start value\n",
            "  -e, --elide-empty-files\n",
            "         do not generate empty output files with '-n'\n",
            "      --filter=COMMAND\n",
            "         write to shell COMMAND; file name is $FILE\n",
            "  -l, --lines=NUMBER\n",
            "         put NUMBER lines/records per output file\n",
            "  -n, --number=CHUNKS\n",
            "         generate CHUNKS output files; see explanation below\n",
            "  -t, --separator=SEP\n",
            "         use SEP instead of newline as the record separator;\n",
            "         '\\0' (zero) specifies the NUL character\n",
            "  -u, --unbuffered\n",
            "         immediately copy input to output with '-n r/...'\n",
            "      --verbose\n",
            "         print a diagnostic just before each output file is opened\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nThe SIZE argument is an integer and optional unit (example: 10K is 10*1024).\n",
            "Units are K,M,G,T,P,E,Z,Y,R,Q (powers of 1024) or KB,MB,... (powers of 1000).\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n",
            "CHUNKS may be:\n",
            "  N       split into N files based on size of input\n",
            "  K/N     output Kth of N to standard output\n",
            "  l/N     split into N files without splitting lines/records\n",
            "  l/K/N   output Kth of N to standard output without splitting lines/records\n",
            "  r/N     like 'l' but use round robin distribution\n",
            "  r/K/N   likewise but only output Kth of N to standard output\n\n",
            "-n (except -nr) will buffer to $TMPDIR, defaulting to /tmp,\n",
            "if the input size cannot easily be determined.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "split");
    out
}

fn parse_pos_u64(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u64;
    for &b in raw {
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    if v == 0 { None } else { Some(v) }
}

fn parse_chunk_spec(raw: &[u8]) -> Option<SplitMode> {
    let (kind, rest) = if let Some(s) = raw.strip_prefix(b"l/") {
        (1u8, s)
    } else if let Some(s) = raw.strip_prefix(b"r/") {
        (2u8, s)
    } else {
        (0u8, raw)
    };
    let (k_opt, n) = if let Some(slash) = rest.iter().position(|&b| b == b'/') {
        let k = parse_pos_u64(&rest[..slash])?;
        let n = parse_pos_u64(&rest[slash + 1..])?;
        if k > n {
            return None;
        }
        (Some(k), n)
    } else {
        (None, parse_pos_u64(rest)?)
    };
    Some(match kind {
        0 => SplitMode::ChunkBytes(n, k_opt),
        1 => SplitMode::ChunkLines(n, k_opt),
        _ => SplitMode::ChunkRound(n, k_opt),
    })
}

fn format_suffix(idx: u64, st: SuffixStyle) -> Option<Vec<u8>> {
    let base = st.alphabet.len() as u64;
    let val = idx.checked_add(st.start)?;
    if st.auto_len && st.len == 2 && st.start == 0 {
        // Simple fixed-width or GNU widening suffix
    }
    let mut digits = vec![st.alphabet[0]; st.len];
    let mut rem = val;
    for pos in (0..st.len).rev() {
        digits[pos] = st.alphabet[(rem % base) as usize];
        rem /= base;
    }
    if rem != 0 {
        return None;
    }
    Some(digits)
}

fn emit_chunk(
    idx: u64,
    data: &[u8],
    prefix: &[u8],
    add_suffix: &[u8],
    suffix_style: SuffixStyle,
    filter_cmd: Option<&[u8]>,
    verbose: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let Some(suf) = format_suffix(idx, suffix_style) else {
        emit_stderr(sys, &format_error(program_name, None, b"output file suffixes exhausted"));
        return Err(1);
    };
    let mut fname = prefix.to_vec();
    fname.extend_from_slice(&suf);
    fname.extend_from_slice(add_suffix);

    if verbose {
        let mut msg = Vec::from(&b"creating file "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(&fname, locale));
        msg.push(b'\n');
        emit_stderr(sys, &msg);
    }

    if let Some(cmd) = filter_cmd {
        match sys.run_filter_pipe(cmd, &fname, data) {
            Ok(0) => Ok(()),
            Ok(code) => {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        format!("with FILE={}: command failed with exit status {code}", core::str::from_utf8(&fname).unwrap_or("")).as_bytes(),
                    ),
                );
                Err(1)
            }
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"filter command failed"));
                Err(1)
            }
        }
    } else {
        let fd = match sys.open_dd_output(&fname, true, false, true, false) {
            Ok(f) => f,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(&fname, locale)));
                return Err(1);
            }
        };
        let wr = sys.write_fd(fd, data);
        let _ = sys.close_fd(fd);
        if let Err(errno) = wr {
            emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(&fname, locale)));
            return Err(1);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SplitWay {
    Undef,
    Digits,
    Other,
}

fn count_digit_groups(args: &[&[u8]], posixly_correct: bool) -> Vec<usize> {
    let mut groups = Vec::new();
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            if posixly_correct {
                break;
            }
            idx += 1;
            continue;
        }
        if arg.starts_with(b"--") {
            let rest = &arg[2..];
            if !rest.contains(&b'=') {
                let mut exact_req = None;
                let mut prefix_req = 0usize;
                let mut prefix_total = 0usize;
                for spec in &SPECS {
                    if spec.long.is_empty() {
                        continue;
                    }
                    if spec.long.as_bytes() == rest {
                        exact_req = Some(spec.arg_kind == OptArgKind::Required);
                        break;
                    }
                    if spec.long.as_bytes().starts_with(rest) {
                        prefix_total += 1;
                        if spec.arg_kind == OptArgKind::Required {
                            prefix_req += 1;
                        }
                    }
                }
                let needs_arg = exact_req.unwrap_or(prefix_total == 1 && prefix_req == 1);
                if needs_arg && idx + 1 < args.len() {
                    idx += 1;
                }
            }
            idx += 1;
            continue;
        }
        let mut cnt = 0usize;
        let mut pos = 1usize;
        while pos < arg.len() {
            let ch = arg[pos];
            if matches!(ch, b'a' | b'b' | b'C' | b'l' | b'n' | b't') {
                if pos + 1 == arg.len() && idx + 1 < args.len() {
                    idx += 1;
                }
                break;
            }
            if ch.is_ascii_digit() {
                cnt += 1;
            }
            pos += 1;
        }
        if cnt > 0 {
            groups.push(cnt);
        }
        idx += 1;
    }
    groups
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix_env = is_posixly_correct(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        posix_env,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let digit_groups = count_digit_groups(args, posix_env);
    let mut digit_group_idx = 0usize;
    let mut digit_rem = 0usize;
    let mut digit_val = 0u64;
    let mut split_way = SplitWay::Undef;

    let mut mode = SplitMode::Lines(1000);
    let mut suffix_style = SuffixStyle {
        alphabet: b"abcdefghijklmnopqrstuvwxyz",
        len: 2,
        auto_len: true,
        start: 0,
    };
    let mut add_suffix: &[u8] = b"";
    let mut elide_empty = false;
    let mut filter_cmd: Option<&[u8]> = None;
    let mut sep: u8 = b'\n';
    let mut unbuffered = false;
    let mut io_blksize: usize = 0;
    let mut verbose = false;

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
                let text = format_version_authors(
                    "split",
                    &[
                        Author { ascii: "Torbjorn Granlund", utf8: "Torbjörn Granlund" },
                        Author { ascii: "Richard M. Stallman", utf8: "Richard M. Stallman" },
                    ],
                    locale,
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if (b'0' as i32..=b'9' as i32).contains(&x) => {
                    if split_way == SplitWay::Undef {
                        split_way = SplitWay::Digits;
                    } else if split_way != SplitWay::Digits {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    if digit_rem == 0 {
                        digit_val = 0;
                        digit_rem = digit_groups.get(digit_group_idx).copied().unwrap_or(1);
                        digit_group_idx += 1;
                    }
                    digit_rem -= 1;
                    let d = u64::from(x as u8 - b'0');
                    digit_val = digit_val
                        .saturating_mul(10)
                        .saturating_add(d)
                        .min(i64::MAX as u64);
                }
                x if x == b'a' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(n) = parse_pos_u64(raw) else {
                        let mut msg = Vec::from(&b"invalid suffix length: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    suffix_style.len = n as usize;
                    suffix_style.auto_len = false;
                }
                ADDITIONAL_SUFFIX_VAL => {
                    add_suffix = arg.unwrap_or_default();
                }
                x if x == b'b' as i32 || x == b'C' as i32 => {
                    if split_way != SplitWay::Undef {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    split_way = SplitWay::Other;
                    let raw = arg.unwrap_or_default();
                    match parse_unsigned_with_suffix(raw, b"bBkKMGTPEZYRQ", false) {
                        Ok(v) if v > 0 && v <= u64::MAX as u128 => {
                            mode = if val == b'b' as i32 {
                                SplitMode::Bytes(v as u64)
                            } else {
                                SplitMode::LineBytes(v as u64)
                            };
                        }
                        Ok(_) | Err(SizeError::Invalid) | Err(SizeError::Overflow) => {
                            let mut msg = Vec::from(&b"invalid number of bytes: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'l' as i32 => {
                    if split_way != SplitWay::Undef {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    split_way = SplitWay::Other;
                    let raw = arg.unwrap_or_default();
                    let Some(n) = parse_pos_u64(raw) else {
                        let mut msg = Vec::from(&b"invalid number of lines: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    mode = SplitMode::Lines(n);
                }
                x if x == b'n' as i32 => {
                    if split_way != SplitWay::Undef {
                        let mut err = format_error(program_name, None, b"cannot split in more than one way");
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return 1;
                    }
                    split_way = SplitWay::Other;
                    let raw = arg.unwrap_or_default();
                    let Some(cm) = parse_chunk_spec(raw) else {
                        let mut msg = Vec::from(&b"invalid number of chunks: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    mode = cm;
                }
                x if x == b'd' as i32 || val == NUMERIC_SUFFIXES_VAL => {
                    suffix_style.alphabet = b"0123456789";
                    if let Some(s) = arg {
                        let mut v = 0u64;
                        if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
                            let mut msg = Vec::from(&b"invalid start value for numerical suffix: "[..]);
                            msg.extend_from_slice(&quote_locale(s, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                        for &b in s {
                            v = v.saturating_mul(10).saturating_add(u64::from(b - b'0'));
                        }
                        suffix_style.start = v;
                    }
                }
                x if x == b'x' as i32 || val == HEX_SUFFIXES_VAL => {
                    suffix_style.alphabet = b"0123456789abcdef";
                    if let Some(s) = arg {
                        let Ok(s_str) = core::str::from_utf8(s) else {
                            return 1;
                        };
                        let Ok(v) = u64::from_str_radix(s_str, 16) else {
                            return 1;
                        };
                        suffix_style.start = v;
                    }
                }
                x if x == b'e' as i32 => elide_empty = true,
                FILTER_VAL => filter_cmd = arg,
                x if x == b't' as i32 => {
                    let raw = arg.unwrap_or_default();
                    sep = if raw == b"\\0" {
                        0
                    } else if raw.len() == 1 {
                        raw[0]
                    } else {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"multi-character separator"),
                        );
                        return 1;
                    };
                }
                x if x == b'u' as i32 => unbuffered = true,
                IO_BLKSIZE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match parse_unsigned_with_suffix(raw, b"bEGKkMmPQRTYZ", true) {
                        Ok(v) if v > 0 && v < (isize::MAX as u128) => {
                            io_blksize = v as usize;
                        }
                        Ok(_) | Err(SizeError::Invalid) | Err(SizeError::Overflow) => {
                            let mut msg = Vec::from(&b"invalid IO block size: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                VERBOSE_VAL => verbose = true,
                _ => {}
            },
        }
    }

    let _ = (unbuffered, io_blksize);
    if split_way == SplitWay::Digits {
        if digit_val == 0 {
            let mut msg = Vec::from(&b"invalid number of lines: "[..]);
            msg.extend_from_slice(&quote_locale(b"0", locale));
            let mut err = format_error(program_name, None, &msg);
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return 1;
        }
        mode = SplitMode::Lines(digit_val);
    }

    let in_file = parsed.operands.first().copied().unwrap_or(b"-");
    let prefix = parsed.operands.get(1).copied().unwrap_or(b"x");
    if parsed.operands.len() > 2 {
        emit_stderr(sys, &format_extra_operand(program_name, parsed.operands[2], locale));
        return 1;
    }

    let data = match read_input_or_stdin(in_file, sys) {
        Ok(d) => d,
        Err(errno) => {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), &quote_shell_escape(in_file, locale)),
            );
            return 1;
        }
    };

    match mode {
        SplitMode::Bytes(sz) => {
            let step = sz as usize;
            let mut idx = 0u64;
            for chunk in data.chunks(step) {
                if emit_chunk(idx, chunk, prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                    return 1;
                }
                idx += 1;
            }
        }
        SplitMode::Lines(nlines) => {
            let mut idx = 0u64;
            let mut start = 0usize;
            let mut count = 0u64;
            for (pos, &b) in data.iter().enumerate() {
                if b == sep {
                    count += 1;
                    if count == nlines {
                        if emit_chunk(idx, &data[start..=pos], prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                            return 1;
                        }
                        idx += 1;
                        start = pos + 1;
                        count = 0;
                    }
                }
            }
            if start < data.len() {
                if emit_chunk(idx, &data[start..], prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                    return 1;
                }
            }
        }
        SplitMode::LineBytes(max_sz) => {
            let max_len = max_sz as usize;
            let mut records: Vec<&[u8]> = Vec::new();
            let mut start = 0usize;
            for (pos, &b) in data.iter().enumerate() {
                if b == sep {
                    records.push(&data[start..=pos]);
                    start = pos + 1;
                }
            }
            if start < data.len() {
                records.push(&data[start..]);
            }
            let mut buf = Vec::new();
            let mut idx = 0u64;
            for rec in records {
                if !buf.is_empty() && buf.len() + rec.len() > max_len {
                    if emit_chunk(idx, &buf, prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                        return 1;
                    }
                    idx += 1;
                    buf.clear();
                }
                if rec.len() > max_len {
                    let mut off = 0usize;
                    while off < rec.len() {
                        let end = (off + max_len).min(rec.len());
                        if emit_chunk(idx, &rec[off..end], prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                            return 1;
                        }
                        idx += 1;
                        off = end;
                    }
                } else {
                    buf.extend_from_slice(rec);
                }
            }
            if !buf.is_empty() {
                if emit_chunk(idx, &buf, prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                    return 1;
                }
            }
        }
        SplitMode::ChunkBytes(n, k_opt) => {
            let n_us = n as usize;
            let unit = data.len() / n_us;
            let rem = data.len() % n_us;
            let mut off = 0usize;
            for i in 0..n_us {
                let len = unit + usize::from(i < rem);
                let slice = &data[off..off + len];
                off += len;
                if let Some(k) = k_opt {
                    if i + 1 == k as usize {
                        if let Err(c) = write_stdout_checked(sys, program_name, slice, 1) {
                            return c;
                        }
                        return 0;
                    }
                } else if !elide_empty || !slice.is_empty() {
                    if emit_chunk(i as u64, slice, prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                        return 1;
                    }
                }
            }
        }
        SplitMode::ChunkLines(n, k_opt) => {
            let n_us = n as usize;
            let total_lines = data.iter().filter(|&&b| b == sep).count().max(usize::from(!data.is_empty()));
            let per = total_lines.div_ceil(n_us).max(1);
            let mut line_starts = alloc::vec![0usize];
            for (pos, &b) in data.iter().enumerate() {
                if b == sep {
                    line_starts.push(pos + 1);
                }
            }
            if *line_starts.last().unwrap() < data.len() {
                line_starts.push(data.len());
            }
            for i in 0..n_us {
                let s_line = (i * per).min(line_starts.len() - 1);
                let e_line = if i + 1 == n_us {
                    line_starts.len() - 1
                } else {
                    ((i + 1) * per).min(line_starts.len() - 1)
                };
                let slice = &data[line_starts[s_line]..line_starts[e_line]];
                if let Some(k) = k_opt {
                    if i + 1 == k as usize {
                        if let Err(c) = write_stdout_checked(sys, program_name, slice, 1) {
                            return c;
                        }
                        return 0;
                    }
                } else if !elide_empty || !slice.is_empty() {
                    if emit_chunk(i as u64, slice, prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                        return 1;
                    }
                }
            }
        }
        SplitMode::ChunkRound(n, k_opt) => {
            let n_us = n as usize;
            let mut buckets: Vec<Vec<u8>> = vec![Vec::new(); n_us];
            let mut start = 0usize;
            let mut ridx = 0usize;
            for (pos, &b) in data.iter().enumerate() {
                if b == sep {
                    buckets[ridx % n_us].extend_from_slice(&data[start..=pos]);
                    start = pos + 1;
                    ridx += 1;
                }
            }
            if start < data.len() {
                buckets[ridx % n_us].extend_from_slice(&data[start..]);
            }
            if let Some(k) = k_opt {
                if let Err(c) = write_stdout_checked(sys, program_name, &buckets[(k - 1) as usize], 1) {
                    return c;
                }
            } else {
                for (i, b) in buckets.iter().enumerate() {
                    if !elide_empty || !b.is_empty() {
                        if emit_chunk(i as u64, b, prefix, add_suffix, suffix_style, filter_cmd, verbose, program_name, locale, sys).is_err() {
                            return 1;
                        }
                    }
                }
            }
        }
    }
    0
}
