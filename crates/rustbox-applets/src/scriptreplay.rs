// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_f64_or_err, parse_ul_timespec_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const MIN_DELAY_US: u64 = 100;
const OPT_SUMMARY: i32 = 128;

const SPECS: [OptSpec<'static>; 13] = [
    OptSpec {
        long: "timing",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
    },
    OptSpec {
        long: "log-timing",
        short: Some(b'T'),
        arg_kind: OptArgKind::Required,
        val: b'T' as i32,
    },
    OptSpec {
        long: "log-in",
        short: Some(b'I'),
        arg_kind: OptArgKind::Required,
        val: b'I' as i32,
    },
    OptSpec {
        long: "log-out",
        short: Some(b'O'),
        arg_kind: OptArgKind::Required,
        val: b'O' as i32,
    },
    OptSpec {
        long: "log-io",
        short: Some(b'B'),
        arg_kind: OptArgKind::Required,
        val: b'B' as i32,
    },
    OptSpec {
        long: "typescript",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "summary",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_SUMMARY,
    },
    OptSpec {
        long: "divisor",
        short: Some(b'd'),
        arg_kind: OptArgKind::Required,
        val: b'd' as i32,
    },
    OptSpec {
        long: "maxdelay",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
    },
    OptSpec {
        long: "stream",
        short: Some(b'x'),
        arg_kind: OptArgKind::Required,
        val: b'x' as i32,
    },
    OptSpec {
        long: "cr-mode",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum CrMode {
    Auto,
    Never,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamMask {
    Out,
    In,
    Signal,
    Info,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <timingfile> [<typescript> [<divisor>]]\n\nPlay back terminal typescripts, using timing information.\n\nOptions:\n -t, --timing <file>     script timing log file\n -T, --log-timing <file> alias to -t\n -I, --log-in <file>     script stdin log file\n -O, --log-out <file>    script stdout log file (default)\n -B, --log-io <file>     script stdin and stdout log file\n\n -s, --typescript <file> deprecated alias to -O\n\n     --summary           display overview about recorded session and exit\n -d, --divisor <num>     speed up or slow down execution with time divisor\n -m, --maxdelay <num>    wait at most this many seconds between updates\n -x, --stream <name>     stream type (out, in, signal or info)\n -c, --cr-mode <type>    CR char mode (auto, never, always)\n\n -h, --help              display this help\n -V, --version           display version\n\nKey bindings:\n space        toggles between pause and play\n up-arrow     increases playback speed with ten percent\n down-arrow   decreases playback speed with ten percent\n right-arrow  advances the playback by one step\n\nFor more details see scriptreplay(1).\n",
    );
    out
}

fn skip_first_line(data: &[u8]) -> &[u8] {
    match data.iter().position(|&b| b == b'\n') {
        Some(pos) => &data[pos + 1..],
        None => b"",
    }
}

fn parse_delay_and_size(line: &[u8]) -> Option<(u64, usize)> {
    let text = core::str::from_utf8(line).ok()?;
    let mut parts = text.split_ascii_whitespace();
    let d_str = parts.next()?;
    let s_str = parts.next()?;
    let (sec_s, frac_s) = match d_str.split_once('.') {
        Some((a, b)) => (a, b),
        None => (d_str, "000000"),
    };
    let sec = sec_s.parse::<u64>().ok()?;
    if frac_s.is_empty() || frac_s.len() > 6 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut usec_val = frac_s.parse::<u64>().ok()?;
    for _ in frac_s.len()..6 {
        usec_val = usec_val.saturating_mul(10);
    }
    let size = s_str.parse::<usize>().ok()?;
    Some((sec.saturating_mul(1_000_000).saturating_add(usec_val), size))
}

fn normalize_delay(delay_us: u64, divi: f64, maxdelay_us: Option<u64>) -> (u64, u32) {
    let mut us = delay_us;
    if divi != 0.0 && divi != 1.0 {
        let sec = (us / 1_000_000) as f64 / divi;
        let sub = (us % 1_000_000) as f64 / divi;
        us = (sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(sub as u64);
    }
    if let Some(max_us) = maxdelay_us {
        if us > max_us {
            us = max_us;
        }
    }
    if us < MIN_DELAY_US {
        return (0, 0);
    }
    (us / 1_000_000, ((us % 1_000_000) * 1000) as u32)
}

fn transform_crlf(chunk: &[u8], cr_mode: CrMode, is_tty: bool) -> Vec<u8> {
    match cr_mode {
        CrMode::Auto if !is_tty => chunk.to_vec(),
        CrMode::Auto | CrMode::Always => {
            let mut out = Vec::with_capacity(chunk.len());
            let mut prev = 0u8;
            for &b in chunk {
                if b == b'\n' && prev != b'\r' {
                    out.push(b'\r');
                }
                out.push(b);
                prev = b;
            }
            out
        }
        CrMode::Never => chunk.iter().copied().filter(|&b| b != b'\r').collect(),
    }
}

fn format_summary(timing: &[u8]) -> Vec<u8> {
    let mut headers: Vec<(&[u8], &[u8])> = Vec::new();
    for raw_line in timing.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix(b"H") {
            let rest = rest.trim_ascii_start();
            if let Some(pos) = rest.iter().position(|b| b.is_ascii_whitespace()) {
                let ts = &rest[..pos];
                let after_ts = rest[pos..].trim_ascii_start();
                if let Some(sp) = after_ts.iter().position(|b| b.is_ascii_whitespace()) {
                    let key = &after_ts[..sp];
                    let val = after_ts[sp..].trim_ascii_start();
                    headers.push((key, val));
                } else if !ts.is_empty() && !after_ts.is_empty() {
                    headers.push((ts, after_ts));
                }
            }
        }
    }
    let mut out = Vec::new();
    for (k, v) in headers {
        out.extend_from_slice(k);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.push(b'\n');
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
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

    let mut log_tm: Option<&[u8]> = None;
    let mut log_in: Option<&[u8]> = None;
    let mut log_out: Option<&[u8]> = None;
    let mut log_io: Option<&[u8]> = None;
    let mut log_ts: Option<&[u8]> = None;
    let mut summary = false;
    let mut divi = 1.0f64;
    let mut diviopt = false;
    let mut maxdelay_us: Option<u64> = None;
    let mut cr_mode = CrMode::Auto;
    let mut stream_filter: Option<StreamMask> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b't' as i32 || x == b'T' as i32 => log_tm = arg,
                x if x == b'I' as i32 => {
                    if log_out.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-in", b"log-out"),
                        );
                        return 1;
                    }
                    if log_io.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-in", b"log-io"),
                        );
                        return 1;
                    }
                    if log_ts.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-in", b"typescript"),
                        );
                        return 1;
                    }
                    log_in = arg;
                }
                x if x == b'O' as i32 => {
                    if log_ts.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-out", b"typescript"),
                        );
                        return 1;
                    }
                    if log_in.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-out", b"log-in"),
                        );
                        return 1;
                    }
                    if log_io.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-out", b"log-io"),
                        );
                        return 1;
                    }
                    log_out = arg;
                }
                x if x == b's' as i32 => {
                    if log_out.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-out", b"typescript"),
                        );
                        return 1;
                    }
                    if log_in.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"typescript", b"log-in"),
                        );
                        return 1;
                    }
                    if log_io.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"typescript", b"log-io"),
                        );
                        return 1;
                    }
                    log_ts = arg;
                }
                x if x == b'B' as i32 => {
                    if log_in.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-io", b"log-in"),
                        );
                        return 1;
                    }
                    if log_out.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-io", b"log-out"),
                        );
                        return 1;
                    }
                    if log_ts.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-io", b"typescript"),
                        );
                        return 1;
                    }
                    log_io = arg;
                }
                x if x == OPT_SUMMARY => summary = true,
                x if x == b'd' as i32 => {
                    diviopt = true;
                    match parse_ul_f64_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse number",
                    ) {
                        Ok(d) => divi = d,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'm' as i32 => {
                    match parse_ul_timespec_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse maximal delay argument",
                    ) {
                        Ok((sec, nsec)) => {
                            let us = (sec.max(0) as u64)
                                .saturating_mul(1_000_000)
                                .saturating_add((nsec.max(0) as u64) / 1000);
                            maxdelay_us = Some(us);
                        }
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'x' as i32 => {
                    let s = arg.unwrap_or_default();
                    stream_filter = if s == b"out" {
                        Some(StreamMask::Out)
                    } else if s == b"in" {
                        Some(StreamMask::In)
                    } else if s == b"signal" {
                        Some(StreamMask::Signal)
                    } else if s == b"info" {
                        Some(StreamMask::Info)
                    } else {
                        let msg = format!(
                            "unsupported stream name: '{}'",
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        return 1;
                    };
                }
                x if x == b'c' as i32 => {
                    let s = arg.unwrap_or_default();
                    cr_mode = if s == b"auto" {
                        CrMode::Auto
                    } else if s == b"never" {
                        CrMode::Never
                    } else if s == b"always" {
                        CrMode::Always
                    } else {
                        let msg = format!(
                            "unsupported CR mode: '{}'",
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        return 1;
                    };
                }
                _ => return 1,
            },
        }
    }

    let mut idx = 0usize;
    if log_tm.is_none() && idx < parsed.operands.len() {
        log_tm = Some(parsed.operands[idx]);
        idx += 1;
    }
    if log_out.is_none()
        && log_ts.is_none()
        && log_in.is_none()
        && log_io.is_none()
        && idx < parsed.operands.len()
    {
        log_out = Some(parsed.operands[idx]);
        idx += 1;
    }
    if !diviopt && idx < parsed.operands.len() {
        match parse_ul_f64_or_err(
            program_name,
            parsed.operands[idx],
            b"failed to parse number",
        ) {
            Ok(d) => divi = d,
            Err(e) => {
                emit_stderr(sys, &e);
                return 1;
            }
        }
    }

    let Some(timing_path) = log_tm else {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"timing file not specified"),
        );
        return 1;
    };

    let timing_bytes = match sys.read_file(timing_path) {
        Ok(b) => b,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(timing_path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    if summary {
        let sum = format_summary(&timing_bytes);
        return if write_stdout_checked(sys, program_name, &sum, 1).is_ok() {
            0
        } else {
            1
        };
    }

    let (data_path, default_in, is_io) = if let Some(p) = log_io {
        (p, false, true)
    } else if let Some(p) = log_in {
        (p, true, false)
    } else if let Some(p) = log_out.or(log_ts) {
        (p, false, false)
    } else {
        (b"typescript".as_slice(), false, false)
    };

    let data_bytes = match sys.read_file(data_path) {
        Ok(b) => b,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(data_path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let payload = skip_first_line(&data_bytes);
    let mut cursor = 0usize;
    let is_tty = sys.is_tty(1);
    let simple = timing_bytes
        .first()
        .is_some_and(|b| b.is_ascii_digit());

    for raw_line in timing_bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let (kind, rest) = if simple {
            (b'O', line)
        } else {
            let Some(&k) = line.first() else {
                continue;
            };
            (k, line[1..].trim_ascii_start())
        };

        if kind == b'I' || kind == b'O' {
            let Some((delay_us, size)) = parse_delay_and_size(rest) else {
                break;
            };
            let consume = is_io || (kind == b'I' && default_in) || (kind == b'O' && !default_in);
            let show = match stream_filter {
                Some(StreamMask::In) => kind == b'I',
                Some(StreamMask::Out) => kind == b'O',
                Some(StreamMask::Signal) | Some(StreamMask::Info) => false,
                None => consume,
            };
            let (sec, nsec) = normalize_delay(delay_us, divi, maxdelay_us);
            if sec > 0 || nsec > 0 {
                let _ = sys.nanosleep(sec, nsec);
            }
            if consume {
                let end = cursor.saturating_add(size).min(payload.len());
                let chunk = &payload[cursor..end];
                cursor = end;
                if show && !chunk.is_empty() {
                    let rendered = transform_crlf(chunk, cr_mode, is_tty);
                    let _ = sys.write_stdout(&rendered);
                }
            }
        } else if kind == b'S' {
            if let Ok(text) = core::str::from_utf8(rest) {
                if let Some(d_str) = text.split_ascii_whitespace().next() {
                    if let Some((a, b)) = d_str.split_once('.') {
                        if let (Ok(sec), Ok(usec)) = (a.parse::<u64>(), b.parse::<u64>()) {
                            let (s, ns) = normalize_delay(
                                sec.saturating_mul(1_000_000).saturating_add(usec),
                                divi,
                                maxdelay_us,
                            );
                            if s > 0 || ns > 0 {
                                let _ = sys.nanosleep(s, ns);
                            }
                        }
                    }
                }
            }
            if stream_filter == Some(StreamMask::Signal) {
                let _ = sys.write_stdout(rest);
                let _ = sys.write_stdout(b"\n");
            }
        } else if kind == b'H' && stream_filter == Some(StreamMask::Info) {
            let _ = sys.write_stdout(rest);
            let _ = sys.write_stdout(b"\n");
        }
    }

    if write_stdout_checked(sys, program_name, b"\n", 1).is_err() {
        return 1;
    }
    0
}
