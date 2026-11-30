// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_f64_or_err, parse_ul_timespec_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const MIN_DELAY_US: u64 = 100;

const SPECS: [OptSpec<'static>; 10] = [
    OptSpec {
        long: "command",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "echo",
        short: Some(b'E'),
        arg_kind: OptArgKind::Required,
        val: b'E' as i32,
    },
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
        long: "log-io",
        short: Some(b'B'),
        arg_kind: OptArgKind::Required,
        val: b'B' as i32,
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

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <timingfile> <typescript>\n\nExecute terminal typescript.\n\nOptions:\n -t, --timing <file>     script timing log file\n -T, --log-timing <file> alias to -t\n -I, --log-in <file>     script stdin log file\n -B, --log-io <file>     script stdin and stdout log file\n\n -c, --command <command> run command rather than interactive shell\n -d, --divisor <num>     speed up or slow down execution with time divisor\n -E, --echo <when>       echo input in session (auto, always or never)\n -m, --maxdelay <num>    wait at most this many seconds between updates\n\n -h, --help              display this help\n -V, --version           display version\n\nFor more details see scriptlive(1).\n",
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
        None => return None,
    };
    let sec = sec_s.parse::<u64>().ok()?;
    if frac_s.len() != 6 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let usec = frac_s.parse::<u64>().ok()?;
    let size = s_str.parse::<usize>().ok()?;
    Some((sec.saturating_mul(1_000_000).saturating_add(usec), size))
}

fn normalize_delay(delay_us: u64, divi: f64, maxdelay_us: Option<u64>) -> (u64, u32) {
    let mut us = delay_us;
    if divi != 0.0 && divi != 1.0 {
        let sec = (us / 1_000_000) as f64 / divi;
        let sub = (us % 1_000_000) as f64 / divi;
        let scaled = (sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(sub as u64);
        us = scaled;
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

fn build_replay_steps(
    timing: &[u8],
    log_data: &[u8],
    is_io: bool,
    divi: f64,
    maxdelay_us: Option<u64>,
) -> Vec<(u64, u32, Vec<u8>)> {
    let payload = skip_first_line(log_data);
    let mut cursor = 0usize;
    let mut steps = Vec::new();
    let Some(&first) = timing.first() else {
        return steps;
    };
    let simple = first.is_ascii_digit();
    let mut ignored_us = 0u64;

    for raw_line in timing.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let (kind, rest) = if simple {
            (b'I', line)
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
            if kind == b'I' {
                let end = cursor.saturating_add(size).min(payload.len());
                let chunk = payload[cursor..end].to_vec();
                cursor = end;
                let total_us = delay_us.saturating_add(ignored_us);
                ignored_us = 0;
                let (sec, nsec) = normalize_delay(total_us, divi, maxdelay_us);
                if !chunk.is_empty() {
                    steps.push((sec, nsec, chunk));
                }
            } else {
                if is_io {
                    cursor = cursor.saturating_add(size).min(payload.len());
                }
                ignored_us = ignored_us.saturating_add(delay_us);
            }
        } else if kind == b'S' || kind == b'H' {
            if let Ok(text) = core::str::from_utf8(rest) {
                if let Some(d_str) = text.split_ascii_whitespace().next() {
                    if let Some((a, b)) = d_str.split_once('.') {
                        if let (Ok(sec), Ok(usec)) = (a.parse::<u64>(), b.parse::<u64>()) {
                            ignored_us = ignored_us
                                .saturating_add(sec.saturating_mul(1_000_000).saturating_add(usec));
                        }
                    }
                }
            }
        }
    }

    steps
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

    let mut command: Option<&[u8]> = None;
    let mut echo = true;
    let mut log_tm: Option<&[u8]> = None;
    let mut log_in: Option<&[u8]> = None;
    let mut log_io: Option<&[u8]> = None;
    let mut divi = 1.0f64;
    let mut diviopt = false;
    let mut maxdelay_us: Option<u64> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                let _ = sys.write_stdout(&text);
                let _ = sys.flush_stdout();
                return 0;
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                let _ = sys.write_stdout(&text);
                let _ = sys.flush_stdout();
                return 0;
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    let _ = sys.write_stdout(&text);
                    let _ = sys.flush_stdout();
                    return 0;
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    let _ = sys.write_stdout(&text);
                    let _ = sys.flush_stdout();
                    return 0;
                }
                x if x == b'c' as i32 => command = arg,
                x if x == b'E' as i32 => {
                    let val = arg.unwrap_or_default();
                    if val == b"auto" {
                        // keep default
                    } else if val == b"never" {
                        echo = false;
                    } else if val == b"always" {
                        echo = true;
                    } else {
                        let mut msg = b"unsupported echo mode: '".to_vec();
                        msg.extend_from_slice(val);
                        msg.push(b'\'');
                        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                        return 1;
                    }
                }
                x if x == b't' as i32 || x == b'T' as i32 => log_tm = arg,
                x if x == b'I' as i32 => {
                    if log_io.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-io", b"log-in"),
                        );
                        return 1;
                    }
                    log_in = arg;
                }
                x if x == b'B' as i32 => {
                    if log_in.is_some() {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"log-io", b"log-in"),
                        );
                        return 1;
                    }
                    log_io = arg;
                }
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
                            let us = (sec as u64)
                                .saturating_mul(1_000_000)
                                .saturating_add((nsec as u64) / 1000);
                            if us > 0 {
                                maxdelay_us = Some(us);
                            }
                        }
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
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
    if log_in.is_none() && log_io.is_none() && idx < parsed.operands.len() {
        log_in = Some(parsed.operands[idx]);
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
    let (data_path, is_io) = if let Some(p) = log_in {
        (p, false)
    } else if let Some(p) = log_io {
        (p, true)
    } else {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"stdin typescript file not specified"),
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
    let data_bytes = match sys.read_file(data_path) {
        Ok(b) => b,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(data_path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let steps = build_replay_steps(&timing_bytes, &data_bytes, is_io, divi, maxdelay_us);
    let shell = match sys.env_var(b"SHELL") {
        Some(v) if !v.is_empty() => v,
        _ => b"/bin/sh".to_vec(),
    };

    let mut start_msg = b">>> scriptlive: Starting your typescript execution by ".to_vec();
    start_msg.extend_from_slice(command.unwrap_or(&shell));
    start_msg.extend_from_slice(b".\n");
    let _ = sys.write_stdout(&start_msg);
    let _ = sys.flush_stdout();

    if let Err((msg, errno)) = sys.run_pty_replay(&shell, command, echo, &steps) {
        emit_stderr(sys, &format_ul_warn(program_name, msg, errno));
        return 1;
    }

    let _ = sys.write_stdout(b"\n>>> scriptlive: done.\n");
    let _ = sys.flush_stdout();
    0
}
