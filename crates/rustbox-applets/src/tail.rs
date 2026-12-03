// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix};
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin,
    write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 14] = [
    OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "follow", short: Some(b'f'), arg_kind: OptArgKind::Optional, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "retry", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "sleep-interval", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "max-unchanged-stats", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "pid", short: None, arg_kind: OptArgKind::Required, val: 258 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum FollowMode {
    None,
    Descriptor,
    Name,
}

#[derive(Clone, Copy)]
enum TailMode {
    LastLines(u64),
    FromLine(u64),
    LastBytes(u64),
    FromByte(u64),
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Print the last 10 lines of each FILE to standard output.\n",
            "With more than one FILE, precede each with a header giving the file name.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -c, --bytes=[+]NUM\n",
            "         output the last NUM bytes;\n",
            "         or use -c +NUM to output starting with byte NUM of each file\n",
            "      --debug\n",
            "         indicate which --follow implementation is used\n",
            "  -f, --follow[={name|descriptor}]\n",
            "         output appended data as the file grows;\n",
            "         an absent option argument means 'descriptor'\n",
            "  -F\n",
            "         same as --follow=name --retry\n",
            "  -n, --lines=[+]NUM\n",
            "         output the last NUM lines, instead of the last 10;\n",
            "         or use -n +NUM to skip NUM-1 lines at the start\n",
            "      --max-unchanged-stats=N\n",
            "         with --follow=name, reopen a FILE which has not\n",
            "         changed size after N (default 5) iterations\n",
            "         to see if it has been unlinked or renamed\n",
            "         (this is the usual case of rotated log files);\n",
            "         with inotify, this option is rarely useful\n",
            "      --pid=PID\n",
            "         with -f, exit after PID no longer exists;\n",
            "         can be repeated to watch multiple processes\n",
            "  -q, --quiet, --silent\n",
            "         never output headers giving file names\n",
            "      --retry\n",
            "         keep trying to open a file if it is inaccessible\n",
            "  -s, --sleep-interval=N\n",
            "         with -f, sleep for approximately N seconds\n",
            "         (default 1.0) between iterations;\n",
            "         with inotify and --pid=P,\n",
            "         check process P at least once every N seconds\n",
            "  -v, --verbose\n",
            "         always output headers giving file names\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nNUM may have a multiplier suffix:\n",
            "b 512, kB 1000, K 1024, MB 1000*1000, M 1024*1024,\n",
            "GB 1000*1000*1000, G 1024*1024*1024, and so on for T, P, E, Z, Y, R, Q.\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n",
            "With --follow (-f), tail defaults to following the file descriptor, which\n",
            "means that even if a tail'ed file is renamed, tail will continue to track\n",
            "its end.  This default behavior is not desirable when you really want to\n",
            "track the actual name of the file, not the file descriptor (e.g., log\n",
            "rotation).  Use --follow=name in that case.  That causes tail to track the\n",
            "named file in a way that accommodates renaming, removal and creation.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "tail");
    out
}

fn parse_tail_count(raw: &[u8]) -> Result<(u64, bool), SizeError> {
    let (from_start, rest) = if let Some(s) = raw.strip_prefix(b"+") {
        (true, s)
    } else if let Some(s) = raw.strip_prefix(b"-") {
        (false, s)
    } else {
        (false, raw)
    };
    let v = parse_unsigned_with_suffix(rest, b"bBkKMGTPEZYRQ", false)?;
    Ok((v.min(u64::MAX as u128) as u64, from_start))
}

fn tail_slice(data: &[u8], mode: TailMode, delim: u8) -> &[u8] {
    match mode {
        TailMode::LastBytes(n) => {
            let keep = (n as usize).min(data.len());
            &data[data.len() - keep..]
        }
        TailMode::FromByte(k) => {
            let skip = (k.saturating_sub(1) as usize).min(data.len());
            &data[skip..]
        }
        TailMode::LastLines(n) => {
            if n == 0 || data.is_empty() {
                return b"";
            }
            let mut end = data.len();
            if data[end - 1] == delim {
                end -= 1;
            }
            let mut seen = 0u64;
            for i in (0..end).rev() {
                if data[i] == delim {
                    seen += 1;
                    if seen == n {
                        return &data[i + 1..];
                    }
                }
            }
            data
        }
        TailMode::FromLine(k) => {
            if k <= 1 {
                return data;
            }
            let mut lines_skipped = 1u64;
            for (i, &b) in data.iter().enumerate() {
                if b == delim {
                    lines_skipped += 1;
                    if lines_skipped == k {
                        return &data[i + 1..];
                    }
                }
            }
            b""
        }
    }
}

fn parse_sleep_interval(raw: &[u8]) -> Option<(u64, u32)> {
    let s = core::str::from_utf8(raw).ok()?;
    let mut num_str = s.trim();
    let mult = match num_str.as_bytes().last().copied() {
        Some(b's') => { num_str = &num_str[..num_str.len() - 1]; 1u64 }
        Some(b'm') => { num_str = &num_str[..num_str.len() - 1]; 60u64 }
        Some(b'h') => { num_str = &num_str[..num_str.len() - 1]; 3600u64 }
        Some(b'd') => { num_str = &num_str[..num_str.len() - 1]; 86400u64 }
        _ => 1u64,
    };
    if num_str.is_empty() || num_str.starts_with('-') {
        return None;
    }
    let (int_p, frac_p) = match num_str.split_once('.') {
        Some((a, b)) => (a, b),
        None => (num_str, ""),
    };
    if int_p.is_empty() && frac_p.is_empty() {
        return None;
    }
    let int_val = if int_p.is_empty() { 0u64 } else { int_p.parse::<u64>().ok()? };
    let mut frac_ns = 0u64;
    let mut scale = 100_000_000u64;
    for &b in frac_p.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        if scale > 0 {
            frac_ns += u64::from(b - b'0') * scale;
            scale /= 10;
        }
    }
    let total_ns = int_val.checked_mul(mult)?.checked_mul(1_000_000_000)?.saturating_add(frac_ns.saturating_mul(mult));
    Some((total_ns / 1_000_000_000, (total_ns % 1_000_000_000) as u32))
}

fn reverse_lines(data: &[u8], delim: u8) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == delim {
            spans.push((start, i + 1));
            start = i + 1;
        }
    }
    if start < data.len() {
        spans.push((start, data.len()));
    }
    let mut rev = Vec::with_capacity(data.len());
    for &(s, e) in spans.iter().rev() {
        rev.extend_from_slice(&data[s..e]);
    }
    rev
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

    let mut mode = TailMode::LastLines(10);
    let mut count_specified = false;
    let mut header_mode: Option<bool> = None;
    let mut delim = b'\n';
    let mut reverse = false;
    let mut follow = FollowMode::None;
    let mut retry = false;
    let mut sleep_secs = 1u64;
    let mut sleep_nsecs = 0u32;
    let mut max_unchanged = 5u64;
    let mut pids: Vec<i32> = Vec::new();
    let mut debug = false;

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
                let text = format_version(
                    "tail",
                    &["Paul Rubin", "David MacKenzie", "Ian Lance Taylor", "Jim Meyering"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'c' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_tail_count(raw) {
                        Ok((n, true)) => {
                            mode = TailMode::FromByte(n);
                            count_specified = true;
                        }
                        Ok((n, false)) => {
                            mode = TailMode::LastBytes(n);
                            count_specified = true;
                        }
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid number of bytes: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'n' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_tail_count(raw) {
                        Ok((n, true)) => {
                            mode = TailMode::FromLine(n);
                            count_specified = true;
                        }
                        Ok((n, false)) => {
                            mode = TailMode::LastLines(n);
                            count_specified = true;
                        }
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid number of lines: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'q' as i32 => header_mode = Some(false),
                x if x == b'v' as i32 => header_mode = Some(true),
                x if x == b'z' as i32 => delim = 0,
                x if x == b'r' as i32 => reverse = true,
                x if x == b'f' as i32 => match arg {
                    None | Some(b"descriptor") => follow = FollowMode::Descriptor,
                    Some(b"name") => follow = FollowMode::Name,
                    Some(other) => {
                        let mut msg = Vec::from(&b"invalid argument "[..]);
                        msg.extend_from_slice(&quote_locale(other, locale));
                        msg.extend_from_slice(b" for '--follow'");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                },
                x if x == b'F' as i32 => {
                    follow = FollowMode::Name;
                    retry = true;
                }
                x if x == b's' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some((s, ns)) = parse_sleep_interval(raw) else {
                        let mut msg = Vec::from(&b"invalid number of seconds: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    sleep_secs = s;
                    sleep_nsecs = ns;
                }
                256 => retry = true,
                257 => {
                    let raw = arg.unwrap_or_default();
                    let Some(n) = core::str::from_utf8(raw).ok().and_then(|s| s.parse::<u64>().ok()) else {
                        let mut msg = Vec::from(&b"invalid maximum number of unchanged stats between opens: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    max_unchanged = n;
                }
                258 => {
                    let raw = arg.unwrap_or_default();
                    let Some(pid) = core::str::from_utf8(raw).ok().and_then(|s| s.parse::<i32>().ok()).filter(|&p| p > 0) else {
                        let mut msg = Vec::from(&b"invalid PID: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    pids.push(pid);
                }
                259 => debug = true,
                _ => {}
            },
        }
    }

    if reverse && !count_specified {
        mode = TailMode::FromLine(1);
    }

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };
    let show_headers = header_mode.unwrap_or(files.len() > 1);
    let mut out = Vec::new();
    let mut ok = true;
    let mut printed_any = false;
    let mut tracked: Vec<(&[u8], usize, u64, u64, u64)> = Vec::new();

    for &file in &files {
        if follow == FollowMode::None
            && !reverse
            && matches!(mode, TailMode::FromByte(_) | TailMode::FromLine(_))
        {
            let mut reader = match InputReader::open(file, sys) {
                Ok(r) => r,
                Err(errno) => {
                    let label = if file == b"-" { b"standard input".as_slice() } else { file };
                    let mut msg = Vec::from(&b"cannot open "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(label, locale));
                    msg.extend_from_slice(b" for reading");
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
            };
            if show_headers {
                if !out.is_empty() {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        reader.close(sys);
                        return code;
                    }
                    out.clear();
                }
                let mut hdr = Vec::new();
                if printed_any {
                    hdr.push(b'\n');
                }
                let disp = if file == b"-" { b"standard input".as_slice() } else { file };
                hdr.extend_from_slice(b"==> ");
                hdr.extend_from_slice(disp);
                hdr.extend_from_slice(b" <==\n");
                if let Err(code) = write_stdout_checked(sys, program_name, &hdr, 1) {
                    reader.close(sys);
                    return code;
                }
            }
            printed_any = true;
            let is_bytes = matches!(mode, TailMode::FromByte(_));
            let mut skip_rem = match mode {
                TailMode::FromByte(k) | TailMode::FromLine(k) => k.saturating_sub(1),
                _ => 0,
            };
            let mut chunk = [0u8; 8192];
            loop {
                match reader.read_chunk(&mut chunk, sys) {
                    Ok(0) => break,
                    Ok(n) => {
                        let slice = &chunk[..n];
                        let emit_from = if skip_rem == 0 {
                            0
                        } else if is_bytes {
                            if skip_rem >= slice.len() as u64 {
                                skip_rem -= slice.len() as u64;
                                slice.len()
                            } else {
                                let start = skip_rem as usize;
                                skip_rem = 0;
                                start
                            }
                        } else {
                            let mut idx = 0usize;
                            while idx < slice.len() && skip_rem > 0 {
                                if slice[idx] == delim {
                                    skip_rem -= 1;
                                }
                                idx += 1;
                            }
                            idx
                        };
                        if emit_from < slice.len() {
                            if let Err(code) =
                                write_stdout_checked(sys, program_name, &slice[emit_from..], 1)
                            {
                                reader.close(sys);
                                return code;
                            }
                        }
                    }
                    Err(errno) => {
                        let label = if file == b"-" { b"standard input".as_slice() } else { file };
                        let mut msg = Vec::from(&b"error reading "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(label, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        ok = false;
                        break;
                    }
                }
            }
            reader.close(sys);
            continue;
        }
        let data = match read_input_or_stdin(file, sys) {
            Ok(d) => d,
            Err(errno) => {
                let label = if file == b"-" { b"standard input".as_slice() } else { file };
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(label, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                if follow != FollowMode::None && retry && file != b"-" {
                    tracked.push((file, 0, 0, 0, 0));
                }
                continue;
            }
        };
        if show_headers {
            if printed_any {
                out.push(b'\n');
            }
            let disp = if file == b"-" { b"standard input".as_slice() } else { file };
            out.extend_from_slice(b"==> ");
            out.extend_from_slice(disp);
            out.extend_from_slice(b" <==\n");
        }
        printed_any = true;
        let slice = tail_slice(&data, mode, delim);
        if reverse {
            out.extend_from_slice(&reverse_lines(slice, delim));
        } else {
            out.extend_from_slice(slice);
        }
        if follow != FollowMode::None && file != b"-" {
            let (dev, ino) = sys.stat(file, true).map(|st| (st.dev, st.ino)).unwrap_or((0, 0));
            tracked.push((file, data.len(), dev, ino, 0));
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }

    if follow != FollowMode::None && !tracked.is_empty() {
        if debug {
            emit_stderr(sys, b"tail: using notification-free polling mode\n");
        }
        let mut last_idx: Option<usize> = if tracked.len() == 1 { Some(0) } else { None };
        loop {
            if !pids.is_empty() && !pids.iter().any(|&p| sys.process_exists(p)) {
                break;
            }
            if sys.nanosleep(sleep_secs, sleep_nsecs).is_err() {
                break;
            }
            if !pids.is_empty() && !pids.iter().any(|&p| sys.process_exists(p)) {
                break;
            }
            for (idx, entry) in tracked.iter_mut().enumerate() {
                let (path, offset, dev, ino, unchanged) = entry;
                let Ok(st) = sys.stat(path, true) else {
                    *unchanged += 1;
                    continue;
                };
                let cur_len = st.size.max(0) as usize;
                let rotated = follow == FollowMode::Name
                    && (st.dev != *dev || st.ino != *ino || cur_len < *offset
                        || (max_unchanged > 0 && *unchanged >= max_unchanged));
                if rotated && (st.dev != *dev || st.ino != *ino || cur_len < *offset) {
                    *offset = 0;
                    *dev = st.dev;
                    *ino = st.ino;
                    *unchanged = 0;
                }
                if cur_len > *offset {
                    if let Ok(data) = sys.read_file(path) {
                        let start = (*offset).min(data.len());
                        if start < data.len() {
                            let mut chunk = Vec::new();
                            if show_headers && last_idx != Some(idx) {
                                chunk.extend_from_slice(b"\n==> ");
                                chunk.extend_from_slice(path);
                                chunk.extend_from_slice(b" <==\n");
                                last_idx = Some(idx);
                            }
                            chunk.extend_from_slice(&data[start..]);
                            if let Err(code) = write_stdout_checked(sys, program_name, &chunk, 1) {
                                return code;
                            }
                            *offset = data.len();
                            *unchanged = 0;
                            continue;
                        }
                    }
                }
                *unchanged += 1;
            }
        }
    }

    i32::from(!ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn tail_reverse_posix_and_follow_pid_exit() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/t.txt".to_vec(), b"one\ntwo\nthree\n".to_vec());
        assert_eq!(run(b"tail", &[b"-r", b"/tmp/t.txt"], &mut sys), 0);
        assert_eq!(sys.stdout, b"three\ntwo\none\n");

        let mut sys2 = MockSys::default();
        sys2.files.insert(b"/tmp/t.txt".to_vec(), b"one\ntwo\nthree\n".to_vec());
        assert_eq!(run(b"tail", &[b"-r", b"-n", b"2", b"/tmp/t.txt"], &mut sys2), 0);
        assert_eq!(sys2.stdout, b"three\ntwo\n");

        let mut sys3 = MockSys::default();
        sys3.live_pids = Some(Vec::new());
        sys3.files.insert(b"/tmp/t.txt".to_vec(), b"a\nb\n".to_vec());
        assert_eq!(
            run(b"tail", &[b"-f", b"-s", b"0.01", b"--pid=999999", b"--debug", b"/tmp/t.txt"], &mut sys3),
            0
        );
        assert_eq!(sys3.stdout, b"a\nb\n");

        let mut sys4 = MockSys::default();
        assert_eq!(run(b"tail", &[b"--follow=bogus"], &mut sys4), 1);
    }
}
