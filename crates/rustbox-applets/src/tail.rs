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
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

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
    let mut header_mode: Option<bool> = None;
    let mut delim = b'\n';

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
                        Ok((n, true)) => mode = TailMode::FromByte(n),
                        Ok((n, false)) => mode = TailMode::LastBytes(n),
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
                        Ok((n, true)) => mode = TailMode::FromLine(n),
                        Ok((n, false)) => mode = TailMode::LastLines(n),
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
                _ => {}
            },
        }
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

    for file in files {
        let data = match read_input_or_stdin(file, sys) {
            Ok(d) => d,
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
            if printed_any {
                out.push(b'\n');
            }
            let disp = if file == b"-" { b"standard input".as_slice() } else { file };
            out.extend_from_slice(b"==> ");
            out.extend_from_slice(disp);
            out.extend_from_slice(b" <==\n");
        }
        printed_any = true;
        out.extend_from_slice(tail_slice(&data, mode, delim));
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
