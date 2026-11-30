// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const PRESUME_INPUT_PIPE_VAL: i32 = 256;
const DEFAULT_NUMBER: u64 = 10;

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "-presume-input-pipe", short: None, arg_kind: OptArgKind::None, val: PRESUME_INPUT_PIPE_VAL },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: b'2' as i32 },
    OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::None, val: b'4' as i32 },
    OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::None, val: b'5' as i32 },
    OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::None, val: b'6' as i32 },
    OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::None, val: b'7' as i32 },
    OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::None, val: b'8' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderMode {
    MultipleFiles,
    Always,
    Never,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Print the first 10 lines of each FILE to standard output.\n",
            "With more than one FILE, precede each with a header giving the file name.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -c, --bytes=[-]NUM\n",
            "         print the first NUM bytes of each file;\n",
            "         with the leading '-', print all but the last NUM bytes of each file\n",
            "  -n, --lines=[-]NUM\n",
            "         print the first NUM lines instead of the first 10;\n",
            "         with the leading '-', print all but the last NUM lines of each file\n",
            "  -q, --quiet, --silent\n",
            "         never print headers giving file names\n",
            "  -v, --verbose\n",
            "         always print headers giving file names\n",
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
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "head");
    out
}

fn parse_head_num(
    program_name: &[u8],
    raw: &[u8],
    count_lines: bool,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<u64, i32> {
    match parse_unsigned_with_suffix(raw, b"bkKmMGTPEZYRQ", true) {
        Ok(v) => Ok(u64::try_from(v).unwrap_or(u64::MAX)),
        Err(SizeError::Overflow) => Ok(u64::MAX),
        Err(SizeError::Invalid) => {
            let label = if count_lines {
                b"invalid number of lines: ".as_slice()
            } else {
                b"invalid number of bytes: ".as_slice()
            };
            let mut msg = Vec::from(label);
            msg.extend_from_slice(&quote_locale(raw, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            Err(1)
        }
    }
}

fn read_fd_all(fd: i32, sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let mut data = Vec::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = if fd == 0 {
            sys.read_stdin(&mut buf)?
        } else {
            sys.read_fd(fd, &mut buf)?
        };
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    Ok(data)
}

fn head_bytes(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    n_bytes: u64,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut rem = n_bytes;
    let mut buf = [0u8; 8192];
    while rem > 0 {
        let want = usize::try_from(rem).unwrap_or(buf.len()).min(buf.len());
        let res = if fd == 0 {
            sys.read_stdin(&mut buf[..want])
        } else {
            sys.read_fd(fd, &mut buf[..want])
        };
        let n_read = match res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let mut msg = Vec::from(&b"error reading "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return Ok(false);
            }
        };
        rem -= n_read as u64;
        write_stdout_checked(sys, program_name, &buf[..n_read], 1)?;
    }
    Ok(true)
}

fn head_lines(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    mut lines_left: u64,
    delim: u8,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut buf = [0u8; 8192];
    while lines_left > 0 {
        let res = if fd == 0 {
            sys.read_stdin(&mut buf)
        } else {
            sys.read_fd(fd, &mut buf)
        };
        let n_read = match res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let mut msg = Vec::from(&b"error reading "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return Ok(false);
            }
        };
        let mut to_write = 0usize;
        while to_write < n_read {
            let b = buf[to_write];
            to_write += 1;
            if b == delim {
                lines_left -= 1;
                if lines_left == 0 {
                    let past = (n_read - to_write) as i64;
                    if past > 0 {
                        if let Ok(cur) = sys.lseek_cur(fd) {
                            let _ = sys.lseek_set(fd, cur - past);
                        }
                    }
                    break;
                }
            }
        }
        write_stdout_checked(sys, program_name, &buf[..to_write], 1)?;
    }
    Ok(true)
}

fn elide_tail_bytes(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    n_elide: u64,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let data = match read_fd_all(fd, sys) {
        Ok(d) => d,
        Err(e) => {
            let mut msg = Vec::from(&b"error reading "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
            emit_stderr(sys, &format_error(program_name, Some(e), &msg));
            return Ok(false);
        }
    };
    let len = data.len() as u64;
    let keep = usize::try_from(len.saturating_sub(n_elide)).unwrap_or(0);
    if keep > 0 {
        write_stdout_checked(sys, program_name, &data[..keep], 1)?;
    }
    Ok(true)
}

fn elide_tail_lines(
    fd: i32,
    pretty: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    n_elide: u64,
    delim: u8,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let data = match read_fd_all(fd, sys) {
        Ok(d) => d,
        Err(e) => {
            let mut msg = Vec::from(&b"error reading "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
            emit_stderr(sys, &format_error(program_name, Some(e), &msg));
            return Ok(false);
        }
    };
    if data.is_empty() {
        return Ok(true);
    }
    if n_elide == 0 {
        write_stdout_checked(sys, program_name, &data, 1)?;
        return Ok(true);
    }
    let cut = compute_elide_lines_end(&data, n_elide, delim);
    if cut > 0 {
        write_stdout_checked(sys, program_name, &data[..cut], 1)?;
    }
    Ok(true)
}

fn compute_elide_lines_end(data: &[u8], n_elide: u64, delim: u8) -> usize {
    if n_elide == 0 {
        return data.len();
    }
    if data.is_empty() {
        return 0;
    }
    let mut ends: Vec<usize> = Vec::new();
    for (idx, &b) in data.iter().enumerate() {
        if b == delim {
            ends.push(idx + 1);
        }
    }
    if data[data.len() - 1] != delim {
        ends.push(data.len());
    }
    let total = ends.len() as u64;
    if total <= n_elide {
        0
    } else {
        ends[(total - n_elide - 1) as usize]
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut header_mode = HeaderMode::MultipleFiles;
    let mut count_lines = true;
    let mut elide_from_end = false;
    let mut n_units = DEFAULT_NUMBER;
    let mut delim = b'\n';
    let mut _presume_pipe = false;

    let mut work_args: Vec<&[u8]> = args.to_vec();
    let mut obsolete_raw: Option<Vec<u8>> = None;
    if !work_args.is_empty() && work_args[0].len() >= 2 && work_args[0][0] == b'-' && work_args[0][1].is_ascii_digit() {
        let a = work_args[0];
        let mut i = 1;
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        let mut digits = a[1..i].to_vec();
        let mut mult: Option<u8> = None;
        for &ch in &a[i..] {
            match ch {
                b'c' => {
                    count_lines = false;
                    mult = None;
                }
                b'b' | b'k' | b'm' => {
                    count_lines = false;
                    mult = Some(ch);
                }
                b'l' => count_lines = true,
                b'q' => header_mode = HeaderMode::Never,
                b'v' => header_mode = HeaderMode::Always,
                b'z' => delim = 0,
                other => {
                    let msg = alloc::format!("invalid trailing option -- {}", other as char);
                    let mut full = format_error(program_name, None, msg.as_bytes());
                    append_try_help(&mut full, program_name);
                    emit_stderr(sys, &full);
                    return 1;
                }
            }
        }
        if let Some(m) = mult {
            digits.push(m);
        }
        obsolete_raw = Some(digits);
        work_args.remove(0);
    }

    if let Some(raw) = obsolete_raw {
        match parse_head_num(program_name, &raw, count_lines, locale, sys) {
            Ok(v) => n_units = v,
            Err(code) => return code,
        }
    }

    let mut specs_vec = vec![
        OptSpec { long: "bytes", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "-presume-input-pipe", short: None, arg_kind: OptArgKind::None, val: PRESUME_INPUT_PIPE_VAL },
        OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    ];
    for d in b'0'..=b'9' {
        specs_vec.push(OptSpec { long: "", short: Some(d), arg_kind: OptArgKind::None, val: d as i32 });
    }
    let _ = &SPECS;

    let parsed = match parse_getopt_long(
        program_name,
        &work_args,
        &specs_vec,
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
                let text = format_version("head", &["David MacKenzie", "Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'c' as i32 => {
                    count_lines = false;
                    let raw = arg.unwrap_or_default();
                    let unsigned = if let Some(rest) = raw.strip_prefix(b"-") {
                        elide_from_end = true;
                        rest
                    } else {
                        elide_from_end = false;
                        raw
                    };
                    match parse_head_num(program_name, unsigned, count_lines, locale, sys) {
                        Ok(v) => n_units = v,
                        Err(code) => return code,
                    }
                }
                x if x == b'n' as i32 => {
                    count_lines = true;
                    let raw = arg.unwrap_or_default();
                    let unsigned = if let Some(rest) = raw.strip_prefix(b"-") {
                        elide_from_end = true;
                        rest
                    } else {
                        elide_from_end = false;
                        raw
                    };
                    match parse_head_num(program_name, unsigned, count_lines, locale, sys) {
                        Ok(v) => n_units = v,
                        Err(code) => return code,
                    }
                }
                x if x == b'q' as i32 => header_mode = HeaderMode::Never,
                x if x == b'v' as i32 => header_mode = HeaderMode::Always,
                x if x == b'z' as i32 => delim = 0,
                PRESUME_INPUT_PIPE_VAL => _presume_pipe = true,
                d if (b'0' as i32..=b'9' as i32).contains(&d) => {
                    let msg = alloc::format!("invalid trailing option -- {}", d as u8 as char);
                    let mut full = format_error(program_name, None, msg.as_bytes());
                    append_try_help(&mut full, program_name);
                    emit_stderr(sys, &full);
                    return 1;
                }
                _ => {}
            },
        }
    }

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands
    };
    let print_headers =
        header_mode == HeaderMode::Always || (header_mode == HeaderMode::MultipleFiles && files.len() > 1);
    let mut first_file = true;
    let mut ok = true;

    for file in files {
        let is_stdin = file == b"-";
        let pretty = if is_stdin { b"standard input".as_slice() } else { file };
        let fd = if is_stdin {
            0
        } else {
            match sys.open_file_read(file) {
                Ok(fd) => fd,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot open "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                    msg.extend_from_slice(b" for reading");
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
            }
        };

        if print_headers {
            let mut hdr = Vec::new();
            if !first_file {
                hdr.push(b'\n');
            }
            hdr.extend_from_slice(b"==> ");
            hdr.extend_from_slice(&quote_shell_escape(pretty, locale));
            hdr.extend_from_slice(b" <==\n");
            first_file = false;
            if let Err(code) = write_stdout_checked(sys, program_name, &hdr, 1) {
                if !is_stdin {
                    let _ = sys.close_fd(fd);
                }
                return code;
            }
        }

        let res = if elide_from_end {
            if n_units == u64::MAX {
                Ok(true)
            } else if count_lines {
                elide_tail_lines(fd, pretty, program_name, locale, n_units, delim, sys)
            } else {
                elide_tail_bytes(fd, pretty, program_name, locale, n_units, sys)
            }
        } else if count_lines {
            head_lines(fd, pretty, program_name, locale, n_units, delim, sys)
        } else {
            head_bytes(fd, pretty, program_name, locale, n_units, sys)
        };

        let file_ok = match res {
            Ok(b) => b,
            Err(code) => {
                if !is_stdin {
                    let _ = sys.close_fd(fd);
                }
                return code;
            }
        };
        if !file_ok {
            ok = false;
        }
        if !is_stdin {
            if let Err(errno) = sys.close_fd(fd) {
                let mut msg = Vec::from(&b"failed to close "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(pretty, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
    }

    if ok { 0 } else { 1 }
}
