// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_s32_or_err};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec { long: "silent", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "logical", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "no-pause", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "print-over", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "clean-print", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "exit-on-eof", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "squeeze", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "plain", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "lines", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("more");
    format!(
        "\nUsage:\n {prog} [options] <file>...\n\n\
         Display the contents of a file in a terminal.\n\n\
         Options:\n \
         -d, --silent          display help instead of ringing bell\n \
         -f, --logical         count logical rather than screen lines\n \
         -l, --no-pause        suppress pause after form feed\n \
         -c, --print-over      do not scroll, display text and clean line ends\n \
         -p, --clean-print     do not scroll, clean screen and display text\n \
         -e, --exit-on-eof     exit on end-of-file\n \
         -s, --squeeze         squeeze multiple blank lines into one\n \
         -u, --plain           suppress underlining and bold\n \
         -n, --lines <number>  the number of lines per screenful\n \
         -<number>             same as --lines\n \
         +<number>             display file beginning from line number\n \
         +/<pattern>           display file beginning from pattern match\n\n \
         -h, --help            display this help\n \
         -V, --version         display version\n\n\
         For more details see more(1).\n",
        prog = prog
    )
    .into_bytes()
}

fn normalize_args(args: &[&[u8]]) -> (Vec<Vec<u8>>, usize, Option<Vec<u8>>) {
    let mut normalized = Vec::new();
    let mut start_line = 0usize;
    let mut start_pattern = None;
    let mut end_opts = false;

    for &arg in args {
        if !end_opts && arg == b"--" {
            end_opts = true;
            normalized.push(arg.to_vec());
            continue;
        }
        if !end_opts && arg.starts_with(b"-") && arg.len() > 1 && arg[1].is_ascii_digit() {
            normalized.push(b"-n".to_vec());
            normalized.push(arg[1..].to_vec());
            continue;
        }
        if !end_opts && arg.starts_with(b"+") && arg.len() > 1 {
            if let Some(pat) = arg.strip_prefix(b"+/") {
                start_pattern = Some(pat.to_vec());
                continue;
            }
            if arg[1..].iter().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = core::str::from_utf8(&arg[1..]).unwrap_or("0").parse::<usize>() {
                    start_line = n;
                }
                continue;
            }
        }
        normalized.push(arg.to_vec());
    }
    (normalized, start_line, start_pattern)
}

fn copy_fd(sys: &mut dyn Sys, fd: i32, program_name: &[u8]) -> Result<(), i32> {
    let mut buf = [0u8; 4096];
    loop {
        let n = sys.read_fd(fd, &mut buf).map_err(|_| 1)?;
        if n == 0 {
            break;
        }
        write_stdout_checked(sys, program_name, &buf[..n], 1)?;
    }
    Ok(())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (norm_storage, _start_line, _start_pat) = normalize_args(args);
    let norm_refs: Vec<&[u8]> = norm_storage.iter().map(|v| v.as_slice()).collect();

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        &norm_refs,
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

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let h = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &h, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let v = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &v, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val: 110, arg: Some(a) } => {
                match parse_ul_s32_or_err(program_name, a, b"argument error") {
                    Ok(v) if v >= 1 => {}
                    Ok(_) => {
                        emit_stderr(sys, b"more: argument error\n");
                        return 1;
                    }
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            _ => {}
        }
    }

    let no_tty_in = !sys.is_tty(0);
    let mut print_banner = parsed.operands.len() > 1;
    let mut status = 0;

    if no_tty_in {
        let mut buf = [0u8; 4096];
        loop {
            match sys.read_stdin(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(c) = write_stdout_checked(sys, program_name, &buf[..n], 1) {
                        return c;
                    }
                }
                Err(_) => break,
            }
        }
        print_banner = true;
    }

    for &file in &parsed.operands {
        match sys.stat(file, true) {
            Ok(st) if (st.mode & 0o170000) == 0o040000 => {
                let msg = format!("\n*** {}: directory ***\n\n", String::from_utf8_lossy(file));
                if let Err(c) = write_stdout_checked(sys, program_name, msg.as_bytes(), 1) {
                    return c;
                }
                continue;
            }
            _ => {}
        }
        let fd = match sys.open_file_read(file) {
            Ok(f) => f,
            Err(e) => {
                let mut m = Vec::from(&b"cannot open "[..]);
                m.extend_from_slice(file);
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                status = 1;
                continue;
            }
        };
        if print_banner {
            let banner = format!("::::::::::::::\n{}\n::::::::::::::\n", String::from_utf8_lossy(file));
            if let Err(c) = write_stdout_checked(sys, program_name, banner.as_bytes(), 1) {
                let _ = sys.close_fd(fd);
                return c;
            }
        }
        let res = copy_fd(sys, fd, program_name);
        let _ = sys.close_fd(fd);
        if let Err(c) = res {
            return c;
        }
    }

    status
}
