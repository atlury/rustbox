// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape;
use rustbox_core::signal::{SIGINT, SIGPIPE};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const EPIPE: i32 = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputError {
    Sigpipe,
    Warn,
    WarnNoPipe,
    Exit,
    ExitNoPipe,
}

const OUTPUT_ERROR_MAP: [(&[u8], OutputError); 4] = [
    (b"warn", OutputError::Warn),
    (b"warn-nopipe", OutputError::WarnNoPipe),
    (b"exit", OutputError::Exit),
    (b"exit-nopipe", OutputError::ExitNoPipe),
];

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "append", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "ignore-interrupts", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "output-error", short: Some(b'p'), arg_kind: OptArgKind::Optional, val: b'p' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Copy standard input to each FILE, and also to standard output.\n\n",
            "  -a, --append\n",
            "         append to the given FILEs, do not overwrite\n",
            "  -i, --ignore-interrupts\n",
            "         ignore interrupt signals\n",
            "  -p\n",
            "         operate in a more appropriate MODE with pipes\n",
            "      --output-error[=MODE]\n",
            "         set behavior on write error.  See MODE below\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nMODE determines behavior with write errors on the outputs:\n",
            "  warn           diagnose errors writing to any output\n",
            "  warn-nopipe    diagnose errors writing to any output not a pipe\n",
            "  exit           exit on error writing to any output\n",
            "  exit-nopipe    exit on error writing to any output not a pipe\n",
            "The default MODE for the -p option is 'warn-nopipe'.\n",
            "With \"nopipe\" MODEs, exit immediately if all outputs become broken pipes.\n",
            "The default operation when --output-error is not specified, is to\n",
            "exit immediately on error writing to a pipe, and diagnose errors\n",
            "writing to non pipe outputs.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "tee");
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

    let mut append = false;
    let mut ignore_interrupts = false;
    let mut output_error = OutputError::Sigpipe;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'a' as i32 => append = true,
            OptEvent::Option { val, .. } if val == b'i' as i32 => ignore_interrupts = true,
            OptEvent::Option { val, arg } if val == b'p' as i32 => {
                if let Some(mode_arg) = arg {
                    match argmatch(mode_arg, &OUTPUT_ERROR_MAP) {
                        Ok(m) => output_error = m,
                        Err(e) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--output-error",
                                    mode_arg,
                                    &OUTPUT_ERROR_MAP,
                                    e,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                } else {
                    output_error = OutputError::WarnNoPipe;
                }
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version(
                    "tee",
                    &["Mike Parker", "Richard M. Stallman", "David MacKenzie"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if ignore_interrupts {
        sys.ignore_signal(SIGINT);
    }
    if output_error != OutputError::Sigpipe {
        sys.ignore_signal(SIGPIPE);
    }

    let exit_on_error = matches!(output_error, OutputError::Exit | OutputError::ExitNoPipe);
    let mut fds: Vec<Option<i32>> = Vec::with_capacity(parsed.operands.len() + 1);
    fds.push(Some(1));
    let mut active_outputs = 1usize;
    let mut ok = true;

    for &file in &parsed.operands {
        match sys.open_write_target(file, append) {
            Ok(fd) => {
                fds.push(Some(fd));
                active_outputs += 1;
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(file, locale)),
                );
                fds.push(None);
                ok = false;
                if exit_on_error {
                    for fd in fds.iter().skip(1).flatten() {
                        let _ = sys.close_fd(*fd);
                    }
                    return 1;
                }
            }
        }
    }

    let pipe_check = output_error != OutputError::Sigpipe;
    let is_pollable_fd = |fd: i32, sys: &dyn Sys| -> bool {
        if let Ok(st) = sys.fstat_fd(fd) {
            let kind = st.mode & 0o170000;
            kind == 0o010000 || kind == 0o140000 // FIFO/pipe or socket
        } else {
            false
        }
    };
    let mut out_pollable: Vec<bool> = Vec::with_capacity(fds.len());
    for &opt_fd in &fds {
        out_pollable.push(pipe_check && opt_fd.is_some_and(|fd| is_pollable_fd(fd, sys)));
    }

    let mut buf = [0u8; 8192];
    while active_outputs > 0 {
        if pipe_check {
            if let Some(first_out) = fds.iter().position(|f| f.is_some()) {
                if out_pollable[first_out] {
                    let out_fd = fds[first_out].unwrap();
                    let mut pfds = [(0i32, 1i16, 0i16), (out_fd, 0i16, 0i16)];
                    if sys.net_poll_fds(&mut pfds, -1).is_ok() && (pfds[1].2 & (8 | 16)) != 0 {
                        let report = matches!(output_error, OutputError::Exit | OutputError::Warn);
                        if report {
                            let name = if first_out == 0 {
                                Vec::from(&b"standard output"[..])
                            } else {
                                quote_shell_escape(parsed.operands[first_out - 1], locale)
                            };
                            emit_stderr(sys, &format_error(program_name, Some(EPIPE), &name));
                            ok = false;
                        }
                        if first_out > 0 {
                            let _ = sys.close_fd(out_fd);
                        }
                        fds[first_out] = None;
                        active_outputs -= 1;
                        if exit_on_error && report {
                            for fd_close in fds.iter().skip(1).flatten() {
                                let _ = sys.close_fd(*fd_close);
                            }
                            return 1;
                        }
                        continue;
                    }
                }
            }
        }
        let n = match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                ok = false;
                break;
            }
        };
        let chunk = &buf[..n];
        let mut i = 0usize;
        while i < fds.len() {
            if let Some(fd) = fds[i] {
                let res = if i == 0 {
                    sys.write_stdout(chunk)
                } else {
                    sys.write_fd(fd, chunk)
                };
                if let Err(errno) = res {
                    let report = errno != EPIPE
                        || matches!(output_error, OutputError::Exit | OutputError::Warn);
                    if report {
                        let name = if i == 0 {
                            Vec::from(&b"standard output"[..])
                        } else {
                            quote_shell_escape(parsed.operands[i - 1], locale)
                        };
                        emit_stderr(sys, &format_error(program_name, Some(errno), &name));
                        ok = false;
                    }
                    fds[i] = None;
                    active_outputs -= 1;
                    if exit_on_error && report {
                        for fd_close in fds.iter().skip(1).flatten() {
                            let _ = sys.close_fd(*fd_close);
                        }
                        return 1;
                    }
                }
            }
            i += 1;
        }
    }

    for (idx, maybe_fd) in fds.into_iter().enumerate().skip(1) {
        if let Some(fd) = maybe_fd {
            if let Err(errno) = sys.close_fd(fd) {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        Some(errno),
                        &quote_shell_escape(parsed.operands[idx - 1], locale),
                    ),
                );
                ok = false;
            }
        }
    }
    let _ = sys.close_fd(0);
    if ok { 0 } else { 1 }
}
