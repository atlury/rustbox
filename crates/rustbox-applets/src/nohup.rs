// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_error, format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const POSIX_NOHUP_FAILURE: i32 = 127;
const EXIT_CANCELED: i32 = 125;

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " COMMAND [ARG]...\n",
            "  or:  ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION\n",
            "Run COMMAND, ignoring hangup signals.\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nIf standard input is a terminal, redirect it from an unreadable file.\n",
            "If standard output is a terminal, append output to 'nohup.out' if possible,\n",
            "'$HOME/nohup.out' otherwise.\n",
            "If standard error is a terminal, redirect it to standard output.\n",
            "To save output to FILE, use '",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" COMMAND > FILE'.\n");
    append_usage_builtin_warning(&mut out, "nohup");
    out.extend_from_slice(
        concat!(
            "\nExit status:\n",
            "  125  if the nohup command itself fails\n",
            "  126  if COMMAND is found but cannot be invoked\n",
            "  127  if COMMAND cannot be found\n",
            "  -    the exit status of COMMAND otherwise\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "nohup");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let exit_internal_failure = if is_posixly_correct(sys) {
        POSIX_NOHUP_FAILURE
    } else {
        EXIT_CANCELED
    };
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &[],
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return exit_internal_failure;
        }
    };

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, exit_internal_failure) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("nohup", &["Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, exit_internal_failure) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { .. } => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return exit_internal_failure;
    }

    let ignoring_input = sys.is_tty(0);
    let redirecting_stdout = sys.is_tty(1);
    let stdout_is_closed = !redirecting_stdout && sys.fstat_fd(1).is_err();
    let redirecting_stderr = sys.is_tty(2);

    if ignoring_input {
        if let Ok(fd) = sys.open_file_read(b"/dev/null") {
            let _ = sys.dup2_fd(fd, 0);
            if fd > 2 {
                let _ = sys.close_fd(fd);
            }
        }
        if !redirecting_stdout && !redirecting_stderr {
            emit_stderr(sys, &format_error(program_name, None, b"ignoring input"));
        }
    }

    if redirecting_stdout || (redirecting_stderr && stdout_is_closed) {
        let out_res = match sys.open_nohup_out(b"nohup.out") {
            Ok(fd) => Ok((fd, b"nohup.out".to_vec())),
            Err(e1) => {
                if let Some(home) = sys.env_var(b"HOME") {
                    let mut p = home;
                    if !p.ends_with(b"/") {
                        p.push(b'/');
                    }
                    p.extend_from_slice(b"nohup.out");
                    match sys.open_nohup_out(&p) {
                        Ok(fd) => Ok((fd, p)),
                        Err(e2) => Err((e1, Some((p, e2)))),
                    }
                } else {
                    Err((e1, None))
                }
            }
        };
        match out_res {
            Ok((out_fd, path_used)) => {
                if redirecting_stdout {
                    let _ = sys.dup2_fd(out_fd, 1);
                }
                let mut notice = if ignoring_input {
                    Vec::from(&b"ignoring input and appending output to "[..])
                } else {
                    Vec::from(&b"appending output to "[..])
                };
                notice.extend_from_slice(&quote_shell_escape_always(&path_used, locale));
                emit_stderr(sys, &format_error(program_name, None, &notice));
                if redirecting_stderr {
                    let _ = sys.dup2_fd(out_fd, 2);
                }
                if out_fd > 2 {
                    let _ = sys.close_fd(out_fd);
                }
            }
            Err((e1, second)) => {
                emit_stderr(sys, &format_error(program_name, Some(e1), b"failed to open 'nohup.out'"));
                if let Some((p, e2)) = second {
                    let mut msg = Vec::from(&b"failed to open "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(&p, locale));
                    emit_stderr(sys, &format_error(program_name, Some(e2), &msg));
                }
                return exit_internal_failure;
            }
        }
    } else if redirecting_stderr {
        let msg = if ignoring_input {
            b"ignoring input and redirecting standard error to standard output".as_slice()
        } else {
            b"redirecting standard error to standard output".as_slice()
        };
        emit_stderr(sys, &format_error(program_name, None, msg));
        let _ = sys.dup2_fd(1, 2);
    }

    sys.ignore_signal(1); // SIGHUP
    if sys.take_stderr_error() {
        return exit_internal_failure;
    }
    let cmd = parsed.operands[0];
    let errno = sys.execvp(cmd, &parsed.operands);
    let mut msg = Vec::from(&b"failed to run command "[..]);
    msg.extend_from_slice(&quote_shell_escape_always(cmd, locale));
    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
    if errno == 2 { 127 } else { 126 }
}
