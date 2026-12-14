// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_error, format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::primitives::{Redirect, Sys, redirect};

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const POSIX_NOHUP_FAILURE: i32 = 127;
const EXIT_CANCELED: i32 = 125;

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name);
    out.extend_from_slice(concat!(" COMMAND [ARG]...\n", "  or:  ",).as_bytes());
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(" OPTION\n", "Run COMMAND, ignoring hangup signals.\n\n",).as_bytes(),
    );
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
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
    push_bytes!(out, program_name, b" COMMAND > FILE'.\n");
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

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    exit_internal_failure,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("nohup", &["Jim Meyering"]),
                    exit_internal_failure,
                );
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
    let redirecting_stderr = sys.is_tty(2);
    let saved_stderr = redirecting_stderr.then(Redirect::save_stderr).transpose();
    let prepare = || -> Result<(), i32> {
        let notice = |message: &[u8]| sys.write_stderr(&format_error(program_name, None, message));
        if ignoring_input {
            Redirect::disable_stdin()?;
            if !redirecting_stdout && !redirecting_stderr {
                notice(b"ignoring input")?;
            }
        }
        if redirecting_stdout {
            let (file, name) = match Redirect::nohup_output(b".") {
                Ok(f) => (f, b"nohup.out".to_vec()),
                Err(first) => {
                    let mut home = sys
                        .env_var(b"HOME")
                        .filter(|h| !h.is_empty())
                        .ok_or(first)?;
                    let f = Redirect::nohup_output(&home)?;
                    if !home.ends_with(b"/") {
                        home.push(b'/');
                    }
                    home.extend_from_slice(b"nohup.out");
                    (f, home)
                }
            };
            file.to(1)?;
            let mut msg = if ignoring_input {
                b"ignoring input and appending output to ".to_vec()
            } else {
                b"appending output to ".to_vec()
            };
            msg.extend_from_slice(&quote_shell_escape_always(&name, locale));
            notice(&msg)?;
        }
        if redirecting_stderr {
            if !redirecting_stdout {
                notice(if ignoring_input {
                    b"ignoring input and redirecting standard error to standard output"
                } else {
                    b"redirecting standard error to standard output"
                })?;
            }
            redirect(1, 2)?;
        }
        Ok(())
    };
    let saved = match saved_stderr.and_then(|saved| prepare().map(|()| saved)) {
        Ok(saved) => saved,
        Err(e) => {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    Some(e),
                    b"cannot prepare terminal redirection",
                ),
            );
            return exit_internal_failure;
        }
    };
    if let Err((e, _, _)) = sys.env_change_signals(&[(1, 2)], &[], &[]) {
        emit_stderr(
            sys,
            &format_error(program_name, Some(e), b"cannot ignore SIGHUP"),
        );
        return exit_internal_failure;
    }
    let cmd = parsed.operands[0];
    let errno = sys.execvp(cmd, &parsed.operands);
    if let Some(saved) = saved {
        let _ = saved.to(2);
    }
    let mut msg = Vec::from(&b"failed to run command "[..]);
    msg.extend_from_slice(&quote_shell_escape_always(cmd, locale));
    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
    if errno == 2 { 127 } else { 126 }
}
