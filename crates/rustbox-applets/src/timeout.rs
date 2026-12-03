// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_locale;
use rustbox_core::signal::{SIGTERM, sig2str};
use rustbox_core::sleep::parse_sleep_duration_locale;
use rustbox_sys::{Sys, TimeoutOutcome};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, locale_decimal_point, parse_sig_or_err,
    write_stdout_checked,
};

const EXIT_TIMEDOUT: i32 = 124;
const EXIT_CANCELED: i32 = 125;
const EXIT_CANNOT_INVOKE: i32 = 126;
const EXIT_ENOENT: i32 = 127;

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec { long: "foreground", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "kill-after", short: Some(b'k'), arg_kind: OptArgKind::Required, val: b'k' as i32 },
    OptSpec { long: "preserve-status", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "signal", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

const AUTHORS: [Author; 1] = [Author {
    ascii: "Padraig Brady",
    utf8: "P\u{00e1}draig Brady",
}];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... DURATION COMMAND [ARG]...\n",
            "Start COMMAND, and kill it if still running after DURATION.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -f, --foreground\n",
            "         when not running timeout directly from a shell prompt,\n",
            "         allow COMMAND to read from the TTY and get TTY signals;\n",
            "         in this mode, children of COMMAND will not be timed out\n",
            "  -k, --kill-after=DURATION\n",
            "         also send a KILL signal if COMMAND is still running\n",
            "         this long after the initial signal was sent\n",
            "  -p, --preserve-status\n",
            "         exit with the same status as COMMAND,\n",
            "         even when the command times out\n",
            "  -s, --signal=SIGNAL\n",
            "         specify the signal to be sent on timeout;\n",
            "         SIGNAL may be a name like 'HUP' or a number;\n",
            "         see 'kill -l' for a list of signals\n",
            "  -v, --verbose\n",
            "         diagnose to standard error any signal sent upon timeout\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nDURATION is a floating point number with an optional suffix:\n",
            "'s' for seconds (the default), 'm' for minutes, 'h' for hours or 'd' for days.\n",
            "A duration of 0 disables the associated timeout.\n\n",
            "Upon timeout, send the TERM signal to COMMAND, if no other SIGNAL specified.\n",
            "The TERM signal kills any process that does not block or catch that signal.\n",
            "It may be necessary to use the KILL signal, since this signal can't be caught.\n\n",
            "Exit status:\n",
            "  124  if COMMAND times out, and --preserve-status is not specified\n",
            "  125  if the timeout command itself fails\n",
            "  126  if COMMAND is found but cannot be invoked\n",
            "  127  if COMMAND cannot be found\n",
            "  137  if COMMAND (or timeout itself) is sent the KILL (9) signal (128+9)\n",
            "  -    the exit status of COMMAND otherwise\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "timeout");
    out
}

fn parse_duration_arg(
    program_name: &[u8],
    raw: &[u8],
    dec_pt: u8,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Option<Option<(u64, u32)>> {
    match parse_sleep_duration_locale(raw, dec_pt) {
        Some((0, 0)) => Some(None),
        Some((s, ns)) => Some(Some((s, ns))),
        None => {
            let mut msg = Vec::from(&b"invalid time interval "[..]);
            msg.extend_from_slice(&quote_locale(raw, locale));
            let mut full = format_error(program_name, None, &msg);
            append_try_help(&mut full, program_name);
            emit_stderr(sys, &full);
            None
        }
    }
}

fn format_verbose_signal(
    program_name: &[u8],
    sig: i32,
    command: &[u8],
    locale: LocaleKind,
) -> Vec<u8> {
    let signame = if sig == 0 {
        b"0".to_vec()
    } else {
        sig2str(sig).unwrap_or_else(|| format!("{sig}").into_bytes())
    };
    let mut msg = Vec::from(&b"sending signal "[..]);
    msg.extend_from_slice(&signame);
    msg.extend_from_slice(b" to command ");
    msg.extend_from_slice(&quote_locale(command, locale));
    format_error(program_name, None, &msg)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return EXIT_CANCELED;
        }
    };

    let dec_pt = locale_decimal_point(sys);
    let mut foreground = false;
    let mut kill_after: Option<(u64, u32)> = None;
    let mut preserve_status = false;
    let mut term_signal = SIGTERM;
    let mut verbose = false;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors("timeout", &AUTHORS, locale);
                return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'f' => foreground = true,
                b'k' => {
                    let Some(ka) = parse_duration_arg(program_name, arg.unwrap_or(b""), dec_pt, locale, sys)
                    else {
                        return EXIT_CANCELED;
                    };
                    kill_after = ka;
                }
                b'p' => preserve_status = true,
                b's' => {
                    let Some(sig) =
                        parse_sig_or_err(program_name, arg.unwrap_or(b""), locale, true, sys)
                    else {
                        return EXIT_CANCELED;
                    };
                    term_signal = sig;
                }
                b'v' => verbose = true,
                _ => {}
            },
        }
    }

    if parsed.operands.len() < 2 {
        let mut out = Vec::new();
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return EXIT_CANCELED;
    }

    let Some(timeout_dur) = parse_duration_arg(program_name, parsed.operands[0], dec_pt, locale, sys) else {
        return EXIT_CANCELED;
    };

    let cmd_argv = &parsed.operands[1..];
    let command = cmd_argv[0];
    let verbose_term_msg = if verbose {
        Some(format_verbose_signal(program_name, term_signal, command, locale))
    } else {
        None
    };
    let verbose_kill_msg = if verbose {
        Some(format_verbose_signal(program_name, 9, command, locale))
    } else {
        None
    };

    if sys.take_stderr_error() {
        return EXIT_CANCELED;
    }
    match sys.run_with_timeout(
        command,
        cmd_argv,
        timeout_dur,
        kill_after,
        term_signal,
        foreground,
        verbose_term_msg.as_deref(),
        verbose_kill_msg.as_deref(),
    ) {
        TimeoutOutcome::ExecFailed(errno) => {
            let mut msg = Vec::from(&b"failed to run command "[..]);
            msg.extend_from_slice(&quote_locale(command, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            if errno == 2 {
                EXIT_ENOENT
            } else {
                EXIT_CANNOT_INVOKE
            }
        }
        TimeoutOutcome::ForkFailed(errno) => {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"fork system call failed"),
            );
            EXIT_CANCELED
        }
        TimeoutOutcome::WaitFailed(errno) => {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"error waiting for command"),
            );
            EXIT_CANCELED
        }
        TimeoutOutcome::Exited { timed_out, code } => {
            if timed_out && !preserve_status {
                EXIT_TIMEDOUT
            } else {
                code
            }
        }
        TimeoutOutcome::Signaled {
            timed_out,
            sig,
            coredump,
        } => {
            if coredump {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"the monitored command dumped core"),
                );
            }
            if timed_out && sig == 9 {
                preserve_status = true;
            }
            if timed_out && !preserve_status {
                EXIT_TIMEDOUT
            } else {
                128 + sig
            }
        }
    }
}
