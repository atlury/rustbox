// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 35] = [
    OptSpec { long: "8bits", short: Some(b'8'), arg_kind: OptArgKind::None, val: b'8' as i32 },
    OptSpec { long: "autologin", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
    OptSpec { long: "noreset", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "remote", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "issue-file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "show-issue", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "flow-control", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "host", short: Some(b'H'), arg_kind: OptArgKind::Required, val: b'H' as i32 },
    OptSpec { long: "noissue", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "init-string", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
    OptSpec { long: "noclear", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "login-program", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "local-line", short: Some(b'L'), arg_kind: OptArgKind::Optional, val: b'L' as i32 },
    OptSpec { long: "extract-baud", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "skip-login", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "nonewline", short: Some(b'N'), arg_kind: OptArgKind::None, val: b'N' as i32 },
    OptSpec { long: "login-options", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "login-pause", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "chroot", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
    OptSpec { long: "hangup", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "keep-baud", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "timeout", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "detect-case", short: Some(b'U'), arg_kind: OptArgKind::None, val: b'U' as i32 },
    OptSpec { long: "wait-cr", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "nohints", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "nohostname", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "long-hostname", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "erase-chars", short: None, arg_kind: OptArgKind::Required, val: 260 },
    OptSpec { long: "kill-chars", short: None, arg_kind: OptArgKind::Required, val: 261 },
    OptSpec { long: "chdir", short: None, arg_kind: OptArgKind::Required, val: 262 },
    OptSpec { long: "delay", short: None, arg_kind: OptArgKind::Required, val: 263 },
    OptSpec { long: "nice", short: None, arg_kind: OptArgKind::Required, val: 264 },
    OptSpec { long: "reload", short: None, arg_kind: OptArgKind::None, val: 265 },
    OptSpec { long: "list-speeds", short: None, arg_kind: OptArgKind::None, val: 266 },
    OptSpec { long: "no-hints", short: None, arg_kind: OptArgKind::None, val: 267 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] <line> [<baud_rate>,...] [<termtype>]\n {p} [options] <baud_rate>,... <line> [<termtype>]\n\nOpen a terminal and set its mode.\n\nOptions:\n -8, --8bits                assume 8-bit tty\n -a, --autologin <user>     login the specified user automatically\n -c, --noreset              do not reset control mode\n -E, --remote               use -r <hostname> for login(1)\n -f, --issue-file <list>    display issue files or directories\n     --show-issue           display issue file and exit\n -h, --flow-control         enable hardware flow control\n -H, --host <hostname>      specify login host\n -i, --noissue              do not display issue file\n -I, --init-string <string> set init string\n -J, --noclear              do not clear the screen before prompt\n -l, --login-program <file> specify login program\n -L, --local-line[=<mode>]  control the local line flag\n -m, --extract-baud         extract baud rate during connect\n -n, --skip-login           do not prompt for login\n -N, --nonewline            do not print a newline before issue\n -o, --login-options <opts> options that are passed to login\n -p, --login-pause          wait for any key before the login\n -r, --chroot <dir>         change root to the directory\n -R, --hangup               do virtually hangup on the tty\n -s, --keep-baud            try to keep baud rate after break\n -t, --timeout <number>     login process timeout\n -U, --detect-case          detect uppercase terminal\n -w, --wait-cr              wait carriage-return\n     --nohints              do not print hints\n     --nohostname           no hostname at all will be shown\n     --long-hostname        show full qualified hostname\n     --erase-chars <string> additional backspace chars\n     --kill-chars <string>  additional kill chars\n     --chdir <directory>    chdir before the login\n     --delay <number>       sleep seconds before prompt\n     --nice <number>        run login with this priority\n     --reload               reload prompts on running agetty instances\n     --list-speeds          display supported baud rates\n     --help                 display this help\n     --version              display version\n\nFor more details see agetty(8).\n"
    )
    .into_bytes()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut list_speeds = false;
    let mut show_issue = false;
    let mut issue_file: Vec<u8> = b"/etc/issue".to_vec();
    let mut login_prog: Vec<u8> = b"/bin/login".to_vec();
    let mut autologin: Option<Vec<u8>> = None;
    let mut chroot_dir: Option<Vec<u8>> = None;
    let mut chdir_dir: Option<Vec<u8>> = None;
    let mut hangup = false;
    let mut nice_val: Option<i32> = None;
    let mut delay_secs: Option<u64> = None;
    let mut login_options: Option<Vec<u8>> = None;
    let mut remote_host: Option<Vec<u8>> = None;
    let mut remote_flag = false;
    let mut skip_login = false;
    let mut noissue = false;
    let mut timeout_secs: Option<u64> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let p = String::from_utf8_lossy(prog);
                let v = format!(
                    "{p} from util-linux 2.42.4 (flow control, hints, issue, issue.d, keyboard mode, plymouth, reload, syslog, widechar)\n"
                );
                return emit_out(sys, prog, v.as_bytes());
            }
            OptEvent::Option { val, arg } => match val {
                97 => autologin = arg.map(|a| a.to_vec()),
                102 => {
                    if let Some(a) = arg {
                        issue_file = a.to_vec();
                    }
                }
                108 => {
                    if let Some(a) = arg {
                        login_prog = a.to_vec();
                    }
                }
                114 => chroot_dir = arg.map(|a| a.to_vec()),
                82 => hangup = true,
                105 => noissue = true,
                110 => skip_login = true,
                69 => remote_flag = true,
                72 => remote_host = arg.map(|a| a.to_vec()),
                111 => login_options = arg.map(|a| a.to_vec()),
                116 => {
                    let s = arg.unwrap_or(b"");
                    match core::str::from_utf8(s).ok().and_then(|v| v.parse::<u64>().ok()) {
                        Some(t) => timeout_secs = Some(t),
                        None => {
                            let _ = emit_stderr(sys, b"agetty: invalid timeout argument\n");
                            return 1;
                        }
                    }
                }
                256 => show_issue = true,
                262 => chdir_dir = arg.map(|a| a.to_vec()),
                263 => {
                    let s = arg.unwrap_or(b"");
                    match core::str::from_utf8(s).ok().and_then(|v| v.parse::<u64>().ok()) {
                        Some(d) => delay_secs = Some(d),
                        None => {
                            let _ = emit_stderr(sys, b"agetty: invalid delay argument\n");
                            return 1;
                        }
                    }
                }
                264 => {
                    let s = arg.unwrap_or(b"");
                    match core::str::from_utf8(s).ok().and_then(|v| v.parse::<i32>().ok()) {
                        Some(n) => nice_val = Some(n),
                        None => {
                            let _ = emit_stderr(sys, b"agetty: invalid nice argument\n");
                            return 1;
                        }
                    }
                }
                266 => list_speeds = true,
                // Benign terminal/display tuning flags accepted without breaking isolation
                56 | 99 | 104 | 73 | 74 | 76 | 109 | 78 | 112 | 115 | 85 | 119 | 257 | 258
                | 259 | 260 | 261 | 267 => {}
                _ => {
                    let _ = emit_stderr(sys, b"agetty: unsupported option\n");
                    return 1;
                }
            },
        }
    }

    if list_speeds {
        let speeds = b"50 75 110 134 150 200 300 600 1200 1800 2400 4800 9600 19200 38400 57600 115200 230400 460800 500000 576000 921600 1000000 1152000 1500000 2000000 2500000 3000000 3500000 4000000\n";
        return emit_out(sys, prog, speeds);
    }

    if show_issue {
        if let Ok(data) = sys.read_file(&issue_file) {
            return emit_out(sys, prog, &data);
        }
        return 0;
    }

    if parsed.operands.is_empty() {
        let msg = format!(
            "{}: not enough arguments\nTry '{} --help' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    // Determine <line> operand (agetty accepts `<line> [baud]` or `<baud> <line>`).
    let is_baud_spec = |s: &[u8]| !s.is_empty() && s.iter().all(|b| b.is_ascii_digit() || *b == b',');
    let line_op = if parsed.operands.len() >= 2 && is_baud_spec(parsed.operands[0]) {
        parsed.operands[1]
    } else {
        parsed.operands[0]
    };

    if let Some(d) = delay_secs {
        if d > 0 {
            let _ = sys.nanosleep(d, 0);
        }
    }

    // Open target TTY line and isolate session before executing login.
    if line_op != b"-" {
        if line_op.contains(&0)
            || line_op.split(|&b| b == b'/').any(|c| c == b"..")
        {
            let _ = emit_stderr(sys, b"agetty: invalid tty path\n");
            return 1;
        }
        let open_tty = |sys: &mut dyn Sys, op: &[u8]| -> Result<i32, i32> {
            if op.starts_with(b"/") {
                sys.open_tty_at(rustbox_sys::AT_FDCWD, op, false, false)
            } else {
                let dev_fd = sys.open_dir_at(rustbox_sys::AT_FDCWD, b"/dev", true)?;
                let res = sys.open_tty_at(dev_fd, op, false, false);
                let _ = sys.close_fd(dev_fd);
                res
            }
        };
        let _ = sys.setsid();
        let mut tty_fd = match open_tty(sys, line_op) {
            Ok(fd) => fd,
            Err(e) => {
                let msg = rustbox_core::diag::format_error(prog, Some(e), line_op);
                let _ = emit_stderr(sys, &msg);
                return 1;
            }
        };
        let _ = sys.tiocsctty(tty_fd, true);
        if hangup {
            if let Err(e) = sys.vhangup() {
                let _ = sys.close_fd(tty_fd);
                let msg = rustbox_core::diag::format_error(prog, Some(e), b"vhangup");
                let _ = emit_stderr(sys, &msg);
                return 1;
            }
            let _ = sys.close_fd(tty_fd);
            tty_fd = match open_tty(sys, line_op) {
                Ok(fd) => fd,
                Err(e) => {
                    let msg = rustbox_core::diag::format_error(prog, Some(e), line_op);
                    let _ = emit_stderr(sys, &msg);
                    return 1;
                }
            };
            let _ = sys.tiocsctty(tty_fd, true);
        }
        for target_std in 0..=2 {
            if let Err(e) = sys.dup2_fd(tty_fd, target_std) {
                let _ = sys.close_fd(tty_fd);
                let msg = rustbox_core::diag::format_error(prog, Some(e), b"dup2");
                let _ = emit_stderr(sys, &msg);
                return 1;
            }
        }
        if tty_fd > 2 {
            let _ = sys.close_fd(tty_fd);
        }
    } else if hangup {
        if let Err(e) = sys.vhangup() {
            let msg = rustbox_core::diag::format_error(prog, Some(e), b"vhangup");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    if !noissue {
        if let Ok(data) = sys.read_file(&issue_file) {
            let _ = sys.write_stdout(&data);
            let _ = sys.flush_stdout();
        }
    }

    if let Some(n) = nice_val {
        if let Err(e) = sys.set_niceness(n) {
            let msg = rustbox_core::diag::format_error(prog, Some(e), b"nice");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    if let Some(ref rd) = chroot_dir {
        if let Err(e) = sys.chroot_dir(rd) {
            let msg = rustbox_core::diag::format_error(prog, Some(e), rd);
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
        if let Err(e) = sys.chdir(b"/") {
            let msg = rustbox_core::diag::format_error(prog, Some(e), b"/");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    if let Some(ref cd) = chdir_dir {
        if let Err(e) = sys.chdir(cd) {
            let msg = rustbox_core::diag::format_error(prog, Some(e), cd);
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    let mut owned_argv: Vec<Vec<u8>> = alloc::vec![login_prog.clone()];
    if let Some(ref opts_s) = login_options {
        for tok in opts_s.split(|&b| b == b' ' || b == b'\t').filter(|t| !t.is_empty()) {
            owned_argv.push(tok.to_vec());
        }
    }
    if let Some(ref h) = remote_host {
        owned_argv.push(if remote_flag { b"-r".to_vec() } else { b"-h".to_vec() });
        owned_argv.push(h.clone());
    }
    if let Some(ref user) = autologin {
        owned_argv.push(b"-f".to_vec());
        owned_argv.push(user.clone());
    }
    let _ = skip_login;

    let argv_refs: Vec<&[u8]> = owned_argv.iter().map(|v| v.as_slice()).collect();
    if let Some(secs) = timeout_secs.filter(|&s| s > 0) {
        match sys.run_with_timeout(
            &login_prog,
            &argv_refs,
            Some((secs, 0)),
            None,
            15,
            true,
            None,
            None,
        ) {
            rustbox_sys::TimeoutOutcome::Exited { timed_out, code } => {
                return if timed_out { 124 } else { code };
            }
            rustbox_sys::TimeoutOutcome::Signaled { timed_out, sig, .. } => {
                return if timed_out { 124 } else { 128 + sig };
            }
            rustbox_sys::TimeoutOutcome::ExecFailed(err)
            | rustbox_sys::TimeoutOutcome::ForkFailed(err)
            | rustbox_sys::TimeoutOutcome::WaitFailed(err) => {
                let msg = rustbox_core::diag::format_error(prog, Some(err), &login_prog);
                let _ = emit_stderr(sys, &msg);
                return if err == 2 { 127 } else { 126 };
            }
        }
    }

    let err = sys.execvp(&login_prog, &argv_refs);
    let msg = rustbox_core::diag::format_error(prog, Some(err), &login_prog);
    let _ = emit_stderr(sys, &msg);
    if err == 2 { 127 } else { 126 }
}
