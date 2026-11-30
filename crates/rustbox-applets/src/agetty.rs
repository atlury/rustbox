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
                256 => show_issue = true,
                266 => list_speeds = true,
                _ => {}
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

    if let Some(ref user) = autologin {
        let err = sys.execvp(&login_prog, &[&login_prog, b"-f", user.as_slice()]);
        let msg = rustbox_core::diag::format_error(prog, Some(err), &login_prog);
        let _ = emit_stderr(sys, &msg);
        return if err == 2 { 127 } else { 126 };
    }

    let err = sys.execvp(&login_prog, &[&login_prog]);
    let msg = rustbox_core::diag::format_error(prog, Some(err), &login_prog);
    let _ = emit_stderr(sys, &msg);
    if err == 2 { 127 } else { 126 }
}
