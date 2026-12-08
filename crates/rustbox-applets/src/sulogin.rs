// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::parse_ul_u64_or_err;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec { long: "login-shell", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "timeout", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "force", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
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
        "\nUsage:\n {p} [options] [tty device]\n\nSingle-user login.\n\nOptions:\n -p, --login-shell        start a login shell\n -t, --timeout <seconds>  max time to wait for a password (default: no limit)\n -e, --force              examine password files directly if getpwnam(3) fails\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see sulogin(8).\n"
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

    let mut login_shell = false;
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
                    "{p} from util-linux 2.42.4 (features: plymouth, keyboard mode, widechar, serial-info)\n"
                );
                return emit_out(sys, prog, v.as_bytes());
            }
            OptEvent::Option { val, arg } => match val {
                112 => login_shell = true,
                116 => match parse_ul_u64_or_err(prog, arg.unwrap_or(b""), b"invalid timeout") {
                    Ok(v) => timeout_secs = Some(v),
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let p = String::from_utf8_lossy(prog);
                    let v = format!(
                        "{p} from util-linux 2.42.4 (features: plymouth, keyboard mode, widechar, serial-info)\n"
                    );
                    return emit_out(sys, prog, v.as_bytes());
                }
                _ => {}
            },
        }
    }

    if let Some(tty_path) = parsed.operands.first().copied() {
        if tty_path.contains(&0) || tty_path.split(|&b| b == b'/').any(|c| c == b"..") {
            let _ = emit_stderr(sys, b"sulogin: invalid tty device\n");
            return 1;
        }
        let fd = match sys.open_tty_at(rustbox_sys::AT_FDCWD, tty_path, false, false) {
            Ok(fd) => fd,
            Err(e) => {
                let msg = rustbox_core::diag::format_error(prog, Some(e), tty_path);
                let _ = emit_stderr(sys, &msg);
                return 1;
            }
        };
        if !sys.is_tty(fd) {
            let _ = sys.close_fd(fd);
            let _ = emit_stderr(sys, b"sulogin: not a terminal\n");
            return 1;
        }
        for target_std in 0..=2 {
            let _ = sys.dup2_fd(fd, target_std);
        }
        if fd > 2 {
            let _ = sys.close_fd(fd);
        }
    } else if !sys.is_tty(0) {
        let msg = format!(
            "{}: cannot open standard input\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let _ = timeout_secs;
    let Some((root_name, _gid, root_home, root_shell)) =
        crate::shadow::lookup_passwd_uid_entry(sys, None, 0)
    else {
        let _ = emit_stderr(sys, b"sulogin: cannot find root user in /etc/passwd\n");
        return 1;
    };

    // Never grant maintenance shell without verifying root credentials against /etc/shadow.
    let prompt = b"Give root password for maintenance\n(or press Control-D to continue): ";
    if crate::shadow::authenticate_local_user(sys, None, &root_name, prompt).is_err() {
        let _ = emit_stderr(sys, b"Login incorrect\n");
        return 1;
    }

    let _ = sys.chdir(&root_home);
    let base = root_shell.rsplit(|&b| b == b'/').next().unwrap_or(&root_shell);
    let mut arg0 = Vec::with_capacity(base.len() + 1);
    if login_shell {
        arg0.push(b'-');
    }
    arg0.extend_from_slice(base);
    let err = sys.execvp(&root_shell, &[&arg0]);
    let msg = rustbox_core::diag::format_error(prog, Some(err), &root_shell);
    let _ = emit_stderr(sys, &msg);
    if err == 2 { 127 } else { 126 }
}
