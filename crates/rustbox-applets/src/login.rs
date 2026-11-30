// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::format_ul_version;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "shell", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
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
        "\nUsage:\n {p} [-p] [-s <shell>] [-h <host>] [-H] [[-f] <username|UID>]\n\nBegin a session on the system.\n\nOptions:\n -p                  do not destroy the environment\n -f                  skip a login authentication\n -h <host>           hostname to be used for utmp logging\n -H                  suppress hostname in the login prompt\n -s, --shell <path>  define the shell to log in to\n     --help          display this help\n -V, --version       display version\n\nFor more details see login(1).\n"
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

    let mut shell_override: Option<Vec<u8>> = None;
    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                115 => shell_override = arg.map(|a| a.to_vec()),
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    if sys.geteuid() != 0 {
        let msg = format!("{}: permission denied\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    if let Some(sh) = shell_override {
        let err = sys.execvp(&sh, &[&sh]);
        let msg = rustbox_core::diag::format_error(prog, Some(err), &sh);
        let _ = emit_stderr(sys, &msg);
        return 1;
    }
    0
}
