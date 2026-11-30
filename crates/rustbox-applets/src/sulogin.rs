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
                116 => {
                    if let Err(e) = parse_ul_u64_or_err(prog, arg.unwrap_or(b""), b"invalid timeout") {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                }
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

    if !sys.is_tty(0) {
        let msg = format!(
            "{}: cannot open standard input\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }
    0
}
