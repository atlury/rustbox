// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr};

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec::flag("version", b'V'),
    OptSpec::flag("help", b'h'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] new_root put_old\n\nChange the root filesystem.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see pivot_root(8).\n",
    );
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys
    );

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_ul_version(program_name), 1);
            }
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_ul_version(program_name), 1);
            }
            OptEvent::Option { .. } => {}
        }
    }

    if parsed.operands.len() != 2 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let new_root = parsed.operands[0];
    let put_old = parsed.operands[1];
    if let Err(errno) = sys.pivot_root_paths(new_root, put_old) {
        let mut msg = Vec::with_capacity(new_root.len() + put_old.len() + 40);
        push_bytes!(msg, b"failed to change root from `", new_root, b"' to `", put_old);
        msg.push(b'\'');
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 1;
    }

    0
}
