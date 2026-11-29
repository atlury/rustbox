// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    append_usage_builtin_warning, format_error, format_quoteaf, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_core::mode::{linux_makedev, parse_device_number};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{
    MODE_AND_CONTEXT_HELP, MODE_AND_CONTEXT_SPECS, current_locale, emit_stderr,
    is_posixly_correct, resolve_creation_mode, warn_ignoring_context, write_stdout_checked,
};

const S_IFBLK: u32 = 0o060000;
const S_IFCHR: u32 = 0o020000;

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION]... NAME TYPE [MAJOR MINOR]\n",
        "Create the special file NAME of the given TYPE.\n\n",
    ).as_bytes());
    out.extend_from_slice(MODE_AND_CONTEXT_HELP);
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(concat!(
        "\n",
        "Both MAJOR and MINOR must be specified when TYPE is b, c, or u, and they\n",
        "must be omitted when TYPE is p.  If MAJOR or MINOR begins with 0x or 0X,\n",
        "it is interpreted as hexadecimal; otherwise, if it begins with 0, as octal;\n",
        "otherwise, as decimal.  TYPE may be:\n\n",
        "  b      create a block (buffered) special file\n",
        "  c, u   create a character (unbuffered) special file\n",
        "  p      create a FIFO\n",
    ).as_bytes());
    append_usage_builtin_warning(&mut out, "mknod");
    append_ancillary_info(&mut out, "mknod");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &MODE_AND_CONTEXT_SPECS,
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

    let mut specified_mode: Option<&[u8]> = None;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, arg } if val == b'm' as i32 => {
                specified_mode = arg;
            }
            OptEvent::Option { val, arg } if val == b'Z' as i32 => {
                warn_ignoring_context(program_name, arg, sys);
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("mknod", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    let newmode = match resolve_creation_mode(program_name, specified_mode, sys) {
        Ok(m) => m,
        Err(code) => return code,
    };

    let rem = &parsed.operands;
    let expected_operands = if rem.is_empty() || (rem.len() >= 2 && rem[1].first() == Some(&b'p')) {
        2
    } else {
        4
    };

    if rem.len() < expected_operands {
        if rem.is_empty() {
            emit_stderr(sys, &format_error(program_name, None, b"missing operand"));
        } else {
            let mut msg = Vec::from(&b"missing operand after "[..]);
            msg.extend_from_slice(&quote_locale(rem[rem.len() - 1], locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
        }
        if expected_operands == 4 && rem.len() == 2 {
            emit_stderr(
                sys,
                b"Special files require major and minor device numbers.\n",
            );
        }
        let mut try_buf = Vec::new();
        append_try_help(&mut try_buf, program_name);
        emit_stderr(sys, &try_buf);
        return 1;
    }

    if rem.len() > expected_operands {
        let mut msg = Vec::from(&b"extra operand "[..]);
        msg.extend_from_slice(&quote_locale(rem[expected_operands], locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        if expected_operands == 2 && rem.len() == 4 {
            emit_stderr(sys, b"Fifos do not have major and minor device numbers.\n");
        }
        let mut try_buf = Vec::new();
        append_try_help(&mut try_buf, program_name);
        emit_stderr(sys, &try_buf);
        return 1;
    }

    let name = rem[0];
    match rem[1].first().copied() {
        Some(b'b') | Some(b'c') | Some(b'u') => {
            let node_type = if rem[1][0] == b'b' { S_IFBLK } else { S_IFCHR };
            let Some(major) = parse_device_number(rem[2]) else {
                let mut msg = Vec::from(&b"invalid major device number "[..]);
                msg.extend_from_slice(&quote_locale(rem[2], locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            };
            let Some(minor) = parse_device_number(rem[3]) else {
                let mut msg = Vec::from(&b"invalid minor device number "[..]);
                msg.extend_from_slice(&quote_locale(rem[3], locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            };
            let dev = linux_makedev(major, minor);
            if let Err(errno) = sys.mknod(name, newmode | node_type, dev) {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(name, locale)),
                );
                return 1;
            }
        }
        Some(b'p') => {
            if let Err(errno) = sys.mkfifo(name, newmode) {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(name, locale)),
                );
                return 1;
            }
        }
        _ => {
            let mut msg = Vec::from(&b"invalid device type "[..]);
            msg.extend_from_slice(&quote_locale(rem[1], locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            let mut try_buf = Vec::new();
            append_try_help(&mut try_buf, program_name);
            emit_stderr(sys, &try_buf);
            return 1;
        }
    }

    if specified_mode.is_some() {
        if let Err(errno) = sys.lchmod(name, newmode) {
            let mut msg = Vec::from(&b"cannot set permissions of "[..]);
            msg.extend_from_slice(&format_quoteaf(name, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return 1;
        }
    }

    0
}
