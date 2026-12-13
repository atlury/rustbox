// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_missing_operand, format_quoteaf, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent};
use rustbox_sys::primitives::{EntryOp, Sys};

use crate::common::{
    MODE_AND_CONTEXT_HELP, MODE_AND_CONTEXT_SPECS, current_locale, emit_stderr,
    resolve_creation_mode, warn_ignoring_context,
};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... NAME...\n",
            "Create named pipes (FIFOs) with the given NAMEs.\n\n",
        )
        .as_bytes(),
    );
    push_bytes!(
        out,
        MODE_AND_CONTEXT_HELP,
        HELP_OPTION_DESCRIPTION,
        VERSION_OPTION_DESCRIPTION
    );
    append_ancillary_info(&mut out, "mkfifo");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &MODE_AND_CONTEXT_SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("mkfifo", &["David MacKenzie"]),
                    1,
                );
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let newmode = match resolve_creation_mode(program_name, specified_mode, sys) {
        Ok(m) => m,
        Err(code) => return code,
    };

    if let Err(error) = sys.entry_inputs(&parsed.operands, false, EntryOp::Fifo) {
        emit_stderr(sys, error.as_bytes());
        return 1;
    }
    let mut exit_status = 0;
    for &name in &parsed.operands {
        if let Err(errno) = sys.make_fifo(name, newmode, specified_mode.is_some()) {
            let mut msg = Vec::from(&b"cannot create fifo "[..]);
            msg.extend_from_slice(&format_quoteaf(name, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            exit_status = 1;
        }
    }

    exit_status
}
