// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_quoteaf, format_version};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_sys::primitives::{Flush, Sys, flush};

use crate::common::{current_locale, emit_stderr};

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec::flag("data", b'd'),
    OptSpec::flag("file-system", b'f'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPTION] [FILE]...\n",
            "Synchronize cached writes to persistent storage\n\n",
            "If one or more files are specified, sync only them,\n",
            "or their containing file systems.\n\n",
            "  -d, --data             sync only file data, no unneeded metadata\n",
            "  -f, --file-system      sync the file systems that contain the files\n",
        )
        .as_bytes(),
        b"",
        "sync",
    )
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

    let mut arg_data = false;
    let mut arg_fs = false;
    for ev in &parsed.events {
        match ev {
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
                    &format_version("sync", &["Jim Meyering", "Giuseppe Scrivano"]),
                    1,
                );
            }
            OptEvent::Option { val, .. } => match *val as u8 {
                b'd' => arg_data = true,
                b'f' => arg_fs = true,
                _ => {}
            },
        }
    }

    if arg_data && arg_fs {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"cannot specify both --data and --file-system",
            ),
        );
        return 1;
    }

    if parsed.operands.is_empty() {
        if arg_data {
            emit_stderr(
                sys,
                &format_error(program_name, None, b"--data needs at least one argument"),
            );
            return 1;
        }
    }
    let mode = if parsed.operands.is_empty() {
        Flush::All
    } else if arg_fs {
        Flush::Filesystem
    } else if arg_data {
        Flush::Data
    } else {
        Flush::File
    };
    let results = match flush(mode, &parsed.operands) {
        Ok(r) => r,
        Err(error) => {
            emit_stderr(sys, error.as_bytes());
            return 1;
        }
    };
    let mut status = 0;
    for (file, result) in parsed.operands.iter().zip(results) {
        if let Err(errno) = result {
            let mut msg = Vec::from(&b"error syncing "[..]);
            msg.extend_from_slice(&format_quoteaf(file, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            status = 1;
        }
    }
    status
}
