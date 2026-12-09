// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_quoteaf, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_sys::{SyncMode, SyncStep, Sys};

use crate::common::{current_locale, emit_stderr};

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec::flag("data", b'd'),
    OptSpec::flag("file-system", b'f'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION] [FILE]...\n",
        "Synchronize cached writes to persistent storage\n\n",
        "If one or more files are specified, sync only them,\n",
        "or their containing file systems.\n\n",
        "  -d, --data             sync only file data, no unneeded metadata\n",
        "  -f, --file-system      sync the file systems that contain the files\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "sync");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys
    );

    let mut arg_data = false;
    let mut arg_fs = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("sync", &["Jim Meyering", "Giuseppe Scrivano"]), 1);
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
            &format_error(program_name, None, b"cannot specify both --data and --file-system"),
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
        sys.sync_all();
        return 0;
    }

    let mode = if arg_fs {
        SyncMode::FileSystem
    } else if arg_data {
        SyncMode::Data
    } else {
        SyncMode::File
    };

    let mut ok = true;
    for &file in &parsed.operands {
        if let Err((step, errno)) = sys.sync_file(file, mode) {
            let prefix: &[u8] = match step {
                SyncStep::Open => b"error opening ",
                SyncStep::ResetNonblock => b"couldn't reset non-blocking mode ",
                SyncStep::Sync => b"error syncing ",
                SyncStep::Close => b"failed to close ",
            };
            let mut msg = Vec::from(prefix);
            msg.extend_from_slice(&format_quoteaf(file, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            ok = false;
        }
    }
    if ok { 0 } else { 1 }
}
