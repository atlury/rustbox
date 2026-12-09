// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::quote_shell_escape;
use rustbox_core::tsort::tsort_bytes;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, read_input_or_stdin, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 1] = [OptSpec::short_flag(b'w')];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION] [FILE]\n",
            "Write totally ordered list consistent with the partial ordering in FILE.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "tsort");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys
    );

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("tsort", &["Mark Kettenis"]), 1);
            }
            _ => {}
        }
    }

    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
        return 1;
    }

    let infile = parsed.operands.first().copied().unwrap_or(b"-");
    let input = match read_input_or_stdin(infile, sys) {
        Ok(d) => d,
        Err(errno) => {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    Some(errno),
                    &quote_shell_escape(infile, locale),
                ),
            );
            return 1;
        }
    };

    let res = tsort_bytes(&input);
    if res.odd_tokens {
        let mut msg = quote_shell_escape(infile, locale);
        msg.extend_from_slice(b": input contains an odd number of tokens");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return 1;
    }

    let mut out = Vec::new();
    for line in &res.output_lines {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }

    if !res.loop_groups.is_empty() {
        for group in &res.loop_groups {
            let mut hdr = quote_shell_escape(infile, locale);
            hdr.extend_from_slice(b": input contains a loop:");
            emit_stderr(sys, &format_error(program_name, None, &hdr));
            for member in group {
                emit_stderr(sys, &format_error(program_name, None, member));
            }
        }
        return 1;
    }

    0
}
