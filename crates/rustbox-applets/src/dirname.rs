// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::path::dirname_bytes;
use rustbox_core::quote::quote_with_style;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, resolve_quoting_style, };

const SPECS: [OptSpec<'static>; 1] = [OptSpec::flag("zero", b'z')];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION] NAME...\n",
        "Output each NAME with its last non-slash component and trailing slashes\n",
        "removed; if NAME contains no /'s, output '.' (meaning the current directory).\n\n",
        "  -z, --zero\n",
        "         end each output line with NUL, not newline\n",
    ).as_bytes());
    push_bytes!(out,
        HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, b"\nExamples:\n  ", program_name,
        b" /usr/bin/          -> \"/usr\"\n  ", program_name,
        b" dir1/str dir2/str  -> \"dir1\" followed by \"dir2\"\n  ", program_name,
        b" stdio.h            -> \".\"\n"
    );
    append_ancillary_info(&mut out, "dirname");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys
    );

    let mut use_nuls = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("dirname", &["David MacKenzie", "Jim Meyering"]), 1);
            }
            OptEvent::Option { val, .. } if *val == b'z' as i32 => {
                use_nuls = true;
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, false);
    let term = if use_nuls { b'\0' } else { b'\n' };

    let mut out = Vec::new();
    for &operand in &parsed.operands {
        let dir = dirname_bytes(operand);
        if let Some(qs) = qstyle {
            out.extend_from_slice(&quote_with_style(dir, qs, locale));
        } else {
            out.extend_from_slice(dir);
        }
        out.push(term);
    }

    crate::common::emit_stdout_exit(sys, program_name, &out, 1)
}
