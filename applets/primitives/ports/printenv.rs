// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_sys::primitives::Sys;

use crate::common::{
    current_locale, resolve_quoting_style, write_stdout_checked,
};

const PRINTENV_FAILURE: i32 = 2;

const SPECS: [OptSpec<'static>; 1] = [OptSpec::flag("null", b'0')];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name);
    out.extend_from_slice(concat!(
        " [OPTION] [VARIABLE]...\n",
        "Print the values of the specified environment VARIABLE(s).\n",
        "If no VARIABLE is specified, print name and value pairs for them all.\n\n",
        "  -0, --null\n",
        "         end each output line with NUL, not newline\n",
    ).as_bytes());
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    append_usage_builtin_warning(&mut out, "printenv");
    append_ancillary_info(&mut out, "printenv");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::StopAtFirstNonOpt, locale, PRINTENV_FAILURE, sys
    );

    let mut use_nuls = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), PRINTENV_FAILURE);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("printenv", &["David MacKenzie", "Richard Mlynarik"]), PRINTENV_FAILURE);
            }
            OptEvent::Option { val, .. } if *val == b'0' as i32 => {
                use_nuls = true;
            }
            _ => {}
        }
    }

    let term = if use_nuls { b'\0' } else { b'\n' };
    // Repeated names can expand a small environment into a very large
    // answer. Reuse one record and stop on the first failed write.
    let mut out = Vec::new();

    if parsed.operands.is_empty() {
        let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, true);
        let vars = sys.env_vars();
        for (name, val) in &vars {
            if let Some(qs) = qstyle {
                push_bytes!(out, &quote_with_style(name, qs, locale), b'=');
                if !val.is_empty()
                    || matches!(
                        qs,
                        QuotingStyle::C | QuotingStyle::ShellAlways | QuotingStyle::ShellEscapeAlways
                    )
                {
                    out.extend_from_slice(&quote_with_style(val, qs, locale));
                }
            } else {
                push_bytes!(out, name, b'=', val);
            }
            out.push(term);
            if let Err(code) = write_stdout_checked(sys, program_name, &out, PRINTENV_FAILURE) {
                return code;
            }
            out.clear();
        }
        return 0;
    }

    let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, false);
    let vars = sys.env_vars();
    let mut matches = 0usize;
    for &op in &parsed.operands {
        if op.contains(&b'=') {
            continue;
        }
        if let Some((_, val)) = vars.iter().find(|(k, _)| k.as_slice() == op) {
            if let Some(qs) = qstyle {
                out.extend_from_slice(&quote_with_style(val, qs, locale));
            } else {
                out.extend_from_slice(val);
            }
            out.push(term);
            if let Err(code) = write_stdout_checked(sys, program_name, &out, PRINTENV_FAILURE) {
                return code;
            }
            out.clear();
            matches += 1;
        }
    }

    if matches == parsed.operands.len() { 0 } else { 1 }
}
