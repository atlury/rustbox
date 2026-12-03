// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, resolve_quoting_style, write_stdout_checked,
};

const PRINTENV_FAILURE: i32 = 2;

const SPECS: [OptSpec<'static>; 1] = [OptSpec {
    long: "null",
    short: Some(b'0'),
    arg_kind: OptArgKind::None,
    val: b'0' as i32,
}];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION] [VARIABLE]...\n",
        "Print the values of the specified environment VARIABLE(s).\n",
        "If no VARIABLE is specified, print name and value pairs for them all.\n\n",
        "  -0, --null\n",
        "         end each output line with NUL, not newline\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_usage_builtin_warning(&mut out, "printenv");
    append_ancillary_info(&mut out, "printenv");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return PRINTENV_FAILURE;
        }
    };

    let mut use_nuls = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, PRINTENV_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("printenv", &["David MacKenzie", "Richard Mlynarik"]);
                return match write_stdout_checked(sys, program_name, &text, PRINTENV_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if *val == b'0' as i32 => {
                use_nuls = true;
            }
            _ => {}
        }
    }

    let term = if use_nuls { b'\0' } else { b'\n' };
    let mut out = Vec::new();

    if parsed.operands.is_empty() {
        let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, true);
        let vars = sys.env_vars();
        for (name, val) in &vars {
            if let Some(qs) = qstyle {
                out.extend_from_slice(&quote_with_style(name, qs, locale));
                out.push(b'=');
                if !val.is_empty()
                    || matches!(
                        qs,
                        QuotingStyle::C | QuotingStyle::ShellAlways | QuotingStyle::ShellEscapeAlways
                    )
                {
                    out.extend_from_slice(&quote_with_style(val, qs, locale));
                }
            } else {
                out.extend_from_slice(name);
                out.push(b'=');
                out.extend_from_slice(val);
            }
            out.push(term);
        }
        return match write_stdout_checked(sys, program_name, &out, PRINTENV_FAILURE) {
            Ok(()) => 0,
            Err(code) => code,
        };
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
            matches += 1;
        }
    }

    let exit_code = if matches == parsed.operands.len() { 0 } else { 1 };
    match write_stdout_checked(sys, program_name, &out, PRINTENV_FAILURE) {
        Ok(()) => exit_code,
        Err(code) => code,
    }
}
