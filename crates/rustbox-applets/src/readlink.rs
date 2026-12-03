// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_with_style;
use rustbox_sys::Sys;

use crate::common::{
    CanMode, canonicalize_path, current_locale, emit_stderr, is_posixly_correct,
    resolve_quoting_style, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec { long: "canonicalize", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "canonicalize-existing", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "canonicalize-missing", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "no-newline", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "silent", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION]... FILE...\n",
        "Print value of a symbolic link or canonical file name\n\n",
        "  -f, --canonicalize\n",
        "         canonicalize by following every symlink\n",
        "         in every component of the given name recursively;\n",
        "         all but the last component must exist\n",
        "  -e, --canonicalize-existing\n",
        "         canonicalize by following every symlink\n",
        "         in every component of the given name recursively;\n",
        "         all components must exist\n",
        "  -m, --canonicalize-missing\n",
        "         canonicalize by following every symlink\n",
        "         in every component of the given name recursively,\n",
        "         without requirements on components existence\n",
        "  -n, --no-newline\n",
        "         do not output the trailing delimiter\n",
        "  -q, --quiet\n",
        "  -s, --silent\n",
        "         suppress most error messages\n",
        "         (on by default if POSIXLY_CORRECT is not set)\n",
        "  -v, --verbose\n",
        "         report error messages\n",
        "         (on by default if POSIXLY_CORRECT is set)\n",
        "  -z, --zero\n",
        "         end each output line with NUL, not newline\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "readlink");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix = is_posixly_correct(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        posix,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut can_mode: Option<CanMode> = None;
    let mut no_newline = false;
    let mut verbose = false;
    let mut use_nuls = false;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("readlink", &["Dmitry V. Levin"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match *val as u8 {
                b'e' => can_mode = Some(CanMode::Existing),
                b'f' => can_mode = Some(CanMode::AllButLast),
                b'm' => can_mode = Some(CanMode::Missing),
                b'n' => no_newline = true,
                b'q' | b's' => verbose = false,
                b'v' => verbose = true,
                b'z' => use_nuls = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    if parsed.operands.len() > 1 {
        if no_newline {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"ignoring --no-newline with multiple arguments",
                ),
            );
        }
        no_newline = false;
    }

    if posix {
        verbose = true;
    }

    let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, false);
    let term = if use_nuls { b'\0' } else { b'\n' };
    let mut status = 0;

    for &fname in &parsed.operands {
        let res = match can_mode {
            Some(m) => canonicalize_path(fname, m, false, sys),
            None => sys.readlink(fname),
        };
        match res {
            Ok(val) => {
                let mut out = if let Some(qs) = qstyle {
                    quote_with_style(&val, qs, locale)
                } else {
                    val
                };
                if !no_newline {
                    out.push(term);
                }
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
            }
            Err(errno) => {
                status = 1;
                if verbose {
                    let qname = quote_with_style(
                        fname,
                        rustbox_core::quote::QuotingStyle::ShellEscape,
                        locale,
                    );
                    emit_stderr(sys, &format_error(program_name, Some(errno), &qname));
                }
            }
        }
    }
    status
}
