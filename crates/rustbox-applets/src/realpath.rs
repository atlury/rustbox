// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_missing_operand, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_shell_escape, quote_shell_escape_always, quote_with_style};
use rustbox_core::relpath::{compute_relpath, path_prefix};
use rustbox_sys::Sys;

use crate::common::{
    CanMode, canonicalize_path, current_locale, emit_stderr, is_posixly_correct,
    resolve_quoting_style, write_stdout_checked,
};

const RELATIVE_TO_VAL: i32 = 256;
const RELATIVE_BASE_VAL: i32 = 257;

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec { long: "canonicalize", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "canonicalize-existing", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "canonicalize-missing", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "relative-to", short: None, arg_kind: OptArgKind::Required, val: RELATIVE_TO_VAL },
    OptSpec { long: "relative-base", short: None, arg_kind: OptArgKind::Required, val: RELATIVE_BASE_VAL },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "strip", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "no-symlinks", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "logical", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "physical", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
];

const AUTHORS: [Author; 1] = [Author {
    ascii: "Padraig Brady",
    utf8: "P\u{00e1}draig Brady",
}];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE...\n",
            "Print the resolved absolute file name.\n",
            "  -E, --canonicalize           all but the last component must exist (default)\n",
            "  -e, --canonicalize-existing  all components of the path must exist\n",
            "  -m, --canonicalize-missing   no path components need exist or be a directory\n",
            "  -L, --logical                resolve '..' components before symlinks\n",
            "  -P, --physical               resolve symlinks as encountered (default)\n",
            "  -q, --quiet                  suppress most error messages\n",
            "      --relative-to=DIR        print the resolved path relative to DIR\n",
            "      --relative-base=DIR      print absolute paths unless paths below DIR\n",
            "  -s, --strip, --no-symlinks   don't expand symlinks\n",
            "  -z, --zero                   end each output line with NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "realpath");
    out
}

fn realpath_canon(
    fname: &[u8],
    mode: CanMode,
    nolinks: bool,
    logical: bool,
    sys: &dyn Sys,
) -> Result<Vec<u8>, i32> {
    let first = canonicalize_path(fname, mode, nolinks, sys)?;
    if logical {
        canonicalize_path(&first, mode, false, sys)
    } else {
        Ok(first)
    }
}

fn ensure_dir_if_needed(
    program_name: &[u8],
    raw: &[u8],
    resolved: &[u8],
    need_dir: bool,
    locale: rustbox_core::locale::LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    if !need_dir {
        return true;
    }
    match sys.stat(resolved, true) {
        Ok(st) if (st.mode & 0o170000) == 0o040000 => true,
        Ok(_) => {
            let q = quote_shell_escape(raw, locale);
            emit_stderr(sys, &format_error(program_name, Some(20), &q));
            false
        }
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot stat "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(resolved, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            false
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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

    let mut mode = CanMode::AllButLast;
    let mut nolinks = false;
    let mut logical = false;
    let mut verbose = true;
    let mut use_nuls = false;
    let mut relative_to: Option<&[u8]> = None;
    let mut relative_base: Option<&[u8]> = None;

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
                let text = format_version_authors("realpath", &AUTHORS, locale);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'E' as i32 => mode = CanMode::AllButLast,
                x if x == b'e' as i32 => mode = CanMode::Existing,
                x if x == b'm' as i32 => mode = CanMode::Missing,
                x if x == b'L' as i32 => {
                    nolinks = true;
                    logical = true;
                }
                x if x == b's' as i32 => {
                    nolinks = true;
                    logical = false;
                }
                x if x == b'P' as i32 => {
                    nolinks = false;
                    logical = false;
                }
                x if x == b'q' as i32 => verbose = false,
                x if x == b'z' as i32 => use_nuls = true,
                RELATIVE_TO_VAL => relative_to = *arg,
                RELATIVE_BASE_VAL => relative_base = *arg,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let qstyle = resolve_quoting_style(program_name, locale, sys, use_nuls, false);

    let same_ptr_base_and_to = relative_base.is_some() && relative_to.is_none();
    if same_ptr_base_and_to {
        relative_to = relative_base;
    }
    let need_dir = mode == CanMode::Existing;

    let mut can_relative_to: Option<Vec<u8>> = None;
    if let Some(rt) = relative_to {
        match realpath_canon(rt, mode, nolinks, logical, sys) {
            Ok(resolved) => {
                if !ensure_dir_if_needed(program_name, rt, &resolved, need_dir, locale, sys) {
                    return 1;
                }
                can_relative_to = Some(resolved);
            }
            Err(errno) => {
                let q = quote_shell_escape(rt, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        }
    }

    let can_relative_base: Option<Vec<u8>> = if same_ptr_base_and_to {
        can_relative_to.clone()
    } else if let Some(rb) = relative_base {
        match realpath_canon(rb, mode, nolinks, logical, sys) {
            Ok(base) => {
                if !ensure_dir_if_needed(program_name, rb, &base, need_dir, locale, sys) {
                    return 1;
                }
                let keep_to = can_relative_to
                    .as_deref()
                    .is_some_and(|crt| path_prefix(&base, crt));
                if !keep_to {
                    can_relative_to = None;
                }
                Some(base)
            }
            Err(errno) => {
                let q = quote_shell_escape(rb, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        }
    } else {
        None
    };

    let term = if use_nuls { b'\0' } else { b'\n' };
    let mut ok = true;

    for &fname in &parsed.operands {
        match realpath_canon(fname, mode, nolinks, logical, sys) {
            Ok(can_fname) => {
                let mut chosen = None;
                if let Some(ref crt) = can_relative_to {
                    let under_base = can_relative_base
                        .as_deref()
                        .is_none_or(|crb| path_prefix(crb, &can_fname));
                    if under_base {
                        chosen = compute_relpath(&can_fname, crt);
                    }
                }
                let raw_out = chosen.unwrap_or(can_fname);
                let mut out = if let Some(qs) = qstyle {
                    quote_with_style(&raw_out, qs, locale)
                } else {
                    raw_out
                };
                out.push(term);
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
            }
            Err(errno) => {
                ok = false;
                if verbose {
                    let q = quote_shell_escape(fname, locale);
                    emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                }
            }
        }
    }

    if ok { 0 } else { 1 }
}
