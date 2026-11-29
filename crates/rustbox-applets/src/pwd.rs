// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec {
        long: "logical",
        short: Some(b'L'),
        arg_kind: OptArgKind::None,
        val: b'L' as i32,
    },
    OptSpec {
        long: "physical",
        short: Some(b'P'),
        arg_kind: OptArgKind::None,
        val: b'P' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]...\n",
            "Print the full filename of the current working directory.\n\n",
            "  -L, --logical\n",
            "         use PWD from environment, even if it contains symlinks\n",
            "  -P, --physical\n",
            "         resolve all symlinks\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nIf no option is specified, -P is assumed.\n");
    append_usage_builtin_warning(&mut out, "pwd");
    append_ancillary_info(&mut out, "pwd");
    out
}

fn has_dot_component(path: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 1 < path.len() {
        if path[i] == b'/' && path[i + 1] == b'.' {
            let after = path.get(i + 2).copied();
            if after.is_none()
                || after == Some(b'/')
                || (after == Some(b'.')
                    && matches!(path.get(i + 3).copied(), None | Some(b'/')))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn logical_getcwd(sys: &dyn Sys) -> Option<Vec<u8>> {
    let wd = sys.env_var(b"PWD")?;
    if !wd.starts_with(b"/") || has_dot_component(&wd) {
        return None;
    }
    let st1 = sys.stat(&wd, true).ok()?;
    let st2 = sys.stat(b".", true).ok()?;
    if st1.dev == st2.dev && st1.ino == st2.ino {
        Some(wd)
    } else {
        None
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posixly_correct = is_posixly_correct(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        posixly_correct,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut logical = posixly_correct;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'L' as i32 => logical = true,
            OptEvent::Option { val, .. } if val == b'P' as i32 => logical = false,
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("pwd", &["Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if !parsed.operands.is_empty() {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"ignoring non-option arguments"),
        );
    }

    let path = if logical {
        if let Some(wd) = logical_getcwd(sys) {
            wd
        } else {
            match sys.getcwd() {
                Ok(wd) => wd,
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"cannot get current directory"));
                    return 1;
                }
            }
        }
    } else {
        match sys.getcwd() {
            Ok(wd) => wd,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"cannot get current directory"));
                return 1;
            }
        }
    };

    let mut line = path;
    line.push(b'\n');
    match write_stdout_checked(sys, program_name, &line, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
