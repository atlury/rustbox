// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_missing_operand, format_quoteaf, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_sys::{FileKind, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const OPT_IGNORE_FAIL_ON_NON_EMPTY: i32 = 256;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const ENOTDIR: i32 = 20;
const EEXIST: i32 = 17;
const EBUSY: i32 = 16;
const EACCES: i32 = 13;
const EPERM: i32 = 1;
const EROFS: i32 = 30;
const ENOTEMPTY: i32 = 39;

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "ignore-fail-on-non-empty",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_IGNORE_FAIL_ON_NON_EMPTY,
    },
    OptSpec {
        long: "path",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
    },
    OptSpec {
        long: "parents",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... DIRECTORY...\n",
            "Remove the DIRECTORY(ies), if they are empty.\n\n",
            "      --ignore-fail-on-non-empty\n",
            "         ignore each failure to remove a non-empty directory\n",
            "  -p, --parents\n",
            "         remove DIRECTORY and its ancestors;\n",
            "         e.g., 'rmdir -p a/b' is similar to 'rmdir a/b a'\n",
            "  -v, --verbose\n",
            "         output a diagnostic for every directory processed\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "rmdir");
    out
}

fn ignorable_failure(ignore_non_empty: bool, errno: i32, dir: &[u8], sys: &dyn Sys) -> bool {
    if !ignore_non_empty {
        return false;
    }
    if errno == ENOTEMPTY || errno == EEXIST {
        return true;
    }
    if matches!(errno, EPERM | EACCES | EBUSY | EROFS) {
        return matches!(sys.read_dir(dir), Ok(entries) if !entries.is_empty());
    }
    false
}

fn emit_verbose(program_name: &[u8], dir: &[u8], locale: LocaleKind, sys: &mut dyn Sys) -> Result<(), i32> {
    let mut line = Vec::with_capacity(program_name.len() + dir.len() + 32);
    line.extend_from_slice(program_name);
    line.extend_from_slice(b": removing directory, ");
    line.extend_from_slice(&format_quoteaf(dir, locale));
    line.push(b'\n');
    write_stdout_checked(sys, program_name, &line, 1)
}

fn strip_trailing_slashes(buf: &mut Vec<u8>) {
    while buf.len() > 1 && buf.last() == Some(&b'/') {
        buf.pop();
    }
}

fn remove_parents(
    program_name: &[u8],
    dir: &[u8],
    ignore_non_empty: bool,
    verbose: bool,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let mut buf = dir.to_vec();
    strip_trailing_slashes(&mut buf);
    loop {
        let Some(mut slash) = buf.iter().rposition(|&b| b == b'/') else {
            break;
        };
        while slash > 0 && buf[slash] == b'/' {
            slash -= 1;
        }
        buf.truncate(slash + 1);

        if verbose {
            emit_verbose(program_name, &buf, locale, sys)?;
        }
        if let Err(errno) = sys.rmdir(&buf) {
            if ignorable_failure(ignore_non_empty, errno, &buf, sys) {
                return Ok(true);
            }
            let prefix = if errno != ENOTDIR {
                b"failed to remove directory ".as_slice()
            } else {
                b"failed to remove ".as_slice()
            };
            let mut msg = Vec::from(prefix);
            msg.extend_from_slice(&format_quoteaf(&buf, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return Ok(false);
        }
    }
    Ok(true)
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

    let mut remove_empty_parents = false;
    let mut ignore_non_empty = false;
    let mut verbose = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'p' as i32 => remove_empty_parents = true,
            OptEvent::Option { val, .. } if val == OPT_IGNORE_FAIL_ON_NON_EMPTY => {
                ignore_non_empty = true;
            }
            OptEvent::Option { val, .. } if val == b'v' as i32 => verbose = true,
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("rmdir", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let mut ok = true;
    for &dir in &parsed.operands {
        if verbose && emit_verbose(program_name, dir, locale, sys).is_err() {
            return 1;
        }
        if let Err(errno) = sys.rmdir(dir) {
            if ignorable_failure(ignore_non_empty, errno, dir, sys) {
                continue;
            }
            let mut custom_error = false;
            if errno == ENOTDIR && dir.ends_with(b"/") {
                let follow_issue_or_dir = match sys.stat(dir, true) {
                    Ok(st) => (st.mode & S_IFMT) == S_IFDIR,
                    Err(e) => e != ENOTDIR,
                };
                if follow_issue_or_dir {
                    let mut stripped = dir.to_vec();
                    strip_trailing_slashes(&mut stripped);
                    if sys.lstat_kind(&stripped) == Ok(FileKind::Symlink) {
                        let mut msg = Vec::from(&b"failed to remove "[..]);
                        msg.extend_from_slice(&format_quoteaf(dir, locale));
                        msg.extend_from_slice(b": Symbolic link not followed");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        custom_error = true;
                    }
                }
            }
            if !custom_error {
                let mut msg = Vec::from(&b"failed to remove "[..]);
                msg.extend_from_slice(&format_quoteaf(dir, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            }
            ok = false;
        } else if remove_empty_parents {
            match remove_parents(program_name, dir, ignore_non_empty, verbose, locale, sys) {
                Ok(parent_ok) => ok = parent_ok && ok,
                Err(code) => return code,
            }
        }
    }
    if ok { 0 } else { 1 }
}
