// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::Sys;

use crate::chown_common::{
    CHOWN_CHGRP_SPECS, DEREF_VAL, DerefMode, FROM_VAL, NO_PRESERVE_ROOT_VAL, PRESERVE_ROOT_VAL,
    REFERENCE_VAL, Verbosity, apply_ownership, format_gid_name, parse_from_spec, resolve_gid,
};
use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... GROUP FILE...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... --reference=RFILE FILE...\n",
            "Change the group of each FILE to GROUP.\n",
            "With --reference, change the group of each FILE to that of RFILE.\n\n",
            "  -c, --changes\n",
            "         like verbose but report only when a change is made\n",
            "  -f, --silent, --quiet\n",
            "         suppress most error messages\n",
            "  -v, --verbose\n",
            "         output a diagnostic for every file processed\n",
            "      --dereference\n",
            "         affect the referent of each symbolic link (this is\n",
            "         the default), rather than the symbolic link itself\n",
            "  -h, --no-dereference\n",
            "         affect symbolic links instead of any referenced file;\n",
            "         useful only on systems that can change the ownership of a symlink\n",
            "      --from=CURRENT_OWNER:CURRENT_GROUP\n",
            "         change the ownership of each file only if its\n",
            "         current owner and/or group match those specified here.\n",
            "         Either may be omitted, in which case a match\n",
            "         is not required for the omitted attribute\n",
            "      --no-preserve-root\n",
            "         do not treat '/' specially (the default)\n",
            "      --preserve-root\n",
            "         fail to operate recursively on '/'\n",
            "      --reference=RFILE\n",
            "         use RFILE's ownership rather than specifying values.\n",
            "         RFILE is always dereferenced if a symbolic link.\n",
            "  -R, --recursive\n",
            "         operate on files and directories recursively\n\n",
            "The following options modify how a hierarchy is traversed when the -R\n",
            "option is also specified.  If more than one is specified, only the final\n",
            "one takes effect. -P is the default.\n\n",
            "  -H\n",
            "         if a command line argument is a symlink to a directory, traverse it\n",
            "  -L\n",
            "         traverse every symbolic link to a directory encountered\n",
            "  -P\n",
            "         do not traverse any symbolic links\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nExamples:\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" staff /u      Change the group of /u to \"staff\".\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -hR staff /u  Change the group of /u and subfiles to \"staff\".\n");
    append_ancillary_info(&mut out, "chgrp");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &CHOWN_CHGRP_SPECS,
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

    let mut verbosity = Verbosity::Off;
    let mut force_silent = false;
    let mut explicit_deref: Option<bool> = None;
    let mut preserve_root = false;
    let mut recursive = false;
    let mut deref = DerefMode::Never;
    let mut reference: Option<&[u8]> = None;
    let mut from_spec: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("chgrp", &["David MacKenzie", "Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'c' as i32 => verbosity = Verbosity::Changes,
                x if x == b'f' as i32 => force_silent = true,
                x if x == b'v' as i32 => verbosity = Verbosity::High,
                DEREF_VAL => explicit_deref = Some(true),
                x if x == b'h' as i32 => explicit_deref = Some(false),
                FROM_VAL => from_spec = arg,
                NO_PRESERVE_ROOT_VAL => preserve_root = false,
                PRESERVE_ROOT_VAL => preserve_root = true,
                REFERENCE_VAL => reference = arg,
                x if x == b'R' as i32 => recursive = true,
                x if x == b'H' as i32 => deref = DerefMode::CliOnly,
                x if x == b'L' as i32 => deref = DerefMode::Always,
                x if x == b'P' as i32 => deref = DerefMode::Never,
                _ => {}
            },
        }
    }

    if recursive && deref == DerefMode::Never && explicit_deref == Some(true) {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"-R --dereference requires either -H or -L"),
        );
        return 1;
    }
    let deref_chown = if recursive && deref == DerefMode::Never {
        explicit_deref == Some(true)
    } else {
        explicit_deref != Some(false)
    };

    let group_db = sys.read_file(b"/etc/group").unwrap_or_default();
    let passwd_db = sys.read_file(b"/etc/passwd").unwrap_or_default();

    let (required_uid, required_gid) =
        match parse_from_spec(from_spec, &passwd_db, &group_db, program_name, locale, sys) {
            Ok(pair) => pair,
            Err(code) => return code,
        };

    let (target_gid, spec_group, files): (Option<u32>, Option<Vec<u8>>, &[&[u8]]) =
        if let Some(rf) = reference {
            if parsed.operands.is_empty() {
                emit_stderr(sys, &format_missing_operand(program_name));
                return 1;
            }
            let st = match sys.stat(rf, true) {
                Ok(s) => s,
                Err(errno) => {
                    let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(rf, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return 1;
                }
            };
            (Some(st.gid), Some(format_gid_name(st.gid, &group_db)), &parsed.operands)
        } else if parsed.operands.is_empty() {
            emit_stderr(sys, &format_missing_operand(program_name));
            return 1;
        } else if parsed.operands.len() == 1 {
            emit_stderr(
                sys,
                &format_missing_operand_after(program_name, parsed.operands[0], locale),
            );
            return 1;
        } else {
            let gspec = parsed.operands[0];
            if gspec.is_empty() {
                (None, None, &parsed.operands[1..])
            } else {
                let Some(g) = resolve_gid(gspec, &group_db) else {
                    let mut msg = Vec::from(&b"invalid group: "[..]);
                    msg.extend_from_slice(&quote_locale(gspec, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                (Some(g), Some(gspec.to_vec()), &parsed.operands[1..])
            }
        };

    let root_id = if recursive && preserve_root {
        match sys.stat(b"/", true) {
            Ok(st) => Some((st.dev, st.ino)),
            Err(errno) => {
                let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(b"/", locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        }
    } else {
        None
    };

    let mut ancestors = Vec::new();
    let mut ok = true;
    for &f in files {
        if !apply_ownership(
            f,
            true,
            false,
            None,
            target_gid,
            None,
            spec_group.as_deref(),
            required_uid,
            required_gid,
            recursive,
            deref,
            deref_chown,
            preserve_root,
            root_id,
            force_silent,
            verbosity,
            &mut ancestors,
            &passwd_db,
            &group_db,
            program_name,
            locale,
            sys,
        ) {
            ok = false;
        }
    }
    i32::from(!ok)
}
