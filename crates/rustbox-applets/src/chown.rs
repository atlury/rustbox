// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    format_error, format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_core::passwd::lookup_passwd_by_name;
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::Sys;

use crate::chown_common::{
    CHOWN_CHGRP_SPECS, DEREF_VAL, DerefMode, FROM_VAL, NO_PRESERVE_ROOT_VAL, PRESERVE_ROOT_VAL,
    REFERENCE_VAL, Verbosity, apply_ownership, parse_from_spec, parse_u32_strict, resolve_gid,
    resolve_uid,
};
use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [OWNER][:[GROUP]] FILE...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... --reference=RFILE FILE...\n",
            "Change the owner and/or group of each FILE to OWNER and/or GROUP.\n",
            "With --reference, change the owner and group of each FILE to those of RFILE.\n\n",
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
            "      --help\n",
            "         display this help and exit\n",
            "      --version\n",
            "         output version information and exit\n\n",
            "Owner is unchanged if missing.  Group is unchanged if missing, but changed\n",
            "to login group if implied by a ':' following a symbolic OWNER.\n",
            "OWNER and GROUP may be numeric as well as symbolic.\n\n",
            "Examples:\n  ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" root /u        Change the owner of /u to \"root\".\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" root:staff /u  Likewise, but also change its group to \"staff\".\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " -hR root /u    Change the owner of /u and subfiles to \"root\".\n\n",
            "Report bugs to: <bug-coreutils@gnu.org>.\n",
            "GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n",
            "General help using GNU software: <https://www.gnu.org/gethelp/>\n",
            "Full documentation <https://www.gnu.org/software/coreutils/chown>\n",
            "or available locally via: info '(coreutils) chown invocation'\n",
        )
        .as_bytes(),
    );
    out
}

fn parse_chown_spec(
    spec: &[u8],
    passwd_db: &[u8],
    group_db: &[u8],
    program_name: &[u8],
    locale: rustbox_core::locale::LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(Option<u32>, Option<u32>), i32> {
    if spec.is_empty() {
        return Ok((None, None));
    }
    if let Some(colon) = spec.iter().position(|&b| b == b':') {
        let u_part = &spec[..colon];
        let g_part = &spec[colon + 1..];
        let mut uid = None;
        let mut login_gid = None;
        if !u_part.is_empty() {
            if let Some(rec) = lookup_passwd_by_name(passwd_db, u_part) {
                uid = Some(rec.uid);
                login_gid = Some(rec.gid);
            } else if let Some(u) = parse_u32_strict(u_part) {
                uid = Some(u);
                if g_part.is_empty() {
                    let mut msg = Vec::from(&b"cannot omit group after numeric owner: "[..]);
                    msg.extend_from_slice(&quote_locale(spec, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return Err(1);
                }
            } else {
                let mut msg = Vec::from(&b"invalid user: "[..]);
                msg.extend_from_slice(&quote_locale(spec, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return Err(1);
            }
        }
        let gid = if !g_part.is_empty() {
            let Some(g) = resolve_gid(g_part, group_db) else {
                let mut msg = Vec::from(&b"invalid group: "[..]);
                msg.extend_from_slice(&quote_locale(spec, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return Err(1);
            };
            Some(g)
        } else {
            login_gid
        };
        Ok((uid, gid))
    } else {
        let Some(u) = resolve_uid(spec, passwd_db) else {
            let mut msg = Vec::from(&b"invalid user: "[..]);
            msg.extend_from_slice(&quote_locale(spec, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        };
        Ok((Some(u), None))
    }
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
                let text = format_version("chown", &["David MacKenzie", "Jim Meyering"]);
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

    let group_db = sys.read_file(b"/etc/group").unwrap_or_default();
    let passwd_db = sys.read_file(b"/etc/passwd").unwrap_or_default();

    let (required_uid, required_gid) =
        match parse_from_spec(from_spec, &passwd_db, &group_db, program_name, locale, sys) {
            Ok(pair) => pair,
            Err(code) => return code,
        };

    let (target_uid, target_gid, files): (Option<u32>, Option<u32>, &[&[u8]]) =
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
            (Some(st.uid), Some(st.gid), &parsed.operands)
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
            let spec = parsed.operands[0];
            let (u, g) = match parse_chown_spec(spec, &passwd_db, &group_db, program_name, locale, sys) {
                Ok(ug) => ug,
                Err(code) => return code,
            };
            (u, g, &parsed.operands[1..])
        };

    let mut ok = true;
    for &f in files {
        if !apply_ownership(
            f,
            true,
            true,
            target_uid,
            target_gid,
            required_uid,
            required_gid,
            recursive,
            deref,
            explicit_deref,
            preserve_root,
            force_silent,
            verbosity,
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
