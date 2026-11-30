// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_missing_operand, format_missing_operand_after,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::passwd::{lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const DEREF_VAL: i32 = 256;
const FROM_VAL: i32 = 257;
const NO_PRESERVE_ROOT_VAL: i32 = 258;
const PRESERVE_ROOT_VAL: i32 = 259;
const REFERENCE_VAL: i32 = 260;

const SPECS: [OptSpec<'static>; 14] = [
    OptSpec { long: "changes", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "silent", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "quiet", short: None, arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "dereference", short: None, arg_kind: OptArgKind::None, val: DEREF_VAL },
    OptSpec { long: "no-dereference", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "from", short: None, arg_kind: OptArgKind::Required, val: FROM_VAL },
    OptSpec { long: "no-preserve-root", short: None, arg_kind: OptArgKind::None, val: NO_PRESERVE_ROOT_VAL },
    OptSpec { long: "preserve-root", short: None, arg_kind: OptArgKind::None, val: PRESERVE_ROOT_VAL },
    OptSpec { long: "reference", short: None, arg_kind: OptArgKind::Required, val: REFERENCE_VAL },
    OptSpec { long: "recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verbosity {
    Off,
    Changes,
    High,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DerefMode {
    CliOnly,
    Always,
    Never,
}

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

fn parse_u32_strict(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0u32;
    for &b in raw {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

fn resolve_gid(spec: &[u8], group_db: &[u8]) -> Option<u32> {
    if let Some(g) = lookup_group_by_name(group_db, spec) {
        return Some(g);
    }
    parse_u32_strict(spec)
}

fn resolve_uid(spec: &[u8], passwd_db: &[u8]) -> Option<u32> {
    if let Some(rec) = lookup_passwd_by_name(passwd_db, spec) {
        return Some(rec.uid);
    }
    parse_u32_strict(spec)
}

fn format_gid_display(gid: u32, group_db: &[u8]) -> Vec<u8> {
    if let Some(name) = lookup_group_by_gid(group_db, gid) {
        name.to_vec()
    } else {
        format!("{gid}").into_bytes()
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_chgrp(
    path: &[u8],
    is_cli_arg: bool,
    target_gid: u32,
    required_uid: Option<u32>,
    required_gid: Option<u32>,
    recursive: bool,
    deref: DerefMode,
    explicit_deref: Option<bool>,
    preserve_root: bool,
    force_silent: bool,
    verbosity: Verbosity,
    group_db: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let follow_stat = match explicit_deref {
        Some(true) => is_cli_arg || !recursive || deref == DerefMode::Always,
        Some(false) => false,
        None => is_cli_arg && !recursive || (recursive && deref == DerefMode::Always),
    };
    let follow_sym = if recursive {
        match deref {
            DerefMode::Always => true,
            DerefMode::CliOnly => is_cli_arg,
            DerefMode::Never => false,
        }
    } else {
        explicit_deref.unwrap_or(true)
    };
    let deref_chown = explicit_deref.unwrap_or(!recursive || follow_sym);

    let lst = match sys.stat(path, false) {
        Ok(s) => s,
        Err(errno) => {
            if !force_silent {
                let mut msg = Vec::from(&b"cannot access "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            }
            return false;
        }
    };

    let is_symlink = (lst.mode & 0o170000) == 0o120000;
    let (eff_stat, is_dir) = if is_symlink && (follow_stat || deref_chown) {
        match sys.stat(path, true) {
            Ok(s) => (s, (s.mode & 0o170000) == 0o040000),
            Err(errno) => {
                if !force_silent {
                    let mut msg = Vec::from(&b"cannot dereference "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                }
                return false;
            }
        }
    } else {
        (lst, (lst.mode & 0o170000) == 0o040000)
    };

    let mut ok = true;
    let uid_matches = required_uid.is_none_or(|u| u == eff_stat.uid);
    let gid_matches = required_gid.is_none_or(|g| g == eff_stat.gid);

    if uid_matches && gid_matches {
        let changed = eff_stat.gid != target_gid;
        if let Err(errno) = sys.chown_path(path, None, Some(target_gid), deref_chown) {
            if !force_silent {
                let mut msg = Vec::from(&b"changing group of "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            }
            ok = false;
        } else if verbosity == Verbosity::High || (verbosity == Verbosity::Changes && changed) {
            let old_s = format_gid_display(eff_stat.gid, group_db);
            let new_s = format_gid_display(target_gid, group_db);
            let mut msg = Vec::new();
            if changed {
                msg.extend_from_slice(b"changed group of ");
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                msg.extend_from_slice(b" from ");
                msg.extend_from_slice(&old_s);
                msg.extend_from_slice(b" to ");
                msg.extend_from_slice(&new_s);
                msg.push(b'\n');
            } else {
                msg.extend_from_slice(b"group of ");
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                msg.extend_from_slice(b" retained as ");
                msg.extend_from_slice(&new_s);
                msg.push(b'\n');
            }
            let _ = write_stdout_checked(sys, program_name, &msg, 1);
        }
    }

    if recursive && is_dir && (!is_symlink || follow_sym) {
        if preserve_root && path == b"/" {
            emit_stderr(
                sys,
                &format_error(program_name, None, b"it is dangerous to operate recursively on '/'"),
            );
            return false;
        }
        match sys.read_dir(path) {
            Ok(mut entries) => {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, _) in entries {
                    let mut child = path.to_vec();
                    if !child.ends_with(b"/") {
                        child.push(b'/');
                    }
                    child.extend_from_slice(&name);
                    if !apply_chgrp(
                        &child,
                        false,
                        target_gid,
                        required_uid,
                        required_gid,
                        true,
                        deref,
                        explicit_deref,
                        preserve_root,
                        force_silent,
                        verbosity,
                        group_db,
                        program_name,
                        locale,
                        sys,
                    ) {
                        ok = false;
                    }
                }
            }
            Err(errno) => {
                if !force_silent {
                    let mut msg = Vec::from(&b"cannot read directory "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                }
                ok = false;
            }
        }
    }

    ok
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

    let group_db = sys.read_file(b"/etc/group").unwrap_or_default();
    let passwd_db = sys.read_file(b"/etc/passwd").unwrap_or_default();

    let (required_uid, required_gid) = if let Some(raw_from) = from_spec {
        if let Some(colon) = raw_from.iter().position(|&b| b == b':') {
            let u_part = &raw_from[..colon];
            let g_part = &raw_from[colon + 1..];
            let ru = if u_part.is_empty() {
                None
            } else {
                let Some(u) = resolve_uid(u_part, &passwd_db) else {
                    let mut msg = Vec::from(&b"invalid user: "[..]);
                    msg.extend_from_slice(&quote_locale(u_part, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                Some(u)
            };
            let rg = if g_part.is_empty() {
                None
            } else {
                let Some(g) = resolve_gid(g_part, &group_db) else {
                    let mut msg = Vec::from(&b"invalid group: "[..]);
                    msg.extend_from_slice(&quote_locale(g_part, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                Some(g)
            };
            (ru, rg)
        } else if raw_from.is_empty() {
            (None, None)
        } else {
            let Some(u) = resolve_uid(raw_from, &passwd_db) else {
                let mut msg = Vec::from(&b"invalid user: "[..]);
                msg.extend_from_slice(&quote_locale(raw_from, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            };
            (Some(u), None)
        }
    } else {
        (None, None)
    };

    let (target_gid, files): (u32, &[&[u8]]) = if let Some(rf) = reference {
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
        (st.gid, &parsed.operands)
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
        let Some(gid) = resolve_gid(gspec, &group_db) else {
            let mut msg = Vec::from(&b"invalid group: "[..]);
            msg.extend_from_slice(&quote_locale(gspec, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        };
        (gid, &parsed.operands[1..])
    };

    let _ = append_try_help;
    let mut ok = true;
    for &f in files {
        if !apply_chgrp(
            f,
            true,
            target_gid,
            required_uid,
            required_gid,
            recursive,
            deref,
            explicit_deref,
            preserve_root,
            force_silent,
            verbosity,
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
