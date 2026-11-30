// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::getopt::{OptArgKind, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_passwd_by_uid,
};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

pub const DEREF_VAL: i32 = 256;
pub const FROM_VAL: i32 = 257;
pub const NO_PRESERVE_ROOT_VAL: i32 = 258;
pub const PRESERVE_ROOT_VAL: i32 = 259;
pub const REFERENCE_VAL: i32 = 260;

pub const CHOWN_CHGRP_SPECS: [OptSpec<'static>; 14] = [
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
pub enum Verbosity {
    Off,
    Changes,
    High,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DerefMode {
    CliOnly,
    Always,
    Never,
}

pub fn parse_u32_strict(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0u32;
    for &b in raw {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

pub fn resolve_gid(spec: &[u8], group_db: &[u8]) -> Option<u32> {
    if let Some(g) = lookup_group_by_name(group_db, spec) {
        return Some(g);
    }
    parse_u32_strict(spec)
}

pub fn resolve_uid(spec: &[u8], passwd_db: &[u8]) -> Option<u32> {
    if let Some(rec) = lookup_passwd_by_name(passwd_db, spec) {
        return Some(rec.uid);
    }
    parse_u32_strict(spec)
}

fn format_uid_display(uid: u32, passwd_db: &[u8]) -> Vec<u8> {
    if let Some(rec) = lookup_passwd_by_uid(passwd_db, uid) {
        rec.name.to_vec()
    } else {
        format!("{uid}").into_bytes()
    }
}

fn format_gid_display(gid: u32, group_db: &[u8]) -> Vec<u8> {
    if let Some(name) = lookup_group_by_gid(group_db, gid) {
        name.to_vec()
    } else {
        format!("{gid}").into_bytes()
    }
}

pub fn format_owner_group(uid: u32, gid: u32, passwd_db: &[u8], group_db: &[u8]) -> Vec<u8> {
    let mut out = format_uid_display(uid, passwd_db);
    out.push(b':');
    out.extend_from_slice(&format_gid_display(gid, group_db));
    out
}

pub fn parse_from_spec(
    from_spec: Option<&[u8]>,
    passwd_db: &[u8],
    group_db: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(Option<u32>, Option<u32>), i32> {
    let Some(raw_from) = from_spec else {
        return Ok((None, None));
    };
    if let Some(colon) = raw_from.iter().position(|&b| b == b':') {
        let u_part = &raw_from[..colon];
        let g_part = &raw_from[colon + 1..];
        let ru = if u_part.is_empty() {
            None
        } else {
            let Some(u) = resolve_uid(u_part, passwd_db) else {
                let mut msg = Vec::from(&b"invalid user: "[..]);
                msg.extend_from_slice(&quote_locale(u_part, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return Err(1);
            };
            Some(u)
        };
        let rg = if g_part.is_empty() {
            None
        } else {
            let Some(g) = resolve_gid(g_part, group_db) else {
                let mut msg = Vec::from(&b"invalid group: "[..]);
                msg.extend_from_slice(&quote_locale(g_part, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return Err(1);
            };
            Some(g)
        };
        Ok((ru, rg))
    } else if raw_from.is_empty() {
        Ok((None, None))
    } else {
        let Some(u) = resolve_uid(raw_from, passwd_db) else {
            let mut msg = Vec::from(&b"invalid user: "[..]);
            msg.extend_from_slice(&quote_locale(raw_from, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        };
        Ok((Some(u), None))
    }
}

#[allow(clippy::too_many_arguments)]
pub fn apply_ownership(
    path: &[u8],
    is_cli_arg: bool,
    chown_mode: bool,
    target_uid: Option<u32>,
    target_gid: Option<u32>,
    required_uid: Option<u32>,
    required_gid: Option<u32>,
    recursive: bool,
    deref: DerefMode,
    explicit_deref: Option<bool>,
    preserve_root: bool,
    force_silent: bool,
    verbosity: Verbosity,
    passwd_db: &[u8],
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
        let new_uid = target_uid.unwrap_or(eff_stat.uid);
        let new_gid = target_gid.unwrap_or(eff_stat.gid);
        let changed = new_uid != eff_stat.uid || new_gid != eff_stat.gid;
        if let Err(errno) = sys.chown_path(path, target_uid, target_gid, deref_chown) {
            if !force_silent {
                let prefix = if chown_mode {
                    &b"changing ownership of "[..]
                } else {
                    &b"changing group of "[..]
                };
                let mut msg = Vec::from(prefix);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            }
            ok = false;
        } else if verbosity == Verbosity::High || (verbosity == Verbosity::Changes && changed) {
            let mut msg = Vec::new();
            let qpath = quote_shell_escape_always(path, locale);
            if chown_mode {
                let (old_s, new_s) = match (target_uid, target_gid) {
                    (Some(_), Some(_)) => (
                        format_owner_group(eff_stat.uid, eff_stat.gid, passwd_db, group_db),
                        format_owner_group(new_uid, new_gid, passwd_db, group_db),
                    ),
                    (Some(_), None) => (
                        format_uid_display(eff_stat.uid, passwd_db),
                        format_uid_display(new_uid, passwd_db),
                    ),
                    (None, Some(_)) => (
                        format_gid_display(eff_stat.gid, group_db),
                        format_gid_display(new_gid, group_db),
                    ),
                    (None, None) => (
                        format_owner_group(eff_stat.uid, eff_stat.gid, passwd_db, group_db),
                        format_owner_group(new_uid, new_gid, passwd_db, group_db),
                    ),
                };
                if changed {
                    msg.extend_from_slice(b"changed ownership of ");
                    msg.extend_from_slice(&qpath);
                    msg.extend_from_slice(b" from ");
                    msg.extend_from_slice(&old_s);
                    msg.extend_from_slice(b" to ");
                    msg.extend_from_slice(&new_s);
                    msg.push(b'\n');
                } else {
                    msg.extend_from_slice(b"ownership of ");
                    msg.extend_from_slice(&qpath);
                    msg.extend_from_slice(b" retained as ");
                    msg.extend_from_slice(&new_s);
                    msg.push(b'\n');
                }
            } else {
                let old_s = format_gid_display(eff_stat.gid, group_db);
                let new_s = format_gid_display(new_gid, group_db);
                if changed {
                    msg.extend_from_slice(b"changed group of ");
                    msg.extend_from_slice(&qpath);
                    msg.extend_from_slice(b" from ");
                    msg.extend_from_slice(&old_s);
                    msg.extend_from_slice(b" to ");
                    msg.extend_from_slice(&new_s);
                    msg.push(b'\n');
                } else {
                    msg.extend_from_slice(b"group of ");
                    msg.extend_from_slice(&qpath);
                    msg.extend_from_slice(b" retained as ");
                    msg.extend_from_slice(&new_s);
                    msg.push(b'\n');
                }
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
                    if !apply_ownership(
                        &child,
                        false,
                        chown_mode,
                        target_uid,
                        target_gid,
                        required_uid,
                        required_gid,
                        true,
                        deref,
                        explicit_deref,
                        preserve_root,
                        force_silent,
                        verbosity,
                        passwd_db,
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
