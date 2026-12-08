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
    if let Some(num) = spec.strip_prefix(b"+") {
        return parse_u32_strict(num).filter(|&v| v != u32::MAX);
    }
    if let Some(g) = lookup_group_by_name(group_db, spec) {
        return Some(g);
    }
    parse_u32_strict(spec).filter(|&v| v != u32::MAX)
}

pub fn resolve_uid(spec: &[u8], passwd_db: &[u8]) -> Option<u32> {
    if let Some(num) = spec.strip_prefix(b"+") {
        return parse_u32_strict(num).filter(|&v| v != u32::MAX);
    }
    if let Some(rec) = lookup_passwd_by_name(passwd_db, spec) {
        return Some(rec.uid);
    }
    parse_u32_strict(spec).filter(|&v| v != u32::MAX)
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

fn resolve_u32_id_part(part: &[u8]) -> Option<u32> {
    let raw = part.strip_prefix(b"+").unwrap_or(part);
    parse_u32_strict(raw).filter(|&v| v != u32::MAX)
}

fn try_parse_user_group_with_sep(
    spec: &[u8],
    sep_pos: Option<usize>,
    passwd_db: &[u8],
    group_db: &[u8],
) -> Result<(Option<u32>, Option<u32>), &'static [u8]> {
    if let Some(pos) = sep_pos {
        let u_part = &spec[..pos];
        let g_part = &spec[pos + 1..];
        let mut uid = None;
        let mut login_gid = None;
        if !u_part.is_empty() {
            if !u_part.starts_with(b"+") {
                if let Some(rec) = lookup_passwd_by_name(passwd_db, u_part) {
                    uid = Some(rec.uid);
                    if g_part.is_empty() {
                        login_gid = Some(rec.gid);
                    }
                }
            }
            if uid.is_none() {
                if g_part.is_empty() {
                    return Err(b"invalid spec");
                }
                if let Some(u) = resolve_u32_id_part(u_part) {
                    uid = Some(u);
                } else {
                    return Err(b"invalid user");
                }
            }
        }
        let gid = if !g_part.is_empty() {
            let resolved = if !g_part.starts_with(b"+") {
                lookup_group_by_name(group_db, g_part).or_else(|| resolve_u32_id_part(g_part))
            } else {
                resolve_u32_id_part(g_part)
            };
            let Some(g) = resolved else {
                return Err(b"invalid group");
            };
            Some(g)
        } else {
            login_gid
        };
        Ok((uid, gid))
    } else {
        let resolved = if !spec.starts_with(b"+") {
            lookup_passwd_by_name(passwd_db, spec)
                .map(|r| r.uid)
                .or_else(|| resolve_u32_id_part(spec))
        } else {
            resolve_u32_id_part(spec)
        };
        let Some(u) = resolved else {
            return Err(b"invalid user");
        };
        Ok((Some(u), None))
    }
}

pub fn format_spec_names(
    spec: &[u8],
    passwd_db: &[u8],
    group_db: &[u8],
) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    if spec.is_empty() {
        return (None, None);
    }
    let colon = spec.iter().position(|&b| b == b':');
    let sep = if colon.is_some() {
        colon
    } else if try_parse_user_group_with_sep(spec, None, passwd_db, group_db).is_ok() {
        None
    } else {
        spec.iter().position(|&b| b == b'.')
    };
    if let Some(pos) = sep {
        let u_part = &spec[..pos];
        let g_part = &spec[pos + 1..];
        let u_name = (!u_part.is_empty()).then(|| u_part.to_vec());
        let g_name = if !g_part.is_empty() {
            Some(g_part.to_vec())
        } else if !u_part.is_empty() && !u_part.starts_with(b"+") {
            lookup_passwd_by_name(passwd_db, u_part).map(|rec| format_gid_display(rec.gid, group_db))
        } else {
            None
        };
        (u_name, g_name)
    } else {
        (Some(spec.to_vec()), None)
    }
}

pub fn format_uid_name(uid: u32, passwd_db: &[u8]) -> Vec<u8> {
    format_uid_display(uid, passwd_db)
}

pub fn format_gid_name(gid: u32, group_db: &[u8]) -> Vec<u8> {
    format_gid_display(gid, group_db)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChangeStatus {
    Succeeded,
    Failed,
    NoChangeRequested,
}

fn join_opt_user_group(user: Option<&[u8]>, group: Option<&[u8]>) -> Option<Vec<u8>> {
    match (user, group) {
        (Some(u), Some(g)) => {
            let mut v = Vec::with_capacity(u.len() + 1 + g.len());
            v.extend_from_slice(u);
            v.push(b':');
            v.extend_from_slice(g);
            Some(v)
        }
        (Some(u), None) => Some(u.to_vec()),
        (None, Some(g)) => Some(g.to_vec()),
        (None, None) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn describe_change(
    path: &[u8],
    status: ChangeStatus,
    chown_mode: bool,
    old_user: Option<&[u8]>,
    old_group: Option<&[u8]>,
    new_user: Option<&[u8]>,
    new_group: Option<&[u8]>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) {
    let qpath = quote_shell_escape_always(path, locale);
    let spec = join_opt_user_group(new_user, new_group);
    let old_spec = join_opt_user_group(
        new_user.and(old_user),
        new_group.and(old_group),
    );
    let noun = if chown_mode || new_user.is_some() {
        &b"ownership"[..]
    } else {
        &b"group"[..]
    };
    let mut msg = Vec::new();
    match status {
        ChangeStatus::Succeeded => {
            if let (Some(os), Some(ns)) = (old_spec, spec) {
                msg.extend_from_slice(b"changed ");
                msg.extend_from_slice(noun);
                msg.extend_from_slice(b" of ");
                msg.extend_from_slice(&qpath);
                msg.extend_from_slice(b" from ");
                msg.extend_from_slice(&os);
                msg.extend_from_slice(b" to ");
                msg.extend_from_slice(&ns);
                msg.push(b'\n');
            } else {
                msg.extend_from_slice(b"no change to ownership of ");
                msg.extend_from_slice(&qpath);
                msg.push(b'\n');
            }
        }
        ChangeStatus::Failed => {
            msg.extend_from_slice(b"failed to change ");
            msg.extend_from_slice(noun);
            msg.extend_from_slice(b" of ");
            msg.extend_from_slice(&qpath);
            if let (Some(os), Some(ns)) = (old_spec, &spec) {
                msg.extend_from_slice(b" from ");
                msg.extend_from_slice(&os);
                msg.extend_from_slice(b" to ");
                msg.extend_from_slice(ns);
            } else if let Some(ns) = &spec {
                msg.extend_from_slice(b" to ");
                msg.extend_from_slice(ns);
            }
            msg.push(b'\n');
        }
        ChangeStatus::NoChangeRequested => {
            msg.extend_from_slice(noun);
            msg.extend_from_slice(b" of ");
            msg.extend_from_slice(&qpath);
            msg.extend_from_slice(b" retained");
            if let Some(os) = old_spec {
                msg.extend_from_slice(b" as ");
                msg.extend_from_slice(&os);
            }
            msg.push(b'\n');
        }
    }
    let _ = write_stdout_checked(sys, program_name, &msg, 1);
}

pub fn parse_user_group_spec(
    spec: &[u8],
    passwd_db: &[u8],
    group_db: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(Option<u32>, Option<u32>), i32> {
    if spec.is_empty() {
        return Ok((None, None));
    }
    let colon = spec.iter().position(|&b| b == b':');
    match try_parse_user_group_with_sep(spec, colon, passwd_db, group_db) {
        Ok(pair) => Ok(pair),
        Err(first_err) => {
            if colon.is_none() {
                if let Some(dot) = spec.iter().position(|&b| b == b'.') {
                    if let Ok(pair) = try_parse_user_group_with_sep(spec, Some(dot), passwd_db, group_db) {
                        let mut msg = Vec::from(&b"warning: '.' should be ':': "[..]);
                        msg.extend_from_slice(&quote_locale(spec, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return Ok(pair);
                    }
                }
            }
            let mut msg = Vec::from(first_err);
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(&quote_locale(spec, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            Err(1)
        }
    }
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
    parse_user_group_spec(raw_from, passwd_db, group_db, program_name, locale, sys)
}

#[allow(clippy::too_many_arguments)]
pub fn apply_ownership(
    path: &[u8],
    is_cli_arg: bool,
    chown_mode: bool,
    target_uid: Option<u32>,
    target_gid: Option<u32>,
    spec_user: Option<&[u8]>,
    spec_group: Option<&[u8]>,
    required_uid: Option<u32>,
    required_gid: Option<u32>,
    recursive: bool,
    deref: DerefMode,
    deref_chown: bool,
    preserve_root: bool,
    root_id: Option<(u64, u64)>,
    force_silent: bool,
    verbosity: Verbosity,
    ancestors: &mut Vec<(u64, u64)>,
    passwd_db: &[u8],
    group_db: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    apply_ownership_at(
        None,
        path,
        path,
        is_cli_arg,
        chown_mode,
        target_uid,
        target_gid,
        spec_user,
        spec_group,
        required_uid,
        required_gid,
        recursive,
        deref,
        deref_chown,
        preserve_root,
        root_id,
        force_silent,
        verbosity,
        ancestors,
        passwd_db,
        group_db,
        program_name,
        locale,
        sys,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_ownership_at(
    parent_fd: Option<i32>,
    leaf: &[u8],
    path: &[u8],
    is_cli_arg: bool,
    chown_mode: bool,
    target_uid: Option<u32>,
    target_gid: Option<u32>,
    spec_user: Option<&[u8]>,
    spec_group: Option<&[u8]>,
    required_uid: Option<u32>,
    required_gid: Option<u32>,
    recursive: bool,
    deref: DerefMode,
    deref_chown: bool,
    preserve_root: bool,
    root_id: Option<(u64, u64)>,
    force_silent: bool,
    verbosity: Verbosity,
    ancestors: &mut Vec<(u64, u64)>,
    passwd_db: &[u8],
    group_db: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let follow_sym = if recursive {
        match deref {
            DerefMode::Always => true,
            DerefMode::CliOnly => is_cli_arg,
            DerefMode::Never => false,
        }
    } else {
        false
    };

    let lst_res = match parent_fd {
        Some(pfd) => match sys.fstat_at(pfd, leaf, false) {
            Err(38) => sys.stat(path, false),
            other => other,
        },
        None => sys.stat(path, false),
    };
    let lst = match lst_res {
        Ok(s) => s,
        Err(errno) => {
            if !force_silent {
                let mut msg = Vec::from(&b"cannot access "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            }
            if verbosity == Verbosity::High {
                describe_change(
                    path,
                    ChangeStatus::Failed,
                    chown_mode,
                    None,
                    None,
                    spec_user,
                    spec_group,
                    program_name,
                    locale,
                    sys,
                );
            }
            return false;
        }
    };

    let is_symlink = (lst.mode & 0o170000) == 0o120000;
    let (eff_stat, is_dir) = if is_symlink && (follow_sym || deref_chown) {
        let st_res = match parent_fd {
            Some(pfd) => match sys.fstat_at(pfd, leaf, true) {
                Err(38) => sys.stat(path, true),
                other => other,
            },
            None => sys.stat(path, true),
        };
        match st_res {
            Ok(s) => (s, (s.mode & 0o170000) == 0o040000),
            Err(errno) => {
                if !force_silent {
                    let mut msg = Vec::from(&b"cannot dereference "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                }
                if verbosity == Verbosity::High {
                    describe_change(
                        path,
                        ChangeStatus::Failed,
                        chown_mode,
                        None,
                        None,
                        spec_user,
                        spec_group,
                        program_name,
                        locale,
                        sys,
                    );
                }
                return false;
            }
        }
    } else {
        (lst, (lst.mode & 0o170000) == 0o040000)
    };

    if recursive && preserve_root && is_dir && (!is_symlink || follow_sym) {
        if path == b"/" || root_id == Some((eff_stat.dev, eff_stat.ino)) {
            if path == b"/" {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"it is dangerous to operate recursively on '/'",
                    ),
                );
            } else {
                let mut msg = Vec::from(b"it is dangerous to operate recursively on ");
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                msg.extend_from_slice(b" (same as '/')");
                emit_stderr(sys, &format_error(program_name, None, &msg));
            }
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"use --no-preserve-root to override this failsafe",
                ),
            );
            return false;
        }
    }

    // Pin directory descriptor before mutating when recursing to prevent TOCTOU tree escape (N09).
    let mut pinned_dir_fd: Option<i32> = None;
    let mut use_fallback_readdir = false;
    if recursive && is_dir && (!is_symlink || follow_sym) {
        let base_fd = parent_fd.unwrap_or(rustbox_sys::AT_FDCWD);
        let nofollow_dir = !is_symlink || !follow_sym;
        match sys.open_dir_at(base_fd, leaf, nofollow_dir) {
            Ok(dfd) => match sys.fstat_fd(dfd) {
                Ok(dst)
                    if (dst.mode & 0o170000) == 0o040000
                        && dst.dev == eff_stat.dev
                        && dst.ino == eff_stat.ino =>
                {
                    pinned_dir_fd = Some(dfd);
                }
                Ok(_) => {
                    let _ = sys.close_fd(dfd);
                    if !force_silent {
                        let mut msg = Vec::from(&b"directory replaced during traversal: "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                    }
                    return false;
                }
                Err(errno) => {
                    let _ = sys.close_fd(dfd);
                    if !force_silent {
                        let mut msg = Vec::from(&b"cannot access "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    }
                    return false;
                }
            },
            Err(38) => {
                use_fallback_readdir = true;
            }
            Err(_) => {}
        }
    }

    let mut ok = true;
    let uid_matches = required_uid.is_none_or(|u| u == eff_stat.uid);
    let gid_matches = required_gid.is_none_or(|g| g == eff_stat.gid);
    let do_chown = uid_matches && gid_matches;
    let mut changed = false;

    if do_chown {
        let chown_res = if let Some(dfd) = pinned_dir_fd {
            match sys.fchown_fd(dfd, target_uid, target_gid) {
                Err(38) => match parent_fd {
                    Some(pfd) => match sys.fchown_at(pfd, leaf, target_uid, target_gid, deref_chown) {
                        Err(38) => sys.chown_path(path, target_uid, target_gid, deref_chown),
                        other => other,
                    },
                    None => sys.chown_path(path, target_uid, target_gid, deref_chown),
                },
                other => other,
            }
        } else if let Some(pfd) = parent_fd {
            match sys.fchown_at(pfd, leaf, target_uid, target_gid, deref_chown) {
                Err(38) => sys.chown_path(path, target_uid, target_gid, deref_chown),
                other => other,
            }
        } else {
            sys.chown_path(path, target_uid, target_gid, deref_chown)
        };
        if let Err(errno) = chown_res {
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
        } else {
            let uid_changed = target_uid.is_some_and(|u| u != eff_stat.uid);
            let gid_changed = target_gid.is_some_and(|g| g != eff_stat.gid);
            changed = uid_changed || gid_changed;
        }
    }

    if verbosity != Verbosity::Off && (changed || verbosity == Verbosity::High) {
        let ch_status = if !ok {
            ChangeStatus::Failed
        } else if !changed {
            ChangeStatus::NoChangeRequested
        } else {
            ChangeStatus::Succeeded
        };
        let old_u = format_uid_display(eff_stat.uid, passwd_db);
        let old_g = format_gid_display(eff_stat.gid, group_db);
        describe_change(
            path,
            ch_status,
            chown_mode,
            Some(&old_u),
            Some(&old_g),
            spec_user,
            spec_group,
            program_name,
            locale,
            sys,
        );
    }

    if recursive && is_dir && (!is_symlink || follow_sym) {
        let dev_ino = (eff_stat.dev, eff_stat.ino);
        if ancestors.contains(&dev_ino) {
            if let Some(dfd) = pinned_dir_fd {
                let _ = sys.close_fd(dfd);
            }
            return ok;
        }
        ancestors.push(dev_ino);
        if let Some(dfd) = pinned_dir_fd {
            match sys.read_dir_fd(dfd) {
                Ok(mut entries) => {
                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                    for (name, _) in entries {
                        if name == b"." || name == b".." {
                            continue;
                        }
                        let mut child = path.to_vec();
                        if !child.ends_with(b"/") {
                            child.push(b'/');
                        }
                        child.extend_from_slice(&name);
                        if !apply_ownership_at(
                            Some(dfd),
                            &name,
                            &child,
                            false,
                            chown_mode,
                            target_uid,
                            target_gid,
                            spec_user,
                            spec_group,
                            required_uid,
                            required_gid,
                            true,
                            deref,
                            deref_chown,
                            preserve_root,
                            root_id,
                            force_silent,
                            verbosity,
                            ancestors,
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
            let _ = sys.close_fd(dfd);
        } else if use_fallback_readdir {
            match sys.read_dir(path) {
                Ok(mut entries) => {
                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                    for (name, _) in entries {
                        if name == b"." || name == b".." {
                            continue;
                        }
                        let mut child = path.to_vec();
                        if !child.ends_with(b"/") {
                            child.push(b'/');
                        }
                        child.extend_from_slice(&name);
                        if !apply_ownership_at(
                            None,
                            &child,
                            &child,
                            false,
                            chown_mode,
                            target_uid,
                            target_gid,
                            spec_user,
                            spec_group,
                            required_uid,
                            required_gid,
                            true,
                            deref,
                            deref_chown,
                            preserve_root,
                            root_id,
                            force_silent,
                            verbosity,
                            ancestors,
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
        } else {
            if !force_silent {
                let mut msg = Vec::from(&b"cannot read directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(13), &msg));
            }
            ok = false;
        }
        ancestors.pop();
    } else if let Some(dfd) = pinned_dir_fd {
        let _ = sys.close_fd(dfd);
    }

    ok
}

#[cfg(test)]
mod tests {
    use super::{resolve_gid, resolve_uid};

    #[test]
    fn leading_plus_forces_numeric_id_resolution() {
        let group_db = b"+1002:x:9999:\n";
        let passwd_db = b"+1001:x:8888:1002::/:/bin/sh\n";
        assert_eq!(resolve_gid(b"+1002", group_db), Some(1002));
        assert_eq!(resolve_gid(b"+4294967295", group_db), None);
        assert_eq!(resolve_uid(b"+1001", passwd_db), Some(1001));
        assert_eq!(resolve_uid(b"+4294967295", passwd_db), None);
    }
}
