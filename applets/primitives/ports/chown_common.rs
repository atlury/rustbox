// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    format_error, format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_passwd_by_uid,
};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::primitives::{AttrOp, Sys};

use super::copy_common::{emit_path_err, join_path};
use crate::common::{
    current_locale, emit_err, emit_stderr, emit_stdout_exit, gnu_help, sort_dir_entries,
    write_stdout_checked,
};

pub const DEREF_VAL: i32 = 256;
pub const FROM_VAL: i32 = 257;
pub const NO_PRESERVE_ROOT_VAL: i32 = 258;
pub const PRESERVE_ROOT_VAL: i32 = 259;
pub const REFERENCE_VAL: i32 = 260;

pub const CHOWN_CHGRP_SPECS: [OptSpec<'static>; 14] = [
    OptSpec::flag("changes", b'c'),
    OptSpec::flag("silent", b'f'),
    OptSpec::long_flag("quiet", b'f' as i32),
    OptSpec::flag("verbose", b'v'),
    OptSpec::long_flag("dereference", DEREF_VAL),
    OptSpec::flag("no-dereference", b'h'),
    OptSpec::long_req("from", FROM_VAL),
    OptSpec::long_flag("no-preserve-root", NO_PRESERVE_ROOT_VAL),
    OptSpec::long_flag("preserve-root", PRESERVE_ROOT_VAL),
    OptSpec::long_req("reference", REFERENCE_VAL),
    OptSpec::flag("recursive", b'R'),
    OptSpec::short_flag(b'H'),
    OptSpec::short_flag(b'L'),
    OptSpec::short_flag(b'P'),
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

pub fn emit_preserve_root_fail(
    sys: &mut Sys,
    program_name: &[u8],
    path: &[u8],
    locale: LocaleKind,
) -> bool {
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
        let mut msg = b"it is dangerous to operate recursively on ".to_vec();
        push_bytes!(msg, &quote_shell_escape_always(path, locale), b" (same as '/')");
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
    false
}

pub fn parse_u32_strict(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    raw.iter()
        .try_fold(0u32, |val, &b| val.checked_mul(10)?.checked_add(u32::from(b - b'0')))
}

pub fn resolve_gid(spec: &[u8], group_db: &[u8]) -> Option<u32> {
    if let Some(num) = spec.strip_prefix(b"+") {
        return parse_u32_strict(num).filter(|&v| v != u32::MAX);
    }
    lookup_group_by_name(group_db, spec)
        .or_else(|| parse_u32_strict(spec).filter(|&v| v != u32::MAX))
}

fn format_uid_display(uid: u32, passwd_db: &[u8]) -> Vec<u8> {
    lookup_passwd_by_uid(passwd_db, uid)
        .map_or_else(|| format!("{uid}").into_bytes(), |rec| rec.name.to_vec())
}

fn format_gid_display(gid: u32, group_db: &[u8]) -> Vec<u8> {
    lookup_group_by_gid(group_db, gid)
        .map_or_else(|| format!("{gid}").into_bytes(), <[u8]>::to_vec)
}

fn resolve_u32_id_part(part: &[u8]) -> Option<u32> {
    parse_u32_strict(part.strip_prefix(b"+").unwrap_or(part)).filter(|&v| v != u32::MAX)
}

fn try_parse_user_group_with_sep(
    spec: &[u8],
    sep_pos: Option<usize>,
    passwd_db: &[u8],
    group_db: &[u8],
) -> Result<(Option<u32>, Option<u32>), &'static [u8]> {
    if let Some(pos) = sep_pos {
        let (u_part, g_part) = (&spec[..pos], &spec[pos + 1..]);
        let (mut uid, mut login_gid) = (None, None);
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
                uid = Some(resolve_u32_id_part(u_part).ok_or(b"invalid user".as_slice())?);
            }
        }
        let gid = if !g_part.is_empty() {
            let resolved = if !g_part.starts_with(b"+") {
                lookup_group_by_name(group_db, g_part).or_else(|| resolve_u32_id_part(g_part))
            } else {
                resolve_u32_id_part(g_part)
            };
            Some(resolved.ok_or(b"invalid group".as_slice())?)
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
        Ok((Some(resolved.ok_or(b"invalid user".as_slice())?), None))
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
        let (u_part, g_part) = (&spec[..pos], &spec[pos + 1..]);
        let g_name = if !g_part.is_empty() {
            Some(g_part.to_vec())
        } else if !u_part.is_empty() && !u_part.starts_with(b"+") {
            lookup_passwd_by_name(passwd_db, u_part).map(|rec| format_gid_display(rec.gid, group_db))
        } else {
            None
        };
        ((!u_part.is_empty()).then(|| u_part.to_vec()), g_name)
    } else {
        (Some(spec.to_vec()), None)
    }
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
            push_bytes!(v, u, b':', g);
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
    sys: &mut Sys,
) {
    let qpath = quote_shell_escape_always(path, locale);
    let spec = join_opt_user_group(new_user, new_group);
    let old_spec = join_opt_user_group(new_user.and(old_user), new_group.and(old_group));
    let noun = if chown_mode || new_user.is_some() {
        &b"ownership"[..]
    } else {
        &b"group"[..]
    };
    let mut msg = Vec::new();
    match status {
        ChangeStatus::Succeeded => {
            if let (Some(os), Some(ns)) = (old_spec, spec) {
                push_bytes!(
                    msg,
                    b"changed ",
                    noun,
                    b" of ",
                    &qpath,
                    b" from ",
                    &os,
                    b" to ",
                    &ns,
                    b'\n'
                );
            } else {
                push_bytes!(msg, b"no change to ownership of ", &qpath, b'\n');
            }
        }
        ChangeStatus::Failed => {
            push_bytes!(msg, b"failed to change ", noun, b" of ", &qpath);
            if let (Some(os), Some(ns)) = (old_spec, &spec) {
                push_bytes!(msg, b" from ", &os, b" to ", ns);
            } else if let Some(ns) = &spec {
                push_bytes!(msg, b" to ", ns);
            }
            msg.push(b'\n');
        }
        ChangeStatus::NoChangeRequested => {
            push_bytes!(msg, noun, b" of ", &qpath, b" retained");
            if let Some(os) = old_spec {
                push_bytes!(msg, b" as ", &os);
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
    sys: &mut Sys,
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
                    if let Ok(pair) =
                        try_parse_user_group_with_sep(spec, Some(dot), passwd_db, group_db)
                    {
                        let mut msg = b"warning: '.' should be ':': ".to_vec();
                        msg.extend_from_slice(&quote_locale(spec, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return Ok(pair);
                    }
                }
            }
            let mut msg = first_err.to_vec();
            push_bytes!(msg, b": ", &quote_locale(spec, locale));
            Err(emit_err(sys, program_name, None, &msg))
        }
    }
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
    sys: &mut Sys,
) -> bool {
    let follow_sym = recursive
        && match deref {
            DerefMode::Always => true,
            DerefMode::CliOnly => is_cli_arg,
            DerefMode::Never => false,
        };

    let lst = match sys.attr_stat(path, false) {
        Ok(s) => s,
        Err(errno) => {
            if !force_silent {
                emit_path_err(sys, program_name, b"cannot access ", path, Some(errno), locale);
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

    let is_symlink = (lst.st_mode & 0o170000) == 0o120000;
    let (eff_stat, is_dir) = if is_symlink && (follow_sym || deref_chown) {
        match sys.attr_stat(path, true) {
            Ok(s) => (s, (s.st_mode & 0o170000) == 0o040000),
            Err(errno) => {
                if !force_silent {
                    emit_path_err(
                        sys,
                        program_name,
                        b"cannot dereference ",
                        path,
                        Some(errno),
                        locale,
                    );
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
        (lst, (lst.st_mode & 0o170000) == 0o040000)
    };

    if recursive
        && preserve_root
        && is_dir
        && (!is_symlink || follow_sym)
        && (path == b"/" || root_id == Some((eff_stat.st_dev, eff_stat.st_ino)))
    {
        return emit_preserve_root_fail(sys, program_name, path, locale);
    }

    let mut ok = true;
    let do_chown = required_uid.is_none_or(|u| u == eff_stat.st_uid)
        && required_gid.is_none_or(|g| g == eff_stat.st_gid);
    let mut changed = false;

    if do_chown {
        if let Err(errno) = sys.chown_path(path, target_uid, target_gid, deref_chown) {
            if !force_silent {
                emit_path_err(
                    sys,
                    program_name,
                    if chown_mode {
                        b"changing ownership of "
                    } else {
                        b"changing group of "
                    },
                    path,
                    Some(errno),
                    locale,
                );
            }
            ok = false;
        } else {
            changed = target_uid.is_some_and(|u| u != eff_stat.st_uid)
                || target_gid.is_some_and(|g| g != eff_stat.st_gid);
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
        let old_u = format_uid_display(eff_stat.st_uid, passwd_db);
        let old_g = format_gid_display(eff_stat.st_gid, group_db);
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
        let dev_ino = (eff_stat.st_dev, eff_stat.st_ino);
        if ancestors.contains(&dev_ino) {
            return ok;
        }
        ancestors.push(dev_ino);
        match sys.read_dir(path) {
            Ok(mut entries) => {
                sort_dir_entries(&mut entries);
                for (name, _) in entries {
                    if name == b"." || name == b".." {
                        continue;
                    }
                    if !apply_ownership(
                        &join_path(path, &name),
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
                    emit_path_err(
                        sys,
                        program_name,
                        b"cannot read directory ",
                        path,
                        Some(errno),
                        locale,
                    );
                }
                ok = false;
            }
        }
        ancestors.pop();
    }

    ok
}

const COMMON_OPTS_BODY: &[u8] = b"\
  -c, --changes\n         like verbose but report only when a change is made\n\
  -f, --silent, --quiet\n         suppress most error messages\n\
  -v, --verbose\n         output a diagnostic for every file processed\n\
      --dereference\n         affect the referent of each symbolic link (this is\n         the default), rather than the symbolic link itself\n\
  -h, --no-dereference\n         affect symbolic links instead of any referenced file;\n         useful only on systems that can change the ownership of a symlink\n\
      --from=CURRENT_OWNER:CURRENT_GROUP\n         change the ownership of each file only if its\n         current owner and/or group match those specified here.\n         Either may be omitted, in which case a match\n         is not required for the omitted attribute\n\
      --no-preserve-root\n         do not treat '/' specially (the default)\n\
      --preserve-root\n         fail to operate recursively on '/'\n\
      --reference=RFILE\n         use RFILE's ownership rather than specifying values.\n         RFILE is always dereferenced if a symbolic link.\n\
  -R, --recursive\n         operate on files and directories recursively\n\n\
The following options modify how a hierarchy is traversed when the -R\n\
option is also specified.  If more than one is specified, only the final\n\
one takes effect. -P is the default.\n\n\
  -H\n         if a command line argument is a symlink to a directory, traverse it\n\
  -L\n         traverse every symbolic link to a directory encountered\n\
  -P\n         do not traverse any symbolic links\n\n";

fn help_text(program_name: &[u8], chown_mode: bool) -> Vec<u8> {
    let mut body = Vec::new();
    if chown_mode {
        body.extend_from_slice(
            b" [OPTION]... [OWNER][:[GROUP]] FILE...\n\
  or:  @PROG@ [OPTION]... --reference=RFILE FILE...\n\
Change the owner and/or group of each FILE to OWNER and/or GROUP.\n\
With --reference, change the owner and group of each FILE to those of RFILE.\n\n",
        );
        body.extend_from_slice(COMMON_OPTS_BODY);
        gnu_help(
            program_name,
            &body,
            b"\nOwner is unchanged if missing.  Group is unchanged if missing, but changed\n\
to login group if implied by a ':' following a symbolic OWNER.\n\
OWNER and GROUP may be numeric as well as symbolic.\n\n\
Examples:\n\
  @PROG@ root /u        Change the owner of /u to \"root\".\n\
  @PROG@ root:staff /u  Likewise, but also change its group to \"staff\".\n\
  @PROG@ -hR root /u    Change the owner of /u and subfiles to \"root\".\n",
            "chown",
        )
    } else {
        body.extend_from_slice(
            b" [OPTION]... GROUP FILE...\n\
  or:  @PROG@ [OPTION]... --reference=RFILE FILE...\n\
Change the group of each FILE to GROUP.\n\
With --reference, change the group of each FILE to that of RFILE.\n\n",
        );
        body.extend_from_slice(COMMON_OPTS_BODY);
        gnu_help(
            program_name,
            &body,
            b"\nExamples:\n\
  @PROG@ staff /u      Change the group of /u to \"staff\".\n\
  @PROG@ -hR staff /u  Change the group of /u and subfiles to \"staff\".\n",
            "chgrp",
        )
    }
}

fn run_chown_or_chgrp(chown_mode: bool, program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &CHOWN_CHGRP_SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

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
                return emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name, chown_mode),
                    1,
                );
            }
            OptEvent::Version => {
                return emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version(
                        if chown_mode { "chown" } else { "chgrp" },
                        &["David MacKenzie", "Jim Meyering"],
                    ),
                    1,
                );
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
        return emit_err(
            sys,
            program_name,
            None,
            b"-R --dereference requires either -H or -L",
        );
    }
    let deref_chown = if recursive && deref == DerefMode::Never {
        explicit_deref == Some(true)
    } else {
        explicit_deref != Some(false)
    };

    let group_db = Sys::named_read(b"/etc/group").unwrap_or_default();
    let passwd_db = Sys::named_read(b"/etc/passwd").unwrap_or_default();

    let (required_uid, required_gid) = if let Some(raw_from) = from_spec {
        match parse_user_group_spec(raw_from, &passwd_db, &group_db, program_name, locale, sys) {
            Ok(pair) => pair,
            Err(code) => return code,
        }
    } else {
        (None, None)
    };

    let (target_uid, target_gid, spec_user, spec_group, files): (
        Option<u32>,
        Option<u32>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        &[&[u8]],
    ) = if let Some(rf) = reference {
        if parsed.operands.is_empty() {
            emit_stderr(sys, &format_missing_operand(program_name));
            return 1;
        }
        let st = match Sys::reference_stat(rf, true) {
            Ok(s) => s,
            Err(errno) => {
                emit_path_err(
                    sys,
                    program_name,
                    b"failed to get attributes of ",
                    rf,
                    Some(errno),
                    locale,
                );
                return 1;
            }
        };
        (
            chown_mode.then_some(st.st_uid),
            Some(st.st_gid),
            chown_mode.then(|| format_uid_display(st.st_uid, &passwd_db)),
            Some(format_gid_display(st.st_gid, &group_db)),
            &parsed.operands,
        )
    } else if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    } else if parsed.operands.len() == 1 {
        emit_stderr(
            sys,
            &format_missing_operand_after(program_name, parsed.operands[0], locale),
        );
        return 1;
    } else if chown_mode {
        let spec = parsed.operands[0];
        let (u, g) =
            match parse_user_group_spec(spec, &passwd_db, &group_db, program_name, locale, sys) {
                Ok(ug) => ug,
                Err(code) => return code,
            };
        let (su, sg) = format_spec_names(spec, &passwd_db, &group_db);
        (u, g, su, sg, &parsed.operands[1..])
    } else {
        let gspec = parsed.operands[0];
        if gspec.is_empty() {
            (None, None, None, None, &parsed.operands[1..])
        } else {
            let Some(g) = resolve_gid(gspec, &group_db) else {
                let mut msg = b"invalid group: ".to_vec();
                msg.extend_from_slice(&quote_locale(gspec, locale));
                return emit_err(sys, program_name, None, &msg);
            };
            (None, Some(g), None, Some(gspec.to_vec()), &parsed.operands[1..])
        }
    };

    let root_id = if recursive && preserve_root {
        match Sys::reference_stat(b"/", true) {
            Ok(st) => Some((st.st_dev, st.st_ino)),
            Err(errno) => {
                emit_path_err(
                    sys,
                    program_name,
                    b"failed to get attributes of ",
                    b"/",
                    Some(errno),
                    locale,
                );
                return 1;
            }
        }
    } else {
        None
    };

    let mut ancestors = Vec::new();
    let mut ok = true;
    pin_attrs!(
        sys,
        files,
        AttrOp::Owner,
        recursive,
        deref_chown || deref != DerefMode::Never,
        deref == DerefMode::Always || deref_chown,
        root_id
    );
    for &f in files {
        if !apply_ownership(
            f,
            true,
            chown_mode,
            target_uid,
            target_gid,
            spec_user.as_deref(),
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

pub fn run_chown(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_chown_or_chgrp(true, program_name, args, sys)
}

pub fn run_chgrp(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_chown_or_chgrp(false, program_name, args, sys)
}
