// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::{base_name, dirname_bytes};
use rustbox_core::quote::{quote_shell_escape, quote_shell_escape_always};
use rustbox_core::relpath::compute_relpath;
use rustbox_sys::{FileStat, Sys};

use crate::common::{
    CanMode, canonicalize_path, current_locale, emit_stderr, is_posixly_correct, read_yesno,
    write_stdout_checked,
};
use crate::copy_common::{
    BackupType, check_not_just_created, find_backup_path, record_just_created,
    resolve_backup_suffix, resolve_backup_type, strip_trailing_slashes_slice,
};

const BACKUP_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 15] = [
    OptSpec { long: "backup", short: None, arg_kind: OptArgKind::Optional, val: BACKUP_VAL },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "directory", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "no-dereference", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "no-target-directory", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "interactive", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "suffix", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "target-directory", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "logical", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "physical", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "relative", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "symbolic", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'F' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [-T] TARGET LINK_NAME\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... TARGET\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... TARGET... DIRECTORY\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... -t DIRECTORY TARGET...\n",
            "In the 1st form, create a link to TARGET with the name LINK_NAME.\n",
            "In the 2nd form, create a link to TARGET in the current directory.\n",
            "In the 3rd and 4th forms, create links to each TARGET in DIRECTORY.\n",
            "Create hard links by default, symbolic links with --symbolic.\n",
            "By default, each destination (name of new link) should not already exist.\n",
            "When creating hard links, each TARGET must exist.  Symbolic links\n",
            "can hold arbitrary text; if later resolved, a relative link is\n",
            "interpreted in relation to its parent directory.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "      --backup[=CONTROL]\n",
            "         make a backup of each existing destination file\n",
            "  -b\n",
            "         like --backup but does not accept an argument\n",
            "  -d, -F, --directory\n",
            "         allow the superuser to attempt to hard link directories,\n",
            "         if supported by the system\n",
            "  -f, --force\n",
            "         remove existing destination files\n",
            "  -i, --interactive\n",
            "         prompt whether to remove destinations\n",
            "  -L, --logical\n",
            "         dereference TARGETs that are symbolic links\n",
            "  -n, --no-dereference\n",
            "         treat LINK_NAME as a normal file\n",
            "         if it is a symbolic link to a directory\n",
            "  -P, --physical\n",
            "         make hard links directly to symbolic links\n",
            "  -r, --relative\n",
            "         with -s, create links relative to link location\n",
            "  -s, --symbolic\n",
            "         make symbolic links instead of hard links\n",
            "  -S, --suffix=SUFFIX\n",
            "         override the usual backup suffix\n",
            "  -t, --target-directory=DIRECTORY\n",
            "         specify the DIRECTORY in which to create the links\n",
            "  -T, --no-target-directory\n",
            "         treat LINK_NAME as a normal file always\n",
            "  -v, --verbose\n",
            "         print name of each linked file\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nThe backup suffix is '~', unless set with --suffix or SIMPLE_BACKUP_SUFFIX.\n",
            "The version control method may be selected via the --backup option or through\n",
            "the VERSION_CONTROL environment variable.  Here are the values:\n\n",
            "  none, off       never make backups (even if --backup is given)\n",
            "  numbered, t     make numbered backups\n",
            "  existing, nil   numbered if numbered backups exist, simple otherwise\n",
            "  simple, never   always make simple backups\n\n",
            "Using -s ignores -L and -P.  Otherwise, the last option specified controls\n",
            "behavior when a TARGET is a symbolic link, defaulting to -P.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "ln");
    out
}

fn convert_abs_rel(from: &[u8], dest: &[u8], sys: &dyn Sys) -> Vec<u8> {
    let targetdir = dirname_bytes(dest);
    let realdest = canonicalize_path(&targetdir, CanMode::Missing, false, sys).ok();
    let realfrom = canonicalize_path(from, CanMode::Missing, false, sys).ok();
    if let (Some(rd), Some(rf)) = (realdest, realfrom) {
        if let Some(rel) = compute_relpath(&rf, &rd) {
            return rel;
        }
    }
    from.to_vec()
}

fn join_dir_base(dir: &[u8], file: &[u8]) -> Vec<u8> {
    let base = base_name(file);
    let mut trimmed_base = base;
    while trimmed_base.len() > 1 && trimmed_base.ends_with(b"/") {
        trimmed_base = &trimmed_base[..trimmed_base.len() - 1];
    }
    let mut out = Vec::with_capacity(dir.len() + 1 + trimmed_base.len());
    out.extend_from_slice(dir);
    if !dir.is_empty() && !dir.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(trimmed_base);
    out
}

fn split_parent_base(p: &[u8]) -> (&[u8], &[u8]) {
    let clean = strip_trailing_slashes_slice(p);
    if clean == b"/" {
        return (b"/", b"/");
    }
    if let Some(pos) = clean.iter().rposition(|&b| b == b'/') {
        let dir = if pos == 0 { &b"/"[..] } else { &clean[..pos] };
        (dir, &clean[pos + 1..])
    } else {
        (b".", clean)
    }
}

fn same_dir_entry(a: &[u8], b: &[u8], sys: &dyn Sys) -> bool {
    let (da, ba) = split_parent_base(a);
    let (db, bb) = split_parent_base(b);
    if ba != bb {
        return false;
    }
    match (sys.stat(da, true), sys.stat(db, true)) {
        (Ok(sa), Ok(sb)) => sa.dev == sb.dev && sa.ino == sb.ino,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn do_link(
    program_name: &[u8],
    source_in: &[u8],
    dest: &[u8],
    symbolic_link: bool,
    relative: bool,
    logical: bool,
    force: bool,
    interactive: bool,
    backup_type: BackupType,
    backup_suffix: &[u8],
    hard_dir_link: bool,
    verbose: bool,
    created_set: Option<&BTreeSet<(u64, u64, Vec<u8>)>>,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let mut link_res = if symbolic_link {
        let source_owned = if relative {
            convert_abs_rel(source_in, dest, sys)
        } else {
            source_in.to_vec()
        };
        sys.symlink(&source_owned, dest)
    } else {
        sys.linkat_follow(source_in, dest, logical)
    };

    let source_owned = if relative {
        convert_abs_rel(source_in, dest, sys)
    } else {
        source_in.to_vec()
    };
    let source = source_owned.as_slice();

    let mut source_stat: Option<FileStat> = None;
    if link_res.is_err() && !symbolic_link {
        let follow_for_diag = logical || source.ends_with(b"/");
        match sys.stat(source, follow_for_diag) {
            Ok(st) => {
                if !hard_dir_link && (st.mode & 0o170000) == 0o040000 {
                    let mut msg = quote_shell_escape(source, locale);
                    msg.extend_from_slice(b": hard link not allowed for directory");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return false;
                }
                source_stat = Some(st);
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"failed to access "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(source, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
        }
    }

    let has_backup = backup_type != BackupType::None;
    let mut backup_path: Option<Vec<u8>> = None;
    if let Err(err) = link_res {
        if (force || interactive || has_backup) && err == 17 {
            match sys.stat(dest, false) {
                Ok(dest_st) => {
                    if (dest_st.mode & 0o170000) == 0o040000 {
                        let mut msg = quote_shell_escape(dest, locale);
                        msg.extend_from_slice(b": cannot overwrite directory");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return false;
                    }
                    let check_same = if has_backup { !symbolic_link } else { force };
                    if check_same {
                        let s_st = source_stat.or_else(|| sys.stat(source, true).ok());
                        if let Some(sst) = s_st {
                            if sst.dev == dest_st.dev
                                && sst.ino == dest_st.ino
                                && (sst.nlink == 1 || same_dir_entry(source, dest, sys))
                            {
                                let mut msg = quote_shell_escape_always(source, locale);
                                msg.extend_from_slice(b" and ");
                                msg.extend_from_slice(&quote_shell_escape_always(dest, locale));
                                msg.extend_from_slice(b" are the same file");
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                                return false;
                            }
                        }
                    }
                    if let Some(created) = created_set {
                        if !check_not_just_created(
                            &dest_st,
                            dest,
                            source_in,
                            created,
                            backup_type,
                            program_name,
                            locale,
                            sys,
                        ) {
                            return false;
                        }
                    }
                    if interactive {
                        let mut p = Vec::from(program_name);
                        p.extend_from_slice(b": replace ");
                        p.extend_from_slice(&quote_shell_escape_always(dest, locale));
                        p.extend_from_slice(b"? ");
                        emit_stderr(sys, &p);
                        if !read_yesno(sys) {
                            return false;
                        }
                    }
                    let mut remove_existing = force || interactive;
                    if has_backup {
                        if let Some(bp) = find_backup_path(dest, backup_type, backup_suffix, sys) {
                            if let Err(e2) = sys.rename_noreplace(dest, &bp, false) {
                                if e2 != 2 {
                                    let mut msg = Vec::from(&b"cannot backup "[..]);
                                    msg.extend_from_slice(&quote_shell_escape_always(dest, locale));
                                    emit_stderr(sys, &format_error(program_name, Some(e2), &msg));
                                    return false;
                                }
                            } else {
                                backup_path = Some(bp);
                                remove_existing = true;
                            }
                        }
                    }
                    // Even after a successful backup rename, dest still exists if dest and the
                    // backup name were hard links to the same inode; unlink dest before retrying.
                    if remove_existing {
                        if let Err(e2) = sys.unlink(dest) {
                            if e2 != 2 && backup_path.is_none() {
                                let mut msg = Vec::from(&b"cannot remove "[..]);
                                msg.extend_from_slice(&quote_shell_escape_always(dest, locale));
                                emit_stderr(sys, &format_error(program_name, Some(e2), &msg));
                                return false;
                            }
                        }
                    }
                    link_res = if symbolic_link {
                        sys.symlink(source, dest)
                    } else {
                        sys.linkat_follow(source, dest, logical)
                    };
                }
                Err(e2) => {
                    if e2 != 2 {
                        let mut msg = Vec::from(&b"failed to access "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(dest, locale));
                        emit_stderr(sys, &format_error(program_name, Some(e2), &msg));
                        return false;
                    }
                }
            }
        }
    }

    match link_res {
        Ok(()) => {
            if verbose {
                let mut line = Vec::new();
                if let Some(bp) = &backup_path {
                    line.extend_from_slice(&quote_shell_escape_always(bp, locale));
                    line.extend_from_slice(b" ~ ");
                }
                line.extend_from_slice(&quote_shell_escape_always(dest, locale));
                line.extend_from_slice(if symbolic_link { b" -> " } else { b" => " });
                line.extend_from_slice(&quote_shell_escape_always(source, locale));
                line.push(b'\n');
                let _ = write_stdout_checked(sys, program_name, &line, 1);
            }
            true
        }
        Err(errno) => {
            if let Some(bp) = &backup_path {
                let _ = sys.rename_noreplace(bp, dest, false);
            }
            let dq = quote_shell_escape_always(dest, locale);
            let sq = quote_shell_escape_always(source, locale);
            let mut msg = Vec::new();
            if symbolic_link {
                if errno != 36 && !source.is_empty() {
                    msg.extend_from_slice(b"failed to create symbolic link ");
                    msg.extend_from_slice(&dq);
                } else {
                    msg.extend_from_slice(b"failed to create symbolic link ");
                    msg.extend_from_slice(&dq);
                    msg.extend_from_slice(b" -> ");
                    msg.extend_from_slice(&sq);
                }
            } else if errno == 31 {
                msg.extend_from_slice(b"failed to create hard link to ");
                msg.extend_from_slice(&sq);
            } else if matches!(errno, 17 | 28 | 30 | 122) {
                msg.extend_from_slice(b"failed to create hard link ");
                msg.extend_from_slice(&dq);
            } else {
                msg.extend_from_slice(b"failed to create hard link ");
                msg.extend_from_slice(&dq);
                msg.extend_from_slice(b" => ");
                msg.extend_from_slice(&sq);
            }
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

    let mut make_backups = false;
    let mut backup_arg: Option<&[u8]> = None;
    let mut suffix_arg: Option<&[u8]> = None;
    let mut target_directory: Option<Vec<u8>> = None;
    let mut no_target_directory = false;
    let mut symbolic_link = false;
    let mut relative = false;
    let mut logical = false;
    let mut force = false;
    let mut interactive = false;
    let mut verbose = false;
    let mut hard_dir_link = false;
    let mut deref_dest_dir = true;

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
                let text = format_version("ln", &["Mike Parker", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                BACKUP_VAL => {
                    make_backups = true;
                    if let Some(a) = arg {
                        backup_arg = Some(a);
                    }
                }
                x if x == b'b' as i32 => make_backups = true,
                x if x == b'F' as i32 || x == b'd' as i32 => hard_dir_link = true,
                x if x == b'f' as i32 => {
                    force = true;
                    interactive = false;
                }
                x if x == b'i' as i32 => {
                    force = false;
                    interactive = true;
                }
                x if x == b'L' as i32 => logical = true,
                x if x == b'P' as i32 => logical = false,
                x if x == b'n' as i32 => deref_dest_dir = false,
                x if x == b'r' as i32 => relative = true,
                x if x == b's' as i32 => symbolic_link = true,
                x if x == b'S' as i32 => {
                    make_backups = true;
                    suffix_arg = arg;
                }
                x if x == b't' as i32 => {
                    if target_directory.is_some() {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"multiple target directories specified"),
                        );
                        return 1;
                    }
                    let d = arg.unwrap_or_default();
                    match sys.stat(d, true) {
                        Ok(st) if (st.mode & 0o170000) == 0o040000 => {}
                        Ok(_) => {
                            let mut msg = Vec::from(&b"target "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(d, locale));
                            msg.extend_from_slice(b" is not a directory");
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                        Err(errno) => {
                            let mut msg = Vec::from(&b"failed to access "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(d, locale));
                            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                            return 1;
                        }
                    }
                    target_directory = Some(d.to_vec());
                }
                x if x == b'T' as i32 => no_target_directory = true,
                x if x == b'v' as i32 => verbose = true,
                _ => {}
            },
        }
    }

    let files = &parsed.operands;
    if files.is_empty() {
        let mut msg = format_error(program_name, None, b"missing file operand");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if relative && !symbolic_link {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"cannot do --relative without --symbolic"),
        );
        return 1;
    }

    let backup_type = if make_backups {
        match resolve_backup_type(backup_arg, program_name, locale, sys) {
            Ok(bt) => bt,
            Err(()) => return 1,
        }
    } else {
        BackupType::None
    };
    let backup_suffix = resolve_backup_suffix(suffix_arg, sys);

    let mut effective_dir: Option<Vec<u8>> = target_directory;
    let mut source_count = files.len();

    if no_target_directory {
        if effective_dir.is_some() {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"cannot combine --target-directory and --no-target-directory",
                ),
            );
            return 1;
        }
        if files.len() < 2 {
            let mut msg = Vec::from(&b"missing destination file operand after "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(files[0], locale));
            let mut full = format_error(program_name, None, &msg);
            append_try_help(&mut full, program_name);
            emit_stderr(sys, &full);
            return 1;
        }
        if files.len() > 2 {
            emit_stderr(sys, &format_extra_operand(program_name, files[2], locale));
            return 1;
        }
    } else if effective_dir.is_none() && files.len() == 1 {
        effective_dir = Some(b".".to_vec());
    } else if effective_dir.is_none() && files.len() >= 2 {
        let last = files[files.len() - 1];
        match sys.stat(last, deref_dest_dir) {
            Ok(st) if (st.mode & 0o170000) == 0o040000 => {
                effective_dir = Some(last.to_vec());
                source_count -= 1;
            }
            Ok(_) if files.len() > 2 => {
                let mut msg = Vec::from(&b"target "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(last, locale));
                msg.extend_from_slice(b" is not a directory");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
            Err(errno) if files.len() > 2 => {
                let mut msg = Vec::from(&b"target "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(last, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
            _ => {}
        }
    }

    let ok = if let Some(dir) = effective_dir {
        let mut all_ok = true;
        let mut created_set = BTreeSet::new();
        let track_created = source_count >= 2;
        for &src in &files[..source_count] {
            let dest = join_dir_base(&dir, src);
            let step_ok = do_link(
                program_name,
                src,
                &dest,
                symbolic_link,
                relative,
                logical,
                force,
                interactive,
                backup_type,
                &backup_suffix,
                hard_dir_link,
                verbose,
                track_created.then_some(&created_set),
                locale,
                sys,
            );
            if step_ok && track_created {
                record_just_created(&mut created_set, &dest, sys);
            }
            all_ok = step_ok && all_ok;
        }
        all_ok
    } else {
        do_link(
            program_name,
            files[0],
            files[1],
            symbolic_link,
            relative,
            logical,
            force,
            interactive,
            backup_type,
            &backup_suffix,
            hard_dir_link,
            verbose,
            None,
            locale,
            sys,
        )
    };

    if ok { 0 } else { 1 }
}
