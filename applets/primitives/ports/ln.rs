use crate::resolve::{CanMode, canonicalize_path};
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::resolve::compute_relpath;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use rustbox_core::diag::{append_try_help, format_error, format_extra_operand, format_version};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::{base_name, dirname_bytes};
use rustbox_core::quote::{quote_shell_escape, quote_shell_escape_always};
use rustbox_sys::primitives::{FileStat, Files};

use super::copy_common::{
    BackupType, check_not_just_created, find_backup_path, record_just_created,
    resolve_backup_suffix, resolve_backup_type, strip_trailing_slashes_slice,
};
use crate::common::{current_locale, emit_stderr, read_yesno, write_stdout_checked};

const BACKUP_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 15] = [
    OptSpec::long_opt("backup", BACKUP_VAL),
    OptSpec::short_flag(b'b'),
    OptSpec::flag("directory", b'F'),
    OptSpec::flag("no-dereference", b'n'),
    OptSpec::flag("no-target-directory", b'T'),
    OptSpec::flag("force", b'f'),
    OptSpec::flag("interactive", b'i'),
    OptSpec::req("suffix", b'S'),
    OptSpec::req("target-directory", b't'),
    OptSpec::flag("logical", b'L'),
    OptSpec::flag("physical", b'P'),
    OptSpec::flag("relative", b'r'),
    OptSpec::flag("symbolic", b's'),
    OptSpec::flag("verbose", b'v'),
    OptSpec::new("", Some(b'd'), OptArgKind::None, b'F' as i32),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPTION]... [-T] TARGET LINK_NAME\n",
            "  or:  @PROG@ [OPTION]... TARGET\n",
            "  or:  @PROG@ [OPTION]... TARGET... DIRECTORY\n",
            "  or:  @PROG@ [OPTION]... -t DIRECTORY TARGET...\n",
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
        concat!(
            "\n",
            "The backup suffix is '~', unless set with --suffix or SIMPLE_BACKUP_SUFFIX.\n",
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
        "ln",
    )
}

fn convert_abs_rel(from: &[u8], dest: &[u8], sys: &Files) -> Vec<u8> {
    let targetdir = dirname_bytes(dest);
    let realdest = canonicalize_path(&targetdir, CanMode::Missing, false, &sys.paths()).ok();
    let realfrom = canonicalize_path(from, CanMode::Missing, false, &sys.paths()).ok();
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

fn same_dir_entry(a: &[u8], b: &[u8], sys: &Files) -> bool {
    let (da, ba) = split_parent_base(a);
    let (db, bb) = split_parent_base(b);
    if ba != bb {
        return false;
    }
    match (sys.stat(da, true), sys.stat(db, true)) {
        (Ok(sa), Ok(sb)) => sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino,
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
    sys: &mut Files,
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
                if !hard_dir_link && (st.st_mode & 0o170000) == 0o040000 {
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
                    if (dest_st.st_mode & 0o170000) == 0o040000 {
                        let mut msg = quote_shell_escape(dest, locale);
                        msg.extend_from_slice(b": cannot overwrite directory");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return false;
                    }
                    let check_same = if has_backup { !symbolic_link } else { force };
                    if check_same {
                        let s_st = source_stat.or_else(|| sys.stat(source, true).ok());
                        if let Some(sst) = s_st {
                            if sst.st_dev == dest_st.st_dev
                                && sst.st_ino == dest_st.st_ino
                                && (sst.st_nlink == 1 || same_dir_entry(source, dest, sys))
                            {
                                let mut msg = quote_shell_escape_always(source, locale);
                                push_bytes!(
                                    msg,
                                    b" and ",
                                    &quote_shell_escape_always(dest, locale),
                                    b" are the same file"
                                );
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
                        push_bytes!(
                            p,
                            b": replace ",
                            &quote_shell_escape_always(dest, locale),
                            b"? "
                        );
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
                    push_bytes!(line, &quote_shell_escape_always(bp, locale), b" ~ ");
                }
                push_bytes!(
                    line,
                    &quote_shell_escape_always(dest, locale),
                    if symbolic_link { b" -> " } else { b" => " },
                    &quote_shell_escape_always(source, locale)
                );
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
                    push_bytes!(msg, b"failed to create symbolic link ", &dq);
                } else {
                    push_bytes!(msg, b"failed to create symbolic link ", &dq, b" -> ", &sq);
                }
            } else if errno == 31 {
                push_bytes!(msg, b"failed to create hard link to ", &sq);
            } else if matches!(errno, 17 | 28 | 30 | 122) {
                push_bytes!(msg, b"failed to create hard link ", &dq);
            } else {
                push_bytes!(msg, b"failed to create hard link ", &dq, b" => ", &sq);
            }
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            false
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut rustbox_sys::primitives::Sys) -> i32 {
    let mut fs = match Files::new(sys, rustbox_sys::primitives::Job::Link) {
        Ok(f) => f,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };
    let sys = &mut fs;
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("ln", &["Mike Parker", "David MacKenzie"]),
                    1,
                );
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
                            &format_error(
                                program_name,
                                None,
                                b"multiple target directories specified",
                            ),
                        );
                        return 1;
                    }
                    let d = arg.unwrap_or_default();
                    match sys.stat(d, true) {
                        Ok(st) if (st.st_mode & 0o170000) == 0o040000 => {}
                        Ok(_) => {
                            let mut msg = Vec::from(&b"target "[..]);
                            push_bytes!(
                                msg,
                                &quote_shell_escape_always(d, locale),
                                b" is not a directory"
                            );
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
            &format_error(
                program_name,
                None,
                b"cannot do --relative without --symbolic",
            ),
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
            Ok(st) if (st.st_mode & 0o170000) == 0o040000 => {
                effective_dir = Some(last.to_vec());
                source_count -= 1;
            }
            Ok(_) if files.len() > 2 => {
                let mut msg = Vec::from(&b"target "[..]);
                push_bytes!(
                    msg,
                    &quote_shell_escape_always(last, locale),
                    b" is not a directory"
                );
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

    let (sources, destinations) = if let Some(dir) = &effective_dir {
        (
            &files[..source_count],
            files[..source_count]
                .iter()
                .map(|p| join_dir_base(dir, p))
                .collect(),
        )
    } else {
        (&files[..1], alloc::vec![files[1].to_vec()])
    };
    // Resolve the logical source before pinning its parent. The destination
    // basename is still taken from the operand as written.
    let resolved: Vec<_> = sources.iter().map(|&src| {
        (logical && !symbolic_link).then(|| canonicalize_path(src, CanMode::Existing, false, &sys.paths()).ok()).flatten()
    }).collect();
    let inputs: Vec<_> = sources.iter().zip(&resolved).map(|(&src, path)| path.as_deref().unwrap_or(src)).collect();
    if let Err(e) = sys.prepare(
        &inputs,
        &destinations,
        &backup_suffix,
        false,
        effective_dir.as_deref(),
    ) {
        emit_stderr(sys, e.as_bytes());
        return 1;
    }
    let ok = if let Some(dir) = effective_dir {
        let mut all_ok = true;
        let mut created_set = BTreeSet::new();
        let track_created = source_count >= 2;
        for (&src, &original) in inputs.iter().zip(sources) {
            let dest = join_dir_base(&dir, original);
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
            inputs[0],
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
