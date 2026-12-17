// SPDX-License-Identifier: GPL-3.0-or-later

use crate::resolve::{CanMode, canonicalize_path, compute_relpath};
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_extra_operand, format_version};
use rustbox_core::fxhash::FxSet;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::{base_name, dirname_bytes};
use rustbox_core::quote::{quote_shell_escape, quote_shell_escape_always};
use rustbox_sys::primitives::{FileStat, Files};

use super::copy_common::{
    BackupType, check_not_just_created, emit_pair_err, emit_path_err, find_backup_path, join_path,
    record_just_created, resolve_backup_suffix, resolve_backup_type, same_dir_entry,
    strip_trailing_slashes_slice,
};
use crate::common::{
    BACKUP_SUFFIX_NOTE, current_locale, emit_err, emit_stderr, emit_stdout_exit, err_try_help,
    gnu_help, read_yesno, write_stdout_checked,
};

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
    let mut tail = BACKUP_SUFFIX_NOTE.to_vec();
    tail.extend_from_slice(
        b"\nUsing -s ignores -L and -P.  Otherwise, the last option specified controls\n\
behavior when a TARGET is a symbolic link, defaulting to -P.\n",
    );
    gnu_help(
        program_name,
        b" [OPTION]... [-T] TARGET LINK_NAME\n\
  or:  @PROG@ [OPTION]... TARGET\n\
  or:  @PROG@ [OPTION]... TARGET... DIRECTORY\n\
  or:  @PROG@ [OPTION]... -t DIRECTORY TARGET...\n\
In the 1st form, create a link to TARGET with the name LINK_NAME.\n\
In the 2nd form, create a link to TARGET in the current directory.\n\
In the 3rd and 4th forms, create links to each TARGET in DIRECTORY.\n\
Create hard links by default, symbolic links with --symbolic.\n\
By default, each destination (name of new link) should not already exist.\n\
When creating hard links, each TARGET must exist.  Symbolic links\n\
can hold arbitrary text; if later resolved, a relative link is\n\
interpreted in relation to its parent directory.\n\n\
Mandatory arguments to long options are mandatory for short options too.\n\
      --backup[=CONTROL]\n         make a backup of each existing destination file\n\
  -b\n         like --backup but does not accept an argument\n\
  -d, -F, --directory\n         allow the superuser to attempt to hard link directories,\n         if supported by the system\n\
  -f, --force\n         remove existing destination files\n\
  -i, --interactive\n         prompt whether to remove destinations\n\
  -L, --logical\n         dereference TARGETs that are symbolic links\n\
  -n, --no-dereference\n         treat LINK_NAME as a normal file\n         if it is a symbolic link to a directory\n\
  -P, --physical\n         make hard links directly to symbolic links\n\
  -r, --relative\n         with -s, create links relative to link location\n\
  -s, --symbolic\n         make symbolic links instead of hard links\n\
  -S, --suffix=SUFFIX\n         override the usual backup suffix\n\
  -t, --target-directory=DIRECTORY\n         specify the DIRECTORY in which to create the links\n\
  -T, --no-target-directory\n         treat LINK_NAME as a normal file always\n\
  -v, --verbose\n         print name of each linked file\n",
        &tail,
        "ln",
    )
}

fn convert_abs_rel(from: &[u8], dest: &[u8], sys: &Files) -> Vec<u8> {
    let targetdir = dirname_bytes(dest);
    if let (Ok(rd), Ok(rf)) = (
        canonicalize_path(&targetdir, CanMode::Missing, false, &sys.paths()),
        canonicalize_path(from, CanMode::Missing, false, &sys.paths()),
    ) {
        if let Some(rel) = compute_relpath(&rf, &rd) {
            return rel;
        }
    }
    from.to_vec()
}

fn join_dir_base(dir: &[u8], file: &[u8]) -> Vec<u8> {
    join_path(dir, strip_trailing_slashes_slice(base_name(file)))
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
    created_set: Option<&FxSet<(u64, u64, Vec<u8>)>>,
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    let source_owned = if relative {
        convert_abs_rel(source_in, dest, sys)
    } else {
        source_in.to_vec()
    };
    let source = source_owned.as_slice();
    let mut link_res = if symbolic_link {
        sys.symlink(source, dest)
    } else {
        sys.linkat_follow(source_in, dest, logical)
    };

    let mut source_stat: Option<FileStat> = None;
    if link_res.is_err() && !symbolic_link {
        match sys.stat(source, logical || source.ends_with(b"/")) {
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
                emit_path_err(
                    sys,
                    program_name,
                    b"failed to access ",
                    source,
                    Some(errno),
                    locale,
                );
                return false;
            }
        }
    }

    let has_backup = backup_type != BackupType::None;
    let mut backup_path: Option<Vec<u8>> = None;
    if link_res == Err(17) && (force || interactive || has_backup) {
        match sys.stat(dest, false) {
            Ok(dest_st) => {
                if (dest_st.st_mode & 0o170000) == 0o040000 {
                    let mut msg = quote_shell_escape(dest, locale);
                    msg.extend_from_slice(b": cannot overwrite directory");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return false;
                }
                if if has_backup { !symbolic_link } else { force } {
                    if let Some(sst) = source_stat.or_else(|| sys.stat(source, true).ok()) {
                        if sst.st_dev == dest_st.st_dev
                            && sst.st_ino == dest_st.st_ino
                            && (sst.st_nlink == 1 || same_dir_entry(source, dest, sys))
                        {
                            emit_pair_err(
                                sys,
                                program_name,
                                b"",
                                source,
                                b" and ",
                                dest,
                                b" are the same file",
                                None,
                                locale,
                            );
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
                    let mut p = program_name.to_vec();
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
                    if let Some((bp, numbered)) = find_backup_path(dest, backup_type, backup_suffix, sys) {
                        match sys.rename_noreplace(dest, &bp, numbered) {
                            Ok(()) => {
                                backup_path = Some(bp);
                                remove_existing = true;
                            }
                            Err(2) => {}
                            Err(e2) => {
                                emit_path_err(
                                    sys,
                                    program_name,
                                    b"cannot backup ",
                                    dest,
                                    Some(e2),
                                    locale,
                                );
                                return false;
                            }
                        }
                    }
                }
                if remove_existing {
                    if let Err(e2) = sys.unlink(dest) {
                        if e2 != 2 && backup_path.is_none() {
                            emit_path_err(
                                sys,
                                program_name,
                                b"cannot remove ",
                                dest,
                                Some(e2),
                                locale,
                            );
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
            Err(e2) if e2 != 2 => {
                emit_path_err(
                    sys,
                    program_name,
                    b"failed to access ",
                    dest,
                    Some(e2),
                    locale,
                );
                return false;
            }
            Err(_) => {}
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
                    &quote_shell_escape_always(source, locale),
                    b'\n'
                );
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
                push_bytes!(msg, b"failed to create symbolic link ", &dq);
                if errno == 36 || source.is_empty() {
                    push_bytes!(msg, b" -> ", &sq);
                }
            } else if errno == 31 {
                push_bytes!(msg, b"failed to create hard link to ", &sq);
            } else {
                push_bytes!(msg, b"failed to create hard link ", &dq);
                if !matches!(errno, 17 | 28 | 30 | 122) {
                    push_bytes!(msg, b" => ", &sq);
                }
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
    let (mut no_target_directory, mut symbolic_link, mut relative, mut logical) =
        (false, false, false, false);
    let (mut force, mut interactive, mut verbose, mut hard_dir_link, mut deref_dest_dir) =
        (false, false, false, false, true);

    let emit_not_target_dir = |sys: &mut Files, d: &[u8]| -> i32 {
        let mut msg = b"target ".to_vec();
        push_bytes!(msg, &quote_shell_escape_always(d, locale), b" is not a directory");
        emit_err(sys, program_name, None, &msg)
    };

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return emit_stdout_exit(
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
                x if x == b'f' as i32 => (force, interactive) = (true, false),
                x if x == b'i' as i32 => (force, interactive) = (false, true),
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
                        return emit_err(
                            sys,
                            program_name,
                            None,
                            b"multiple target directories specified",
                        );
                    }
                    let d = arg.unwrap_or_default();
                    match sys.stat(d, true) {
                        Ok(st) if (st.st_mode & 0o170000) == 0o040000 => {}
                        Ok(_) => return emit_not_target_dir(sys, d),
                        Err(errno) => {
                            emit_path_err(
                                sys,
                                program_name,
                                b"failed to access ",
                                d,
                                Some(errno),
                                locale,
                            );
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
        return err_try_help(sys, program_name, b"missing file operand");
    }
    if relative && !symbolic_link {
        return emit_err(
            sys,
            program_name,
            None,
            b"cannot do --relative without --symbolic",
        );
    }

    let backup_type = if make_backups {
        let Ok(bt) = resolve_backup_type(backup_arg, program_name, locale, sys) else {
            return 1;
        };
        bt
    } else {
        BackupType::None
    };
    let backup_suffix = resolve_backup_suffix(suffix_arg, sys);

    let mut effective_dir: Option<Vec<u8>> = target_directory;
    let mut source_count = files.len();

    if no_target_directory {
        if effective_dir.is_some() {
            return emit_err(
                sys,
                program_name,
                None,
                b"cannot combine --target-directory and --no-target-directory",
            );
        }
        if files.len() < 2 {
            let mut msg = b"missing destination file operand after ".to_vec();
            msg.extend_from_slice(&quote_shell_escape_always(files[0], locale));
            return err_try_help(sys, program_name, &msg);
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
            Ok(_) if files.len() > 2 => return emit_not_target_dir(sys, last),
            Err(errno) if files.len() > 2 => {
                emit_path_err(sys, program_name, b"target ", last, Some(errno), locale);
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
    let resolved: Vec<_> = sources
        .iter()
        .map(|&src| {
            (logical && !symbolic_link)
                .then(|| canonicalize_path(src, CanMode::Existing, false, &sys.paths()).ok())
                .flatten()
        })
        .collect();
    let inputs: Vec<_> = sources
        .iter()
        .zip(&resolved)
        .map(|(&src, path)| path.as_deref().unwrap_or(src))
        .collect();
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
        let mut created_set = FxSet::new();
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

    i32::from(!ok)
}
