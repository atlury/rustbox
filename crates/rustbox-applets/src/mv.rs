// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::{FileStat, Sys};

use crate::common::{
    BACKUP_SUFFIX_NOTE, UPDATE_PARAMETERS_NOTE, current_locale, emit_stderr, is_posixly_correct,
    read_yesno, write_stdout_checked,
};
use crate::copy_common::{
    BackupType, UPDATE_ENTRIES, UpdateMode, check_missing_operands, check_not_just_created,
    check_same_file, copy_reg_bytes, copy_xattrs, is_newer_or_same_mtime, join_path, make_backup,
    record_just_created, remove_tree, resolve_backup_suffix, resolve_backup_type,
    strip_trailing_slashes_slice, target_path_for,
};

const BACKUP_VAL: i32 = 256;
const DEBUG_VAL: i32 = 257;
const EXCHANGE_VAL: i32 = 258;
const NO_COPY_VAL: i32 = 259;
const STRIP_SLASHES_VAL: i32 = 260;
const UPDATE_VAL: i32 = 261;

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec { long: "backup", short: None, arg_kind: OptArgKind::Optional, val: BACKUP_VAL },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "exchange", short: None, arg_kind: OptArgKind::None, val: EXCHANGE_VAL },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "interactive", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "no-clobber", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "no-copy", short: None, arg_kind: OptArgKind::None, val: NO_COPY_VAL },
    OptSpec { long: "strip-trailing-slashes", short: None, arg_kind: OptArgKind::None, val: STRIP_SLASHES_VAL },
    OptSpec { long: "suffix", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "target-directory", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "no-target-directory", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "update", short: Some(b'u'), arg_kind: OptArgKind::Optional, val: UPDATE_VAL },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "context", short: None, arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [-T] SOURCE DEST\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... SOURCE... DIRECTORY\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... -t DIRECTORY SOURCE...\n",
            "Rename SOURCE to DEST, or move SOURCE(s) to DIRECTORY.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "      --backup[=CONTROL]\n",
            "         make a backup of each existing destination file\n",
            "  -b\n",
            "         like --backup but does not accept an argument\n",
            "      --debug\n",
            "         explain how a file is copied.  Implies -v\n",
            "      --exchange\n",
            "         exchange source and destination\n",
            "  -f, --force\n",
            "         do not prompt before overwriting\n",
            "  -i, --interactive\n",
            "         prompt before overwrite\n",
            "  -n, --no-clobber\n",
            "         (deprecated) silently skip existing files.  See also --update\n",
            "If you specify more than one of -i, -f, -n, only the final one takes effect.\n",
            "      --no-copy\n",
            "         do not copy if renaming fails\n",
            "      --strip-trailing-slashes\n",
            "         remove any trailing slashes from each SOURCE argument\n",
            "  -S, --suffix=SUFFIX\n",
            "         override the usual backup suffix\n",
            "  -t, --target-directory=DIRECTORY\n",
            "         move all SOURCE arguments into DIRECTORY\n",
            "  -T, --no-target-directory\n",
            "         treat DEST as a normal file\n",
            "      --update[=UPDATE]\n",
            "         control which existing files are updated;\n",
            "         UPDATE={all,none,none-fail,older(default)}\n",
            "  -u\n",
            "         equivalent to --update[=older].  See below\n",
            "  -v, --verbose\n",
            "         explain what is being done\n",
            "  -Z, --context\n",
            "         set SELinux security context of destination file to default type\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(UPDATE_PARAMETERS_NOTE);
    out.extend_from_slice(BACKUP_SUFFIX_NOTE);
    append_ancillary_info(&mut out, "mv");
    out
}

fn copy_move_fallback(src: &[u8], dst: &[u8], st: &FileStat, program_name: &[u8], locale: rustbox_core::locale::LocaleKind, sys: &mut dyn Sys) -> Result<(), i32> {
    let ftype = st.mode & 0o170000;
    match ftype {
        0o040000 => {
            sys.mkdir(dst, (st.mode & 0o777) | 0o700)?;
            for (name, _) in sys.read_dir(src)? {
                if name == b"." || name == b".." {
                    continue;
                }
                let cs = join_path(src, &name);
                let cd = join_path(dst, &name);
                if let Ok(cst) = sys.stat(&cs, false) {
                    copy_move_fallback(&cs, &cd, &cst, program_name, locale, sys)?;
                }
            }
            let _ = copy_xattrs(src, dst, false, false, program_name, locale, sys);
            let _ = sys.chown_path(dst, Some(st.uid), Some(st.gid), false);
            let _ = sys.utimensat_path(None, Some(dst), Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]), false);
            let _ = sys.chmod_path(dst, st.mode & 0o7777);
            Ok(())
        }
        0o120000 => {
            let tgt = sys.readlink(src)?;
            sys.symlink(&tgt, dst)?;
            let _ = copy_xattrs(src, dst, false, false, program_name, locale, sys);
            let _ = sys.utimensat_path(None, Some(dst), Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]), true);
            Ok(())
        }
        0o100000 => {
            if copy_reg_bytes(src, dst, (st.mode & 0o777) | 0o200, false, false, program_name, locale, sys).is_err() {
                return Err(5);
            }
            let _ = copy_xattrs(src, dst, false, false, program_name, locale, sys);
            let _ = sys.chown_path(dst, Some(st.uid), Some(st.gid), true);
            let _ = sys.chmod_path(dst, st.mode & 0o7777);
            let _ = sys.utimensat_path(None, Some(dst), Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]), false);
            Ok(())
        }
        _ => sys.mknod(dst, st.mode, st.rdev),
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
    let mut exchange = false;
    let mut interactive = false;
    let mut update = UpdateMode::All;
    let mut no_copy = false;
    let mut strip_slashes = false;
    let mut target_directory: Option<&[u8]> = None;
    let mut no_target_directory = false;
    let mut verbose = false;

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
                let text = format_version("mv", &["Mike Parker", "David MacKenzie", "Jim Meyering"]);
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
                DEBUG_VAL => verbose = true,
                EXCHANGE_VAL => exchange = true,
                x if x == b'f' as i32 => {
                    interactive = false;
                    if update == UpdateMode::None {
                        update = UpdateMode::All;
                    }
                }
                x if x == b'i' as i32 => {
                    interactive = true;
                    if update == UpdateMode::None {
                        update = UpdateMode::All;
                    }
                }
                x if x == b'n' as i32 => {
                    interactive = false;
                    update = UpdateMode::None;
                }
                NO_COPY_VAL => no_copy = true,
                STRIP_SLASHES_VAL => strip_slashes = true,
                x if x == b'S' as i32 => {
                    make_backups = true;
                    suffix_arg = arg;
                }
                x if x == b't' as i32 => {
                    if target_directory.is_some() {
                        emit_stderr(sys, &format_error(program_name, None, b"multiple target directories specified"));
                        return 1;
                    }
                    target_directory = arg;
                }
                x if x == b'T' as i32 => no_target_directory = true,
                UPDATE_VAL => {
                    if let Some(raw) = arg {
                        match argmatch(raw, &UPDATE_ENTRIES) {
                            Ok(u) => update = u,
                            Err(err) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(
                                        program_name,
                                        b"--update",
                                        raw,
                                        &UPDATE_ENTRIES,
                                        err,
                                        locale,
                                    ),
                                );
                                return 1;
                            }
                        }
                    } else {
                        update = UpdateMode::Older;
                    }
                }
                x if x == b'v' as i32 => verbose = true,
                _ => {}
            },
        }
    }

    let mut backup_type = BackupType::None;
    let mut backup_suffix = Vec::new();
    if make_backups {
        match resolve_backup_type(backup_arg, program_name, locale, sys) {
            Ok(bt) => backup_type = bt,
            Err(()) => return 1,
        }
        backup_suffix = resolve_backup_suffix(suffix_arg, sys);
    }

    let (dst_is_dir, dst_arg) = match check_missing_operands(
        &parsed.operands,
        target_directory,
        no_target_directory,
        program_name,
        locale,
        sys,
    ) {
        Ok(x) => x,
        Err(()) => return 1,
    };

    let srcs: &[&[u8]] = if target_directory.is_some() {
        &parsed.operands
    } else {
        &parsed.operands[..parsed.operands.len() - 1]
    };

    let mut created_set = BTreeSet::new();
    let mut verbose_out = Vec::new();
    let mut ok = true;

    for &raw_src in srcs {
        let src = if strip_slashes {
            strip_trailing_slashes_slice(raw_src)
        } else {
            raw_src
        };
        let src_st = match sys.stat(src, false) {
            Ok(st) => st,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot stat "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
        };
        let dst_path = target_path_for(src, &dst_arg, dst_is_dir, false);
        let src_clean = strip_trailing_slashes_slice(src);
        let dst_clean = strip_trailing_slashes_slice(&dst_path);

        if exchange {
            if let Err(errno) = sys.rename_exchange(src_clean, dst_clean) {
                let mut msg = Vec::from(&b"cannot exchange "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                msg.extend_from_slice(b" and ");
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
            continue;
        }

        let dst_existing = sys.stat(dst_clean, false).ok();
        if let Some(ref dst_st) = dst_existing {
            if check_same_file(&src_st, dst_st) {
                let mut msg = quote_shell_escape_always(src, locale);
                msg.extend_from_slice(b" and ");
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                msg.extend_from_slice(b" are the same file");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
                continue;
            }
            match update {
                UpdateMode::None => continue,
                UpdateMode::NoneFail => {
                    let mut msg = Vec::from(&b"not replacing "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                    continue;
                }
                UpdateMode::Older if is_newer_or_same_mtime(&src_st, dst_st) => continue,
                _ => {}
            }
            if !check_not_just_created(
                dst_st,
                dst_clean,
                src,
                &created_set,
                backup_type,
                program_name,
                locale,
                sys,
            ) {
                ok = false;
                continue;
            }
            if interactive {
                let mut q = Vec::new();
                q.extend_from_slice(rustbox_core::diag::short_program_name(program_name));
                q.extend_from_slice(b": overwrite ");
                q.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                q.extend_from_slice(b"? ");
                emit_stderr(sys, &q);
                if !read_yesno(sys) {
                    continue;
                }
            }
        }

        let mut bkp_note = None;
        if dst_existing.is_some() && backup_type != BackupType::None {
            match make_backup(dst_clean, backup_type, &backup_suffix, program_name, locale, sys) {
                Ok(b) => bkp_note = b,
                Err(()) => {
                    ok = false;
                    continue;
                }
            }
        }

        match sys.rename_noreplace(src_clean, dst_clean, false) {
            Ok(()) => {}
            Err(22) => {
                // EINVAL: moving a directory into a subdirectory of itself.
                let mut msg = Vec::from(&b"cannot move "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                msg.extend_from_slice(b" to a subdirectory of itself, ");
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
                continue;
            }
            Err(18) if !no_copy => {
                if let Err(errno) = copy_move_fallback(src_clean, dst_clean, &src_st, program_name, locale, sys) {
                    let mut msg = Vec::from(&b"cannot move "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                    msg.extend_from_slice(b" to ");
                    msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
                let _ = remove_tree(src_clean, sys);
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot move "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                msg.extend_from_slice(b" to ");
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
        }
        record_just_created(&mut created_set, dst_clean, sys);

        if verbose {
            verbose_out.extend_from_slice(b"renamed ");
            verbose_out.extend_from_slice(&quote_shell_escape_always(src, locale));
            verbose_out.extend_from_slice(b" -> ");
            verbose_out.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
            if let Some(bkp) = bkp_note {
                verbose_out.extend_from_slice(b" (backup: ");
                verbose_out.extend_from_slice(&quote_shell_escape_always(&bkp, locale));
                verbose_out.push(b')');
            }
            verbose_out.push(b'\n');
        }
    }

    if !verbose_out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
