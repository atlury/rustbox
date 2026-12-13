// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec};
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::primitives::{AT_FDCWD, FileStat, Files};

use super::copy_common::{
    BackupType, CopyRegParams, DerefMode, InteractiveMode, ReflinkMode, SameFileOpts, SparseMode,
    UPDATE_ENTRIES, UpdateMode, check_backup_not_src, check_missing_operands,
    check_not_just_created, copy_attr_and_mode, copy_reg_stream, is_newer_or_same_mtime, join_path,
    make_backup, prompt_overwrite, record_just_created, remove_tree, resolve_backup_suffix,
    resolve_backup_type, same_dir_entry, same_file_ok, strip_trailing_slashes_slice,
    target_path_for,
};
use crate::common::{
    BACKUP_SUFFIX_NOTE, UPDATE_PARAMETERS_NOTE, current_locale, emit_stderr, write_stdout_checked,
};

const BACKUP_VAL: i32 = 256;
const DEBUG_VAL: i32 = 257;
const EXCHANGE_VAL: i32 = 258;
const NO_COPY_VAL: i32 = 259;
const STRIP_SLASHES_VAL: i32 = 260;
const UPDATE_VAL: i32 = 261;

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec::long_opt("backup", BACKUP_VAL),
    OptSpec::short_flag(b'b'),
    OptSpec::long_flag("debug", DEBUG_VAL),
    OptSpec::long_flag("exchange", EXCHANGE_VAL),
    OptSpec::flag("force", b'f'),
    OptSpec::flag("interactive", b'i'),
    OptSpec::flag("no-clobber", b'n'),
    OptSpec::long_flag("no-copy", NO_COPY_VAL),
    OptSpec::long_flag("strip-trailing-slashes", STRIP_SLASHES_VAL),
    OptSpec::req("suffix", b'S'),
    OptSpec::req("target-directory", b't'),
    OptSpec::flag("no-target-directory", b'T'),
    OptSpec::new("update", Some(b'u'), OptArgKind::Optional, UPDATE_VAL),
    OptSpec::flag("verbose", b'v'),
    OptSpec::long_flag("context", b'Z' as i32),
    OptSpec::short_flag(b'Z'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" [OPTION]... [-T] SOURCE DEST\n  or:  ",
        program_name,
        b" [OPTION]... SOURCE... DIRECTORY\n  or:  ",
        program_name
    );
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
    push_bytes!(
        out,
        HELP_OPTION_DESCRIPTION,
        VERSION_OPTION_DESCRIPTION,
        UPDATE_PARAMETERS_NOTE,
        BACKUP_SUFFIX_NOTE
    );
    append_ancillary_info(&mut out, "mv");
    out
}

#[allow(clippy::too_many_arguments)]
fn copy_move_fallback(
    src: &[u8],
    dst: &[u8],
    st: &FileStat,
    seen_links: &mut BTreeMap<(u64, u64), Vec<u8>>,
    verbose: bool,
    bkp_note: Option<&[u8]>,
    umask: u32,
    program_name: &[u8],
    locale: rustbox_core::locale::LocaleKind,
    sys: &mut Files,
    verbose_out: &mut Vec<u8>,
) -> bool {
    let ftype = st.st_mode & 0o170000;
    if ftype != 0o040000 {
        let key = (st.st_dev, st.st_ino);
        if let Some(prev_dst) = seen_links.get(&key) {
            match sys.linkat_follow(prev_dst, dst, false) {
                Ok(()) => {
                    if verbose {
                        push_bytes!(
                            verbose_out,
                            b"copied ",
                            &quote_shell_escape_always(src, locale),
                            b" -> ",
                            &quote_shell_escape_always(dst, locale)
                        );
                        if let Some(bkp) = bkp_note {
                            verbose_out.extend_from_slice(b" (backup: ");
                            push_bytes!(verbose_out, &quote_shell_escape_always(bkp, locale), b')');
                        }
                        verbose_out.push(b'\n');
                    }
                    return true;
                }
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot create hard link "[..]);
                    push_bytes!(
                        msg,
                        &quote_shell_escape_always(dst, locale),
                        b" to ",
                        &quote_shell_escape_always(prev_dst, locale)
                    );
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            }
        }
        seen_links.insert(key, dst.to_vec());
    }

    match ftype {
        0o040000 => {
            let omitted = st.st_mode & 0o077;
            let init_mode = (st.st_mode & 0o7777) & !omitted;
            if let Err(errno) = sys.mkdir(dst, init_mode) {
                let mut msg = Vec::from(&b"cannot create directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
            if verbose {
                verbose_out.extend_from_slice(b"created directory ");
                push_bytes!(verbose_out, &quote_shell_escape_always(dst, locale), b'\n');
            }
            let cur_mode = sys.stat(dst, false).map(|s| s.st_mode).unwrap_or(init_mode);
            let restore_u = (cur_mode & 0o700) != 0o700;
            if restore_u {
                let _ = sys.chmod_path(dst, (cur_mode & 0o7777) | 0o700);
            }
            let entries = match sys.read_dir(src) {
                Ok(e) => e,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot open directory "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            };
            let mut ok = true;
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let cs = join_path(src, &name);
                let cd = join_path(dst, &name);
                match sys.stat(&cs, false) {
                    Ok(cst) => {
                        if !copy_move_fallback(
                            &cs,
                            &cd,
                            &cst,
                            seen_links,
                            verbose,
                            None,
                            umask,
                            program_name,
                            locale,
                            sys,
                            verbose_out,
                        ) {
                            ok = false;
                        }
                    }
                    Err(errno) => {
                        let mut msg = Vec::from(&b"cannot stat "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(&cs, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        ok = false;
                    }
                }
            }
            if !copy_attr_and_mode(
                src,
                st,
                dst,
                true,
                omitted,
                restore_u,
                cur_mode,
                umask,
                false,
                true,
                true,
                true,
                false,
                true,
                true,
                false,
                true,
                program_name,
                locale,
                sys,
            ) {
                ok = false;
            }
            ok
        }
        0o120000 => {
            let tgt = match sys.readlink(src) {
                Ok(t) => t,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot read symbolic link "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            };
            if let Err(errno) = sys.symlink(&tgt, dst) {
                let mut msg = Vec::from(&b"cannot create symbolic link "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
            if verbose {
                push_bytes!(
                    verbose_out,
                    b"copied ",
                    &quote_shell_escape_always(src, locale),
                    b" -> ",
                    &quote_shell_escape_always(dst, locale)
                );
                if let Some(bkp) = bkp_note {
                    push_bytes!(
                        verbose_out,
                        b" (backup: ",
                        &quote_shell_escape_always(bkp, locale),
                        b')'
                    );
                }
                verbose_out.push(b'\n');
            }
            let _ = copy_attr_and_mode(
                src,
                st,
                dst,
                true,
                0,
                false,
                0o777,
                umask,
                false,
                true,
                true,
                false,
                false,
                true,
                true,
                false,
                true,
                program_name,
                locale,
                sys,
            );
            true
        }
        0o100000 => {
            let omitted = st.st_mode & 0o077;
            let open_mode = ((st.st_mode & 0o777) & !omitted) | 0o200;
            let params = CopyRegParams {
                data_copy_required: true,
                open_mode,
                sparse: SparseMode::Auto,
                reflink: ReflinkMode::Auto,
                unlink_after_fail: false,
                move_mode: true,
                open_dangling_dest_symlink: false,
                expected_src_dev_ino: Some((st.st_dev, st.st_ino)),
                verbose,
                debug: false,
            };
            let res = match copy_reg_stream(
                src,
                dst,
                true,
                true,
                &params,
                program_name,
                locale,
                sys,
                verbose_out,
            ) {
                Ok(r) => r,
                Err(()) => return false,
            };
            if verbose {
                push_bytes!(
                    verbose_out,
                    b"copied ",
                    &quote_shell_escape_always(src, locale),
                    b" -> ",
                    &quote_shell_escape_always(dst, locale)
                );
                if let Some(bkp) = bkp_note {
                    push_bytes!(
                        verbose_out,
                        b" (backup: ",
                        &quote_shell_escape_always(bkp, locale),
                        b')'
                    );
                }
                verbose_out.push(b'\n');
            }
            let updated_st = &res.src_stat_updated;
            copy_attr_and_mode(
                src,
                updated_st,
                dst,
                res.new_dst,
                omitted,
                true,
                res.dst_mode_now,
                umask,
                false,
                true,
                true,
                true,
                false,
                true,
                true,
                false,
                true,
                program_name,
                locale,
                sys,
            )
        }
        0o010000 => {
            let omitted = st.st_mode & 0o077;
            let init_mode = (st.st_mode & 0o7777) & !omitted;
            if let Err(errno) = sys.mkfifo(dst, init_mode) {
                let mut msg = Vec::from(&b"cannot create fifo "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
            if verbose {
                push_bytes!(
                    verbose_out,
                    b"copied ",
                    &quote_shell_escape_always(src, locale),
                    b" -> ",
                    &quote_shell_escape_always(dst, locale)
                );
                verbose_out.push(b'\n');
            }
            copy_attr_and_mode(
                src,
                st,
                dst,
                true,
                omitted,
                false,
                init_mode,
                umask,
                false,
                true,
                true,
                true,
                false,
                true,
                true,
                false,
                true,
                program_name,
                locale,
                sys,
            )
        }
        _ => {
            let omitted = st.st_mode & 0o077;
            let init_mode = (st.st_mode & 0o7777) & !omitted;
            if let Err(errno) = sys.mknod(dst, ftype | init_mode, st.st_rdev) {
                let mut msg = Vec::from(&b"cannot create special file "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
            if verbose {
                push_bytes!(
                    verbose_out,
                    b"copied ",
                    &quote_shell_escape_always(src, locale),
                    b" -> ",
                    &quote_shell_escape_always(dst, locale)
                );
                verbose_out.push(b'\n');
            }
            copy_attr_and_mode(
                src,
                st,
                dst,
                true,
                omitted,
                false,
                init_mode,
                umask,
                false,
                true,
                true,
                true,
                false,
                true,
                true,
                false,
                true,
                program_name,
                locale,
                sys,
            )
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut rustbox_sys::primitives::Sys) -> i32 {
    let mut fs = match Files::new(sys, rustbox_sys::primitives::Job::Move) {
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
    let mut exchange = false;
    let mut interactive = InteractiveMode::Unspecified;
    let mut update = UpdateMode::All;
    let mut no_copy = false;
    let mut strip_slashes = false;
    let mut target_directory: Option<&[u8]> = None;
    let mut no_target_directory = false;
    let mut verbose = false;
    let mut debug = false;
    let stdin_tty = sys.is_tty(0);
    let umask = sys.get_umask();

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
                    &format_version("mv", &["Mike Parker", "David MacKenzie", "Jim Meyering"]),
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
                DEBUG_VAL => {
                    verbose = true;
                    debug = true;
                }
                EXCHANGE_VAL => exchange = true,
                x if x == b'f' as i32 => interactive = InteractiveMode::AlwaysYes,
                x if x == b'i' as i32 => interactive = InteractiveMode::AskUser,
                x if x == b'n' as i32 => interactive = InteractiveMode::AlwaysSkip,
                NO_COPY_VAL => no_copy = true,
                STRIP_SLASHES_VAL => strip_slashes = true,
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

    if interactive == InteractiveMode::AlwaysSkip {
        update = UpdateMode::None;
    }

    if make_backups && (exchange || update == UpdateMode::None || update == UpdateMode::NoneFail) {
        let mut msg = format_error(
            program_name,
            None,
            b"cannot combine --backup with --exchange, -n, or --update=none-fail",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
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

    let dsts = srcs
        .iter()
        .map(|p| target_path_for(p, &dst_arg, dst_is_dir, false))
        .collect::<Vec<_>>();
    if let Err(e) = sys.prepare(
        srcs,
        &dsts,
        &backup_suffix,
        false,
        dst_is_dir.then_some(&dst_arg),
    ) {
        emit_stderr(sys, e.as_bytes());
        return 1;
    }
    let mut created_set = BTreeSet::new();
    let mut seen_src_dirs: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
    let mut seen_links: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
    let mut skipped_link_keys: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut verbose_out = Vec::new();
    let mut ok = true;

    for (idx, &raw_src) in srcs.iter().enumerate() {
        let last_file = idx + 1 == srcs.len();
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
        let dst_clean = if dst_is_dir {
            strip_trailing_slashes_slice(&dst_path)
        } else {
            dst_path.as_slice()
        };

        if exchange {
            if let Err(errno) = sys.rename_exchange(src, dst_clean) {
                let mut msg = Vec::from(&b"cannot exchange "[..]);
                push_bytes!(
                    msg,
                    &quote_shell_escape_always(src, locale),
                    b" and ",
                    &quote_shell_escape_always(dst_clean, locale)
                );
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            } else if verbose {
                push_bytes!(
                    verbose_out,
                    b"exchanged ",
                    &quote_shell_escape_always(src, locale),
                    b" <-> ",
                    &quote_shell_escape_always(dst_clean, locale)
                );
                verbose_out.push(b'\n');
            }
            continue;
        }

        let dst_existing = match sys.stat(dst_clean, false) {
            Ok(st) => Some(st),
            Err(2) => None,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot stat "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst_clean, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
        };

        let src_is_dir = (src_st.st_mode & 0o170000) == 0o040000;
        let same_opts = SameFileOpts {
            dereference: DerefMode::Never,
            backup_type,
            move_mode: true,
            hard_link: false,
            symbolic_link: false,
            unlink_dest_before_opening: false,
        };

        if let Some(ref dst_st) = dst_existing {
            if update != UpdateMode::None && update != UpdateMode::NoneFail {
                let (sf_ok, ret_now) =
                    same_file_ok(src, &src_st, dst_clean, dst_st, &same_opts, sys);
                if !sf_ok {
                    let mut msg = quote_shell_escape_always(src, locale);
                    push_bytes!(
                        msg,
                        b" and ",
                        &quote_shell_escape_always(dst_clean, locale),
                        b" are the same file"
                    );
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                    continue;
                }
                if ret_now {
                    continue;
                }
            }

            if update == UpdateMode::Older && !src_is_dir && is_newer_or_same_mtime(&src_st, dst_st)
            {
                let key = (src_st.st_dev, src_st.st_ino);
                if let Some(prev_dst) = seen_links.get(&key).cloned() {
                    if !same_dir_entry(dst_clean, &prev_dst, sys) {
                        let was_skipped_first = skipped_link_keys.contains(&key);
                        if sys.unlink_at(AT_FDCWD, dst_clean, false).is_ok()
                            && sys.linkat_follow(&prev_dst, dst_clean, false).is_ok()
                        {
                            if !was_skipped_first {
                                let _ = sys.unlink_at(AT_FDCWD, src, false);
                            }
                        } else {
                            ok = false;
                        }
                    }
                    continue;
                }
                if debug {
                    verbose_out.extend_from_slice(b"skipped ");
                    push_bytes!(
                        verbose_out,
                        &quote_shell_escape_always(dst_clean, locale),
                        b'\n'
                    );
                }
                seen_links.insert(key, dst_clean.to_vec());
                skipped_link_keys.insert(key);
                continue;
            }

            let abandon = match update {
                UpdateMode::None => {
                    if debug {
                        verbose_out.extend_from_slice(b"skipped ");
                        push_bytes!(
                            verbose_out,
                            &quote_shell_escape_always(dst_clean, locale),
                            b'\n'
                        );
                    }
                    true
                }
                UpdateMode::NoneFail => {
                    let mut msg = Vec::from(&b"not replacing "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst_clean, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                    true
                }
                _ => {
                    let need_prompt = interactive == InteractiveMode::AskUser
                        || (interactive == InteractiveMode::Unspecified
                            && stdin_tty
                            && !super::copy_common::is_writable_dest(dst_clean, dst_st, sys));
                    if need_prompt
                        && !prompt_overwrite(
                            dst_clean,
                            dst_st,
                            true,
                            true,
                            program_name,
                            locale,
                            sys,
                        )
                    {
                        if debug {
                            verbose_out.extend_from_slice(b"skipped ");
                            push_bytes!(
                                verbose_out,
                                &quote_shell_escape_always(dst_clean, locale),
                                b'\n'
                            );
                        }
                        ok = false;
                        true
                    } else {
                        false
                    }
                }
            };
            if abandon {
                continue;
            }

            let dst_is_dir_entry = (dst_st.st_mode & 0o170000) == 0o040000;
            if src_is_dir != dst_is_dir_entry && backup_type == BackupType::None {
                let mut msg = Vec::from(if src_is_dir {
                    &b"cannot overwrite non-directory "[..]
                } else {
                    &b"cannot overwrite directory "[..]
                });
                msg.extend_from_slice(&quote_shell_escape_always(dst_clean, locale));
                msg.extend_from_slice(if src_is_dir {
                    b" with directory "
                } else {
                    b" with non-directory "
                });
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
                continue;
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

            if !check_backup_not_src(
                src,
                &src_st,
                dst_clean,
                backup_type,
                &backup_suffix,
                true,
                program_name,
                locale,
                sys,
            ) {
                ok = false;
                continue;
            }
        }

        if src_is_dir {
            if let Some(prev_dst) = seen_src_dirs.get(&(src_st.st_dev, src_st.st_ino)) {
                if same_dir_entry(src, prev_dst, sys) {
                    let mut msg = Vec::from(&b"cannot move "[..]);
                    push_bytes!(
                        msg,
                        &quote_shell_escape_always(src, locale),
                        b" to a subdirectory of itself, ",
                        &quote_shell_escape_always(dst_clean, locale)
                    );
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                    continue;
                } else if same_dir_entry(dst_clean, prev_dst, sys) {
                    let mut msg = Vec::from(&b"warning: source directory "[..]);
                    push_bytes!(
                        msg,
                        &quote_shell_escape_always(src, locale),
                        b" specified more than once"
                    );
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    continue;
                }
            }
        }

        let mut bkp_note = None;
        if dst_existing.is_some() && backup_type != BackupType::None {
            match make_backup(
                dst_clean,
                backup_type,
                &backup_suffix,
                program_name,
                locale,
                sys,
            ) {
                Ok(b) => bkp_note = b,
                Err(()) => {
                    ok = false;
                    continue;
                }
            }
        }

        let noreplace = matches!(update, UpdateMode::None | UpdateMode::NoneFail)
            && backup_type == BackupType::None;
        let rename_res = match sys.rename_noreplace(src, dst_clean, noreplace) {
            Err(22 | 38) if noreplace && !src_is_dir => {
                if dst_existing.is_some() {
                    Err(17)
                } else {
                    sys.rename_noreplace(src, dst_clean, false)
                }
            }
            other => other,
        };
        match rename_res {
            Ok(()) => {
                if !src_is_dir {
                    seen_links
                        .entry((src_st.st_dev, src_st.st_ino))
                        .or_insert_with(|| dst_clean.to_vec());
                }
                if !last_file {
                    record_just_created(&mut created_set, dst_clean, sys);
                }
                if verbose {
                    push_bytes!(
                        verbose_out,
                        b"renamed ",
                        &quote_shell_escape_always(src, locale),
                        b" -> ",
                        &quote_shell_escape_always(dst_clean, locale)
                    );
                    if let Some(ref bkp) = bkp_note {
                        verbose_out.extend_from_slice(b" (backup: ");
                        push_bytes!(verbose_out, &quote_shell_escape_always(bkp, locale), b')');
                    }
                    verbose_out.push(b'\n');
                }
            }
            Err(17) if noreplace => {
                if update == UpdateMode::NoneFail {
                    let mut msg = Vec::from(&b"not replacing "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst_clean, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                }
            }
            Err(22) if src_is_dir => {
                seen_src_dirs.insert((src_st.st_dev, src_st.st_ino), dst_clean.to_vec());
                let mut msg = Vec::from(&b"cannot move "[..]);
                push_bytes!(
                    msg,
                    &quote_shell_escape_always(src, locale),
                    b" to a subdirectory of itself, ",
                    &quote_shell_escape_always(dst_clean, locale)
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
            }
            Err(18) if !no_copy => {
                if let Err(errno) = sys.unlink_at(AT_FDCWD, dst_clean, src_is_dir) {
                    if errno != 2 {
                        let mut msg = Vec::from(&b"inter-device move failed: "[..]);
                        push_bytes!(
                            msg,
                            &quote_shell_escape_always(src, locale),
                            b" to ",
                            &quote_shell_escape_always(dst_clean, locale),
                            b"; unable to remove target"
                        );
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        if let Some(ref bkp) = bkp_note {
                            let _ = sys.rename_noreplace(bkp, dst_clean, false);
                        }
                        ok = false;
                        continue;
                    }
                }
                let src_clean = strip_trailing_slashes_slice(src);
                if !copy_move_fallback(
                    src_clean,
                    dst_clean,
                    &src_st,
                    &mut seen_links,
                    verbose,
                    bkp_note.as_deref(),
                    umask,
                    program_name,
                    locale,
                    sys,
                    &mut verbose_out,
                ) {
                    if let Some(ref bkp) = bkp_note {
                        let _ = sys.rename_noreplace(bkp, dst_clean, false);
                    }
                    ok = false;
                    continue;
                }
                if !last_file {
                    record_just_created(&mut created_set, dst_clean, sys);
                }
                if let Err(errno) = remove_tree(src_clean, sys) {
                    let mut msg = Vec::from(&b"cannot remove "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(src_clean, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                }
            }
            Err(errno) => {
                let overwrite_err = matches!(errno, 17 | 21 | 26 | 28 | 31 | 39 | 122);
                if overwrite_err {
                    let mut msg = Vec::from(&b"cannot overwrite "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst_clean, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                } else {
                    let mut msg = Vec::from(&b"cannot move "[..]);
                    push_bytes!(
                        msg,
                        &quote_shell_escape_always(src, locale),
                        b" to ",
                        &quote_shell_escape_always(dst_clean, locale)
                    );
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                }
                if let Some(ref bkp) = bkp_note {
                    let _ = sys.rename_noreplace(bkp, dst_clean, false);
                }
                ok = false;
            }
        }
    }

    if !verbose_out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
