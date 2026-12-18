// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_version};
use rustbox_core::fxhash::{FxMap, FxSet};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::primitives::{AT_FDCWD, FileStat, Files};

use super::copy_common::{
    BackupType, CopyRegParams, DerefMode, InteractiveMode, ReflinkMode, SameFileOpts, SparseMode,
    UPDATE_ENTRIES, UpdateMode, check_backup_not_src, check_missing_operands,
    check_not_just_created, copy_attr_and_mode, copy_reg_stream, emit_pair_err, emit_path_err,
    emit_verbose_arrow, is_newer_or_same_mtime, is_writable_dest, join_path, make_backup,
    prompt_overwrite, record_just_created, remove_tree, resolve_backup_suffix,
    resolve_backup_type, same_dir_entry, same_file_ok, strip_trailing_slashes_slice,
    target_path_for,
};
use crate::common::{
    BACKUP_SUFFIX_NOTE, UPDATE_PARAMETERS_NOTE, current_locale, emit_err, emit_stderr,
    emit_stdout_exit, err_try_help, gnu_help, match_opt, write_stdout_checked,
};

const BACKUP_VAL: i32 = 256;
const DEBUG_VAL: i32 = 257;
const EXCHANGE_VAL: i32 = 258;
const NO_COPY_VAL: i32 = 259;
const STRIP_SLASHES_VAL: i32 = 260;
const UPDATE_VAL: i32 = 261;

const SPECS: [OptSpec<'static>; 14] = [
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
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut tail = Vec::new();
    push_bytes!(tail, UPDATE_PARAMETERS_NOTE, BACKUP_SUFFIX_NOTE);
    gnu_help(
        program_name,
        b" [OPTION]... [-T] SOURCE DEST\n\
  or:  @PROG@ [OPTION]... SOURCE... DIRECTORY\n\
  or:  @PROG@ [OPTION]... -t DIRECTORY SOURCE...\n\
Rename SOURCE to DEST, or move SOURCE(s) to DIRECTORY.\n\n\
Mandatory arguments to long options are mandatory for short options too.\n\
      --backup[=CONTROL]\n         make a backup of each existing destination file\n\
  -b\n         like --backup but does not accept an argument\n\
      --debug\n         explain how a file is copied.  Implies -v\n\
      --exchange\n         exchange source and destination\n\
  -f, --force\n         do not prompt before overwriting\n\
  -i, --interactive\n         prompt before overwrite\n\
  -n, --no-clobber\n         (deprecated) silently skip existing files.  See also --update\n\
If you specify more than one of -i, -f, -n, only the final one takes effect.\n\
      --no-copy\n         do not copy if renaming fails\n\
      --strip-trailing-slashes\n         remove any trailing slashes from each SOURCE argument\n\
  -S, --suffix=SUFFIX\n         override the usual backup suffix\n\
  -t, --target-directory=DIRECTORY\n         move all SOURCE arguments into DIRECTORY\n\
  -T, --no-target-directory\n         treat DEST as a normal file\n\
      --update[=UPDATE]\n         control which existing files are updated;\n         UPDATE={all,none,none-fail,older(default)}\n\
  -u\n         equivalent to --update[=older].  See below\n\
  -v, --verbose\n         explain what is being done\n",
        &tail,
        "mv",
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_mv_attrs(
    src: &[u8],
    st: &FileStat,
    dst: &[u8],
    display_dst: &[u8],
    new_dst: bool,
    omitted: u32,
    extra: bool,
    cur_mode: u32,
    preserve_mode: bool,
    umask: u32,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    copy_attr_and_mode(
        src,
        st,
        dst,
        display_dst,
        new_dst,
        omitted,
        extra,
        cur_mode,
        umask,
        false,
        true,
        true,
        preserve_mode,
        false,
        true,
        true,
        // A reported metadata failure must stop publication and source
        // removal, just like a failed data write.
        true,
        true,
        program_name,
        locale,
        sys,
    )
}

#[allow(clippy::too_many_arguments)]
fn copy_move_fallback(
    src: &[u8],
    dst: &[u8],
    display_dst: &[u8],
    st: &FileStat,
    seen_links: &mut FxMap<(u64, u64), Vec<u8>>,
    verbose: bool,
    bkp_note: Option<&[u8]>,
    umask: u32,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
    verbose_out: &mut Vec<u8>,
    staged: Option<&mut bool>,
) -> bool {
    let ftype = st.st_mode & 0o170000;
    if ftype != 0o040000 {
        let key = (st.st_dev, st.st_ino);
        if let Some(prev_dst) = seen_links.get(&key) {
            return match sys.linkat_follow(prev_dst, dst, false) {
                Ok(()) => {
                    if let Some(flag) = staged {
                        *flag = true;
                    }
                    if verbose {
                        emit_verbose_arrow(
                            verbose_out,
                            b"copied ",
                            src,
                            b" -> ",
                            display_dst,
                            bkp_note,
                            locale,
                        );
                    }
                    true
                }
                Err(errno) => {
                    emit_pair_err(
                        sys,
                        program_name,
                        b"cannot create hard link ",
                        display_dst,
                        b" to ",
                        prev_dst,
                        b"",
                        Some(errno),
                        locale,
                    );
                    false
                }
            };
        }
        if staged.is_none() {
            seen_links.insert(key, dst.to_vec());
        }
    }

    match ftype {
        0o040000 => {
            let omitted = st.st_mode & 0o077;
            let init_mode = (st.st_mode & 0o7777) & !omitted;
            if let Err(errno) = sys.mkdir(dst, init_mode) {
                emit_path_err(
                    sys,
                    program_name,
                    b"cannot create directory ",
                    display_dst,
                    Some(errno),
                    locale,
                );
                return false;
            }
            if verbose {
                push_bytes!(
                    verbose_out,
                    b"created directory ",
                    &quote_shell_escape_always(display_dst, locale),
                    b'\n'
                );
            }
            let cur_mode = sys.stat(dst, false).map_or(init_mode, |s| s.st_mode);
            let restore_u = (cur_mode & 0o700) != 0o700;
            if restore_u {
                let _ = sys.chmod_path(dst, (cur_mode & 0o7777) | 0o700);
            }
            let entries = match sys.read_dir(src) {
                Ok(e) => e,
                Err(errno) => {
                    emit_path_err(
                        sys,
                        program_name,
                        b"cannot open directory ",
                        src,
                        Some(errno),
                        locale,
                    );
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
                            None,
                        ) {
                            ok = false;
                        }
                    }
                    Err(errno) => {
                        emit_path_err(sys, program_name, b"cannot stat ", &cs, Some(errno), locale);
                        ok = false;
                    }
                }
            }
            if !finish_mv_attrs(
                src,
                st,
                dst,
                display_dst,
                true,
                omitted,
                restore_u,
                cur_mode,
                true,
                umask,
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
                    emit_path_err(
                        sys,
                        program_name,
                        b"cannot read symbolic link ",
                        src,
                        Some(errno),
                        locale,
                    );
                    return false;
                }
            };
            if let Err(errno) = sys.symlink(&tgt, dst) {
                emit_path_err(
                    sys,
                    program_name,
                    b"cannot create symbolic link ",
                    display_dst,
                    Some(errno),
                    locale,
                );
                return false;
            }
            if let Some(flag) = staged {
                *flag = true;
            }
            if verbose {
                emit_verbose_arrow(verbose_out, b"copied ", src, b" -> ", display_dst, bkp_note, locale);
            }
            finish_mv_attrs(
                src,
                st,
                dst,
                display_dst,
                true,
                0,
                false,
                0o777,
                false,
                umask,
                program_name,
                locale,
                sys,
            )
        }
        0o100000 => {
            let omitted = st.st_mode & 0o077;
            let params = CopyRegParams {
                data_copy_required: true,
                open_mode: ((st.st_mode & 0o777) & !omitted) | 0o200,
                sparse: SparseMode::Auto,
                reflink: ReflinkMode::Auto,
                expected_src_dev_ino: Some((st.st_dev, st.st_ino)),
                debug: false,
            };
            let Ok(res) = copy_reg_stream(
                src,
                dst,
                display_dst,
                true,
                true,
                &params,
                program_name,
                locale,
                sys,
                verbose_out,
                staged.unwrap_or(&mut false),
            ) else {
                return false;
            };
            if verbose {
                emit_verbose_arrow(verbose_out, b"copied ", src, b" -> ", display_dst, bkp_note, locale);
            }
            finish_mv_attrs(
                src,
                &res.src_stat_updated,
                dst,
                display_dst,
                res.new_dst,
                omitted,
                true,
                res.dst_mode_now,
                true,
                umask,
                program_name,
                locale,
                sys,
            )
        }
        _ => {
            let omitted = st.st_mode & 0o077;
            let init_mode = (st.st_mode & 0o7777) & !omitted;
            let create_res = if ftype == 0o010000 {
                sys.mkfifo(dst, init_mode)
            } else {
                sys.mknod(dst, ftype | init_mode, st.st_rdev)
            };
            if let Err(errno) = create_res {
                emit_path_err(
                    sys,
                    program_name,
                    if ftype == 0o010000 {
                        b"cannot create fifo "
                    } else {
                        b"cannot create special file "
                    },
                    display_dst,
                    Some(errno),
                    locale,
                );
                return false;
            }
            if let Some(flag) = staged {
                *flag = true;
            }
            if verbose {
                emit_verbose_arrow(verbose_out, b"copied ", src, b" -> ", display_dst, None, locale);
            }
            finish_mv_attrs(
                src,
                st,
                dst,
                display_dst,
                true,
                omitted,
                false,
                init_mode,
                true,
                umask,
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
                return emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return emit_stdout_exit(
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
                        return emit_err(
                            sys,
                            program_name,
                            None,
                            b"multiple target directories specified",
                        );
                    }
                    target_directory = arg;
                }
                x if x == b'T' as i32 => no_target_directory = true,
                UPDATE_VAL => {
                    update = if let Some(raw) = arg {
                        let Ok(u) =
                            match_opt(raw, b"--update", &UPDATE_ENTRIES, program_name, locale, sys)
                        else {
                            return 1;
                        };
                        u
                    } else {
                        UpdateMode::Older
                    };
                }
                x if x == b'v' as i32 => verbose = true,
                _ => {}
            },
        }
    }

    if interactive == InteractiveMode::AlwaysSkip {
        update = UpdateMode::None;
    }

    if make_backups && (exchange || matches!(update, UpdateMode::None | UpdateMode::NoneFail)) {
        return err_try_help(
            sys,
            program_name,
            b"cannot combine --backup with --exchange, -n, or --update=none-fail",
        );
    }

    let mut backup_type = BackupType::None;
    let mut backup_suffix = Vec::new();
    if make_backups {
        let Ok(bt) = resolve_backup_type(backup_arg, program_name, locale, sys) else {
            return 1;
        };
        backup_type = bt;
        backup_suffix = resolve_backup_suffix(suffix_arg, sys);
    }

    if no_copy && let Err(e) = sys.drop_exec_caps() {
        emit_stderr(sys, e.as_bytes());
        return 1;
    }
    let Ok((dst_is_dir, dst_arg)) = check_missing_operands(
        &parsed.operands,
        target_directory,
        no_target_directory,
        program_name,
        locale,
        sys,
    ) else {
        return 1;
    };

    let srcs: &[&[u8]] = if target_directory.is_some() {
        &parsed.operands
    } else {
        &parsed.operands[..parsed.operands.len() - 1]
    };

    let dsts: Vec<_> = srcs
        .iter()
        .map(|p| target_path_for(p, &dst_arg, dst_is_dir, false))
        .collect();
    sys.set_exchange(exchange);
    let stages = match super::copy_common::prepare_staged(
        sys,
        srcs,
        dsts,
        &backup_suffix,
        false,
        dst_is_dir.then_some(&dst_arg), program_name, locale,
    ) {
        Ok(paths) => paths,
        Err(e) => {
            emit_stderr(sys, e.as_slice());
            return 1;
        }
    };
    let mut created_set = FxSet::new();
    let mut seen_src_dirs: FxMap<(u64, u64), Vec<u8>> = FxMap::new();
    let mut seen_links: FxMap<(u64, u64), Vec<u8>> = FxMap::new();
    let mut skipped_link_keys: FxSet<(u64, u64)> = FxSet::new();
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
                emit_path_err(sys, program_name, b"cannot stat ", src, Some(errno), locale);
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
                emit_pair_err(
                    sys,
                    program_name,
                    b"cannot exchange ",
                    src,
                    b" and ",
                    dst_clean,
                    b"",
                    Some(errno),
                    locale,
                );
                ok = false;
            } else if verbose {
                emit_verbose_arrow(&mut verbose_out, b"exchanged ", src, b" <-> ", dst_clean, None, locale);
            }
            continue;
        }

        let dst_existing = match sys.stat(dst_clean, false) {
            Ok(st) => Some(st),
            Err(2) => None,
            Err(errno) => {
                emit_path_err(sys, program_name, b"cannot stat ", dst_clean, Some(errno), locale);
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

        let emit_skipped = |verbose_out: &mut Vec<u8>| {
            if debug {
                push_bytes!(
                    verbose_out,
                    b"skipped ",
                    &quote_shell_escape_always(dst_clean, locale),
                    b'\n'
                );
            }
        };

        if let Some(ref dst_st) = dst_existing {
            if !matches!(update, UpdateMode::None | UpdateMode::NoneFail) {
                let (sf_ok, ret_now) = same_file_ok(src, &src_st, dst_clean, dst_st, &same_opts, sys);
                if !sf_ok {
                    emit_pair_err(
                        sys,
                        program_name,
                        b"",
                        src,
                        b" and ",
                        dst_clean,
                        b" are the same file",
                        None,
                        locale,
                    );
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
                emit_skipped(&mut verbose_out);
                seen_links.insert(key, dst_clean.to_vec());
                skipped_link_keys.insert(key);
                continue;
            }

            let abandon = match update {
                UpdateMode::None => {
                    emit_skipped(&mut verbose_out);
                    true
                }
                UpdateMode::NoneFail => {
                    emit_path_err(sys, program_name, b"not replacing ", dst_clean, None, locale);
                    ok = false;
                    true
                }
                _ => {
                    let need_prompt = interactive == InteractiveMode::AskUser
                        || (interactive == InteractiveMode::Unspecified
                            && stdin_tty
                            && !is_writable_dest(dst_clean, dst_st, sys));
                    if need_prompt
                        && !prompt_overwrite(dst_clean, dst_st, true, true, program_name, locale, sys)
                    {
                        emit_skipped(&mut verbose_out);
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
                emit_pair_err(
                    sys,
                    program_name,
                    if src_is_dir {
                        b"cannot overwrite non-directory "
                    } else {
                        b"cannot overwrite directory "
                    },
                    dst_clean,
                    if src_is_dir {
                        b" with directory "
                    } else {
                        b" with non-directory "
                    },
                    src,
                    b"",
                    None,
                    locale,
                );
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
            ) || !check_backup_not_src(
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
                    emit_pair_err(
                        sys,
                        program_name,
                        b"cannot move ",
                        src,
                        b" to a subdirectory of itself, ",
                        dst_clean,
                        b"",
                        None,
                        locale,
                    );
                    ok = false;
                    continue;
                } else if same_dir_entry(dst_clean, prev_dst, sys) {
                    let mut msg = b"warning: source directory ".to_vec();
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
        match sys.rename_noreplace(src, dst_clean, noreplace || bkp_note.is_some()) {
            Ok(()) => {
                if !src_is_dir {
                    seen_links
                        .get_or_insert_with((src_st.st_dev, src_st.st_ino), || dst_clean.to_vec());
                }
                if !last_file {
                    record_just_created(&mut created_set, dst_clean, sys);
                }
                if verbose {
                    emit_verbose_arrow(
                        &mut verbose_out,
                        b"renamed ",
                        src,
                        b" -> ",
                        dst_clean,
                        bkp_note.as_deref(),
                        locale,
                    );
                }
            }
            Err(17) if noreplace => {
                if update == UpdateMode::NoneFail {
                    emit_path_err(sys, program_name, b"not replacing ", dst_clean, None, locale);
                    ok = false;
                }
            }
            Err(22) if src_is_dir => {
                seen_src_dirs.insert((src_st.st_dev, src_st.st_ino), dst_clean.to_vec());
                emit_pair_err(
                    sys,
                    program_name,
                    b"cannot move ",
                    src,
                    b" to a subdirectory of itself, ",
                    dst_clean,
                    b"",
                    None,
                    locale,
                );
                ok = false;
            }
            Err(18) if !no_copy => {
                let src_clean = strip_trailing_slashes_slice(src);
                let mut made = false;
                let target = if src_is_dir {
                    if let Err(errno) = sys.unlink_at(AT_FDCWD, dst_clean, true) {
                        if errno != 2 {
                            emit_path_err(
                                sys,
                                program_name,
                                b"cannot remove ",
                                dst_clean,
                                Some(errno),
                                locale,
                            );
                            if let Some(ref bkp) = bkp_note {
                                let _ = sys.rename_noreplace(bkp, dst_clean, true);
                            }
                            ok = false;
                            continue;
                        }
                    }
                    dst_clean
                } else {
                    &stages[idx]
                };
                let mut ready = copy_move_fallback(
                    src_clean,
                    target,
                    dst_clean,
                    &src_st,
                    &mut seen_links,
                    verbose && src_is_dir,
                    bkp_note.as_deref(),
                    umask,
                    program_name,
                    locale,
                    sys,
                    &mut verbose_out,
                    if src_is_dir { None } else { Some(&mut made) },
                );
                if ready && !src_is_dir {
                    if let Err(errno) =
                        sys.rename_noreplace(target, dst_clean, noreplace || bkp_note.is_some())
                    {
                        emit_path_err(
                            sys,
                            program_name,
                            b"cannot publish ",
                            dst_clean,
                            Some(errno),
                            locale,
                        );
                        ready = false;
                    }
                }
                if !ready {
                    if made {
                        let _ = sys.unlink(target);
                    }
                    if let Some(ref bkp) = bkp_note {
                        let _ = sys.rename_noreplace(bkp, dst_clean, !src_is_dir);
                    }
                    ok = false;
                    continue;
                }
                if !src_is_dir {
                    seen_links.insert((src_st.st_dev, src_st.st_ino), dst_clean.to_vec());
                    if verbose {
                        emit_verbose_arrow(
                            &mut verbose_out,
                            b"copied ",
                            src,
                            b" -> ",
                            dst_clean,
                            bkp_note.as_deref(),
                            locale,
                        );
                    }
                }
                if !last_file {
                    record_just_created(&mut created_set, dst_clean, sys);
                }
                // A long copy must never turn into recursive deletion of a replacement.
                let removed = match sys.stat(src_clean, false) {
                    Ok(now) if (now.st_dev, now.st_ino) == (src_st.st_dev, src_st.st_ino) => {
                        if src_is_dir {
                            remove_tree(src_clean, sys)
                        } else {
                            sys.unlink(src_clean)
                        }
                    }
                    _ => Err(116),
                };
                if let Err(errno) = removed {
                    emit_path_err(
                        sys,
                        program_name,
                        b"cannot remove ",
                        src_clean,
                        Some(errno),
                        locale,
                    );
                    ok = false;
                }
            }
            Err(errno) => {
                if matches!(errno, 17 | 21 | 26 | 28 | 31 | 39 | 122) {
                    emit_path_err(
                        sys,
                        program_name,
                        b"cannot overwrite ",
                        dst_clean,
                        Some(errno),
                        locale,
                    );
                } else {
                    emit_pair_err(
                        sys,
                        program_name,
                        b"cannot move ",
                        src,
                        b" to ",
                        dst_clean,
                        b"",
                        Some(errno),
                        locale,
                    );
                }
                if let Some(ref bkp) = bkp_note {
                    let _ = sys.rename_noreplace(bkp, dst_clean, true);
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
