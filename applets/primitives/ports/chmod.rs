// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    format_error, format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{ModeChange, mode_adjust, mode_compile};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::primitives::{AttrOp, Sys};

use super::chown_common::{DerefMode, Verbosity, emit_preserve_root_fail};
use super::copy_common::{emit_path_err, join_path};
use crate::common::{
    current_locale, emit_err, emit_stderr, emit_stdout_exit, err_try_help, gnu_help,
    is_posixly_correct, sort_dir_entries, write_stdout_checked,
};
use crate::stat::format_mode_string;

fn help_text(program_name: &[u8]) -> Vec<u8> {
    gnu_help(
        program_name,
        b" [OPTION]... MODE[,MODE]... FILE...\n\
  or:  @PROG@ [OPTION]... OCTAL-MODE FILE...\n\
  or:  @PROG@ [OPTION]... --reference=RFILE FILE...\n\
Change the mode of each FILE to MODE.\n\
With --reference, change the mode of each FILE to that of RFILE.\n\n\
  -c, --changes\n         like verbose but report only when a change is made\n\
  -f, --silent, --quiet\n         suppress most error messages\n\
  -v, --verbose\n         output a diagnostic for every file processed\n\
      --dereference\n         affect the referent of each symbolic link,\n         rather than the symbolic link itself\n\
  -h, --no-dereference\n         affect each symbolic link, rather than the referent\n\
      --no-preserve-root\n         do not treat '/' specially (the default)\n\
      --preserve-root\n         fail to operate recursively on '/'\n\
      --reference=RFILE\n         use RFILE's mode instead of specifying MODE values.\n         RFILE is always dereferenced if a symbolic link.\n\
  -R, --recursive\n         change files and directories recursively\n\n\
The following options modify how a hierarchy is traversed when the -R\n\
option is also specified.  If more than one is specified, only the final\n\
one takes effect. -H is the default.\n\n\
  -H\n         if a command line argument is a symlink to a directory, traverse it\n\
  -L\n         traverse every symbolic link to a directory encountered\n\
  -P\n         do not traverse any symbolic links\n\n",
        b"\nEach MODE is of the form '[ugoa]*([-+=]([rwxXst]*|[ugo]))+|[-+=][0-7]+'.\n",
        "chmod",
    )
}

fn is_dash_mode(arg: &[u8]) -> bool {
    arg.starts_with(b"-")
        && arg.len() >= 2
        && matches!(
            arg[1],
            b'r' | b'w' | b'x' | b'X' | b's' | b't' | b'u' | b'g' | b'o' | b'a' | b'0'..=b'7' | b'-'
        )
        && arg[1..].iter().all(|b| {
            matches!(
                b,
                b'r' | b'w' | b'x' | b'X' | b's' | b't' | b'u' | b'g' | b'o' | b'a'
                    | b',' | b'+' | b'-' | b'=' | b'0'..=b'7'
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn apply_chmod_recursive(
    path: &[u8],
    is_cli_arg: bool,
    changes: &[ModeChange],
    ref_mode: Option<u32>,
    umask_val: u32,
    recursive: bool,
    deref: DerefMode,
    no_deref: bool,
    preserve_root: bool,
    root_id: Option<(u64, u64)>,
    force_silent: bool,
    diagnose_surprises: bool,
    verbosity: Verbosity,
    ancestors: &mut Vec<(u64, u64)>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
) -> bool {
    let lst = match sys.attr_stat(path, false) {
        Ok(s) => s,
        Err(errno) => {
            if !force_silent {
                emit_path_err(sys, program_name, b"cannot access ", path, Some(errno), locale);
            }
            return false;
        }
    };

    let is_symlink = (lst.st_mode & 0o170000) == 0o120000;
    let follow_sym = match deref {
        DerefMode::Always => true,
        DerefMode::CliOnly => is_cli_arg,
        DerefMode::Never => false,
    };

    let (eff_stat, is_dir) =
        if is_symlink && ((is_cli_arg && !no_deref) || deref == DerefMode::Always) {
            match sys.attr_stat(path, true) {
                Ok(s) => (s, (s.st_mode & 0o170000) == 0o040000),
                Err(_) => {
                    if !force_silent {
                        emit_path_err(
                            sys,
                            program_name,
                            b"cannot operate on dangling symlink ",
                            path,
                            None,
                            locale,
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
    let mut status_applied = false;
    let old_perm = eff_stat.st_mode & 0o7777;
    let mut final_new_perm = old_perm;
    if !is_symlink || no_deref || follow_sym {
        let new_perm = ref_mode
            .map_or_else(
                || mode_adjust(eff_stat.st_mode, is_dir, umask_val, changes),
                |rm| rm,
            )
            & 0o7777;
        final_new_perm = new_perm;

        match sys.change_mode(path, new_perm, !no_deref) {
            Ok(()) => {
                status_applied = true;
                if verbosity != Verbosity::Off {
                    let post_perm = sys
                        .attr_stat(path, !no_deref)
                        .map_or(new_perm, |s| s.st_mode & 0o7777);
                    let changed = post_perm != old_perm;
                    if verbosity == Verbosity::High || (verbosity == Verbosity::Changes && changed)
                    {
                        let old_mode_str = format_mode_string(eff_stat.st_mode);
                        let new_mode_str =
                            format_mode_string((eff_stat.st_mode & !0o7777) | post_perm);
                        let mut msg = b"mode of ".to_vec();
                        msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                        let new_rwx = core::str::from_utf8(&new_mode_str[1..]).unwrap_or("---------");
                        if changed {
                            let old_rwx =
                                core::str::from_utf8(&old_mode_str[1..]).unwrap_or("---------");
                            msg.extend_from_slice(
                                format!(
                                    " changed from {old_perm:04o} ({old_rwx}) to {post_perm:04o} ({new_rwx})\n"
                                )
                                .as_bytes(),
                            );
                        } else {
                            msg.extend_from_slice(
                                format!(" retained as {post_perm:04o} ({new_rwx})\n").as_bytes(),
                            );
                        }
                        let _ = write_stdout_checked(sys, program_name, &msg, 1);
                    }
                }
            }
            Err(errno) if !(is_symlink && no_deref && errno == 95) => {
                if !force_silent {
                    emit_path_err(
                        sys,
                        program_name,
                        b"changing permissions of ",
                        path,
                        Some(errno),
                        locale,
                    );
                }
                ok = false;
            }
            Err(_) => {}
        }
    }

    if status_applied && diagnose_surprises && ref_mode.is_none() {
        let naive = mode_adjust(eff_stat.st_mode, is_dir, 0, changes) & 0o7777;
        if (final_new_perm & !naive) != 0 {
            let new_ms = format_mode_string((eff_stat.st_mode & !0o7777) | final_new_perm);
            let exp_ms = format_mode_string((eff_stat.st_mode & !0o7777) | naive);
            let mut msg = quote_shell_escape_always(path, locale);
            push_bytes!(msg, b": new permissions are ", &new_ms[1..], b", not ", &exp_ms[1..]);
            emit_stderr(sys, &format_error(program_name, None, &msg));
            ok = false;
        }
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
                    if !apply_chmod_recursive(
                        &join_path(path, &name),
                        false,
                        changes,
                        ref_mode,
                        umask_val,
                        true,
                        deref,
                        no_deref,
                        preserve_root,
                        root_id,
                        force_silent,
                        diagnose_surprises,
                        verbosity,
                        ancestors,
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

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let posix = is_posixly_correct(sys);
    let mut verbosity = Verbosity::Off;
    let mut force_silent = false;
    let mut recursive = false;
    let mut deref = DerefMode::CliOnly;
    let mut no_deref = false;
    let mut preserve_root = false;
    let mut diagnose_surprises = false;
    let mut ref_file: Option<&[u8]> = None;
    let mut mode_str: Option<Vec<u8>> = None;
    let mut files: Vec<&[u8]> = Vec::new();
    let mut end_opts = false;

    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if end_opts {
            files.push(a);
            idx += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if a.starts_with(b"--") {
            match a {
                b"--help" => return emit_stdout_exit(sys, program_name, &help_text(program_name), 1),
                b"--version" => {
                    return emit_stdout_exit(
                        sys,
                        program_name,
                        &format_version("chmod", &["David MacKenzie", "Jim Meyering"]),
                        1,
                    );
                }
                b"--changes" => verbosity = Verbosity::Changes,
                b"--silent" | b"--quiet" => force_silent = true,
                b"--verbose" => verbosity = Verbosity::High,
                b"--recursive" => recursive = true,
                b"--dereference" => no_deref = false,
                b"--no-dereference" => no_deref = true,
                b"--preserve-root" => preserve_root = true,
                b"--no-preserve-root" => preserve_root = false,
                b"--reference" => {
                    let Some(&next) = args.get(idx + 1) else {
                        return emit_err(
                            sys,
                            program_name,
                            None,
                            b"option '--reference' requires an argument",
                        );
                    };
                    idx += 1;
                    ref_file = Some(next);
                }
                _ if a.starts_with(b"--reference=") => ref_file = Some(&a[12..]),
                _ => {
                    let mut out = b"unrecognized option '".to_vec();
                    push_bytes!(out, a, b'\'');
                    return err_try_help(sys, program_name, &out);
                }
            }
            idx += 1;
            continue;
        }
        if a.starts_with(b"-") && a.len() > 1 {
            if is_dash_mode(a) {
                if let Some(m) = &mut mode_str {
                    push_bytes!(m, b',', a);
                } else {
                    mode_str = Some(a.to_vec());
                }
                diagnose_surprises = true;
                if posix {
                    end_opts = true;
                }
                idx += 1;
                continue;
            }
            for &ch in &a[1..] {
                match ch {
                    b'c' => verbosity = Verbosity::Changes,
                    b'f' => force_silent = true,
                    b'v' => verbosity = Verbosity::High,
                    b'h' => no_deref = true,
                    b'R' => recursive = true,
                    b'H' => deref = DerefMode::CliOnly,
                    b'L' => deref = DerefMode::Always,
                    b'P' => deref = DerefMode::Never,
                    _ => {
                        return err_try_help(
                            sys,
                            program_name,
                            format!("invalid option -- '{}'", char::from(ch)).as_bytes(),
                        );
                    }
                }
            }
            idx += 1;
            continue;
        }
        files.push(a);
        if posix {
            end_opts = true;
        }
        idx += 1;
    }

    if mode_str.is_some() && ref_file.is_some() {
        return err_try_help(sys, program_name, b"cannot combine mode and --reference options");
    }

    let compile_or_err = |raw: &[u8], sys: &mut Sys| -> Result<Vec<ModeChange>, i32> {
        mode_compile(raw).ok_or_else(|| {
            let mut msg = b"invalid mode: ".to_vec();
            msg.extend_from_slice(&quote_locale(raw, locale));
            err_try_help(sys, program_name, &msg)
        })
    };

    let (changes, ref_mode, target_files): (Vec<ModeChange>, Option<u32>, &[&[u8]]) =
        if let Some(rf) = ref_file {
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
            (Vec::new(), Some(st.st_mode), &files)
        } else if let Some(m) = mode_str {
            match compile_or_err(&m, sys) {
                Ok(ch) => (ch, None, &files),
                Err(code) => return code,
            }
        } else if files.is_empty() {
            emit_stderr(sys, &format_missing_operand(program_name));
            return 1;
        } else {
            match compile_or_err(files[0], sys) {
                Ok(ch) => (ch, None, &files[1..]),
                Err(code) => return code,
            }
        };

    if target_files.is_empty() {
        let msg = files.last().map_or_else(
            || format_missing_operand(program_name),
            |last| format_missing_operand_after(program_name, last, locale),
        );
        emit_stderr(sys, &msg);
        return 1;
    }

    let umask_val = sys.get_umask();
    let root_id = (preserve_root && recursive)
        .then(|| Sys::reference_stat(b"/", true).ok().map(|s| (s.st_dev, s.st_ino)))
        .flatten();
    let mut ancestors = Vec::new();
    let mut ok = true;
    pin_attrs!(
        sys,
        target_files,
        AttrOp::Mode,
        recursive,
        !no_deref || deref == DerefMode::Always,
        deref == DerefMode::Always,
        root_id
    );
    for &f in target_files {
        if !apply_chmod_recursive(
            f,
            true,
            &changes,
            ref_mode,
            umask_val,
            recursive,
            deref,
            no_deref,
            preserve_root,
            root_id,
            force_silent,
            diagnose_surprises,
            verbosity,
            &mut ancestors,
            program_name,
            locale,
            sys,
        ) {
            ok = false;
        }
    }
    i32::from(!ok)
}
