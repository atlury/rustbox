// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{ModeChange, mode_adjust, mode_compile};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};
use crate::stat::format_mode_string;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verbosity {
    Off,
    Changes,
    High,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DerefMode {
    CliOnly,
    Always,
    Never,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... MODE[,MODE]... FILE...\n",
            "  or:  ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... OCTAL-MODE FILE...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... --reference=RFILE FILE...\n",
            "Change the mode of each FILE to MODE.\n",
            "With --reference, change the mode of each FILE to that of RFILE.\n\n",
            "  -c, --changes\n",
            "         like verbose but report only when a change is made\n",
            "  -f, --silent, --quiet\n",
            "         suppress most error messages\n",
            "  -v, --verbose\n",
            "         output a diagnostic for every file processed\n",
            "      --dereference\n",
            "         affect the referent of each symbolic link,\n",
            "         rather than the symbolic link itself\n",
            "  -h, --no-dereference\n",
            "         affect each symbolic link, rather than the referent\n",
            "      --no-preserve-root\n",
            "         do not treat '/' specially (the default)\n",
            "      --preserve-root\n",
            "         fail to operate recursively on '/'\n",
            "      --reference=RFILE\n",
            "         use RFILE's mode instead of specifying MODE values.\n",
            "         RFILE is always dereferenced if a symbolic link.\n",
            "  -R, --recursive\n",
            "         change files and directories recursively\n\n",
            "The following options modify how a hierarchy is traversed when the -R\n",
            "option is also specified.  If more than one is specified, only the final\n",
            "one takes effect. -H is the default.\n\n",
            "  -H\n",
            "         if a command line argument is a symlink to a directory, traverse it\n",
            "  -L\n",
            "         traverse every symbolic link to a directory encountered\n",
            "  -P\n",
            "         do not traverse any symbolic links\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        b"\nEach MODE is of the form '[ugoa]*([-+=]([rwxXst]*|[ugo]))+|[-+=][0-7]+'.\n",
    );
    append_ancillary_info(&mut out, "chmod");
    out
}

fn is_dash_mode(arg: &[u8]) -> bool {
    if !arg.starts_with(b"-") || arg.len() < 2 {
        return false;
    }
    matches!(
        arg[1],
        b'r' | b'w' | b'x' | b'X' | b's' | b't' | b'u' | b'g' | b'o' | b'a' | b'0'..=b'7' | b'-'
    ) && arg[1..].iter().all(|b| {
        matches!(
            b,
            b'r' | b'w' | b'x' | b'X' | b's' | b't' | b'u' | b'g' | b'o' | b'a' | b',' | b'+'
                | b'-' | b'=' | b'0'..=b'7'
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
    sys: &mut dyn Sys,
) -> bool {
    apply_chmod_at(
        None,
        path,
        path,
        is_cli_arg,
        changes,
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
        ancestors,
        program_name,
        locale,
        sys,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_chmod_at(
    parent_fd: Option<i32>,
    leaf: &[u8],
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
    sys: &mut dyn Sys,
) -> bool {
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
            return false;
        }
    };

    let is_symlink = (lst.mode & 0o170000) == 0o120000;
    let follow_sym = match deref {
        DerefMode::Always => true,
        DerefMode::CliOnly => is_cli_arg,
        DerefMode::Never => false,
    };

    let (eff_stat, is_dir) = if is_symlink && ((is_cli_arg && !no_deref) || deref == DerefMode::Always)
    {
        let st_res = match parent_fd {
            Some(pfd) => match sys.fstat_at(pfd, leaf, true) {
                Err(38) => sys.stat(path, true),
                other => other,
            },
            None => sys.stat(path, true),
        };
        match st_res {
            Ok(s) => (s, (s.mode & 0o170000) == 0o040000),
            Err(_) => {
                if !force_silent {
                    let mut msg = Vec::from(&b"cannot operate on dangling symlink "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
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

    // Pin directory descriptor before mutating when recursing, so a concurrent rename
    // replacing this directory with a symlink cannot escape the tree (N09).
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
            Err(errno) => {
                if !force_silent {
                    let mut msg = Vec::from(&b"cannot read directory "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                }
                // Still attempt chmod on non-readable directory if permitted.
                let _ = errno;
            }
        }
    }

    let mut ok = true;
    let mut status_applied = false;
    let old_perm = eff_stat.mode & 0o7777;
    let mut final_new_perm = old_perm;
    if !is_symlink || no_deref || follow_sym {
        let new_perm = if let Some(rm) = ref_mode {
            rm & 0o7777
        } else {
            mode_adjust(eff_stat.mode, is_dir, umask_val, changes) & 0o7777
        };
        final_new_perm = new_perm;

        let chmod_res = if is_symlink && no_deref {
            sys.lchmod(path, new_perm)
        } else if let Some(dfd) = pinned_dir_fd {
            match sys.fchmod_fd(dfd, new_perm) {
                Err(38) => match parent_fd {
                    Some(pfd) => match sys.fchmod_at(pfd, leaf, new_perm) {
                        Err(38) => sys.chmod_path(path, new_perm),
                        other => other,
                    },
                    None => sys.chmod_path(path, new_perm),
                },
                other => other,
            }
        } else if !is_symlink || follow_sym {
            match parent_fd {
                Some(pfd) => match sys.fchmod_at(pfd, leaf, new_perm) {
                    Err(38) => sys.chmod_path(path, new_perm),
                    other => other,
                },
                None => sys.chmod_path(path, new_perm),
            }
        } else {
            Ok(())
        };
        match chmod_res {
            Ok(()) => {
                status_applied = true;
                if verbosity != Verbosity::Off {
                    let post_perm = if let Some(dfd) = pinned_dir_fd {
                        sys.fstat_fd(dfd)
                            .map(|s| s.mode & 0o7777)
                            .unwrap_or(new_perm)
                    } else if let Some(pfd) = parent_fd {
                        sys.fstat_at(pfd, leaf, !is_symlink || follow_sym)
                            .or_else(|_| sys.stat(path, !is_symlink || follow_sym))
                            .map(|s| s.mode & 0o7777)
                            .unwrap_or(new_perm)
                    } else {
                        sys.stat(path, !is_symlink || follow_sym)
                            .map(|s| s.mode & 0o7777)
                            .unwrap_or(new_perm)
                    };
                    let changed = post_perm != old_perm;
                    if verbosity == Verbosity::High || (verbosity == Verbosity::Changes && changed) {
                        let old_mode_str = format_mode_string(eff_stat.mode);
                        let new_mode_str = format_mode_string((eff_stat.mode & !0o7777) | post_perm);
                        let mut msg = Vec::from(b"mode of ");
                        msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                        if changed {
                            msg.extend_from_slice(
                                format!(
                                    " changed from {old_perm:04o} ({}) to {post_perm:04o} ({})\n",
                                    core::str::from_utf8(&old_mode_str[1..]).unwrap_or("---------"),
                                    core::str::from_utf8(&new_mode_str[1..]).unwrap_or("---------"),
                                )
                                .as_bytes(),
                            );
                        } else {
                            msg.extend_from_slice(
                                format!(
                                    " retained as {post_perm:04o} ({})\n",
                                    core::str::from_utf8(&new_mode_str[1..]).unwrap_or("---------"),
                                )
                                .as_bytes(),
                            );
                        }
                        let _ = write_stdout_checked(sys, program_name, &msg, 1);
                    }
                }
            }
            Err(errno) => {
                if !(is_symlink && no_deref && errno == 95) {
                    if !force_silent {
                        let mut msg = Vec::from(&b"changing permissions of "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    }
                    ok = false;
                }
            }
        }
    }

    if status_applied && diagnose_surprises && ref_mode.is_none() {
        let naive = mode_adjust(eff_stat.mode, is_dir, 0, changes) & 0o7777;
        if (final_new_perm & !naive) != 0 {
            let new_ms = format_mode_string((eff_stat.mode & !0o7777) | final_new_perm);
            let exp_ms = format_mode_string((eff_stat.mode & !0o7777) | naive);
            let mut msg = quote_shell_escape_always(path, locale);
            msg.extend_from_slice(b": new permissions are ");
            msg.extend_from_slice(&new_ms[1..]);
            msg.extend_from_slice(b", not ");
            msg.extend_from_slice(&exp_ms[1..]);
            emit_stderr(sys, &format_error(program_name, None, &msg));
            ok = false;
        }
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
                        if !apply_chmod_at(
                            Some(dfd),
                            &name,
                            &child,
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
                        if !apply_chmod_at(
                            None,
                            &child,
                            &child,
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
                        let mut msg = Vec::from(&b"cannot read directory "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    }
                    ok = false;
                }
            }
        } else {
            // open_dir_at failed (e.g. EACCES on directory before chmod granted +r); retry once after chmod.
            let base_fd = parent_fd.unwrap_or(rustbox_sys::AT_FDCWD);
            let nofollow_dir = !is_symlink || !follow_sym;
            if let Ok(dfd) = sys.open_dir_at(base_fd, leaf, nofollow_dir) {
                if let Ok(dst) = sys.fstat_fd(dfd) {
                    if (dst.mode & 0o170000) == 0o040000
                        && dst.dev == eff_stat.dev
                        && dst.ino == eff_stat.ino
                    {
                        if let Ok(mut entries) = sys.read_dir_fd(dfd) {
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
                                if !apply_chmod_at(
                                    Some(dfd),
                                    &name,
                                    &child,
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
                        } else {
                            ok = false;
                        }
                    } else {
                        ok = false;
                    }
                } else {
                    ok = false;
                }
                let _ = sys.close_fd(dfd);
            } else {
                ok = false;
            }
        }
        ancestors.pop();
    } else if let Some(dfd) = pinned_dir_fd {
        let _ = sys.close_fd(dfd);
    }
    ok
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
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
            if a == b"--help" {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            if a == b"--version" {
                let text = format_version("chmod", &["David MacKenzie", "Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            if a == b"--changes" {
                verbosity = Verbosity::Changes;
            } else if a == b"--silent" || a == b"--quiet" {
                force_silent = true;
            } else if a == b"--verbose" {
                verbosity = Verbosity::High;
            } else if a == b"--recursive" {
                recursive = true;
            } else if a == b"--dereference" {
                no_deref = false;
            } else if a == b"--no-dereference" {
                no_deref = true;
            } else if a == b"--preserve-root" {
                preserve_root = true;
            } else if a == b"--no-preserve-root" {
                preserve_root = false;
            } else if let Some(val) = a.strip_prefix(b"--reference=") {
                ref_file = Some(val);
            } else if a == b"--reference" {
                if idx + 1 >= args.len() {
                    emit_stderr(sys, &format_error(program_name, None, b"option '--reference' requires an argument"));
                    return 1;
                }
                idx += 1;
                ref_file = Some(args[idx]);
            } else {
                let mut out = Vec::from(b"unrecognized option '");
                out.extend_from_slice(a);
                out.push(b'\'');
                let mut msg = format_error(program_name, None, &out);
                append_try_help(&mut msg, program_name);
                emit_stderr(sys, &msg);
                return 1;
            }
            idx += 1;
            continue;
        }
        if a.starts_with(b"-") && a.len() > 1 {
            if is_dash_mode(a) {
                if let Some(m) = &mut mode_str {
                    m.push(b',');
                    m.extend_from_slice(a);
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
                        let mut msg = format_error(
                            program_name,
                            None,
                            format!("invalid option -- '{}'", char::from(ch)).as_bytes(),
                        );
                        append_try_help(&mut msg, program_name);
                        emit_stderr(sys, &msg);
                        return 1;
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
        let mut msg = format_error(
            program_name,
            None,
            b"cannot combine mode and --reference options",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let (changes, ref_mode, target_files): (Vec<ModeChange>, Option<u32>, &[&[u8]]) =
        if let Some(rf) = ref_file {
            let st = match sys.stat(rf, true) {
                Ok(s) => s,
                Err(errno) => {
                    let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(rf, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return 1;
                }
            };
            (Vec::new(), Some(st.mode), &files)
        } else if let Some(m) = mode_str {
            let Some(ch) = mode_compile(&m) else {
                let mut msg = Vec::from(&b"invalid mode: "[..]);
                msg.extend_from_slice(&quote_locale(&m, locale));
                let mut full = format_error(program_name, None, &msg);
                append_try_help(&mut full, program_name);
                emit_stderr(sys, &full);
                return 1;
            };
            (ch, None, &files)
        } else if files.is_empty() {
            emit_stderr(sys, &format_missing_operand(program_name));
            return 1;
        } else {
            let Some(ch) = mode_compile(files[0]) else {
                let mut msg = Vec::from(&b"invalid mode: "[..]);
                msg.extend_from_slice(&quote_locale(files[0], locale));
                let mut full = format_error(program_name, None, &msg);
                append_try_help(&mut full, program_name);
                emit_stderr(sys, &full);
                return 1;
            };
            (ch, None, &files[1..])
        };

    if target_files.is_empty() {
        let msg = if let Some(last) = files.last() {
            format_missing_operand_after(program_name, last, locale)
        } else {
            format_missing_operand(program_name)
        };
        emit_stderr(sys, &msg);
        return 1;
    }

    let umask_val = sys.get_umask();
    let root_id = if preserve_root && recursive {
        sys.stat(b"/", true).ok().map(|s| (s.dev, s.ino))
    } else {
        None
    };
    let mut ancestors = Vec::new();
    let mut ok = true;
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
