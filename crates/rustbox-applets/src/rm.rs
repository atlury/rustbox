// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::{quote_shell_escape, quote_shell_escape_always};
use rustbox_sys::{AT_FDCWD, FileStat, Sys};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_yesno, write_stdout_checked,
};

const INTERACTIVE_VAL: i32 = 256;
const ONE_FILE_SYSTEM_VAL: i32 = 257;
const NO_PRESERVE_ROOT_VAL: i32 = 258;
const PRESERVE_ROOT_VAL: i32 = 259;
const PRESUME_INPUT_TTY_VAL: i32 = 260;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Interactive {
    Never,
    Once,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RmInteractive {
    Never,
    Sometimes,
    Always,
}

const INTERACTIVE_ENTRIES: [(&[u8], Interactive); 6] = [
    (b"never", Interactive::Never),
    (b"no", Interactive::Never),
    (b"none", Interactive::Never),
    (b"once", Interactive::Once),
    (b"always", Interactive::Always),
    (b"yes", Interactive::Always),
];

const SPECS: [OptSpec<'static>; 13] = [
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "interactive", short: None, arg_kind: OptArgKind::Optional, val: INTERACTIVE_VAL },
    OptSpec { long: "one-file-system", short: None, arg_kind: OptArgKind::None, val: ONE_FILE_SYSTEM_VAL },
    OptSpec { long: "no-preserve-root", short: None, arg_kind: OptArgKind::None, val: NO_PRESERVE_ROOT_VAL },
    OptSpec { long: "preserve-root", short: None, arg_kind: OptArgKind::Optional, val: PRESERVE_ROOT_VAL },
    OptSpec { long: "-presume-input-tty", short: None, arg_kind: OptArgKind::None, val: PRESUME_INPUT_TTY_VAL },
    OptSpec { long: "recursive", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "dir", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'I'), arg_kind: OptArgKind::None, val: b'I' as i32 },
    OptSpec { long: "", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "help", short: None, arg_kind: OptArgKind::None, val: b'h' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Remove (unlink) the FILE(s).\n\n",
            "  -f, --force\n",
            "         ignore nonexistent files and arguments, never prompt\n",
            "  -i\n",
            "         prompt before every removal\n",
            "  -I\n",
            "         prompt once before removing more than three files,\n",
            "         or when removing recursively; less intrusive than -i,\n",
            "         while still giving protection against most mistakes\n",
            "      --interactive[=WHEN]\n",
            "         prompt according to WHEN: never, once (-I), or always (-i);\n",
            "         without WHEN, prompt always\n",
            "      --one-file-system\n",
            "         when removing a hierarchy recursively,\n",
            "         skip any directory that is on a file system different\n",
            "         from that of the corresponding command line argument\n",
            "      --no-preserve-root\n",
            "         do not treat '/' specially\n",
            "      --preserve-root[=all]\n",
            "         do not remove '/' (default);\n",
            "         with 'all', reject any command line argument\n",
            "         on a separate device from its parent\n",
            "  -r, -R, --recursive\n",
            "         remove directories and their contents recursively\n",
            "  -d, --dir\n",
            "         remove empty directories\n",
            "  -v, --verbose\n",
            "         explain what is being done\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nBy default, rm does not remove directories.  Use the --recursive (-r or -R)\n",
            "option to remove each listed directory, too, along with all of its contents.\n\n",
            "Any attempt to remove a file whose last file name component is '.' or '..'\n",
            "is rejected with a diagnostic.\n\n",
            "To remove a file whose name starts with a '-', for example '-foo',\n",
            "use one of these commands:\n",
            "  ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -- -foo\n\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " ./-foo\n\n",
            "If you use rm to remove a file, it might be possible to recover\n",
            "some of its contents, given sufficient expertise and/or time.  For greater\n",
            "assurance that the contents are unrecoverable, consider using shred(1).\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "rm");
    out
}

fn nonexistent_file_errno(err: i32) -> bool {
    matches!(err, 22 | 2 | 20 | 84)
}

struct RmOptions {
    ignore_missing_files: bool,
    interactive: RmInteractive,
    one_file_system: bool,
    remove_empty_directories: bool,
    recursive: bool,
    preserve_root: bool,
    preserve_all_root: bool,
    root_dev_ino: Option<(u64, u64)>,
    stdin_tty: bool,
    verbose: bool,
}

fn dot_or_dotdot(comp: &[u8]) -> bool {
    comp == b"." || comp == b".."
}

fn normalize_rm_arg(arg: &[u8]) -> Vec<u8> {
    if !arg.ends_with(b"/") {
        return arg.to_vec();
    }
    let mut end = arg.len();
    while end > 0 && arg[end - 1] == b'/' {
        end -= 1;
    }
    if end == 0 {
        return b"/".to_vec();
    }
    let mut out = Vec::with_capacity(end + 1);
    out.extend_from_slice(&arg[..end]);
    out.push(b'/');
    out
}

fn join_child(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    if !dir.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn file_type_label(st: &FileStat) -> &'static [u8] {
    match st.mode & 0o170000 {
        0o100000 => {
            if st.size == 0 {
                b"regular empty file"
            } else {
                b"regular file"
            }
        }
        0o040000 => b"directory",
        0o120000 => b"symbolic link",
        0o060000 => b"block special file",
        0o020000 => b"character special file",
        0o010000 => b"fifo",
        0o140000 => b"socket",
        _ => b"weird file",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RmStatus {
    Ok,
    Declined,
    Error,
}

fn prompt_remove(
    program_name: &[u8],
    path: &[u8],
    descend: bool,
    write_protected: bool,
    ftype: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let mut msg = Vec::from(program_name);
    if descend {
        msg.extend_from_slice(if write_protected {
            b": descend into write-protected directory ".as_slice()
        } else {
            b": descend into directory ".as_slice()
        });
    } else {
        msg.extend_from_slice(if write_protected {
            b": remove write-protected ".as_slice()
        } else {
            b": remove ".as_slice()
        });
        msg.extend_from_slice(ftype);
        msg.push(b' ');
    }
    msg.extend_from_slice(&quote_shell_escape_always(path, locale));
    msg.extend_from_slice(b"? ");
    emit_stderr(sys, &msg);
    read_yesno(sys)
}

fn prompt_inaccessible_dir(
    program_name: &[u8],
    path: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let mut msg = Vec::from(program_name);
    msg.extend_from_slice(b": attempt removal of inaccessible directory ");
    msg.extend_from_slice(&quote_shell_escape_always(path, locale));
    msg.extend_from_slice(b"? ");
    emit_stderr(sys, &msg);
    read_yesno(sys)
}

fn emit_cannot_remove(
    program_name: &[u8],
    display_path: &[u8],
    errno: i32,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> RmStatus {
    let mut msg = Vec::from(&b"cannot remove "[..]);
    msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
    RmStatus::Error
}

fn excise_entry(
    program_name: &[u8],
    dirfd: i32,
    accname: &[u8],
    display_path: &[u8],
    is_dir: bool,
    dnr_errno: Option<i32>,
    opts: &RmOptions,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> RmStatus {
    match sys.unlink_at(dirfd, accname, is_dir) {
        Ok(()) => {
            if opts.verbose {
                let mut line = Vec::from(if is_dir {
                    &b"removed directory "[..]
                } else {
                    &b"removed "[..]
                });
                line.extend_from_slice(&quote_shell_escape_always(display_path, locale));
                line.push(b'\n');
                let _ = write_stdout_checked(sys, program_name, &line, 1);
            }
            RmStatus::Ok
        }
        Err(errno) => {
            if opts.ignore_missing_files && nonexistent_file_errno(errno) {
                return RmStatus::Ok;
            }
            let report_errno = match dnr_errno {
                Some(e) if matches!(errno, 39 | 21 | 20 | 17) => e,
                _ => errno,
            };
            emit_cannot_remove(program_name, display_path, report_errno, locale, sys)
        }
    }
}

fn read_dir_entries(
    dirfd: i32,
    accname: &[u8],
    display_path: &[u8],
    expected_id: Option<(u64, u64)>,
    sys: &mut dyn Sys,
) -> Result<(Option<i32>, Vec<(Vec<u8>, u8)>), i32> {
    match sys.open_dir_at(dirfd, accname, true) {
        Ok(cfd) => {
            if let Some((exp_dev, exp_ino)) = expected_id {
                match sys.fstat_fd(cfd) {
                    Ok(fst) if fst.dev == exp_dev && fst.ino == exp_ino => {}
                    Ok(_) => {
                        let _ = sys.close_fd(cfd);
                        return Err(20);
                    }
                    Err(e) => {
                        let _ = sys.close_fd(cfd);
                        return Err(e);
                    }
                }
            }
            match sys.read_dir_fd(cfd) {
                Ok(entries) => Ok((Some(cfd), entries)),
                Err(e) => {
                    let _ = sys.close_fd(cfd);
                    Err(e)
                }
            }
        }
        Err(38) => sys.read_dir(display_path).map(|entries| (None, entries)),
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn remove_recursive(
    program_name: &[u8],
    dirfd: i32,
    accname: &[u8],
    display_path: &[u8],
    is_root_arg: bool,
    root_arg_dev: Option<u64>,
    visited: &mut BTreeSet<(u64, u64)>,
    opts: &RmOptions,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> RmStatus {
    let st = match sys.fstat_at(dirfd, accname, false) {
        Ok(s) => s,
        Err(errno) => {
            if opts.ignore_missing_files && nonexistent_file_errno(errno) {
                return RmStatus::Ok;
            }
            return emit_cannot_remove(program_name, display_path, errno, locale, sys);
        }
    };

    let is_dir = (st.mode & 0o170000) == 0o040000;
    let is_symlink = (st.mode & 0o170000) == 0o120000;
    let ftype = file_type_label(&st);

    if is_root_arg && is_dir {
        if dot_or_dotdot(base_name(display_path)) {
            let mut msg = Vec::from(&b"refusing to remove '.' or '..' directory: skipping "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return RmStatus::Error;
        }
        if opts.recursive && opts.preserve_root {
            if let Some((rdev, rino)) = opts.root_dev_ino {
                if st.dev == rdev && st.ino == rino {
                    let mut msg = Vec::from(&b"it is dangerous to operate recursively on "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"use --no-preserve-root to override this failsafe"),
                    );
                    return RmStatus::Error;
                }
            }
        }
        if opts.preserve_all_root {
            let parent = join_child(accname, b"..");
            match sys.fstat_at(dirfd, &parent, false) {
                Ok(pst) if pst.dev == st.dev => {}
                Ok(_) => {
                    let mut msg = Vec::from(&b"skipping "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
                    msg.extend_from_slice(b", since it's on a different device");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"and --preserve-root=all is in effect"),
                    );
                    return RmStatus::Error;
                }
                Err(_) => {
                    let mut msg = Vec::from(&b"failed to stat "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(&parent, locale));
                    msg.extend_from_slice(b": skipping ");
                    msg.extend_from_slice(&quote_shell_escape_always(accname, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return RmStatus::Error;
                }
            }
        }
    }

    let check_wp = |sys: &mut dyn Sys| -> bool {
        !is_symlink
            && !opts.ignore_missing_files
            && (opts.interactive == RmInteractive::Always || opts.stdin_tty)
            && sys.euidaccess_at(dirfd, accname, 2).err() == Some(13)
    };

    if !is_dir {
        let wp = check_wp(sys);
        if opts.interactive == RmInteractive::Always || wp {
            if !prompt_remove(program_name, display_path, false, wp, ftype, locale, sys) {
                return RmStatus::Declined;
            }
        }
        return excise_entry(program_name, dirfd, accname, display_path, false, None, opts, locale, sys);
    }

    if !opts.recursive {
        if !opts.remove_empty_directories {
            return emit_cannot_remove(program_name, display_path, 21, locale, sys);
        }
        let wp = check_wp(sys);
        let need_prompt = opts.interactive == RmInteractive::Always || wp;
        match read_dir_entries(dirfd, accname, display_path, Some((st.dev, st.ino)), sys) {
            Ok((cfd_opt, entries)) => {
                if let Some(cfd) = cfd_opt {
                    let _ = sys.close_fd(cfd);
                }
                if need_prompt {
                    if !entries.is_empty() {
                        return emit_cannot_remove(program_name, display_path, 21, locale, sys);
                    }
                    if !prompt_remove(program_name, display_path, false, wp, ftype, locale, sys) {
                        return RmStatus::Declined;
                    }
                }
                return excise_entry(program_name, dirfd, accname, display_path, true, None, opts, locale, sys);
            }
            Err(dir_errno) => {
                if need_prompt {
                    if dir_errno == 13 {
                        if !prompt_inaccessible_dir(program_name, display_path, locale, sys) {
                            return RmStatus::Declined;
                        }
                    } else {
                        return emit_cannot_remove(program_name, display_path, dir_errno, locale, sys);
                    }
                }
                return excise_entry(program_name, dirfd, accname, display_path, true, None, opts, locale, sys);
            }
        }
    }

    if !is_root_arg && opts.one_file_system {
        if let Some(rdev) = root_arg_dev {
            if st.dev != rdev {
                let mut msg = Vec::from(&b"skipping "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
                msg.extend_from_slice(b", since it's on a different device");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return RmStatus::Error;
            }
        }
    }

    if !visited.insert((st.dev, st.ino)) {
        let mut msg = Vec::from(&b"traversal failed: "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(display_path, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return RmStatus::Error;
    }

    let wp = check_wp(sys);
    let need_prompt = opts.interactive == RmInteractive::Always || wp;

    let (cfd_opt, entries) = match read_dir_entries(dirfd, accname, display_path, Some((st.dev, st.ino)), sys) {
        Ok(res) => res,
        Err(dir_errno) => {
            visited.remove(&(st.dev, st.ino));
            if need_prompt {
                return emit_cannot_remove(program_name, display_path, dir_errno, locale, sys);
            }
            return excise_entry(
                program_name,
                dirfd,
                accname,
                display_path,
                true,
                Some(dir_errno),
                opts,
                locale,
                sys,
            );
        }
    };

    if entries.is_empty() {
        if let Some(cfd) = cfd_opt {
            let _ = sys.close_fd(cfd);
        }
        visited.remove(&(st.dev, st.ino));
        if need_prompt && !prompt_remove(program_name, display_path, false, wp, ftype, locale, sys) {
            return RmStatus::Declined;
        }
        return excise_entry(program_name, dirfd, accname, display_path, true, None, opts, locale, sys);
    }

    if need_prompt && !prompt_remove(program_name, display_path, true, wp, ftype, locale, sys) {
        if let Some(cfd) = cfd_opt {
            let _ = sys.close_fd(cfd);
        }
        visited.remove(&(st.dev, st.ino));
        return RmStatus::Declined;
    }

    let mut overall = RmStatus::Ok;
    let base_dev = root_arg_dev.unwrap_or(st.dev);
    for (name, _) in entries {
        let child_display = join_child(display_path, &name);
        let child_status = if let Some(cfd) = cfd_opt {
            remove_recursive(
                program_name,
                cfd,
                &name,
                &child_display,
                false,
                Some(base_dev),
                visited,
                opts,
                locale,
                sys,
            )
        } else {
            remove_recursive(
                program_name,
                AT_FDCWD,
                &child_display,
                &child_display,
                false,
                Some(base_dev),
                visited,
                opts,
                locale,
                sys,
            )
        };
        match child_status {
            RmStatus::Ok => {}
            RmStatus::Declined => {
                if overall == RmStatus::Ok {
                    overall = RmStatus::Declined;
                }
            }
            RmStatus::Error => {
                overall = RmStatus::Error;
            }
        }
    }

    if let Some(cfd) = cfd_opt {
        let _ = sys.close_fd(cfd);
    }
    visited.remove(&(st.dev, st.ino));

    if overall != RmStatus::Ok {
        return overall;
    }

    if need_prompt && !prompt_remove(program_name, display_path, false, wp, ftype, locale, sys) {
        return RmStatus::Declined;
    }

    excise_entry(program_name, dirfd, accname, display_path, true, None, opts, locale, sys)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS[..12],
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            let mut hint = Vec::new();
            for &arg in args {
                if arg.len() >= 2 && arg[0] == b'-' && sys.stat(arg, false).is_ok() {
                    hint.extend_from_slice(b"Try '");
                    hint.extend_from_slice(program_name);
                    hint.extend_from_slice(b" ./");
                    hint.extend_from_slice(&quote_shell_escape(arg, locale));
                    hint.extend_from_slice(b"' to remove the file ");
                    hint.extend_from_slice(&quote_shell_escape_always(arg, locale));
                    hint.extend_from_slice(b".\n");
                    break;
                }
            }
            if hint.is_empty() {
                emit_stderr(sys, &err.stderr);
            } else if let Some(try_pos) = err
                .stderr
                .windows(5)
                .rposition(|w| w == b"Try '")
                .filter(|&p| p == 0 || err.stderr[p - 1] == b'\n')
            {
                emit_stderr(sys, &err.stderr[..try_pos]);
                emit_stderr(sys, &hint);
                emit_stderr(sys, &err.stderr[try_pos..]);
            } else {
                emit_stderr(sys, &err.stderr);
                emit_stderr(sys, &hint);
            }
            return 1;
        }
    };

    let mut opts = RmOptions {
        ignore_missing_files: false,
        interactive: RmInteractive::Sometimes,
        one_file_system: false,
        remove_empty_directories: false,
        recursive: false,
        preserve_root: true,
        preserve_all_root: false,
        root_dev_ino: None,
        stdin_tty: sys.is_tty(0),
        verbose: false,
    };
    let mut prompt_once = false;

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
                let text = format_version(
                    "rm",
                    &["Paul Rubin", "David MacKenzie", "Richard M. Stallman", "Jim Meyering"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'd' as i32 => opts.remove_empty_directories = true,
                x if x == b'f' as i32 => {
                    opts.interactive = RmInteractive::Never;
                    opts.ignore_missing_files = true;
                    prompt_once = false;
                }
                x if x == b'i' as i32 => {
                    opts.interactive = RmInteractive::Always;
                    opts.ignore_missing_files = false;
                    prompt_once = false;
                }
                x if x == b'I' as i32 => {
                    opts.interactive = RmInteractive::Sometimes;
                    opts.ignore_missing_files = false;
                    prompt_once = true;
                }
                x if x == b'r' as i32 => opts.recursive = true,
                INTERACTIVE_VAL => {
                    let choice = if let Some(raw) = arg {
                        match argmatch(raw, &INTERACTIVE_ENTRIES) {
                            Ok(v) => v,
                            Err(err) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(
                                        program_name,
                                        b"--interactive",
                                        raw,
                                        &INTERACTIVE_ENTRIES,
                                        err,
                                        locale,
                                    ),
                                );
                                return 1;
                            }
                        }
                    } else {
                        Interactive::Always
                    };
                    match choice {
                        Interactive::Never => {
                            opts.interactive = RmInteractive::Never;
                            prompt_once = false;
                        }
                        Interactive::Once => {
                            opts.interactive = RmInteractive::Sometimes;
                            opts.ignore_missing_files = false;
                            prompt_once = true;
                        }
                        Interactive::Always => {
                            opts.interactive = RmInteractive::Always;
                            opts.ignore_missing_files = false;
                            prompt_once = false;
                        }
                    }
                }
                ONE_FILE_SYSTEM_VAL => opts.one_file_system = true,
                NO_PRESERVE_ROOT_VAL => {
                    if !args.iter().any(|&a| a == b"--no-preserve-root") {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                None,
                                b"you may not abbreviate the --no-preserve-root option",
                            ),
                        );
                        return 1;
                    }
                    opts.preserve_root = false;
                }
                PRESERVE_ROOT_VAL => {
                    if let Some(a) = arg {
                        if a == b"all" {
                            opts.preserve_all_root = true;
                        } else {
                            let mut msg = Vec::from(&b"unrecognized --preserve-root argument: "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(a, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                    opts.preserve_root = true;
                }
                PRESUME_INPUT_TTY_VAL => opts.stdin_tty = true,
                x if x == b'v' as i32 => opts.verbose = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        if opts.ignore_missing_files {
            return 0;
        }
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    if opts.recursive && opts.preserve_root {
        match sys.stat(b"/", false) {
            Ok(rst) => opts.root_dev_ino = Some((rst.dev, rst.ino)),
            Err(errno) => {
                let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(b"/", locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        }
    }

    if prompt_once && (opts.recursive || parsed.operands.len() > 3) {
        let noun = if parsed.operands.len() == 1 { "argument" } else { "arguments" };
        let mut p = Vec::from(program_name);
        if opts.recursive {
            p.extend_from_slice(format!(": remove {} {noun} recursively? ", parsed.operands.len()).as_bytes());
        } else {
            p.extend_from_slice(format!(": remove {} {noun}? ", parsed.operands.len()).as_bytes());
        }
        emit_stderr(sys, &p);
        if !read_yesno(sys) {
            return 0;
        }
    }

    let mut all_ok = true;
    let mut visited = BTreeSet::new();
    for &op in &parsed.operands {
        let display_op = normalize_rm_arg(op);
        if remove_recursive(
            program_name,
            AT_FDCWD,
            &display_op,
            &display_op,
            true,
            None,
            &mut visited,
            &opts,
            locale,
            sys,
        ) == RmStatus::Error
        {
            all_ok = false;
        }
    }

    if all_ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::run;
    use alloc::string::String;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn dash_hint_appears_before_help_line_and_v_slash_collapses() {
        let mut sys = MockSys::default();
        sys.files.insert(b"-foo".to_vec(), b"x".to_vec());
        assert_eq!(run(b"rm", &[b"-foo"], &mut sys), 1);
        let stderr = String::from_utf8_lossy(&sys.stderr);
        let hint_pos = stderr.find("Try 'rm ./-foo' to remove the file '-foo'.").unwrap();
        let help_pos = stderr.find("Try 'rm --help' for more information.").unwrap();
        assert!(hint_pos < help_pos);

        let mut sys2 = MockSys::default();
        sys2.dirs.push(b"a/".to_vec());
        sys2.files.insert(b"a/x".to_vec(), b"1".to_vec());
        let rc = run(b"rm", &[b"--no-preserve-root", b"-vr", b"a///"], &mut sys2);
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&sys2.stderr));
        assert_eq!(sys2.stdout, b"removed 'a/x'\nremoved directory 'a/'\n");
    }
}
