// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::primitives::{FileKind, FileStat, Files};

use super::copy_common::{
    BackupType, CopyRegParams, DerefMode, InteractiveMode, ReflinkMode, SameFileOpts, SparseMode,
    UPDATE_ENTRIES, UpdateMode, check_backup_not_src, check_missing_operands,
    check_not_just_created, check_not_just_created_symlink, check_same_file, copy_attr_and_mode,
    copy_reg_stream, find_backup_path, is_newer_or_same_mtime, join_path, make_backup,
    prompt_overwrite, record_just_created, resolve_backup_suffix, resolve_backup_type,
    same_dir_entry, same_file_ok, strip_trailing_slashes_slice, target_path_for,
};
use crate::common::{
    BACKUP_SUFFIX_NOTE, UPDATE_PARAMETERS_NOTE, current_locale, emit_stderr, is_posixly_correct,
    write_stdout_checked,
};

const AUTHORS: [Author; 3] = [
    Author {
        ascii: "Torbjorn Granlund",
        utf8: "Torbj\u{00f6}rn Granlund",
    },
    Author {
        ascii: "David MacKenzie",
        utf8: "David MacKenzie",
    },
    Author {
        ascii: "Jim Meyering",
        utf8: "Jim Meyering",
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreserveAttr {
    Mode,
    Timestamps,
    Ownership,
    Links,
    Context,
    Xattr,
    All,
}

const PRESERVE_ENTRIES: [(&[u8], PreserveAttr); 7] = [
    (b"mode", PreserveAttr::Mode),
    (b"timestamps", PreserveAttr::Timestamps),
    (b"ownership", PreserveAttr::Ownership),
    (b"links", PreserveAttr::Links),
    (b"context", PreserveAttr::Context),
    (b"xattr", PreserveAttr::Xattr),
    (b"all", PreserveAttr::All),
];

const REFLINK_ENTRIES: [(&[u8], ReflinkMode); 3] = [
    (b"auto", ReflinkMode::Auto),
    (b"always", ReflinkMode::Always),
    (b"never", ReflinkMode::Never),
];

const SPARSE_ENTRIES: [(&[u8], SparseMode); 3] = [
    (b"never", SparseMode::Never),
    (b"auto", SparseMode::Auto),
    (b"always", SparseMode::Always),
];

const ATTRIBUTES_ONLY_VAL: i32 = 256;
const BACKUP_VAL: i32 = 257;
const COPY_CONTENTS_VAL: i32 = 258;
const DEBUG_VAL: i32 = 259;
const KEEP_DIR_SYMLINK_VAL: i32 = 260;
const NO_PRESERVE_VAL: i32 = 261;
const PARENTS_VAL: i32 = 262;
const PRESERVE_VAL: i32 = 263;
const REFLINK_VAL: i32 = 264;
const REMOVE_DEST_VAL: i32 = 265;
const SPARSE_VAL: i32 = 266;
const STRIP_SLASHES_VAL: i32 = 267;
const UPDATE_VAL: i32 = 268;
const CONTEXT_VAL: i32 = 269;

const SPECS: &[OptSpec<'static>] = &[
    OptSpec::flag("archive", b'a'),
    OptSpec::long_flag("attributes-only", ATTRIBUTES_ONLY_VAL),
    OptSpec::long_opt("backup", BACKUP_VAL),
    OptSpec::short_flag(b'b'),
    OptSpec::long_flag("copy-contents", COPY_CONTENTS_VAL),
    OptSpec::short_flag(b'd'),
    OptSpec::long_flag("debug", DEBUG_VAL),
    OptSpec::flag("force", b'f'),
    OptSpec::flag("interactive", b'i'),
    OptSpec::short_flag(b'H'),
    OptSpec::flag("dereference", b'L'),
    OptSpec::flag("no-dereference", b'P'),
    OptSpec::long_flag("keep-directory-symlink", KEEP_DIR_SYMLINK_VAL),
    OptSpec::flag("link", b'l'),
    OptSpec::flag("no-clobber", b'n'),
    OptSpec::short_flag(b'p'),
    OptSpec::long_opt("preserve", PRESERVE_VAL),
    OptSpec::long_req("no-preserve", NO_PRESERVE_VAL),
    OptSpec::long_flag("parents", PARENTS_VAL),
    OptSpec::flag("recursive", b'R'),
    OptSpec::short_flag(b'r'),
    OptSpec::long_opt("reflink", REFLINK_VAL),
    OptSpec::long_flag("remove-destination", REMOVE_DEST_VAL),
    OptSpec::long_req("sparse", SPARSE_VAL),
    OptSpec::long_flag("strip-trailing-slashes", STRIP_SLASHES_VAL),
    OptSpec::flag("symbolic-link", b's'),
    OptSpec::req("suffix", b'S'),
    OptSpec::req("target-directory", b't'),
    OptSpec::flag("no-target-directory", b'T'),
    OptSpec::new("update", Some(b'u'), OptArgKind::Optional, UPDATE_VAL),
    OptSpec::flag("verbose", b'v'),
    OptSpec::flag("one-file-system", b'x'),
    OptSpec::long_opt("context", CONTEXT_VAL),
    OptSpec::short_flag(b'Z'),
    OptSpec::long_flag("path", PARENTS_VAL),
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
            "Copy SOURCE to DEST, or multiple SOURCE(s) to DIRECTORY.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --archive\n",
            "         same as -dR --preserve=all\n",
            "      --attributes-only\n",
            "         don't copy the file data, just the attributes\n",
            "      --backup[=CONTROL]\n",
            "         make a backup of each existing destination file\n",
            "  -b\n",
            "         like --backup but does not accept an argument\n",
            "      --copy-contents\n",
            "         copy contents of special files when recursive\n",
            "  -d\n",
            "         same as --no-dereference --preserve=links\n",
            "      --debug\n",
            "         explain how a file is copied.  Implies -v\n",
            "  -f, --force\n",
            "         if an existing destination file cannot be opened, remove it and try\n",
            "         again (this option is ignored when the -n option is also used)\n",
            "  -i, --interactive\n",
            "         prompt before overwrite (overrides a previous -n option)\n",
            "  -H\n",
            "         follow command-line symbolic links in SOURCE\n",
            "  -L, --dereference\n",
            "         always follow symbolic links in SOURCE\n",
            "  -P, --no-dereference\n",
            "         never follow symbolic links in SOURCE\n",
            "      --keep-directory-symlink\n",
            "         follow existing symlinks to directories\n",
            "  -l, --link\n",
            "         hard link files instead of copying\n",
            "  -n, --no-clobber\n",
            "         (deprecated) silently skip existing files.  See also --update\n",
            "  -p\n",
            "         same as --preserve=mode,ownership,timestamps\n",
            "      --preserve[=ATTR_LIST]\n",
            "         preserve the specified attributes\n",
            "      --no-preserve=ATTR_LIST\n",
            "         don't preserve the specified attributes\n",
            "      --parents\n",
            "         use full source file name under DIRECTORY\n",
            "  -R, -r, --recursive\n",
            "         copy directories recursively\n",
            "      --reflink[=WHEN]\n",
            "         control clone/CoW copies. See below\n",
            "      --remove-destination\n",
            "         remove each existing destination file before attempting to open it\n",
            "         (contrast with --force)\n",
            "      --sparse=WHEN\n",
            "         control creation of sparse files. See below\n",
            "      --strip-trailing-slashes\n",
            "         remove any trailing slashes from each SOURCE argument\n",
            "  -s, --symbolic-link\n",
            "         make symbolic links instead of copying\n",
            "  -S, --suffix=SUFFIX\n",
            "         override the usual backup suffix\n",
            "  -t, --target-directory=DIRECTORY\n",
            "         copy all SOURCE arguments into DIRECTORY\n",
            "  -T, --no-target-directory\n",
            "         treat DEST as a normal file\n",
            "      --update[=UPDATE]\n",
            "         control which existing files are updated;\n",
            "         UPDATE={all,none,none-fail,older(default)}\n",
            "  -u\n",
            "         equivalent to --update[=older].  See below\n",
            "  -v, --verbose\n",
            "         explain what is being done\n",
            "  -x, --one-file-system\n",
            "         stay on this file system\n",
            "  -Z\n",
            "         set SELinux security context of destination file to default type\n",
            "      --context[=CTX]\n",
            "         like -Z, or if CTX is specified then set the\n",
            "         SELinux or SMACK security context to CTX\n",
        )
        .as_bytes(),
    );
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nATTR_LIST is a comma-separated list of attributes. Attributes are 'mode' for\n",
            "permissions (including any ACL and xattr permissions), 'ownership' for user\n",
            "and group, 'timestamps' for file timestamps, 'links' for hard links, 'context'\n",
            "for security context, 'xattr' for extended attributes, and 'all' for all\n",
            "attributes.\n",
            "\nBy default, sparse SOURCE files are detected by a crude heuristic and the\n",
            "corresponding DEST file is made sparse as well.  That is the behavior\n",
            "selected by --sparse=auto.  Specify --sparse=always to create a sparse DEST\n",
            "file whenever the SOURCE file contains a long enough sequence of zero bytes.\n",
            "Use --sparse=never to inhibit creation of sparse files.\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(UPDATE_PARAMETERS_NOTE);
    out.extend_from_slice(
        concat!(
            "\nBy default or with --reflink=auto, cp will try a lightweight copy, where the\n",
            "data blocks are copied only when modified, falling back to a standard copy\n",
            "if this is not possible.  With --reflink[=always] cp will fail if CoW is not\n",
            "supported, while --reflink=never ensures a standard copy is performed.\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(BACKUP_SUFFIX_NOTE);
    out.extend_from_slice(
        concat!(
            "\nAs a special case, cp makes a backup of SOURCE when the force and backup\n",
            "options are given and SOURCE and DEST are the same name for an existing,\n",
            "regular file.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "cp");
    out
}

#[allow(clippy::struct_excessive_bools)]
struct CpOpts {
    recursive: bool,
    deref: DerefMode,
    copy_contents: bool,
    copy_as_regular: bool,
    preserve_mode: bool,
    explicit_no_preserve_mode: bool,
    preserve_ownership: bool,
    preserve_timestamps: bool,
    preserve_links: bool,
    preserve_xattr: bool,
    require_preserve: bool,
    require_preserve_xattr: bool,
    hard_link: bool,
    symbolic_link: bool,
    force: bool,
    interactive: InteractiveMode,
    update: UpdateMode,
    verbose: bool,
    debug: bool,
    parents: bool,
    keep_dir_symlink: bool,
    open_dangling_dest_symlink: bool,
    sparse: SparseMode,
    reflink: ReflinkMode,
    strip_slashes: bool,
    remove_dest: bool,
    one_fs: bool,
    attributes_only: bool,
    backup_type: BackupType,
    backup_suffix: Vec<u8>,
    umask: u32,
}

fn apply_preserve_attr(
    opts: &mut CpOpts,
    raw: &[u8],
    val: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> Result<(), ()> {
    let flag_name = if val {
        b"--preserve".as_slice()
    } else {
        b"--no-preserve".as_slice()
    };
    for part in raw.split(|&b| b == b',') {
        match argmatch(part, &PRESERVE_ENTRIES) {
            Ok(PreserveAttr::Mode) => {
                opts.preserve_mode = val;
                opts.explicit_no_preserve_mode = !val;
            }
            Ok(PreserveAttr::Timestamps) => opts.preserve_timestamps = val,
            Ok(PreserveAttr::Ownership) => opts.preserve_ownership = val,
            Ok(PreserveAttr::Links) => opts.preserve_links = val,
            Ok(PreserveAttr::Context) => {}
            Ok(PreserveAttr::Xattr) => {
                opts.preserve_xattr = val;
                opts.require_preserve_xattr = val;
            }
            Ok(PreserveAttr::All) => {
                opts.preserve_mode = val;
                opts.preserve_ownership = val;
                opts.preserve_timestamps = val;
                opts.preserve_links = val;
                opts.explicit_no_preserve_mode = !val;
                opts.preserve_xattr = val;
                if !val {
                    opts.require_preserve_xattr = false;
                }
            }
            Err(err) => {
                emit_stderr(
                    sys,
                    &format_argmatch_error(
                        program_name,
                        flag_name,
                        part,
                        &PRESERVE_ENTRIES,
                        err,
                        locale,
                    ),
                );
                return Err(());
            }
        }
    }
    Ok(())
}

struct DirAttr {
    dst_path: Vec<u8>,
    src_st: FileStat,
    restore_mode: Option<u32>,
}

fn make_dir_parents_private(
    src: &[u8],
    dst_arg: &[u8],
    opts: &CpOpts,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
    verbose_out: &mut Vec<u8>,
) -> Option<Vec<DirAttr>> {
    let clean_src = strip_trailing_slashes_slice(src);
    let mut r = clean_src;
    while let Some(rest) = r.strip_prefix(b"/") {
        r = rest;
    }
    let Some(last_slash) = r.iter().rposition(|&b| b == b'/') else {
        return Some(Vec::new());
    };
    let rel_parent = &r[..last_slash];
    let dst_reldir = join_path(dst_arg, rel_parent);
    let need_attr_check = opts.preserve_ownership || opts.preserve_mode || opts.preserve_timestamps;
    if sys.stat(&dst_reldir, true).is_ok() && !need_attr_check {
        return Some(Vec::new());
    }
    if let Ok(st) = sys.stat(&dst_reldir, true) {
        if (st.st_mode & 0o170000) != 0o040000 {
            let mut msg = quote_shell_escape_always(&dst_reldir, locale);
            msg.extend_from_slice(b" exists but is not a directory");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return None;
        }
        // Check if parent exists completely as dirs; still collect attrs if preserve_* is active.
    }

    let mut attrs: Vec<DirAttr> = Vec::new();
    let leading_slashes = clean_src.len() - r.len();
    let mut cur_rel_end = 0usize;
    let mut new_dst_seen = false;
    while cur_rel_end <= last_slash {
        while cur_rel_end < last_slash && r[cur_rel_end] == b'/' {
            cur_rel_end += 1;
        }
        if cur_rel_end >= last_slash {
            break;
        }
        let seg_end = r[cur_rel_end..last_slash]
            .iter()
            .position(|&b| b == b'/')
            .map_or(last_slash, |p| cur_rel_end + p);
        let src_prefix = &clean_src[..leading_slashes + seg_end];
        let dst_prefix = join_path(dst_arg, &r[..seg_end]);

        let existing_dst_st = sys.stat(&dst_prefix, true);
        let missing_dir = existing_dst_st.is_err();
        if missing_dir || opts.preserve_ownership || opts.preserve_mode || opts.preserve_timestamps
        {
            let src_st = match sys.stat(src_prefix, true) {
                Ok(s) if (s.st_mode & 0o170000) == 0o040000 => s,
                Ok(_) => {
                    let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(src_prefix, locale));
                    emit_stderr(sys, &format_error(program_name, Some(20), &msg));
                    return None;
                }
                Err(errno) => {
                    let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(src_prefix, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return None;
                }
            };

            let mut restore_mode = None;
            if missing_dir {
                new_dst_seen = true;
                let omitted = src_st.st_mode
                    & if opts.preserve_ownership {
                        0o077
                    } else if opts.preserve_mode {
                        0o022
                    } else {
                        0
                    };
                let raw_mode = if opts.explicit_no_preserve_mode {
                    0o777
                } else {
                    src_st.st_mode
                };
                let mkdir_mode = raw_mode & 0o7777 & !omitted;
                if let Err(errno) = sys.mkdir(&dst_prefix, mkdir_mode) {
                    let mut msg = Vec::from(&b"cannot make directory "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(&dst_prefix, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return None;
                }
                if opts.verbose {
                    emit_verbose_line(verbose_out, src_prefix, &dst_prefix, None, locale);
                }
                let Ok(cur_st) = sys.stat(&dst_prefix, false) else {
                    return None;
                };
                if !opts.preserve_mode {
                    let om_adj = omitted & !opts.umask;
                    if (om_adj & !cur_st.st_mode) != 0 || (cur_st.st_mode & 0o700) != 0o700 {
                        restore_mode = Some((cur_st.st_mode & 0o7777) | om_adj);
                    }
                }
                let accessible = (cur_st.st_mode & 0o7777) | 0o700;
                if (cur_st.st_mode & 0o7777) != accessible {
                    if let Err(errno) = sys.chmod_path(&dst_prefix, accessible) {
                        let mut msg = Vec::from(&b"setting permissions for "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(&dst_prefix, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        return None;
                    }
                }
            } else if let Ok(ds) = existing_dst_st {
                if (ds.st_mode & 0o170000) != 0o040000 {
                    let mut msg = quote_shell_escape_always(&dst_prefix, locale);
                    msg.extend_from_slice(b" exists but is not a directory");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return None;
                }
            }
            attrs.push(DirAttr {
                dst_path: dst_prefix,
                src_st,
                restore_mode,
            });
        } else if let Ok(ds) = existing_dst_st {
            if (ds.st_mode & 0o170000) != 0o040000 {
                let mut msg = quote_shell_escape_always(&dst_prefix, locale);
                msg.extend_from_slice(b" exists but is not a directory");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return None;
            }
        }
        cur_rel_end = seg_end + 1;
    }
    let _ = new_dst_seen;
    Some(attrs)
}

fn re_protect_parents(
    attrs: Vec<DirAttr>,
    opts: &CpOpts,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    let mut ok = true;
    for item in attrs.into_iter().rev() {
        if opts.preserve_timestamps {
            if let Err(errno) = sys.utimensat_path(
                None,
                Some(&item.dst_path),
                Some([
                    (item.src_st.st_atime, item.src_st.st_atime_nsec),
                    (item.src_st.st_mtime, item.src_st.st_mtime_nsec),
                ]),
                false,
            ) {
                let mut msg = Vec::from(&b"failed to preserve times for "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&item.dst_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
        if opts.preserve_ownership {
            match sys.chown_path(
                &item.dst_path,
                Some(item.src_st.st_uid),
                Some(item.src_st.st_gid),
                false,
            ) {
                Ok(()) => {}
                Err(errno) => {
                    if sys.geteuid() == 0 || !matches!(errno, 1 | 13 | 22) {
                        let mut msg = Vec::from(&b"failed to preserve ownership for "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(&item.dst_path, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        ok = false;
                    } else {
                        let _ =
                            sys.chown_path(&item.dst_path, None, Some(item.src_st.st_gid), false);
                    }
                }
            }
        }
        if opts.preserve_mode {
            if !copy_attr_and_mode(
                &item.dst_path,
                &item.src_st,
                &item.dst_path,
                true,
                0,
                false,
                item.src_st.st_mode,
                opts.umask,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                opts.require_preserve,
                false,
                program_name,
                locale,
                sys,
            ) {
                ok = false;
            }
        } else if let Some(m) = item.restore_mode {
            if let Err(errno) = sys.chmod_path(&item.dst_path, m) {
                let mut msg = Vec::from(&b"failed to preserve permissions for "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&item.dst_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
    }
    ok
}

struct CopyState {
    seen_links: BTreeMap<(u64, u64), Vec<u8>>,
    copied_dirs: BTreeMap<(u64, u64), Vec<u8>>,
    seen_cli_files: BTreeMap<(u64, u64), Vec<Vec<u8>>>,
    created_set: BTreeSet<(u64, u64, Vec<u8>)>,
    ancestors: Vec<(u64, u64)>,
    top_src: Vec<u8>,
    top_dst: Vec<u8>,
    copy_into_self: bool,
}

#[allow(clippy::too_many_arguments)]
fn copy_one(
    src: &[u8],
    dst: &[u8],
    is_cli: bool,
    root_dev: Option<u64>,
    opts: &CpOpts,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
    state: &mut CopyState,
    first_dir_created: &mut bool,
    verbose_out: &mut Vec<u8>,
) -> bool {
    let follow = match opts.deref {
        DerefMode::Always => true,
        DerefMode::Never => false,
        DerefMode::CliArgs => is_cli,
    };
    let src_st = match sys.stat(src, follow) {
        Ok(st) => st,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot stat "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(src, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return false;
        }
    };

    if opts.one_fs {
        if let Some(rdev) = root_dev {
            if src_st.st_dev != rdev {
                return true;
            }
        }
    }

    let ftype = src_st.st_mode & 0o170000;
    let is_dir = ftype == 0o040000;
    let is_symlink = ftype == 0o120000;

    if is_dir && !opts.recursive {
        let mut msg = Vec::from(&b"-r not specified; omitting directory "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(src, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }

    let data_copy_required = !opts.attributes_only;
    let use_lstat = (ftype != 0o100000
        && (!opts.copy_as_regular || (is_dir && !opts.keep_dir_symlink) || is_symlink))
        || opts.symbolic_link
        || opts.hard_link
        || opts.backup_type != BackupType::None
        || opts.remove_dest;

    let mut dst_existing: Option<FileStat> = None;
    let mut new_dst = false;
    let mut have_dst_lstat = false;

    if opts.update != UpdateMode::None && opts.update != UpdateMode::NoneFail {
        match sys.stat(dst, !use_lstat) {
            Ok(st) => {
                dst_existing = Some(st);
                have_dst_lstat = use_lstat;
            }
            Err(2) => new_dst = true,
            Err(40) if !use_lstat && opts.force => {}
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot stat "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
        }
    } else {
        match sys.stat(dst, !use_lstat) {
            Ok(st) => {
                dst_existing = Some(st);
                have_dst_lstat = use_lstat;
            }
            Err(2) => new_dst = true,
            Err(_) => {}
        }
    }

    let same_opts = SameFileOpts {
        dereference: opts.deref,
        backup_type: opts.backup_type,
        move_mode: false,
        hard_link: opts.hard_link,
        symbolic_link: opts.symbolic_link,
        unlink_dest_before_opening: opts.remove_dest,
    };

    let mut earlier_file: Option<Vec<u8>> = None;
    let mut backup_note: Option<Vec<u8>> = None;

    if let Some(ref dst_st) = dst_existing {
        if opts.update != UpdateMode::None && opts.update != UpdateMode::NoneFail {
            let (sf_ok, ret_now) = same_file_ok(src, &src_st, dst, dst_st, &same_opts, sys);
            if !sf_ok {
                let mut msg = quote_shell_escape_always(src, locale);
                push_bytes!(
                    msg,
                    b" and ",
                    &quote_shell_escape_always(dst, locale),
                    b" are the same file"
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return false;
            }
            if ret_now {
                return true;
            }
        }

        if opts.update == UpdateMode::Older && !is_dir && is_newer_or_same_mtime(&src_st, dst_st) {
            let key = (src_st.st_dev, src_st.st_ino);
            if let Some(prev) = state.seen_links.get(&key) {
                let _ = sys.unlink(dst);
                if sys.linkat_follow(prev, dst, follow).is_err() {
                    return false;
                }
                if opts.verbose {
                    emit_verbose_line(verbose_out, prev, dst, None, locale);
                }
                return true;
            } else {
                state.seen_links.insert(key, dst.to_vec());
            }
            if opts.debug {
                push_bytes!(
                    verbose_out,
                    b"skipped ",
                    &quote_shell_escape_always(dst, locale),
                    b'\n'
                );
            }
            return true;
        }

        if !is_dir {
            match opts.update {
                UpdateMode::None => {
                    if opts.debug {
                        push_bytes!(
                            verbose_out,
                            b"skipped ",
                            &quote_shell_escape_always(dst, locale),
                            b'\n'
                        );
                    }
                    return true;
                }
                UpdateMode::NoneFail => {
                    let mut msg = Vec::from(&b"not replacing "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return false;
                }
                _ => {
                    if opts.interactive == InteractiveMode::AskUser
                        && !prompt_overwrite(
                            dst,
                            dst_st,
                            false,
                            opts.force || opts.remove_dest,
                            program_name,
                            locale,
                            sys,
                        )
                    {
                        if opts.debug {
                            verbose_out.extend_from_slice(b"skipped ");
                            push_bytes!(
                                verbose_out,
                                &quote_shell_escape_always(dst, locale),
                                b'\n'
                            );
                        }
                        return false;
                    }
                }
            }
        }

        let dst_is_dir_entry = (dst_st.st_mode & 0o170000) == 0o040000;
        if is_dir != dst_is_dir_entry && opts.backup_type == BackupType::None {
            let mut msg = Vec::from(if is_dir {
                &b"cannot overwrite non-directory "[..]
            } else {
                &b"cannot overwrite directory "[..]
            });
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            msg.extend_from_slice(if is_dir {
                b" with directory "
            } else {
                b" with non-directory "
            });
            msg.extend_from_slice(&quote_shell_escape_always(src, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return false;
        }

        if !dst_is_dir_entry && is_cli && opts.backup_type != BackupType::Numbered {
            if !check_not_just_created(
                dst_st,
                dst,
                src,
                &state.created_set,
                opts.backup_type,
                program_name,
                locale,
                sys,
            ) {
                return false;
            }
        }

        if !dst_is_dir_entry && opts.backup_type != BackupType::None {
            if !check_backup_not_src(
                src,
                &src_st,
                dst,
                opts.backup_type,
                &opts.backup_suffix,
                false,
                program_name,
                locale,
                sys,
            ) {
                return false;
            }
            match make_backup(
                dst,
                opts.backup_type,
                &opts.backup_suffix,
                program_name,
                locale,
                sys,
            ) {
                Ok(b) => backup_note = b,
                Err(()) => return false,
            }
            new_dst = true;
        } else if !dst_is_dir_entry
            && (opts.remove_dest
                || (data_copy_required
                    && ((opts.preserve_links && dst_st.st_nlink > 1)
                        || (opts.deref == DerefMode::Never && ftype != 0o100000))))
        {
            match sys.unlink(dst) {
                Ok(()) => {
                    if opts.verbose {
                        push_bytes!(
                            verbose_out,
                            b"removed ",
                            &quote_shell_escape_always(dst, locale),
                            b'\n'
                        );
                    }
                    new_dst = true;
                }
                Err(2) => new_dst = true,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot remove "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            }
        }
    }

    if is_cli && opts.backup_type == BackupType::None {
        let should_check = have_dst_lstat || sys.lstat_kind(dst) == Ok(FileKind::Symlink);
        if should_check
            && !check_not_just_created_symlink(
                dst,
                src,
                &state.created_set,
                program_name,
                locale,
                sys,
            )
        {
            return false;
        }
    }

    let mut inserted_copied_dir_key: Option<(u64, u64)> = None;
    let mut inserted_link_key: Option<(u64, u64)> = None;

    if is_dir {
        let key = (src_st.st_dev, src_st.st_ino);
        if let Some(prev) = state.copied_dirs.get(&key) {
            earlier_file = Some(prev.clone());
        } else if is_cli {
            state.copied_dirs.insert(key, dst.to_vec());
            inserted_copied_dir_key = Some(key);
        }
    } else if opts.preserve_links
        && !opts.hard_link
        && (src_st.st_nlink > 1
            || (is_cli && opts.deref == DerefMode::CliArgs)
            || opts.deref == DerefMode::Always)
    {
        let key = (src_st.st_dev, src_st.st_ino);
        if let Some(prev) = state.seen_links.get(&key) {
            earlier_file = Some(prev.clone());
        } else {
            state.seen_links.insert(key, dst.to_vec());
            inserted_link_key = Some(key);
        }
    }

    if let Some(prev) = earlier_file {
        if is_dir {
            if same_dir_entry(src, &prev, sys) {
                let mut msg = Vec::from(&b"cannot copy a directory, "[..]);
                push_bytes!(
                    msg,
                    &quote_shell_escape_always(&state.top_src, locale),
                    b", into itself, ",
                    &quote_shell_escape_always(&state.top_dst, locale)
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                state.copy_into_self = true;
                if let Some(bkp) = backup_note {
                    let _ = sys.rename_noreplace(&bkp, dst, false);
                }
                return false;
            } else if same_dir_entry(dst, &prev, sys) {
                let mut msg = Vec::from(&b"warning: source directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&state.top_src, locale));
                msg.extend_from_slice(b" specified more than once");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return true;
            } else if matches!(opts.deref, DerefMode::Always)
                || (is_cli && opts.deref == DerefMode::CliArgs)
            {
                // Allowed via symlinks with -RL / -RH; proceed into dir check.
            } else {
                let mut msg = Vec::from(&b"will not create hard link "[..]);
                push_bytes!(
                    msg,
                    &quote_shell_escape_always(dst, locale),
                    b" to directory ",
                    &quote_shell_escape_always(&prev, locale)
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                if let Some(bkp) = backup_note {
                    let _ = sys.rename_noreplace(&bkp, dst, false);
                }
                return false;
            }
        } else {
            let _ = sys.unlink(dst);
            if let Err(errno) = sys.linkat_follow(&prev, dst, follow) {
                let mut msg = Vec::from(&b"cannot create hard link "[..]);
                push_bytes!(
                    msg,
                    &quote_shell_escape_always(dst, locale),
                    b" to ",
                    &quote_shell_escape_always(&prev, locale)
                );
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                if let Some(bkp) = backup_note {
                    let _ = sys.rename_noreplace(&bkp, dst, false);
                }
                return false;
            }
            if opts.verbose {
                emit_verbose_line(verbose_out, src, dst, backup_note.as_deref(), locale);
            }
            if is_cli {
                record_just_created(&mut state.created_set, dst, sys);
            }
            return true;
        }
    }

    if opts.verbose && !is_dir {
        emit_verbose_line(verbose_out, src, dst, backup_note.as_deref(), locale);
    }

    let rollback = |sys: &mut Files,
                    state: &mut CopyState,
                    inserted_copied_dir_key: Option<(u64, u64)>,
                    inserted_link_key: Option<(u64, u64)>,
                    backup_note: Option<&[u8]>| {
        if let Some(k) = inserted_copied_dir_key {
            state.copied_dirs.remove(&k);
        }
        if let Some(k) = inserted_link_key {
            state.seen_links.remove(&k);
        }
        if let Some(bkp) = backup_note {
            let _ = sys.rename_noreplace(bkp, dst, false);
        }
    };

    let dst_mode_bits = src_st.st_mode & 0o7777;
    let mut omitted_permissions = dst_mode_bits
        & if opts.preserve_ownership {
            0o077
        } else if is_dir {
            0o022
        } else {
            0
        };

    if is_dir {
        if state.ancestors.contains(&(src_st.st_dev, src_st.st_ino)) {
            let mut msg = Vec::from(&b"cannot copy cyclic symbolic link "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(src, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            rollback(
                sys,
                state,
                inserted_copied_dir_key,
                inserted_link_key,
                backup_note.as_deref(),
            );
            return false;
        }

        let created = new_dst
            || dst_existing
                .as_ref()
                .is_none_or(|d| (d.st_mode & 0o170000) != 0o040000);
        let mut restore_dst_mode = false;
        let mut cur_dir_mode = dst_existing.as_ref().map_or(0, |d| d.st_mode);

        if created {
            let init_mode = dst_mode_bits & !omitted_permissions;
            if let Err(errno) = sys.mkdir(dst, init_mode) {
                let mut msg = Vec::from(&b"cannot create directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                rollback(
                    sys,
                    state,
                    inserted_copied_dir_key,
                    inserted_link_key,
                    backup_note.as_deref(),
                );
                return false;
            }
            if let Ok(ds) = sys.stat(dst, false) {
                cur_dir_mode = ds.st_mode;
                if (ds.st_mode & 0o700) != 0o700 {
                    restore_dst_mode = true;
                    if let Err(errno) = sys.chmod_path(dst, (ds.st_mode & 0o7777) | 0o700) {
                        let mut msg = Vec::from(&b"setting permissions for "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        rollback(
                            sys,
                            state,
                            inserted_copied_dir_key,
                            inserted_link_key,
                            backup_note.as_deref(),
                        );
                        return false;
                    }
                }
                if !*first_dir_created {
                    state
                        .copied_dirs
                        .insert((ds.st_dev, ds.st_ino), dst.to_vec());
                    *first_dir_created = true;
                }
            }
            if opts.verbose {
                emit_verbose_line(verbose_out, src, dst, None, locale);
            }
        } else {
            omitted_permissions = 0;
        }

        let mut ok = true;
        if !(opts.one_fs && root_dev.is_some_and(|r| r != src_st.st_dev)) {
            let child_opts_deref = if opts.deref == DerefMode::CliArgs {
                DerefMode::Never
            } else {
                opts.deref
            };
            let entries = match sys.read_dir(src) {
                Ok(e) => e,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot open directory "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            };
            state.ancestors.push((src_st.st_dev, src_st.st_ino));
            let mut child_opts = CpOpts {
                deref: child_opts_deref,
                backup_suffix: opts.backup_suffix.clone(),
                ..*opts
            };
            let _ = &child_opts;
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let child_src = join_path(src, &name);
                let child_dst = join_path(dst, &name);
                if !copy_one(
                    &child_src,
                    &child_dst,
                    false,
                    root_dev.or(Some(src_st.st_dev)),
                    &child_opts,
                    program_name,
                    locale,
                    sys,
                    state,
                    first_dir_created,
                    verbose_out,
                ) {
                    ok = false;
                }
                if state.copy_into_self {
                    break;
                }
            }
            let _ = &mut child_opts;
            state.ancestors.pop();
        }

        if !copy_attr_and_mode(
            src,
            &src_st,
            dst,
            created,
            omitted_permissions,
            restore_dst_mode,
            cur_dir_mode,
            opts.umask,
            follow,
            opts.preserve_ownership,
            opts.preserve_timestamps,
            opts.preserve_mode,
            opts.explicit_no_preserve_mode,
            opts.preserve_xattr,
            opts.require_preserve_xattr,
            opts.require_preserve,
            false,
            program_name,
            locale,
            sys,
        ) {
            ok = false;
        }
        return ok;
    }

    if opts.symbolic_link {
        if !src.starts_with(b"/") {
            let dst_parent = match strip_trailing_slashes_slice(dst)
                .iter()
                .rposition(|&b| b == b'/')
            {
                Some(0) => &b"/"[..],
                Some(p) => &dst[..p],
                None => b".",
            };
            if let (Ok(dot_st), Ok(par_st)) = (sys.stat(b".", true), sys.stat(dst_parent, true)) {
                if !check_same_file(&dot_st, &par_st) {
                    let mut msg = quote_shell_escape_always(dst, locale);
                    msg.extend_from_slice(
                        b": can make relative symbolic links only in current directory",
                    );
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    rollback(
                        sys,
                        state,
                        inserted_copied_dir_key,
                        inserted_link_key,
                        backup_note.as_deref(),
                    );
                    return false;
                }
            }
        }
        let mut sym_res = sys.symlink(src, dst);
        if sym_res == Err(17) && opts.force {
            if sys.unlink(dst).is_ok() {
                sym_res = sys.symlink(src, dst);
            }
        }
        if let Err(errno) = sym_res {
            let mut msg = Vec::from(&b"cannot create symbolic link "[..]);
            push_bytes!(
                msg,
                &quote_shell_escape_always(dst, locale),
                b" to ",
                &quote_shell_escape_always(src, locale)
            );
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            rollback(
                sys,
                state,
                inserted_copied_dir_key,
                inserted_link_key,
                backup_note.as_deref(),
            );
            return false;
        }
        if is_cli {
            record_just_created(&mut state.created_set, dst, sys);
        }
        return true;
    }

    if opts.hard_link {
        let replace = opts.force || opts.interactive == InteractiveMode::AskUser;
        let mut link_res = sys.linkat_follow(src, dst, follow);
        if link_res == Err(17) && replace {
            match sys.unlink(dst) {
                Ok(()) => {
                    if opts.verbose {
                        push_bytes!(
                            verbose_out,
                            b"removed ",
                            &quote_shell_escape_always(dst, locale),
                            b'\n'
                        );
                    }
                    link_res = sys.linkat_follow(src, dst, follow);
                }
                Err(2) => link_res = sys.linkat_follow(src, dst, follow),
                Err(e) => link_res = Err(e),
            }
        }
        if let Err(errno) = link_res {
            let mut msg = Vec::from(&b"cannot create hard link "[..]);
            push_bytes!(
                msg,
                &quote_shell_escape_always(dst, locale),
                b" to ",
                &quote_shell_escape_always(src, locale)
            );
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            rollback(
                sys,
                state,
                inserted_copied_dir_key,
                inserted_link_key,
                backup_note.as_deref(),
            );
            return false;
        }
        if is_cli {
            record_just_created(&mut state.created_set, dst, sys);
        }
        return true;
    }

    if is_symlink {
        let tgt = match sys.readlink(src) {
            Ok(t) => t,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot read symbolic link "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                rollback(
                    sys,
                    state,
                    inserted_copied_dir_key,
                    inserted_link_key,
                    backup_note.as_deref(),
                );
                return false;
            }
        };
        let mut sym_res = sys.symlink(&tgt, dst);
        if sym_res == Err(17) && opts.force {
            if sys.unlink(dst).is_ok() {
                sym_res = sys.symlink(&tgt, dst);
            }
        }
        if let Err(errno) = sym_res {
            let mut msg = Vec::from(&b"cannot create symbolic link "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            rollback(
                sys,
                state,
                inserted_copied_dir_key,
                inserted_link_key,
                backup_note.as_deref(),
            );
            return false;
        }
        if is_cli {
            record_just_created(&mut state.created_set, dst, sys);
        }
        return copy_attr_and_mode(
            src,
            &src_st,
            dst,
            true,
            0,
            false,
            0o777,
            opts.umask,
            false,
            opts.preserve_ownership,
            opts.preserve_timestamps,
            opts.preserve_mode,
            false,
            opts.preserve_xattr,
            opts.require_preserve_xattr,
            opts.require_preserve,
            false,
            program_name,
            locale,
            sys,
        );
    }

    if ftype == 0o100000 || opts.copy_as_regular {
        let create_raw = dst_mode_bits;
        let open_base = create_raw & !omitted_permissions;
        let temp_w = opts.preserve_xattr && sys.geteuid() != 0 && (open_base & 0o200) == 0;
        let open_mode = if temp_w { open_base | 0o200 } else { open_base };
        let params = CopyRegParams {
            data_copy_required,
            open_mode,
            sparse: opts.sparse,
            reflink: opts.reflink,
            unlink_after_fail: opts.force,
            move_mode: false,
            open_dangling_dest_symlink: opts.open_dangling_dest_symlink,
            verbose: opts.verbose,
            debug: opts.debug,
            expected_src_dev_ino: Some((src_st.st_dev, src_st.st_ino)),
        };
        let res = match copy_reg_stream(
            src,
            dst,
            new_dst,
            temp_w,
            &params,
            program_name,
            locale,
            sys,
            verbose_out,
        ) {
            Ok(r) => r,
            Err(()) => {
                rollback(
                    sys,
                    state,
                    inserted_copied_dir_key,
                    inserted_link_key,
                    backup_note.as_deref(),
                );
                return false;
            }
        };
        if is_cli {
            record_just_created(&mut state.created_set, dst, sys);
        }
        let eff_src_st = &res.src_stat_updated;
        return copy_attr_and_mode(
            src,
            eff_src_st,
            dst,
            res.new_dst,
            omitted_permissions,
            temp_w,
            res.dst_mode_now,
            opts.umask,
            follow,
            opts.preserve_ownership,
            opts.preserve_timestamps,
            opts.preserve_mode,
            opts.explicit_no_preserve_mode,
            opts.preserve_xattr,
            opts.require_preserve_xattr,
            opts.require_preserve,
            false,
            program_name,
            locale,
            sys,
        );
    }

    if ftype == 0o010000 {
        let mode = dst_mode_bits & !omitted_permissions;
        if let Err(errno) = sys.mkfifo(dst, mode) {
            let mut msg = Vec::from(&b"cannot create fifo "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            rollback(
                sys,
                state,
                inserted_copied_dir_key,
                inserted_link_key,
                backup_note.as_deref(),
            );
            return false;
        }
        if is_cli {
            record_just_created(&mut state.created_set, dst, sys);
        }
        let cur = sys.stat(dst, false).map_or(mode, |s| s.st_mode);
        return copy_attr_and_mode(
            src,
            &src_st,
            dst,
            true,
            omitted_permissions,
            false,
            cur,
            opts.umask,
            follow,
            opts.preserve_ownership,
            opts.preserve_timestamps,
            opts.preserve_mode,
            opts.explicit_no_preserve_mode,
            opts.preserve_xattr,
            opts.require_preserve_xattr,
            opts.require_preserve,
            false,
            program_name,
            locale,
            sys,
        );
    }

    let mode = dst_mode_bits & !omitted_permissions;
    if let Err(errno) = sys.mknod(dst, ftype | mode, src_st.st_rdev) {
        let mut msg = Vec::from(&b"cannot create special file "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        rollback(
            sys,
            state,
            inserted_copied_dir_key,
            inserted_link_key,
            backup_note.as_deref(),
        );
        return false;
    }
    if is_cli {
        record_just_created(&mut state.created_set, dst, sys);
    }
    let cur = sys.stat(dst, false).map_or(mode, |s| s.st_mode);
    copy_attr_and_mode(
        src,
        &src_st,
        dst,
        true,
        omitted_permissions,
        false,
        cur,
        opts.umask,
        follow,
        opts.preserve_ownership,
        opts.preserve_timestamps,
        opts.preserve_mode,
        opts.explicit_no_preserve_mode,
        opts.preserve_xattr,
        opts.require_preserve_xattr,
        opts.require_preserve,
        false,
        program_name,
        locale,
        sys,
    )
}

fn emit_verbose_line(
    out: &mut Vec<u8>,
    src: &[u8],
    dst: &[u8],
    backup: Option<&[u8]>,
    locale: LocaleKind,
) {
    push_bytes!(
        out,
        &quote_shell_escape_always(src, locale),
        b" -> ",
        &quote_shell_escape_always(dst, locale)
    );
    if let Some(bkp) = backup {
        push_bytes!(
            out,
            b" (backup: ",
            &quote_shell_escape_always(bkp, locale),
            b')'
        );
    }
    out.push(b'\n');
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut rustbox_sys::primitives::Sys) -> i32 {
    let mut fs = match Files::new(sys, rustbox_sys::primitives::Job::Copy) {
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
        SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

    let mut make_backups = false;
    let mut backup_arg: Option<&[u8]> = None;
    let mut suffix_arg: Option<&[u8]> = None;
    let mut target_directory: Option<&[u8]> = None;
    let mut no_target_directory = false;
    let mut deref_opt: Option<DerefMode> = None;
    let mut opts = CpOpts {
        recursive: false,
        deref: DerefMode::Always,
        copy_contents: false,
        copy_as_regular: true,
        preserve_mode: false,
        explicit_no_preserve_mode: false,
        preserve_ownership: false,
        preserve_timestamps: false,
        preserve_links: false,
        preserve_xattr: false,
        require_preserve: false,
        require_preserve_xattr: false,
        hard_link: false,
        symbolic_link: false,
        force: false,
        interactive: InteractiveMode::Unspecified,
        update: UpdateMode::All,
        verbose: false,
        debug: false,
        parents: false,
        keep_dir_symlink: false,
        open_dangling_dest_symlink: is_posixly_correct(sys),
        sparse: SparseMode::Auto,
        reflink: ReflinkMode::Auto,
        strip_slashes: false,
        remove_dest: false,
        one_fs: false,
        attributes_only: false,
        backup_type: BackupType::None,
        backup_suffix: Vec::new(),
        umask: sys.get_umask(),
    };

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
                    &format_version_authors("cp", &AUTHORS, locale),
                    1,
                );
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => {
                    deref_opt = Some(DerefMode::Never);
                    opts.preserve_links = true;
                    opts.preserve_mode = true;
                    opts.preserve_ownership = true;
                    opts.preserve_timestamps = true;
                    opts.preserve_xattr = true;
                    opts.require_preserve = true;
                    opts.explicit_no_preserve_mode = false;
                    opts.recursive = true;
                }
                ATTRIBUTES_ONLY_VAL => opts.attributes_only = true,
                BACKUP_VAL => {
                    make_backups = true;
                    if let Some(a) = arg {
                        backup_arg = Some(a);
                    }
                }
                x if x == b'b' as i32 => make_backups = true,
                COPY_CONTENTS_VAL => opts.copy_contents = true,
                x if x == b'd' as i32 => {
                    deref_opt = Some(DerefMode::Never);
                    opts.preserve_links = true;
                }
                DEBUG_VAL => {
                    opts.verbose = true;
                    opts.debug = true;
                }
                x if x == b'f' as i32 => opts.force = true,
                x if x == b'i' as i32 => opts.interactive = InteractiveMode::AskUser,
                x if x == b'H' as i32 => deref_opt = Some(DerefMode::CliArgs),
                x if x == b'L' as i32 => deref_opt = Some(DerefMode::Always),
                x if x == b'P' as i32 => deref_opt = Some(DerefMode::Never),
                KEEP_DIR_SYMLINK_VAL => opts.keep_dir_symlink = true,
                x if x == b'l' as i32 => opts.hard_link = true,
                x if x == b'n' as i32 => opts.interactive = InteractiveMode::AlwaysSkip,
                x if x == b'p' as i32 => {
                    opts.preserve_mode = true;
                    opts.preserve_ownership = true;
                    opts.preserve_timestamps = true;
                    opts.require_preserve = true;
                    opts.explicit_no_preserve_mode = false;
                }
                PRESERVE_VAL | NO_PRESERVE_VAL => {
                    let is_set = val == PRESERVE_VAL;
                    if let Some(raw) = arg {
                        if apply_preserve_attr(&mut opts, raw, is_set, program_name, locale, sys)
                            .is_err()
                        {
                            return 1;
                        }
                        if is_set {
                            opts.require_preserve = true;
                        }
                    } else if is_set {
                        opts.preserve_mode = true;
                        opts.preserve_ownership = true;
                        opts.preserve_timestamps = true;
                        opts.require_preserve = true;
                        opts.explicit_no_preserve_mode = false;
                    }
                }
                PARENTS_VAL => opts.parents = true,
                x if x == b'R' as i32 || x == b'r' as i32 => opts.recursive = true,
                REFLINK_VAL => {
                    let raw = arg.unwrap_or(b"always");
                    match argmatch(raw, &REFLINK_ENTRIES) {
                        Ok(r) => opts.reflink = r,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--reflink",
                                    raw,
                                    &REFLINK_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                REMOVE_DEST_VAL => opts.remove_dest = true,
                SPARSE_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SPARSE_ENTRIES) {
                        Ok(s) => opts.sparse = s,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--sparse",
                                    raw,
                                    &SPARSE_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                STRIP_SLASHES_VAL => opts.strip_slashes = true,
                x if x == b's' as i32 => opts.symbolic_link = true,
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
                            Ok(u) => opts.update = u,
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
                        opts.update = UpdateMode::Older;
                    }
                }
                x if x == b'v' as i32 => opts.verbose = true,
                x if x == b'x' as i32 => opts.one_fs = true,
                _ => {}
            },
        }
    }

    if opts.reflink == ReflinkMode::Auto && opts.sparse == SparseMode::Never {
        opts.reflink = ReflinkMode::Never;
    }

    if opts.hard_link && opts.symbolic_link {
        let mut msg = format_error(
            program_name,
            None,
            b"cannot make both hard and symbolic links",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if opts.interactive == InteractiveMode::AlwaysSkip {
        opts.update = UpdateMode::None;
    }

    if make_backups && matches!(opts.update, UpdateMode::None | UpdateMode::NoneFail) {
        let mut msg = format_error(
            program_name,
            None,
            b"--backup is mutually exclusive with -n or --update=none-fail",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if opts.reflink == ReflinkMode::Always && opts.sparse != SparseMode::Auto {
        let mut msg = format_error(
            program_name,
            None,
            b"--reflink can be used only with --sparse=auto",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if make_backups {
        match resolve_backup_type(backup_arg, program_name, locale, sys) {
            Ok(bt) => opts.backup_type = bt,
            Err(()) => return 1,
        }
        opts.backup_suffix = resolve_backup_suffix(suffix_arg, sys);
    }

    opts.deref = deref_opt.unwrap_or_else(|| {
        if opts.recursive && !opts.hard_link {
            DerefMode::Never
        } else {
            DerefMode::Always
        }
    });
    opts.copy_as_regular = !opts.recursive || opts.copy_contents;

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

    if opts.parents
        && srcs
            .iter()
            .any(|p| p.split(|&b| b == b'/').any(|c| c == b".."))
    {
        emit_stderr(sys, b"cp: --parents source contains a parent traversal\n");
        return 1;
    }
    let dsts = srcs
        .iter()
        .map(|p| target_path_for(p, &dst_arg, dst_is_dir, opts.parents))
        .collect::<Vec<_>>();
    if let Err(e) = sys.prepare(
        srcs,
        &dsts,
        &opts.backup_suffix,
        opts.parents,
        dst_is_dir.then_some(&dst_arg),
    ) {
        emit_stderr(sys, e.as_bytes());
        return 1;
    }
    if opts.parents && !dst_is_dir {
        let mut msg = format_error(
            program_name,
            None,
            b"with --parents, the destination must be a directory",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if !dst_is_dir
        && opts.force
        && opts.backup_type != BackupType::None
        && srcs[0] == dst_arg.as_slice()
    {
        if let Ok(st) = sys.stat(&dst_arg, true) {
            if (st.st_mode & 0o170000) == 0o100000 {
                if let Some(bkp_dst) =
                    find_backup_path(&dst_arg, opts.backup_type, &opts.backup_suffix, sys)
                {
                    opts.backup_type = BackupType::None;
                    let mut state = CopyState {
                        seen_links: BTreeMap::new(),
                        copied_dirs: BTreeMap::new(),
                        seen_cli_files: BTreeMap::new(),
                        created_set: BTreeSet::new(),
                        ancestors: Vec::new(),
                        top_src: srcs[0].to_vec(),
                        top_dst: bkp_dst.clone(),
                        copy_into_self: false,
                    };
                    let mut first_dir_created = false;
                    let mut verbose_out = Vec::new();
                    let ok = copy_one(
                        srcs[0],
                        &bkp_dst,
                        true,
                        None,
                        &opts,
                        program_name,
                        locale,
                        sys,
                        &mut state,
                        &mut first_dir_created,
                        &mut verbose_out,
                    );
                    if !verbose_out.is_empty() {
                        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1)
                        {
                            return code;
                        }
                    }
                    return i32::from(!ok);
                }
            }
        }
    }

    let mut state = CopyState {
        seen_links: BTreeMap::new(),
        copied_dirs: BTreeMap::new(),
        seen_cli_files: BTreeMap::new(),
        created_set: BTreeSet::new(),
        ancestors: Vec::new(),
        top_src: Vec::new(),
        top_dst: Vec::new(),
        copy_into_self: false,
    };
    let mut verbose_out = Vec::new();
    let mut ok = true;
    let check_dup_srcs = dst_is_dir && srcs.len() >= 2;

    for &raw_src in srcs {
        let src = if opts.strip_slashes {
            strip_trailing_slashes_slice(raw_src)
        } else {
            raw_src
        };

        if check_dup_srcs {
            let cli_follow = opts.deref != DerefMode::Never;
            if let Ok(sst) = sys.stat(src, cli_follow) {
                if (sst.st_mode & 0o170000) != 0o040000 {
                    let entry = state
                        .seen_cli_files
                        .entry((sst.st_dev, sst.st_ino))
                        .or_default();
                    if opts.backup_type == BackupType::None
                        && entry.iter().any(|prev| same_dir_entry(src, prev, sys))
                    {
                        let mut msg = Vec::from(&b"warning: source file "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                        msg.extend_from_slice(b" specified more than once");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        continue;
                    }
                    entry.push(src.to_vec());
                }
            }
        }

        let dst_path = target_path_for(
            strip_trailing_slashes_slice(src),
            &dst_arg,
            dst_is_dir,
            opts.parents,
        );
        let parent_attrs = if opts.parents {
            match make_dir_parents_private(
                src,
                &dst_arg,
                &opts,
                program_name,
                locale,
                sys,
                &mut verbose_out,
            ) {
                Some(a) => Some(a),
                None => {
                    ok = false;
                    continue;
                }
            }
        } else {
            None
        };

        state.top_src = src.to_vec();
        state.top_dst = dst_path.clone();
        state.copy_into_self = false;
        let mut first_dir_created = false;
        if !copy_one(
            src,
            &dst_path,
            true,
            None,
            &opts,
            program_name,
            locale,
            sys,
            &mut state,
            &mut first_dir_created,
            &mut verbose_out,
        ) {
            ok = false;
        }
        if let Some(attrs) = parent_attrs {
            if !re_protect_parents(attrs, &opts, program_name, locale, sys) {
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
