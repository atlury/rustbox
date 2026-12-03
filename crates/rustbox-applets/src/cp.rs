// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::{FileStat, Sys};

use crate::common::{
    BACKUP_SUFFIX_NOTE, UPDATE_PARAMETERS_NOTE, current_locale, emit_stderr, is_posixly_correct,
    read_yesno, write_stdout_checked,
};
use crate::copy_common::{
    BackupType, UPDATE_ENTRIES, UpdateMode, check_missing_operands, check_not_just_created,
    check_same_file, copy_reg_bytes, copy_xattrs, create_dir_parents, is_newer_or_same_mtime,
    join_path, make_backup, record_just_created, resolve_backup_suffix, resolve_backup_type,
    strip_trailing_slashes_slice, target_path_for,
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
enum DerefMode {
    CliArgs,
    Always,
    Never,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReflinkMode {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SparseMode {
    Never,
    Auto,
    Always,
}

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

const SPECS: [OptSpec<'static>; 31] = [
    OptSpec { long: "archive", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "attributes-only", short: None, arg_kind: OptArgKind::None, val: ATTRIBUTES_ONLY_VAL },
    OptSpec { long: "backup", short: None, arg_kind: OptArgKind::Optional, val: BACKUP_VAL },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "copy-contents", short: None, arg_kind: OptArgKind::None, val: COPY_CONTENTS_VAL },
    OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "interactive", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "dereference", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "no-dereference", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "keep-directory-symlink", short: None, arg_kind: OptArgKind::None, val: KEEP_DIR_SYMLINK_VAL },
    OptSpec { long: "link", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "no-clobber", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "preserve", short: None, arg_kind: OptArgKind::Optional, val: PRESERVE_VAL },
    OptSpec { long: "no-preserve", short: None, arg_kind: OptArgKind::Required, val: NO_PRESERVE_VAL },
    OptSpec { long: "parents", short: None, arg_kind: OptArgKind::None, val: PARENTS_VAL },
    OptSpec { long: "recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "reflink", short: None, arg_kind: OptArgKind::Optional, val: REFLINK_VAL },
    OptSpec { long: "remove-destination", short: None, arg_kind: OptArgKind::None, val: REMOVE_DEST_VAL },
    OptSpec { long: "sparse", short: None, arg_kind: OptArgKind::Required, val: SPARSE_VAL },
    OptSpec { long: "strip-trailing-slashes", short: None, arg_kind: OptArgKind::None, val: STRIP_SLASHES_VAL },
    OptSpec { long: "symbolic-link", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "suffix", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "target-directory", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "no-target-directory", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "update", short: Some(b'u'), arg_kind: OptArgKind::Optional, val: UPDATE_VAL },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

const EXTRA_SPECS: [OptSpec<'static>; 4] = [
    OptSpec { long: "one-file-system", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "context", short: None, arg_kind: OptArgKind::Optional, val: CONTEXT_VAL },
    OptSpec { long: "", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "path", short: None, arg_kind: OptArgKind::None, val: PARENTS_VAL },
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
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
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
    deref: Option<DerefMode>,
    preserve_mode: bool,
    preserve_ownership: bool,
    preserve_timestamps: bool,
    preserve_links: bool,
    preserve_xattr: bool,
    require_preserve_xattr: bool,
    hard_link: bool,
    symbolic_link: bool,
    force: bool,
    interactive: bool,
    update: UpdateMode,
    verbose: bool,
    parents: bool,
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

fn set_preserve_attr(opts: &mut CpOpts, attr: &[u8], val: bool) -> Result<(), ()> {
    match attr {
        b"mode" => opts.preserve_mode = val,
        b"ownership" => opts.preserve_ownership = val,
        b"timestamps" => opts.preserve_timestamps = val,
        b"links" => opts.preserve_links = val,
        b"context" => {}
        b"xattr" => {
            opts.preserve_xattr = val;
            opts.require_preserve_xattr = val;
        }
        b"all" => {
            opts.preserve_mode = val;
            opts.preserve_ownership = val;
            opts.preserve_timestamps = val;
            opts.preserve_links = val;
            opts.preserve_xattr = val;
            if !val {
                opts.require_preserve_xattr = false;
            }
        }
        _ => return Err(()),
    }
    Ok(())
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
    sys: &mut dyn Sys,
    seen_links: &mut BTreeMap<(u64, u64), Vec<u8>>,
    created_set: &mut BTreeSet<(u64, u64)>,
    verbose_out: &mut Vec<u8>,
) -> bool {
    let follow = match opts.deref {
        Some(DerefMode::Always) => true,
        Some(DerefMode::Never) => false,
        Some(DerefMode::CliArgs) => is_cli,
        None => !opts.recursive || is_cli,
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
            if src_st.dev != rdev {
                return true;
            }
        }
    }
    let ftype = src_st.mode & 0o170000;
    if ftype == 0o040000 && !opts.recursive {
        let mut msg = Vec::from(&b"-r not specified; omitting directory "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(src, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }

    let existing_dst: Option<FileStat> = sys.stat(dst, ftype == 0o040000).ok();
    if let Some(ref dst_st) = existing_dst {
        if check_same_file(&src_st, dst_st) && !(opts.force && opts.backup_type != BackupType::None && ftype == 0o100000) {
            let mut msg = quote_shell_escape_always(src, locale);
            msg.extend_from_slice(b" and ");
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            msg.extend_from_slice(b" are the same file");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return false;
        }
        if ftype != 0o040000 {
            match opts.update {
                UpdateMode::None => return true,
                UpdateMode::NoneFail => {
                    let mut msg = Vec::from(&b"not replacing "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return false;
                }
                UpdateMode::Older if is_newer_or_same_mtime(&src_st, dst_st) => return true,
                _ => {}
            }
            if !check_not_just_created(
                dst_st,
                dst,
                src,
                created_set,
                opts.backup_type,
                program_name,
                locale,
                sys,
            ) {
                return false;
            }
            if opts.interactive {
                let mut q = Vec::new();
                q.extend_from_slice(rustbox_core::diag::short_program_name(program_name));
                q.extend_from_slice(b": overwrite ");
                q.extend_from_slice(&quote_shell_escape_always(dst, locale));
                q.extend_from_slice(b"? ");
                emit_stderr(sys, &q);
                if !read_yesno(sys) {
                    return true;
                }
            }
        }
    }

    let mut backup_note: Option<Vec<u8>> = None;
    if existing_dst.is_some() && ftype != 0o040000 {
        if opts.backup_type != BackupType::None {
            match make_backup(dst, opts.backup_type, &opts.backup_suffix, program_name, locale, sys) {
                Ok(b) => backup_note = b,
                Err(()) => return false,
            }
        } else if opts.remove_dest || opts.hard_link || opts.symbolic_link || ftype != 0o100000 {
            let _ = sys.unlink(dst);
        }
    }

    if ftype != 0o040000 && opts.preserve_links && src_st.nlink > 1 {
        let key = (src_st.dev, src_st.ino);
        if let Some(prev_dst) = seen_links.get(&key) {
            if sys.link(prev_dst, dst).is_ok() {
                record_just_created(created_set, dst, sys);
                if opts.verbose {
                    verbose_out.extend_from_slice(&quote_shell_escape_always(src, locale));
                    verbose_out.extend_from_slice(b" -> ");
                    verbose_out.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    verbose_out.push(b'\n');
                }
                return true;
            }
        } else {
            seen_links.insert(key, dst.to_vec());
        }
    }

    match ftype {
        0o040000 => {
            let created = existing_dst.is_none();
            if created {
                let init_mode = (src_st.mode & 0o777 & !opts.umask) | 0o700;
                if let Err(errno) = sys.mkdir(dst, init_mode) {
                    let mut msg = Vec::from(&b"cannot create directory "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
                if opts.verbose {
                    verbose_out.extend_from_slice(&quote_shell_escape_always(src, locale));
                    verbose_out.extend_from_slice(b" -> ");
                    verbose_out.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    verbose_out.push(b'\n');
                }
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
                let child_src = join_path(src, &name);
                let child_dst = join_path(dst, &name);
                if !copy_one(
                    &child_src,
                    &child_dst,
                    false,
                    root_dev.or(Some(src_st.dev)),
                    opts,
                    program_name,
                    locale,
                    sys,
                    seen_links,
                    created_set,
                    verbose_out,
                ) {
                    ok = false;
                }
            }
            if opts.preserve_xattr
                && copy_xattrs(
                    src,
                    dst,
                    follow,
                    opts.require_preserve_xattr,
                    program_name,
                    locale,
                    sys,
                )
                .is_err()
            {
                ok = false;
            }
            if opts.preserve_timestamps {
                let _ = sys.utimensat_path(
                    None,
                    Some(dst),
                    Some([(src_st.atime_sec, src_st.atime_nsec), (src_st.mtime_sec, src_st.mtime_nsec)]),
                    false,
                );
            }
            if opts.preserve_mode {
                let _ = sys.chmod_path(dst, src_st.mode & 0o7777);
            } else if created {
                let _ = sys.chmod_path(dst, src_st.mode & 0o777 & !opts.umask);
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
            let mut ok = true;
            if opts.preserve_xattr
                && copy_xattrs(
                    src,
                    dst,
                    false,
                    opts.require_preserve_xattr,
                    program_name,
                    locale,
                    sys,
                )
                .is_err()
            {
                ok = false;
            }
            if opts.preserve_timestamps {
                let _ = sys.utimensat_path(
                    None,
                    Some(dst),
                    Some([(src_st.atime_sec, src_st.atime_nsec), (src_st.mtime_sec, src_st.mtime_nsec)]),
                    true,
                );
            }
            record_just_created(created_set, dst, sys);
            if opts.verbose {
                emit_verbose_line(verbose_out, src, dst, backup_note.as_deref(), locale);
            }
            ok
        }
        0o010000 => {
            let mode = if opts.preserve_mode { src_st.mode & 0o7777 } else { src_st.mode & 0o777 & !opts.umask };
            if let Err(errno) = sys.mkfifo(dst, mode) {
                let mut msg = Vec::from(&b"cannot create fifo "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
            let mut ok = true;
            if opts.preserve_xattr
                && copy_xattrs(
                    src,
                    dst,
                    follow,
                    opts.require_preserve_xattr,
                    program_name,
                    locale,
                    sys,
                )
                .is_err()
            {
                ok = false;
            }
            if opts.preserve_timestamps {
                let _ = sys.utimensat_path(
                    None,
                    Some(dst),
                    Some([(src_st.atime_sec, src_st.atime_nsec), (src_st.mtime_sec, src_st.mtime_nsec)]),
                    true,
                );
            }
            record_just_created(created_set, dst, sys);
            if opts.verbose {
                emit_verbose_line(verbose_out, src, dst, backup_note.as_deref(), locale);
            }
            ok
        }
        0o100000 => {
            let mut ok = true;
            if opts.hard_link {
                if let Err(errno) = sys.linkat_follow(src, dst, follow) {
                    let mut msg = Vec::from(&b"cannot create link "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            } else if opts.symbolic_link {
                if let Err(errno) = sys.symlink(src, dst) {
                    let mut msg = Vec::from(&b"cannot create symbolic link "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            } else {
                if opts.reflink == ReflinkMode::Always {
                    emit_stderr(sys, &format_error(program_name, Some(95), b"failed to clone"));
                    return false;
                }
                let dst_mode = if opts.preserve_mode {
                    src_st.mode & 0o7777
                } else {
                    src_st.mode & 0o777
                };
                let temp_writable = opts.preserve_xattr && (dst_mode & 0o200) == 0;
                let create_mode = if temp_writable { dst_mode | 0o200 } else { dst_mode };
                if opts.attributes_only {
                    let opened = match sys.open_create_mode(dst, create_mode, false, false) {
                        Ok(fd) => Ok(fd),
                        Err(errno) if opts.force && errno != 2 => {
                            let _ = sys.unlink(dst);
                            sys.open_create_mode(dst, create_mode, false, false)
                        }
                        Err(errno) => Err(errno),
                    };
                    match opened {
                        Ok(fd) => {
                            let _ = sys.close_fd(fd);
                        }
                        Err(errno) => {
                            let mut msg = Vec::from(&b"cannot create regular file "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                            return false;
                        }
                    }
                } else if copy_reg_bytes(
                    src,
                    dst,
                    create_mode,
                    opts.sparse == SparseMode::Always,
                    opts.force,
                    program_name,
                    locale,
                    sys,
                )
                .is_err()
                {
                    return false;
                }
                if opts.preserve_xattr
                    && copy_xattrs(
                        src,
                        dst,
                        follow,
                        opts.require_preserve_xattr,
                        program_name,
                        locale,
                        sys,
                    )
                    .is_err()
                {
                    ok = false;
                }
                if opts.preserve_ownership {
                    let _ = sys.chown_path(dst, Some(src_st.uid), Some(src_st.gid), true);
                }
                if opts.preserve_mode {
                    let _ = sys.chmod_path(dst, src_st.mode & 0o7777);
                } else if temp_writable {
                    let _ = sys.chmod_path(dst, dst_mode & !opts.umask);
                }
                if opts.preserve_timestamps {
                    let _ = sys.utimensat_path(
                        None,
                        Some(dst),
                        Some([(src_st.atime_sec, src_st.atime_nsec), (src_st.mtime_sec, src_st.mtime_nsec)]),
                        false,
                    );
                }
            }
            record_just_created(created_set, dst, sys);
            if opts.verbose {
                emit_verbose_line(verbose_out, src, dst, backup_note.as_deref(), locale);
            }
            ok
        }
        _ => {
            let mode = if opts.preserve_mode { src_st.mode & 0o7777 } else { src_st.mode & 0o777 & !opts.umask };
            if let Err(errno) = sys.mknod(dst, ftype | mode, src_st.rdev) {
                let mut msg = Vec::from(&b"cannot create special file "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
            record_just_created(created_set, dst, sys);
            if opts.verbose {
                emit_verbose_line(verbose_out, src, dst, backup_note.as_deref(), locale);
            }
            true
        }
    }
}

fn emit_verbose_line(
    out: &mut Vec<u8>,
    src: &[u8],
    dst: &[u8],
    backup: Option<&[u8]>,
    locale: LocaleKind,
) {
    out.extend_from_slice(&quote_shell_escape_always(src, locale));
    out.extend_from_slice(b" -> ");
    out.extend_from_slice(&quote_shell_escape_always(dst, locale));
    if let Some(bkp) = backup {
        out.extend_from_slice(b" (backup: ");
        out.extend_from_slice(&quote_shell_escape_always(bkp, locale));
        out.push(b')');
    }
    out.push(b'\n');
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut specs = Vec::with_capacity(SPECS.len() + EXTRA_SPECS.len());
    specs.extend_from_slice(&SPECS);
    specs.extend_from_slice(&EXTRA_SPECS);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &specs,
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
    let mut target_directory: Option<&[u8]> = None;
    let mut no_target_directory = false;
    let mut opts = CpOpts {
        recursive: false,
        deref: None,
        preserve_mode: false,
        preserve_ownership: false,
        preserve_timestamps: false,
        preserve_links: false,
        preserve_xattr: false,
        require_preserve_xattr: false,
        hard_link: false,
        symbolic_link: false,
        force: false,
        interactive: false,
        update: UpdateMode::All,
        verbose: false,
        parents: false,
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
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors("cp", &AUTHORS, locale);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => {
                    opts.deref = Some(DerefMode::Never);
                    opts.preserve_links = true;
                    opts.preserve_mode = true;
                    opts.preserve_ownership = true;
                    opts.preserve_timestamps = true;
                    opts.preserve_xattr = true;
                    opts.recursive = true;
                }
                ATTRIBUTES_ONLY_VAL => opts.attributes_only = true,
                BACKUP_VAL => {
                    make_backups = true;
                    if let Some(a) = arg {
                        backup_arg = Some(a);
                    }
                }
                x if x == b'b' as i32 => {
                    make_backups = true;
                }
                COPY_CONTENTS_VAL => {}
                x if x == b'd' as i32 => {
                    opts.deref = Some(DerefMode::Never);
                    opts.preserve_links = true;
                }
                DEBUG_VAL => opts.verbose = true,
                x if x == b'f' as i32 => opts.force = true,
                x if x == b'i' as i32 => {
                    opts.interactive = true;
                    if opts.update == UpdateMode::None {
                        opts.update = UpdateMode::All;
                    }
                }
                x if x == b'H' as i32 => opts.deref = Some(DerefMode::CliArgs),
                x if x == b'L' as i32 => opts.deref = Some(DerefMode::Always),
                x if x == b'P' as i32 => opts.deref = Some(DerefMode::Never),
                KEEP_DIR_SYMLINK_VAL => {}
                x if x == b'l' as i32 => opts.hard_link = true,
                x if x == b'n' as i32 => {
                    opts.interactive = false;
                    opts.update = UpdateMode::None;
                }
                x if x == b'p' as i32 => {
                    opts.preserve_mode = true;
                    opts.preserve_ownership = true;
                    opts.preserve_timestamps = true;
                }
                PRESERVE_VAL | NO_PRESERVE_VAL => {
                    let is_set = val == PRESERVE_VAL;
                    let raw = arg.unwrap_or(b"mode,ownership,timestamps");
                    for part in raw.split(|&b| b == b',') {
                        if set_preserve_attr(&mut opts, part, is_set).is_err() {
                            emit_stderr(sys, &format_error(program_name, None, b"cannot preserve"));
                            return 1;
                        }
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
                        emit_stderr(sys, &format_error(program_name, None, b"multiple target directories specified"));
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

    if make_backups {
        match resolve_backup_type(backup_arg, program_name, locale, sys) {
            Ok(bt) => opts.backup_type = bt,
            Err(()) => return 1,
        }
        opts.backup_suffix = resolve_backup_suffix(suffix_arg, sys);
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

    if opts.parents && !dst_is_dir {
        emit_stderr(sys, &format_error(program_name, None, b"with --parents, the destination must be a directory"));
        return 1;
    }

    let mut seen_links = BTreeMap::new();
    let mut created_set = BTreeSet::new();
    let mut verbose_out = Vec::new();
    let mut ok = true;

    for &raw_src in srcs {
        let src = if opts.strip_slashes {
            strip_trailing_slashes_slice(raw_src)
        } else {
            raw_src
        };
        let dst_path = target_path_for(src, &dst_arg, dst_is_dir, opts.parents);
        if opts.parents {
            if let Some(pos) = dst_path.iter().rposition(|&b| b == b'/') {
                if pos > 0 {
                    if let Err(errno) = create_dir_parents(&dst_path[..pos], opts.umask, sys) {
                        let mut msg = Vec::from(&b"cannot create directory "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(&dst_path[..pos], locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        ok = false;
                        continue;
                    }
                }
            }
        }
        if !copy_one(
            src,
            &dst_path,
            true,
            None,
            &opts,
            program_name,
            locale,
            sys,
            &mut seen_links,
            &mut created_set,
            &mut verbose_out,
        ) {
            ok = false;
        }
    }

    if !verbose_out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
