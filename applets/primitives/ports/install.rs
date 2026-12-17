// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_version};
use rustbox_core::fxhash::FxSet;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{mode_adjust, mode_compile};
use rustbox_core::passwd::{lookup_group_by_name, lookup_passwd_by_name};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::primitives::{Files, Sys};

use super::copy_common::{
    BackupType, check_missing_operands, check_not_just_created, copy_reg_bytes, emit_pair_err,
    emit_path_err, emit_verbose_arrow, make_backup, record_just_created, resolve_backup_suffix,
    resolve_backup_type, strip_trailing_slashes_slice, target_path_for,
};
use crate::common::{
    BACKUP_SUFFIX_NOTE, current_locale, emit_err, emit_stderr, emit_stdout_exit, err_try_help,
    gnu_help, is_posixly_correct, write_stdout_checked,
};

const BACKUP_VAL: i32 = 256;
const DEBUG_VAL: i32 = 257;
const STRIP_PROG_VAL: i32 = 258;
const PRESERVE_CTX_VAL: i32 = 259;
const CONTEXT_VAL: i32 = 260;

const SPECS: [OptSpec<'static>; 20] = [
    OptSpec::long_opt("backup", BACKUP_VAL),
    OptSpec::short_flag(b'b'),
    OptSpec::short_flag(b'c'),
    OptSpec::flag("compare", b'C'),
    OptSpec::flag("directory", b'd'),
    OptSpec::short_flag(b'D'),
    OptSpec::long_flag("debug", DEBUG_VAL),
    OptSpec::req("group", b'g'),
    OptSpec::req("mode", b'm'),
    OptSpec::req("owner", b'o'),
    OptSpec::flag("preserve-timestamps", b'p'),
    OptSpec::flag("strip", b's'),
    OptSpec::long_req("strip-program", STRIP_PROG_VAL),
    OptSpec::req("suffix", b'S'),
    OptSpec::req("target-directory", b't'),
    OptSpec::flag("no-target-directory", b'T'),
    OptSpec::flag("verbose", b'v'),
    OptSpec::long_flag("preserve-context", PRESERVE_CTX_VAL),
    OptSpec::long_opt("context", CONTEXT_VAL),
    OptSpec::short_flag(b'Z'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    gnu_help(
        program_name,
        b" [OPTION]... [-T] SOURCE DEST\n\
  or:  @PROG@ [OPTION]... SOURCE... DIRECTORY\n\
  or:  @PROG@ [OPTION]... -t DIRECTORY SOURCE...\n\
  or:  @PROG@ [OPTION]... -d DIRECTORY...\n\n\
This install program copies files (often just compiled) into destination\n\
locations you choose.  If you want to download and install a ready-to-use\n\
package on a GNU/Linux system, you should instead be using a package manager\n\
like yum(1) or apt-get(1).\n\n\
In the first three forms, copy SOURCE to DEST or multiple SOURCE(s) to\n\
the existing DIRECTORY, while setting permission modes and owner/group.\n\
In the 4th form, create all components of the given DIRECTORY(ies).\n\n\
Mandatory arguments to long options are mandatory for short options too.\n\
      --backup[=CONTROL]\n         make a backup of each existing destination file\n\
  -b\n         like --backup but does not accept an argument\n\
  -c\n         (ignored)\n\
  -C, --compare\n         compare content of source and destination files,\n         and if no change to content, ownership, and permissions,\n         do not modify the destination at all\n\
  -d, --directory\n         treat all arguments as directory names;\n         create all components of the specified directories\n\
  -D\n         create all leading components of DEST except the last,\n         or all components of --target-directory,\n         then copy SOURCE to DEST\n\
      --debug\n         explain how a file is copied.  Implies -v\n\
  -g, --group=GROUP\n         set group ownership, instead of process' current group\n\
  -m, --mode=MODE\n         set permission mode (as in chmod), instead of rwxr-xr-x\n\
  -o, --owner=OWNER\n         set ownership (super-user only)\n\
  -p, --preserve-timestamps\n         apply access/modification times of SOURCE files\n         to corresponding destination files\n\
  -s, --strip\n         strip symbol tables\n\
      --strip-program=PROGRAM\n         program used to strip binaries\n\
  -S, --suffix=SUFFIX\n         override the usual backup suffix\n\
  -t, --target-directory=DIRECTORY\n         copy all SOURCE arguments into DIRECTORY\n\
  -T, --no-target-directory\n         treat DEST as a normal file\n\
  -v, --verbose\n         print the name of each created file or directory\n\
      --preserve-context\n         preserve SELinux security context\n\
  -Z\n         set SELinux security context of destination file\n         and each created directory, to default type\n\
      --context[=CTX]\n         like -Z, or if CTX is specified then set the\n         SELinux or SMACK security context to CTX\n",
        BACKUP_SUFFIX_NOTE,
        "install",
    )
}

fn parse_u32_id(raw: &[u8]) -> Option<u32> {
    let s = raw.strip_prefix(b"+").unwrap_or(raw);
    if s.is_empty() {
        return None;
    }
    let (radix, digits) =
        if let Some(rest) = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")) {
            (16u32, rest)
        } else if s.starts_with(b"0") && s.len() > 1 {
            (8u32, &s[1..])
        } else {
            (10u32, s)
        };
    if digits.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' if radix == 16 => u32::from(b - b'a') + 10,
            b'A'..=b'F' if radix == 16 => u32::from(b - b'A') + 10,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        v = v.checked_mul(radix)?.checked_add(d)?;
    }
    Some(v)
}

fn files_have_identical_content(src: &[u8], dst: &[u8], sys: &mut Files) -> bool {
    let Ok(sfd) = sys.open_file_read(src) else {
        return false;
    };
    let Ok(dfd) = sys.open_file_read(dst) else {
        let _ = sys.close_fd(sfd);
        return false;
    };
    let (mut sbuf, mut dbuf) = ([0u8; 8192], [0u8; 8192]);
    let (mut soff, mut slen, mut doff, mut dlen) = (0usize, 0usize, 0usize, 0usize);
    let (mut s_eof, mut d_eof) = (false, false);
    let same = loop {
        if soff == slen && !s_eof {
            match sys.read_fd(sfd, &mut sbuf) {
                Ok(0) => s_eof = true,
                Ok(n) => (soff, slen) = (0, n),
                Err(_) => break false,
            }
        }
        if doff == dlen && !d_eof {
            match sys.read_fd(dfd, &mut dbuf) {
                Ok(0) => d_eof = true,
                Ok(n) => (doff, dlen) = (0, n),
                Err(_) => break false,
            }
        }
        if s_eof && d_eof {
            break true;
        }
        if s_eof != d_eof {
            break false;
        }
        let avail = (slen - soff).min(dlen - doff);
        if sbuf[soff..soff + avail] != dbuf[doff..doff + avail] {
            break false;
        }
        soff += avail;
        doff += avail;
    };
    let _ = sys.close_fd(sfd);
    let _ = sys.close_fd(dfd);
    same
}

#[allow(clippy::too_many_arguments)]
fn install_mkdir_parents(
    path: &[u8],
    chmod_last_755: bool,
    announce_all: bool,
    verbose: bool,
    program_name: &[u8],
    locale: LocaleKind,
    verbose_out: &mut Vec<u8>,
    sys: &mut Files,
) -> Result<(), i32> {
    let clean = strip_trailing_slashes_slice(path);
    if clean.is_empty() || clean == b"." {
        return sys.stat(b".", true).map(|_| ());
    }
    let mut prefix = Vec::with_capacity(clean.len());
    let mut idx = 0usize;
    while idx < clean.len() && clean[idx] == b'/' {
        prefix.push(b'/');
        idx += 1;
    }
    while idx < clean.len() {
        while idx < clean.len() && clean[idx] == b'/' {
            idx += 1;
        }
        if idx >= clean.len() {
            break;
        }
        let start = idx;
        while idx < clean.len() && clean[idx] != b'/' {
            idx += 1;
        }
        if !prefix.is_empty() && !prefix.ends_with(b"/") {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(&clean[start..idx]);
        let is_last = idx >= clean.len();
        if sys
            .stat(&prefix, true)
            .is_ok_and(|s| s.st_mode & 0o170000 == 0o040000)
        {
            continue;
        }
        match sys.mkdir(&prefix, 0o777) {
            Ok(()) => {
                if !is_last || chmod_last_755 {
                    sys.chmod_path(&prefix, 0o755)?;
                }
                if verbose && (announce_all || !is_last) {
                    push_bytes!(
                        verbose_out,
                        program_name,
                        b": creating directory ",
                        &quote_shell_escape_always(&prefix, locale),
                        b'\n'
                    );
                }
            }
            Err(17)
                if sys
                    .stat(&prefix, true)
                    .is_ok_and(|st| (st.st_mode & 0o170000) == 0o040000) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut rustbox_sys::primitives::Sys) -> i32 {
    let mut fs = match Files::new(sys, rustbox_sys::primitives::Job::Install) {
        Ok(f) => f,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };
    let sys = &mut fs;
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
    let mut compare_files = false;
    let mut dir_arg = false;
    let mut create_leading = false;
    let mut group_spec: Option<&[u8]> = None;
    let mut owner_spec: Option<&[u8]> = None;
    let mut mode_spec: Option<&[u8]> = None;
    let mut preserve_timestamps = false;
    let mut strip_files = false;
    let mut strip_program: Option<&[u8]> = None;
    let mut target_directory: Option<&[u8]> = None;
    let mut no_target_directory = false;
    let mut verbose = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("install", &["David MacKenzie"]),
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
                x if x == b'C' as i32 => compare_files = true,
                x if x == b'd' as i32 => dir_arg = true,
                x if x == b'D' as i32 => create_leading = true,
                DEBUG_VAL => verbose = true,
                x if x == b'g' as i32 => group_spec = arg,
                x if x == b'm' as i32 => mode_spec = arg,
                x if x == b'o' as i32 => owner_spec = arg,
                x if x == b'p' as i32 => preserve_timestamps = true,
                x if x == b's' as i32 => strip_files = true,
                STRIP_PROG_VAL => strip_program = arg,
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
                x if x == b'v' as i32 => verbose = true,
                _ => {}
            },
        }
    }

    if dir_arg && strip_files {
        return emit_err(
            sys,
            program_name,
            None,
            b"the strip option may not be used when installing a directory",
        );
    }
    if dir_arg && target_directory.is_some() {
        return emit_err(
            sys,
            program_name,
            None,
            b"target directory not allowed when installing a directory",
        );
    }

    let (mode, compiled_changes) = if let Some(ms) = mode_spec {
        let Some(changes) = mode_compile(ms) else {
            let mut msg = b"invalid mode ".to_vec();
            msg.extend_from_slice(&quote_locale(ms, locale));
            return emit_err(sys, program_name, None, &msg);
        };
        (mode_adjust(0, false, 0, &changes) & 0o7777, Some(changes))
    } else {
        (0o755, None)
    };

    if strip_program.is_some() && !strip_files {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"WARNING: ignoring --strip-program option as -s option was not specified",
            ),
        );
    }
    if compare_files && strip_files {
        return err_try_help(
            sys,
            program_name,
            b"options --compare (-C) and --strip are mutually exclusive",
        );
    }
    if compare_files && (mode & !0o0777) != 0 {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"the --compare (-C) option is ignored when you specify a mode with non-permission bits",
            ),
        );
        compare_files = false;
    }

    let owner_uid = if let Some(ospec) = owner_spec {
        let passwd = Sys::named_read(b"/etc/passwd").unwrap_or_default();
        let Some(u) = lookup_passwd_by_name(&passwd, ospec)
            .map(|e| e.uid)
            .or_else(|| parse_u32_id(ospec))
        else {
            emit_path_err(sys, program_name, b"invalid user ", ospec, None, locale);
            return 1;
        };
        Some(u)
    } else {
        None
    };

    let group_gid = if let Some(gspec) = group_spec {
        let group_db = Sys::named_read(b"/etc/group").unwrap_or_default();
        let Some(g) = lookup_group_by_name(&group_db, gspec).or_else(|| parse_u32_id(gspec))
        else {
            emit_path_err(sys, program_name, b"invalid group ", gspec, None, locale);
            return 1;
        };
        Some(g)
    } else {
        None
    };

    let mut backup_type = BackupType::None;
    let mut backup_suffix = Vec::new();
    if make_backups {
        let Ok(bt) = resolve_backup_type(backup_arg, program_name, locale, sys) else {
            return 1;
        };
        backup_type = bt;
        backup_suffix = resolve_backup_suffix(suffix_arg, sys);
    }

    if strip_files && strip_program.is_some_and(|p| p != b"strip") {
        emit_stderr(
            sys,
            b"install: external strip programs are outside the install profile\n",
        );
        return 1;
    }
    let mut verbose_out = Vec::new();
    let mut ok = true;

    if dir_arg {
        if parsed.operands.is_empty() {
            return err_try_help(sys, program_name, b"missing file operand");
        }
        let dsts: Vec<_> = parsed.operands.iter().map(|p| p.to_vec()).collect();
        if let Err(e) = sys.prepare(&[], &dsts, b"", true, None) {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
        for &dir in &parsed.operands {
            let prev_dir_mode = sys
                .stat(dir, true)
                .ok()
                .filter(|st| (st.st_mode & 0o170000) == 0o040000)
                .map(|st| st.st_mode & 0o7777);
            if let Err(errno) = install_mkdir_parents(
                dir,
                false,
                true,
                verbose,
                program_name,
                locale,
                &mut verbose_out,
                sys,
            ) {
                emit_path_err(
                    sys,
                    program_name,
                    b"cannot create directory ",
                    dir,
                    Some(errno),
                    locale,
                );
                ok = false;
                continue;
            }
            let target_dir_mode = match compiled_changes {
                Some(ref ch) => mode_adjust(prev_dir_mode.unwrap_or(0), true, 0, ch) & 0o7777,
                None => 0o755,
            };
            if let Err(errno) = sys.install_metadata(dir, owner_uid, group_gid, target_dir_mode) {
                emit_path_err(
                    sys,
                    program_name,
                    b"cannot set installation metadata of ",
                    dir,
                    Some(errno),
                    locale,
                );
                ok = false;
            }
        }
        if !verbose_out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
                return code;
            }
        }
        return i32::from(!ok);
    }

    let (dst_is_dir, dst_arg, mut tdir_needs_create) = if let Some(tdir) = target_directory {
        if no_target_directory {
            return err_try_help(
                sys,
                program_name,
                b"cannot combine --target-directory (-t) and --no-target-directory (-T)",
            );
        }
        if parsed.operands.is_empty() {
            return err_try_help(sys, program_name, b"missing file operand");
        }
        match sys.stat(tdir, true) {
            Ok(st) if (st.st_mode & 0o170000) == 0o040000 => (true, tdir.to_vec(), false),
            Err(2) if create_leading => (true, tdir.to_vec(), true),
            other => {
                emit_path_err(
                    sys,
                    program_name,
                    b"failed to access ",
                    tdir,
                    Some(other.err().unwrap_or(20)),
                    locale,
                );
                return 1;
            }
        }
    } else {
        let Ok((is_d, dst)) = check_missing_operands(
            &parsed.operands,
            None,
            no_target_directory,
            program_name,
            locale,
            sys,
        ) else {
            return 1;
        };
        (is_d, dst, false)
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
    let stages = match super::copy_common::prepare_staged(
        sys,
        srcs,
        dsts,
        &backup_suffix,
        create_leading,
        dst_is_dir.then_some(&dst_arg),
    ) {
        Ok(paths) => paths,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };
    let mut created_set = FxSet::new();
    for (&src, tmp) in srcs.iter().zip(&stages) {
        let src_st = match sys.stat(src, true) {
            Ok(st) => st,
            Err(errno) => {
                emit_path_err(sys, program_name, b"cannot stat ", src, Some(errno), locale);
                ok = false;
                continue;
            }
        };
        if (src_st.st_mode & 0o170000) == 0o040000 {
            emit_path_err(sys, program_name, b"omitting directory ", src, None, locale);
            ok = false;
            continue;
        }
        if tdir_needs_create {
            if let Err(errno) = install_mkdir_parents(
                &dst_arg,
                true,
                true,
                verbose,
                program_name,
                locale,
                &mut verbose_out,
                sys,
            ) {
                emit_path_err(
                    sys,
                    program_name,
                    b"cannot create directory ",
                    &dst_arg,
                    Some(errno),
                    locale,
                );
                ok = false;
                break;
            }
            tdir_needs_create = false;
        }
        let dst_path = target_path_for(src, &dst_arg, dst_is_dir, false);
        if create_leading && !dst_is_dir {
            if let Some(pos) = dst_path.iter().rposition(|&b| b == b'/').filter(|&p| p > 0) {
                if let Err(errno) = install_mkdir_parents(
                    &dst_path[..pos],
                    true,
                    true,
                    verbose,
                    program_name,
                    locale,
                    &mut verbose_out,
                    sys,
                ) {
                    emit_path_err(
                        sys,
                        program_name,
                        b"cannot create directory ",
                        &dst_path[..pos],
                        Some(errno),
                        locale,
                    );
                    ok = false;
                    continue;
                }
            }
        }
        let dst_lstat = sys.stat(&dst_path, false).ok();
        if let Some(ref dst_st) = dst_lstat {
            if src_st.st_dev == dst_st.st_dev && src_st.st_ino == dst_st.st_ino {
                emit_pair_err(
                    sys,
                    program_name,
                    b"",
                    src,
                    b" and ",
                    &dst_path,
                    b" are the same file",
                    None,
                    locale,
                );
                ok = false;
                continue;
            }
            if !check_not_just_created(
                dst_st,
                &dst_path,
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
        }
        if compare_files {
            if let Some(ref dst_st) = dst_lstat {
                let want_uid = owner_uid.unwrap_or_else(|| sys.getuid());
                let want_gid = group_gid.unwrap_or_else(|| sys.getgid());
                if (dst_st.st_mode & 0o170000) == 0o100000
                    && (dst_st.st_mode & 0o7777) == mode
                    && dst_st.st_uid == want_uid
                    && dst_st.st_gid == want_gid
                    && dst_st.st_size == src_st.st_size
                    && files_have_identical_content(src, &dst_path, sys)
                {
                    if preserve_timestamps {
                        if let Err(errno) = sys.utimensat_path(
                            None,
                            Some(&dst_path),
                            Some([
                                (src_st.st_atime, src_st.st_atime_nsec),
                                (src_st.st_mtime, src_st.st_mtime_nsec),
                            ]),
                            false,
                        ) {
                            emit_path_err(
                                sys,
                                program_name,
                                b"cannot set timestamps for ",
                                &dst_path,
                                Some(errno),
                                locale,
                            );
                            ok = false;
                        }
                    }
                    continue;
                }
            }
        }
        let backup = dst_lstat.is_some() && backup_type != BackupType::None;
        if backup
            && !super::copy_common::check_backup_not_src(
                src,
                &src_st,
                &dst_path,
                backup_type,
                &backup_suffix,
                false,
                program_name,
                locale,
                sys,
            )
        {
            ok = false;
            continue;
        }
        if copy_reg_bytes(src, &src_st, tmp, program_name, locale, sys).is_err() {
            ok = false;
            continue;
        }
        if strip_files {
            if let Err(e) = strip_installed(sys, tmp) {
                let _ = sys.unlink(tmp);
                emit_stderr(sys, e.as_bytes());
                ok = false;
                continue;
            }
        }
        if preserve_timestamps {
            if let Err(errno) = sys.utimensat_path(
                None,
                Some(tmp),
                Some([
                    (src_st.st_atime, src_st.st_atime_nsec),
                    (src_st.st_mtime, src_st.st_mtime_nsec),
                ]),
                false,
            ) {
                emit_path_err(
                    sys,
                    program_name,
                    b"cannot set timestamps for ",
                    &dst_path,
                    Some(errno),
                    locale,
                );
                let _ = sys.unlink(tmp);
                ok = false;
                continue;
            }
        }
        if let Err(errno) = sys.install_metadata(tmp, owner_uid, group_gid, mode) {
            let _ = sys.unlink(tmp);
            emit_path_err(
                sys,
                program_name,
                b"cannot set installation metadata of ",
                &dst_path,
                Some(errno),
                locale,
            );
            ok = false;
            continue;
        }
        let mut bkp_note = None;
        if backup {
            match make_backup(
                &dst_path,
                backup_type,
                &backup_suffix,
                program_name,
                locale,
                sys,
            ) {
                Ok(b) => bkp_note = b,
                Err(()) => {
                    let _ = sys.unlink(tmp);
                    ok = false;
                    continue;
                }
            }
        }
        if let Err(errno) = sys.rename_noreplace(tmp, &dst_path, bkp_note.is_some()) {
            if let Some(ref old) = bkp_note {
                let _ = sys.rename_noreplace(old, &dst_path, true);
            }
            let _ = sys.unlink(tmp);
            emit_path_err(
                sys,
                program_name,
                b"cannot install ",
                &dst_path,
                Some(errno),
                locale,
            );
            ok = false;
            continue;
        }
        record_just_created(&mut created_set, &dst_path, sys);
        if verbose {
            if dst_lstat.is_some() && !backup {
                push_bytes!(
                    verbose_out,
                    b"removed ",
                    &quote_shell_escape_always(&dst_path, locale),
                    b'\n'
                );
            }
            emit_verbose_arrow(
                &mut verbose_out,
                b"",
                src,
                b" -> ",
                &dst_path,
                bkp_note.as_deref(),
                locale,
            );
            if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
                return code;
            }
            verbose_out.clear();
        }
    }

    if !verbose_out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}

fn strip_installed(sys: &mut Files, path: &[u8]) -> Result<(), alloc::string::String> {
    let bytes = sys
        .regular_bytes(path)
        .map_err(|_| "install: cannot read strip input")?;
    let bytes = elf_core::edit::convert(
        &bytes,
        &elf_core::edit::Options {
            all: true,
            ..Default::default()
        },
    )?;
    let fd = sys
        .open_truncate_target(path, true)
        .map_err(|_| "install: cannot open strip output")?;
    sys.write_fd(fd, &bytes)
        .and(sys.close_fd(fd))
        .map_err(|_| "install: cannot write stripped output".into())
}
