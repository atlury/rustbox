// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::format_error;
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::{FileKind, FileStat, Sys};

use crate::common::emit_stderr;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackupType {
    None,
    Simple,
    Existing,
    Numbered,
}

pub const BACKUP_ENTRIES: [(&[u8], BackupType); 8] = [
    (b"none", BackupType::None),
    (b"off", BackupType::None),
    (b"simple", BackupType::Simple),
    (b"never", BackupType::Simple),
    (b"existing", BackupType::Existing),
    (b"nil", BackupType::Existing),
    (b"numbered", BackupType::Numbered),
    (b"t", BackupType::Numbered),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UpdateMode {
    All,
    None,
    NoneFail,
    Older,
}

pub const UPDATE_ENTRIES: [(&[u8], UpdateMode); 4] = [
    (b"all", UpdateMode::All),
    (b"none", UpdateMode::None),
    (b"none-fail", UpdateMode::NoneFail),
    (b"older", UpdateMode::Older),
];

pub fn resolve_backup_type(
    raw_arg: Option<&[u8]>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<BackupType, ()> {
    if let Some(arg) = raw_arg {
        return argmatch(arg, &BACKUP_ENTRIES).map_err(|err| {
            emit_stderr(
                sys,
                &format_argmatch_error(
                    program_name,
                    b"backup type",
                    arg,
                    &BACKUP_ENTRIES,
                    err,
                    locale,
                ),
            );
        });
    }
    if let Some(env_val) = sys.env_var(b"VERSION_CONTROL") {
        if !env_val.is_empty() {
            return argmatch(&env_val, &BACKUP_ENTRIES).map_err(|err| {
                emit_stderr(
                    sys,
                    &format_argmatch_error(
                        program_name,
                        b"$VERSION_CONTROL",
                        &env_val,
                        &BACKUP_ENTRIES,
                        err,
                        locale,
                    ),
                );
            });
        }
    }
    Ok(BackupType::Existing)
}

pub fn resolve_backup_suffix<'a>(opt_suffix: Option<&'a [u8]>, sys: &dyn Sys) -> Vec<u8> {
    if let Some(s) = opt_suffix {
        if !s.is_empty() && !s.contains(&b'/') {
            return s.to_vec();
        }
    }
    if let Some(env_s) = sys.env_var(b"SIMPLE_BACKUP_SUFFIX") {
        if !env_s.is_empty() && !env_s.contains(&b'/') {
            return env_s;
        }
    }
    b"~".to_vec()
}

pub fn strip_trailing_slashes_slice(p: &[u8]) -> &[u8] {
    let mut end = p.len();
    while end > 1 && p[end - 1] == b'/' {
        end -= 1;
    }
    &p[..end]
}

pub fn join_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() || dir == b"." {
        return name.to_vec();
    }
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn split_dir_file(path: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = path.iter().rposition(|&b| b == b'/') {
        let dir = if pos == 0 { &path[..1] } else { &path[..pos] };
        (dir, &path[pos + 1..])
    } else {
        (b".", path)
    }
}

fn parse_tilde_version(name: &[u8], prefix: &[u8]) -> Option<u64> {
    let rest = name.strip_prefix(prefix)?;
    let num_part = rest.strip_prefix(b".~")?.strip_suffix(b"~")?;
    if num_part.is_empty() || !num_part.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u64;
    for &b in num_part {
        v = v.saturating_mul(10).saturating_add(u64::from(b - b'0'));
    }
    Some(v)
}

fn find_max_backup_version(dir: &[u8], fname: &[u8], sys: &dyn Sys) -> Option<u64> {
    let mut max_ver: Option<u64> = None;
    if let Ok(entries) = sys.read_dir(dir) {
        for (ename, _) in entries {
            if let Some(v) = parse_tilde_version(&ename, fname) {
                max_ver = Some(max_ver.map_or(v, |m| m.max(v)));
            }
        }
    }
    max_ver
}

pub fn will_make_numbered_backup(dst: &[u8], btype: BackupType, sys: &dyn Sys) -> bool {
    match btype {
        BackupType::Numbered => true,
        BackupType::Existing => {
            let (dir, fname) = split_dir_file(dst);
            find_max_backup_version(dir, fname, sys).is_some()
        }
        _ => false,
    }
}

pub fn find_backup_path(dst: &[u8], btype: BackupType, suffix: &[u8], sys: &dyn Sys) -> Option<Vec<u8>> {
    if btype == BackupType::None {
        return None;
    }
    let (dir, fname) = split_dir_file(dst);
    let max_ver = if btype == BackupType::Existing || btype == BackupType::Numbered {
        find_max_backup_version(dir, fname, sys)
    } else {
        None
    };
    if btype == BackupType::Numbered || (btype == BackupType::Existing && max_ver.is_some()) {
        let next = max_ver.unwrap_or(0).saturating_add(1);
        let mut out = Vec::from(dst);
        out.extend_from_slice(format!(".~{next}~").as_bytes());
        Some(out)
    } else {
        let mut out = Vec::from(dst);
        out.extend_from_slice(suffix);
        Some(out)
    }
}

pub fn make_backup(
    dst: &[u8],
    btype: BackupType,
    suffix: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Option<Vec<u8>>, ()> {
    let Some(bkp) = find_backup_path(dst, btype, suffix, sys) else {
        return Ok(None);
    };
    if let Err(errno) = sys.rename_noreplace(dst, &bkp, false) {
        let mut msg = Vec::from(&b"cannot backup "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return Err(());
    }
    Ok(Some(bkp))
}

pub fn is_newer_or_same_mtime(src: &FileStat, dst: &FileStat) -> bool {
    (src.mtime_sec, src.mtime_nsec) <= (dst.mtime_sec, dst.mtime_nsec)
}

pub fn check_same_file(src_st: &FileStat, dst_st: &FileStat) -> bool {
    src_st.dev == dst_st.dev && src_st.ino == dst_st.ino
}

pub fn copy_reg_bytes(
    src: &[u8],
    dst: &[u8],
    dst_mode: u32,
    sparse_always: bool,
    force: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    let data = match sys.read_file(src) {
        Ok(d) => d,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(src, locale));
            msg.extend_from_slice(b" for reading");
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return Err(());
        }
    };
    let fd = match sys.open_create_mode(dst, dst_mode, true, false) {
        Ok(f) => f,
        Err(errno) if force && errno != 2 => {
            if let Err(uerr) = sys.unlink(dst) {
                if uerr != 2 {
                    let mut msg = Vec::from(&b"cannot remove "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, Some(uerr), &msg));
                    return Err(());
                }
            }
            match sys.open_create_mode(dst, dst_mode, true, false) {
                Ok(f) => f,
                Err(errno2) => {
                    let mut msg = Vec::from(&b"cannot create regular file "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno2), &msg));
                    return Err(());
                }
            }
        }
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot create regular file "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return Err(());
        }
    };
    let wr = if sparse_always {
        write_sparse(fd, &data, sys)
    } else {
        sys.write_fd(fd, &data)
    };
    if let Err(errno) = wr {
        let _ = sys.close_fd(fd);
        let mut msg = Vec::from(&b"error writing "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return Err(());
    }
    if let Err(errno) = sys.close_fd(fd) {
        let mut msg = Vec::from(&b"error closing "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return Err(());
    }
    Ok(())
}

fn write_sparse(fd: i32, data: &[u8], sys: &mut dyn Sys) -> Result<(), i32> {
    const CHUNK: usize = 4096;
    let mut off = 0usize;
    let mut in_hole = false;
    while off < data.len() {
        let end = (off + CHUNK).min(data.len());
        let slice = &data[off..end];
        if slice.iter().all(|&b| b == 0) {
            in_hole = true;
        } else {
            if in_hole {
                sys.lseek_set(fd, off as i64)?;
                in_hole = false;
            }
            sys.write_fd(fd, slice)?;
        }
        off = end;
    }
    if in_hole {
        sys.ftruncate_fd(fd, data.len() as i64)?;
    }
    Ok(())
}

pub fn create_dir_parents(path: &[u8], umask: u32, sys: &mut dyn Sys) -> Result<(), i32> {
    let clean = strip_trailing_slashes_slice(path);
    let mut prefix = Vec::with_capacity(clean.len());
    let mut idx = 0usize;
    while idx < clean.len() && clean[idx] == b'/' {
        prefix.push(b'/');
        idx += 1;
    }
    let mode = 0o777 & !umask;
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
        match sys.mkdir(&prefix, mode) {
            Ok(()) => {}
            Err(17) => {
                if let Ok(st) = sys.stat(&prefix, true) {
                    if (st.mode & 0o170000) == 0o040000 {
                        continue;
                    }
                }
                return Err(17);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn remove_tree(path: &[u8], sys: &mut dyn Sys) -> Result<(), i32> {
    match sys.lstat_kind(path)? {
        FileKind::Dir => {
            let entries = sys.read_dir(path)?;
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let child = join_path(path, &name);
                remove_tree(&child, sys)?;
            }
            sys.rmdir(path)
        }
        FileKind::Symlink | FileKind::Other => sys.unlink(path),
    }
}

pub fn check_missing_operands(
    operands: &[&[u8]],
    target_directory: Option<&[u8]>,
    no_target_directory: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(bool /* target_is_dir */, Vec<u8>), ()> {
    if operands.is_empty() {
        let mut out = format_error(program_name, None, b"missing file operand");
        rustbox_core::diag::append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return Err(());
    }
    if let Some(tdir) = target_directory {
        if no_target_directory {
            let mut out = format_error(
                program_name,
                None,
                b"cannot combine --target-directory (-t) and --no-target-directory (-T)",
            );
            rustbox_core::diag::append_try_help(&mut out, program_name);
            emit_stderr(sys, &out);
            return Err(());
        }
        match sys.stat(tdir, true) {
            Ok(st) if (st.mode & 0o170000) == 0o040000 => return Ok((true, tdir.to_vec())),
            Ok(_) => {
                let mut msg = Vec::from(&b"target "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(tdir, locale));
                msg.extend_from_slice(b" is not a directory");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return Err(());
            }
            Err(errno) => {
                let mut msg = Vec::from(&b"target directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(tdir, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return Err(());
            }
        }
    }
    if operands.len() == 1 {
        let mut msg = Vec::from(&b"missing destination file operand after "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(operands[0], locale));
        let mut out = format_error(program_name, None, &msg);
        rustbox_core::diag::append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return Err(());
    }
    let last = operands[operands.len() - 1];
    let last_is_dir = matches!(
        sys.stat(last, true),
        Ok(st) if (st.mode & 0o170000) == 0o040000
    );
    if no_target_directory {
        if operands.len() > 2 {
            let mut msg = Vec::from(&b"extra operand "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(operands[2], locale));
            let mut out = format_error(program_name, None, &msg);
            rustbox_core::diag::append_try_help(&mut out, program_name);
            emit_stderr(sys, &out);
            return Err(());
        }
        return Ok((false, last.to_vec()));
    }
    if operands.len() > 2 && !last_is_dir {
        let mut msg = Vec::from(&b"target "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(last, locale));
        msg.extend_from_slice(b" is not a directory");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return Err(());
    }
    Ok((last_is_dir, last.to_vec()))
}

pub fn target_path_for(
    src: &[u8],
    dst_arg: &[u8],
    dst_is_dir: bool,
    parents: bool,
) -> Vec<u8> {
    if !dst_is_dir {
        return dst_arg.to_vec();
    }
    let rel = if parents {
        let mut r = src;
        while let Some(rest) = r.strip_prefix(b"/") {
            r = rest;
        }
        r
    } else {
        base_name(strip_trailing_slashes_slice(src))
    };
    join_path(dst_arg, rel)
}

#[allow(clippy::too_many_arguments)]
pub fn check_not_just_created(
    dst_st: &FileStat,
    dst: &[u8],
    src: &[u8],
    created: &BTreeSet<(u64, u64)>,
    btype: BackupType,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    if (dst_st.mode & 0o170000) != 0o040000
        && created.contains(&(dst_st.dev, dst_st.ino))
        && !will_make_numbered_backup(dst, btype, sys)
    {
        let mut msg = Vec::from(&b"will not overwrite just-created "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
        msg.extend_from_slice(b" with ");
        msg.extend_from_slice(&quote_shell_escape_always(src, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }
    true
}

pub fn record_just_created(created: &mut BTreeSet<(u64, u64)>, dst: &[u8], sys: &dyn Sys) {
    if let Ok(st) = sys.stat(dst, false) {
        if (st.mode & 0o170000) != 0o040000 {
            created.insert((st.dev, st.ino));
        }
    }
}

pub fn copy_xattrs(
    src: &[u8],
    dst: &[u8],
    follow: bool,
    required: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    let names = match sys.xattr_list(src, follow) {
        Ok(n) => n,
        Err(errno) if matches!(errno, 38 | 61 | 95) => return Ok(()),
        Err(errno) => {
            if !required {
                return Ok(());
            }
            let mut msg = Vec::from(&b"getting extended attributes for "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(src, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return Err(());
        }
    };
    let mut ok = true;
    for name in names {
        if name.is_empty() {
            continue;
        }
        let val = match sys.xattr_get(src, &name, follow) {
            Ok(v) => v,
            Err(61 | 95 | 38) => continue,
            Err(errno) => {
                if required {
                    let mut msg = Vec::from(&b"getting extended attribute "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(&name, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                }
                continue;
            }
        };
        if let Err(errno) = sys.xattr_set(dst, &name, &val, 0, follow) {
            let ignorable_optional = !required
                && (matches!(errno, 38 | 61 | 95) || (errno == 1 && !name.starts_with(b"user.")));
            if !ignorable_optional {
                let mut msg = Vec::from(&b"setting attributes for "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
    }
    if ok { Ok(()) } else { Err(()) }
}
