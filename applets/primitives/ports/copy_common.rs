use crate::resolve::{CanMode, canonicalize_path};
// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::format_error;
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::quote_shell_escape_always;
use rustbox_sys::primitives::{FileKind, FileStat, Files};

use crate::common::{emit_stderr, read_yesno};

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
    sys: &mut Files,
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

pub fn resolve_backup_suffix<'a>(opt_suffix: Option<&'a [u8]>, sys: &Files) -> Vec<u8> {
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
    if dir.is_empty() {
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

fn find_max_backup_version(dir: &[u8], fname: &[u8], sys: &Files) -> Option<u64> {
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

pub fn will_make_numbered_backup(dst: &[u8], btype: BackupType, sys: &Files) -> bool {
    match btype {
        BackupType::Numbered => true,
        BackupType::Existing => {
            let dst_base = strip_trailing_slashes_slice(dst);
            let (dir, fname) = split_dir_file(dst_base);
            find_max_backup_version(dir, fname, sys).is_some()
        }
        _ => false,
    }
}

pub fn find_backup_path(
    dst: &[u8],
    btype: BackupType,
    suffix: &[u8],
    sys: &Files,
) -> Option<Vec<u8>> {
    if btype == BackupType::None {
        return None;
    }
    let dst_base = strip_trailing_slashes_slice(dst);
    let (dir, fname) = split_dir_file(dst_base);
    let max_ver = if btype == BackupType::Existing || btype == BackupType::Numbered {
        find_max_backup_version(dir, fname, sys)
    } else {
        None
    };
    if btype == BackupType::Numbered || (btype == BackupType::Existing && max_ver.is_some()) {
        let next = max_ver.unwrap_or(0).saturating_add(1);
        let mut out = Vec::from(dst_base);
        out.extend_from_slice(format!(".~{next}~").as_bytes());
        Some(out)
    } else {
        let mut out = Vec::from(dst_base);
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
    sys: &mut Files,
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
    (src.st_mtime, src.st_mtime_nsec) <= (dst.st_mtime, dst.st_mtime_nsec)
}

pub fn check_same_file(src_st: &FileStat, dst_st: &FileStat) -> bool {
    src_st.st_dev == dst_st.st_dev && src_st.st_ino == dst_st.st_ino
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DerefMode {
    CliArgs,
    Always,
    Never,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReflinkMode {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SparseMode {
    Never,
    Auto,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InteractiveMode {
    Unspecified,
    AlwaysYes,
    AskUser,
    AlwaysSkip,
}

pub fn copy_reg_bytes(
    src: &[u8],
    dst: &[u8],
    dst_mode: u32,
    sparse_always: bool,
    force: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> Result<(), ()> {
    let params = CopyRegParams {
        data_copy_required: true,
        open_mode: dst_mode,
        sparse: if sparse_always {
            SparseMode::Always
        } else {
            SparseMode::Auto
        },
        reflink: ReflinkMode::Auto,
        unlink_after_fail: force,
        move_mode: false,
        open_dangling_dest_symlink: false,
        verbose: false,
        debug: false,
        expected_src_dev_ino: None,
    };
    copy_reg_stream(
        src,
        dst,
        true,
        false,
        &params,
        program_name,
        locale,
        sys,
        &mut Vec::new(),
    )
    .map(drop)
}

fn write_sparse_chunked(
    fd: i32,
    data: &[u8],
    base_off: u64,
    is_eof: bool,
    sys: &mut Files,
) -> Result<(), i32> {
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
                sys.lseek_set(fd, (base_off + off as u64) as i64)?;
                in_hole = false;
            }
            sys.write_fd(fd, slice)?;
        }
        off = end;
    }
    if in_hole {
        if is_eof {
            sys.ftruncate_fd(fd, (base_off + data.len() as u64) as i64)?;
        } else {
            sys.lseek_set(fd, (base_off + data.len() as u64) as i64)?;
        }
    }
    Ok(())
}

pub struct CopyRegParams {
    pub data_copy_required: bool,
    pub open_mode: u32,
    pub sparse: SparseMode,
    pub reflink: ReflinkMode,
    pub unlink_after_fail: bool,
    pub move_mode: bool,
    pub open_dangling_dest_symlink: bool,
    pub verbose: bool,
    pub debug: bool,
    pub expected_src_dev_ino: Option<(u64, u64)>,
}

pub struct CopyRegResult {
    pub new_dst: bool,
    pub dst_mode_now: u32,
    pub src_stat_updated: FileStat,
}

fn format_errno_open_fail(
    program_name: &[u8],
    dst: &[u8],
    errno: i32,
    locale: LocaleKind,
    sys: &mut Files,
) {
    let mut msg = Vec::from(&b"cannot create regular file "[..]);
    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
}

pub fn copy_reg_stream(
    src: &[u8],
    dst: &[u8],
    mut new_dst: bool,
    extra_perm: bool,
    params: &CopyRegParams,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
    verbose_lines: &mut Vec<u8>,
) -> Result<CopyRegResult, ()> {
    // Pin the input before opening the destination. Compare the open inodes before changing any bytes.
    let sfd = match sys.open_file_read(src) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open "[..]);
            push_bytes!(
                msg,
                &quote_shell_escape_always(src, locale),
                b" for reading"
            );
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return Err(());
        }
    };

    let src_stat_updated = {
        let fd = sfd;
        let fst = match sys.fstat_fd(fd) {
            Ok(s) => s,
            Err(errno) => {
                let _ = sys.close_fd(fd);
                let mut msg = Vec::from(&b"cannot fstat "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return Err(());
            }
        };
        if let Some((exp_dev, exp_ino)) = params.expected_src_dev_ino {
            if (exp_dev != 0 || exp_ino != 0) && (fst.st_dev != exp_dev || fst.st_ino != exp_ino) {
                let _ = sys.close_fd(fd);
                let mut msg = Vec::from(&b"skipping file "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                msg.extend_from_slice(b", as it was replaced while being copied");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return Err(());
            }
        }
        fst
    };

    let mut dst_fd_opt: Option<i32> = None;
    let mut dst_errno = 0i32;

    if !new_dst {
        let open_res = sys.open_wr_only_existing(dst);
        match open_res {
            Ok(fd) => dst_fd_opt = Some(fd),
            Err(errno) => {
                dst_errno = errno;
                if dst_errno != 2 && params.unlink_after_fail {
                    match sys.unlink(dst) {
                        Ok(()) => {
                            if params.verbose {
                                verbose_lines.extend_from_slice(b"removed ");
                                push_bytes!(
                                    verbose_lines,
                                    &quote_shell_escape_always(dst, locale),
                                    b'\n'
                                );
                            }
                            dst_errno = 2;
                        }
                        Err(2) => dst_errno = 2,
                        Err(uerr) => {
                            let _ = sys.close_fd(sfd);
                            let mut msg = Vec::from(&b"cannot remove "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                            emit_stderr(sys, &format_error(program_name, Some(uerr), &msg));
                            return Err(());
                        }
                    }
                }
                if dst_errno == 2 {
                    new_dst = true;
                }
            }
        }
    }

    if new_dst {
        match sys.open_create_mode(dst, params.open_mode, false, true) {
            Ok(fd) => dst_fd_opt = Some(fd),
            Err(17) if !params.move_mode && sys.lstat_kind(dst) == Ok(FileKind::Symlink) => {
                if params.open_dangling_dest_symlink {
                    match sys.open_create_mode(dst, params.open_mode, false, false) {
                        Ok(fd) => dst_fd_opt = Some(fd),
                        Err(e2) => dst_errno = e2,
                    }
                } else {
                    let _ = sys.close_fd(sfd);
                    let mut msg = Vec::from(&b"not writing through dangling symlink "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return Err(());
                }
            }
            Err(errno) => dst_errno = errno,
        }
        if dst_fd_opt.is_none() && dst_errno == 21 && dst.ends_with(b"/") {
            dst_errno = 20;
        }
    }

    let Some(dst_fd) = dst_fd_opt else {
        let _ = sys.close_fd(sfd);
        format_errno_open_fail(program_name, dst, dst_errno, locale, sys);
        return Err(());
    };

    let dst_stat = match sys.fstat_fd(dst_fd) {
        Ok(st) if !check_same_file(&src_stat_updated, &st) => st,
        other => {
            let _ = sys.close_fd(dst_fd);
            let _ = sys.close_fd(sfd);
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    other.err(),
                    b"cannot copy onto the input inode",
                ),
            );
            return Err(());
        }
    };
    let mut data_copy = params.data_copy_required;
    let mut reflink_status = if params.reflink == ReflinkMode::Never {
        "no"
    } else {
        "unknown"
    };
    let mut offload_status =
        if params.reflink == ReflinkMode::Never || params.sparse == SparseMode::Always {
            "avoided"
        } else {
            "unknown"
        };
    let mut sparse_status = "unknown";

    if data_copy && params.reflink != ReflinkMode::Never {
        match sys.ficlone_fd(dst_fd, sfd) {
            Ok(()) => {
                data_copy = false;
                reflink_status = "yes";
            }
            Err(errno) => {
                if params.reflink == ReflinkMode::Always || errno == 5 {
                    let _ = sys.close_fd(dst_fd);
                    let _ = sys.close_fd(sfd);
                    let mut msg = Vec::from(&b"failed to clone "[..]);
                    push_bytes!(
                        msg,
                        &quote_shell_escape_always(dst, locale),
                        b" from ",
                        &quote_shell_escape_always(src, locale)
                    );
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    if new_dst {
                        let _ = sys.unlink(dst);
                    }
                    return Err(());
                }
                reflink_status = "no";
            }
        }
    }

    let mut dst_mode_now = dst_stat.st_mode;
    if extra_perm && (dst_mode_now & 0o200) == 0 {
        let temp_m = (dst_mode_now & 0o7777) | 0o200;
        if sys.chmod_path(dst, temp_m).is_ok() {
            dst_mode_now = temp_m;
        }
    }

    let dst_is_reg = (dst_mode_now & 0o170000) == 0o100000;
    if data_copy {
        if dst_is_reg && let Err(e) = sys.ftruncate_fd(dst_fd, 0) {
            let _ = sys.close_fd(dst_fd);
            let _ = sys.close_fd(sfd);
            emit_stderr(
                sys,
                &format_error(program_name, Some(e), b"cannot truncate destination"),
            );
            return Err(());
        }
        let sparse_always = dst_is_reg && params.sparse == SparseMode::Always;
        if sparse_always {
            sparse_status = "zeros";
        } else if params.sparse == SparseMode::Never {
            sparse_status = "no";
        }
        let copy_res: Result<(), i32> = {
            const SEEK_DATA: i32 = 3;
            const SEEK_HOLE: i32 = 4;
            const ENXIO: i32 = 6;

            enum SeekPlan {
                AllHole(i64),
                Extents {
                    file_size: i64,
                    first_data: i64,
                    first_hole: Option<i64>,
                },
                Plain {
                    sparse_fallback: bool,
                },
            }

            let mut buf = [0u8; 65536];
            let src_maybe_sparse = dst_is_reg && params.sparse != SparseMode::Never && {
                let st = &src_stat_updated;
                (st.st_mode & 0o170000) == 0o100000
                    && st.st_size > 0
                    && (st.st_blocks as i64) < st.st_size / 512
            };

            let seek_plan = if src_maybe_sparse {
                let st = &src_stat_updated;
                let file_size = st.st_size;
                match sys.lseek_whence(sfd, 0, SEEK_DATA) {
                    Err(ENXIO) => SeekPlan::AllHole(file_size),
                    Ok(0) => match sys.lseek_whence(sfd, 0, SEEK_HOLE) {
                        Ok(h) if h < file_size => SeekPlan::Extents {
                            file_size,
                            first_data: 0,
                            first_hole: Some(h),
                        },
                        _ => {
                            let _ = sys.lseek_set(sfd, 0);
                            SeekPlan::Plain {
                                sparse_fallback: sparse_always,
                            }
                        }
                    },
                    Ok(d) if d > 0 => SeekPlan::Extents {
                        file_size,
                        first_data: d,
                        first_hole: None,
                    },
                    _ => {
                        let _ = sys.lseek_set(sfd, 0);
                        SeekPlan::Plain {
                            sparse_fallback: dst_is_reg
                                && (sparse_always || params.sparse == SparseMode::Auto),
                        }
                    }
                }
            } else {
                SeekPlan::Plain {
                    sparse_fallback: sparse_always,
                }
            };

            match seek_plan {
                SeekPlan::AllHole(file_size) => {
                    sparse_status = if sparse_always {
                        "SEEK_HOLE + zeros"
                    } else {
                        "SEEK_HOLE"
                    };
                    sys.ftruncate_fd(dst_fd, file_size)
                }
                SeekPlan::Extents {
                    file_size,
                    first_data,
                    mut first_hole,
                } => {
                    sparse_status = if sparse_always {
                        "SEEK_HOLE + zeros"
                    } else {
                        "SEEK_HOLE"
                    };
                    let mut res = Ok(());
                    let mut data_off = first_data;
                    let mut last_written_end = 0i64;
                    let mut effective_size = file_size;
                    let mut saw_eof_early = false;
                    loop {
                        if data_off >= file_size {
                            break;
                        }
                        let hole_off = match first_hole.take() {
                            Some(h) => h,
                            None => match sys.lseek_whence(sfd, data_off, SEEK_HOLE) {
                                Ok(h) if h > data_off => h.min(file_size),
                                _ => file_size,
                            },
                        };
                        if let Err(e) = sys
                            .lseek_set(sfd, data_off)
                            .and_then(|_| sys.lseek_set(dst_fd, data_off))
                        {
                            res = Err(e);
                            break;
                        }
                        let mut cur_off = data_off;
                        let mut eof_early = false;
                        while cur_off < hole_off {
                            let want = ((hole_off - cur_off) as usize).min(buf.len());
                            match sys.read_fd(sfd, &mut buf[..want]) {
                                Ok(0) => {
                                    eof_early = true;
                                    break;
                                }
                                Ok(n) => {
                                    let wr = if sparse_always {
                                        write_sparse_chunked(
                                            dst_fd,
                                            &buf[..n],
                                            cur_off as u64,
                                            false,
                                            sys,
                                        )
                                    } else {
                                        sys.write_fd(dst_fd, &buf[..n])
                                    };
                                    if let Err(e) = wr {
                                        res = Err(e);
                                        break;
                                    }
                                    cur_off += n as i64;
                                    last_written_end = cur_off;
                                }
                                Err(e) => {
                                    res = Err(e);
                                    break;
                                }
                            }
                        }
                        if res.is_err() {
                            break;
                        }
                        if eof_early {
                            saw_eof_early = true;
                            effective_size = cur_off;
                            break;
                        }
                        if hole_off >= file_size {
                            break;
                        }
                        match sys.lseek_whence(sfd, hole_off, SEEK_DATA) {
                            Ok(next_data) => data_off = next_data,
                            Err(ENXIO) => break,
                            Err(e) => {
                                res = Err(e);
                                break;
                            }
                        }
                    }
                    if res.is_ok()
                        && !saw_eof_early
                        && (sparse_always || last_written_end < effective_size)
                    {
                        res = sys.ftruncate_fd(dst_fd, effective_size);
                    }
                    if res.is_ok() && !saw_eof_early && last_written_end >= file_size {
                        if let Err(e) = sys
                            .lseek_set(sfd, file_size)
                            .and_then(|_| sys.lseek_set(dst_fd, file_size))
                        {
                            res = Err(e);
                        } else {
                            let mut total = file_size as u64;
                            loop {
                                match sys.read_fd(sfd, &mut buf) {
                                    Ok(0) => {
                                        if sparse_always && total > file_size as u64 {
                                            if let Err(e) = sys.ftruncate_fd(dst_fd, total as i64) {
                                                res = Err(e);
                                            }
                                        }
                                        break;
                                    }
                                    Ok(n) => {
                                        let wr = if sparse_always {
                                            write_sparse_chunked(
                                                dst_fd,
                                                &buf[..n],
                                                total,
                                                false,
                                                sys,
                                            )
                                        } else {
                                            sys.write_fd(dst_fd, &buf[..n])
                                        };
                                        if let Err(e) = wr {
                                            res = Err(e);
                                            break;
                                        }
                                        total += n as u64;
                                    }
                                    Err(e) => {
                                        res = Err(e);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    res
                }
                SeekPlan::Plain { sparse_fallback } => {
                    let _ = sys.lseek_set(sfd, 0);
                    let mut total = 0u64;
                    let mut res = Ok(());
                    let mut done = false;
                    let src_is_reg = (src_stat_updated.st_mode & 0o170000) == 0o100000;
                    if !sparse_fallback
                        && dst_is_reg
                        && src_is_reg
                        && params.reflink != ReflinkMode::Never
                        && src_stat_updated.st_size > 0
                    {
                        loop {
                            match sys.copy_file_range_fd(sfd, dst_fd, 1 << 30) {
                                Ok(0) => {
                                    if total > 0 {
                                        done = true;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    offload_status = "yes";
                                    total += n as u64;
                                }
                                // EPERM=1, EBADF=9, EXDEV=18, EINVAL=22, ENOSYS=38, EOPNOTSUPP=95
                                Err(e) if matches!(e, 1 | 9 | 18 | 22 | 38 | 95) => {
                                    if total == 0 {
                                        offload_status = "no";
                                    }
                                    break;
                                }
                                Err(e) => {
                                    res = Err(e);
                                    done = true;
                                    break;
                                }
                            }
                        }
                    }
                    while !done {
                        match sys.read_fd(sfd, &mut buf) {
                            Ok(0) => {
                                if sparse_fallback && total > 0 {
                                    if let Err(e) = sys.ftruncate_fd(dst_fd, total as i64) {
                                        res = Err(e);
                                    }
                                }
                                break;
                            }
                            Ok(n) => {
                                let wr = if sparse_fallback {
                                    write_sparse_chunked(dst_fd, &buf[..n], total, false, sys)
                                } else {
                                    sys.write_fd(dst_fd, &buf[..n])
                                };
                                if let Err(e) = wr {
                                    res = Err(e);
                                    break;
                                }
                                total += n as u64;
                            }
                            Err(e) => {
                                res = Err(e);
                                break;
                            }
                        }
                    }
                    res
                }
            }
        };

        if let Err(errno) = copy_res {
            let _ = sys.close_fd(dst_fd);
            let _ = sys.close_fd(sfd);
            let mut msg = Vec::from(&b"error writing "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return Err(());
        }
    }

    if let Err(errno) = sys.close_fd(dst_fd) {
        let _ = sys.close_fd(sfd);
        let mut msg = Vec::from(&b"failed to close "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return Err(());
    }
    {
        if let Err(errno) = sys.close_fd(sfd) {
            let mut msg = Vec::from(&b"failed to close "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(src, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return Err(());
        }
    }

    if params.debug && params.data_copy_required {
        let dbg = format!(
            "copy offload: {offload_status}, reflink: {reflink_status}, sparse detection: {sparse_status}\n"
        );
        verbose_lines.extend_from_slice(dbg.as_bytes());
    }

    Ok(CopyRegResult {
        new_dst,
        dst_mode_now,
        src_stat_updated,
    })
}

pub fn remove_tree(path: &[u8], sys: &mut Files) -> Result<(), i32> {
    let root_st = sys.stat(path, false)?;
    if (root_st.st_mode & 0o170000) != 0o040000 {
        return sys.unlink(path);
    }
    // Iterative post-order directory removal with `d_type` leaf fast-path and `(dev, ino)` cycle guard.
    let mut stack: Vec<(Vec<u8>, (u64, u64), bool)> =
        alloc::vec![(path.to_vec(), (root_st.st_dev, root_st.st_ino), false)];
    let mut active_ancestors: Vec<(u64, u64)> = Vec::new();
    while let Some((cur, dev_ino, expanded)) = stack.pop() {
        if expanded {
            active_ancestors.pop();
            sys.rmdir(&cur)?;
            continue;
        }
        if active_ancestors.contains(&dev_ino) {
            return Err(40); // ELOOP
        }
        let entries = sys.read_dir(&cur)?;
        active_ancestors.push(dev_ino);
        stack.push((cur.clone(), dev_ino, true));
        for (name, dt) in entries.into_iter().rev() {
            if name == b"." || name == b".." {
                continue;
            }
            let child = join_path(&cur, &name);
            // DT_UNKNOWN == 0, DT_DIR == 4
            if dt != 0 && dt != 4 {
                sys.unlink(&child)?;
            } else {
                let cst = sys.stat(&child, false)?;
                if (cst.st_mode & 0o170000) == 0o040000 {
                    stack.push((child, (cst.st_dev, cst.st_ino), false));
                } else {
                    sys.unlink(&child)?;
                }
            }
        }
    }
    Ok(())
}

pub fn check_missing_operands(
    operands: &[&[u8]],
    target_directory: Option<&[u8]>,
    no_target_directory: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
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
            Ok(st) if (st.st_mode & 0o170000) == 0o040000 => return Ok((true, tdir.to_vec())),
            Ok(_) => {
                let mut msg = Vec::from(&b"target directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(tdir, locale));
                emit_stderr(sys, &format_error(program_name, Some(20), &msg));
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
    let last_stat = sys.stat(last, true);
    let last_is_dir = matches!(last_stat, Ok(ref st) if (st.st_mode & 0o170000) == 0o040000);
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
        let errno = match last_stat {
            Ok(_) => 20,
            Err(e) => e,
        };
        let mut msg = Vec::from(&b"target "[..]);
        msg.extend_from_slice(&quote_shell_escape_always(last, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return Err(());
    }
    Ok((last_is_dir, last.to_vec()))
}

pub fn target_path_for(src: &[u8], dst_arg: &[u8], dst_is_dir: bool, parents: bool) -> Vec<u8> {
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

pub fn created_key(dst: &[u8], st: &FileStat) -> (u64, u64, Vec<u8>) {
    (
        st.st_dev,
        st.st_ino,
        base_name(strip_trailing_slashes_slice(dst)).to_vec(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn check_not_just_created(
    dst_st: &FileStat,
    dst: &[u8],
    src: &[u8],
    created: &BTreeSet<(u64, u64, Vec<u8>)>,
    btype: BackupType,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    if (dst_st.st_mode & 0o170000) != 0o040000
        && created.contains(&created_key(dst, dst_st))
        && !will_make_numbered_backup(dst, btype, sys)
    {
        let mut msg = Vec::from(&b"will not overwrite just-created "[..]);
        push_bytes!(
            msg,
            &quote_shell_escape_always(dst, locale),
            b" with ",
            &quote_shell_escape_always(src, locale)
        );
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }
    true
}

pub fn check_not_just_created_symlink(
    dst: &[u8],
    src: &[u8],
    created: &BTreeSet<(u64, u64, Vec<u8>)>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    if let Ok(lst) = sys.stat(dst, false) {
        if (lst.st_mode & 0o170000) == 0o120000 && created.contains(&created_key(dst, &lst)) {
            let mut msg = Vec::from(&b"will not copy "[..]);
            push_bytes!(
                msg,
                &quote_shell_escape_always(src, locale),
                b" through just-created symlink ",
                &quote_shell_escape_always(dst, locale)
            );
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return false;
        }
    }
    true
}

pub fn record_just_created(created: &mut BTreeSet<(u64, u64, Vec<u8>)>, dst: &[u8], sys: &Files) {
    if let Ok(st) = sys.stat(dst, false) {
        created.insert(created_key(dst, &st));
    }
}

pub fn check_backup_not_src(
    src: &[u8],
    src_st: &FileStat,
    dst: &[u8],
    btype: BackupType,
    suffix: &[u8],
    move_mode: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    if btype == BackupType::None || will_make_numbered_backup(dst, btype, sys) {
        return true;
    }
    let srcbase = base_name(strip_trailing_slashes_slice(src));
    if srcbase == b"." || srcbase == b".." {
        return true;
    }
    if let Some(bkp) = find_backup_path(dst, BackupType::Simple, suffix, sys) {
        if let Ok(bst) = sys.stat(&bkp, false) {
            if bst.st_dev == src_st.st_dev && bst.st_ino == src_st.st_ino {
                let mut msg = Vec::from(&b"backing up "[..]);
                push_bytes!(
                    msg,
                    &quote_shell_escape_always(dst, locale),
                    b" might destroy source;  ",
                    &quote_shell_escape_always(src, locale),
                    if move_mode {
                        b" not moved".as_slice()
                    } else {
                        b" not copied"
                    }
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return false;
            }
        }
    }
    true
}

fn split_parent_and_base(p: &[u8]) -> (&[u8], &[u8]) {
    let clean = strip_trailing_slashes_slice(p);
    if clean == b"/" {
        return (b"/", b"/");
    }
    if let Some(pos) = clean.iter().rposition(|&b| b == b'/') {
        let dir = if pos == 0 { &b"/"[..] } else { &clean[..pos] };
        (dir, &clean[pos + 1..])
    } else {
        (b".", clean)
    }
}

pub fn same_dir_entry(a: &[u8], b: &[u8], sys: &Files) -> bool {
    let (da, ba) = split_parent_and_base(a);
    let (db, bb) = split_parent_and_base(b);
    if ba != bb {
        return false;
    }
    match (sys.stat(da, true), sys.stat(db, true)) {
        (Ok(sa), Ok(sb)) => sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino,
        _ => false,
    }
}

pub struct SameFileOpts {
    pub dereference: DerefMode,
    pub backup_type: BackupType,
    pub move_mode: bool,
    pub hard_link: bool,
    pub symbolic_link: bool,
    pub unlink_dest_before_opening: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn same_file_ok(
    src: &[u8],
    src_st: &FileStat,
    dst: &[u8],
    dst_st: &FileStat,
    opts: &SameFileOpts,
    sys: &Files,
) -> (bool /*ok*/, bool /*return_now*/) {
    let is_lnk = |st: &FileStat| (st.st_mode & 0o170000) == 0o120000;
    let same = check_same_file(src_st, dst_st);

    if same && opts.hard_link {
        return (true, true);
    }

    let tmp_src_storage: FileStat;
    let tmp_dst_storage: FileStat;
    let src_sb_link: &FileStat;
    let dst_sb_link: &FileStat;
    let same_link: bool;

    if opts.dereference == DerefMode::Never {
        same_link = same;
        if is_lnk(src_st) && is_lnk(dst_st) {
            let sn = same_dir_entry(src, dst, sys);
            if !sn {
                if opts.backup_type != BackupType::None {
                    return (true, false);
                }
                if same_link {
                    return (!opts.move_mode, true);
                }
            }
            return (!sn, false);
        }
        src_sb_link = src_st;
        dst_sb_link = dst_st;
    } else {
        if !same {
            return (true, false);
        }
        let Ok(td) = sys.stat(dst, false) else {
            return (true, false);
        };
        let Ok(ts) = sys.stat(src, false) else {
            return (true, false);
        };
        tmp_dst_storage = td;
        tmp_src_storage = ts;
        src_sb_link = &tmp_src_storage;
        dst_sb_link = &tmp_dst_storage;
        same_link = check_same_file(src_sb_link, dst_sb_link);

        if is_lnk(src_sb_link) && is_lnk(dst_sb_link) && opts.unlink_dest_before_opening {
            return (true, false);
        }
    }

    if opts.backup_type != BackupType::None {
        if !same_link {
            if !opts.move_mode
                && opts.dereference != DerefMode::Never
                && is_lnk(src_sb_link)
                && !is_lnk(dst_sb_link)
            {
                return (false, false);
            }
            return (true, false);
        }
        return (!same_dir_entry(src, dst, sys), false);
    }

    if opts.move_mode || opts.unlink_dest_before_opening {
        if is_lnk(dst_sb_link) {
            return (true, false);
        }
        if same_link && dst_sb_link.st_nlink > 1 && !same_dir_entry(src, dst, sys) {
            return (!opts.move_mode, false);
        }
    }

    if !is_lnk(src_sb_link) && !is_lnk(dst_sb_link) {
        if !check_same_file(src_sb_link, dst_sb_link) {
            return (true, false);
        }
        if opts.hard_link {
            return (true, true);
        }
    }

    if opts.move_mode && is_lnk(src_st) && dst_sb_link.st_nlink > 1 {
        if let Ok(abs_src) = canonicalize_path(src, CanMode::Existing, false, &sys.paths()) {
            return (!same_dir_entry(&abs_src, dst, sys), false);
        }
    }

    if opts.symbolic_link && is_lnk(dst_sb_link) {
        return (true, false);
    }

    if opts.dereference == DerefMode::Never {
        let tmp_src = if !is_lnk(src_sb_link) {
            src_sb_link.clone()
        } else if let Ok(s) = sys.stat(src, true) {
            s
        } else {
            return (true, false);
        };
        let tmp_dst = if !is_lnk(dst_sb_link) {
            dst_sb_link.clone()
        } else if let Ok(s) = sys.stat(dst, true) {
            s
        } else {
            return (true, false);
        };
        if !check_same_file(&tmp_src, &tmp_dst) {
            return (true, false);
        }
        if opts.hard_link {
            return (true, !is_lnk(dst_sb_link));
        }
    }

    (false, false)
}

pub fn format_mode_rwx(mode: u32) -> [u8; 9] {
    let mut b = [b'-'; 9];
    if mode & 0o400 != 0 {
        b[0] = b'r';
    }
    if mode & 0o200 != 0 {
        b[1] = b'w';
    }
    if mode & 0o100 != 0 {
        b[2] = if mode & 0o4000 != 0 { b's' } else { b'x' };
    } else if mode & 0o4000 != 0 {
        b[2] = b'S';
    }
    if mode & 0o040 != 0 {
        b[3] = b'r';
    }
    if mode & 0o020 != 0 {
        b[4] = b'w';
    }
    if mode & 0o010 != 0 {
        b[5] = if mode & 0o2000 != 0 { b's' } else { b'x' };
    } else if mode & 0o2000 != 0 {
        b[5] = b'S';
    }
    if mode & 0o004 != 0 {
        b[6] = b'r';
    }
    if mode & 0o002 != 0 {
        b[7] = b'w';
    }
    if mode & 0o001 != 0 {
        b[8] = if mode & 0o1000 != 0 { b't' } else { b'x' };
    } else if mode & 0o1000 != 0 {
        b[8] = b'T';
    }
    b
}

pub fn is_writable_dest(dst: &[u8], dst_st: &FileStat, sys: &Files) -> bool {
    (dst_st.st_mode & 0o170000) == 0o120000 || sys.geteuid() == 0 || sys.euidaccess(dst, 2).is_ok()
}

pub fn prompt_overwrite(
    dst: &[u8],
    dst_st: &FileStat,
    move_mode: bool,
    unlink_dest: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    let prog = rustbox_core::diag::short_program_name(program_name);
    let quoted = quote_shell_escape_always(dst, locale);
    let mut msg = Vec::from(prog);
    if !is_writable_dest(dst, dst_st, sys) {
        let bits = dst_st.st_mode & 0o7777;
        let rwx = format_mode_rwx(dst_st.st_mode);
        let rwx_str = core::str::from_utf8(&rwx).unwrap_or("---------");
        if move_mode || unlink_dest {
            push_bytes!(
                msg,
                b": replace ",
                &quoted,
                format!(", overriding mode {bits:04o} ({rwx_str})? ").as_bytes()
            );
        } else {
            push_bytes!(
                msg,
                b": unwritable ",
                &quoted,
                format!(" (mode {bits:04o}, {rwx_str}); try anyway? ").as_bytes()
            );
        }
    } else {
        push_bytes!(msg, b": overwrite ", &quoted, b"? ");
    }
    emit_stderr(sys, &msg);
    read_yesno(sys)
}

pub fn copy_attr_and_mode(
    src: &[u8],
    src_st: &FileStat,
    dst: &[u8],
    new_dst: bool,
    omitted_permissions: u32,
    extra_permissions: bool,
    dst_mode_now: u32,
    umask: u32,
    follow: bool,
    preserve_ownership: bool,
    preserve_timestamps: bool,
    preserve_mode: bool,
    explicit_no_preserve_mode: bool,
    preserve_xattr: bool,
    require_preserve_xattr: bool,
    require_preserve: bool,
    move_mode: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
) -> bool {
    let is_symlink = (src_st.st_mode & 0o170000) == 0o120000;
    let is_dir = (src_st.st_mode & 0o170000) == 0o040000;
    let mut ok = true;

    if preserve_timestamps {
        if let Err(errno) = sys.utimensat_path(
            None,
            Some(dst),
            Some([
                (src_st.st_atime, src_st.st_atime_nsec),
                (src_st.st_mtime, src_st.st_mtime_nsec),
            ]),
            is_symlink,
        ) {
            let mut msg = Vec::from(&b"preserving times for "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            if require_preserve {
                return false;
            }
        }
    }

    let mut effective_mode = src_st.st_mode;
    if !is_symlink && preserve_ownership {
        let need_chown = new_dst
            || sys.stat(dst, false).map_or(true, |ds| {
                ds.st_uid != src_st.st_uid || ds.st_gid != src_st.st_gid
            });
        if need_chown {
            match sys.chown_path(dst, Some(src_st.st_uid), Some(src_st.st_gid), true) {
                Ok(()) => {}
                Err(errno) => {
                    let chown_priv = sys.geteuid() == 0;
                    if chown_priv || !matches!(errno, 1 | 13 | 22) {
                        let mut msg = Vec::from(&b"failed to preserve ownership for "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        if require_preserve {
                            return false;
                        }
                    } else {
                        let _ = sys.chown_path(dst, None, Some(src_st.st_gid), true);
                        effective_mode &= !0o7000;
                    }
                }
            }
        }
    } else if is_symlink && preserve_ownership {
        if let Err(errno) = sys.chown_path(dst, Some(src_st.st_uid), Some(src_st.st_gid), false) {
            let chown_priv = sys.geteuid() == 0;
            if chown_priv || !matches!(errno, 1 | 13 | 22) {
                let mut msg = Vec::from(&b"failed to preserve ownership for "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                if require_preserve {
                    return false;
                }
            }
        }
    }

    if preserve_xattr
        && copy_xattrs(
            src,
            dst,
            follow,
            require_preserve_xattr,
            program_name,
            locale,
            sys,
        )
        .is_err()
        && require_preserve_xattr
        && !move_mode
    {
        return false;
    }

    if is_symlink {
        return ok;
    }

    if preserve_mode || move_mode {
        // Copy POSIX ACL xattrs explicitly so mode + ACL stay aligned even without --preserve=xattr.
        for acl_attr in [
            &b"system.posix_acl_access"[..],
            &b"system.posix_acl_default"[..],
        ] {
            if acl_attr == b"system.posix_acl_default" && !is_dir {
                continue;
            }
            match sys.xattr_get(src, acl_attr, follow) {
                Ok(val) => {
                    if let Err(errno) = sys.xattr_set(dst, acl_attr, &val, 0, true) {
                        if !matches!(errno, 38 | 95 | 61) && require_preserve {
                            let mut msg = Vec::from(&b"preserving permissions for "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
                            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                            return false;
                        }
                    }
                }
                Err(_) if !new_dst => {
                    let _ = sys.xattr_remove(dst, acl_attr, true);
                }
                Err(_) => {}
            }
        }
        if let Err(errno) = sys.chmod_path(dst, effective_mode & 0o7777) {
            let mut msg = Vec::from(&b"preserving permissions for "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(dst, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            if require_preserve {
                return false;
            }
            ok = false;
        }
    } else if explicit_no_preserve_mode && new_dst {
        let ftype = src_st.st_mode & 0o170000;
        let mut def = if matches!(ftype, 0o040000 | 0o140000) {
            0o777
        } else {
            0o666
        };
        if is_dir {
            def |= dst_mode_now & 0o2000;
        }
        let _ = sys.chmod_path(dst, def & !umask);
    } else {
        let mut restore = false;
        let mut cur_mode = dst_mode_now;
        let om = omitted_permissions & !umask;
        if om != 0 {
            if let Ok(ds) = sys.stat(dst, false) {
                cur_mode = ds.st_mode;
                if (om & !cur_mode) != 0 {
                    restore = true;
                }
            }
        }
        if restore || extra_permissions {
            let target_m = ((src_st.st_mode & 0o7777) & !umask) | (cur_mode & om);
            let _ = sys.chmod_path(dst, target_m);
        }
    }

    ok
}

pub fn copy_xattrs(
    src: &[u8],
    dst: &[u8],
    follow: bool,
    required: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Files,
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
        if name.is_empty()
            || name == b"security.selinux"
            || name == b"system.posix_acl_access"
            || name == b"system.posix_acl_default"
        {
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
