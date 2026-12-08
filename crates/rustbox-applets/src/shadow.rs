// SPDX-License-Identifier: BSD-3-Clause

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rustbox_core::crypt_sha::{crypt_md5, crypt_sha256, crypt_sha512, verify_crypt};
use rustbox_core::diag::append_strerror;
use rustbox_core::procps_shadow::{
    subid_next_start, unix_sec_to_epoch_days, validate_crypt_password_hash,
};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_sys::{AT_FDCWD, Sys};

use crate::common::{emit_stderr, finish_stdout, write_stdout_checked};
use crate::shadow_catalog::{CatalogReply, lookup_help, lookup_version};

const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const FAILLOG_REC_SIZE: usize = 32;
const LASTLOG_REC_SIZE: usize = 292;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CryptMethod {
    None,
    Md5,
    Sha256,
    Sha512,
}

fn normalize_shadow_name(program_name: &[u8]) -> &[u8] {
    let base = program_name.rsplit(|&b| b == b'/').next().unwrap_or(program_name);
    base.strip_prefix(b"shadow-").unwrap_or(base)
}

fn emit_catalog(sys: &mut dyn Sys, prog: &[u8], rep: CatalogReply) -> i32 {
    if !rep.stdout.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, rep.stdout, 1) {
            return c;
        }
    }
    if !rep.stderr.is_empty() {
        emit_stderr(sys, rep.stderr);
    }
    finish_stdout(sys, prog, rep.status, 1)
}

fn check_help_or_version(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> Option<i32> {
    for &a in args {
        if a == b"--" {
            break;
        }
        if a == b"--help" || (a == b"-h" && !matches!(prog, b"chage" | b"lastlog" | b"pwck" | b"grpck")) {
            if let Some(rep) = lookup_help(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
        if a == b"--version" {
            if let Some(rep) = lookup_version(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
    }
    None
}

fn check_help_or_version_full(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> Option<i32> {
    for &a in args {
        if a == b"--" {
            break;
        }
        if a == b"--help" || a == b"-h" {
            if let Some(rep) = lookup_help(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
        if a == b"--version" {
            if let Some(rep) = lookup_version(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
    }
    None
}

fn join_prefix(prefix: Option<&[u8]>, rel: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(p) = prefix {
        if !p.is_empty() {
            out.extend_from_slice(p);
            if !p.ends_with(b"/") {
                out.push(b'/');
            }
            out.extend_from_slice(rel.strip_prefix(b"/").unwrap_or(rel));
            return out;
        }
    }
    if !rel.starts_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(rel);
    out
}

static SHADOW_TMP_CTR: AtomicU64 = AtomicU64::new(1);

fn make_private_stage_path(sys: &mut dyn Sys, target: &[u8]) -> Vec<u8> {
    let seq = SHADOW_TMP_CTR.fetch_add(1, Ordering::Relaxed);
    let pid = sys.getpid();
    let mut rnd = [0u8; 4];
    let r = if sys.getrandom(&mut rnd).is_ok() {
        u32::from_le_bytes(rnd)
    } else {
        (seq as u32).wrapping_mul(2_654_435_761)
    };
    let mut out = target.to_vec();
    out.extend_from_slice(format!(".rbtmp.{pid}.{seq}.{r:08x}").as_bytes());
    out
}

fn write_atomic_private(
    sys: &mut dyn Sys,
    path: &[u8],
    data: &[u8],
    mode: u32,
    preserve_owner: Option<(u32, u32)>,
) -> bool {
    let mut fd_opt: Option<(i32, Vec<u8>)> = None;
    for _ in 0..32 {
        let tmp = make_private_stage_path(sys, path);
        match sys.open_create_mode(&tmp, mode & 0o7777, false, true) {
            Ok(fd) => {
                fd_opt = Some((fd, tmp));
                break;
            }
            Err(17) => continue,
            Err(_) => return false,
        }
    }
    let Some((fd, tmp)) = fd_opt else {
        return false;
    };
    if let Some((u, g)) = preserve_owner {
        if sys.geteuid() == 0 {
            if let Err(e) = sys.fchown_fd(fd, Some(u), Some(g)) {
                if e != 38 {
                    let _ = sys.close_fd(fd);
                    let _ = sys.unlink(&tmp);
                    return false;
                }
            }
        }
    }
    if sys.fchmod_fd(fd, mode & 0o7777).is_err() {
        let _ = sys.close_fd(fd);
        let _ = sys.unlink(&tmp);
        return false;
    }
    if sys.write_fd(fd, data).is_err() {
        let _ = sys.close_fd(fd);
        let _ = sys.unlink(&tmp);
        return false;
    }
    if let Err(e) = sys.fsync_fd(fd, false) {
        if !matches!(e, 9 | 22 | 30 | 38 | 95) {
            let _ = sys.close_fd(fd);
            let _ = sys.unlink(&tmp);
            return false;
        }
    }
    if sys.close_fd(fd).is_err() {
        let _ = sys.unlink(&tmp);
        return false;
    }
    if sys.rename_noreplace(&tmp, path, false).is_err() {
        let _ = sys.unlink(&tmp);
        return false;
    }
    true
}

struct PwdLockGuard {
    fd: Option<i32>,
}

fn acquire_pwd_lock(sys: &mut dyn Sys, prefix: Option<&[u8]>) -> Option<PwdLockGuard> {
    let lock_path = join_prefix(prefix, b"etc/.pwd.lock");
    match sys.open_create_mode(&lock_path, 0o600, false, false) {
        Ok(fd) => {
            if sys.flock_exclusive(fd).is_err() {
                let _ = sys.close_fd(fd);
                return None;
            }
            Some(PwdLockGuard { fd: Some(fd) })
        }
        Err(_) => {
            // Fall back unlocked only if /etc itself is absent (e.g. non-existent parent)
            None
        }
    }
}

fn release_pwd_lock(sys: &mut dyn Sys, guard: PwdLockGuard) {
    if let Some(fd) = guard.fd {
        let _ = sys.close_fd(fd);
    }
}

fn read_file_nofollow(sys: &mut dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    if let Ok(st) = sys.stat(path, false) {
        if (st.mode & 0o170000) == 0o120000 {
            return Err(40); // ELOOP
        }
    }
    match sys.open_at_nofollow(rustbox_sys::AT_FDCWD, path, false) {
        Ok(fd) => {
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match sys.read_fd(fd, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(4) => continue,
                    Err(e) => {
                        let _ = sys.close_fd(fd);
                        return Err(e);
                    }
                }
            }
            let _ = sys.close_fd(fd);
            Ok(out)
        }
        Err(38) => sys.read_file(path),
        Err(e) => Err(e),
    }
}

pub(crate) fn write_file_atomic_safe(
    sys: &mut dyn Sys,
    path: &[u8],
    new_bytes: &[u8],
    mode: u32,
) -> bool {
    let owner = match sys.stat(path, false) {
        Ok(st) => {
            if (st.mode & 0o170000) == 0o120000 {
                return false;
            }
            Some((st.uid, st.gid))
        }
        Err(2) => None,
        Err(_) => return false,
    };
    write_atomic_private(sys, path, new_bytes, mode, owner)
}

/// Acquires `/etc/.pwd.lock`, re-reads `/etc/passwd` without following symlinks,
/// updates only `field_idx` (0-based colon field) for `target_name` while preserving
/// all comments and untouched lines verbatim, atomically persists the result, and
/// releases the lock.
pub(crate) fn update_passwd_entry_locked(
    sys: &mut dyn Sys,
    target_name: &[u8],
    field_idx: usize,
    new_val: &[u8],
) -> bool {
    let lock_fd = match sys.open_create_mode(b"/etc/.pwd.lock", 0o600, false, false) {
        Ok(fd) => {
            if let Err(e) = sys.flock_exclusive(fd) {
                let _ = sys.close_fd(fd);
                if e != 38 {
                    return false;
                }
                None
            } else {
                Some(fd)
            }
        }
        Err(38) => None,
        Err(_) => return false,
    };
    let ok = (|| -> bool {
        let Ok(passwd_bytes) = read_file_nofollow(sys, b"/etc/passwd") else {
            return false;
        };
        let mut found = false;
        let mut updated = Vec::with_capacity(passwd_bytes.len() + new_val.len() + 4);
        for (line_idx, line) in passwd_bytes.split(|&b| b == b'\n').enumerate() {
            if line_idx > 0 {
                updated.push(b'\n');
            }
            let raw_line = line.strip_suffix(b"\r").unwrap_or(line);
            if !raw_line.is_empty() && !raw_line.starts_with(b"#") {
                let mut fields: Vec<&[u8]> = raw_line.split(|&b| b == b':').collect();
                if fields.len() >= 7 && fields[0] == target_name && field_idx < fields.len() {
                    fields[field_idx] = new_val;
                    for (fi, fld) in fields.iter().enumerate() {
                        if fi > 0 {
                            updated.push(b':');
                        }
                        updated.extend_from_slice(fld);
                    }
                    if line.ends_with(b"\r") {
                        updated.push(b'\r');
                    }
                    found = true;
                    continue;
                }
            }
            updated.extend_from_slice(line);
        }
        if !found {
            return false;
        }
        write_file_atomic_safe(sys, b"/etc/passwd", &updated, 0o644)
    })();
    if let Some(fd) = lock_fd {
        let _ = sys.close_fd(fd);
    }
    ok
}

fn write_file_with_backup(sys: &mut dyn Sys, path: &[u8], new_bytes: &[u8], mode: u32) -> bool {
    let owner = match sys.stat(path, false) {
        Ok(st) => {
            if (st.mode & 0o170000) == 0o120000 {
                return false;
            }
            Some((st.uid, st.gid))
        }
        Err(2) => None,
        Err(_) => return false,
    };
    if let Ok(old_bytes) = read_file_nofollow(sys, path) {
        let mut bak = path.to_vec();
        bak.push(b'-');
        if !write_atomic_private(sys, &bak, &old_bytes, mode, owner) {
            return false;
        }
    }
    write_atomic_private(sys, path, new_bytes, mode, owner)
}

fn write_paired_databases(
    sys: &mut dyn Sys,
    prefix: Option<&[u8]>,
    updates: &[(&[u8], Vec<u8>, u32)],
) -> bool {
    let lock = acquire_pwd_lock(sys, prefix);
    let mut snapshots: Vec<(Vec<u8>, Option<Vec<u8>>, u32)> = Vec::with_capacity(updates.len());
    for (p, _, m) in updates {
        let prev = sys.read_file(p).ok();
        snapshots.push((p.to_vec(), prev, *m));
    }
    for (idx, (p, data, m)) in updates.iter().enumerate() {
        if !write_file_with_backup(sys, p, data, *m) {
            // Roll back any earlier updated files in reverse order
            for prev_idx in (0..idx).rev() {
                let (ref rp, ref rdata, rm) = snapshots[prev_idx];
                match rdata {
                    Some(bytes) => {
                        let _ = write_atomic_private(sys, rp, bytes, rm, None);
                    }
                    None => {
                        let _ = sys.unlink(rp);
                    }
                }
            }
            if let Some(g) = lock {
                release_pwd_lock(sys, g);
            }
            return false;
        }
    }
    if let Some(g) = lock {
        release_pwd_lock(sys, g);
    }
    true
}

fn write_raw_file(sys: &mut dyn Sys, path: &[u8], data: &[u8], mode: u32) -> bool {
    let owner = match sys.stat(path, false) {
        Ok(st) => Some((st.uid, st.gid)),
        Err(2) => None,
        Err(_) => return false,
    };
    write_atomic_private(sys, path, data, mode, owner)
}

fn parse_u32_bytes(s: &[u8]) -> Option<u32> {
    core::str::from_utf8(s).ok()?.trim().parse().ok()
}

fn parse_i64_bytes(s: &[u8]) -> Option<i64> {
    core::str::from_utf8(s).ok()?.trim().parse().ok()
}

fn parse_u64_bytes(s: &[u8]) -> Option<u64> {
    core::str::from_utf8(s).ok()?.trim().parse().ok()
}

fn parse_lines(raw: &[u8]) -> Vec<Vec<u8>> {
    raw.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec())
        .collect()
}

fn join_lines(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    out
}

fn split_colon(line: &[u8]) -> Vec<Vec<u8>> {
    line.split(|&b| b == b':').map(|s| s.to_vec()).collect()
}

fn join_colon(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.extend_from_slice(f);
    }
    out
}

fn split_csv(field: &[u8]) -> Vec<Vec<u8>> {
    if field.is_empty() {
        return Vec::new();
    }
    field
        .split(|&b| b == b',')
        .filter(|m| !m.is_empty())
        .map(|m| m.to_vec())
        .collect()
}

fn join_csv(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(item);
    }
    out
}

fn read_stdin_all(sys: &mut dyn Sys) -> Vec<u8> {
    let mut stdin_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut tmp) {
        if n == 0 {
            break;
        }
        stdin_buf.extend_from_slice(&tmp[..n]);
    }
    stdin_buf
}

fn read_stdin_line(sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match sys.read_stdin(&mut byte) {
            Ok(0) => {
                if line.is_empty() {
                    return None;
                }
                break;
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] == 0 || line.len() >= 4096 {
                    return None;
                }
                line.push(byte[0]);
            }
            Err(_) => return None,
        }
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
    Some(line)
}

pub(crate) fn read_password_noecho(
    sys: &mut dyn Sys,
    prompt: Option<&[u8]>,
    prompt_to_stdout: bool,
) -> Option<Vec<u8>> {
    const ECHO_FLAG: u32 = 0o000_010;
    let saved_tty = if sys.is_tty(0) {
        let orig = sys.tcgetattr_fd(0).ok()?;
        let mut noecho = orig;
        noecho.c_lflag &= !ECHO_FLAG;
        sys.tcsetattr_fd(0, false, &noecho).ok()?;
        Some(orig)
    } else {
        None
    };

    if let Some(p) = prompt {
        if !p.is_empty() {
            if prompt_to_stdout {
                let _ = sys.write_stdout(p);
                let _ = sys.flush_stdout();
            } else {
                emit_stderr(sys, p);
            }
        }
    }

    let res = read_stdin_line(sys);
    if let Some(orig) = saved_tty {
        let _ = sys.tcsetattr_fd(0, false, &orig);
        if prompt_to_stdout {
            let _ = sys.write_stdout(b"\n");
            let _ = sys.flush_stdout();
        } else {
            emit_stderr(sys, b"\n");
        }
    }
    res
}

pub(crate) fn collect_user_supp_gids(
    sys: &dyn Sys,
    prefix: Option<&[u8]>,
    username: &[u8],
    primary_gid: u32,
) -> Result<Vec<u32>, ()> {
    let mut gids = vec![primary_gid];
    let gr_path = join_prefix(prefix, b"etc/group");
    match sys.read_file(&gr_path) {
        Ok(raw) => {
            for l in parse_lines(&raw) {
                let f = split_colon(&l);
                if f.len() >= 4 {
                    if let Some(gid) = parse_u32_bytes(&f[2]) {
                        let members = split_csv(&f[3]);
                        if members.iter().any(|m| m.as_slice() == username) && !gids.contains(&gid) {
                            gids.push(gid);
                        }
                    }
                }
            }
            Ok(gids)
        }
        Err(2) => Ok(gids),
        Err(_) => Err(()),
    }
}

pub(crate) fn lookup_passwd_uid_entry(
    sys: &dyn Sys,
    prefix: Option<&[u8]>,
    uid: u32,
) -> Option<(Vec<u8>, u32, Vec<u8>, Vec<u8>)> {
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let raw = sys.read_file(&pw_path).ok()?;
    for l in parse_lines(&raw) {
        let f = split_colon(&l);
        if f.len() >= 7 && parse_u32_bytes(&f[2]) == Some(uid) {
            let gid = parse_u32_bytes(&f[3])?;
            let home = if f[5].is_empty() { b"/".to_vec() } else { f[5].clone() };
            let shell = if f[6].is_empty() { b"/bin/sh".to_vec() } else { f[6].clone() };
            return Some((f[0].clone(), gid, home, shell));
        }
    }
    None
}

pub(crate) fn verify_user_password(
    sys: &dyn Sys,
    prefix: Option<&[u8]>,
    username: &[u8],
    attempt: &[u8],
) -> Result<(u32, u32, Vec<u8>, Vec<u8>), ()> {
    if username.is_empty() || username.contains(&b':') || username.contains(&b'\n') || username.contains(&0) {
        return Err(());
    }
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let pw_raw = sys.read_file(&pw_path).map_err(|_| ())?;
    let (pw_hash, uid, gid, home, shell) = parse_lines(&pw_raw)
        .into_iter()
        .find_map(|l| {
            let f = split_colon(&l);
            if f.len() >= 7 && f[0].as_slice() == username {
                let uid = parse_u32_bytes(&f[2])?;
                let gid = parse_u32_bytes(&f[3])?;
                let home = if f[5].is_empty() { b"/".to_vec() } else { f[5].clone() };
                let shell = if f[6].is_empty() { b"/bin/sh".to_vec() } else { f[6].clone() };
                Some((f[1].clone(), uid, gid, home, shell))
            } else {
                None
            }
        })
        .ok_or(())?;

    let mut hash = pw_hash;
    if hash == b"x" || hash.is_empty() {
        let sp_raw = sys.read_file(&sp_path).map_err(|_| ())?;
        let today = today_epoch_days(sys) as i64;
        let sf = parse_lines(&sp_raw)
            .into_iter()
            .map(|l| split_colon(&l))
            .find(|sf| !sf.is_empty() && sf[0].as_slice() == username)
            .ok_or(())?;
        if let Some(exp) = sf.get(7).and_then(|v| parse_i64_bytes(v)) {
            if exp >= 0 && today >= exp {
                return Err(());
            }
        }
        hash = sf.get(1).cloned().unwrap_or_default();
    }

    if hash.is_empty() || hash.starts_with(b"!") || hash.starts_with(b"*") || hash == b"x" {
        return Err(());
    }
    if verify_crypt(attempt, &hash) {
        Ok((uid, gid, home, shell))
    } else {
        Err(())
    }
}

pub(crate) fn authenticate_local_user(
    sys: &mut dyn Sys,
    prefix: Option<&[u8]>,
    username: &[u8],
    prompt: &[u8],
) -> Result<(), ()> {
    let attempt = read_password_noecho(sys, Some(prompt), false).ok_or(())?;
    verify_user_password(sys, prefix, username, &attempt).map(|_| ())
}

fn read_login_def(raw: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    for line in raw.split(|&b| b == b'\n') {
        let trim = line.split(|&b| b == b'#').next().unwrap_or(line);
        let parts: Vec<&[u8]> = trim
            .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() >= 2 && parts[0] == key {
            return Some(parts[1].to_vec());
        }
    }
    None
}

fn read_default_useradd(raw: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(eq) = line.iter().position(|&b| b == b'=') {
            if &line[..eq] == key {
                return Some(line[eq + 1..].to_vec());
            }
        }
    }
    None
}

fn today_epoch_days(sys: &dyn Sys) -> u64 {
    unix_sec_to_epoch_days(sys.clock_realtime_sec().unwrap_or(0).max(0) as u64)
}

fn format_epoch_days_ymd(days: i64) -> Vec<u8> {
    let (year, month, day, _, _, _) = unix_to_ymd_hms_utc(days.saturating_mul(86_400));
    format!("{year:04}-{month:02}-{day:02}").into_bytes()
}

fn format_unix_sec_ymdhms(sec: i64) -> Vec<u8> {
    let (year, month, day, hour, min, s) = unix_to_ymd_hms_utc(sec);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{s:02} +0000").into_bytes()
}

fn parse_crypt_method(val: &[u8]) -> Option<CryptMethod> {
    if val.eq_ignore_ascii_case(b"NONE") {
        Some(CryptMethod::None)
    } else if val.eq_ignore_ascii_case(b"MD5") {
        Some(CryptMethod::Md5)
    } else if val.eq_ignore_ascii_case(b"SHA256") {
        Some(CryptMethod::Sha256)
    } else if val.eq_ignore_ascii_case(b"SHA512") {
        Some(CryptMethod::Sha512)
    } else {
        None
    }
}

fn default_crypt_method_from_defs(defs_raw: &[u8]) -> CryptMethod {
    if let Some(m) = read_login_def(defs_raw, b"ENCRYPT_METHOD") {
        if let Some(parsed) = parse_crypt_method(&m) {
            return parsed;
        }
    }
    if let Some(md5_enab) = read_login_def(defs_raw, b"MD5_CRYPT_ENAB") {
        if md5_enab.eq_ignore_ascii_case(b"yes") {
            return CryptMethod::Md5;
        }
    }
    CryptMethod::Sha512
}

fn default_sha_rounds_from_defs(defs_raw: &[u8]) -> Option<u32> {
    let min_r = read_login_def(defs_raw, b"SHA_CRYPT_MIN_ROUNDS").and_then(|v| parse_u32_bytes(&v));
    let max_r = read_login_def(defs_raw, b"SHA_CRYPT_MAX_ROUNDS").and_then(|v| parse_u32_bytes(&v));
    match (min_r, max_r) {
        (Some(lo), Some(hi)) => Some(lo.max(hi.min(lo))),
        (Some(lo), None) => Some(lo),
        (None, Some(hi)) => Some(hi),
        (None, None) => None,
    }
}

fn gen_crypt_salt(sys: &mut dyn Sys, len: usize) -> Vec<u8> {
    let mut raw = vec![0u8; len];
    if sys.getrandom(&mut raw).is_err() {
        let (sec, nsec) = sys.clock_realtime_timespec().unwrap_or((1, 1));
        let mut state = (sec as u64)
            ^ ((nsec as u64) << 16)
            ^ ((sys.getpid() as u64) << 32)
            ^ 0x9e37_79b9_7f4a_7c15;
        for b in &mut raw {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (state >> 32) as u8;
        }
    }
    raw.into_iter()
        .map(|b| CRYPT_B64[(b & 0x3f) as usize])
        .collect()
}

fn hash_password(
    sys: &mut dyn Sys,
    pass: &[u8],
    method: CryptMethod,
    rounds: Option<u32>,
) -> Result<Vec<u8>, ()> {
    match method {
        CryptMethod::None => Ok(pass.to_vec()),
        CryptMethod::Md5 => {
            let salt = gen_crypt_salt(sys, 8);
            crypt_md5(pass, &salt)
        }
        CryptMethod::Sha256 => {
            let salt = gen_crypt_salt(sys, 16);
            crypt_sha256(pass, &salt, rounds)
        }
        CryptMethod::Sha512 => {
            let salt = gen_crypt_salt(sys, 16);
            crypt_sha512(pass, &salt, rounds)
        }
    }
}

fn is_valid_account_name(name: &[u8], allow_badname: bool) -> bool {
    if name.is_empty() || name.len() > 32 {
        return false;
    }
    if allow_badname {
        return !name.iter().any(|&b| b == b':' || b == b'\n' || b == b'\0');
    }
    let first_ok = name[0].is_ascii_lowercase() || name[0] == b'_' || name[0].is_ascii_digit();
    if !first_ok {
        return false;
    }
    for (idx, &b) in name.iter().enumerate() {
        let last_dollar = b == b'$' && idx + 1 == name.len();
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || last_dollar) {
            return false;
        }
    }
    true
}

fn ensure_len(fields: &mut Vec<Vec<u8>>, n: usize) {
    while fields.len() < n {
        fields.push(Vec::new());
    }
}

fn parse_root_or_prefix<'a>(args: &[&'a [u8]], i: &mut usize, allow_q: bool) -> Option<&'a [u8]> {
    let a = args[*i];
    if (a == b"-R" || a == b"--root" || a == b"-P" || a == b"--prefix" || (allow_q && a == b"-Q"))
        && *i + 1 < args.len()
    {
        *i += 1;
        return Some(args[*i]);
    }
    if let Some(v) = a
        .strip_prefix(b"--root=")
        .or_else(|| a.strip_prefix(b"--prefix="))
    {
        return Some(v);
    }
    None
}

fn run_getsubids(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut use_gid = false;
    let mut ops = Vec::new();
    for &a in args {
        if a == b"-g" {
            use_gid = true;
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
    }
    if ops.is_empty() {
        emit_stderr(sys, b"Error fetching ranges\n");
        return 1;
    }
    let user = ops[0];
    let path = if use_gid { b"/etc/subgid".as_slice() } else { b"/etc/subuid".as_slice() };
    let Ok(raw) = sys.read_file(path) else {
        emit_stderr(sys, b"Error fetching ranges\n");
        return 1;
    };
    let mut idx = 0usize;
    let mut out = Vec::new();
    for line in parse_lines(&raw) {
        let f = split_colon(&line);
        if f.len() >= 3 && f[0] == user {
            out.extend_from_slice(format!("{idx}: ").as_bytes());
            out.extend_from_slice(&f[0]);
            out.push(b' ');
            out.extend_from_slice(&f[1]);
            out.push(b' ');
            out.extend_from_slice(&f[2]);
            out.push(b'\n');
            idx += 1;
        }
    }
    if idx == 0 {
        emit_stderr(sys, b"Error fetching ranges\n");
        return 1;
    }
    match write_stdout_checked(sys, prog, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn ranges_overlap(a_start: u32, a_count: u32, b_start: u32, b_count: u32) -> bool {
    let a_end = (a_start as u64).saturating_add(a_count as u64);
    let b_end = (b_start as u64).saturating_add(b_count as u64);
    (a_start as u64) < b_end && (b_start as u64) < a_end
}

fn range_covered(lower: u32, count: u32, allowed: &[(u64, u64)]) -> bool {
    let mut cur = lower as u64;
    let end = cur.saturating_add(count as u64);
    if count == 0 {
        return false;
    }
    let mut sorted: Vec<(u64, u64)> = allowed
        .iter()
        .filter(|&&(_, c)| c > 0)
        .map(|&(s, c)| (s, s.saturating_add(c)))
        .collect();
    sorted.sort_unstable();
    for (s, e) in sorted {
        if s <= cur && e > cur {
            cur = e;
            if cur >= end {
                return true;
            }
        }
    }
    cur >= end
}

fn run_newidmap(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let is_gid = prog == b"newgidmap";
    let msg = if is_gid {
        b"usage: newgidmap <pid> <gid> <lowergid> <count> [ <gid> <lowergid> <count> ] ... \n".as_slice()
    } else {
        b"usage: newuidmap <pid> <uid> <loweruid> <count> [ <uid> <loweruid> <count> ] ... \n".as_slice()
    };
    if args.len() < 4 || (args.len() - 1) % 3 != 0 {
        emit_stderr(sys, msg);
        return 1;
    }
    let Some(pid) = parse_u32_bytes(args[0]) else {
        emit_stderr(sys, msg);
        return 1;
    };
    let mut mappings: Vec<(u32, u32, u32)> = Vec::new();
    let mut idx = 1usize;
    while idx + 2 < args.len() {
        let (Some(id), Some(lower), Some(count)) = (
            parse_u32_bytes(args[idx]),
            parse_u32_bytes(args[idx + 1]),
            parse_u32_bytes(args[idx + 2]),
        ) else {
            emit_stderr(sys, msg);
            return 1;
        };
        if count == 0
            || (id as u64).saturating_add(count as u64) > u32::MAX as u64 + 1
            || (lower as u64).saturating_add(count as u64) > u32::MAX as u64 + 1
        {
            emit_stderr(sys, msg);
            return 1;
        }
        for &(prev_id, prev_lower, prev_count) in &mappings {
            if ranges_overlap(id, count, prev_id, prev_count)
                || ranges_overlap(lower, count, prev_lower, prev_count)
            {
                let mut err = prog.to_vec();
                err.extend_from_slice(b": overlapping ranges are not allowed\n");
                emit_stderr(sys, &err);
                return 1;
            }
        }
        mappings.push((id, lower, count));
        idx += 3;
    }

    let _euid = sys.geteuid();
    let caller_uid = sys.getuid();
    let caller_gid = sys.getgid();
    let proc_dir = format!("/proc/{pid}").into_bytes();

    let proc_dfd = match sys.open_dir_at(AT_FDCWD, &proc_dir, true) {
        Ok(d) => d,
        Err(e) => {
            let mut err = prog.to_vec();
            err.extend_from_slice(b": cannot open ");
            err.extend_from_slice(&proc_dir);
            err.extend_from_slice(b": ");
            append_strerror(&mut err, e);
            err.push(b'\n');
            emit_stderr(sys, &err);
            return 1;
        }
    };

    let Ok(proc_st) = sys.fstat_fd(proc_dfd) else {
        let _ = sys.close_fd(proc_dfd);
        let mut err = prog.to_vec();
        err.extend_from_slice(b": cannot stat target process directory\n");
        emit_stderr(sys, &err);
        return 1;
    };

    if caller_uid != 0 {
        if proc_st.uid != caller_uid || proc_st.gid != caller_gid {
            let _ = sys.close_fd(proc_dfd);
            let mut err = prog.to_vec();
            err.extend_from_slice(b": target process is owned by another user\n");
            emit_stderr(sys, &err);
            return 1;
        }

        if is_gid {
            let Ok(sg_fd) = sys.open_at_nofollow(proc_dfd, b"setgroups", false) else {
                let _ = sys.close_fd(proc_dfd);
                let mut err = prog.to_vec();
                err.extend_from_slice(b": cannot open /proc/");
                err.extend_from_slice(format!("{pid}").as_bytes());
                err.extend_from_slice(b"/setgroups\n");
                emit_stderr(sys, &err);
                return 1;
            };
            let mut sg_raw = [0u8; 64];
            let sg_n = sys.read_fd(sg_fd, &mut sg_raw).unwrap_or(0);
            let _ = sys.close_fd(sg_fd);
            let trimmed = sg_raw[..sg_n].trim_ascii();
            if trimmed != b"deny" {
                let _ = sys.close_fd(proc_dfd);
                let mut err = prog.to_vec();
                err.extend_from_slice(b": /proc/");
                err.extend_from_slice(format!("{pid}").as_bytes());
                err.extend_from_slice(b"/setgroups must be \"deny\"\n");
                emit_stderr(sys, &err);
                return 1;
            }
        }

        let pw_raw = sys.read_file(b"/etc/passwd").unwrap_or_default();
        let caller_name = parse_lines(&pw_raw).into_iter().find_map(|l| {
            let f = split_colon(&l);
            if f.len() >= 3 && parse_u32_bytes(&f[2]) == Some(caller_uid) {
                Some(f[0].clone())
            } else {
                None
            }
        });
        let caller_uid_str = format!("{caller_uid}").into_bytes();
        let sub_path = if is_gid { b"/etc/subgid".as_slice() } else { b"/etc/subuid".as_slice() };
        let sub_raw = sys.read_file(sub_path).unwrap_or_default();
        let mut allowed: Vec<(u64, u64)> = Vec::new();
        for l in parse_lines(&sub_raw) {
            let f = split_colon(&l);
            if f.len() >= 3 {
                let owner_matches = caller_name.as_ref().is_some_and(|n| n.as_slice() == f[0].as_slice())
                    || f[0].as_slice() == caller_uid_str.as_slice();
                if owner_matches {
                    if let (Some(s), Some(c)) = (parse_u64_bytes(&f[1]), parse_u64_bytes(&f[2])) {
                        allowed.push((s, c));
                    }
                }
            }
        }
        let supp_gids = sys.getgroups().unwrap_or_default();
        for &(id, lower, count) in &mappings {
            let self_ok = if is_gid {
                count == 1 && (lower == caller_gid || supp_gids.contains(&lower))
            } else {
                count == 1 && lower == caller_uid
            };
            if !self_ok && !range_covered(lower, count, &allowed) {
                let _ = sys.close_fd(proc_dfd);
                let end = (lower as u64) + (count as u64);
                let id_end = (id as u64) + (count as u64);
                let mut err = prog.to_vec();
                err.extend_from_slice(
                    format!(": range [{lower}-{end}) -> [{id}-{id_end}) not allowed\n").as_bytes(),
                );
                emit_stderr(sys, &err);
                return 1;
            }
        }
    }

    let mut content = Vec::new();
    for (id, lower, count) in mappings {
        content.extend_from_slice(format!("{id} {lower} {count}\n").as_bytes());
    }
    let map_leaf = if is_gid { b"gid_map".as_slice() } else { b"uid_map".as_slice() };
    let map_path = if is_gid {
        format!("/proc/{pid}/gid_map").into_bytes()
    } else {
        format!("/proc/{pid}/uid_map").into_bytes()
    };
    let fd = match sys.open_at_nofollow(proc_dfd, map_leaf, true) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = sys.close_fd(proc_dfd);
            let mut err = prog.to_vec();
            err.extend_from_slice(b": write to ");
            err.extend_from_slice(&map_path);
            err.extend_from_slice(b" failed: ");
            append_strerror(&mut err, e);
            err.push(b'\n');
            emit_stderr(sys, &err);
            return 1;
        }
    };
    let res = sys.write_fd(fd, &content);
    let close_res = sys.close_fd(fd);
    let _ = sys.close_fd(proc_dfd);
    if let Err(e) = res.and(close_res) {
        let mut err = prog.to_vec();
        err.extend_from_slice(b": write to ");
        err.extend_from_slice(&map_path);
        err.extend_from_slice(b" failed: ");
        append_strerror(&mut err, e);
        err.push(b'\n');
        emit_stderr(sys, &err);
        return 1;
    }
    0
}

fn parse_shadow_aging_field(raw: &[u8], allow_date: bool) -> Option<Vec<u8>> {
    if raw.is_empty() || raw.contains(&b':') || raw.contains(&b'\n') || raw.contains(&b'\r') || raw.contains(&0) {
        return None;
    }
    if let Ok(s) = core::str::from_utf8(raw) {
        if let Ok(v) = s.parse::<i64>() {
            if v < 0 {
                return Some(Vec::new());
            }
            return Some(format!("{v}").into_bytes());
        }
        if allow_date && s.len() == 10 && &s[4..5] == "-" && &s[7..8] == "-" {
            let y = s[0..4].parse::<i64>().ok()?;
            let m = s[5..7].parse::<i64>().ok()?;
            let d = s[8..10].parse::<i64>().ok()?;
            if (1970..=9999).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                // Howard Hinnant civil-from-days inverse
                let y_adj = y - if m <= 2 { 1 } else { 0 };
                let era = y_adj.div_euclid(400);
                let yoe = y_adj - era * 400;
                let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
                let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
                let days = era * 146_097 + doe - 719_468;
                if days >= 0 {
                    return Some(format!("{days}").into_bytes());
                }
            }
        }
    }
    None
}

fn is_valid_db_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.iter().any(|&b| b == b':' || b == b',' || b < 0x20 || b == 0x7f)
}

fn run_chage(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut list_only = false;
    let mut d_arg: Option<&[u8]> = None;
    let mut m_arg: Option<&[u8]> = None;
    let mut max_arg: Option<&[u8]> = None;
    let mut warn_arg: Option<&[u8]> = None;
    let mut inact_arg: Option<&[u8]> = None;
    let mut expire_arg: Option<&[u8]> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-l" | b"--list" => list_only = true,
            b"-d" | b"--lastday" if i + 1 < args.len() => {
                i += 1;
                d_arg = Some(args[i]);
            }
            b"-m" | b"--mindays" if i + 1 < args.len() => {
                i += 1;
                m_arg = Some(args[i]);
            }
            b"-M" | b"--maxdays" if i + 1 < args.len() => {
                i += 1;
                max_arg = Some(args[i]);
            }
            b"-W" | b"--warndays" if i + 1 < args.len() => {
                i += 1;
                warn_arg = Some(args[i]);
            }
            b"-I" | b"--inactive" if i + 1 < args.len() => {
                i += 1;
                inact_arg = Some(args[i]);
            }
            b"-E" | b"--expiredate" if i + 1 < args.len() => {
                i += 1;
                expire_arg = Some(args[i]);
            }
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }

    if ops.is_empty() {
        return 2;
    }
    let caller_uid = sys.getuid();
    let modifying = d_arg.is_some()
        || m_arg.is_some()
        || max_arg.is_some()
        || warn_arg.is_some()
        || inact_arg.is_some()
        || expire_arg.is_some()
        || !list_only;
    if caller_uid != 0 && (prefix.is_some() || modifying) {
        emit_stderr(sys, b"chage: Permission denied.\n");
        return 1;
    }

    let d_norm = match d_arg {
        Some(v) => match parse_shadow_aging_field(v, true) {
            Some(n) => Some(n),
            None => {
                emit_stderr(sys, b"chage: invalid date or number for -d\n");
                return 2;
            }
        },
        None => None,
    };
    let m_norm = match m_arg {
        Some(v) => match parse_shadow_aging_field(v, false) {
            Some(n) => Some(n),
            None => {
                emit_stderr(sys, b"chage: invalid number for -m\n");
                return 2;
            }
        },
        None => None,
    };
    let max_norm = match max_arg {
        Some(v) => match parse_shadow_aging_field(v, false) {
            Some(n) => Some(n),
            None => {
                emit_stderr(sys, b"chage: invalid number for -M\n");
                return 2;
            }
        },
        None => None,
    };
    let warn_norm = match warn_arg {
        Some(v) => match parse_shadow_aging_field(v, false) {
            Some(n) => Some(n),
            None => {
                emit_stderr(sys, b"chage: invalid number for -W\n");
                return 2;
            }
        },
        None => None,
    };
    let inact_norm = match inact_arg {
        Some(v) => match parse_shadow_aging_field(v, false) {
            Some(n) => Some(n),
            None => {
                emit_stderr(sys, b"chage: invalid number for -I\n");
                return 2;
            }
        },
        None => None,
    };
    let expire_norm = match expire_arg {
        Some(v) => match parse_shadow_aging_field(v, true) {
            Some(n) => Some(n),
            None => {
                emit_stderr(sys, b"chage: invalid date or number for -E\n");
                return 2;
            }
        },
        None => None,
    };

    let user = ops[0];
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let pw_raw = sys.read_file(&pw_path).unwrap_or_default();
    let target_uid = parse_lines(&pw_raw).into_iter().find_map(|l| {
        let f = split_colon(&l);
        if f.len() >= 3 && f[0].as_slice() == user {
            parse_u32_bytes(&f[2])
        } else {
            None
        }
    });
    let Some(target_uid) = target_uid else {
        let mut msg = b"chage: user '".to_vec();
        msg.extend_from_slice(user);
        msg.extend_from_slice(b"' does not exist in /etc/passwd\n");
        emit_stderr(sys, &msg);
        return 1;
    };
    if caller_uid != 0 && caller_uid != target_uid {
        emit_stderr(sys, b"chage: Permission denied.\n");
        return 1;
    }

    let sp_path = join_prefix(prefix, b"etc/shadow");
    let Ok(sp_raw) = sys.read_file(&sp_path) else {
        emit_stderr(sys, b"chage: cannot open /etc/shadow\n");
        return 1;
    };
    let mut lines = parse_lines(&sp_raw);
    if list_only {
        let empty = Vec::new();
        let sf = lines
            .iter()
            .map(|l| split_colon(l))
            .find(|f| f.first().is_some_and(|u| u.as_slice() == user));
        let (lst, min_d, max_d, warn_d, inact_d, exp_d) = match sf {
            Some(ref f) => (
                f.get(2).unwrap_or(&empty).as_slice(),
                f.get(3).unwrap_or(&empty).as_slice(),
                f.get(4).unwrap_or(&empty).as_slice(),
                f.get(5).unwrap_or(&empty).as_slice(),
                f.get(6).unwrap_or(&empty).as_slice(),
                f.get(7).unwrap_or(&empty).as_slice(),
            ),
            None => (b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice()),
        };
        let out = format!(
            "Last password change\t\t\t\t\t: {}\nPassword expires\t\t\t\t\t: {}\nPassword inactive\t\t\t\t\t: {}\nAccount expires\t\t\t\t\t\t: {}\nMinimum number of days between password change\t\t: {}\nMaximum number of days between password change\t\t: {}\nNumber of days of warning before password expires\t: {}\n",
            if lst.is_empty() { "never" } else { core::str::from_utf8(lst).unwrap_or("") },
            if max_d.is_empty() { "never" } else { core::str::from_utf8(max_d).unwrap_or("") },
            if inact_d.is_empty() { "never" } else { core::str::from_utf8(inact_d).unwrap_or("") },
            if exp_d.is_empty() { "never" } else { core::str::from_utf8(exp_d).unwrap_or("") },
            if min_d.is_empty() { "-1" } else { core::str::from_utf8(min_d).unwrap_or("") },
            if max_d.is_empty() { "-1" } else { core::str::from_utf8(max_d).unwrap_or("") },
            if warn_d.is_empty() { "-1" } else { core::str::from_utf8(warn_d).unwrap_or("") },
        );
        return match write_stdout_checked(sys, prog, out.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    for l in &mut lines {
        let mut f = split_colon(l);
        if f.len() >= 9 && f[0].as_slice() == user {
            if let Some(ref d) = d_norm {
                f[2] = d.clone();
            }
            if let Some(ref m) = m_norm {
                f[3] = m.clone();
            }
            if let Some(ref mx) = max_norm {
                f[4] = mx.clone();
            }
            if let Some(ref wn) = warn_norm {
                f[5] = wn.clone();
            }
            if let Some(ref inact) = inact_norm {
                f[6] = inact.clone();
            }
            if let Some(ref ex) = expire_norm {
                f[7] = ex.clone();
            }
            *l = join_colon(&f);
        }
    }
    let new_bytes = join_lines(&lines);
    if !write_file_with_backup(sys, &sp_path, &new_bytes, 0o600) {
        return 1;
    }
    0
}

fn run_chpasswd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let is_group = prog == b"chgpasswd";
    let mut prefix: Option<&[u8]> = None;
    let mut encrypted = false;
    let mut md5_flag = false;
    let mut method_arg: Option<&[u8]> = None;
    let mut rounds_arg: Option<u32> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
        } else if a == b"-e" || a == b"--encrypted" {
            encrypted = true;
        } else if a == b"-m" || a == b"--md5" {
            md5_flag = true;
        } else if (a == b"-c" || a == b"--crypt-method") && i + 1 < args.len() {
            i += 1;
            method_arg = Some(args[i]);
        } else if let Some(v) = a.strip_prefix(b"--crypt-method=") {
            method_arg = Some(v);
        } else if (a == b"-s" || a == b"--sha-rounds") && i + 1 < args.len() {
            i += 1;
            let Some(r) = parse_u32_bytes(args[i]) else {
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": invalid numeric argument '");
                msg.extend_from_slice(args[i]);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                return 2;
            };
            rounds_arg = Some(r);
        } else if let Some(v) = a.strip_prefix(b"--sha-rounds=") {
            let Some(r) = parse_u32_bytes(v) else {
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": invalid numeric argument '");
                msg.extend_from_slice(v);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                return 2;
            };
            rounds_arg = Some(r);
        }
        i += 1;
    }

    if sys.getuid() != 0 && prefix.is_some() {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": Permission denied.\n");
        emit_stderr(sys, &msg);
        return 1;
    }

    let defs_raw = sys.read_file(&join_prefix(prefix, b"etc/login.defs")).unwrap_or_default();
    let method = if md5_flag {
        CryptMethod::Md5
    } else if let Some(m) = method_arg {
        let Some(parsed) = parse_crypt_method(m) else {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": unsupported crypt method: ");
            msg.extend_from_slice(m);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 2;
        };
        parsed
    } else {
        default_crypt_method_from_defs(&defs_raw)
    };

    if rounds_arg.is_some() && !matches!(method, CryptMethod::Sha256 | CryptMethod::Sha512) {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": --sha-rounds requires SHA256 or SHA512 crypt method\n");
        emit_stderr(sys, &msg);
        return 2;
    }
    let eff_rounds = rounds_arg.or_else(|| default_sha_rounds_from_defs(&defs_raw));

    let stdin_buf = read_stdin_all(sys);
    let primary_rel = if is_group { b"etc/group".as_slice() } else { b"etc/passwd".as_slice() };
    let shadow_rel = if is_group { b"etc/gshadow".as_slice() } else { b"etc/shadow".as_slice() };
    let pri_path = join_prefix(prefix, primary_rel);
    let sp_path = join_prefix(prefix, shadow_rel);
    let pri_raw = sys.read_file(&pri_path).unwrap_or_default();
    let (has_shadow, mut sp_lines) = match sys.read_file(&sp_path) {
        Ok(bytes) => (true, parse_lines(&bytes)),
        Err(2) => (false, Vec::new()),
        Err(_) => {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": cannot open shadow database\n");
            emit_stderr(sys, &msg);
            return 1;
        }
    };
    let mut pri_lines = parse_lines(&pri_raw);
    let today = today_epoch_days(sys);
    let today_bytes = format!("{today}").into_bytes();

    let mut err_seen = false;
    for (idx, rec) in parse_lines(&stdin_buf).iter().enumerate() {
        let ln = idx + 1;
        let Some(col) = rec.iter().position(|&b| b == b':') else {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(format!(": line {ln}: missing ':'\n").as_bytes());
            emit_stderr(sys, &msg);
            err_seen = true;
            continue;
        };
        let target = &rec[..col];
        let pass = &rec[col + 1..];
        let new_hash = if encrypted {
            if !validate_crypt_password_hash(pass) {
                let mut msg = Vec::new();
                msg.extend_from_slice(prog);
                msg.extend_from_slice(format!(": (line {ln}, ").as_bytes());
                msg.extend_from_slice(if is_group { b"group " } else { b"user " });
                msg.extend_from_slice(target);
                msg.extend_from_slice(b") invalid password hash\n");
                emit_stderr(sys, &msg);
                err_seen = true;
                continue;
            }
            pass.to_vec()
        } else {
            match hash_password(sys, pass, method, eff_rounds) {
                Ok(h) => h,
                Err(()) => {
                    err_seen = true;
                    continue;
                }
            }
        };

        let mut updated = false;
        if has_shadow {
            for l in &mut sp_lines {
                let mut f = split_colon(l);
                if f.len() >= 2 && f[0].as_slice() == target {
                    f[1] = new_hash.clone();
                    if !is_group && f.len() >= 3 {
                        f[2] = today_bytes.clone();
                    }
                    *l = join_colon(&f);
                    updated = true;
                    break;
                }
            }
            if !updated {
                let in_pri = pri_lines
                    .iter()
                    .any(|l| split_colon(l).first().is_some_and(|n| n.as_slice() == target));
                if in_pri {
                    if is_group {
                        let mut ent = target.to_vec();
                        ent.push(b':');
                        ent.extend_from_slice(&new_hash);
                        ent.extend_from_slice(b"::");
                        sp_lines.push(ent);
                    } else {
                        let mut ent = target.to_vec();
                        ent.push(b':');
                        ent.extend_from_slice(&new_hash);
                        ent.push(b':');
                        ent.extend_from_slice(&today_bytes);
                        ent.extend_from_slice(b":0:99999:7:::");
                        sp_lines.push(ent);
                    }
                    updated = true;
                }
            }
        } else {
            for l in &mut pri_lines {
                let mut f = split_colon(l);
                if f.len() >= 2 && f[0].as_slice() == target {
                    f[1] = new_hash.clone();
                    *l = join_colon(&f);
                    updated = true;
                    break;
                }
            }
        }
        if !updated {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(format!(": line {ln}: ").as_bytes());
            msg.extend_from_slice(if is_group { b"group '" } else { b"user '" });
            msg.extend_from_slice(target);
            msg.extend_from_slice(b"' does not exist\n");
            emit_stderr(sys, &msg);
            err_seen = true;
        }
    }
    if err_seen {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b": error detected, changes ignored\n");
        emit_stderr(sys, &msg);
        return 1;
    }
    if has_shadow {
        if !write_file_with_backup(sys, &sp_path, &join_lines(&sp_lines), 0o600) {
            return 1;
        }
    } else if !write_file_with_backup(sys, &pri_path, &join_lines(&pri_lines), 0o644) {
        return 1;
    }
    0
}

fn run_groupadd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut gid: Option<u32> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
        } else if (a == b"-g" || a == b"--gid") && i + 1 < args.len() {
            i += 1;
            gid = parse_u32_bytes(args[i]);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&group) = ops.first() else {
        return 2;
    };
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());
    let chosen_gid = gid.unwrap_or_else(|| {
        let mut mx = 999u32;
        for l in &gr_lines {
            let f = split_colon(l);
            if let Some(g) = f.get(2).and_then(|v| parse_u32_bytes(v)) {
                if g < 65534 && g > mx {
                    mx = g;
                }
            }
        }
        mx + 1
    });
    let mut gr_entry = group.to_vec();
    gr_entry.extend_from_slice(format!(":x:{chosen_gid}:").as_bytes());
    gr_lines.push(gr_entry);
    let mut gs_entry = group.to_vec();
    gs_entry.extend_from_slice(b":!::");
    gs_lines.push(gs_entry);
    if !write_paired_databases(
        sys,
        prefix,
        &[
            (&gr_path, join_lines(&gr_lines), 0o644),
            (&gs_path, join_lines(&gs_lines), 0o600),
        ],
    ) {
        emit_stderr(sys, b"groupadd: failed to update group database\n");
        return 10;
    }
    0
}

fn run_groupdel(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&group) = ops.first() else {
        return 2;
    };
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());
    gr_lines.retain(|l| split_colon(l).first().is_none_or(|g| g.as_slice() != group));
    gs_lines.retain(|l| split_colon(l).first().is_none_or(|g| g.as_slice() != group));
    if !write_paired_databases(
        sys,
        prefix,
        &[
            (&gr_path, join_lines(&gr_lines), 0o644),
            (&gs_path, join_lines(&gs_lines), 0o600),
        ],
    ) {
        emit_stderr(sys, b"groupdel: failed to update group database\n");
        return 10;
    }
    0
}

fn run_groupmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut new_name: Option<&[u8]> = None;
    let mut new_gid: Option<u32> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
        } else if (a == b"-n" || a == b"--new-name") && i + 1 < args.len() {
            i += 1;
            new_name = Some(args[i]);
        } else if (a == b"-g" || a == b"--gid") && i + 1 < args.len() {
            i += 1;
            new_gid = parse_u32_bytes(args[i]);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&group) = ops.first() else {
        return 2;
    };
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());
    for l in &mut gr_lines {
        let mut f = split_colon(l);
        if f.len() >= 3 && f[0].as_slice() == group {
            if let Some(nn) = new_name {
                f[0] = nn.to_vec();
            }
            if let Some(ng) = new_gid {
                f[2] = format!("{ng}").into_bytes();
            }
            *l = join_colon(&f);
        }
    }
    for l in &mut gs_lines {
        let mut f = split_colon(l);
        if !f.is_empty() && f[0].as_slice() == group {
            if let Some(nn) = new_name {
                f[0] = nn.to_vec();
            }
            *l = join_colon(&f);
        }
    }
    if !write_paired_databases(
        sys,
        prefix,
        &[
            (&gr_path, join_lines(&gr_lines), 0o644),
            (&gs_path, join_lines(&gs_lines), 0o600),
        ],
    ) {
        emit_stderr(sys, b"groupmod: failed to update group database\n");
        return 10;
    }
    0
}

fn run_useradd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut comment: Vec<u8> = Vec::new();
    let mut home_arg: Option<Vec<u8>> = None;
    let mut shell_arg: Option<Vec<u8>> = None;
    let mut no_create_home = false;
    let mut create_home = false;
    let mut no_user_group = false;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-u" | b"--uid" if i + 1 < args.len() => {
                i += 1;
                uid = parse_u32_bytes(args[i]);
            }
            b"-g" | b"--gid" if i + 1 < args.len() => {
                i += 1;
                gid = parse_u32_bytes(args[i]);
            }
            b"-c" | b"--comment" if i + 1 < args.len() => {
                i += 1;
                comment = args[i].to_vec();
            }
            b"-d" | b"--home-dir" if i + 1 < args.len() => {
                i += 1;
                home_arg = Some(args[i].to_vec());
            }
            b"-s" | b"--shell" if i + 1 < args.len() => {
                i += 1;
                shell_arg = Some(args[i].to_vec());
            }
            b"-M" | b"--no-create-home" => no_create_home = true,
            b"-m" | b"--create-home" => create_home = true,
            b"-N" | b"--no-user-group" => no_user_group = true,
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }
    let Some(&login) = ops.first() else {
        return 2;
    };
    if sys.getuid() != 0 && prefix.is_some() {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": Permission denied.\n");
        emit_stderr(sys, &msg);
        return 1;
    }

    let defs_raw = sys.read_file(&join_prefix(prefix, b"etc/login.defs")).unwrap_or_default();
    let dflt_raw = sys
        .read_file(&join_prefix(prefix, b"etc/default/useradd"))
        .unwrap_or_default();

    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let mut pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    let mut sp_lines = parse_lines(&sys.read_file(&sp_path).unwrap_or_default());

    let uid_min = read_login_def(&defs_raw, b"UID_MIN")
        .and_then(|v| parse_u32_bytes(&v))
        .unwrap_or(1000);
    let chosen_uid = uid.unwrap_or_else(|| {
        let mut mx = uid_min.saturating_sub(1);
        for l in &pw_lines {
            let f = split_colon(l);
            if let Some(u) = f.get(2).and_then(|v| parse_u32_bytes(v)) {
                if u < 65534 && u > mx {
                    mx = u;
                }
            }
        }
        mx + 1
    });
    let dflt_gid = read_default_useradd(&dflt_raw, b"GROUP")
        .and_then(|v| parse_u32_bytes(&v))
        .unwrap_or(chosen_uid);
    let chosen_gid = gid.unwrap_or(dflt_gid);
    let _ = no_user_group;

    let home_base = read_default_useradd(&dflt_raw, b"HOME").unwrap_or_else(|| b"/home".to_vec());
    let home = home_arg.unwrap_or_else(|| {
        let mut h = home_base;
        if !h.ends_with(b"/") {
            h.push(b'/');
        }
        h.extend_from_slice(login);
        h
    });
    let shell = shell_arg.unwrap_or_else(|| {
        read_default_useradd(&dflt_raw, b"SHELL").unwrap_or_else(|| b"/bin/sh".to_vec())
    });

    let mut pw_ent = login.to_vec();
    pw_ent.extend_from_slice(format!(":x:{chosen_uid}:{chosen_gid}:").as_bytes());
    pw_ent.extend_from_slice(&comment);
    pw_ent.push(b':');
    pw_ent.extend_from_slice(&home);
    pw_ent.push(b':');
    pw_ent.extend_from_slice(&shell);
    pw_lines.push(pw_ent);

    let today = today_epoch_days(sys);
    let mut sp_ent = login.to_vec();
    sp_ent.extend_from_slice(format!(":!:{today}::::::").as_bytes());
    sp_lines.push(sp_ent);

    if !write_paired_databases(
        sys,
        prefix,
        &[
            (&pw_path, join_lines(&pw_lines), 0o644),
            (&sp_path, join_lines(&sp_lines), 0o600),
        ],
    ) {
        emit_stderr(sys, b"useradd: failed to update user database\n");
        return 10;
    }

    for (rel, min_key, cnt_key, def_min) in [
        (b"etc/subuid".as_slice(), b"SUB_UID_MIN".as_slice(), b"SUB_UID_COUNT".as_slice(), 100000u64),
        (b"etc/subgid".as_slice(), b"SUB_GID_MIN".as_slice(), b"SUB_GID_COUNT".as_slice(), 100000u64),
    ] {
        let p = join_prefix(prefix, rel);
        if let Ok(raw) = sys.read_file(&p) {
            let min_b = read_login_def(&defs_raw, min_key)
                .and_then(|v| parse_u64_bytes(&v))
                .unwrap_or(def_min);
            let cnt = read_login_def(&defs_raw, cnt_key)
                .and_then(|v| parse_u64_bytes(&v))
                .unwrap_or(65536);
            let mut lines = parse_lines(&raw);
            let mut max_end = 0u64;
            for l in &lines {
                let f = split_colon(l);
                if f.len() >= 3 {
                    if let (Some(s), Some(c)) = (parse_u64_bytes(&f[1]), parse_u64_bytes(&f[2])) {
                        let e = s.saturating_add(c);
                        if e > max_end {
                            max_end = e;
                        }
                    }
                }
            }
            let start = subid_next_start(max_end, min_b);
            let mut ent = login.to_vec();
            ent.extend_from_slice(format!(":{start}:{cnt}").as_bytes());
            lines.push(ent);
            if !write_file_with_backup(sys, &p, &join_lines(&lines), 0o644) {
                emit_stderr(sys, b"useradd: failed to update subid database\n");
                return 10;
            }
        }
    }

    if !no_create_home && create_home {
        let hp = join_prefix(prefix, &home);
        let _ = sys.mkdir(&hp, 0o755);
    }
    let mut mbox = join_prefix(prefix, b"var/mail/");
    mbox.extend_from_slice(login);
    if let Err(e) = sys.create_file_excl(&mbox, 0o600) {
        let mut msg = b"Creating mailbox file: ".to_vec();
        append_strerror(&mut msg, e);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
    }
    0
}

fn remove_member_from_group_lines(lines: &mut [Vec<u8>], user: &[u8]) {
    for l in lines {
        let mut f = split_colon(l);
        if f.len() >= 4 && !f[3].is_empty() {
            let kept: Vec<Vec<u8>> = split_csv(&f[3])
                .into_iter()
                .filter(|m| m.as_slice() != user)
                .collect();
            f[3] = join_csv(&kept);
            *l = join_colon(&f);
        }
    }
}

fn run_userdel(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&login) = ops.first() else {
        return 2;
    };
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");

    let mut pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    let mut sp_lines = parse_lines(&sys.read_file(&sp_path).unwrap_or_default());
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());

    pw_lines.retain(|l| split_colon(l).first().is_none_or(|u| u.as_slice() != login));
    sp_lines.retain(|l| split_colon(l).first().is_none_or(|u| u.as_slice() != login));
    remove_member_from_group_lines(&mut gr_lines, login);
    remove_member_from_group_lines(&mut gs_lines, login);

    if !write_paired_databases(
        sys,
        prefix,
        &[
            (&pw_path, join_lines(&pw_lines), 0o644),
            (&sp_path, join_lines(&sp_lines), 0o600),
            (&gr_path, join_lines(&gr_lines), 0o644),
            (&gs_path, join_lines(&gs_lines), 0o600),
        ],
    ) {
        emit_stderr(sys, b"userdel: failed to update user/group database\n");
        return 10;
    }
    0
}

fn run_usermod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut comment: Option<&[u8]> = None;
    let mut home: Option<&[u8]> = None;
    let mut shell: Option<&[u8]> = None;
    let mut new_login: Option<&[u8]> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-c" | b"--comment" if i + 1 < args.len() => {
                i += 1;
                comment = Some(args[i]);
            }
            b"-d" | b"--home" if i + 1 < args.len() => {
                i += 1;
                home = Some(args[i]);
            }
            b"-s" | b"--shell" if i + 1 < args.len() => {
                i += 1;
                shell = Some(args[i]);
            }
            b"-l" | b"--login" if i + 1 < args.len() => {
                i += 1;
                new_login = Some(args[i]);
            }
            b"-u" | b"--uid" if i + 1 < args.len() => {
                i += 1;
                uid = parse_u32_bytes(args[i]);
            }
            b"-g" | b"--gid" if i + 1 < args.len() => {
                i += 1;
                gid = parse_u32_bytes(args[i]);
            }
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }
    let Some(&login) = ops.first() else {
        return 2;
    };
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let mut pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    for l in &mut pw_lines {
        let mut f = split_colon(l);
        if f.len() >= 7 && f[0].as_slice() == login {
            if let Some(nl) = new_login {
                f[0] = nl.to_vec();
            }
            if let Some(u) = uid {
                f[2] = format!("{u}").into_bytes();
            }
            if let Some(g) = gid {
                f[3] = format!("{g}").into_bytes();
            }
            if let Some(c) = comment {
                f[4] = c.to_vec();
            }
            if let Some(h) = home {
                f[5] = h.to_vec();
            }
            if let Some(s) = shell {
                f[6] = s.to_vec();
            }
            *l = join_colon(&f);
        }
    }
    if !write_paired_databases(sys, prefix, &[(&pw_path, join_lines(&pw_lines), 0o644)]) {
        emit_stderr(sys, b"usermod: failed to update passwd database\n");
        return 10;
    }
    0
}

fn passwd_status_line(name: &[u8], pwd_field: &[u8], lstchg: &[u8], min: &[u8], max: &[u8], warn: &[u8], inact: &[u8]) -> Vec<u8> {
    let status = if pwd_field.is_empty() {
        "NP"
    } else if pwd_field.starts_with(b"!") || pwd_field.starts_with(b"*") {
        "L"
    } else {
        "P"
    };
    let lstchg_days = parse_i64_bytes(lstchg).unwrap_or(0);
    let date = format_epoch_days_ymd(lstchg_days);
    let min_v = parse_i64_bytes(min).unwrap_or(-1);
    let max_v = parse_i64_bytes(max).unwrap_or(-1);
    let warn_v = parse_i64_bytes(warn).unwrap_or(-1);
    let inact_v = parse_i64_bytes(inact).unwrap_or(-1);
    let mut out = name.to_vec();
    out.extend_from_slice(format!(" {status} ").as_bytes());
    out.extend_from_slice(&date);
    out.extend_from_slice(format!(" {min_v} {max_v} {warn_v} {inact_v}\n").as_bytes());
    out
}

fn run_passwd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version_full(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut status_mode = false;
    let mut all_mode = false;
    let mut lock_mode = false;
    let mut unlock_mode = false;
    let mut delete_mode = false;
    let mut expire_mode = false;
    let mut keep_tokens = false;
    let mut quiet = false;
    let mut stdin_mode = false;
    let mut min_arg: Option<&[u8]> = None;
    let mut max_arg: Option<&[u8]> = None;
    let mut warn_arg: Option<&[u8]> = None;
    let mut inact_arg: Option<&[u8]> = None;
    let mut repo_arg: Option<&[u8]> = None;
    let mut ops = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            ops.extend_from_slice(&args[i + 1..]);
            break;
        }
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-S" | b"--status" => status_mode = true,
            b"-a" | b"--all" => all_mode = true,
            b"-l" | b"--lock" => lock_mode = true,
            b"-u" | b"--unlock" => unlock_mode = true,
            b"-d" | b"--delete" => delete_mode = true,
            b"-e" | b"--expire" => expire_mode = true,
            b"-k" | b"--keep-tokens" => keep_tokens = true,
            b"-q" | b"--quiet" => quiet = true,
            b"-s" | b"--stdin" => stdin_mode = true,
            b"-n" | b"--mindays" if i + 1 < args.len() => {
                i += 1;
                min_arg = Some(args[i]);
            }
            b"-x" | b"--maxdays" if i + 1 < args.len() => {
                i += 1;
                max_arg = Some(args[i]);
            }
            b"-w" | b"--warndays" if i + 1 < args.len() => {
                i += 1;
                warn_arg = Some(args[i]);
            }
            b"-i" | b"--inactive" if i + 1 < args.len() => {
                i += 1;
                inact_arg = Some(args[i]);
            }
            b"-r" | b"--repository" if i + 1 < args.len() => {
                i += 1;
                repo_arg = Some(args[i]);
            }
            _ if a.starts_with(b"--") => {
                if let Some(v) = a.strip_prefix(b"--mindays=") {
                    min_arg = Some(v);
                } else if let Some(v) = a.strip_prefix(b"--maxdays=") {
                    max_arg = Some(v);
                } else if let Some(v) = a.strip_prefix(b"--warndays=") {
                    warn_arg = Some(v);
                } else if let Some(v) = a.strip_prefix(b"--inactive=") {
                    inact_arg = Some(v);
                } else if let Some(v) = a.strip_prefix(b"--repository=") {
                    repo_arg = Some(v);
                } else {
                    let mut msg = b"passwd: unrecognized option '".to_vec();
                    msg.extend_from_slice(a);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 2;
                }
            }
            _ if a.starts_with(b"-") && a.len() > 2 => {
                for &ch in &a[1..] {
                    match ch {
                        b'S' => status_mode = true,
                        b'a' => all_mode = true,
                        b'l' => lock_mode = true,
                        b'u' => unlock_mode = true,
                        b'd' => delete_mode = true,
                        b'e' => expire_mode = true,
                        b'k' => keep_tokens = true,
                        b'q' => quiet = true,
                        b's' => stdin_mode = true,
                        _ => {
                            let msg = format!("passwd: invalid option -- '{}'\n", ch as char);
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        }
                    }
                }
            }
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {
                let mut msg = b"passwd: invalid option '".to_vec();
                msg.extend_from_slice(a);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                return 2;
            }
        }
        i += 1;
    }

    if let Some(repo) = repo_arg {
        if repo != b"files" {
            let mut msg = b"passwd: unsupported repository '".to_vec();
            msg.extend_from_slice(repo);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            return 1;
        }
    }

    if all_mode && !status_mode {
        emit_stderr(sys, b"passwd: -a requires -S\n");
        return 2;
    }

    let caller_uid = sys.getuid();
    if caller_uid != 0 {
        let early_admin = all_mode
            || lock_mode
            || unlock_mode
            || delete_mode
            || expire_mode
            || stdin_mode
            || prefix.is_some()
            || min_arg.is_some()
            || max_arg.is_some()
            || warn_arg.is_some()
            || inact_arg.is_some();
        if early_admin {
            emit_stderr(sys, b"passwd: You may not view or modify password information for another user or use admin options.\n");
            return 1;
        }
    }

    for (flag, arg_opt) in [
        (b"-n".as_slice(), min_arg),
        (b"-x", max_arg),
        (b"-w", warn_arg),
        (b"-i", inact_arg),
    ] {
        if let Some(v) = arg_opt {
            if parse_shadow_aging_field(v, false).is_none() {
                let mut msg = b"passwd: invalid numeric argument for ".to_vec();
                msg.extend_from_slice(flag);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 2;
            }
        }
    }

    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let defs_path = join_prefix(prefix, b"etc/login.defs");
    let pw_raw = sys.read_file(&pw_path).unwrap_or_default();
    let mut pw_lines = parse_lines(&pw_raw);
    let (has_shadow, mut sp_lines) = match sys.read_file(&sp_path) {
        Ok(bytes) => (true, parse_lines(&bytes)),
        Err(2) => (false, Vec::new()),
        Err(_) => {
            emit_stderr(sys, b"passwd: cannot open /etc/shadow\n");
            return 1;
        }
    };

    if status_mode && all_mode {
        let mut out = Vec::new();
        for l in &pw_lines {
            let pf = split_colon(l);
            if pf.len() < 2 {
                continue;
            }
            let uname = &pf[0];
            if let Some(sf) = sp_lines
                .iter()
                .map(|sl| split_colon(sl))
                .find(|sf| sf.first().is_some_and(|u| u == uname))
            {
                let empty = Vec::new();
                out.extend_from_slice(&passwd_status_line(
                    uname,
                    sf.get(1).unwrap_or(&empty),
                    sf.get(2).unwrap_or(&empty),
                    sf.get(3).unwrap_or(&empty),
                    sf.get(4).unwrap_or(&empty),
                    sf.get(5).unwrap_or(&empty),
                    sf.get(6).unwrap_or(&empty),
                ));
            } else {
                out.extend_from_slice(&passwd_status_line(
                    uname, &pf[1], b"", b"", b"", b"", b"",
                ));
            }
        }
        return match write_stdout_checked(sys, prog, &out, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    let caller_uid = sys.getuid();
    let target_user: Vec<u8> = if let Some(&u) = ops.first() {
        u.to_vec()
    } else {
        let Some(found) = pw_lines.iter().find_map(|l| {
            let f = split_colon(l);
            if f.len() >= 3 && parse_u32_bytes(&f[2]) == Some(caller_uid) {
                Some(f[0].clone())
            } else {
                None
            }
        }) else {
            emit_stderr(sys, b"passwd: you do not exist in /etc/passwd\n");
            return 1;
        };
        found
    };

    let pw_idx = pw_lines
        .iter()
        .position(|l| split_colon(l).first().is_some_and(|u| u.as_slice() == target_user.as_slice()));
    let Some(pw_idx) = pw_idx else {
        let mut msg = b"passwd: user '".to_vec();
        msg.extend_from_slice(&target_user);
        msg.extend_from_slice(b"' does not exist\n");
        emit_stderr(sys, &msg);
        return 1;
    };
    let pw_fields = split_colon(&pw_lines[pw_idx]);
    let target_uid = pw_fields.get(2).and_then(|v| parse_u32_bytes(v));

    if caller_uid != 0 {
        let admin_action = lock_mode
            || unlock_mode
            || delete_mode
            || expire_mode
            || stdin_mode
            || prefix.is_some()
            || min_arg.is_some()
            || max_arg.is_some()
            || warn_arg.is_some()
            || inact_arg.is_some()
            || (ops.first().is_some() && target_uid != Some(caller_uid));
        if admin_action {
            emit_stderr(sys, b"passwd: You may not view or modify password information for another user or use admin options.\n");
            return 1;
        }
    }

    let sp_idx = sp_lines
        .iter()
        .position(|l| split_colon(l).first().is_some_and(|u| u.as_slice() == target_user.as_slice()));

    if status_mode {
        let out = if let Some(idx) = sp_idx {
            let sf = split_colon(&sp_lines[idx]);
            let empty = Vec::new();
            passwd_status_line(
                &target_user,
                sf.get(1).unwrap_or(&empty),
                sf.get(2).unwrap_or(&empty),
                sf.get(3).unwrap_or(&empty),
                sf.get(4).unwrap_or(&empty),
                sf.get(5).unwrap_or(&empty),
                sf.get(6).unwrap_or(&empty),
            )
        } else {
            let empty = Vec::new();
            passwd_status_line(
                &target_user,
                pw_fields.get(1).unwrap_or(&empty),
                b"",
                b"",
                b"",
                b"",
                b"",
            )
        };
        return match write_stdout_checked(sys, prog, &out, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    let today = today_epoch_days(sys);
    let today_bytes = format!("{today}").into_bytes();

    // Ensure shadow line exists if shadow file is present
    let eff_sp_idx = if has_shadow {
        if let Some(idx) = sp_idx {
            Some(idx)
        } else {
            let mut new_ent = vec![
                target_user.clone(),
                pw_fields.get(1).cloned().unwrap_or_default(),
                today_bytes.clone(),
                b"0".to_vec(),
                b"99999".to_vec(),
                b"7".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ];
            let _ = &mut new_ent;
            sp_lines.push(join_colon(&new_ent));
            Some(sp_lines.len() - 1)
        }
    } else {
        None
    };

    let admin_aging = lock_mode
        || unlock_mode
        || delete_mode
        || expire_mode
        || min_arg.is_some()
        || max_arg.is_some()
        || warn_arg.is_some()
        || inact_arg.is_some();

    if admin_aging {
        if let Some(idx) = eff_sp_idx {
            let mut sf = split_colon(&sp_lines[idx]);
            ensure_len(&mut sf, 9);
            if lock_mode && !sf[1].starts_with(b"!") {
                let mut locked = Vec::with_capacity(sf[1].len() + 1);
                locked.push(b'!');
                locked.extend_from_slice(&sf[1]);
                sf[1] = locked;
            }
            if unlock_mode {
                if let Some(rest) = sf[1].strip_prefix(b"!") {
                    if rest.is_empty() {
                        emit_stderr(sys, b"passwd: unlocking would result in a passwordless account\n");
                        return 1;
                    }
                    sf[1] = rest.to_vec();
                }
            }
            if delete_mode {
                sf[1].clear();
                sf[2] = today_bytes.clone();
            }
            if expire_mode {
                sf[2] = b"0".to_vec();
            }
            if let Some(v) = min_arg {
                sf[3] = parse_shadow_aging_field(v, false).unwrap_or_default();
            }
            if let Some(v) = max_arg {
                sf[4] = parse_shadow_aging_field(v, false).unwrap_or_default();
            }
            if let Some(v) = warn_arg {
                sf[5] = parse_shadow_aging_field(v, false).unwrap_or_default();
            }
            if let Some(v) = inact_arg {
                sf[6] = parse_shadow_aging_field(v, false).unwrap_or_default();
            }
            sp_lines[idx] = join_colon(&sf);
            if !write_file_with_backup(sys, &sp_path, &join_lines(&sp_lines), 0o600) {
                return 1;
            }
        } else {
            let mut pf = pw_fields.clone();
            ensure_len(&mut pf, 7);
            if lock_mode && !pf[1].starts_with(b"!") {
                let mut locked = Vec::with_capacity(pf[1].len() + 1);
                locked.push(b'!');
                locked.extend_from_slice(&pf[1]);
                pf[1] = locked;
            }
            if unlock_mode {
                if let Some(rest) = pf[1].strip_prefix(b"!") {
                    pf[1] = rest.to_vec();
                }
            }
            if delete_mode {
                pf[1].clear();
            }
            pw_lines[pw_idx] = join_colon(&pf);
            if !write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644) {
                return 1;
            }
        }
        if !quiet {
            let _ = write_stdout_checked(sys, prog, b"passwd: password expiry information changed.\n", 1);
        }
        return 0;
    }

    // Password change mode (interactive or --stdin)
    let cur_hash = if let Some(idx) = eff_sp_idx {
        let sf = split_colon(&sp_lines[idx]);
        if keep_tokens {
            let lst = sf.get(2).and_then(|v| parse_i64_bytes(v)).unwrap_or(0);
            let max_d = sf.get(4).and_then(|v| parse_i64_bytes(v)).unwrap_or(-1);
            let expired = lst == 0 || (max_d >= 0 && lst.saturating_add(max_d) <= today as i64);
            if !expired {
                return 0;
            }
        }
        sf.get(1).cloned().unwrap_or_default()
    } else {
        pw_fields.get(1).cloned().unwrap_or_default()
    };

    let new_pw = if stdin_mode {
        let Some(line) = read_stdin_line(sys) else {
            emit_stderr(sys, b"passwd: error reading password from stdin\n");
            return 1;
        };
        line
    } else {
        if caller_uid != 0 {
            let prompt = if quiet { None } else { Some(b"Current password: ".as_slice()) };
            let Some(cur_try) = read_password_noecho(sys, prompt, true) else {
                emit_stderr(sys, b"passwd: Authentication token manipulation error\n");
                return 1;
            };
            let ok = if cur_hash.is_empty() {
                cur_try.is_empty()
            } else {
                verify_crypt(&cur_try, &cur_hash)
            };
            if !ok {
                emit_stderr(sys, b"passwd: Authentication failure\n");
                return 1;
            }
        }
        let p1_prompt = if quiet { None } else { Some(b"New password: ".as_slice()) };
        let Some(p1) = read_password_noecho(sys, p1_prompt, true) else {
            emit_stderr(sys, b"passwd: No password supplied\n");
            return 1;
        };
        let p2_prompt = if quiet { None } else { Some(b"Retype new password: ".as_slice()) };
        let Some(p2) = read_password_noecho(sys, p2_prompt, true) else {
            emit_stderr(sys, b"passwd: Passwords do not match\n");
            return 1;
        };
        if p1 != p2 {
            emit_stderr(sys, b"Sorry, passwords do not match.\n");
            return 1;
        }
        p1
    };

    let defs_raw = sys.read_file(&defs_path).unwrap_or_default();
    let method = default_crypt_method_from_defs(&defs_raw);
    let rounds = default_sha_rounds_from_defs(&defs_raw);
    let Ok(hashed) = hash_password(sys, &new_pw, method, rounds) else {
        emit_stderr(sys, b"passwd: failed to hash password\n");
        return 1;
    };

    if let Some(idx) = eff_sp_idx {
        let mut sf = split_colon(&sp_lines[idx]);
        ensure_len(&mut sf, 9);
        sf[1] = hashed;
        sf[2] = today_bytes;
        sp_lines[idx] = join_colon(&sf);
        if !write_file_with_backup(sys, &sp_path, &join_lines(&sp_lines), 0o600) {
            return 1;
        }
    } else {
        let mut pf = pw_fields;
        ensure_len(&mut pf, 7);
        pf[1] = hashed;
        pw_lines[pw_idx] = join_colon(&pf);
        if !write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644) {
            return 1;
        }
    }
    if !quiet {
        let _ = write_stdout_checked(sys, prog, b"passwd: password updated successfully\n", 1);
    }
    0
}

fn ensure_parent_dirs(sys: &mut dyn Sys, path: &[u8]) {
    let mut cur = Vec::new();
    for (idx, part) in path.split(|&b| b == b'/').enumerate() {
        if idx == 0 && part.is_empty() {
            cur.push(b'/');
            continue;
        }
        if part.is_empty() {
            continue;
        }
        if !cur.is_empty() && !cur.ends_with(b"/") {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        let _ = sys.mkdir(&cur, 0o755);
    }
}

fn run_newusers(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut badname = false;
    let mut system_acct = false;
    let mut method_arg: Option<&[u8]> = None;
    let mut rounds_arg: Option<u32> = None;
    let mut file_arg: Option<&[u8]> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
        } else if a == b"-b" || a == b"--badname" {
            badname = true;
        } else if a == b"-r" || a == b"--system" {
            system_acct = true;
        } else if (a == b"-c" || a == b"--crypt-method") && i + 1 < args.len() {
            i += 1;
            method_arg = Some(args[i]);
        } else if let Some(v) = a.strip_prefix(b"--crypt-method=") {
            method_arg = Some(v);
        } else if (a == b"-s" || a == b"--sha-rounds") && i + 1 < args.len() {
            i += 1;
            let Some(r) = parse_u32_bytes(args[i]) else {
                emit_stderr(sys, b"newusers: invalid sha-rounds\n");
                return 2;
            };
            rounds_arg = Some(r);
        } else if let Some(v) = a.strip_prefix(b"--sha-rounds=") {
            let Some(r) = parse_u32_bytes(v) else {
                emit_stderr(sys, b"newusers: invalid sha-rounds\n");
                return 2;
            };
            rounds_arg = Some(r);
        } else if !a.starts_with(b"-") || a == b"-" {
            file_arg = Some(a);
        }
        i += 1;
    }

    if sys.getuid() != 0 && prefix.is_some() {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": Permission denied.\n");
        emit_stderr(sys, &msg);
        return 1;
    }

    let defs_raw = sys.read_file(&join_prefix(prefix, b"etc/login.defs")).unwrap_or_default();
    let method = if let Some(m) = method_arg {
        let Some(parsed) = parse_crypt_method(m) else {
            let mut msg = b"newusers: unsupported crypt method: ".to_vec();
            msg.extend_from_slice(m);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 2;
        };
        parsed
    } else {
        default_crypt_method_from_defs(&defs_raw)
    };
    let eff_rounds = rounds_arg.or_else(|| default_sha_rounds_from_defs(&defs_raw));

    let input = match file_arg {
        Some(f) if f != b"-" => match sys.read_file(f) {
            Ok(data) => data,
            Err(e) => {
                let mut msg = b"newusers: cannot open ".to_vec();
                msg.extend_from_slice(f);
                msg.extend_from_slice(b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        },
        _ => read_stdin_all(sys),
    };

    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");

    let mut pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    let mut sp_lines = parse_lines(&sys.read_file(&sp_path).unwrap_or_default());
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());

    let uid_min = read_login_def(&defs_raw, if system_acct { b"SYS_UID_MIN" } else { b"UID_MIN" })
        .and_then(|v| parse_u32_bytes(&v))
        .unwrap_or(if system_acct { 100 } else { 1000 });
    let uid_max = read_login_def(&defs_raw, if system_acct { b"SYS_UID_MAX" } else { b"UID_MAX" })
        .and_then(|v| parse_u32_bytes(&v))
        .unwrap_or(if system_acct { 999 } else { 60000 });
    let gid_min = read_login_def(&defs_raw, if system_acct { b"SYS_GID_MIN" } else { b"GID_MIN" })
        .and_then(|v| parse_u32_bytes(&v))
        .unwrap_or(if system_acct { 100 } else { 1000 });
    let pass_min = read_login_def(&defs_raw, b"PASS_MIN_DAYS").unwrap_or_else(|| b"0".to_vec());
    let pass_max = read_login_def(&defs_raw, b"PASS_MAX_DAYS").unwrap_or_else(|| b"99999".to_vec());
    let pass_warn = read_login_def(&defs_raw, b"PASS_WARN_AGE").unwrap_or_else(|| b"7".to_vec());
    let today = today_epoch_days(sys);
    let today_bytes = format!("{today}").into_bytes();

    let mut home_creations: Vec<(Vec<u8>, u32, u32)> = Vec::new();
    for (idx, line) in parse_lines(&input).iter().enumerate() {
        if line.starts_with(b"#") {
            continue;
        }
        let f = split_colon(line);
        if f.len() != 7 {
            let msg = format!("newusers: line {}: invalid number of fields\n", idx + 1);
            emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let uname = &f[0];
        if !is_valid_account_name(uname, badname) {
            let mut msg = format!("newusers: line {}: invalid user name '", idx + 1).into_bytes();
            msg.extend_from_slice(uname);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            return 1;
        }

        let pw_field = &f[1];
        let hashed_pw = if pw_field.is_empty() {
            Vec::new()
        } else if method == CryptMethod::None {
            pw_field.clone()
        } else if (pw_field.starts_with(b"$") && validate_crypt_password_hash(pw_field))
            || pw_field == b"!"
            || pw_field == b"*"
        {
            pw_field.clone()
        } else {
            match hash_password(sys, pw_field, method, eff_rounds) {
                Ok(h) => h,
                Err(()) => return 1,
            }
        };

        let existing_pw_idx = pw_lines
            .iter()
            .position(|l| split_colon(l).first().is_some_and(|u| u == uname));

        let resolved_uid = if !f[2].is_empty() {
            if let Some(u) = parse_u32_bytes(&f[2]) {
                u
            } else if let Some(u) = pw_lines.iter().find_map(|l| {
                let pf = split_colon(l);
                if pf.len() >= 3 && pf[0] == f[2] {
                    parse_u32_bytes(&pf[2])
                } else {
                    None
                }
            }) {
                u
            } else {
                let msg = format!("newusers: line {}: invalid UID\n", idx + 1);
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        } else if let Some(p_idx) = existing_pw_idx {
            split_colon(&pw_lines[p_idx])
                .get(2)
                .and_then(|v| parse_u32_bytes(v))
                .unwrap_or(uid_min)
        } else {
            let mut cand = uid_min;
            let used: Vec<u32> = pw_lines
                .iter()
                .filter_map(|l| split_colon(l).get(2).and_then(|v| parse_u32_bytes(v)))
                .collect();
            while cand <= uid_max && used.contains(&cand) {
                cand += 1;
            }
            cand
        };

        let resolved_gid = if !f[3].is_empty() {
            if let Some(g) = parse_u32_bytes(&f[3]) {
                g
            } else if let Some(g) = gr_lines.iter().find_map(|l| {
                let gf = split_colon(l);
                if gf.len() >= 3 && gf[0] == f[3] {
                    parse_u32_bytes(&gf[2])
                } else {
                    None
                }
            }) {
                g
            } else {
                let mut cand = gid_min;
                let used: Vec<u32> = gr_lines
                    .iter()
                    .filter_map(|l| split_colon(l).get(2).and_then(|v| parse_u32_bytes(v)))
                    .collect();
                while used.contains(&cand) {
                    cand += 1;
                }
                let mut gr_ent = f[3].clone();
                gr_ent.extend_from_slice(format!(":x:{cand}:").as_bytes());
                gr_lines.push(gr_ent);
                let mut gs_ent = f[3].clone();
                gs_ent.extend_from_slice(b":!::");
                gs_lines.push(gs_ent);
                cand
            }
        } else if let Some(p_idx) = existing_pw_idx {
            split_colon(&pw_lines[p_idx])
                .get(3)
                .and_then(|v| parse_u32_bytes(v))
                .unwrap_or(resolved_uid)
        } else if let Some(g) = gr_lines.iter().find_map(|l| {
            let gf = split_colon(l);
            if gf.len() >= 3 && gf[0] == *uname {
                parse_u32_bytes(&gf[2])
            } else {
                None
            }
        }) {
            g
        } else {
            let mut cand = resolved_uid.max(gid_min);
            let used: Vec<u32> = gr_lines
                .iter()
                .filter_map(|l| split_colon(l).get(2).and_then(|v| parse_u32_bytes(v)))
                .collect();
            while used.contains(&cand) {
                cand += 1;
            }
            let mut gr_ent = uname.clone();
            gr_ent.extend_from_slice(format!(":x:{cand}:").as_bytes());
            gr_lines.push(gr_ent);
            let mut gs_ent = uname.clone();
            gs_ent.extend_from_slice(b":!::");
            gs_lines.push(gs_ent);
            cand
        };

        let home_dir = if !f[5].is_empty() {
            f[5].clone()
        } else if let Some(p_idx) = existing_pw_idx {
            split_colon(&pw_lines[p_idx]).get(5).cloned().unwrap_or_default()
        } else {
            let mut h = b"/home/".to_vec();
            h.extend_from_slice(uname);
            h
        };
        let shell = if !f[6].is_empty() {
            f[6].clone()
        } else if let Some(p_idx) = existing_pw_idx {
            split_colon(&pw_lines[p_idx]).get(6).cloned().unwrap_or_else(|| b"/bin/sh".to_vec())
        } else {
            b"/bin/sh".to_vec()
        };

        if let Some(p_idx) = existing_pw_idx {
            let mut pf = split_colon(&pw_lines[p_idx]);
            ensure_len(&mut pf, 7);
            pf[1] = b"x".to_vec();
            pf[2] = format!("{resolved_uid}").into_bytes();
            pf[3] = format!("{resolved_gid}").into_bytes();
            if !f[4].is_empty() {
                pf[4] = f[4].clone();
            }
            pf[5] = home_dir.clone();
            pf[6] = shell;
            pw_lines[p_idx] = join_colon(&pf);
        } else {
            let pf = vec![
                uname.clone(),
                b"x".to_vec(),
                format!("{resolved_uid}").into_bytes(),
                format!("{resolved_gid}").into_bytes(),
                f[4].clone(),
                home_dir.clone(),
                shell,
            ];
            pw_lines.push(join_colon(&pf));
        }

        if let Some(s_idx) = sp_lines
            .iter()
            .position(|l| split_colon(l).first().is_some_and(|u| u == uname))
        {
            let mut sf = split_colon(&sp_lines[s_idx]);
            ensure_len(&mut sf, 9);
            sf[1] = hashed_pw;
            if !system_acct {
                sf[2] = today_bytes.clone();
            }
            sp_lines[s_idx] = join_colon(&sf);
        } else {
            let sf = if system_acct {
                vec![
                    uname.clone(),
                    hashed_pw,
                    today_bytes.clone(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ]
            } else {
                vec![
                    uname.clone(),
                    hashed_pw,
                    today_bytes.clone(),
                    pass_min.clone(),
                    pass_max.clone(),
                    pass_warn.clone(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ]
            };
            sp_lines.push(join_colon(&sf));
        }

        if !home_dir.is_empty() {
            home_creations.push((home_dir, resolved_uid, resolved_gid));
        }
    }

    if !write_paired_databases(
        sys,
        prefix,
        &[
            (&pw_path, join_lines(&pw_lines), 0o644),
            (&sp_path, join_lines(&sp_lines), 0o600),
            (&gr_path, join_lines(&gr_lines), 0o644),
            (&gs_path, join_lines(&gs_lines), 0o600),
        ],
    ) {
        return 1;
    }

    for (h, u, g) in home_creations {
        let hp = join_prefix(prefix, &h);
        ensure_parent_dirs(sys, &hp);
        let _ = sys.chown_path(&hp, Some(u), Some(g), false);
    }
    0
}

fn run_gpasswd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut add_user: Option<&[u8]> = None;
    let mut del_user: Option<&[u8]> = None;
    let mut members_arg: Option<&[u8]> = None;
    let mut admins_arg: Option<&[u8]> = None;
    let mut remove_pw = false;
    let mut restrict_pw = false;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-Q" || a == b"--root" || a == b"-P" || a == b"--prefix") && i + 1 < args.len() {
            i += 1;
            prefix = Some(args[i]);
        } else if let Some(v) = a.strip_prefix(b"--root=").or_else(|| a.strip_prefix(b"--prefix=")) {
            prefix = Some(v);
        } else if (a == b"-a" || a == b"--add") && i + 1 < args.len() {
            i += 1;
            add_user = Some(args[i]);
        } else if (a == b"-d" || a == b"--delete") && i + 1 < args.len() {
            i += 1;
            del_user = Some(args[i]);
        } else if (a == b"-M" || a == b"--members") && i + 1 < args.len() {
            i += 1;
            members_arg = Some(args[i]);
        } else if (a == b"-A" || a == b"--administrators") && i + 1 < args.len() {
            i += 1;
            admins_arg = Some(args[i]);
        } else if a == b"-r" || a == b"--remove-password" {
            remove_pw = true;
        } else if a == b"-R" || a == b"--restrict" {
            restrict_pw = true;
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }

    let Some(&group) = ops.first() else {
        emit_stderr(sys, b"Usage: gpasswd [option] GROUP\n");
        return 2;
    };

    if sys.getuid() != 0 && prefix.is_some() {
        emit_stderr(sys, b"gpasswd: Permission denied.\n");
        return 1;
    }

    if !is_valid_db_name(group)
        || add_user.is_some_and(|u| !is_valid_db_name(u))
        || del_user.is_some_and(|u| !is_valid_db_name(u))
        || members_arg.is_some_and(|m| {
            m.split(|&b| b == b',')
                .any(|u| !u.is_empty() && !is_valid_db_name(u))
        })
        || admins_arg.is_some_and(|a| {
            a.split(|&b| b == b',')
                .any(|u| !u.is_empty() && !is_valid_db_name(u))
        })
    {
        emit_stderr(sys, b"gpasswd: invalid user or group name\n");
        return 2;
    }

    let other_ops = (add_user.is_some() as u8)
        + (del_user.is_some() as u8)
        + (remove_pw as u8)
        + (restrict_pw as u8)
        + ((members_arg.is_some() || admins_arg.is_some()) as u8);
    if other_ops > 1 {
        emit_stderr(sys, b"gpasswd: conflicting options\n");
        return 2;
    }

    let pw_path = join_prefix(prefix, b"etc/passwd");
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");
    let defs_path = join_prefix(prefix, b"etc/login.defs");

    let pw_raw = sys.read_file(&pw_path).unwrap_or_default();
    let pw_lines = parse_lines(&pw_raw);
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let gs_res = sys.read_file(&gs_path);
    let mut gs_lines = parse_lines(&gs_res.unwrap_or_default());

    let Some(gr_idx) = gr_lines
        .iter()
        .position(|l| split_colon(l).first().is_some_and(|g| g.as_slice() == group))
    else {
        let mut msg = b"gpasswd: group '".to_vec();
        msg.extend_from_slice(group);
        msg.extend_from_slice(b"' does not exist in /etc/group\n");
        emit_stderr(sys, &msg);
        return 3;
    };

    let gs_idx = if let Some(idx) = gs_lines
        .iter()
        .position(|l| split_colon(l).first().is_some_and(|g| g.as_slice() == group))
    {
        idx
    } else {
        let gf = split_colon(&gr_lines[gr_idx]);
        let mems = gf.get(3).cloned().unwrap_or_default();
        gs_lines.push(join_colon(&[group.to_vec(), b"!".to_vec(), Vec::new(), mems]));
        gs_lines.len() - 1
    };

    let mut gr_fields = split_colon(&gr_lines[gr_idx]);
    ensure_len(&mut gr_fields, 4);
    let mut gs_fields = split_colon(&gs_lines[gs_idx]);
    ensure_len(&mut gs_fields, 4);

    let caller_uid = sys.getuid();
    if caller_uid != 0 {
        let caller_name = pw_lines.iter().find_map(|l| {
            let f = split_colon(l);
            if f.len() >= 3 && parse_u32_bytes(&f[2]) == Some(caller_uid) {
                Some(f[0].clone())
            } else {
                None
            }
        });
        let admins = split_csv(&gs_fields[2]);
        let is_admin = caller_name.is_some_and(|n| admins.contains(&n));
        if !is_admin || members_arg.is_some() || admins_arg.is_some() {
            emit_stderr(sys, b"gpasswd: Permission denied.\n");
            return 1;
        }
    }

    if let Some(u) = add_user {
        if !pw_lines.is_empty()
            && !pw_lines
                .iter()
                .any(|l| split_colon(l).first().is_some_and(|n| n.as_slice() == u))
        {
            let mut msg = b"gpasswd: user '".to_vec();
            msg.extend_from_slice(u);
            msg.extend_from_slice(b"' does not exist\n");
            emit_stderr(sys, &msg);
            return 3;
        }
        let mut gr_mems = split_csv(&gr_fields[3]);
        if !gr_mems.iter().any(|m| m.as_slice() == u) {
            gr_mems.push(u.to_vec());
        }
        gr_fields[3] = join_csv(&gr_mems);

        let mut gs_mems = split_csv(&gs_fields[3]);
        if !gs_mems.iter().any(|m| m.as_slice() == u) {
            gs_mems.push(u.to_vec());
        }
        gs_fields[3] = join_csv(&gs_mems);

        let mut out = b"Adding user ".to_vec();
        out.extend_from_slice(u);
        out.extend_from_slice(b" to group ");
        out.extend_from_slice(group);
        out.push(b'\n');
        let _ = write_stdout_checked(sys, prog, &out, 1);
    } else if let Some(u) = del_user {
        let mut gr_mems = split_csv(&gr_fields[3]);
        let before = gr_mems.len();
        gr_mems.retain(|m| m.as_slice() != u);
        let mut gs_mems = split_csv(&gs_fields[3]);
        let gs_before = gs_mems.len();
        gs_mems.retain(|m| m.as_slice() != u);
        if gr_mems.len() == before && gs_mems.len() == gs_before {
            let mut msg = b"gpasswd: user '".to_vec();
            msg.extend_from_slice(u);
            msg.extend_from_slice(b"' is not a member of '");
            msg.extend_from_slice(group);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            return 3;
        }
        gr_fields[3] = join_csv(&gr_mems);
        gs_fields[3] = join_csv(&gs_mems);

        let mut out = b"Removing user ".to_vec();
        out.extend_from_slice(u);
        out.extend_from_slice(b" from group ");
        out.extend_from_slice(group);
        out.push(b'\n');
        let _ = write_stdout_checked(sys, prog, &out, 1);
    } else if members_arg.is_some() || admins_arg.is_some() {
        if let Some(m_list) = members_arg {
            let mems = split_csv(m_list);
            let joined = join_csv(&mems);
            gr_fields[3] = joined.clone();
            gs_fields[3] = joined;
        }
        if let Some(a_list) = admins_arg {
            let admins = split_csv(a_list);
            gs_fields[2] = join_csv(&admins);
        }
    } else if remove_pw {
        gs_fields[1].clear();
    } else if restrict_pw {
        gs_fields[1] = b"*".to_vec();
    } else {
        let mut prompt = b"Changing the password for group ".to_vec();
        prompt.extend_from_slice(group);
        prompt.extend_from_slice(b"\nNew Password: ");
        let Some(p1) = read_password_noecho(sys, Some(&prompt), true) else {
            emit_stderr(sys, b"gpasswd: error reading password\n");
            return 1;
        };
        let Some(p2) = read_password_noecho(sys, Some(b"Re-enter new password: "), true) else {
            emit_stderr(sys, b"gpasswd: passwords do not match\n");
            return 1;
        };
        if p1 != p2 {
            emit_stderr(sys, b"They don't match; try again.\n");
            return 1;
        }
        let defs_raw = sys.read_file(&defs_path).unwrap_or_default();
        let method = default_crypt_method_from_defs(&defs_raw);
        let rounds = default_sha_rounds_from_defs(&defs_raw);
        let Ok(hashed) = hash_password(sys, &p1, method, rounds) else {
            return 1;
        };
        gs_fields[1] = hashed;
        gr_fields[1] = b"x".to_vec();
    }

    gr_lines[gr_idx] = join_colon(&gr_fields);
    gs_lines[gs_idx] = join_colon(&gs_fields);
    if !write_paired_databases(
        sys,
        prefix,
        &[
            (&gr_path, join_lines(&gr_lines), 0o644),
            (&gs_path, join_lines(&gs_lines), 0o600),
        ],
    ) {
        return 1;
    }
    0
}

fn run_pwck(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut badname = false;
    let mut quiet = false;
    let mut read_only = false;
    let mut sort = false;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-b" | b"--badname" => badname = true,
            b"-q" | b"--quiet" => quiet = true,
            b"-r" | b"--read-only" => read_only = true,
            b"-s" | b"--sort" => sort = true,
            _ if a.starts_with(b"-") && a.len() > 2 && !a.starts_with(b"--") => {
                for &ch in &a[1..] {
                    match ch {
                        b'b' => badname = true,
                        b'q' => quiet = true,
                        b'r' => read_only = true,
                        b's' => sort = true,
                        _ => {
                            let msg = format!("pwck: invalid option -- '{}'\n", ch as char);
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        }
                    }
                }
            }
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }
    let _ = quiet;

    let pw_path = ops
        .first()
        .map(|p| p.to_vec())
        .unwrap_or_else(|| join_prefix(prefix, b"etc/passwd"));
    let sp_path = ops
        .get(1)
        .map(|p| p.to_vec())
        .unwrap_or_else(|| join_prefix(prefix, b"etc/shadow"));
    let gr_path = join_prefix(prefix, b"etc/group");

    let Ok(pw_raw) = sys.read_file(&pw_path) else {
        let mut msg = b"pwck: cannot open ".to_vec();
        msg.extend_from_slice(&pw_path);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return 2;
    };
    let mut pw_lines = parse_lines(&pw_raw);
    let sp_res = sys.read_file(&sp_path);
    let has_shadow = sp_res.is_ok();
    let mut sp_lines = parse_lines(&sp_res.unwrap_or_default());
    let gr_res = sys.read_file(&gr_path);
    let group_gids: Vec<u32> = gr_res
        .as_ref()
        .map(|raw| {
            parse_lines(raw)
                .into_iter()
                .filter_map(|l| split_colon(&l).get(2).and_then(|v| parse_u32_bytes(v)))
                .collect()
        })
        .unwrap_or_default();

    let mut errors = 0usize;
    let mut seen_pw_names: Vec<Vec<u8>> = Vec::new();
    let mut pw_names_with_x: Vec<(Vec<u8>, bool)> = Vec::new();

    for l in &pw_lines {
        let f = split_colon(l);
        if f.len() != 7 {
            let mut msg = b"invalid password file entry: ".to_vec();
            msg.extend_from_slice(l);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            errors += 1;
            continue;
        }
        let uname = &f[0];
        if !is_valid_account_name(uname, badname) {
            let mut msg = b"invalid user name '".to_vec();
            msg.extend_from_slice(uname);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            errors += 1;
        }
        if seen_pw_names.iter().any(|n| n == uname) {
            let mut msg = b"duplicate password entry '".to_vec();
            msg.extend_from_slice(uname);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            errors += 1;
        } else {
            seen_pw_names.push(uname.clone());
        }
        if parse_u32_bytes(&f[2]).is_none() {
            let mut msg = b"user '".to_vec();
            msg.extend_from_slice(uname);
            msg.extend_from_slice(b"': invalid UID\n");
            emit_stderr(sys, &msg);
            errors += 1;
        }
        let gid_opt = parse_u32_bytes(&f[3]);
        if gid_opt.is_none() {
            let mut msg = b"user '".to_vec();
            msg.extend_from_slice(uname);
            msg.extend_from_slice(b"': invalid GID\n");
            emit_stderr(sys, &msg);
            errors += 1;
        } else if gr_res.is_ok() {
            let g = gid_opt.unwrap_or(0);
            if !group_gids.contains(&g) {
                let mut msg = b"user '".to_vec();
                msg.extend_from_slice(uname);
                msg.extend_from_slice(format!("': no group {g}\n").as_bytes());
                emit_stderr(sys, &msg);
                errors += 1;
            }
        }
        if f[5].is_empty() {
            let mut msg = b"user '".to_vec();
            msg.extend_from_slice(uname);
            msg.extend_from_slice(b"': empty home directory\n");
            emit_stderr(sys, &msg);
            errors += 1;
        }
        pw_names_with_x.push((uname.clone(), f[1] == b"x"));
    }

    if has_shadow {
        let mut seen_sp_names: Vec<Vec<u8>> = Vec::new();
        for l in &sp_lines {
            let f = split_colon(l);
            if f.len() != 9 {
                let mut msg = b"invalid shadow password file entry: ".to_vec();
                msg.extend_from_slice(l);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                errors += 1;
                continue;
            }
            let uname = &f[0];
            if uname.is_empty() {
                emit_stderr(sys, b"invalid shadow password file entry (empty user)\n");
                errors += 1;
                continue;
            }
            if seen_sp_names.iter().any(|n| n == uname) {
                let mut msg = b"duplicate shadow password entry '".to_vec();
                msg.extend_from_slice(uname);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                errors += 1;
            } else {
                seen_sp_names.push(uname.clone());
            }
            for (idx, field) in f.iter().enumerate().skip(2) {
                if !field.is_empty() && parse_i64_bytes(field).is_none() {
                    let mut msg = b"user '".to_vec();
                    msg.extend_from_slice(uname);
                    msg.extend_from_slice(format!("': invalid shadow field #{idx}\n").as_bytes());
                    emit_stderr(sys, &msg);
                    errors += 1;
                }
            }
            if !seen_pw_names.iter().any(|n| n == uname) {
                let mut msg = b"no matching password file entry in /etc/passwd for '".to_vec();
                msg.extend_from_slice(uname);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                errors += 1;
            }
        }
        for (uname, _uses_x) in &pw_names_with_x {
            if !seen_sp_names.iter().any(|n| n == uname) {
                let mut msg = b"no matching password file entry in /etc/shadow for '".to_vec();
                msg.extend_from_slice(uname);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                errors += 1;
            }
        }
    }

    if sort && !read_only {
        pw_lines.sort_by_key(|l| {
            split_colon(l)
                .get(2)
                .and_then(|v| parse_u32_bytes(v))
                .unwrap_or(u32::MAX)
        });
        if !write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644) {
            emit_stderr(sys, b"pwck: failed to update /etc/passwd\n");
            return 2;
        }
        if has_shadow {
            let order: Vec<Vec<u8>> = pw_lines
                .iter()
                .filter_map(|l| split_colon(l).into_iter().next())
                .collect();
            sp_lines.sort_by_key(|l| {
                let name = split_colon(l).into_iter().next().unwrap_or_default();
                order.iter().position(|n| *n == name).unwrap_or(usize::MAX)
            });
            if !write_file_with_backup(sys, &sp_path, &join_lines(&sp_lines), 0o600) {
                emit_stderr(sys, b"pwck: failed to update /etc/shadow\n");
                return 2;
            }
        }
    }

    if errors > 0 { 2 } else { 0 }
}

fn run_grpck(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut quiet = false;
    let mut read_only = false;
    let mut sort = false;
    let mut silence_warnings = false;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-q" | b"--quiet" => quiet = true,
            b"-r" | b"--read-only" => read_only = true,
            b"-s" | b"--sort" => sort = true,
            b"-S" | b"--silence-warnings" => silence_warnings = true,
            _ if a.starts_with(b"-") && a.len() > 2 && !a.starts_with(b"--") => {
                for &ch in &a[1..] {
                    match ch {
                        b'q' => quiet = true,
                        b'r' => read_only = true,
                        b's' => sort = true,
                        b'S' => silence_warnings = true,
                        _ => {
                            let msg = format!("grpck: invalid option -- '{}'\n", ch as char);
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        }
                    }
                }
            }
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }

    let gr_path = ops
        .first()
        .map(|p| p.to_vec())
        .unwrap_or_else(|| join_prefix(prefix, b"etc/group"));
    let gs_path = ops
        .get(1)
        .map(|p| p.to_vec())
        .unwrap_or_else(|| join_prefix(prefix, b"etc/gshadow"));
    let pw_path = join_prefix(prefix, b"etc/passwd");

    let Ok(gr_raw) = sys.read_file(&gr_path) else {
        let mut msg = b"grpck: cannot open ".to_vec();
        msg.extend_from_slice(&gr_path);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return 2;
    };
    let mut gr_lines = parse_lines(&gr_raw);
    let gs_res = sys.read_file(&gs_path);
    let has_gshadow = gs_res.is_ok();
    let mut gs_lines = parse_lines(&gs_res.unwrap_or_default());
    let pw_res = sys.read_file(&pw_path);
    let pw_users: Vec<Vec<u8>> = pw_res
        .as_ref()
        .map(|raw| {
            parse_lines(raw)
                .into_iter()
                .filter_map(|l| split_colon(&l).into_iter().next())
                .collect()
        })
        .unwrap_or_default();

    let mut errors = 0usize;
    let mut seen_gr_names: Vec<Vec<u8>> = Vec::new();
    let mut gr_members_map: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();

    for l in &gr_lines {
        let f = split_colon(l);
        if f.len() != 4 {
            let mut msg = b"invalid group file entry: ".to_vec();
            msg.extend_from_slice(l);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            errors += 1;
            continue;
        }
        let gname = &f[0];
        if gname.is_empty() || gname.iter().any(|&b| b == b' ' || b == b'\t') {
            let mut msg = b"invalid group name '".to_vec();
            msg.extend_from_slice(gname);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            errors += 1;
        }
        if seen_gr_names.iter().any(|n| n == gname) {
            let mut msg = b"duplicate group entry '".to_vec();
            msg.extend_from_slice(gname);
            msg.extend_from_slice(b"'\n");
            emit_stderr(sys, &msg);
            errors += 1;
        } else {
            seen_gr_names.push(gname.clone());
        }
        if parse_u32_bytes(&f[2]).is_none() {
            let mut msg = b"group '".to_vec();
            msg.extend_from_slice(gname);
            msg.extend_from_slice(b"': invalid GID\n");
            emit_stderr(sys, &msg);
            errors += 1;
        }
        let mems = split_csv(&f[3]);
        if pw_res.is_ok() {
            for m in &mems {
                if !pw_users.iter().any(|u| u == m) {
                    let mut msg = b"group '".to_vec();
                    msg.extend_from_slice(gname);
                    msg.extend_from_slice(b"': no user '");
                    msg.extend_from_slice(m);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    errors += 1;
                }
            }
        }
        gr_members_map.push((gname.clone(), mems));
    }

    if has_gshadow {
        let mut seen_gs_names: Vec<Vec<u8>> = Vec::new();
        for l in &gs_lines {
            let f = split_colon(l);
            if f.len() != 4 {
                let mut msg = b"invalid shadow group file entry: ".to_vec();
                msg.extend_from_slice(l);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                errors += 1;
                continue;
            }
            let gname = &f[0];
            if gname.is_empty() {
                emit_stderr(sys, b"invalid shadow group file entry (empty group)\n");
                errors += 1;
                continue;
            }
            if seen_gs_names.iter().any(|n| n == gname) {
                let mut msg = b"duplicate shadow group entry '".to_vec();
                msg.extend_from_slice(gname);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                errors += 1;
            } else {
                seen_gs_names.push(gname.clone());
            }
            if !seen_gr_names.iter().any(|n| n == gname) {
                let mut msg = b"no matching group file entry in /etc/group for '".to_vec();
                msg.extend_from_slice(gname);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                errors += 1;
            }
            let admins = split_csv(&f[2]);
            let mems = split_csv(&f[3]);
            if pw_res.is_ok() {
                for u in admins.iter().chain(mems.iter()) {
                    if !pw_users.iter().any(|pu| pu == u) {
                        let mut msg = b"shadow group '".to_vec();
                        msg.extend_from_slice(gname);
                        msg.extend_from_slice(b"': no user '");
                        msg.extend_from_slice(u);
                        msg.extend_from_slice(b"'\n");
                        emit_stderr(sys, &msg);
                        errors += 1;
                    }
                }
            }
            if !silence_warnings && !quiet {
                if let Some((_, gr_mems)) = gr_members_map.iter().find(|(n, _)| n == gname) {
                    let mut a = gr_mems.clone();
                    let mut b = mems;
                    a.sort();
                    a.dedup();
                    b.sort();
                    b.dedup();
                    if a != b {
                        let mut msg = b"group '".to_vec();
                        msg.extend_from_slice(gname);
                        msg.extend_from_slice(b"' has different members in /etc/group and /etc/gshadow\n");
                        emit_stderr(sys, &msg);
                        errors += 1;
                    }
                }
            }
        }
        for gname in &seen_gr_names {
            if !seen_gs_names.iter().any(|n| n == gname) {
                let mut msg = b"no matching group file entry in /etc/gshadow for '".to_vec();
                msg.extend_from_slice(gname);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                errors += 1;
            }
        }
    }

    if sort && !read_only {
        gr_lines.sort_by_key(|l| {
            split_colon(l)
                .get(2)
                .and_then(|v| parse_u32_bytes(v))
                .unwrap_or(u32::MAX)
        });
        if !write_file_with_backup(sys, &gr_path, &join_lines(&gr_lines), 0o644) {
            emit_stderr(sys, b"grpck: failed to update /etc/group\n");
            return 2;
        }
        if has_gshadow {
            let order: Vec<Vec<u8>> = gr_lines
                .iter()
                .filter_map(|l| split_colon(l).into_iter().next())
                .collect();
            gs_lines.sort_by_key(|l| {
                let name = split_colon(l).into_iter().next().unwrap_or_default();
                order.iter().position(|n| *n == name).unwrap_or(usize::MAX)
            });
            if !write_file_with_backup(sys, &gs_path, &join_lines(&gs_lines), 0o600) {
                emit_stderr(sys, b"grpck: failed to update /etc/gshadow\n");
                return 2;
            }
        }
    }

    if errors > 0 { 2 } else { 0 }
}

fn parse_simple_prefix_args<'a>(args: &[&'a [u8]]) -> Option<&'a [u8]> {
    let mut prefix = None;
    let mut i = 0usize;
    while i < args.len() {
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
        }
        i += 1;
    }
    prefix
}

fn run_pwconv(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let prefix = parse_simple_prefix_args(args);
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let defs_path = join_prefix(prefix, b"etc/login.defs");

    let Ok(pw_raw) = sys.read_file(&pw_path) else {
        emit_stderr(sys, b"pwconv: failed to open /etc/passwd\n");
        return 1;
    };
    let defs_raw = sys.read_file(&defs_path).unwrap_or_default();
    let pass_min = read_login_def(&defs_raw, b"PASS_MIN_DAYS").unwrap_or_else(|| b"0".to_vec());
    let pass_max = read_login_def(&defs_raw, b"PASS_MAX_DAYS").unwrap_or_else(|| b"99999".to_vec());
    let pass_warn = read_login_def(&defs_raw, b"PASS_WARN_AGE").unwrap_or_else(|| b"7".to_vec());
    let today_bytes = format!("{}", today_epoch_days(sys)).into_bytes();

    let mut pw_lines = parse_lines(&pw_raw);
    let old_sp_lines = parse_lines(&sys.read_file(&sp_path).unwrap_or_default());
    let mut new_sp_lines: Vec<Vec<u8>> = Vec::new();

    for l in &mut pw_lines {
        let mut pf = split_colon(l);
        if pf.len() < 7 {
            continue;
        }
        let uname = pf[0].clone();
        let old_pw = pf[1].clone();
        if let Some(existing) = old_sp_lines
            .iter()
            .map(|sl| split_colon(sl))
            .find(|sf| sf.first().is_some_and(|u| *u == uname))
        {
            let mut sf = existing;
            ensure_len(&mut sf, 9);
            if old_pw != b"x" && !old_pw.is_empty() {
                sf[1] = old_pw;
                sf[2] = today_bytes.clone();
            }
            new_sp_lines.push(join_colon(&sf));
        } else {
            let sf = vec![
                uname,
                old_pw,
                today_bytes.clone(),
                pass_min.clone(),
                pass_max.clone(),
                pass_warn.clone(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ];
            new_sp_lines.push(join_colon(&sf));
        }
        pf[1] = b"x".to_vec();
        *l = join_colon(&pf);
    }

    if !write_file_with_backup(sys, &sp_path, &join_lines(&new_sp_lines), 0o600)
        || !write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644)
    {
        return 1;
    }
    0
}

fn run_pwunconv(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let prefix = parse_simple_prefix_args(args);
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");

    let Ok(sp_raw) = sys.read_file(&sp_path) else {
        return 0;
    };
    let Ok(pw_raw) = sys.read_file(&pw_path) else {
        emit_stderr(sys, b"pwunconv: failed to open /etc/passwd\n");
        return 1;
    };
    let sp_lines = parse_lines(&sp_raw);
    let mut pw_lines = parse_lines(&pw_raw);

    for l in &mut pw_lines {
        let mut pf = split_colon(l);
        if pf.len() >= 2 && pf[1] == b"x" {
            if let Some(sp_pw) = sp_lines.iter().find_map(|sl| {
                let sf = split_colon(sl);
                if sf.len() >= 2 && sf[0] == pf[0] {
                    Some(sf[1].clone())
                } else {
                    None
                }
            }) {
                pf[1] = sp_pw;
                *l = join_colon(&pf);
            }
        }
    }

    if !write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644) {
        return 1;
    }
    let _ = sys.unlink(&sp_path);
    0
}

fn run_grpconv(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let prefix = parse_simple_prefix_args(args);
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");

    let Ok(gr_raw) = sys.read_file(&gr_path) else {
        emit_stderr(sys, b"grpconv: failed to open /etc/group\n");
        return 1;
    };
    let mut gr_lines = parse_lines(&gr_raw);
    let old_gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());
    let mut new_gs_lines: Vec<Vec<u8>> = Vec::new();

    for l in &mut gr_lines {
        let mut gf = split_colon(l);
        if gf.len() < 4 {
            continue;
        }
        let gname = gf[0].clone();
        let old_pw = gf[1].clone();
        let mems = gf[3].clone();
        if let Some(existing) = old_gs_lines
            .iter()
            .map(|sl| split_colon(sl))
            .find(|sf| sf.first().is_some_and(|g| *g == gname))
        {
            let mut sf = existing;
            ensure_len(&mut sf, 4);
            if old_pw != b"x" && !old_pw.is_empty() {
                sf[1] = old_pw;
            }
            sf[3] = mems;
            new_gs_lines.push(join_colon(&sf));
        } else {
            let sg_pw = if old_pw == b"x" { b"!".to_vec() } else { old_pw };
            new_gs_lines.push(join_colon(&[gname, sg_pw, Vec::new(), mems]));
        }
        gf[1] = b"x".to_vec();
        *l = join_colon(&gf);
    }

    if !write_file_with_backup(sys, &gs_path, &join_lines(&new_gs_lines), 0o600)
        || !write_file_with_backup(sys, &gr_path, &join_lines(&gr_lines), 0o644)
    {
        return 1;
    }
    0
}

fn run_grpunconv(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let prefix = parse_simple_prefix_args(args);
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");

    let Ok(gs_raw) = sys.read_file(&gs_path) else {
        return 0;
    };
    let Ok(gr_raw) = sys.read_file(&gr_path) else {
        emit_stderr(sys, b"grpunconv: failed to open /etc/group\n");
        return 1;
    };
    let gs_lines = parse_lines(&gs_raw);
    let mut gr_lines = parse_lines(&gr_raw);

    for l in &mut gr_lines {
        let mut gf = split_colon(l);
        if gf.len() >= 2 && gf[1] == b"x" {
            if let Some(sg_pw) = gs_lines.iter().find_map(|sl| {
                let sf = split_colon(sl);
                if sf.len() >= 2 && sf[0] == gf[0] {
                    Some(sf[1].clone())
                } else {
                    None
                }
            }) {
                gf[1] = sg_pw;
                *l = join_colon(&gf);
            }
        }
    }

    if !write_file_with_backup(sys, &gr_path, &join_lines(&gr_lines), 0o644) {
        return 1;
    }
    let _ = sys.unlink(&gs_path);
    0
}

fn parse_user_range(spec: &[u8], pw_lines: &[Vec<u8>]) -> Option<(u32, u32)> {
    if let Some(dash) = spec.iter().position(|&b| b == b'-') {
        let left = &spec[..dash];
        let right = &spec[dash + 1..];
        let min = if left.is_empty() { 0 } else { parse_u32_bytes(left)? };
        let max = if right.is_empty() { u32::MAX } else { parse_u32_bytes(right)? };
        return Some((min, max));
    }
    if let Some(uid) = parse_u32_bytes(spec) {
        return Some((uid, uid));
    }
    pw_lines.iter().find_map(|l| {
        let f = split_colon(l);
        if f.len() >= 3 && f[0].as_slice() == spec {
            let uid = parse_u32_bytes(&f[2])?;
            Some((uid, uid))
        } else {
            None
        }
    })
}

fn cstr_slice(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

fn run_faillog(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut all = false;
    let mut reset = false;
    let mut max_arg: Option<i16> = None;
    let mut lock_arg: Option<i64> = None;
    let mut time_days: Option<i64> = None;
    let mut user_arg: Option<&[u8]> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-a" | b"--all" => all = true,
            b"-r" | b"--reset" => reset = true,
            b"-m" | b"--maximum" if i + 1 < args.len() => {
                i += 1;
                let Some(v) = parse_i64_bytes(args[i]).and_then(|x| i16::try_from(x).ok()) else {
                    emit_stderr(sys, b"faillog: invalid numeric argument for -m\n");
                    return 2;
                };
                max_arg = Some(v);
            }
            b"-l" | b"--lock-secs" if i + 1 < args.len() => {
                i += 1;
                let Some(v) = parse_i64_bytes(args[i]) else {
                    emit_stderr(sys, b"faillog: invalid numeric argument for -l\n");
                    return 2;
                };
                lock_arg = Some(v);
            }
            b"-t" | b"--time" if i + 1 < args.len() => {
                i += 1;
                let Some(v) = parse_i64_bytes(args[i]) else {
                    emit_stderr(sys, b"faillog: invalid numeric argument for -t\n");
                    return 2;
                };
                time_days = Some(v);
            }
            b"-u" | b"--user" if i + 1 < args.len() => {
                i += 1;
                user_arg = Some(args[i]);
            }
            _ => {}
        }
        i += 1;
    }

    let pw_path = join_prefix(prefix, b"etc/passwd");
    let fl_path = join_prefix(prefix, b"var/log/faillog");
    let pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    let mut buf = sys.read_file(&fl_path).unwrap_or_default();

    let range = if let Some(u) = user_arg {
        let Some(r) = parse_user_range(u, &pw_lines) else {
            let mut msg = b"faillog: Unknown user or range: ".to_vec();
            msg.extend_from_slice(u);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        };
        Some(r)
    } else {
        None
    };

    let mut targets: Vec<(u32, Vec<u8>)> = Vec::new();
    for l in &pw_lines {
        let f = split_colon(l);
        if f.len() >= 3 {
            if let Some(uid) = parse_u32_bytes(&f[2]) {
                if range.is_none_or(|(lo, hi)| uid >= lo && uid <= hi) {
                    targets.push((uid, f[0].clone()));
                }
            }
        }
    }
    if let Some((lo, hi)) = range {
        if lo == hi && targets.is_empty() {
            targets.push((lo, format!("{lo}").into_bytes()));
        }
    }

    if reset || max_arg.is_some() || lock_arg.is_some() {
        let max_uid = targets.iter().map(|(u, _)| *u).max().unwrap_or(0);
        let needed = (max_uid as usize + 1).saturating_mul(FAILLOG_REC_SIZE);
        if buf.len() < needed {
            buf.resize(needed, 0);
        }
        for &(uid, _) in &targets {
            let off = (uid as usize) * FAILLOG_REC_SIZE;
            if reset {
                buf[off..off + 2].copy_from_slice(&0i16.to_le_bytes());
            }
            if let Some(m) = max_arg {
                buf[off + 2..off + 4].copy_from_slice(&m.to_le_bytes());
            }
            if let Some(lk) = lock_arg {
                buf[off + 24..off + 32].copy_from_slice(&lk.to_le_bytes());
            }
        }
        if !write_raw_file(sys, &fl_path, &buf, 0o600) {
            return 1;
        }
        return 0;
    }

    let now = sys.clock_realtime_sec().unwrap_or(0);
    let mut out = b"Login       Failures Maximum Latest                   On\n\n".to_vec();
    for (uid, name) in &targets {
        let off = (*uid as usize).saturating_mul(FAILLOG_REC_SIZE);
        let (fail_cnt, fail_max, fail_line, fail_time) = if off + FAILLOG_REC_SIZE <= buf.len() {
            let rec = &buf[off..off + FAILLOG_REC_SIZE];
            (
                i16::from_le_bytes([rec[0], rec[1]]),
                i16::from_le_bytes([rec[2], rec[3]]),
                cstr_slice(&rec[4..16]).to_vec(),
                i64::from_le_bytes([
                    rec[16], rec[17], rec[18], rec[19], rec[20], rec[21], rec[22], rec[23],
                ]),
            )
        } else {
            (0, 0, Vec::new(), 0)
        };

        if let Some(days) = time_days {
            if fail_time == 0 || now.saturating_sub(fail_time) > days.saturating_mul(86_400) {
                continue;
            }
        }
        if !all && user_arg.is_none() && fail_cnt == 0 {
            continue;
        }
        let name_str = alloc::string::String::from_utf8_lossy(name);
        let line_str = alloc::string::String::from_utf8_lossy(&fail_line);
        let latest = if fail_time == 0 {
            Vec::new()
        } else {
            format_unix_sec_ymdhms(fail_time)
        };
        let latest_str = alloc::string::String::from_utf8_lossy(&latest);
        out.extend_from_slice(
            format!("{name_str:<12} {fail_cnt:<8} {fail_max:<7} {latest_str:<25} {line_str}\n")
                .as_bytes(),
        );
    }
    match write_stdout_checked(sys, prog, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn run_lastlog(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut active_only = false;
    let mut clear_rec = false;
    let mut set_rec = false;
    let mut before_days: Option<i64> = None;
    let mut time_days: Option<i64> = None;
    let mut user_arg: Option<&[u8]> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-a" | b"--active" => active_only = true,
            b"-C" | b"--clear" => clear_rec = true,
            b"-S" | b"--set" => set_rec = true,
            b"-b" | b"--before" if i + 1 < args.len() => {
                i += 1;
                let Some(v) = parse_i64_bytes(args[i]) else {
                    emit_stderr(sys, b"lastlog: invalid numeric argument for -b\n");
                    return 2;
                };
                before_days = Some(v);
            }
            b"-t" | b"--time" if i + 1 < args.len() => {
                i += 1;
                let Some(v) = parse_i64_bytes(args[i]) else {
                    emit_stderr(sys, b"lastlog: invalid numeric argument for -t\n");
                    return 2;
                };
                time_days = Some(v);
            }
            b"-u" | b"--user" if i + 1 < args.len() => {
                i += 1;
                user_arg = Some(args[i]);
            }
            _ => {}
        }
        i += 1;
    }

    if (clear_rec || set_rec) && user_arg.is_none() {
        emit_stderr(sys, b"lastlog: Option -C or -S requires -u\n");
        return 2;
    }
    if clear_rec && set_rec {
        emit_stderr(sys, b"lastlog: Options -C and -S cannot be used together\n");
        return 2;
    }

    let pw_path = join_prefix(prefix, b"etc/passwd");
    let ll_path = join_prefix(prefix, b"var/log/lastlog");
    let pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    let mut buf = sys.read_file(&ll_path).unwrap_or_default();

    let range = if let Some(u) = user_arg {
        let Some(r) = parse_user_range(u, &pw_lines) else {
            let mut msg = b"lastlog: Unknown user or range: ".to_vec();
            msg.extend_from_slice(u);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        };
        Some(r)
    } else {
        None
    };

    let mut targets: Vec<(u32, Vec<u8>)> = Vec::new();
    for l in &pw_lines {
        let f = split_colon(l);
        if f.len() >= 3 {
            if let Some(uid) = parse_u32_bytes(&f[2]) {
                if range.is_none_or(|(lo, hi)| uid >= lo && uid <= hi) {
                    targets.push((uid, f[0].clone()));
                }
            }
        }
    }
    if let Some((lo, hi)) = range {
        if lo == hi && targets.is_empty() {
            targets.push((lo, format!("{lo}").into_bytes()));
        }
    }

    let now = sys.clock_realtime_sec().unwrap_or(0);
    if clear_rec || set_rec {
        let max_uid = targets.iter().map(|(u, _)| *u).max().unwrap_or(0);
        let needed = (max_uid as usize + 1).saturating_mul(LASTLOG_REC_SIZE);
        if buf.len() < needed {
            buf.resize(needed, 0);
        }
        for &(uid, _) in &targets {
            let off = (uid as usize) * LASTLOG_REC_SIZE;
            if clear_rec {
                buf[off..off + LASTLOG_REC_SIZE].fill(0);
            } else {
                let ts = (now.max(0) as u32).to_le_bytes();
                buf[off..off + 4].copy_from_slice(&ts);
            }
        }
        if !write_raw_file(sys, &ll_path, &buf, 0o644) {
            return 1;
        }
        return 0;
    }

    let mut out = b"Username         Port     From                                       Latest\n".to_vec();
    for (uid, name) in &targets {
        let off = (*uid as usize).saturating_mul(LASTLOG_REC_SIZE);
        let (ll_time, ll_line, ll_host) = if off + LASTLOG_REC_SIZE <= buf.len() {
            let rec = &buf[off..off + LASTLOG_REC_SIZE];
            (
                u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]),
                cstr_slice(&rec[4..36]).to_vec(),
                cstr_slice(&rec[36..292]).to_vec(),
            )
        } else {
            (0, Vec::new(), Vec::new())
        };

        if active_only && ll_time == 0 {
            continue;
        }
        if let Some(days) = time_days {
            if ll_time == 0 || now.saturating_sub(ll_time as i64) > days.saturating_mul(86_400) {
                continue;
            }
        }
        if let Some(days) = before_days {
            if ll_time == 0 || now.saturating_sub(ll_time as i64) <= days.saturating_mul(86_400) {
                continue;
            }
        }
        let name_str = alloc::string::String::from_utf8_lossy(name);
        if ll_time == 0 {
            out.extend_from_slice(format!("{name_str:<16}                           **Never logged in**\n").as_bytes());
        } else {
            let line_str = alloc::string::String::from_utf8_lossy(&ll_line);
            let host_str = alloc::string::String::from_utf8_lossy(&ll_host);
            let latest = format_unix_sec_ymdhms(ll_time as i64);
            let latest_str = alloc::string::String::from_utf8_lossy(&latest);
            out.extend_from_slice(
                format!("{name_str:<16} {line_str:<8} {host_str:<42} {latest_str}\n").as_bytes(),
            );
        }
    }
    match write_stdout_checked(sys, prog, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn run_sg(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut login_shell = false;
    let mut command: Option<Vec<u8>> = None;
    let mut group_arg: Option<&[u8]> = None;
    let mut cmd_parts: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-" || a == b"-l") && group_arg.is_none() {
            login_shell = true;
        } else if a == b"-c" && i + 1 < args.len() && group_arg.is_some() && command.is_none() {
            i += 1;
            command = Some(args[i].to_vec());
        } else if group_arg.is_none() && !a.starts_with(b"-") {
            group_arg = Some(a);
        } else if group_arg.is_some() {
            cmd_parts.push(a);
        } else {
            emit_stderr(sys, b"Usage: sg [-] group [[-c] command]\n");
            return 1;
        }
        i += 1;
    }

    let Some(group) = group_arg else {
        emit_stderr(sys, b"Usage: sg [-] group [[-c] command]\n");
        return 1;
    };

    if command.is_none() && !cmd_parts.is_empty() {
        let mut joined = Vec::new();
        for (idx, p) in cmd_parts.iter().enumerate() {
            if idx > 0 {
                joined.push(b' ');
            }
            joined.extend_from_slice(p);
        }
        command = Some(joined);
    }

    let caller_uid = sys.getuid();
    let pw_raw = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let caller_pw = parse_lines(&pw_raw).into_iter().find_map(|l| {
        let f = split_colon(&l);
        if f.len() >= 7 && parse_u32_bytes(&f[2]) == Some(caller_uid) {
            let gid = parse_u32_bytes(&f[3])?;
            let sh = if f[6].is_empty() { b"/bin/sh".to_vec() } else { f[6].clone() };
            Some((f[0].clone(), gid, sh))
        } else {
            None
        }
    });
    let (caller_name, caller_gid, caller_shell) = match caller_pw {
        Some(v) => v,
        None => {
            emit_stderr(sys, b"sg: who are you?\n");
            return 1;
        }
    };

    let gr_raw = sys.read_file(b"/etc/group").unwrap_or_default();
    let gr_entry = parse_lines(&gr_raw).into_iter().find_map(|l| {
        let f = split_colon(&l);
        if f.len() >= 3 && (f[0].as_slice() == group || parse_u32_bytes(group) == parse_u32_bytes(&f[2])) {
            let gid = parse_u32_bytes(&f[2])?;
            let mems = f.get(3).map(|m| split_csv(m)).unwrap_or_default();
            Some((f[0].clone(), f[1].clone(), gid, mems))
        } else {
            None
        }
    });
    let Some((gr_name, gr_pw, target_gid, gr_mems)) = gr_entry else {
        let mut msg = b"sg: group '".to_vec();
        msg.extend_from_slice(group);
        msg.extend_from_slice(b"' does not exist\n");
        emit_stderr(sys, &msg);
        return 1;
    };

    let gs_raw = sys.read_file(b"/etc/gshadow").unwrap_or_default();
    let gs_entry = parse_lines(&gs_raw).into_iter().find_map(|l| {
        let f = split_colon(&l);
        if f.len() >= 2 && f[0] == gr_name {
            let mems = f.get(3).map(|m| split_csv(m)).unwrap_or_default();
            Some((f[1].clone(), mems))
        } else {
            None
        }
    });

    let is_member = caller_uid == 0
        || target_gid == caller_gid
        || gr_mems.contains(&caller_name)
        || gs_entry.as_ref().is_some_and(|(_, gm)| gm.contains(&caller_name));

    if !is_member {
        let stored_pw = if gr_pw == b"x" {
            gs_entry.map(|(p, _)| p).unwrap_or_default()
        } else {
            gr_pw
        };
        if stored_pw.is_empty() || stored_pw == b"!" || stored_pw == b"*" {
            emit_stderr(sys, b"sg: Permission denied.\n");
            return 1;
        }
        let Some(try_pw) = read_password_noecho(sys, Some(b"Password: "), true) else {
            emit_stderr(sys, b"Invalid password.\n");
            return 1;
        };
        if !verify_crypt(&try_pw, &stored_pw) {
            emit_stderr(sys, b"Invalid password.\n");
            return 1;
        }
    }

    if sys.geteuid() == 0 {
        if let Ok(mut groups) = sys.getgroups() {
            if !groups.contains(&target_gid) {
                groups.push(target_gid);
                let _ = sys.setgroups(&groups);
            }
        }
    }
    if let Err(e) = sys.setgid(target_gid) {
        let mut msg = b"sg: setgid failed: ".to_vec();
        append_strerror(&mut msg, e);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return 1;
    }
    if sys.geteuid() == 0 && sys.setuid(caller_uid).is_err() {
        emit_stderr(sys, b"sg: setuid failed\n");
        return 1;
    }

    let errno = if let Some(ref cmd) = command {
        sys.execvp(b"/bin/sh", &[b"/bin/sh", b"-c", cmd.as_slice()])
    } else if login_shell {
        sys.execvp(&caller_shell, &[&caller_shell, b"-l"])
    } else {
        sys.execvp(&caller_shell, &[&caller_shell])
    };
    let mut msg = b"sg: exec failed: ".to_vec();
    append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
    if errno == 2 { 127 } else { 126 }
}

fn run_vipw_vigr(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut use_group = prog == b"vigr";
    let mut use_shadow = false;
    let mut quiet = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = parse_root_or_prefix(args, &mut i, false) {
            prefix = Some(p);
            i += 1;
            continue;
        }
        match a {
            b"-g" | b"--group" => use_group = true,
            b"-p" | b"--passwd" => use_group = false,
            b"-s" | b"--shadow" => use_shadow = true,
            b"-q" | b"--quiet" => quiet = true,
            _ => {}
        }
        i += 1;
    }

    let rel = match (use_group, use_shadow) {
        (false, false) => b"etc/passwd".as_slice(),
        (false, true) => b"etc/shadow".as_slice(),
        (true, false) => b"etc/group".as_slice(),
        (true, true) => b"etc/gshadow".as_slice(),
    };
    let orig_file = join_prefix(prefix, rel);

    let lock_fd = if prefix.is_none() {
        match sys.acquire_pwd_lock() {
            Ok(fd) => fd,
            Err(e) => {
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": cannot get lock: ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    } else {
        let lock_path = join_prefix(prefix, b"etc/.pwd.lock");
        match sys.open_create_mode(&lock_path, 0o600, false, false) {
            Ok(fd) => fd,
            Err(_) => match sys.acquire_pwd_lock() {
                Ok(fd) => fd,
                Err(e) => {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": cannot get lock: ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            },
        }
    };

    let Ok(orig_bytes) = sys.read_file(&orig_file) else {
        let _ = sys.close_fd(lock_fd);
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": cannot open ");
        msg.extend_from_slice(&orig_file);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return 1;
    };

    let pid = sys.getpid();
    let mut tmp_file = Vec::new();
    let mut tmp_fd_opt = None;
    for attempt in 0..16u32 {
        let cand = join_prefix(prefix, format!("etc/.vipw.{pid}.{attempt}").as_bytes());
        match sys.open_create_mode(&cand, 0o600, true, true) {
            Ok(fd) => {
                tmp_file = cand;
                tmp_fd_opt = Some(fd);
                break;
            }
            Err(17) => continue,
            Err(e) => {
                let _ = sys.close_fd(lock_fd);
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": can't create temporary file: ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    }
    let Some(tmp_fd) = tmp_fd_opt else {
        let _ = sys.close_fd(lock_fd);
        emit_stderr(sys, b"vipw: can't create temporary file\n");
        return 1;
    };

    if sys.write_fd(tmp_fd, &orig_bytes).is_err() {
        let _ = sys.close_fd(tmp_fd);
        let _ = sys.unlink(&tmp_file);
        let _ = sys.close_fd(lock_fd);
        return 1;
    }
    let _ = sys.close_fd(tmp_fd);

    let editor = sys
        .env_var(b"VISUAL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"EDITOR").filter(|v| !v.is_empty()))
        .unwrap_or_else(|| b"/usr/bin/vi".to_vec());
    let first_tok = editor
        .split(|&b| b == b' ' || b == b'\t')
        .find(|s| !s.is_empty())
        .unwrap_or(&editor);
    let argv0 = first_tok.rsplit(|&b| b == b'/').next().unwrap_or(first_tok);

    match sys.run_editor_wait(&editor, argv0, &tmp_file) {
        Ok(wstatus) => {
            let exited = (wstatus & 0x7f) == 0;
            let code = (wstatus >> 8) & 0xff;
            if !exited || code != 0 {
                let _ = sys.unlink(&tmp_file);
                let _ = sys.close_fd(lock_fd);
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": editor exited with non-zero status\n");
                emit_stderr(sys, &msg);
                return 1;
            }
        }
        Err(e) => {
            let _ = sys.unlink(&tmp_file);
            let _ = sys.close_fd(lock_fd);
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": failed to run editor: ");
            append_strerror(&mut msg, e);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        }
    }

    let edited_bytes = sys.read_file(&tmp_file).unwrap_or_default();
    if edited_bytes == orig_bytes {
        let _ = sys.unlink(&tmp_file);
        let _ = sys.close_fd(lock_fd);
        if !quiet {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(&orig_file);
            msg.extend_from_slice(b" unchanged\n");
            let _ = write_stdout_checked(sys, prog, &msg, 1);
        }
        return 0;
    }

    let mode = if use_shadow { 0o600 } else { 0o644 };
    let _ = sys.chmod_path(&tmp_file, mode);
    let mut bak = orig_file.clone();
    bak.push(b'-');
    if let Ok(fd) = sys.open_truncate_target(&bak, false) {
        let _ = sys.write_fd(fd, &orig_bytes);
        let _ = sys.close_fd(fd);
        let _ = sys.chmod_path(&bak, mode);
    }
    if sys.rename_noreplace(&tmp_file, &orig_file, false).is_err() {
        let _ = sys.close_fd(lock_fd);
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": failed to replace ");
        msg.extend_from_slice(&orig_file);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return 1;
    }
    let _ = sys.close_fd(lock_fd);
    0
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = normalize_shadow_name(program_name);
    match prog {
        b"getsubids" => run_getsubids(prog, args, sys),
        b"newuidmap" | b"newgidmap" => run_newidmap(prog, args, sys),
        b"nologin" => crate::nologin::run(prog, args, sys),
        b"chage" => run_chage(prog, args, sys),
        b"chpasswd" | b"chgpasswd" => run_chpasswd(prog, args, sys),
        b"groupadd" => run_groupadd(prog, args, sys),
        b"groupdel" => run_groupdel(prog, args, sys),
        b"groupmod" => run_groupmod(prog, args, sys),
        b"useradd" => run_useradd(prog, args, sys),
        b"userdel" => run_userdel(prog, args, sys),
        b"usermod" => run_usermod(prog, args, sys),
        b"faillog" => run_faillog(prog, args, sys),
        b"lastlog" => run_lastlog(prog, args, sys),
        b"passwd" => run_passwd(prog, args, sys),
        b"newusers" => run_newusers(prog, args, sys),
        b"gpasswd" => run_gpasswd(prog, args, sys),
        b"pwck" => run_pwck(prog, args, sys),
        b"grpck" => run_grpck(prog, args, sys),
        b"pwconv" => run_pwconv(prog, args, sys),
        b"pwunconv" => run_pwunconv(prog, args, sys),
        b"grpconv" => run_grpconv(prog, args, sys),
        b"grpunconv" => run_grpunconv(prog, args, sys),
        b"sg" => run_sg(prog, args, sys),
        b"vipw" | b"vigr" => run_vipw_vigr(prog, args, sys),
        b"chfn" => crate::chfn::run(prog, args, sys),
        b"chsh" => crate::chsh::run(prog, args, sys),
        b"login" => crate::login::run(prog, args, sys),
        b"newgrp" => crate::newgrp::run(prog, args, sys),
        b"su" => crate::su::run(prog, args, sys),
        _ => 127,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn seed_root_tree(sys: &mut MockSys, root: &str) {
        let pw = format!("{root}/etc/passwd").into_bytes();
        let sp = format!("{root}/etc/shadow").into_bytes();
        let gr = format!("{root}/etc/group").into_bytes();
        let gs = format!("{root}/etc/gshadow").into_bytes();
        let ld = format!("{root}/etc/login.defs").into_bytes();
        sys.files.insert(
            pw,
            b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\n".to_vec(),
        );
        sys.files.insert(
            sp,
            b"root:$6$salt0000$hash:19000:0:99999:7:::\nalice:$6$salt1111$hash:19000:0:99999:7:::\n".to_vec(),
        );
        sys.files.insert(
            gr,
            b"root:x:0:\nalice:x:1000:\ndevs:x:2000:alice\n".to_vec(),
        );
        sys.files.insert(
            gs,
            b"root:!::\nalice:!::\ndevs:!::alice\n".to_vec(),
        );
        sys.files.insert(ld, b"ENCRYPT_METHOD SHA512\nUID_MIN 1000\nGID_MIN 1000\n".to_vec());
    }

    #[test]
    fn test_chpasswd_sha512_and_chgpasswd_md5_under_root() {
        let mut sys = MockSys::default();
        sys.now_sec = 20_000 * 86_400;
        seed_root_tree(&mut sys, "/tmp/root");
        sys.stdin = b"alice:s3cr3t\n".to_vec();

        let rc = run(b"chpasswd", &[b"-R", b"/tmp/root"], &mut sys);
        assert_eq!(rc, 0);
        let sp = sys.read_file(b"/tmp/root/etc/shadow").unwrap();
        let alice_line = parse_lines(&sp)
            .into_iter()
            .find(|l| l.starts_with(b"alice:"))
            .unwrap();
        let fields = split_colon(&alice_line);
        assert!(fields[1].starts_with(b"$6$"));
        assert!(verify_crypt(b"s3cr3t", &fields[1]));
        assert_eq!(fields[2], b"20000");

        let mut sys2 = MockSys::default();
        seed_root_tree(&mut sys2, "/tmp/root");
        sys2.stdin = b"devs:grppass\n".to_vec();
        let rc2 = run(b"chgpasswd", &[b"-R", b"/tmp/root", b"-m"], &mut sys2);
        assert_eq!(rc2, 0);
        let gs = sys2.read_file(b"/tmp/root/etc/gshadow").unwrap();
        let devs_line = parse_lines(&gs)
            .into_iter()
            .find(|l| l.starts_with(b"devs:"))
            .unwrap();
        let gfields = split_colon(&devs_line);
        assert!(gfields[1].starts_with(b"$1$"));
        assert!(verify_crypt(b"grppass", &gfields[1]));
    }

    #[test]
    fn test_passwd_status_lock_unlock_delete_expire_stdin() {
        let mut sys = MockSys::default();
        sys.now_sec = 19_500 * 86_400;
        seed_root_tree(&mut sys, "/tmp/root");

        // -S alice
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-S", b"alice"], &mut sys), 0);
        assert!(sys.stdout.starts_with(b"alice P "));
        sys.stdout.clear();

        // -l alice
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-l", b"alice"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-S", b"alice"], &mut sys), 0);
        assert!(sys.stdout.starts_with(b"alice L "));
        sys.stdout.clear();

        // -u alice
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-u", b"alice"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-S", b"alice"], &mut sys), 0);
        assert!(sys.stdout.starts_with(b"alice P "));
        sys.stdout.clear();

        // -d alice
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-d", b"alice"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-S", b"alice"], &mut sys), 0);
        assert!(sys.stdout.starts_with(b"alice NP "));
        sys.stdout.clear();

        // -s alice (stdin)
        sys.stdin = b"newpw42\n".to_vec();
        sys.stdin_pos = 0;
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-s", b"alice"], &mut sys), 0);
        let sp = sys.read_file(b"/tmp/root/etc/shadow").unwrap();
        let alice_f = split_colon(&parse_lines(&sp)[1]);
        assert!(alice_f[1].starts_with(b"$6$"));
        assert!(verify_crypt(b"newpw42", &alice_f[1]));

        // -e alice (expire lstchg = 0)
        assert_eq!(run(b"passwd", &[b"-R", b"/tmp/root", b"-e", b"alice"], &mut sys), 0);
        let sp2 = sys.read_file(b"/tmp/root/etc/shadow").unwrap();
        let alice_f2 = split_colon(&parse_lines(&sp2)[1]);
        assert_eq!(alice_f2[2], b"0");
    }

    #[test]
    fn test_pwconv_pwunconv_and_grpconv_grpunconv() {
        let mut sys = MockSys::default();
        sys.now_sec = 20_000 * 86_400;
        sys.files.insert(
            b"/tmp/root/etc/passwd".to_vec(),
            b"bob:$6$abc$xyz:1001:1001::/home/bob:/bin/sh\n".to_vec(),
        );
        sys.files.insert(
            b"/tmp/root/etc/group".to_vec(),
            b"bob:$1$aa$bb:1001:bob\n".to_vec(),
        );

        assert_eq!(run(b"pwconv", &[b"-R", b"/tmp/root"], &mut sys), 0);
        let pw = sys.read_file(b"/tmp/root/etc/passwd").unwrap();
        let sp = sys.read_file(b"/tmp/root/etc/shadow").unwrap();
        assert!(pw.starts_with(b"bob:x:1001:1001:"));
        assert!(sp.starts_with(b"bob:$6$abc$xyz:20000:"));

        assert_eq!(run(b"pwunconv", &[b"-R", b"/tmp/root"], &mut sys), 0);
        let pw2 = sys.read_file(b"/tmp/root/etc/passwd").unwrap();
        assert!(pw2.starts_with(b"bob:$6$abc$xyz:1001:1001:"));
        assert!(sys.unlinks.contains(&b"/tmp/root/etc/shadow".to_vec()));

        assert_eq!(run(b"grpconv", &[b"-R", b"/tmp/root"], &mut sys), 0);
        let gr = sys.read_file(b"/tmp/root/etc/group").unwrap();
        let gs = sys.read_file(b"/tmp/root/etc/gshadow").unwrap();
        assert!(gr.starts_with(b"bob:x:1001:bob"));
        assert!(gs.starts_with(b"bob:$1$aa$bb::bob"));

        assert_eq!(run(b"grpunconv", &[b"-R", b"/tmp/root"], &mut sys), 0);
        let gr2 = sys.read_file(b"/tmp/root/etc/group").unwrap();
        assert!(gr2.starts_with(b"bob:$1$aa$bb:1001:bob"));
        assert!(sys.unlinks.contains(&b"/tmp/root/etc/gshadow".to_vec()));
    }

    #[test]
    fn test_pwck_and_grpck() {
        let mut sys = MockSys::default();
        seed_root_tree(&mut sys, "/tmp/root");
        assert_eq!(run(b"pwck", &[b"-R", b"/tmp/root", b"-r"], &mut sys), 0);
        assert_eq!(run(b"grpck", &[b"-R", b"/tmp/root", b"-r"], &mut sys), 0);

        // Corrupt passwd: missing shadow entry + bad gid
        sys.files.insert(
            b"/tmp/root/etc/passwd".to_vec(),
            b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\nghost:x:1002:9999::/home/ghost:/bin/sh\n".to_vec(),
        );
        assert_eq!(run(b"pwck", &[b"-R", b"/tmp/root", b"-r"], &mut sys), 2);
        assert!(!sys.stderr.is_empty());

        // Corrupt group: unknown member
        sys.stderr.clear();
        sys.files.insert(
            b"/tmp/root/etc/group".to_vec(),
            b"root:x:0:\nalice:x:1000:\ndevs:x:2000:alice,nobody\n".to_vec(),
        );
        assert_eq!(run(b"grpck", &[b"-R", b"/tmp/root", b"-r"], &mut sys), 2);
        assert!(!sys.stderr.is_empty());
    }

    #[test]
    fn test_gpasswd_add_del_members_restrict() {
        let mut sys = MockSys::default();
        seed_root_tree(&mut sys, "/tmp/root");
        // Add carol to passwd
        let mut pw = sys.read_file(b"/tmp/root/etc/passwd").unwrap();
        pw.extend_from_slice(b"carol:x:1001:1001::/home/carol:/bin/sh\n");
        sys.files.insert(b"/tmp/root/etc/passwd".to_vec(), pw);

        assert_eq!(run(b"gpasswd", &[b"-Q", b"/tmp/root", b"-a", b"carol", b"devs"], &mut sys), 0);
        let gr = sys.read_file(b"/tmp/root/etc/group").unwrap();
        assert!(gr.windows(11).any(|w| w == b"alice,carol"));

        assert_eq!(run(b"gpasswd", &[b"-Q", b"/tmp/root", b"-d", b"alice", b"devs"], &mut sys), 0);
        let gr2 = sys.read_file(b"/tmp/root/etc/group").unwrap();
        assert!(parse_lines(&gr2).iter().any(|l| l == b"devs:x:2000:carol"));

        assert_eq!(
            run(b"gpasswd", &[b"-Q", b"/tmp/root", b"-M", b"alice,carol", b"devs"], &mut sys),
            0
        );
        let gr3 = sys.read_file(b"/tmp/root/etc/group").unwrap();
        assert!(parse_lines(&gr3).iter().any(|l| l == b"devs:x:2000:alice,carol"));

        assert_eq!(run(b"gpasswd", &[b"-Q", b"/tmp/root", b"-R", b"devs"], &mut sys), 0);
        let gs = sys.read_file(b"/tmp/root/etc/gshadow").unwrap();
        assert!(parse_lines(&gs).iter().any(|l| l == b"devs:*::alice,carol"));
    }

    #[test]
    fn test_newusers_creates_accounts_hashes_and_homes() {
        let mut sys = MockSys::default();
        sys.now_sec = 20_100 * 86_400;
        seed_root_tree(&mut sys, "/tmp/root");
        sys.stdin = b"dave:secretpw:::Dave User:/home/dave:/bin/bash\n".to_vec();

        assert_eq!(run(b"newusers", &[b"-R", b"/tmp/root"], &mut sys), 0);
        let pw = sys.read_file(b"/tmp/root/etc/passwd").unwrap();
        assert!(parse_lines(&pw).iter().any(|l| l.starts_with(b"dave:x:1001:")));
        let sp = sys.read_file(b"/tmp/root/etc/shadow").unwrap();
        let dave_sp = parse_lines(&sp).into_iter().find(|l| l.starts_with(b"dave:")).unwrap();
        let f = split_colon(&dave_sp);
        assert!(f[1].starts_with(b"$6$"));
        assert!(verify_crypt(b"secretpw", &f[1]));
        assert!(sys.dirs.contains(&b"/tmp/root/home/dave".to_vec()));
    }

    #[test]
    fn test_faillog_and_lastlog_binary_records() {
        let mut sys = MockSys::default();
        sys.now_sec = 1_700_000_000;
        seed_root_tree(&mut sys, "/tmp/root");

        // Write a faillog entry for uid 1000
        let mut fl = vec![0u8; 1001 * FAILLOG_REC_SIZE];
        let off = 1000 * FAILLOG_REC_SIZE;
        fl[off..off + 2].copy_from_slice(&3i16.to_le_bytes());
        fl[off + 2..off + 4].copy_from_slice(&5i16.to_le_bytes());
        fl[off + 4..off + 9].copy_from_slice(b"tty1\0");
        fl[off + 16..off + 24].copy_from_slice(&1_699_999_000i64.to_le_bytes());
        sys.files.insert(b"/tmp/root/var/log/faillog".to_vec(), fl);

        assert_eq!(run(b"faillog", &[b"-R", b"/tmp/root", b"-u", b"alice"], &mut sys), 0);
        let out_str = alloc::string::String::from_utf8_lossy(&sys.stdout);
        assert!(out_str.contains("alice"));
        assert!(out_str.contains("tty1"));

        // Reset faillog
        assert_eq!(run(b"faillog", &[b"-R", b"/tmp/root", b"-r", b"-u", b"alice"], &mut sys), 0);
        let fl2 = sys.read_file(b"/tmp/root/var/log/faillog").unwrap();
        assert_eq!(i16::from_le_bytes([fl2[off], fl2[off + 1]]), 0);

        // Set and read lastlog for uid 1000
        assert_eq!(run(b"lastlog", &[b"-R", b"/tmp/root", b"-S", b"-u", b"alice"], &mut sys), 0);
        let ll = sys.read_file(b"/tmp/root/var/log/lastlog").unwrap();
        let ll_off = 1000 * LASTLOG_REC_SIZE;
        assert_eq!(
            u32::from_le_bytes([ll[ll_off], ll[ll_off + 1], ll[ll_off + 2], ll[ll_off + 3]]),
            1_700_000_000
        );
        sys.stdout.clear();
        assert_eq!(run(b"lastlog", &[b"-R", b"/tmp/root", b"-u", b"alice"], &mut sys), 0);
        assert!(!alloc::string::String::from_utf8_lossy(&sys.stdout).contains("**Never logged in**"));

        // Clear lastlog
        assert_eq!(run(b"lastlog", &[b"-R", b"/tmp/root", b"-C", b"-u", b"alice"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"lastlog", &[b"-R", b"/tmp/root", b"-u", b"alice"], &mut sys), 0);
        assert!(alloc::string::String::from_utf8_lossy(&sys.stdout).contains("**Never logged in**"));
    }

    #[test]
    fn test_newuidmap_newgidmap_and_shadow_delegation() {
        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.euid = 1000;
        sys.gid = 1000;
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"alice:x:1000:1000::/home/alice:/bin/sh\n".to_vec(),
        );
        sys.files.insert(b"/etc/subuid".to_vec(), b"alice:100000:65536\n".to_vec());
        sys.files.insert(b"/etc/subgid".to_vec(), b"alice:100000:65536\n".to_vec());
        sys.files.insert(b"/proc/42/uid_map".to_vec(), Vec::new());
        sys.files.insert(b"/proc/42/gid_map".to_vec(), Vec::new());
        sys.files.insert(b"/proc/42/setgroups".to_vec(), b"deny\n".to_vec());

        assert_eq!(
            run(b"newuidmap", &[b"42", b"0", b"1000", b"1", b"1", b"100000", b"1000"], &mut sys),
            0
        );
        assert_eq!(
            sys.read_file(b"/proc/42/uid_map").unwrap(),
            b"0 1000 1\n1 100000 1000\n"
        );

        assert_eq!(
            run(b"newgidmap", &[b"42", b"0", b"1000", b"1", b"1", b"100000", b"1000"], &mut sys),
            0
        );
        assert_eq!(
            sys.read_file(b"/proc/42/gid_map").unwrap(),
            b"0 1000 1\n1 100000 1000\n"
        );

        // Unauthorized range fails
        assert_eq!(
            run(b"newuidmap", &[b"42", b"0", b"200000", b"10"], &mut sys),
            1
        );

        // Delegation check for shadow-nologin
        assert_eq!(run(b"shadow-nologin", &[], &mut sys), 1);
        assert_eq!(sys.stdout, b"This account is currently not available.\n");
    }

    #[test]
    fn test_sg_vipw_vigr_and_all_shadow_delegates() {
        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.euid = 1000;
        sys.gid = 1000;
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n".to_vec(),
        );
        sys.files.insert(
            b"/etc/group".to_vec(),
            b"root:x:0:\nalice:x:1000:\ndevs:x:2000:alice\nlocked:x:2001:\n".to_vec(),
        );
        sys.files.insert(
            b"/etc/gshadow".to_vec(),
            b"root:!::\nalice:!::\ndevs:!::alice\nlocked:!::\n".to_vec(),
        );

        // sg as member (alice in devs) attempts execvp -> MockSys execvp returns ENOENT (2) -> exit 127
        assert_eq!(run(b"sg", &[b"devs", b"-c", b"id"], &mut sys), 127);
        assert!(alloc::string::String::from_utf8_lossy(&sys.stderr).contains("exec failed"));

        // sg as non-member on locked group fails with permission denied
        sys.stderr.clear();
        assert_eq!(run(b"sg", &[b"locked", b"-c", b"id"], &mut sys), 1);
        assert!(alloc::string::String::from_utf8_lossy(&sys.stderr).contains("Permission denied"));

        // vipw / vigr under -R /tmp/root creates lock + temp file before editor invocation
        let mut vsys = MockSys::default();
        seed_root_tree(&mut vsys, "/tmp/root");
        assert_eq!(run(b"vipw", &[b"-R", b"/tmp/root"], &mut vsys), 1);
        assert!(vsys.files.contains_key(b"/tmp/root/etc/.pwd.lock".as_slice()));
        assert!(alloc::string::String::from_utf8_lossy(&vsys.stderr).contains("failed to run editor"));

        // shadow-* delegations
        for name in [
            b"shadow-chfn".as_slice(),
            b"shadow-chsh".as_slice(),
            b"shadow-login".as_slice(),
            b"shadow-newgrp".as_slice(),
            b"shadow-su".as_slice(),
            b"shadow-vipw".as_slice(),
            b"shadow-vigr".as_slice(),
        ] {
            let mut dsys = MockSys::default();
            assert_eq!(run(name, &[b"--help"], &mut dsys), 0);
            assert!(!dsys.stdout.is_empty());
        }
    }

    #[test]
    fn test_wave3_credential_auth_and_atomic_shadow_hardening() {
        // F01: runuser rejects non-root caller; su authenticates and sets supp groups
        let mut sys = MockSys::default();
        seed_root_tree(&mut sys, "");
        sys.uid = 1000;
        sys.euid = 1000;
        sys.gid = 1000;
        sys.egid = 1000;
        assert_eq!(crate::runuser::run(b"runuser", &[b"-u", b"alice", b"--", b"id"], &mut sys), 1);

        sys.stdin = b"wrong\n".to_vec();
        sys.stdin_pos = 0;
        assert_eq!(crate::su::run(b"su", &[b"root", b"-c", b"id"], &mut sys), 1);

        // F02: login rejects -f for non-root, requires auth, sets target credentials
        assert_eq!(crate::login::run(b"login", &[b"-f", b"root"], &mut sys), 1);
        sys.uid = 0;
        sys.euid = 0;
        assert_eq!(crate::login::run(b"login", &[b"-s", b"/bin/sh", b"alice"], &mut sys), 1);

        // F03: newuidmap checks delegated ranges whenever caller_uid != 0 even if euid == 0
        sys.uid = 1000;
        sys.euid = 0;
        sys.gid = 1000;
        sys.files.insert(b"/proc/99/uid_map".to_vec(), Vec::new());
        assert_eq!(run(b"newuidmap", &[b"99", b"0", b"200000", b"1"], &mut sys), 1);

        // F04: setpriv fails closed on unsupported selinux/apparmor labels and honors --init-groups
        let mut spsys = MockSys::default();
        seed_root_tree(&mut spsys, "");
        spsys.files.insert(
            b"/etc/group".to_vec(),
            b"root:x:0:\nalice:x:1000:\nextra:x:2002:alice\n".to_vec(),
        );
        assert_eq!(
            crate::setpriv::run(b"setpriv", &[b"--selinux-label", b"t", b"true"], &mut spsys),
            127
        );
        assert_eq!(
            crate::setpriv::run(b"setpriv", &[b"--apparmor-profile", b"u", b"true"], &mut spsys),
            127
        );
        // execvp returns 2 -> exit 127 after setting groups and dropping UID
        let _ = crate::setpriv::run(
            b"setpriv",
            &[b"--reuid=1000", b"--regid=1000", b"--init-groups", b"/bin/true"],
            &mut spsys,
        );
        assert_eq!(spsys.uid, 1000);
        assert_eq!(spsys.gid, 1000);
        assert_eq!(spsys.groups, vec![1000, 2002]);

        // F07: passwd --stdin rejected for non-root caller
        let mut pwsys = MockSys::default();
        seed_root_tree(&mut pwsys, "");
        pwsys.uid = 1000;
        pwsys.euid = 1000;
        pwsys.stdin = b"newpass\n".to_vec();
        assert_eq!(run(b"passwd", &[b"--stdin"], &mut pwsys), 1);

        // F08: interactive no-echo disables ECHO and restores termios
        let mut ttysys = MockSys::default();
        ttysys.stdin_is_tty = true;
        ttysys.termios_state = Some(rustbox_sys::TermiosState {
            c_lflag: 0o000_010 | 0o000_002,
            ..Default::default()
        });
        ttysys.stdin = b"secretpw\n".to_vec();
        assert_eq!(read_password_noecho(&mut ttysys, Some(b"Pw: "), false).unwrap(), b"secretpw");
        assert_eq!(ttysys.termios_state.unwrap().c_lflag & 0o000_010, 0o000_010);

        // F10: groupadd rolls back /etc/group when /etc/gshadow backup is blocked by a directory
        let mut gasys = MockSys::default();
        seed_root_tree(&mut gasys, "/tmp/groot");
        gasys.dirs.push(b"/tmp/groot/etc/gshadow-".to_vec());
        let before = gasys.read_file(b"/tmp/groot/etc/group").unwrap();
        assert_ne!(run(b"groupadd", &[b"-R", b"/tmp/groot", b"blocked"], &mut gasys), 0);
        assert_eq!(gasys.read_file(b"/tmp/groot/etc/group").unwrap(), before);
    }
}
