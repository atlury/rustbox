// SPDX-License-Identifier: GPL-3.0-or-later
//! Audited fd-relative safe filesystem primitives (rustbox-security-plan Section 11 / Phase 5).
//!
//! Provides centralized, race-resistant operations preserving raw Unix byte paths:
//! - `openat2`-style resolution with `RESOLVE_BENEATH`, `RESOLVE_NO_MAGICLINKS`,
//!   `RESOLVE_NO_SYMLINKS`, and `RESOLVE_NO_XDEV`
//! - directory-descriptor-relative component traversal
//! - verified block/image device opening via post-open `fstat` identity check
//! - verified mount-target identity inspection
//! - `O_EXCL | O_NOFOLLOW` temporary creation inside a pinned directory fd
//! - atomic same-directory replacement with `fsync` ordering and race-safe cleanup
//! - bounded directory walking with `(dev, ino)` cycle detection

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use rustbox_sys::{
    AT_FDCWD, DD_O_CREAT, DD_O_DIRECTORY, DD_O_EXCL, DD_O_NOFOLLOW, DD_O_TRUNC, FileStat,
    RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV, Sys,
};

const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const EXDEV: i32 = 18;
const EINVAL: i32 = 22;
const ENAMETOOLONG: i32 = 36;
const ENOSYS: i32 = 38;
const ELOOP: i32 = 40;
const ESTALE: i32 = 116;

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// Strict resolution flags for confined subtree operations.
pub const STRICT_BENEATH_FLAGS: u64 =
    RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

/// Strict resolution flags that also prevent crossing filesystem mount boundaries.
pub const STRICT_BENEATH_NO_XDEV_FLAGS: u64 = STRICT_BENEATH_FLAGS | RESOLVE_NO_XDEV;

/// Validate that a relative path is strictly beneath a directory fd (no leading `/`,
/// no NUL bytes, no `..` traversal).
pub fn validate_relative_beneath_path(path: &[u8]) -> Result<(), i32> {
    if path.is_empty() || path.contains(&0) {
        return Err(EINVAL);
    }
    if path.starts_with(b"/") {
        return Err(EXDEV);
    }
    let mut depth: i32 = 0;
    for comp in path.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            depth -= 1;
            if depth < 0 {
                return Err(EXDEV);
            }
        } else {
            depth += 1;
        }
    }
    Ok(())
}

/// Open a path strictly beneath `dirfd` using `openat2` resolution flags
/// (falling back cleanly to `open_at_nofollow` when `openat2_resolve` returns `ENOSYS`).
pub fn open_beneath_nofollow(
    sys: &mut dyn Sys,
    dirfd: i32,
    relpath: &[u8],
    write: bool,
    rdwr: bool,
    resolve_flags: u64,
) -> Result<i32, i32> {
    if (resolve_flags & RESOLVE_BENEATH) != 0 {
        validate_relative_beneath_path(relpath)?;
    }
    match sys.openat2_resolve(
        dirfd,
        relpath,
        DD_O_NOFOLLOW,
        write,
        rdwr,
        0,
        resolve_flags,
    ) {
        Ok(fd) => Ok(fd),
        Err(ENOSYS) => {
            if rdwr {
                Err(ENOSYS)
            } else {
                sys.open_at_nofollow(dirfd, relpath, write)
            }
        }
        Err(e) => Err(e),
    }
}

/// Open a directory component strictly without following symlinks and confined
/// beneath `dirfd`.
pub fn open_dir_beneath_nofollow(
    sys: &mut dyn Sys,
    dirfd: i32,
    relpath: &[u8],
    no_xdev: bool,
) -> Result<i32, i32> {
    validate_relative_beneath_path(relpath)?;
    let rflags = if no_xdev {
        STRICT_BENEATH_NO_XDEV_FLAGS
    } else {
        STRICT_BENEATH_FLAGS
    };
    match sys.openat2_resolve(dirfd, relpath, DD_O_DIRECTORY | DD_O_NOFOLLOW, false, false, 0, rflags)
    {
        Ok(fd) => Ok(fd),
        Err(ENOSYS) if !no_xdev && !relpath.contains(&b'/') => sys.open_dir_at(dirfd, relpath, true),
        Err(e) => Err(e),
    }
}

/// Traverse component-by-component beneath `root_fd` using pinned directory fds,
/// rejecting any intermediate symlink (`ELOOP`) or upward escape (`EXDEV`).
/// Optionally creates missing intermediate directories with `create_mode`.
pub fn walk_open_beneath_dir(
    sys: &mut dyn Sys,
    root_fd: i32,
    relpath: &[u8],
    create_mode: Option<u32>,
    no_xdev: bool,
) -> Result<i32, i32> {
    validate_relative_beneath_path(relpath)?;
    let mut cur_fd = root_fd;
    let mut owned_cur = false;

    for comp in relpath.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            if owned_cur {
                let _ = sys.close_fd(cur_fd);
            }
            return Err(EXDEV);
        }
        let next = match open_dir_beneath_nofollow(sys, cur_fd, comp, no_xdev) {
            Ok(fd) => fd,
            Err(2) if create_mode.is_some() => {
                let mode = create_mode.unwrap_or(0o755);
                if let Err(e) = sys.mkdir_at(cur_fd, comp, mode) {
                    if e != EEXIST {
                        if owned_cur {
                            let _ = sys.close_fd(cur_fd);
                        }
                        return Err(e);
                    }
                }
                match open_dir_beneath_nofollow(sys, cur_fd, comp, no_xdev) {
                    Ok(fd) => fd,
                    Err(e) => {
                        if owned_cur {
                            let _ = sys.close_fd(cur_fd);
                        }
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                if owned_cur {
                    let _ = sys.close_fd(cur_fd);
                }
                return Err(e);
            }
        };
        if owned_cur {
            let _ = sys.close_fd(cur_fd);
        }
        cur_fd = next;
        owned_cur = true;
    }

    if !owned_cur {
        // Empty / "." path: open "." relative to root_fd so caller always owns the returned fd.
        return open_dir_beneath_nofollow(sys, root_fd, b".", no_xdev);
    }
    Ok(cur_fd)
}

/// Verified descriptor for a block device or disk/swap image file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDevice {
    pub fd: i32,
    pub stat: FileStat,
    pub is_block: bool,
}

impl VerifiedDevice {
    /// Re-stat `path` and verify the path still refers to the exact same `(dev, ino)`
    /// (and `rdev` for block devices) as our already-open descriptor, detecting
    /// concurrent rename/swap races before destructive mutations.
    pub fn verify_path_unchanged(&self, sys: &dyn Sys, path: &[u8]) -> Result<(), i32> {
        let cur = sys.stat(path, true)?;
        if cur.dev != self.stat.dev || cur.ino != self.stat.ino {
            return Err(ESTALE);
        }
        if self.is_block && cur.rdev != self.stat.rdev {
            return Err(ESTALE);
        }
        Ok(())
    }
}

/// Open a block device or regular disk/swap image and verify its identity via
/// post-open `fstat_fd` against pre-open `stat` (preventing symlink/FIFO/rename TOCTOU).
pub fn open_block_or_image_verified(
    sys: &mut dyn Sys,
    path: &[u8],
    rdwr: bool,
    require_block_only: bool,
) -> Result<VerifiedDevice, i32> {
    if path.is_empty() || path.contains(&0) {
        return Err(EINVAL);
    }
    let pre = sys.stat(path, true)?;
    let pre_kind = pre.mode & S_IFMT;
    let allowed_kind = if require_block_only {
        pre_kind == S_IFBLK
    } else {
        pre_kind == S_IFBLK || pre_kind == S_IFREG
    };
    if !allowed_kind {
        return Err(if require_block_only { 15 } else { EINVAL });
    }

    let fd = if rdwr {
        sys.open_file_rdwr(path)?
    } else {
        sys.open_file_read(path)?
    };

    let post = match sys.fstat_fd(fd) {
        Ok(st) => st,
        Err(e) => {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    };

    // Check kind and `(dev, ino)` identity when filesystem reports real device/inode metadata.
    let post_kind = post.mode & S_IFMT;
    let post_kind_ok = if require_block_only {
        post_kind == S_IFBLK
    } else {
        post_kind == S_IFBLK || post_kind == S_IFREG
    };
    let id_present = pre.dev != 0 || pre.ino != 0 || post.dev != 0 || post.ino != 0;
    if !post_kind_ok || (id_present && (post.dev != pre.dev || post.ino != pre.ino)) {
        let _ = sys.close_fd(fd);
        return Err(ESTALE);
    }

    Ok(VerifiedDevice {
        fd,
        stat: post,
        is_block: post_kind == S_IFBLK,
    })
}

/// Verify a mount target path without following magic links or unexpected final symlinks
/// when `no_follow_final` is true.
pub fn verify_mount_target(
    sys: &mut dyn Sys,
    target: &[u8],
    no_follow_final: bool,
) -> Result<FileStat, i32> {
    if target.is_empty() || target.contains(&0) {
        return Err(EINVAL);
    }
    let st = sys.stat(target, !no_follow_final)?;
    if no_follow_final && (st.mode & S_IFMT) == S_IFLNK {
        return Err(ELOOP);
    }
    if target.starts_with(b"/proc/") && target.windows(4).any(|w| w == b"/fd/") {
        return Err(ELOOP);
    }
    Ok(st)
}

/// Pin a mount target directory descriptor by walking every path component from `/`
/// with `O_DIRECTORY | O_NOFOLLOW` (rejecting ANY intermediate or final symlink with
/// `ELOOP` and magic links — N82). When `require_root_ancestors` is true (restricted
/// non-root elevated mount), also requires every traversed ancestor directory to be
/// root-owned (`uid == 0`) and not world-writable (`mode & 0o002 == 0`).
pub fn pin_mount_target_no_symlinks(
    sys: &mut dyn Sys,
    target: &[u8],
    require_root_ancestors: bool,
) -> Result<(i32, FileStat), i32> {
    if target.is_empty() || !target.starts_with(b"/") || target.contains(&0) {
        return Err(EINVAL);
    }
    if target.starts_with(b"/proc/")
        && (target.windows(4).any(|w| w == b"/fd/")
            || target.ends_with(b"/exe")
            || target.ends_with(b"/root")
            || target.ends_with(b"/cwd"))
    {
        return Err(ELOOP);
    }
    let mut comps: Vec<&[u8]> = Vec::new();
    for comp in target.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            return Err(EXDEV);
        }
        comps.push(comp);
    }
    let mut cur_fd = match sys.openat2_resolve(
        AT_FDCWD,
        b"/",
        DD_O_DIRECTORY | DD_O_NOFOLLOW,
        false,
        false,
        0,
        RESOLVE_NO_MAGICLINKS,
    ) {
        Ok(fd) => fd,
        Err(ENOSYS) => sys.open_dir_at(AT_FDCWD, b"/", true)?,
        Err(e) => return Err(e),
    };
    let mut cur_st = match sys.fstat_fd(cur_fd) {
        Ok(st) => st,
        Err(e) => {
            let _ = sys.close_fd(cur_fd);
            return Err(e);
        }
    };
    for &comp in &comps {
        // Before descending into `comp`, verify the current ancestor directory is root-owned
        // and not world-writable (so an unprivileged user cannot swap `comp` during traversal).
        if require_root_ancestors && (cur_st.uid != 0 || (cur_st.mode & 0o022) != 0) {
            let _ = sys.close_fd(cur_fd);
            return Err(EACCES);
        }
        let next_fd = match open_dir_beneath_nofollow(sys, cur_fd, comp, false) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = sys.close_fd(cur_fd);
                return Err(e);
            }
        };
        let next_st = match sys.fstat_fd(next_fd) {
            Ok(st) => st,
            Err(e) => {
                let _ = sys.close_fd(next_fd);
                let _ = sys.close_fd(cur_fd);
                return Err(e);
            }
        };
        let _ = sys.close_fd(cur_fd);
        cur_fd = next_fd;
        cur_st = next_st;
    }
    if require_root_ancestors && (cur_st.uid != 0 || (cur_st.mode & 0o022) != 0) {
        let _ = sys.close_fd(cur_fd);
        return Err(EACCES);
    }
    Ok((cur_fd, cur_st))
}

/// Serialize cooperating elevated Rustbox callers across the mount syscall and
/// ownership bookkeeping. The utab file lock is nested strictly inside this lock.
pub fn lock_restricted_mounts(sys: &mut dyn Sys) -> Result<i32, i32> {
    let _ = sys.mkdir(b"/run", 0o755);
    let _ = sys.mkdir(b"/run/mount", 0o755);
    let (dir, _) = pin_mount_target_no_symlinks(sys, b"/run/mount", true)?;
    let lock = sys.open_create_at_nofollow(dir, b"rustbox-mount.lock", 0o600, false, false);
    let _ = sys.close_fd(dir);
    let fd = lock?;
    if let Err(e) = sys.flock_exclusive(fd) {
        let _ = sys.close_fd(fd);
        return Err(e);
    }
    Ok(fd)
}

/// Identify the visible mount through a trusted parent and a nofollow leaf.
/// The mounted filesystem may have an unprivileged root directory owner.
pub fn visible_mount_ids(sys: &mut dyn Sys, target: &[u8]) -> Result<(u64, u64), i32> {
    let (directory, leaf) = split_parent_and_leaf(target)?;
    if leaf == b"." || leaf == b".." { return Err(EINVAL); }
    let (parent, _) = pin_mount_target_no_symlinks(sys, directory, true)?;
    let fd = open_dir_beneath_nofollow(sys, parent, leaf, false);
    let _ = sys.close_fd(parent);
    let fd = fd?;
    let ids = sys.mount_ids_fd(fd);
    let _ = sys.close_fd(fd);
    ids
}

/// Octal-escape whitespace, backslash, and control characters for `/run/mount/utab`.
pub fn encode_utab_field(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for &b in raw {
        if b <= 0x20 || b == b'\\' || b == b'#' || b >= 0x7f {
            out.push(b'\\');
            out.push(b'0' + ((b >> 6) & 7));
            out.push(b'0' + ((b >> 3) & 7));
            out.push(b'0' + (b & 7));
        } else {
            out.push(b);
        }
    }
    out
}

fn utab_line_matches(line: &[u8], raw_target: &[u8], raw_src: Option<&[u8]>) -> bool {
    use rustbox_core::util_linux::decode_fstab_octal;
    let mut tgt_ok = false;
    let mut src_ok = raw_src.is_none();
    for field in line.split(|&b| b == b' ' || b == b'\t') {
        if let Some(t) = field.strip_prefix(b"TARGET=") {
            if decode_fstab_octal(t) == raw_target {
                tgt_ok = true;
            }
        } else if let Some(expected_src) = raw_src {
            if let Some(s) = field.strip_prefix(b"SRC=") {
                if decode_fstab_octal(s) == expected_src {
                    src_ok = true;
                }
            }
        }
    }
    tgt_ok && src_ok
}

const MAX_UTAB_BYTES: usize = 4 * 1024 * 1024;

fn read_utab_at(sys: &mut dyn Sys, dirfd: i32) -> Result<Vec<u8>, i32> {
    match sys.open_at_nofollow(dirfd, b"utab", false) {
        Ok(fd) => {
            let mut out = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match sys.read_fd(fd, &mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if out.len().saturating_add(n) > MAX_UTAB_BYTES {
                            let _ = sys.close_fd(fd);
                            return Err(27); // EFBIG
                        }
                        out.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) => {
                        let _ = sys.close_fd(fd);
                        return Err(e);
                    }
                }
            }
            let _ = sys.close_fd(fd);
            Ok(out)
        }
        Err(2) => Ok(Vec::new()), // ENOENT: missing utab starts empty
        Err(e) => Err(e),
    }
}

/// Writers publish by rename, so one descriptor supplies a consistent snapshot.
pub fn read_utab(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let (dir, _) = pin_mount_target_no_symlinks(sys, b"/run/mount", true)?;
    let result = read_utab_at(sys, dir);
    let _ = sys.close_fd(dir);
    result
}

/// Lock-serialized `O_NOFOLLOW` snapshot of `/run/mount/utab` from a root-pinned `/run/mount`.
pub fn read_utab_locked(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let dirfd = match pin_mount_target_no_symlinks(sys, b"/run/mount", true) {
        Ok((fd, _)) => fd,
        Err(2) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let lock_fd = match sys.open_create_at_nofollow(dirfd, b"utab.lock", 0o600, false, false) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = sys.close_fd(dirfd);
            return Err(e);
        }
    };
    if let Err(e) = sys.flock_exclusive(lock_fd) {
        let _ = sys.close_fd(lock_fd);
        let _ = sys.close_fd(dirfd);
        return Err(e);
    }
    let result = read_utab_at(sys, dirfd);
    let _ = sys.close_fd(lock_fd);
    let _ = sys.close_fd(dirfd);
    result
}

/// Execute a lock-protected read-modify-replace transaction on `/run/mount/utab` (F03).
/// Fails closed if `/run` or `/run/mount` traverses symlinks or non-root/writable ancestors,
/// `utab.lock` cannot be opened or locked exclusively, or `utab` fails with non-`ENOENT`.
fn with_utab_lock<F>(sys: &mut dyn Sys, create_dir: bool, modify: F) -> Result<(), i32>
where
    F: FnOnce(&[u8]) -> Result<Option<Vec<u8>>, i32>,
{
    if create_dir {
        let _ = sys.mkdir(b"/run", 0o755);
        let _ = sys.mkdir(b"/run/mount", 0o755);
    }
    let dirfd = match pin_mount_target_no_symlinks(sys, b"/run/mount", true) {
        Ok((fd, _)) => fd,
        Err(2) if !create_dir => return Ok(()),
        Err(e) => return Err(e),
    };

    let lock_fd = match sys.open_create_at_nofollow(dirfd, b"utab.lock", 0o600, false, false) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = sys.close_fd(dirfd);
            return Err(e);
        }
    };
    if let Err(e) = sys.flock_exclusive(lock_fd) {
        let _ = sys.close_fd(lock_fd);
        let _ = sys.close_fd(dirfd);
        return Err(e);
    }

    let res = (|| -> Result<(), i32> {
        let existing = read_utab_at(sys, dirfd)?;
        let Some(next_buf) = modify(&existing)? else {
            return Ok(());
        };
        if next_buf.len() > MAX_UTAB_BYTES { return Err(27); }
        let (tfd, tname) = create_temp_excl_in_dir(sys, dirfd, b".utab", 0o644)?;
        if let Err(e) = sys.write_fd(tfd, &next_buf) {
            let _ = sys.close_fd(tfd);
            let _ = sys.unlink_at(dirfd, &tname, false);
            return Err(e);
        }
        atomic_replace_in_dir(sys, dirfd, tfd, &tname, b"utab")
    })();

    let _ = sys.close_fd(lock_fd);
    let _ = sys.close_fd(dirfd);
    res
}

/// Atomically record a restricted user mount in `/run/mount/utab` (N85, F03) so
/// `umount` can verify ownership against the exact user and source who mounted it.
pub fn record_utab_user_mount(
    sys: &mut dyn Sys,
    src: &[u8],
    target: &[u8],
    username: &[u8],
    unique_id: u64,
) -> Result<(), i32> {
    if username.is_empty()
        || username.contains(&b',')
        || username.contains(&b' ')
        || username.contains(&b'\n')
        || username.contains(&0)
    {
        return Err(EINVAL);
    }
    let enc_src = encode_utab_field(src);
    let enc_tgt = encode_utab_field(target);
    let enc_usr = encode_utab_field(username);
    let id = alloc::format!("UNIQID={unique_id}");

    with_utab_lock(sys, true, |existing| {
        let mut next_buf = Vec::with_capacity(existing.len() + enc_src.len() + enc_tgt.len() + 48);
        for line in existing.split(|&b| b == b'\n') {
            if line.is_empty() || (utab_line_matches(line, target, None)
                && line.split(u8::is_ascii_whitespace).any(|f| f == id.as_bytes())) {
                continue;
            }
            push_bytes!(next_buf, line, b'\n');
        }
        push_bytes!(next_buf, id.as_bytes(), b" SRC=", &enc_src, b" TARGET=", &enc_tgt, b" ROOT=/ OPTS=user=", &enc_usr, b'\n');
        Ok(Some(next_buf))
    })
}

/// Atomically remove a target's entry from `/run/mount/utab` upon unmount (N85, F03).
pub fn remove_utab_entry(
    sys: &mut dyn Sys,
    target: &[u8],
    src: Option<&[u8]>,
    unique_id: u64,
) -> Result<(), i32> {
    let id = alloc::format!("UNIQID={unique_id}");
    with_utab_lock(sys, false, |existing| {
        let mut found = false;
        let mut next_buf = Vec::with_capacity(existing.len());
        for line in existing.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            if utab_line_matches(line, target, src)
                && line.split(u8::is_ascii_whitespace).any(|f| f == id.as_bytes()) {
                found = true;
                continue;
            }
            push_bytes!(next_buf, line, b'\n');
        }
        if !found {
            return Ok(None);
        }
        Ok(Some(next_buf))
    })
}

/// Create a unique temporary file strictly inside `dirfd` with `O_CREAT | O_EXCL | O_NOFOLLOW`
/// and private permissions (`mode`, e.g., `0o600`), never following symlinks or overwriting
/// existing files.
pub fn create_temp_excl_in_dir(
    sys: &mut dyn Sys,
    dirfd: i32,
    prefix: &[u8],
    mode: u32,
) -> Result<(i32, Vec<u8>), i32> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if prefix.is_empty() || prefix.contains(&b'/') || prefix.contains(&0) {
        return Err(EINVAL);
    }
    let mut rnd = [0u8; 8];
    for attempt in 0u32..64 {
        if sys.get_random_bytes(&mut rnd).is_err() {
            let pid = sys.getpid() as u32;
            let now = sys.clock_realtime_sec().unwrap_or(0) as u64;
            let mix = now.wrapping_mul(6364136223846793005).wrapping_add(
                ((pid as u64) << 16) ^ (attempt as u64).wrapping_mul(1442695040888963407),
            );
            rnd = mix.to_le_bytes();
        }
        let mut name = Vec::with_capacity(prefix.len() + 17);
        push_bytes!(name, prefix, b'.');
        for &b in &rnd {
            name.push(HEX[(b >> 4) as usize]);
            name.push(HEX[(b & 0x0f) as usize]);
        }
        let r = match sys.openat2_resolve(
            dirfd,
            &name,
            DD_O_CREAT | DD_O_EXCL | DD_O_NOFOLLOW | DD_O_TRUNC,
            true,
            false,
            mode & 0o7777,
            STRICT_BENEATH_FLAGS,
        ) {
            Err(ENOSYS) => sys.open_create_at_nofollow(dirfd, &name, mode & 0o7777, true, true),
            other => other,
        };
        match r {
            Ok(fd) => return Ok((fd, name)),
            Err(EEXIST) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(EEXIST)
}

/// Atomically replace `dest_name` inside `dirfd` with the already-written temporary file
/// `(tmp_fd, tmp_name)` using `fsync(tmp_fd)` -> `close(tmp_fd)` -> `rename_at` ->
/// `fsync(dirfd)`. On any failure, cleans up `tmp_name` strictly relative to `dirfd`.
pub fn atomic_replace_in_dir(
    sys: &mut dyn Sys,
    dirfd: i32,
    tmp_fd: i32,
    tmp_name: &[u8],
    dest_name: &[u8],
) -> Result<(), i32> {
    if tmp_name.contains(&b'/') || dest_name.contains(&b'/') {
        let _ = sys.close_fd(tmp_fd);
        return Err(EINVAL);
    }
    if let Err(e) = sys.fsync_fd(tmp_fd, false) {
        if e != EINVAL && e != ENOSYS {
            let _ = sys.close_fd(tmp_fd);
            let _ = sys.unlink_at(dirfd, tmp_name, false);
            return Err(e);
        }
    }
    if let Err(e) = sys.close_fd(tmp_fd) {
        let _ = sys.unlink_at(dirfd, tmp_name, false);
        return Err(e);
    }
    if let Err(e) = sys.rename_at(dirfd, tmp_name, dirfd, dest_name) {
        let _ = sys.unlink_at(dirfd, tmp_name, false);
        return Err(e);
    }
    // Best-effort directory metadata durability sync (some virtual fs return EINVAL).
    if dirfd != AT_FDCWD {
        let _ = sys.fsync_fd(dirfd, false);
    }
    Ok(())
}

/// Split an arbitrary raw byte path into `(parent_dir, leaf_name)` preserving exact bytes.
pub fn split_parent_and_leaf(path: &[u8]) -> Result<(&[u8], &[u8]), i32> {
    if path.is_empty() || path.contains(&0) {
        return Err(EINVAL);
    }
    let trimmed = if path.len() > 1 {
        let mut end = path.len();
        while end > 1 && path[end - 1] == b'/' {
            end -= 1;
        }
        &path[..end]
    } else {
        path
    };
    if trimmed == b"/" {
        return Err(EINVAL);
    }
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(0) => Ok((b"/", &trimmed[1..])),
        Some(pos) => Ok((&trimmed[..pos], &trimmed[pos + 1..])),
        None => Ok((b".", trimmed)),
    }
}

/// Bounded fd-relative directory walk with `(dev, ino)` cycle guard, max depth,
/// and max visited entry ceiling driven by `ResourceBudget`.
/// Calls `visitor(rel_path, dirfd, entry_name, is_dir)`.
pub fn safe_dir_walk<F>(
    sys: &mut dyn Sys,
    root_path: &[u8],
    max_depth: usize,
    max_entries: usize,
    no_xdev: bool,
    visitor: &mut F,
) -> Result<usize, i32>
where
    F: FnMut(&[u8], i32, &[u8], bool) -> Result<(), i32>,
{
    let mut budget = rustbox_core::limits::ResourceBudget::new(
        rustbox_core::limits::MAX_ARCHIVE_ITEM_BYTES,
        u32::try_from(max_depth).unwrap_or(u32::MAX),
        max_entries as u64,
        0,
    );
    safe_dir_walk_with_budget(sys, root_path, &mut budget, no_xdev, visitor)
}

/// Bounded fd-relative directory walk directly consuming a manifest-bound `ResourceBudget` (N78).
pub fn safe_dir_walk_with_budget<F>(
    sys: &mut dyn Sys,
    root_path: &[u8],
    budget: &mut rustbox_core::limits::ResourceBudget,
    no_xdev: bool,
    visitor: &mut F,
) -> Result<usize, i32>
where
    F: FnMut(&[u8], i32, &[u8], bool) -> Result<(), i32>,
{
    let root_fd = match sys.openat2_resolve(
        AT_FDCWD,
        root_path,
        DD_O_DIRECTORY | DD_O_NOFOLLOW,
        false,
        false,
        0,
        RESOLVE_NO_MAGICLINKS,
    ) {
        Ok(fd) => fd,
        Err(ENOSYS) => sys.open_dir_at(AT_FDCWD, root_path, true)?,
        Err(e) => return Err(e),
    };
    let root_st = match sys.fstat_fd(root_fd) {
        Ok(st) => st,
        Err(e) => {
            let _ = sys.close_fd(root_fd);
            return Err(e);
        }
    };
    if (root_st.mode & S_IFMT) != S_IFDIR && root_st.mode != 0 {
        let _ = sys.close_fd(root_fd);
        return Err(20);
    }

    let mut ancestors = BTreeSet::new();
    if root_st.dev != 0 || root_st.ino != 0 {
        ancestors.insert((root_st.dev, root_st.ino));
    }
    let start_entries = budget.cur_entries;
    let res = walk_rec(
        sys,
        root_fd,
        &[],
        budget,
        no_xdev,
        &mut ancestors,
        visitor,
    );
    let _ = sys.close_fd(root_fd);
    res?;
    Ok((budget.cur_entries - start_entries) as usize)
}

fn walk_rec<F>(
    sys: &mut dyn Sys,
    dirfd: i32,
    rel_prefix: &[u8],
    budget: &mut rustbox_core::limits::ResourceBudget,
    no_xdev: bool,
    ancestors: &mut BTreeSet<(u64, u64)>,
    visitor: &mut F,
) -> Result<(), i32>
where
    F: FnMut(&[u8], i32, &[u8], bool) -> Result<(), i32>,
{
    let entries = sys.read_dir_fd(dirfd)?;
    for (name, dtype) in entries {
        if name == b"." || name == b".." {
            continue;
        }
        if budget.record_entry().is_err() {
            return Err(EACCES);
        }
        let mut rel = Vec::with_capacity(rel_prefix.len() + 1 + name.len());
        if !rel_prefix.is_empty() {
            push_bytes!(rel, rel_prefix, b'/');
        }
        rel.extend_from_slice(&name);
        if rustbox_core::limits::check_path_bounds(&rel).is_err() {
            return Err(ENAMETOOLONG);
        }

        let is_dir = if dtype == 4 {
            true
        } else if dtype == 0 {
            sys.fstat_at(dirfd, &name, false)
                .is_ok_and(|st| (st.mode & S_IFMT) == S_IFDIR)
        } else {
            false
        };
        visitor(&rel, dirfd, &name, is_dir)?;
        if is_dir && budget.cur_nesting < budget.max_nesting {
            if budget.enter_nesting().is_err() {
                return Err(ELOOP);
            }
            let sub_fd = match open_dir_beneath_nofollow(sys, dirfd, &name, no_xdev) {
                Ok(fd) => fd,
                Err(e) => {
                    budget.leave_nesting();
                    return Err(e);
                }
            };
            let sub_st = sys.fstat_fd(sub_fd);
            let key = sub_st
                .ok()
                .filter(|s| s.dev != 0 || s.ino != 0)
                .map(|s| (s.dev, s.ino));
            if let Some(k) = key {
                if !ancestors.insert(k) {
                    let _ = sys.close_fd(sub_fd);
                    budget.leave_nesting();
                    return Err(ELOOP);
                }
            }
            let r = walk_rec(
                sys,
                sub_fd,
                &rel,
                budget,
                no_xdev,
                ancestors,
                visitor,
            );
            if let Some(k) = key {
                ancestors.remove(&k);
            }
            let _ = sys.close_fd(sub_fd);
            budget.leave_nesting();
            r?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn open_beneath_rejects_escape_symlink_magiclink_and_xdev() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/root".to_vec());
        sys.dirs.push(b"/root/sub".to_vec());
        sys.files.insert(b"/root/sub/ok.txt".to_vec(), b"safe".to_vec());
        sys.files.insert(b"/etc/shadow".to_vec(), b"secret".to_vec());
        sys.symlinks.insert(b"/root/escape".to_vec(), b"/etc/shadow".to_vec());
        sys.stats.insert(b"/root".to_vec(), FileStat { dev: 1, ino: 10, mode: S_IFDIR | 0o755, ..Default::default() });
        sys.stats.insert(b"/root/sub".to_vec(), FileStat { dev: 1, ino: 11, mode: S_IFDIR | 0o755, ..Default::default() });
        sys.stats.insert(b"/root/sub/ok.txt".to_vec(), FileStat { dev: 1, ino: 12, mode: S_IFREG | 0o644, ..Default::default() });
        sys.files.insert(b"/root/otherfs".to_vec(), b"mnt".to_vec());
        sys.stats.insert(b"/root/otherfs".to_vec(), FileStat { dev: 2, ino: 99, mode: S_IFREG | 0o644, ..Default::default() });

        let dfd = sys.open_dir_at(AT_FDCWD, b"/root", false).unwrap();
        // Valid relative open succeeds
        let fd = open_beneath_nofollow(&mut sys, dfd, b"sub/ok.txt", false, false, STRICT_BENEATH_FLAGS).unwrap();
        let _ = sys.close_fd(fd);

        // Parent escape (`../etc/shadow`) and absolute path (`/etc/shadow`) rejected with EXDEV
        assert_eq!(
            open_beneath_nofollow(&mut sys, dfd, b"../etc/shadow", false, false, STRICT_BENEATH_FLAGS),
            Err(EXDEV)
        );
        assert_eq!(
            open_beneath_nofollow(&mut sys, dfd, b"/etc/shadow", false, false, STRICT_BENEATH_FLAGS),
            Err(EXDEV)
        );
        // Symlink rejected with ELOOP
        assert_eq!(
            open_beneath_nofollow(&mut sys, dfd, b"escape", false, false, STRICT_BENEATH_FLAGS),
            Err(ELOOP)
        );
        // Cross-device rejected with EXDEV when RESOLVE_NO_XDEV is set
        assert_eq!(
            open_beneath_nofollow(&mut sys, dfd, b"otherfs", false, false, STRICT_BENEATH_NO_XDEV_FLAGS),
            Err(EXDEV)
        );
        // Magic link rejected with ELOOP
        assert_eq!(
            sys.openat2_resolve(AT_FDCWD, b"/proc/self/fd/3", 0, false, false, 0, RESOLVE_NO_MAGICLINKS),
            Err(ELOOP)
        );
        let _ = sys.close_fd(dfd);
    }

    #[test]
    fn open_block_or_image_verifies_type_and_detects_rename_race() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/dev/loop0".to_vec(), vec![0u8; 4096]);
        sys.stats.insert(
            b"/dev/loop0".to_vec(),
            FileStat {
                dev: 5,
                ino: 42,
                rdev: 7 << 8,
                mode: S_IFBLK | 0o660,
                size: 4096,
                ..Default::default()
            },
        );
        sys.files.insert(b"/tmp/disk.img".to_vec(), vec![0u8; 4096]);
        sys.stats.insert(
            b"/tmp/disk.img".to_vec(),
            FileStat {
                dev: 1,
                ino: 100,
                mode: S_IFREG | 0o600,
                size: 4096,
                ..Default::default()
            },
        );
        sys.files.insert(b"/tmp/fifo".to_vec(), Vec::new());
        sys.stats.insert(
            b"/tmp/fifo".to_vec(),
            FileStat {
                dev: 1,
                ino: 101,
                mode: 0o010600, // S_IFIFO
                ..Default::default()
            },
        );

        // Block device succeeds for require_block_only=true
        let vblk = open_block_or_image_verified(&mut sys, b"/dev/loop0", true, true).unwrap();
        assert!(vblk.is_block);
        assert!(vblk.verify_path_unchanged(&sys, b"/dev/loop0").is_ok());

        // Simulate concurrent rename swap on /dev/loop0 -> detected as ESTALE!
        sys.stats.get_mut(b"/dev/loop0".as_slice()).unwrap().ino = 999;
        assert_eq!(vblk.verify_path_unchanged(&sys, b"/dev/loop0"), Err(ESTALE));
        let _ = sys.close_fd(vblk.fd);

        // Regular image rejected when require_block_only=true, accepted when false
        assert_eq!(open_block_or_image_verified(&mut sys, b"/tmp/disk.img", true, true), Err(15));
        let vimg = open_block_or_image_verified(&mut sys, b"/tmp/disk.img", true, false).unwrap();
        assert!(!vimg.is_block);
        let _ = sys.close_fd(vimg.fd);

        // FIFO rejected cleanly
        assert_eq!(open_block_or_image_verified(&mut sys, b"/tmp/fifo", true, false), Err(EINVAL));
    }

    #[test]
    fn create_temp_excl_and_atomic_replace_in_dir_works_and_cleans_up() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/work".to_vec());
        sys.files.insert(b"/work/target.conf".to_vec(), b"old\n".to_vec());
        let dfd = sys.open_dir_at(AT_FDCWD, b"/work", false).unwrap();

        let (tfd, tname) = create_temp_excl_in_dir(&mut sys, dfd, b".target", 0o600).unwrap();
        assert!(tname.starts_with(b".target."));
        assert_eq!(sys.write_fd(tfd, b"new_atomic\n"), Ok(()));
        assert_eq!(atomic_replace_in_dir(&mut sys, dfd, tfd, &tname, b"target.conf"), Ok(()));
        assert_eq!(sys.files.get(b"/work/target.conf".as_slice()).unwrap(), b"new_atomic\n");
        let mut tpath = b"/work/".to_vec();
        tpath.extend_from_slice(&tname);
        assert!(!sys.files.contains_key(&tpath));
        let _ = sys.close_fd(dfd);
    }

    #[test]
    fn safe_dir_walk_enforces_depth_entries_and_cycle_guard() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/tree".to_vec());
        sys.dirs.push(b"/tree/a".to_vec());
        sys.dirs.push(b"/tree/a/b".to_vec());
        sys.files.insert(b"/tree/a/b/leaf".to_vec(), b"x".to_vec());
        sys.stats.insert(b"/tree".to_vec(), FileStat { dev: 1, ino: 1, mode: S_IFDIR | 0o755, ..Default::default() });
        sys.stats.insert(b"/tree/a".to_vec(), FileStat { dev: 1, ino: 2, mode: S_IFDIR | 0o755, ..Default::default() });
        sys.stats.insert(b"/tree/a/b".to_vec(), FileStat { dev: 1, ino: 3, mode: S_IFDIR | 0o755, ..Default::default() });

        let mut seen = Vec::new();
        let count = safe_dir_walk(&mut sys, b"/tree", 8, 100, true, &mut |rel, _, _, is_dir| {
            seen.push((rel.to_vec(), is_dir));
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 3);
        assert!(seen.iter().any(|(p, d)| p == b"a/b/leaf" && !*d));

        // Simulate filesystem cycle (child dir has same (dev, ino) as root) -> ELOOP!
        sys.stats.get_mut(b"/tree/a/b".as_slice()).unwrap().ino = 1;
        assert_eq!(
            safe_dir_walk(&mut sys, b"/tree", 8, 100, true, &mut |_, _, _, _| Ok(())),
            Err(ELOOP)
        );
    }

    #[test]
    fn f03_utab_locking_non_enoent_fail_closed_and_source_binding() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/run".to_vec());
        sys.dirs.push(b"/run/mount".to_vec());

        // 1. Sequential updates acquire exclusive flock and preserve distinct targets
        assert_eq!(record_utab_user_mount(&mut sys, b"/dev/sda1", b"/mnt/a", b"alice", 101), Ok(()));
        assert_eq!(sys.flock_calls, 1);
        assert_eq!(record_utab_user_mount(&mut sys, b"/dev/sdb1", b"/mnt/b", b"bob", 101), Ok(()));
        assert_eq!(sys.flock_calls, 2);
        let utab = sys.files.get(b"/run/mount/utab".as_slice()).unwrap().clone();
        assert!(utab.windows(b"SRC=/dev/sda1 TARGET=/mnt/a".len()).any(|w| w == b"SRC=/dev/sda1 TARGET=/mnt/a"));
        assert!(utab.windows(b"SRC=/dev/sdb1 TARGET=/mnt/b".len()).any(|w| w == b"SRC=/dev/sdb1 TARGET=/mnt/b"));

        // 2. Source-bound removal does NOT remove mismatched source
        assert_eq!(remove_utab_entry(&mut sys, b"/mnt/a", Some(b"/dev/wrong"), 101), Ok(()));
        let utab_still = sys.files.get(b"/run/mount/utab".as_slice()).unwrap().clone();
        assert!(utab_still.windows(b"TARGET=/mnt/a".len()).any(|w| w == b"TARGET=/mnt/a"));

        // 3. flock failure MUST fail closed without modifying /run/mount/utab
        sys.flock_err = Some(13); // EACCES
        assert_eq!(record_utab_user_mount(&mut sys, b"/dev/sdc1", b"/mnt/c", b"carol", 101), Err(13));
        assert_eq!(remove_utab_entry(&mut sys, b"/mnt/a", Some(b"/dev/sda1"), 101), Err(13));
        assert_eq!(sys.files.get(b"/run/mount/utab".as_slice()).unwrap(), &utab_still);
        sys.flock_err = None;

        // 4. Symlinked utab.lock MUST fail closed with ELOOP without modifying utab
        sys.symlinks.insert(b"/run/mount/utab.lock".to_vec(), b"/etc/passwd".to_vec());
        assert_eq!(record_utab_user_mount(&mut sys, b"/dev/sdc1", b"/mnt/c", b"carol", 101), Err(ELOOP));
        assert_eq!(sys.files.get(b"/run/mount/utab".as_slice()).unwrap(), &utab_still);
        sys.symlinks.remove(b"/run/mount/utab.lock".as_slice());

        // 5. Non-ENOENT read error on utab (e.g. EIO=5 or ELOOP) MUST fail closed and NEVER wipe existing utab!
        sys.open_read_err = Some((b"/run/mount/utab".to_vec(), 5)); // EIO
        assert_eq!(record_utab_user_mount(&mut sys, b"/dev/sdc1", b"/mnt/c", b"carol", 101), Err(5));
        assert_eq!(remove_utab_entry(&mut sys, b"/mnt/a", Some(b"/dev/sda1"), 101), Err(5));
        assert_eq!(sys.files.get(b"/run/mount/utab".as_slice()).unwrap(), &utab_still);
        sys.open_read_err = None;

        // 6. Matching source removal succeeds and preserves /mnt/b
        assert_eq!(remove_utab_entry(&mut sys, b"/mnt/a", Some(b"/dev/sda1"), 101), Ok(()));
        let utab_final = sys.files.get(b"/run/mount/utab".as_slice()).unwrap().clone();
        assert!(!utab_final.windows(b"TARGET=/mnt/a".len()).any(|w| w == b"TARGET=/mnt/a"));
        assert!(utab_final.windows(b"TARGET=/mnt/b".len()).any(|w| w == b"TARGET=/mnt/b"));

        // 7. Intermediate symlink on `/run` or world-writable `/run/mount` MUST fail closed!
        sys.stats.insert(b"/run/mount".to_vec(), FileStat { uid: 0, mode: S_IFDIR | 0o777, ..Default::default() });
        assert_eq!(record_utab_user_mount(&mut sys, b"/dev/sdc1", b"/mnt/c", b"carol", 102), Err(EACCES));
        assert_eq!(read_utab_locked(&mut sys), Err(EACCES));
        sys.stats.insert(b"/run/mount".to_vec(), FileStat { uid: 0, mode: S_IFDIR | 0o755, ..Default::default() });

        sys.symlinks.insert(b"/run".to_vec(), b"/tmp/evil_run".to_vec());
        assert_eq!(record_utab_user_mount(&mut sys, b"/dev/sdc1", b"/mnt/c", b"carol", 102), Err(ELOOP));
        assert_eq!(read_utab_locked(&mut sys), Err(ELOOP));
        sys.symlinks.remove(b"/run".as_slice());
        assert_eq!(sys.files.get(b"/run/mount/utab".as_slice()).unwrap(), &utab_final);
    }
}
