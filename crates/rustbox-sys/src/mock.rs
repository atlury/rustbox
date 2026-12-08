// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::Cell;

use crate::{
    FiemapExtent, FileKind, FileStat, FloppyParam, IfaceInfo, SchedUclampAttr, SockAddrIn4,
    SockAddrIn6, StatFsInfo, SyncMode, SyncStep, Sys, TermiosState, TimeoutOutcome, UtsName,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MockFdState {
    pub path: Vec<u8>,
    pub offset: Cell<usize>,
    pub readable: bool,
    pub writable: bool,
    pub append: bool,
}

#[derive(Default)]
pub struct MockSys {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdin: Vec<u8>,
    pub stdin_pos: usize,
    pub stdin_seek_override: Cell<Option<usize>>,
    pub stdout_is_tty: bool,
    pub stdin_is_tty: bool,
    pub tty_name_result: Option<Result<Vec<u8>, i32>>,
    pub files: BTreeMap<Vec<u8>, Vec<u8>>,
    pub xattrs: BTreeMap<(Vec<u8>, Vec<u8>), Vec<u8>>,
    pub file_flags: BTreeMap<Vec<u8>, u32>,
    pub fiemap_extents: BTreeMap<Vec<u8>, Vec<FiemapExtent>>,
    pub symlinks: BTreeMap<Vec<u8>, Vec<u8>>,
    pub dirs: Vec<Vec<u8>>,
    pub links: Vec<(Vec<u8>, Vec<u8>)>,
    pub unlinks: Vec<Vec<u8>>,
    pub link_err: Option<i32>,
    pub unlink_err: Option<i32>,
    pub stdout_err: Option<i32>,
    pub stdout_fail_after: Option<usize>,
    pub euid: u32,
    pub env: Vec<(Vec<u8>, Vec<u8>)>,
    pub utsname: Option<UtsName>,
    pub niceness: i32,
    pub cpu_count: usize,
    pub cwd: Vec<u8>,
    pub slept: Vec<(u64, u32)>,
    pub synced_all: bool,
    pub synced_files: Vec<(Vec<u8>, SyncMode)>,
    pub now_sec: i64,
    pub umask: u32,
    pub created_nodes: Vec<(Vec<u8>, u32, u64)>,
    pub chmod_calls: Vec<(Vec<u8>, u32)>,
    pub mkfifo_err: Option<i32>,
    pub mknod_err: Option<i32>,
    pub lchmod_err: Option<i32>,
    pub uid: u32,
    pub gid: u32,
    pub egid: u32,
    pub groups: Vec<u32>,
    pub stats: BTreeMap<Vec<u8>, FileStat>,
    pub next_rng: u8,
    pub timeout_outcome: Option<TimeoutOutcome>,
    pub personality: u32,
    pub next_fd: i32,
    pub open_fds: BTreeMap<i32, MockFdState>,
    pub ifaces: Vec<IfaceInfo>,
    pub netlink_replies: Vec<Vec<u8>>,
    pub live_pids: Option<Vec<i32>>,
    pub termios_state: Option<TermiosState>,
    pub winsz_state: Option<(u16, u16)>,
    pub loaded_modules: Vec<(Vec<u8>, Vec<u8>, usize)>,
    pub removed_modules: Vec<(Vec<u8>, u32)>,
    pub init_module_err: Option<i32>,
    pub delete_module_err: Option<i32>,
    pub attached_loops: Vec<(Vec<u8>, Vec<u8>, bool, u64, u64)>,
    pub next_free_loop: Option<i32>,
    pub last_reboot_cmd: Option<u32>,
    pub fdatasync_results: Vec<Result<(), i32>>,
    pub fdatasync_calls: usize,
    pub write_max_bytes: Option<usize>,
    pub suid: Option<u32>,
    pub sgid: Option<u32>,
    pub at_secure: Option<bool>,
    pub caps: [(u32, u32, u32); 2],
    pub no_new_privs: bool,
    pub setgroups_called: bool,
    pub ambient_caps_cleared: bool,
    pub closed_fds_from: Option<i32>,
    pub seccomp_filters_applied: Vec<Vec<u8>>,
    pub landlock_rules_applied: Vec<(u64, Vec<(i32, u64)>)>,
    pub setgroups_err: Option<i32>,
    pub setresgid_err: Option<i32>,
    pub setresuid_err: Option<i32>,
    pub setresgid_silent_noop: bool,
    pub setresuid_silent_noop: bool,
    pub capset_err: Option<i32>,
    pub capset_silent_noop: bool,
    pub prctl_no_new_privs_err: Option<i32>,
    pub prctl_no_new_privs_silent_noop: bool,
    pub close_fds_err: Option<i32>,
    pub seccomp_err: Option<(&'static [u8], i32)>,
    pub landlock_err: Option<(&'static [u8], i32)>,
}

impl MockSys {
    fn alloc_fd(&mut self, state: MockFdState) -> i32 {
        let mut fd = if self.next_fd < 10 { 10 } else { self.next_fd };
        while self.open_fds.contains_key(&fd) {
            fd += 1;
        }
        self.next_fd = fd + 1;
        self.open_fds.insert(fd, state);
        fd
    }

    fn resolve_mock_at(&self, dirfd: i32, name: &[u8]) -> Result<Vec<u8>, i32> {
        if name.starts_with(b"/") || dirfd == crate::AT_FDCWD {
            return Ok(name.to_vec());
        }
        let state = self.open_fds.get(&dirfd).ok_or(9)?;
        let mut base = state.path.clone();
        if base.is_empty() || base == b"." {
            return Ok(name.to_vec());
        }
        if !base.ends_with(b"/") {
            base.push(b'/');
        }
        base.extend_from_slice(name);
        Ok(base)
    }

    fn resolve_symlink_target(&self, path: &[u8]) -> Vec<u8> {
        let mut cur = path.to_vec();
        for _ in 0..40 {
            let Some(tgt) = self.symlinks.get(&cur) else {
                break;
            };
            if tgt.starts_with(b"/") {
                cur = tgt.clone();
            } else if let Some(slash) = cur.iter().rposition(|&b| b == b'/') {
                let mut joined = cur[..=slash].to_vec();
                joined.extend_from_slice(tgt);
                cur = joined;
            } else {
                cur = tgt.clone();
            }
        }
        cur
    }

    fn mock_dir_exists(&self, path: &[u8]) -> bool {
        if path == b"/" || path == b"." || self.dirs.iter().any(|d| d.as_slice() == path) {
            return true;
        }
        if path.starts_with(b"/proc/") {
            let mut pref = path.to_vec();
            if !pref.ends_with(b"/") {
                pref.push(b'/');
            }
            return self.files.keys().any(|k| k.starts_with(&pref))
                || self.stats.keys().any(|k| k.starts_with(&pref));
        }
        false
    }

    fn seek_fd(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
        if fd == 0 {
            let cur = self.stdin_seek_override.get().unwrap_or(self.stdin_pos) as i64;
            let len = self.stdin.len() as i64;
            let base = match whence {
                0 => 0i64,
                1 => cur,
                2 => len,
                _ => return Err(22),
            };
            let target = base.checked_add(offset).ok_or(22)?;
            if target < 0 {
                return Err(22);
            }
            self.stdin_seek_override.set(Some(target as usize));
            return Ok(target);
        }
        let state = self.open_fds.get(&fd).ok_or(9)?;
        let len = self.files.get(&state.path).map(|v| v.len()).unwrap_or(0) as i64;
        let base = match whence {
            0 => 0i64,
            1 => state.offset.get() as i64,
            2 => len,
            _ => return Err(22),
        };
        let target = base.checked_add(offset).ok_or(22)?;
        if target < 0 {
            return Err(22);
        }
        state.offset.set(target as usize);
        Ok(target)
    }
}

impl Sys for MockSys {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
        if let Some(err) = self.stdout_err {
            return Err(err);
        }
        if let Some(limit) = self.stdout_fail_after {
            if self.stdout.len() + data.len() > limit {
                return Err(32);
            }
        }
        self.stdout.extend_from_slice(data);
        Ok(())
    }

    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
        self.stderr.extend_from_slice(data);
        Ok(())
    }

    fn flush_stdout(&mut self) -> Result<(), i32> {
        if let Some(err) = self.stdout_err {
            return Err(err);
        }
        Ok(())
    }

    fn is_tty(&self, fd: i32) -> bool {
        match fd {
            0 => self.stdin_is_tty,
            1 => self.stdout_is_tty,
            _ => false,
        }
    }

    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> {
        if let Some(res) = &self.tty_name_result {
            return res.clone();
        }
        if fd == 0 && self.stdin_is_tty {
            Ok(b"/dev/pts/0".to_vec())
        } else {
            Err(25)
        }
    }

    fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        if let Some(err) = self.link_err {
            return Err(err);
        }
        self.links.push((oldpath.to_vec(), newpath.to_vec()));
        Ok(())
    }

    fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
        if let Some(err) = self.unlink_err {
            return Err(err);
        }
        self.files.remove(path);
        self.symlinks.remove(path);
        self.stats.remove(path);
        self.unlinks.push(path.to_vec());
        Ok(())
    }

    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some(d) = self.files.get(path) {
            return Ok(d.clone());
        }
        if self.symlinks.contains_key(path) {
            let resolved = self.resolve_symlink_target(path);
            if let Some(d) = self.files.get(&resolved) {
                return Ok(d.clone());
            }
        }
        Err(2)
    }

    fn geteuid(&self) -> u32 {
        self.euid
    }

    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.env.clone()
    }

    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.env
            .iter()
            .rfind(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| v.clone())
    }

    fn unset_env_var(&mut self, name: &[u8]) {
        self.env.retain(|(k, _)| k.as_slice() != name);
    }

    fn set_env_var(&mut self, name: &[u8], val: &[u8]) {
        if name.is_empty() || name.contains(&0) || name.contains(&b'=') || val.contains(&0) {
            return;
        }
        self.env.retain(|(k, _)| k.as_slice() != name);
        self.env.push((name.to_vec(), val.to_vec()));
    }

    fn replace_env_vars(&mut self, entries: Vec<(Vec<u8>, Vec<u8>)>) {
        self.env = entries;
    }

    fn close_fds_from(&mut self, min_fd: i32) -> Result<(), i32> {
        if let Some(err) = self.close_fds_err {
            return Err(err);
        }
        if min_fd < 0 {
            return Err(22);
        }
        self.closed_fds_from = Some(min_fd);
        self.open_fds.retain(|&fd, _| fd < min_fd);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn openat2_resolve(
        &mut self,
        dirfd: i32,
        path: &[u8],
        dd_flags: u32,
        write: bool,
        rdwr: bool,
        mode: u32,
        resolve_flags: u64,
    ) -> Result<i32, i32> {
        const EXDEV: i32 = 18;
        const ELOOP: i32 = 40;
        if path.is_empty() || path.contains(&0) {
            return Err(2);
        }
        if (resolve_flags & crate::RESOLVE_BENEATH) != 0 {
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
        }
        if (resolve_flags & crate::RESOLVE_NO_MAGICLINKS) != 0
            && path.starts_with(b"/proc/")
            && (path.windows(4).any(|w| w == b"/fd/")
                || path.ends_with(b"/exe")
                || path.ends_with(b"/root")
                || path.ends_with(b"/cwd"))
        {
            return Err(ELOOP);
        }

        let resolved = self.resolve_mock_at(dirfd, path)?;
        let no_symlinks = (resolve_flags & crate::RESOLVE_NO_SYMLINKS) != 0;
        let nofollow = (dd_flags & crate::DD_O_NOFOLLOW) != 0;

        // Check every prefix component for symlink when RESOLVE_NO_SYMLINKS is set.
        if no_symlinks {
            let mut cur = Vec::new();
            let base_prefix = if dirfd != crate::AT_FDCWD && !path.starts_with(b"/") {
                self.open_fds.get(&dirfd).map(|s| s.path.clone()).unwrap_or_default()
            } else {
                Vec::new()
            };
            if !base_prefix.is_empty() {
                cur.extend_from_slice(&base_prefix);
            }
            for comp in path.split(|&b| b == b'/') {
                if comp.is_empty() || comp == b"." {
                    continue;
                }
                if !cur.is_empty() && !cur.ends_with(b"/") {
                    cur.push(b'/');
                }
                cur.extend_from_slice(comp);
                if self.symlinks.contains_key(&cur) {
                    return Err(ELOOP);
                }
            }
        }
        if (nofollow || no_symlinks) && self.symlinks.contains_key(&resolved) {
            return Err(ELOOP);
        }
        if (resolve_flags & crate::RESOLVE_NO_XDEV) != 0 && dirfd != crate::AT_FDCWD {
            if let (Ok(base_st), Ok(tgt_st)) = (self.fstat_fd(dirfd), self.stat(&resolved, !nofollow)) {
                if base_st.dev != tgt_st.dev {
                    return Err(EXDEV);
                }
            }
        }
        if (dd_flags & crate::DD_O_DIRECTORY) != 0 {
            if !self.mock_dir_exists(&resolved) {
                return Err(if self.files.contains_key(&resolved) { 20 } else { 2 });
            }
            return Ok(self.alloc_fd(MockFdState {
                path: resolved,
                offset: Cell::new(0),
                readable: true,
                writable: false,
                append: false,
            }));
        }
        if (dd_flags & crate::DD_O_CREAT) != 0 {
            return self.open_create_mode(
                &resolved,
                mode,
                (dd_flags & crate::DD_O_TRUNC) != 0,
                (dd_flags & crate::DD_O_EXCL) != 0,
            );
        }
        if rdwr {
            self.open_file_rdwr(&resolved)
        } else if write {
            self.open_wr_only_existing(&resolved)
        } else {
            self.open_file_read(&resolved)
        }
    }

    fn uname(&self) -> Result<UtsName, i32> {
        Ok(self.utsname.clone().unwrap_or_else(|| UtsName {
            sysname: b"Linux".to_vec(),
            nodename: b"rustbox-mock".to_vec(),
            release: b"6.0.0".to_vec(),
            version: b"#1".to_vec(),
            machine: b"x86_64".to_vec(),
        }))
    }

    fn sethostname(&mut self, _name: &[u8]) -> Result<(), i32> {
        Err(1)
    }

    fn get_niceness(&self) -> Result<i32, i32> {
        Ok(self.niceness)
    }

    fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> {
        self.niceness = niceval;
        Ok(())
    }

    fn execvp(&mut self, _file: &[u8], _argv: &[&[u8]]) -> i32 {
        2
    }

    fn nproc(&self, _all: bool) -> usize {
        self.cpu_count.max(1)
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some(target) = self.symlinks.get(path) {
            Ok(target.clone())
        } else if self.files.contains_key(path) || self.dirs.iter().any(|d| d.as_slice() == path) {
            Err(22)
        } else {
            Err(2)
        }
    }

    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> {
        if self.symlinks.contains_key(path) {
            Ok(FileKind::Symlink)
        } else if self.dirs.iter().any(|d| d.as_slice() == path) {
            Ok(FileKind::Dir)
        } else if self.files.contains_key(path) {
            Ok(FileKind::Other)
        } else {
            Err(2)
        }
    }

    fn getcwd(&self) -> Result<Vec<u8>, i32> {
        if self.cwd.is_empty() {
            Ok(b"/".to_vec())
        } else {
            Ok(self.cwd.clone())
        }
    }

    fn nanosleep(&self, _secs: u64, _nsecs: u32) -> Result<(), i32> {
        Ok(())
    }

    fn sync_all(&mut self) {
        self.synced_all = true;
    }

    fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> {
        if !self.files.contains_key(path) && !self.dirs.iter().any(|d| d.as_slice() == path) {
            return Err((SyncStep::Open, 2));
        }
        self.synced_files.push((path.to_vec(), mode));
        Ok(())
    }

    fn clock_realtime_sec(&self) -> Result<i64, i32> {
        Ok(self.now_sec)
    }

    fn process_exists(&self, pid: i32) -> bool {
        match &self.live_pids {
            Some(pids) => pids.contains(&pid),
            None => pid > 0,
        }
    }

    fn get_umask(&mut self) -> u32 {
        self.umask
    }

    fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        if let Some(err) = self.mkfifo_err {
            return Err(err);
        }
        self.created_nodes
            .push((path.to_vec(), 0o010000 | (mode & 0o7777), 0));
        Ok(())
    }

    fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> {
        if let Some(err) = self.mknod_err {
            return Err(err);
        }
        self.created_nodes
            .push((path.to_vec(), kind_and_mode, dev));
        Ok(())
    }

    fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        if let Some(err) = self.lchmod_err {
            return Err(err);
        }
        self.chmod_calls.push((path.to_vec(), mode & 0o7777));
        Ok(())
    }

    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if let Some(p) = self.stdin_seek_override.take() {
            self.stdin_pos = p;
        }
        if self.stdin_pos >= self.stdin.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.stdin.len() - self.stdin_pos);
        buf[..n].copy_from_slice(&self.stdin[self.stdin_pos..self.stdin_pos + n]);
        self.stdin_pos += n;
        Ok(n)
    }

    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
        if let Some(st) = self.stats.get(path) {
            return Ok(*st);
        }
        if self.symlinks.contains_key(path) {
            if !follow_symlinks {
                return Ok(FileStat {
                    dev: 1,
                    ino: 999_001,
                    nlink: 1,
                    mode: 0o120777,
                    size: self.symlinks.get(path).map(|v| v.len()).unwrap_or(0) as i64,
                    blksize: 4096,
                    ..Default::default()
                });
            }
            if let Some(target) = self.symlinks.get(path) {
                if target.as_slice() != path {
                    if let Ok(st) = self.stat(target, false) {
                        return Ok(st);
                    }
                }
            }
        }
        if let Some(data) = self.files.get(path) {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for &b in path {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            let mode_perm = self
                .chmod_calls
                .iter()
                .rev()
                .find(|(p, _)| p.as_slice() == path)
                .map(|(_, m)| *m)
                .unwrap_or(0o644);
            return Ok(FileStat {
                dev: 1,
                ino: (h & 0x7FFF_FFFF_FFFF_FFFF) | 2,
                nlink: 1,
                mode: 0o100000 | mode_perm,
                size: data.len() as i64,
                blksize: 4096,
                ..Default::default()
            });
        }
        if self.mock_dir_exists(path) {
            let mode_perm = self
                .chmod_calls
                .iter()
                .rev()
                .find(|(p, _)| p.as_slice() == path)
                .map(|(_, m)| *m)
                .unwrap_or(0o755);
            return Ok(FileStat {
                dev: 1,
                ino: 1,
                nlink: 2,
                mode: 0o040000 | mode_perm,
                uid: self.uid,
                gid: self.gid,
                size: 0,
                blksize: 4096,
                ..Default::default()
            });
        }
        Err(2)
    }

    fn statfs_namelen(&self, _path: &[u8]) -> Result<usize, i32> {
        Ok(255)
    }

    fn getuid(&self) -> u32 {
        self.uid
    }

    fn getgid(&self) -> u32 {
        self.gid
    }

    fn getegid(&self) -> u32 {
        self.egid
    }

    fn getgroups(&self) -> Result<Vec<u32>, i32> {
        Ok(self.groups.clone())
    }

    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
        for slot in buf.iter_mut() {
            *slot = self.next_rng;
            self.next_rng = self.next_rng.wrapping_add(17);
        }
        Ok(())
    }

    fn create_file_excl(&mut self, path: &[u8], _mode: u32) -> Result<(), i32> {
        if self.files.contains_key(path) || self.dirs.iter().any(|d| d.as_slice() == path) {
            return Err(17);
        }
        self.files.insert(path.to_vec(), Vec::new());
        Ok(())
    }

    fn mkdir(&mut self, path: &[u8], _mode: u32) -> Result<(), i32> {
        if self.files.contains_key(path) || self.dirs.iter().any(|d| d.as_slice() == path) {
            return Err(17);
        }
        self.dirs.push(path.to_vec());
        Ok(())
    }

    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
        if let Some(pos) = self.dirs.iter().position(|d| d.as_slice() == path) {
            self.dirs.remove(pos);
            Ok(())
        } else {
            Err(2)
        }
    }

    fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> {
        if !self.files.contains_key(path) {
            if no_create {
                return Err(2);
            }
            self.files.insert(path.to_vec(), Vec::new());
        }
        Ok(self.alloc_fd(MockFdState {
            path: path.to_vec(),
            offset: Cell::new(0),
            readable: false,
            writable: true,
            append: false,
        }))
    }

    fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> {
        let state = self.open_fds.get(&fd).ok_or(9)?;
        self.stat(&state.path, true)
    }

    fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
        self.seek_fd(fd, 0, 2)
    }

    fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> {
        if size < 0 {
            return Err(22);
        }
        let state = self.open_fds.get(&fd).ok_or(9)?;
        if !state.writable {
            return Err(9);
        }
        let path = state.path.clone();
        let data = self.files.get_mut(&path).ok_or(9)?;
        data.resize(size as usize, 0);
        Ok(())
    }

    fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
        if self.open_fds.remove(&fd).is_some() {
            Ok(())
        } else {
            Err(9)
        }
    }

    fn execvp_with_env(
        &mut self,
        _file: &[u8],
        _argv: &[&[u8]],
        _env_overrides: &[(&[u8], &[u8])],
    ) -> i32 {
        2
    }

    fn kill_signal(&mut self, pid: i32, _sig: i32) -> Result<(), i32> {
        if self.process_exists(pid) {
            Ok(())
        } else {
            Err(3)
        }
    }

    fn ignore_signal(&mut self, _sig: i32) {}

    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
        let open_path = if self.files.contains_key(path) {
            path.to_vec()
        } else if self.symlinks.contains_key(path) {
            let r = self.resolve_symlink_target(path);
            if !self.files.contains_key(&r) {
                return Err(2);
            }
            r
        } else {
            return Err(2);
        };
        Ok(self.alloc_fd(MockFdState {
            path: open_path,
            offset: Cell::new(0),
            readable: true,
            writable: false,
            append: false,
        }))
    }

    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let state = self.open_fds.get(&fd).ok_or(9)?;
        if !state.readable {
            return Err(9);
        }
        let data = self.files.get(&state.path).ok_or(9)?;
        let pos = state.offset.get();
        if pos >= data.len() {
            return Ok(0);
        }
        let n = buf.len().min(data.len() - pos);
        buf[..n].copy_from_slice(&data[pos..pos + n]);
        state.offset.set(pos + n);
        Ok(n)
    }

    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
        if !append || !self.files.contains_key(path) {
            self.files.insert(path.to_vec(), Vec::new());
        }
        Ok(self.alloc_fd(MockFdState {
            path: path.to_vec(),
            offset: Cell::new(0),
            readable: false,
            writable: true,
            append,
        }))
    }

    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
        if !self.open_fds.contains_key(&fd) {
            if fd == 1 {
                return self.write_stdout(data);
            }
            if fd == 2 {
                return self.write_stderr(data);
            }
        }
        let (path, pos, append) = {
            let state = self.open_fds.get(&fd).ok_or(9)?;
            if !state.writable {
                return Err(9);
            }
            (state.path.clone(), state.offset.get(), state.append)
        };
        let file = self.files.get_mut(&path).ok_or(9)?;
        let write_pos = if append { file.len() } else { pos };
        let end = write_pos.checked_add(data.len()).ok_or(22)?;
        if let Some(max) = self.write_max_bytes {
            if write_pos >= max || end > max {
                return Err(28);
            }
        }
        if end > file.len() {
            file.resize(end, 0);
        }
        file[write_pos..end].copy_from_slice(data);
        if let Some(state) = self.open_fds.get(&fd) {
            state.offset.set(end);
        }
        Ok(())
    }

    fn utimensat_path(
        &mut self,
        _fd: Option<i32>,
        _path: Option<&[u8]>,
        _times: Option<[(i64, i64); 2]>,
        _no_deref: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
        Ok((self.now_sec, 0))
    }

    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
        Err(95)
    }

    fn chroot_dir(&mut self, _path: &[u8]) -> Result<(), i32> {
        Err(2)
    }

    fn chdir(&mut self, _path: &[u8]) -> Result<(), i32> {
        Ok(())
    }

    fn setuid(&mut self, uid: u32) -> Result<(), i32> {
        self.uid = uid;
        self.euid = uid;
        Ok(())
    }

    fn setgid(&mut self, gid: u32) -> Result<(), i32> {
        self.gid = gid;
        self.egid = gid;
        Ok(())
    }

    fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> {
        if let Some(err) = self.setgroups_err {
            return Err(err);
        }
        if self.euid != 0 {
            return Err(1);
        }
        self.setgroups_called = true;
        self.groups = gids.to_vec();
        Ok(())
    }

    fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
        self.seek_fd(fd, 0, 1)
    }

    fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> {
        self.seek_fd(fd, offset, 0)
    }

    fn stdout_is_append(&self) -> bool {
        false
    }

    fn run_with_timeout(
        &mut self,
        _command: &[u8],
        _argv: &[&[u8]],
        _timeout: Option<(u64, u32)>,
        _kill_after: Option<(u64, u32)>,
        _term_signal: i32,
        _foreground: bool,
        _verbose_term_msg: Option<&[u8]>,
        _verbose_kill_msg: Option<&[u8]>,
    ) -> TimeoutOutcome {
        self.timeout_outcome
            .unwrap_or(TimeoutOutcome::Exited { timed_out: false, code: 0 })
    }

    fn linkat_follow(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        _follow_symlinks: bool,
    ) -> Result<(), i32> {
        self.link(oldpath, newpath)
    }

    fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> {
        self.symlinks.insert(linkpath.to_vec(), target.to_vec());
        Ok(())
    }

    fn rename_noreplace(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        noreplace: bool,
    ) -> Result<(), i32> {
        if noreplace
            && (self.files.contains_key(newpath)
                || self.symlinks.contains_key(newpath)
                || self.dirs.iter().any(|d| d.as_slice() == newpath))
        {
            return Err(17);
        }
        if self.dirs.iter().any(|d| d.as_slice() == newpath)
            && (self.files.contains_key(oldpath) || self.symlinks.contains_key(oldpath))
        {
            return Err(21);
        }
        if let Some(data) = self.files.remove(oldpath) {
            self.symlinks.remove(newpath);
            self.files.insert(newpath.to_vec(), data);
            if let Some(st) = self.stats.remove(oldpath) {
                self.stats.insert(newpath.to_vec(), st);
            }
            Ok(())
        } else if let Some(tgt) = self.symlinks.remove(oldpath) {
            self.files.remove(newpath);
            self.symlinks.insert(newpath.to_vec(), tgt);
            if let Some(st) = self.stats.remove(oldpath) {
                self.stats.insert(newpath.to_vec(), st);
            }
            Ok(())
        } else if self.dirs.iter().any(|d| d.as_slice() == oldpath) {
            let mut old_pref = oldpath.to_vec();
            old_pref.push(b'/');
            let mut new_pref = newpath.to_vec();
            new_pref.push(b'/');
            if !noreplace {
                self.files.retain(|k, _| k.as_slice() != newpath && !k.starts_with(&new_pref));
                self.symlinks.retain(|k, _| k.as_slice() != newpath && !k.starts_with(&new_pref));
                self.stats.retain(|k, _| k.as_slice() != newpath && !k.starts_with(&new_pref));
                self.dirs.retain(|d| d.as_slice() != newpath && !d.starts_with(&new_pref));
            }
            for d in &mut self.dirs {
                if d.as_slice() == oldpath {
                    *d = newpath.to_vec();
                } else if let Some(rest) = d.strip_prefix(old_pref.as_slice()) {
                    let mut np = new_pref.clone();
                    np.extend_from_slice(rest);
                    *d = np;
                }
            }
            let move_files: Vec<Vec<u8>> = self
                .files
                .keys()
                .filter(|k| k.starts_with(&old_pref))
                .cloned()
                .collect();
            for k in move_files {
                if let Some(v) = self.files.remove(&k) {
                    let mut nk = new_pref.clone();
                    nk.extend_from_slice(&k[old_pref.len()..]);
                    self.files.insert(nk, v);
                }
            }
            let move_syms: Vec<Vec<u8>> = self
                .symlinks
                .keys()
                .filter(|k| k.starts_with(&old_pref))
                .cloned()
                .collect();
            for k in move_syms {
                if let Some(v) = self.symlinks.remove(&k) {
                    let mut nk = new_pref.clone();
                    nk.extend_from_slice(&k[old_pref.len()..]);
                    self.symlinks.insert(nk, v);
                }
            }
            let move_stats: Vec<Vec<u8>> = self
                .stats
                .keys()
                .filter(|k| k.as_slice() == oldpath || k.starts_with(&old_pref))
                .cloned()
                .collect();
            for k in move_stats {
                if let Some(st) = self.stats.remove(&k) {
                    let nk = if k.as_slice() == oldpath {
                        newpath.to_vec()
                    } else {
                        let mut np = new_pref.clone();
                        np.extend_from_slice(&k[old_pref.len()..]);
                        np
                    };
                    self.stats.insert(nk, st);
                }
            }
            Ok(())
        } else {
            Err(2)
        }
    }

    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> {
        let st = self.stat(path, true)?;
        let ok = match mode {
            1 => (st.mode & 0o111) != 0,
            2 => (st.mode & 0o222) != 0,
            4 => (st.mode & 0o444) != 0,
            _ => true,
        };
        if ok { Ok(()) } else { Err(13) }
    }

    fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        if !self.dirs.iter().any(|d| d.as_slice() == path) && path != b"." {
            return Err(2);
        }
        let mut prefix = path.to_vec();
        if !prefix.ends_with(b"/") {
            prefix.push(b'/');
        }
        let mut out = Vec::new();
        for k in self.files.keys() {
            if let Some(rest) = k.strip_prefix(prefix.as_slice()) {
                if !rest.is_empty() && !rest.contains(&b'/') {
                    out.push((rest.to_vec(), 8));
                }
            }
        }
        for k in self.symlinks.keys() {
            if let Some(rest) = k.strip_prefix(prefix.as_slice()) {
                if !rest.is_empty() && !rest.contains(&b'/') {
                    out.push((rest.to_vec(), 10));
                }
            }
        }
        for d in &self.dirs {
            if let Some(rest) = d.strip_prefix(prefix.as_slice()) {
                if !rest.is_empty() && !rest.contains(&b'/') {
                    out.push((rest.to_vec(), 4));
                }
            }
        }
        Ok(out)
    }

    fn open_shred_write(&mut self, path: &[u8], _force: bool) -> Result<i32, i32> {
        if self.files.contains_key(path) || self.stats.contains_key(path) {
            self.files.entry(path.to_vec()).or_default();
            let fd = self.alloc_fd(MockFdState {
                path: path.to_vec(),
                offset: Cell::new(0),
                readable: true,
                writable: true,
                append: false,
            });
            return Ok(fd);
        }
        Err(95)
    }

    fn open_dir_readonly(&mut self, _path: &[u8]) -> Result<i32, i32> {
        Err(95)
    }

    fn fsync_fd(&mut self, _fd: i32, data_only: bool) -> Result<(), i32> {
        if data_only {
            self.fdatasync_calls += 1;
            if !self.fdatasync_results.is_empty() {
                return self.fdatasync_results.remove(0);
            }
        }
        Ok(())
    }

    fn statfs_info(&self, _path: &[u8]) -> Result<StatFsInfo, i32> {
        Ok(StatFsInfo {
            f_type: 0xef53,
            bsize: 4096,
            frsize: 4096,
            blocks: 1000,
            bfree: 500,
            bavail: 450,
            files: 1000,
            ffree: 900,
            fsid: 1,
            namelen: 255,
        })
    }

    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        if !self.files.contains_key(path)
            && !self.dirs.iter().any(|d| d.as_slice() == path)
            && !self.stats.contains_key(path)
        {
            return Err(2);
        }
        self.chmod_calls.push((path.to_vec(), mode & 0o7777));
        Ok(())
    }

    fn open_dd_output(
        &mut self,
        _path: &[u8],
        _creat: bool,
        _excl: bool,
        _trunc: bool,
        _append: bool,
    ) -> Result<i32, i32> {
        Err(95)
    }

    fn run_filter_pipe(&mut self, _shell_cmd: &[u8], _file_env: &[u8], _input: &[u8]) -> Result<i32, i32> {
        Ok(0)
    }

    fn chown_path(
        &mut self,
        path: &[u8],
        _uid: Option<u32>,
        _gid: Option<u32>,
        _deref: bool,
    ) -> Result<(), i32> {
        if !self.files.contains_key(path)
            && !self.dirs.iter().any(|d| d.as_slice() == path)
            && !self.stats.contains_key(path)
        {
            return Err(2);
        }
        Ok(())
    }

    fn open_nohup_out(&mut self, _path: &[u8]) -> Result<i32, i32> {
        Err(95)
    }

    fn dup2_fd(&mut self, _oldfd: i32, _newfd: i32) -> Result<(), i32> {
        Ok(())
    }

    fn cpu_avx_support(&self) -> (bool, bool) {
        (false, false)
    }

    fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        match (self.files.remove(oldpath), self.files.remove(newpath)) {
            (Some(a), Some(b)) => {
                self.files.insert(oldpath.to_vec(), b);
                self.files.insert(newpath.to_vec(), a);
                Ok(())
            }
            (a, b) => {
                if let Some(v) = a {
                    self.files.insert(oldpath.to_vec(), v);
                }
                if let Some(v) = b {
                    self.files.insert(newpath.to_vec(), v);
                }
                Err(2)
            }
        }
    }

    fn open_create_mode(
        &mut self,
        path: &[u8],
        _mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        if excl && self.files.contains_key(path) {
            return Err(17);
        }
        if trunc || !self.files.contains_key(path) {
            self.files.insert(path.to_vec(), Vec::new());
        }
        Ok(self.alloc_fd(MockFdState {
            path: path.to_vec(),
            offset: Cell::new(0),
            readable: false,
            writable: true,
            append: false,
        }))
    }

    fn execvp_env_full(
        &mut self,
        _file: &[u8],
        _argv: &[&[u8]],
        _env_exact: &[(&[u8], &[u8])],
        _default_sigs: &[i32],
        _ignore_sigs: &[i32],
        _block_sigs: &[i32],
    ) -> i32 {
        2
    }

    fn tcgetattr_fd(&self, _fd: i32) -> Result<TermiosState, i32> {
        self.termios_state.ok_or(25)
    }

    fn tcsetattr_fd(&mut self, _fd: i32, _drain: bool, state: &TermiosState) -> Result<(), i32> {
        if self.termios_state.is_none() {
            return Err(25);
        }
        self.termios_state = Some(*state);
        Ok(())
    }

    fn tiocgwinsz_fd(&self, _fd: i32) -> Result<(u16, u16), i32> {
        self.winsz_state.ok_or(25)
    }

    fn tiocswinsz_fd(&mut self, _fd: i32, rows: u16, cols: u16) -> Result<(), i32> {
        if self.winsz_state.is_none() {
            return Err(25);
        }
        self.winsz_state = Some((rows, cols));
        Ok(())
    }

    fn fadvise_fd(&mut self, _fd: i32, _offset: i64, _len: i64, _advice: i32) -> Result<(), i32> {
        Ok(())
    }

    fn reboot_cad(&mut self, _hard: bool) -> Result<(), i32> {
        Err(1)
    }

    fn reboot_action(&mut self, cmd: u32) -> Result<(), i32> {
        if self.euid != 0 {
            return Err(1);
        }
        self.last_reboot_cmd = Some(cmd);
        Ok(())
    }

    fn setpgid_self(&mut self, _foreground: bool) -> Result<(), (&'static [u8], i32)> {
        Ok(())
    }

    fn setsid_exec(
        &mut self,
        _force_fork: bool,
        _wait_child: bool,
        _ctty: bool,
        _file: &[u8],
        _argv: &[&[u8]],
    ) -> Result<i32, (&'static [u8], i32)> {
        Err((b"exec", 2))
    }

    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
        if !self.files.contains_key(path) {
            return Err(2);
        }
        Ok(self.alloc_fd(MockFdState {
            path: path.to_vec(),
            offset: Cell::new(0),
            readable: true,
            writable: true,
            append: false,
        }))
    }

    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> {
        if offset < 0 {
            return Err(22);
        }
        let state = self.open_fds.get(&fd).ok_or(9)?;
        if !state.readable {
            return Err(9);
        }
        let data = self.files.get(&state.path).ok_or(9)?;
        let off = offset as usize;
        if off >= data.len() {
            return Ok(0);
        }
        let n = buf.len().min(data.len() - off);
        buf[..n].copy_from_slice(&data[off..off + n]);
        Ok(n)
    }

    fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
        let state = self.open_fds.get(&fd).ok_or(9)?;
        let path = state.path.clone();
        self.chmod_calls.push((path.clone(), mode & 0o7777));
        if let Some(st) = self.stats.get_mut(&path) {
            st.mode = (st.mode & !0o7777) | (mode & 0o7777);
        }
        Ok(())
    }

    fn pivot_root_paths(&mut self, _new_root: &[u8], _put_old: &[u8]) -> Result<(), i32> {
        Err(1)
    }

    fn blkpg_part(
        &mut self,
        _fd: i32,
        _op: i32,
        _pno: i32,
        _start_bytes: i64,
        _length_bytes: i64,
    ) -> Result<(), i32> {
        Err(25)
    }

    fn fsfreeze_fd(&mut self, _fd: i32, _freeze: bool) -> Result<(), i32> {
        Err(25)
    }

    fn getpriority_who(&self, _which: i32, _who: u32) -> Result<i32, i32> {
        Ok(self.niceness)
    }

    fn setpriority_who(&mut self, _which: i32, _who: u32, prio: i32) -> Result<(), i32> {
        self.niceness = prio;
        Ok(())
    }

    fn ioprio_get(&self, _which: i32, _who: i32) -> Result<i32, i32> {
        Ok(4)
    }

    fn ioprio_set(&mut self, _which: i32, _who: i32, _ioprio: i32) -> Result<(), i32> {
        Ok(())
    }

    fn copy_file_range_fd(
        &mut self,
        _fd_in: i32,
        _off_in: &mut i64,
        _fd_out: i32,
        _off_out: &mut i64,
        _len: usize,
    ) -> Result<usize, i32> {
        Err(38)
    }

    fn mount_move(&mut self, _src: &[u8], _target: &[u8]) -> Result<(), i32> {
        Err(1)
    }

    fn umount_flags(&mut self, _target: &[u8], _flags: i32) -> Result<(), i32> {
        if self.euid == 0 || (self.caps[0].0 & (1 << 21)) != 0 {
            Ok(())
        } else {
            Err(1)
        }
    }

    fn cleanup_old_root_if_initramfs(&mut self, _cfd: i32) -> Result<(), i32> {
        Ok(())
    }

    fn execv_direct(&mut self, _file: &[u8], _argv: &[&[u8]]) -> i32 {
        2
    }

    fn access_exec(&self, path: &[u8]) -> Result<(), i32> {
        self.euidaccess(path, 1)
    }

    fn raw_ioctl(
        &mut self,
        _fd: i32,
        _set: bool,
        _raw_minor: i32,
        _block_major: u64,
        _block_minor: u64,
    ) -> Result<(u64, u64), i32> {
        Err(25)
    }

    fn floppy_get_prm(&self, _fd: i32) -> Result<FloppyParam, i32> {
        Err(25)
    }

    fn floppy_format_beg_end(&mut self, _fd: i32, _begin: bool) -> Result<(), i32> {
        Err(25)
    }

    fn floppy_format_track(&mut self, _fd: i32, _head: u32, _track: u32) -> Result<(), i32> {
        Err(25)
    }

    fn getpid(&self) -> i32 {
        1
    }

    fn sched_getaffinity_bytes(&self, _pid: i32, mask: &mut [u8]) -> Result<usize, i32> {
        if let Some(b) = mask.first_mut() {
            *b = 1;
        }
        Ok(mask.len().min(8))
    }

    fn sched_setaffinity_bytes(&mut self, _pid: i32, _mask: &[u8]) -> Result<(), i32> {
        Ok(())
    }

    fn sched_getattr_pid(&self, _pid: i32) -> Result<SchedUclampAttr, i32> {
        Err(38)
    }

    fn sched_setattr_pid(&mut self, _pid: i32, _attr: &SchedUclampAttr) -> Result<(), i32> {
        Err(38)
    }

    fn pidfd_open_pid(&self, _pid: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn fstatfs_type(&self, _fd: i32) -> Result<u64, i32> {
        Err(38)
    }

    fn pidfd_ns_ioctl(&self, _pidfd: i32, _cmd: u64) -> Result<i32, i32> {
        Err(38)
    }

    fn timerfd_open_monotonic(
        &mut self,
        _sec: i64,
        _nsec: i64,
    ) -> Result<i32, (&'static [u8], i32)> {
        Err((b"could not create timerfd", 38))
    }

    fn epoll_create_cloexec(&mut self) -> Result<i32, i32> {
        Err(38)
    }

    fn epoll_add_in(&mut self, _epfd: i32, _fd: i32, _tag: u64) -> Result<(), i32> {
        Err(38)
    }

    fn epoll_del_fd(&mut self, _epfd: i32, _fd: i32) -> Result<(), i32> {
        Err(38)
    }

    fn epoll_wait_one(&mut self, _epfd: i32) -> Result<u64, i32> {
        Err(38)
    }

    fn sysv_shmget(&mut self, _key: i32, _size: usize, _shmflg: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn sysv_msgget(&mut self, _key: i32, _msgflg: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn sysv_semget(&mut self, _key: i32, _nsems: i32, _semflg: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn posix_mq_create(&mut self, _name: &[u8], _mode: u32) -> Result<(), i32> {
        Err(38)
    }

    fn swapoff_path(&mut self, _path: &[u8]) -> Result<(), i32> {
        Err(1)
    }

    fn fcntl_pipe_getsz(&self, _fd: i32) -> Result<i32, i32> {
        Err(9)
    }

    fn fcntl_pipe_setsz(&mut self, _fd: i32, size: i32) -> Result<i32, i32> {
        Ok(size)
    }

    fn ioctl_fionread(&self, _fd: i32) -> Result<i32, i32> {
        Ok(0)
    }

    fn open_blkdiscard_fd(&mut self, path: &[u8], _force: bool) -> Result<i32, i32> {
        if self.files.contains_key(path) {
            Ok(self.alloc_fd(MockFdState {
                path: path.to_vec(),
                offset: Cell::new(0),
                readable: true,
                writable: true,
                append: false,
            }))
        } else {
            Err(2)
        }
    }

    fn blkdev_geometry(&self, _fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> {
        Err((b"BLKGETSIZE64 ioctl failed", 25))
    }

    fn blkdev_discard_range(&mut self, _fd: i32, _act: u8, _start: u64, _len: u64) -> Result<(), i32> {
        Err(25)
    }

    fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> {
        if self.files.contains_key(path) {
            Ok(self.alloc_fd(MockFdState {
                path: path.to_vec(),
                offset: Cell::new(0),
                readable: true,
                writable: false,
                append: false,
            }))
        } else {
            Err(2)
        }
    }

    fn ioctl_int_out(&self, _fd: i32, _req: u64, _init: i32) -> Result<(i32, i32), i32> {
        Err(25)
    }

    fn ioctl_val(&mut self, _fd: i32, _req: u64, _val: i64) -> Result<i32, i32> {
        Err(25)
    }

    fn faccessat_nofollow(&self, _path: &[u8]) -> Result<(), i32> {
        Ok(())
    }

    fn acquire_pwd_lock(&mut self) -> Result<i32, i32> {
        Err(13)
    }

    fn run_editor_wait(&mut self, _editor: &[u8], _argv0: &[u8], _file_arg: &[u8]) -> Result<i32, i32> {
        Err(38)
    }

    fn run_pty_replay(
        &mut self,
        _shell: &[u8],
        _command: Option<&[u8]>,
        _echo: bool,
        _steps: &[(u64, u32, Vec<u8>)],
    ) -> Result<i32, (&'static [u8], i32)> {
        Err((b"failed to create pseudo-terminal", 38))
    }

    fn prctl_sched_core(&mut self, _cmd: i32, _pid: i32, _scope: i32) -> Result<u64, i32> {
        Err(22)
    }

    fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> {
        if self.files.contains_key(path) {
            Ok(self.alloc_fd(MockFdState {
                path: path.to_vec(),
                offset: Cell::new(0),
                readable: false,
                writable: true,
                append: false,
            }))
        } else {
            Err(2)
        }
    }

    fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.open_write_target(path, false)
    }

    fn read_zcat_file(&mut self, _path: &[u8]) -> Result<Vec<u8>, i32> {
        Err(38)
    }

    fn set_stdin_nonblock(&mut self, _enable: bool, _restore_flags: Option<i32>) -> Result<i32, i32> {
        Ok(0)
    }

    fn blkpr_ioctl(
        &mut self,
        _fd: i32,
        _cmd_id: u8,
        _key: u64,
        _oldkey: u64,
        _pr_type: u32,
        _flags: u32,
    ) -> Result<i32, i32> {
        Err(25)
    }

    fn ldattach_run(
        &mut self,
        _dev: &[u8],
        _ldisc: i32,
        _speed: i32,
        _bits: u8,
        _parity: u8,
        _stop: u8,
        _set_iflag: u32,
        _clr_iflag: u32,
        _intro: Option<&[u8]>,
        _pause_secs: u32,
        _gsm_mtu: u32,
        _debug: bool,
        _prog_name: &[u8],
    ) -> Result<(), (u8, i32)> {
        Err((1, 25))
    }

    fn open_ro_flags(&mut self, path: &[u8], _nonblock: bool) -> Result<i32, i32> {
        self.open_file_read(path)
    }

    fn blockdev_ioctl_typed(
        &mut self,
        _fd: i32,
        _ioc: u64,
        _kind: u8,
        _init_val: i64,
        _noptr: bool,
    ) -> Result<u64, i32> {
        Err(25)
    }

    fn blkdev_get_size_bytes(&self, _fd: i32) -> Result<u64, i32> {
        Err(25)
    }

    fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> {
        if !self.files.contains_key(path) {
            self.files.insert(path.to_vec(), Vec::new());
        }
        let fd = self.alloc_fd(MockFdState {
            path: path.to_vec(),
            offset: Cell::new(0),
            readable: true,
            writable: true,
            append: false,
        });
        Ok((fd, mode_kind))
    }

    fn acquire_file_lock(
        &mut self,
        _fd: i32,
        _use_fcntl_ofd: bool,
        _op: i32,
        _nonblock: bool,
        _start: i64,
        _len: i64,
        _timeout: Option<(i64, i64)>,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn fork_exec_wait_flock(
        &mut self,
        _close_fd: Option<i32>,
        _cmd: &[u8],
        _argv: &[&[u8]],
        _program_name: &[u8],
    ) -> Result<i32, i32> {
        Ok(0)
    }

    fn page_size(&self) -> usize {
        4096
    }

    fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> {
        if !self.files.contains_key(path) {
            if create {
                self.files.insert(path.to_vec(), Vec::new());
            } else {
                return Err(2);
            }
        }
        Ok(self.alloc_fd(MockFdState {
            path: path.to_vec(),
            offset: Cell::new(0),
            readable: true,
            writable: true,
            append: false,
        }))
    }

    fn fallocate_fd(
        &mut self,
        _fd: i32,
        _mode: i32,
        _offset: i64,
        _len: i64,
        _posix_mode: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
        self.seek_fd(fd, offset, whence)
    }

    fn cachestat_fd(&self, _fd: i32) -> Result<[u64; 5], i32> {
        Err(38)
    }

    fn mincore_resident_pages(
        &self,
        _fd: i32,
        _file_size: u64,
        _page_size: usize,
    ) -> Result<u64, (u8, i32)> {
        Ok(0)
    }

    fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> {
        match policy {
            1 | 2 => Ok((1, 99)),
            0 | 3 | 5 | 6 => Ok((0, 0)),
            _ => Err(22),
        }
    }

    fn sched_getscheduler_pid(&self, _pid: i32) -> Result<(i32, i32), (u8, i32)> {
        Ok((0, 0))
    }

    fn sched_setscheduler_pid(&mut self, _pid: i32, _policy: i32, _prio: i32) -> Result<(), i32> {
        Ok(())
    }

    fn open_rfkill(&mut self, _rdonly: bool, _nonblock: bool) -> Result<i32, (u8, i32)> {
        Err((0, 2))
    }

    fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> {
        if persona == 0xffff_ffff {
            return Ok(self.personality as i32);
        }
        let prev = self.personality;
        self.personality = persona as u32;
        Ok(prev as i32)
    }

    fn open_blkzone_dev(&mut self, path: &[u8], write: bool, _excl: bool) -> Result<i32, i32> {
        if write {
            self.open_file_rdwr(path)
        } else {
            self.open_file_read(path)
        }
    }

    fn blkzone_report_ioctl(
        &self,
        _fd: i32,
        _sector: u64,
        _nr_zones: u32,
    ) -> Result<Vec<crate::BlkZoneInfo>, i32> {
        Ok(Vec::new())
    }

    fn blkzone_range_ioctl(
        &mut self,
        _fd: i32,
        _op_cmd: u8,
        _sector: u64,
        _nr_sectors: u64,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn sysv_ipc_rmid(&mut self, _kind: u8, _id: i32) -> Result<(), i32> {
        Err(22)
    }

    fn sysv_ipc_maxid(&self, _kind: u8) -> Result<i32, i32> {
        Ok(-1)
    }

    fn sysv_ipc_stat_id(&self, _kind: u8, _idx: i32) -> Result<(i32, i32), i32> {
        Err(22)
    }

    fn posix_ipc_unlink(&mut self, _kind: u8, _name: &[u8]) -> Result<(), i32> {
        Err(2)
    }

    fn fitrim_ioctl(&mut self, _fd: i32, _start: u64, _len: u64, _minlen: u64) -> Result<u64, i32> {
        Err(95)
    }

    fn prlimit64_call(
        &mut self,
        _pid: i32,
        _resource: i32,
        new_lim: Option<(u64, u64)>,
    ) -> Result<(u64, u64), i32> {
        Ok(new_lim.unwrap_or((u64::MAX, u64::MAX)))
    }

    fn rtc_read_time(&self, _fd: i32) -> Result<crate::RtcDateTime, i32> {
        Ok(crate::RtcDateTime::default())
    }

    fn rtc_wkalm_rd(&self, _fd: i32) -> Result<crate::RtcWkalm, i32> {
        Ok(crate::RtcWkalm::default())
    }

    fn rtc_wkalm_set(
        &mut self,
        _fd: i32,
        _enabled: bool,
        _dt: &crate::RtcDateTime,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn rtc_alarm_set(
        &mut self,
        _fd: i32,
        _dt: &crate::RtcDateTime,
        _aie_on: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn wdctl_read_info(&self, _fd: i32) -> Result<crate::WatchdogDevInfo, (&'static [u8], i32)> {
        Ok(crate::WatchdogDevInfo::default())
    }

    fn wdctl_set_timeout(&mut self, _fd: i32, timeout: i32) -> Result<i32, i32> {
        Ok(timeout)
    }

    fn wdctl_set_pretimeout(&mut self, _fd: i32, pretimeout: i32) -> Result<i32, i32> {
        Ok(pretimeout)
    }

    fn wdctl_set_options(&mut self, _fd: i32, _flags: i32) -> Result<(), i32> {
        Ok(())
    }

    fn wdctl_keepalive(&mut self, _fd: i32) -> Result<(), i32> {
        Ok(())
    }

    fn kill_sigqueue(&mut self, pid: i32, sig: i32, _value: i32) -> Result<(), i32> {
        self.kill_signal(pid, sig)
    }

    fn pidfd_send_sig(&mut self, _pidfd: i32, _sig: i32, _value: Option<i32>) -> Result<(), i32> {
        Ok(())
    }

    fn enosys_environ_addr(&self) -> u64 {
        0
    }

    fn enosys_exec(&mut self, _bpf_insns: &[u8], _file: &[u8], _argv: &[&[u8]]) -> (u8, i32) {
        (4, 2)
    }

    fn sysv_ipc_ctl_buf(&self, _kind: u8, _id: i32, _cmd: i32) -> Result<(i32, [u8; 256]), i32> {
        Ok((0, [0u8; 256]))
    }

    fn clock_gettime_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> {
        Ok((0, 0))
    }

    fn clock_getres_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> {
        Ok((0, 1))
    }

    fn unix_stream_call_uuidd(
        &mut self,
        _socket_path: &[u8],
        _req: &[u8],
        _max_reply: usize,
    ) -> Result<Vec<u8>, (&'static [u8], i32)> {
        Err((b"connect", 2))
    }

    fn tioclinux_ioctl(&mut self, _fd: i32, _arg: &mut [u8]) -> Result<i32, i32> {
        Err(25)
    }

    fn klogctl_call(&mut self, _syslog_type: i32, _level: i32) -> Result<i32, i32> {
        Ok(0)
    }

    fn unix_socket_connect(&mut self, _socket_path: &[u8], _sock_mode: u8) -> Result<i32, i32> {
        Err(2)
    }

    fn setns_fd(&mut self, _fd: i32, _nstype: i32) -> Result<(), i32> {
        Ok(())
    }

    fn fchdir_fd(&mut self, _fd: i32) -> Result<(), i32> {
        Ok(())
    }

    fn fork_exec_wait_ns(
        &mut self,
        _file: &[u8],
        _argv: &[&[u8]],
        _env_exact: Option<&[(&[u8], &[u8])]>,
    ) -> Result<i32, (u8, i32)> {
        Ok(0)
    }

    fn prctl_op(&mut self, option: i32, arg2: u64, _arg3: u64, _arg4: u64, _arg5: u64) -> Result<i32, i32> {
        const PR_SET_NO_NEW_PRIVS: i32 = 38;
        const PR_GET_NO_NEW_PRIVS: i32 = 39;
        const PR_CAP_AMBIENT: i32 = 47;
        const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
        match option {
            PR_SET_NO_NEW_PRIVS => {
                if let Some(err) = self.prctl_no_new_privs_err {
                    return Err(err);
                }
                if !self.prctl_no_new_privs_silent_noop {
                    self.no_new_privs = arg2 != 0;
                }
                Ok(0)
            }
            PR_GET_NO_NEW_PRIVS => Ok(if self.no_new_privs { 1 } else { 0 }),
            PR_CAP_AMBIENT if arg2 == PR_CAP_AMBIENT_CLEAR_ALL => {
                self.ambient_caps_cleared = true;
                Ok(0)
            }
            _ => Ok(0),
        }
    }

    fn prctl_get_pdeathsig(&self) -> Result<i32, i32> {
        Ok(0)
    }

    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> {
        Ok((self.uid, self.euid, self.suid.unwrap_or(self.euid)))
    }

    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> {
        Ok((self.gid, self.egid, self.sgid.unwrap_or(self.egid)))
    }

    fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        if let Some(err) = self.setresuid_err {
            return Err(err);
        }
        if !self.setresuid_silent_noop {
            self.uid = r;
            self.euid = e;
            self.suid = Some(s);
        }
        Ok(())
    }

    fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        if let Some(err) = self.setresgid_err {
            return Err(err);
        }
        if !self.setresgid_silent_noop {
            self.gid = r;
            self.egid = e;
            self.sgid = Some(s);
        }
        Ok(())
    }

    fn capget_v3(&self, _pid: i32) -> Result<[(u32, u32, u32); 2], i32> {
        Ok(self.caps)
    }

    fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> {
        if let Some(err) = self.capset_err {
            return Err(err);
        }
        if !self.capset_silent_noop {
            self.caps = data;
        }
        Ok(())
    }

    fn is_at_secure(&self) -> bool {
        if let Some(v) = self.at_secure {
            return v;
        }
        self.uid != self.euid || self.gid != self.egid
    }

    fn landlock_apply(
        &mut self,
        handled_fs: u64,
        rules: &[(i32, u64)],
    ) -> Result<(), (&'static [u8], i32)> {
        if let Some(err) = self.landlock_err {
            return Err(err);
        }
        self.no_new_privs = true;
        self.landlock_rules_applied
            .push((handled_fs, rules.to_vec()));
        Ok(())
    }

    fn seccomp_apply_filter(&mut self, bpf_insns: &[u8]) -> Result<(), (&'static [u8], i32)> {
        if let Some(err) = self.seccomp_err {
            return Err(err);
        }
        if bpf_insns.is_empty() || bpf_insns.len() % 8 != 0 || bpf_insns.len() / 8 > 4096 {
            return Err((b"invalid filter", 22));
        }
        self.no_new_privs = true;
        self.seccomp_filters_applied.push(bpf_insns.to_vec());
        Ok(())
    }

    fn mount_fs(
        &mut self,
        _source: Option<&[u8]>,
        _target: &[u8],
        _fstype: Option<&[u8]>,
        _flags: u64,
        _data: Option<&[u8]>,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn mount_fs_pinned(
        &mut self,
        source: Option<&[u8]>,
        target_fd: i32,
        target_path: &[u8],
        fstype: Option<&[u8]>,
        flags: u64,
        data: Option<&[u8]>,
    ) -> Result<(), i32> {
        if !self.open_fds.contains_key(&target_fd) {
            return Err(9);
        }
        self.mount_fs(source, target_path, fstype, flags, data)
    }

    fn klogctl_read_buf(&mut self, _syslog_type: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Ok(0)
    }

    fn swapon_path(&mut self, _path: &[u8], _swapflags: i32) -> Result<(), i32> {
        Ok(())
    }

    fn unshare_flags(&mut self, _flags: i32) -> Result<(), i32> {
        Ok(())
    }

    fn run_pty_script(
        &mut self,
        _shell: &[u8],
        _command: Option<&[u8]>,
        _exec_argv: Option<&[&[u8]]>,
        _echo: bool,
        _out_fd: Option<i32>,
        _max_bytes: Option<u64>,
        _flush: bool,
    ) -> Result<(i32, bool), (&'static [u8], i32)> {
        Err((b"failed to create pseudo-terminal", 38))
    }

    fn spawn_pty_session(
        &mut self,
        _file: &[u8],
        _argv: &[&[u8]],
        _env_overrides: &[(&[u8], &[u8])],
        _rows: u16,
        _cols: u16,
    ) -> Result<(i32, i32), i32> {
        Err(38)
    }

    fn daemonize_detach(&mut self) -> Result<(), i32> {
        Ok(())
    }

    fn set_fd_nonblock(&mut self, _fd: i32, _nonblock: bool) -> Result<(), i32> {
        Ok(())
    }

    fn fchown_fd(&mut self, fd: i32, uid: Option<u32>, gid: Option<u32>) -> Result<(), i32> {
        let state = self.open_fds.get(&fd).ok_or(9)?;
        let path = state.path.clone();
        if let Some(st) = self.stats.get_mut(&path) {
            if let Some(u) = uid {
                st.uid = u;
            }
            if let Some(g) = gid {
                st.gid = g;
            }
        }
        Ok(())
    }

    fn open_dir_at(&mut self, dirfd: i32, name: &[u8], nofollow: bool) -> Result<i32, i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        if nofollow && self.symlinks.contains_key(&path) {
            return Err(40);
        }
        if !self.mock_dir_exists(&path) {
            return Err(2);
        }
        Ok(self.alloc_fd(MockFdState {
            path,
            offset: Cell::new(0),
            readable: true,
            writable: false,
            append: false,
        }))
    }

    fn read_dir_fd(&mut self, fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        let path = self.open_fds.get(&fd).ok_or(9)?.path.clone();
        self.read_dir(&path)
    }

    fn fstat_at(&self, dirfd: i32, name: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        self.stat(&path, follow_symlinks)
    }

    fn unlink_at(&mut self, dirfd: i32, name: &[u8], remove_dir: bool) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        if remove_dir {
            self.rmdir(&path)
        } else {
            self.unlink(&path)
        }
    }

    fn fchmod_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        self.chmod_path(&path, mode)
    }

    fn open_at_nofollow(&mut self, dirfd: i32, name: &[u8], write: bool) -> Result<i32, i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        if self.symlinks.contains_key(&path) {
            return Err(40);
        }
        if write {
            self.open_wr_only_existing(&path)
        } else {
            self.open_file_read(&path)
        }
    }

    fn open_create_at_nofollow(
        &mut self,
        dirfd: i32,
        name: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        if self.symlinks.contains_key(&path) {
            return Err(40);
        }
        let fd = self.open_create_mode(&path, mode, trunc, excl)?;
        self.chmod_calls.push((path, mode & !self.umask & 0o7777));
        Ok(fd)
    }

    fn mkdir_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        self.mkdir(&path, mode)
    }

    fn symlink_at(&mut self, target: &[u8], dirfd: i32, linkname: &[u8]) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, linkname)?;
        self.symlink(target, &path)
    }

    fn link_at(
        &mut self,
        olddirfd: i32,
        oldname: &[u8],
        newdirfd: i32,
        newname: &[u8],
        follow: bool,
    ) -> Result<(), i32> {
        let opath = self.resolve_mock_at(olddirfd, oldname)?;
        let npath = self.resolve_mock_at(newdirfd, newname)?;
        self.linkat_follow(&opath, &npath, follow)
    }

    fn rename_at(
        &mut self,
        olddirfd: i32,
        oldname: &[u8],
        newdirfd: i32,
        newname: &[u8],
    ) -> Result<(), i32> {
        let opath = self.resolve_mock_at(olddirfd, oldname)?;
        let npath = self.resolve_mock_at(newdirfd, newname)?;
        self.rename_noreplace(&opath, &npath, false)
    }

    fn fchown_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        follow: bool,
    ) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        self.chown_path(&path, uid, gid, follow)
    }

    fn mkfifo_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        self.mkfifo(&path, mode)
    }

    fn mknod_at(&mut self, dirfd: i32, name: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        self.mknod(&path, kind_and_mode, dev)
    }

    fn utimensat_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        times: Option<[(i64, i64); 2]>,
        no_deref: bool,
    ) -> Result<(), i32> {
        let path = self.resolve_mock_at(dirfd, name)?;
        self.utimensat_path(None, Some(&path), times, no_deref)
    }

    fn flock_exclusive(&mut self, _fd: i32) -> Result<(), i32> {
        Ok(())
    }

    fn xattr_list(&self, path: &[u8], _follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> {
        if !self.files.contains_key(path)
            && !self.stats.contains_key(path)
            && !self.dirs.iter().any(|d| d.as_slice() == path)
        {
            return Err(2);
        }
        Ok(self
            .xattrs
            .keys()
            .filter(|(p, _)| p.as_slice() == path)
            .map(|(_, k)| k.clone())
            .collect())
    }

    fn xattr_get(&self, path: &[u8], name: &[u8], _follow_symlinks: bool) -> Result<Vec<u8>, i32> {
        if !self.files.contains_key(path)
            && !self.stats.contains_key(path)
            && !self.dirs.iter().any(|d| d.as_slice() == path)
        {
            return Err(2);
        }
        self.xattrs
            .get(&(path.to_vec(), name.to_vec()))
            .cloned()
            .ok_or(61)
    }

    fn xattr_set(
        &mut self,
        path: &[u8],
        name: &[u8],
        value: &[u8],
        flags: i32,
        _follow_symlinks: bool,
    ) -> Result<(), i32> {
        if !self.files.contains_key(path)
            && !self.stats.contains_key(path)
            && !self.dirs.iter().any(|d| d.as_slice() == path)
        {
            return Err(2);
        }
        let key = (path.to_vec(), name.to_vec());
        if (flags & 1) != 0 && self.xattrs.contains_key(&key) {
            return Err(17);
        }
        if (flags & 2) != 0 && !self.xattrs.contains_key(&key) {
            return Err(61);
        }
        self.xattrs.insert(key, value.to_vec());
        Ok(())
    }

    fn xattr_remove(
        &mut self,
        path: &[u8],
        name: &[u8],
        _follow_symlinks: bool,
    ) -> Result<(), i32> {
        if !self.files.contains_key(path)
            && !self.stats.contains_key(path)
            && !self.dirs.iter().any(|d| d.as_slice() == path)
        {
            return Err(2);
        }
        self.xattrs
            .remove(&(path.to_vec(), name.to_vec()))
            .map(|_| ())
            .ok_or(61)
    }

    fn netlink_dump_routes(&self, _family: u8) -> Result<Vec<crate::NetlinkRoute>, i32> {
        Ok(Vec::new())
    }

    fn fork_exec_capture(
        &mut self,
        _file: &[u8],
        _argv: &[&[u8]],
        _env_overrides: &[(&[u8], &[u8])],
        _capture_stdout: bool,
        _suppress_stderr: bool,
    ) -> Result<(i32, Vec<u8>), i32> {
        Err(38)
    }

    fn pwrite_fd(&mut self, fd: i32, data: &[u8], offset: i64) -> Result<usize, i32> {
        if offset < 0 {
            return Err(22);
        }
        let path = {
            let state = self.open_fds.get(&fd).ok_or(9)?;
            if !state.writable {
                return Err(9);
            }
            state.path.clone()
        };
        let file = self.files.get_mut(&path).ok_or(9)?;
        let off = offset as usize;
        let end = off.checked_add(data.len()).ok_or(22)?;
        if end > file.len() {
            file.resize(end, 0);
        }
        file[off..end].copy_from_slice(data);
        Ok(data.len())
    }

    fn net_socket(&mut self, _domain: i32, _sock_type: i32, _protocol: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn net_set_reuseaddr(&mut self, _fd: i32, _enable: bool) -> Result<(), i32> {
        Err(38)
    }

    fn net_set_timeout_ms(&mut self, _fd: i32, _recv_ms: u32, _send_ms: u32) -> Result<(), i32> {
        Err(38)
    }

    fn net_set_ttl_hops(&mut self, _fd: i32, _is_v6: bool, _ttl: i32) -> Result<(), i32> {
        Err(38)
    }

    fn net_bind_v4(&mut self, _fd: i32, _addr: SockAddrIn4) -> Result<u16, i32> {
        Err(38)
    }

    fn net_bind_v6(&mut self, _fd: i32, _addr: SockAddrIn6) -> Result<u16, i32> {
        Err(38)
    }

    fn net_bind_unix(&mut self, _fd: i32, _path: &[u8]) -> Result<(), i32> {
        Err(38)
    }

    fn net_connect_v4(&mut self, _fd: i32, _addr: SockAddrIn4, _timeout_ms: u32) -> Result<(), i32> {
        Err(38)
    }

    fn net_connect_v6(&mut self, _fd: i32, _addr: SockAddrIn6, _timeout_ms: u32) -> Result<(), i32> {
        Err(38)
    }

    fn net_listen(&mut self, _fd: i32, _backlog: i32) -> Result<(), i32> {
        Err(38)
    }

    fn net_accept(&mut self, _fd: i32, _timeout_ms: u32) -> Result<(i32, Vec<u8>, u16), i32> {
        Err(38)
    }

    fn net_sendto_v4(
        &mut self,
        _fd: i32,
        _buf: &[u8],
        _flags: i32,
        _addr: SockAddrIn4,
    ) -> Result<usize, i32> {
        Err(38)
    }

    fn net_sendto_v6(
        &mut self,
        _fd: i32,
        _buf: &[u8],
        _flags: i32,
        _addr: SockAddrIn6,
    ) -> Result<usize, i32> {
        Err(38)
    }

    fn net_recvfrom(
        &mut self,
        _fd: i32,
        _buf: &mut [u8],
        _flags: i32,
        _timeout_ms: u32,
    ) -> Result<(usize, Vec<u8>, u16), i32> {
        Err(38)
    }

    fn net_poll_fds(&mut self, _fds: &mut [(i32, i16, i16)], _timeout_ms: i32) -> Result<usize, i32> {
        Err(38)
    }

    fn net_shutdown(&mut self, _fd: i32, _how: i32) -> Result<(), i32> {
        Err(38)
    }

    fn netlink_talk(&mut self, _protocol: i32, _req: &[u8]) -> Result<Vec<u8>, i32> {
        if self.netlink_replies.is_empty() {
            Err(38)
        } else {
            Ok(self.netlink_replies.remove(0))
        }
    }

    fn net_list_ifaces(&self) -> Result<Vec<IfaceInfo>, i32> {
        Ok(self.ifaces.clone())
    }

    fn net_configure_iface(
        &mut self,
        name: &[u8],
        set_flags: Option<(i16, i16)>,
        set_mtu: Option<i32>,
        set_ipv4: Option<[u8; 4]>,
        set_netmask: Option<[u8; 4]>,
    ) -> Result<(), i32> {
        let iface = self
            .ifaces
            .iter_mut()
            .find(|iface| iface.name.as_slice() == name)
            .ok_or(19)?;
        if let Some((set_bits, clr_bits)) = set_flags {
            iface.flags = (iface.flags & !clr_bits) | set_bits;
        }
        if let Some(mtu) = set_mtu {
            iface.mtu = mtu;
        }
        if let Some(ip) = set_ipv4 {
            iface.ipv4 = Some(ip);
        }
        if let Some(mask) = set_netmask {
            iface.netmask = Some(mask);
        }
        Ok(())
    }

    fn fs_ioc_getflags(&self, fd: i32) -> Result<u32, i32> {
        let state = self.open_fds.get(&fd).ok_or(9)?;
        Ok(*self.file_flags.get(&state.path).unwrap_or(&0))
    }

    fn fs_ioc_setflags(&mut self, fd: i32, flags: u32) -> Result<(), i32> {
        let state = self.open_fds.get(&fd).ok_or(9)?;
        self.file_flags.insert(state.path.clone(), flags);
        Ok(())
    }

    fn fs_ioc_fiemap(
        &self,
        fd: i32,
        start: u64,
        length: u64,
        max_extents: usize,
    ) -> Result<Vec<FiemapExtent>, i32> {
        let state = self.open_fds.get(&fd).ok_or(9)?;
        if max_extents == 0 || length == 0 {
            return Ok(Vec::new());
        }
        if let Some(extents) = self.fiemap_extents.get(&state.path) {
            let end = start.saturating_add(length);
            return Ok(extents
                .iter()
                .copied()
                .filter(|ext| {
                    let ext_end = ext.logical.saturating_add(ext.length);
                    ext_end > start && ext.logical < end
                })
                .take(max_extents)
                .collect());
        }
        let data_len = self.files.get(&state.path).map(|d| d.len() as u64).ok_or(9)?;
        if data_len == 0 || start >= data_len {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        out.push(FiemapExtent {
            logical: 0,
            physical: 4096,
            length: data_len,
            flags: 1,
        });
        Ok(out)
    }

    fn init_module(&mut self, image: &[u8], params: &[u8]) -> Result<(), i32> {
        if let Some(e) = self.init_module_err {
            return Err(e);
        }
        self.loaded_modules
            .push((image.to_vec(), params.to_vec(), image.len()));
        Ok(())
    }

    fn delete_module(&mut self, name: &[u8], flags: u32) -> Result<(), i32> {
        if let Some(e) = self.delete_module_err {
            return Err(e);
        }
        self.removed_modules.push((name.to_vec(), flags));
        Ok(())
    }

    fn loop_ctl_get_free(&mut self) -> Result<i32, i32> {
        self.next_free_loop.ok_or(38)
    }

    fn loop_attach_file(
        &mut self,
        loop_path: &[u8],
        file_path: &[u8],
        read_only: bool,
        offset: u64,
        sizelimit: u64,
        _block_size: u32,
        _partscan: bool,
        _autoclear: bool,
    ) -> Result<(), i32> {
        if !self.files.contains_key(file_path) {
            return Err(2);
        }
        self.attached_loops.push((
            loop_path.to_vec(),
            file_path.to_vec(),
            read_only,
            offset,
            sizelimit,
        ));
        Ok(())
    }

    fn create_sort_temp_file(&mut self, dir: &[u8]) -> Result<(i32, Vec<u8>), i32> {
        let mut n = self.next_fd.max(1) as usize;
        for _ in 0..128 {
            let mut path = dir.to_vec();
            if !path.is_empty() && !path.ends_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(b"sort.tmp.");
            let mut digits = [0u8; 20];
            let mut v = n;
            let mut pos = digits.len();
            if v == 0 {
                pos -= 1;
                digits[pos] = b'0';
            } else {
                while v > 0 {
                    pos -= 1;
                    digits[pos] = b'0' + (v % 10) as u8;
                    v /= 10;
                }
            }
            path.extend_from_slice(&digits[pos..]);
            match self.open_create_mode(&path, 0o600, true, true) {
                Ok(fd) => return Ok((fd, path)),
                Err(17) => n += 1,
                Err(e) => return Err(e),
            }
        }
        Err(17)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn mock_fd_table_pread_pwrite_ftruncate_lseek_roundtrip() {
        let mut sys = MockSys::default();
        let fd = sys.open_create_mode(b"/tmp/a.bin", 0o644, true, false).unwrap();
        assert_eq!(sys.pwrite_fd(fd, b"abc", 0), Ok(3));
        assert_eq!(sys.pwrite_fd(fd, b"xyz", 5), Ok(3));
        assert_eq!(sys.lseek_cur(fd), Ok(0));
        assert_eq!(sys.write_fd(fd, b"12"), Ok(()));
        assert_eq!(sys.lseek_cur(fd), Ok(2));
        assert_eq!(sys.lseek_end(fd), Ok(8));
        assert_eq!(sys.fstat_fd(fd).unwrap().size, 8);
        assert_eq!(sys.close_fd(fd), Ok(()));
        assert_eq!(sys.close_fd(fd), Err(9));
        assert_eq!(sys.files.get(b"/tmp/a.bin".as_slice()).unwrap(), b"12c\0\0xyz");

        let rw = sys.open_file_rdwr(b"/tmp/a.bin").unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(sys.pread_fd(rw, &mut buf, 2), Ok(6));
        assert_eq!(&buf[..6], b"c\0\0xyz");
        assert_eq!(sys.lseek_cur(rw), Ok(0));
        assert_eq!(sys.lseek_set(rw, 5), Ok(5));
        let mut tail = [0u8; 4];
        assert_eq!(sys.read_fd(rw, &mut tail), Ok(3));
        assert_eq!(&tail[..3], b"xyz");

        assert_eq!(sys.ftruncate_fd(rw, 4), Ok(()));
        assert_eq!(sys.fstat_fd(rw).unwrap().size, 4);
        assert_eq!(sys.files.get(b"/tmp/a.bin".as_slice()).unwrap(), b"12c\0");

        assert_eq!(sys.fs_ioc_setflags(rw, 0x10), Ok(()));
        assert_eq!(sys.fs_ioc_getflags(rw), Ok(0x10));
        let extents = sys.fs_ioc_fiemap(rw, 0, 4096, 8).unwrap();
        assert_eq!(
            extents,
            vec![FiemapExtent {
                logical: 0,
                physical: 4096,
                length: 4,
                flags: 1,
            }]
        );
        assert_eq!(sys.close_fd(rw), Ok(()));
        assert_eq!(sys.pread_fd(rw, &mut buf, 0), Err(9));
    }

    #[test]
    fn mock_iface_and_netlink_helpers() {
        let mut sys = MockSys::default();
        sys.ifaces.push(IfaceInfo {
            name: b"eth0".to_vec(),
            index: 2,
            flags: 0x1,
            mtu: 1500,
            hwaddr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            ipv4: None,
            netmask: None,
            broadcast: None,
        });
        sys.net_configure_iface(
            b"eth0",
            Some((0x40, 0x1)),
            Some(1400),
            Some([10, 0, 0, 2]),
            Some([255, 255, 255, 0]),
        )
        .unwrap();
        let listed = sys.net_list_ifaces().unwrap();
        assert_eq!(listed[0].flags, 0x40);
        assert_eq!(listed[0].mtu, 1400);
        assert_eq!(listed[0].ipv4, Some([10, 0, 0, 2]));
        assert_eq!(listed[0].netmask, Some([255, 255, 255, 0]));
        assert_eq!(sys.net_configure_iface(b"nope0", None, None, None, None), Err(19));

        assert_eq!(sys.netlink_talk(0, b"req"), Err(38));
        sys.netlink_replies.push(b"reply".to_vec());
        assert_eq!(sys.netlink_talk(0, b"req"), Ok(b"reply".to_vec()));
    }
}
