// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::OsStr;
use std::io::{IsTerminal, Read, Write};
use std::mem::ManuallyDrop;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::io::FromRawFd;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    FiemapExtent, FileKind, FileStat, FloppyParam, IfaceInfo, SchedUclampAttr, SockAddrIn4,
    SockAddrIn6, StatFsInfo, SyncMode, SyncStep, Sys, TermiosState, TimeoutOutcome, UtsName,
};

pub struct UnixStdSys {
    spawned: Vec<std::process::Child>,
    stderr_error: bool,
    sanitized_env: Option<Vec<(Vec<u8>, Vec<u8>)>>,
}

impl UnixStdSys {
    pub fn new() -> Self {
        Self {
            spawned: Vec::new(),
            stderr_error: false,
            sanitized_env: None,
        }
    }

    fn ensure_sanitized_env_mut(&mut self) -> &mut Vec<(Vec<u8>, Vec<u8>)> {
        if self.sanitized_env.is_none() {
            let cur = std::env::vars_os()
                .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect();
            self.sanitized_env = Some(cur);
        }
        self.sanitized_env.as_mut().unwrap()
    }

    fn apply_sanitized_env(&self, cmd: &mut std::process::Command) {
        if let Some(ref env) = self.sanitized_env {
            cmd.env_clear();
            for (k, v) in env {
                cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
            }
        }
    }
}

impl Default for UnixStdSys {
    fn default() -> Self {
        Self::new()
    }
}

impl Sys for UnixStdSys {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
        std::io::stdout()
            .write_all(data)
            .map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
        let res = std::io::stderr()
            .write_all(data)
            .map_err(|e| e.raw_os_error().unwrap_or(5));
        if res.is_err() {
            self.stderr_error = true;
        }
        res
    }

    fn take_stderr_error(&mut self) -> bool {
        core::mem::take(&mut self.stderr_error)
    }

    fn flush_stdout(&mut self) -> Result<(), i32> {
        std::io::stdout()
            .flush()
            .map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn is_tty(&self, fd: i32) -> bool {
        match fd {
            0 => std::io::stdin().is_terminal(),
            1 => std::io::stdout().is_terminal(),
            2 => std::io::stderr().is_terminal(),
            _ => false,
        }
    }

    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> {
        if !self.is_tty(fd) {
            return Err(25);
        }
        Ok(b"/dev/tty".to_vec())
    }

    fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        let old_p = Path::new(OsStr::from_bytes(oldpath));
        let new_p = Path::new(OsStr::from_bytes(newpath));
        std::fs::hard_link(old_p, new_p).map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::remove_file(p).map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::read(p).map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn geteuid(&self) -> u32 {
        0
    }

    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        if let Some(ref env) = self.sanitized_env {
            return env.clone();
        }
        std::env::vars_os()
            .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }

    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
        if let Some(ref env) = self.sanitized_env {
            return env
                .iter()
                .rfind(|(k, _)| k.as_slice() == name)
                .map(|(_, v)| v.clone());
        }
        std::env::var_os(OsStr::from_bytes(name)).map(|v| v.as_bytes().to_vec())
    }

    fn unset_env_var(&mut self, name: &[u8]) {
        let env = self.ensure_sanitized_env_mut();
        env.retain(|(k, _)| k.as_slice() != name);
    }

    fn set_env_var(&mut self, name: &[u8], val: &[u8]) {
        if name.is_empty() || name.contains(&0) || name.contains(&b'=') || val.contains(&0) {
            return;
        }
        let env = self.ensure_sanitized_env_mut();
        env.retain(|(k, _)| k.as_slice() != name);
        env.push((name.to_vec(), val.to_vec()));
    }

    fn replace_env_vars(&mut self, entries: Vec<(Vec<u8>, Vec<u8>)>) {
        self.sanitized_env = Some(entries);
    }

    fn uname(&self) -> Result<UtsName, i32> {
        Ok(UtsName {
            sysname: b"Unix".to_vec(),
            nodename: b"localhost".to_vec(),
            release: b"0.0".to_vec(),
            version: b"0".to_vec(),
            machine: std::env::consts::ARCH.as_bytes().to_vec(),
        })
    }

    fn sethostname(&mut self, _name: &[u8]) -> Result<(), i32> {
        Err(1)
    }

    fn get_niceness(&self) -> Result<i32, i32> {
        Ok(0)
    }

    fn set_niceness(&mut self, _niceval: i32) -> Result<(), i32> {
        Ok(())
    }

    fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
        let mut cmd = std::process::Command::new(OsStr::from_bytes(file));
        self.apply_sanitized_env(&mut cmd);
        for a in argv.iter().skip(1) {
            cmd.arg(OsStr::from_bytes(a));
        }
        match cmd.status() {
            Ok(st) => std::process::exit(st.code().unwrap_or(1)),
            Err(e) => e.raw_os_error().unwrap_or(2),
        }
    }

    fn nproc(&self, _all: bool) -> usize {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::read_link(p)
            .map(|t| t.as_os_str().as_bytes().to_vec())
            .map_err(|e| e.raw_os_error().unwrap_or(22))
    }

    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> {
        let p = Path::new(OsStr::from_bytes(path));
        let meta = std::fs::symlink_metadata(p).map_err(|e| e.raw_os_error().unwrap_or(2))?;
        if meta.file_type().is_symlink() {
            Ok(FileKind::Symlink)
        } else if meta.is_dir() {
            Ok(FileKind::Dir)
        } else {
            Ok(FileKind::Other)
        }
    }

    fn getcwd(&self) -> Result<Vec<u8>, i32> {
        std::env::current_dir()
            .map(|p| p.as_os_str().as_bytes().to_vec())
            .map_err(|e| e.raw_os_error().unwrap_or(2))
    }

    fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> {
        std::thread::sleep(Duration::new(secs, nsecs));
        Ok(())
    }

    fn sync_all(&mut self) {}

    fn sync_file(&mut self, path: &[u8], _mode: SyncMode) -> Result<(), (SyncStep, i32)> {
        let p = Path::new(OsStr::from_bytes(path));
        let f = std::fs::File::open(p).map_err(|e| (SyncStep::Open, e.raw_os_error().unwrap_or(2)))?;
        f.sync_all()
            .map_err(|e| (SyncStep::Sync, e.raw_os_error().unwrap_or(5)))
    }

    fn clock_realtime_sec(&self) -> Result<i64, i32> {
        Ok(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64)
    }

    fn process_exists(&self, pid: i32) -> bool {
        pid > 0
    }

    fn get_umask(&mut self) -> u32 {
        0o022
    }

    fn mkfifo(&mut self, _path: &[u8], _mode: u32) -> Result<(), i32> {
        Err(95)
    }

    fn mknod(&mut self, _path: &[u8], _kind_and_mode: u32, _dev: u64) -> Result<(), i32> {
        Err(95)
    }

    fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        let perms = std::fs::Permissions::from_mode(mode & 0o7777);
        std::fs::set_permissions(p, perms).map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        std::io::stdin()
            .read(buf)
            .map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
        use std::os::unix::fs::MetadataExt;
        let p = Path::new(OsStr::from_bytes(path));
        let meta = if follow_symlinks {
            std::fs::metadata(p)
        } else {
            std::fs::symlink_metadata(p)
        }
        .map_err(|e| e.raw_os_error().unwrap_or(2))?;
        Ok(FileStat {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            rdev: meta.rdev(),
            size: meta.size() as i64,
            blksize: meta.blksize() as i64,
            blocks_512: meta.blocks() as i64,
            atime_sec: meta.atime(),
            atime_nsec: meta.atime_nsec(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            btime_sec: None,
            btime_nsec: 0,
        })
    }

    fn statfs_namelen(&self, _path: &[u8]) -> Result<usize, i32> {
        Ok(255)
    }

    fn getuid(&self) -> u32 {
        0
    }

    fn getgid(&self) -> u32 {
        0
    }

    fn getegid(&self) -> u32 {
        0
    }

    fn getgroups(&self) -> Result<Vec<u32>, i32> {
        Ok(Vec::new())
    }

    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = ((nanos >> ((i % 16) * 8)) as u8).wrapping_add(i as u8);
        }
        Ok(())
    }

    fn create_file_excl(&mut self, path: &[u8], _mode: u32) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .map(|_| ())
            .map_err(|e| e.raw_os_error().unwrap_or(17))
    }

    fn mkdir(&mut self, path: &[u8], _mode: u32) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::create_dir(p).map_err(|e| e.raw_os_error().unwrap_or(17))
    }

    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::remove_dir(p).map_err(|e| e.raw_os_error().unwrap_or(2))
    }

    fn open_truncate_target(&mut self, _path: &[u8], _no_create: bool) -> Result<i32, i32> {
        Err(95)
    }

    fn fstat_fd(&self, _fd: i32) -> Result<FileStat, i32> {
        Err(9)
    }

    fn lseek_end(&self, _fd: i32) -> Result<i64, i32> {
        Err(9)
    }

    fn ftruncate_fd(&mut self, _fd: i32, _size: i64) -> Result<(), i32> {
        Err(9)
    }

    fn close_fd(&mut self, _fd: i32) -> Result<(), i32> {
        Ok(())
    }

    fn execvp_with_env(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
    ) -> i32 {
        let mut cmd = std::process::Command::new(OsStr::from_bytes(file));
        self.apply_sanitized_env(&mut cmd);
        for a in argv.iter().skip(1) {
            cmd.arg(OsStr::from_bytes(a));
        }
        for (k, v) in env_overrides {
            cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
        }
        match cmd.status() {
            Ok(st) => std::process::exit(st.code().unwrap_or(1)),
            Err(e) => e.raw_os_error().unwrap_or(2),
        }
    }

    fn kill_signal(&mut self, _pid: i32, _sig: i32) -> Result<(), i32> {
        Err(1)
    }

    fn ignore_signal(&mut self, _sig: i32) {}

    fn open_file_read(&mut self, _path: &[u8]) -> Result<i32, i32> {
        Err(95)
    }

    fn read_fd(&mut self, _fd: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(9)
    }

    fn open_write_target(&mut self, _path: &[u8], _append: bool) -> Result<i32, i32> {
        Err(95)
    }

    fn write_fd(&mut self, _fd: i32, _data: &[u8]) -> Result<(), i32> {
        Err(9)
    }

    fn utimensat_path(
        &mut self,
        _fd: Option<i32>,
        _path: Option<&[u8]>,
        _times: Option<[(i64, i64); 2]>,
        _no_deref: bool,
    ) -> Result<(), i32> {
        Err(95)
    }

    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
        Ok((self.clock_realtime_sec()?, 0))
    }

    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
        Err(95)
    }

    fn chroot_dir(&mut self, _path: &[u8]) -> Result<(), i32> {
        Err(1)
    }

    fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::env::set_current_dir(p).map_err(|e| e.raw_os_error().unwrap_or(2))
    }

    fn setuid(&mut self, _uid: u32) -> Result<(), i32> {
        Err(1)
    }

    fn setgid(&mut self, _gid: u32) -> Result<(), i32> {
        Err(1)
    }

    fn setgroups(&mut self, _gids: &[u32]) -> Result<(), i32> {
        Err(1)
    }

    fn lseek_cur(&self, _fd: i32) -> Result<i64, i32> {
        Err(29)
    }

    fn lseek_set(&self, _fd: i32, _offset: i64) -> Result<i64, i32> {
        Err(29)
    }

    fn stdout_is_append(&self) -> bool {
        false
    }

    fn run_with_timeout(
        &mut self,
        command: &[u8],
        argv: &[&[u8]],
        timeout: Option<(u64, u32)>,
        _kill_after: Option<(u64, u32)>,
        _term_signal: i32,
        _foreground: bool,
        verbose_term_msg: Option<&[u8]>,
        _verbose_kill_msg: Option<&[u8]>,
    ) -> TimeoutOutcome {
        let mut cmd = std::process::Command::new(OsStr::from_bytes(command));
        for a in argv.iter().skip(1) {
            cmd.arg(OsStr::from_bytes(a));
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return TimeoutOutcome::ExecFailed(e.raw_os_error().unwrap_or(2)),
        };
        if let Some((sec, nsec)) = timeout {
            let deadline = std::time::Instant::now()
                + std::time::Duration::new(sec, nsec);
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => {
                        return TimeoutOutcome::Exited {
                            timed_out: false,
                            code: st.code().unwrap_or(1),
                        };
                    }
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            if let Some(msg) = verbose_term_msg {
                                let _ = self.write_stderr(msg);
                            }
                            let _ = child.kill();
                            let _ = child.wait();
                            return TimeoutOutcome::Exited {
                                timed_out: true,
                                code: 124,
                            };
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => return TimeoutOutcome::WaitFailed(e.raw_os_error().unwrap_or(10)),
                }
            }
        }
        match child.wait() {
            Ok(st) => TimeoutOutcome::Exited {
                timed_out: false,
                code: st.code().unwrap_or(1),
            },
            Err(e) => TimeoutOutcome::WaitFailed(e.raw_os_error().unwrap_or(10)),
        }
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
        let tgt = Path::new(OsStr::from_bytes(target));
        let lnk = Path::new(OsStr::from_bytes(linkpath));
        std::os::unix::fs::symlink(tgt, lnk).map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn rename_noreplace(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        noreplace: bool,
    ) -> Result<(), i32> {
        let old_p = Path::new(OsStr::from_bytes(oldpath));
        let new_p = Path::new(OsStr::from_bytes(newpath));
        if noreplace && new_p.symlink_metadata().is_ok() {
            return Err(17);
        }
        std::fs::rename(old_p, new_p).map_err(|e| e.raw_os_error().unwrap_or(5))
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
        let p = Path::new(OsStr::from_bytes(path));
        let rd = std::fs::read_dir(p).map_err(|e| e.raw_os_error().unwrap_or(2))?;
        let mut out = Vec::new();
        for ent in rd {
            let ent = ent.map_err(|e| e.raw_os_error().unwrap_or(5))?;
            let name = ent.file_name().as_bytes().to_vec();
            let ft = ent.file_type().map_err(|e| e.raw_os_error().unwrap_or(5))?;
            let d_type = if ft.is_symlink() {
                10
            } else if ft.is_dir() {
                4
            } else if ft.is_file() {
                8
            } else {
                0
            };
            out.push((name, d_type));
        }
        Ok(out)
    }

    fn read_dir_raw_with_ino(&self, path: &[u8]) -> Result<Vec<(u64, Vec<u8>, u8)>, i32> {
        use std::os::unix::fs::{DirEntryExt, MetadataExt};
        let p = Path::new(OsStr::from_bytes(path));
        let dir_ino = std::fs::metadata(p).map(|m| m.ino()).unwrap_or(0);
        let parent_ino = std::fs::metadata(p.join("..")).map(|m| m.ino()).unwrap_or(dir_ino);
        let rd = std::fs::read_dir(p).map_err(|e| e.raw_os_error().unwrap_or(2))?;
        let mut out = vec![(dir_ino, b".".to_vec(), 4), (parent_ino, b"..".to_vec(), 4)];
        for ent in rd {
            let ent = ent.map_err(|e| e.raw_os_error().unwrap_or(5))?;
            let ino = ent.ino();
            let name = ent.file_name().as_bytes().to_vec();
            let ft = ent.file_type().map_err(|e| e.raw_os_error().unwrap_or(5))?;
            let d_type = if ft.is_symlink() {
                10
            } else if ft.is_dir() {
                4
            } else if ft.is_file() {
                8
            } else {
                0
            };
            out.push((ino, name, d_type));
        }
        Ok(out)
    }

    fn open_shred_write(&mut self, _path: &[u8], _force: bool) -> Result<i32, i32> {
        Err(95)
    }

    fn open_dir_readonly(&mut self, _path: &[u8]) -> Result<i32, i32> {
        Err(95)
    }

    fn fsync_fd(&mut self, _fd: i32, _data_only: bool) -> Result<(), i32> {
        Err(9)
    }

    fn statfs_info(&self, _path: &[u8]) -> Result<StatFsInfo, i32> {
        Err(95)
    }

    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        use std::os::unix::fs::PermissionsExt;
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| e.raw_os_error().unwrap_or(5))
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
        Err(95)
    }

    fn chown_path(
        &mut self,
        _path: &[u8],
        _uid: Option<u32>,
        _gid: Option<u32>,
        _deref: bool,
    ) -> Result<(), i32> {
        Err(95)
    }

    fn open_nohup_out(&mut self, _path: &[u8]) -> Result<i32, i32> {
        Err(95)
    }

    fn dup2_fd(&mut self, _oldfd: i32, _newfd: i32) -> Result<(), i32> {
        Err(95)
    }

    fn cpu_avx_support(&self) -> (bool, bool) {
        (false, false)
    }

    fn rename_exchange(&mut self, _oldpath: &[u8], _newpath: &[u8]) -> Result<(), i32> {
        Err(95)
    }

    fn open_create_mode(
        &mut self,
        path: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::IntoRawFd;
        let p = Path::new(OsStr::from_bytes(path));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).mode(mode & 0o7777);
        if trunc {
            opts.truncate(true);
        }
        if excl {
            opts.create_new(true);
        }
        opts.open(p)
            .map(|f| f.into_raw_fd())
            .map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn execvp_env_full(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: &[(&[u8], &[u8])],
        _default_sigs: &[i32],
        _ignore_sigs: &[i32],
        _block_sigs: &[i32],
    ) -> i32 {
        let mut cmd = std::process::Command::new(OsStr::from_bytes(file));
        for a in argv.iter().skip(1) {
            cmd.arg(OsStr::from_bytes(a));
        }
        cmd.env_clear();
        for (k, v) in env_exact {
            cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
        }
        match cmd.status() {
            Ok(st) => std::process::exit(st.code().unwrap_or(1)),
            Err(e) => e.raw_os_error().unwrap_or(2),
        }
    }

    fn tcgetattr_fd(&self, _fd: i32) -> Result<TermiosState, i32> {
        Err(25)
    }

    fn tcsetattr_fd(&mut self, _fd: i32, _drain: bool, _state: &TermiosState) -> Result<(), i32> {
        Err(25)
    }

    fn tiocgwinsz_fd(&self, _fd: i32) -> Result<(u16, u16), i32> {
        Err(25)
    }

    fn tiocswinsz_fd(&mut self, _fd: i32, _rows: u16, _cols: u16) -> Result<(), i32> {
        Err(25)
    }

    fn fadvise_fd(&mut self, _fd: i32, _offset: i64, _len: i64, _advice: i32) -> Result<(), i32> {
        Ok(())
    }

    fn reboot_cad(&mut self, _hard: bool) -> Result<(), i32> {
        Err(1)
    }

    fn setpgid_self(&mut self, _foreground: bool) -> Result<(), (&'static [u8], i32)> {
        Err((b"setpgid failed", 95))
    }

    fn setsid_exec(
        &mut self,
        _force_fork: bool,
        _wait_child: bool,
        _ctty: bool,
        _file: &[u8],
        _argv: &[&[u8]],
    ) -> Result<i32, (&'static [u8], i32)> {
        Err((b"setsid failed", 95))
    }

    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
        use std::os::unix::io::IntoRawFd;
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(p)
            .map(|f| f.into_raw_fd())
            .map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    fn pread_fd(&mut self, _fd: i32, _buf: &mut [u8], _offset: i64) -> Result<usize, i32> {
        Err(38)
    }

    fn fchmod_fd(&mut self, _fd: i32, _mode: u32) -> Result<(), i32> {
        Err(38)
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
        Err(38)
    }

    fn setpriority_who(&mut self, _which: i32, _who: u32, _prio: i32) -> Result<(), i32> {
        Err(38)
    }

    fn ioprio_get(&self, _which: i32, _who: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn ioprio_set(&mut self, _which: i32, _who: i32, _ioprio: i32) -> Result<(), i32> {
        Err(38)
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
        Err(1)
    }

    fn cleanup_old_root_if_initramfs(&mut self, _cfd: i32) -> Result<(), i32> {
        Ok(())
    }

    fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
        self.execvp(file, argv)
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
        std::process::id() as i32
    }

    fn getppid(&self) -> i32 {
        std::os::unix::process::parent_id() as i32
    }

    fn sched_getaffinity_bytes(&self, _pid: i32, _mask: &mut [u8]) -> Result<usize, i32> {
        Err(38)
    }

    fn sched_setaffinity_bytes(&mut self, _pid: i32, _mask: &[u8]) -> Result<(), i32> {
        Err(38)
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
        Err(38)
    }

    fn fcntl_pipe_getsz(&self, _fd: i32) -> Result<i32, i32> {
        Err(9)
    }

    fn fcntl_pipe_setsz(&mut self, _fd: i32, _size: i32) -> Result<i32, i32> {
        Err(9)
    }

    fn ioctl_fionread(&self, _fd: i32) -> Result<i32, i32> {
        Err(25)
    }

    fn open_blkdiscard_fd(&mut self, path: &[u8], _force: bool) -> Result<i32, i32> {
        self.open_file_rdwr(path)
    }

    fn blkdev_geometry(&self, _fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> {
        Err((b"BLKGETSIZE64 ioctl failed", 25))
    }

    fn blkdev_discard_range(&mut self, _fd: i32, _act: u8, _start: u64, _len: u64) -> Result<(), i32> {
        Err(25)
    }

    fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.open_write_target(path, false)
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
        self.open_write_target(path, false)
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

    fn open_flock_file(&mut self, path: &[u8], _mode_kind: u8) -> Result<(i32, u8), i32> {
        let fd = self.open_create_mode(path, 0o666, false, false)?;
        Ok((fd, 0))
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
        Err(38)
    }

    fn page_size(&self) -> usize {
        4096
    }

    fn open_fallocate_file(&mut self, _path: &[u8], _create: bool) -> Result<i32, i32> {
        Err(38)
    }

    fn fallocate_fd(
        &mut self,
        _fd: i32,
        _mode: i32,
        _offset: i64,
        _len: i64,
        _posix_mode: bool,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn lseek_whence(&self, _fd: i32, _offset: i64, _whence: i32) -> Result<i64, i32> {
        Err(38)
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

    fn personality_syscall(&mut self, _persona: u64) -> Result<i32, i32> {
        Err(38)
    }

    fn open_blkzone_dev(&mut self, _path: &[u8], _write: bool, _excl: bool) -> Result<i32, i32> {
        Err(38)
    }

    fn blkzone_report_ioctl(
        &self,
        _fd: i32,
        _sector: u64,
        _nr_zones: u32,
    ) -> Result<Vec<crate::BlkZoneInfo>, i32> {
        Err(38)
    }

    fn blkzone_range_ioctl(
        &mut self,
        _fd: i32,
        _op_cmd: u8,
        _sector: u64,
        _nr_sectors: u64,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn sysv_ipc_rmid(&mut self, _kind: u8, _id: i32) -> Result<(), i32> {
        Err(38)
    }

    fn sysv_ipc_maxid(&self, _kind: u8) -> Result<i32, i32> {
        Err(38)
    }

    fn sysv_ipc_stat_id(&self, _kind: u8, _idx: i32) -> Result<(i32, i32), i32> {
        Err(38)
    }

    fn posix_ipc_unlink(&mut self, _kind: u8, _name: &[u8]) -> Result<(), i32> {
        Err(38)
    }

    fn fitrim_ioctl(&mut self, _fd: i32, _start: u64, _len: u64, _minlen: u64) -> Result<u64, i32> {
        Err(38)
    }

    fn prlimit64_call(
        &mut self,
        _pid: i32,
        _resource: i32,
        _new_lim: Option<(u64, u64)>,
    ) -> Result<(u64, u64), i32> {
        Err(38)
    }

    fn rtc_read_time(&self, _fd: i32) -> Result<crate::RtcDateTime, i32> {
        Err(38)
    }

    fn rtc_wkalm_rd(&self, _fd: i32) -> Result<crate::RtcWkalm, i32> {
        Err(38)
    }

    fn rtc_wkalm_set(
        &mut self,
        _fd: i32,
        _enabled: bool,
        _dt: &crate::RtcDateTime,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn rtc_alarm_set(
        &mut self,
        _fd: i32,
        _dt: &crate::RtcDateTime,
        _aie_on: bool,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn wdctl_read_info(&self, _fd: i32) -> Result<crate::WatchdogDevInfo, (&'static [u8], i32)> {
        Err((b"cannot read information about watchdog", 38))
    }

    fn wdctl_set_timeout(&mut self, _fd: i32, _timeout: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn wdctl_set_pretimeout(&mut self, _fd: i32, _pretimeout: i32) -> Result<i32, i32> {
        Err(38)
    }

    fn wdctl_set_options(&mut self, _fd: i32, _flags: i32) -> Result<(), i32> {
        Err(38)
    }

    fn wdctl_keepalive(&mut self, _fd: i32) -> Result<(), i32> {
        Err(38)
    }

    fn kill_sigqueue(&mut self, _pid: i32, _sig: i32, _value: i32) -> Result<(), i32> {
        Err(38)
    }

    fn pidfd_send_sig(&mut self, _pidfd: i32, _sig: i32, _value: Option<i32>) -> Result<(), i32> {
        Err(38)
    }

    fn enosys_environ_addr(&self) -> u64 {
        0
    }

    fn enosys_exec(&mut self, _bpf_insns: &[u8], _file: &[u8], _argv: &[&[u8]]) -> (u8, i32) {
        (1, 38)
    }

    fn sysv_ipc_ctl_buf(&self, _kind: u8, _id: i32, _cmd: i32) -> Result<(i32, [u8; 256]), i32> {
        Err(38)
    }

    fn clock_gettime_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> {
        Err(38)
    }

    fn clock_getres_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> {
        Err(38)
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
        Err(38)
    }

    fn unix_socket_connect(&mut self, _socket_path: &[u8], _sock_mode: u8) -> Result<i32, i32> {
        Err(2)
    }

    fn setns_fd(&mut self, _fd: i32, _nstype: i32) -> Result<(), i32> {
        Err(38)
    }

    fn fchdir_fd(&mut self, _fd: i32) -> Result<(), i32> {
        Err(38)
    }

    fn fork_exec_wait_ns(
        &mut self,
        _file: &[u8],
        _argv: &[&[u8]],
        _env_exact: Option<&[(&[u8], &[u8])]>,
    ) -> Result<i32, (u8, i32)> {
        Err((0, 38))
    }

    fn prctl_op(&mut self, _option: i32, _arg2: u64, _arg3: u64, _arg4: u64, _arg5: u64) -> Result<i32, i32> {
        Err(38)
    }

    fn prctl_get_pdeathsig(&self) -> Result<i32, i32> {
        Err(38)
    }

    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> {
        let u = self.getuid();
        let e = self.geteuid();
        Ok((u, e, e))
    }

    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> {
        let g = self.getgid();
        let e = self.getegid();
        Ok((g, e, e))
    }

    fn setresuid_ids(&mut self, _r: u32, _e: u32, _s: u32) -> Result<(), i32> {
        Err(38)
    }

    fn setresgid_ids(&mut self, _r: u32, _e: u32, _s: u32) -> Result<(), i32> {
        Err(38)
    }

    fn capget_v3(&self, _pid: i32) -> Result<[(u32, u32, u32); 2], i32> {
        Err(38)
    }

    fn capset_v3(&mut self, _data: [(u32, u32, u32); 2]) -> Result<(), i32> {
        Err(38)
    }

    fn mount_fs(
        &mut self,
        _source: Option<&[u8]>,
        _target: &[u8],
        _fstype: Option<&[u8]>,
        _flags: u64,
        _data: Option<&[u8]>,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn klogctl_read_buf(&mut self, _syslog_type: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(38)
    }

    fn swapon_path(&mut self, _path: &[u8], _swapflags: i32) -> Result<(), i32> {
        Err(38)
    }

    fn unshare_flags(&mut self, _flags: i32) -> Result<(), i32> {
        Err(1)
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

    fn xattr_list(&self, _path: &[u8], _follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> {
        Err(38)
    }

    fn xattr_get(&self, _path: &[u8], _name: &[u8], _follow_symlinks: bool) -> Result<Vec<u8>, i32> {
        Err(38)
    }

    fn xattr_set(
        &mut self,
        _path: &[u8],
        _name: &[u8],
        _value: &[u8],
        _flags: i32,
        _follow_symlinks: bool,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn xattr_remove(
        &mut self,
        _path: &[u8],
        _name: &[u8],
        _follow_symlinks: bool,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn netlink_dump_routes(&self, _family: u8) -> Result<Vec<crate::NetlinkRoute>, i32> {
        Ok(Vec::new())
    }

    fn fork_exec_capture(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
        capture_stdout: bool,
        suppress_stderr: bool,
    ) -> Result<(i32, Vec<u8>), i32> {
        let mut cmd = std::process::Command::new(OsStr::from_bytes(file));
        for a in argv.iter().skip(1) {
            cmd.arg(OsStr::from_bytes(a));
        }
        for (k, v) in env_overrides {
            cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
        }
        cmd.stdout(if capture_stdout {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        });
        cmd.stderr(if suppress_stderr {
            std::process::Stdio::null()
        } else {
            std::process::Stdio::inherit()
        });
        let out = cmd.output().map_err(|e| e.raw_os_error().unwrap_or(2))?;
        let rc = out.status.code().unwrap_or(1);
        Ok((rc, out.stdout))
    }

    fn fork_exec_stdio(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: Option<&[(&[u8], &[u8])]>,
        stdin_data: Option<&[u8]>,
        capture_stdout: bool,
        capture_stderr: bool,
        cwd: Option<&[u8]>,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
        let mut cmd = std::process::Command::new(OsStr::from_bytes(file));
        for a in argv.iter().skip(1) {
            cmd.arg(OsStr::from_bytes(a));
        }
        if let Some(envp) = env_exact {
            cmd.env_clear();
            for (k, v) in envp {
                cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
            }
        }
        if let Some(dir) = cwd {
            cmd.current_dir(Path::new(OsStr::from_bytes(dir)));
        }
        cmd.stdin(if stdin_data.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        });
        cmd.stdout(if capture_stdout {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        });
        cmd.stderr(if capture_stderr {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        });
        let mut child = cmd.spawn().map_err(|e| e.raw_os_error().unwrap_or(2))?;
        if let Some(data) = stdin_data {
            if let Some(mut sin) = child.stdin.take() {
                let _ = sin.write_all(data);
            }
        }
        let out = child.wait_with_output().map_err(|e| e.raw_os_error().unwrap_or(5))?;
        let rc = out.status.code().unwrap_or(1);
        Ok((rc, out.stdout, out.stderr))
    }

    fn pwrite_fd(&mut self, fd: i32, data: &[u8], offset: i64) -> Result<usize, i32> {
        if fd < 0 {
            return Err(9);
        }
        if offset < 0 {
            return Err(22);
        }
        let file = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
        file.write_at(data, offset as u64)
            .map_err(|e| e.raw_os_error().unwrap_or(5))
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
        Err(38)
    }

    fn net_list_ifaces(&self) -> Result<Vec<IfaceInfo>, i32> {
        Err(38)
    }

    fn net_configure_iface(
        &mut self,
        _name: &[u8],
        _set_flags: Option<(i16, i16)>,
        _set_mtu: Option<i32>,
        _set_ipv4: Option<[u8; 4]>,
        _set_netmask: Option<[u8; 4]>,
    ) -> Result<(), i32> {
        Err(38)
    }

    fn fs_ioc_getflags(&self, _fd: i32) -> Result<u32, i32> {
        Err(38)
    }

    fn fs_ioc_setflags(&mut self, _fd: i32, _flags: u32) -> Result<(), i32> {
        Err(38)
    }

    fn fs_ioc_fiemap(
        &self,
        _fd: i32,
        _start: u64,
        _length: u64,
        _max_extents: usize,
    ) -> Result<Vec<FiemapExtent>, i32> {
        Err(38)
    }

    fn spawn_exec(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        stdin_devnull: bool,
    ) -> Result<i32, i32> {
        let mut cmd = std::process::Command::new(OsStr::from_bytes(file));
        for a in argv.iter().skip(1) {
            cmd.arg(OsStr::from_bytes(a));
        }
        if stdin_devnull {
            cmd.stdin(std::process::Stdio::null());
        }
        let child = cmd.spawn().map_err(|e| e.raw_os_error().unwrap_or(2))?;
        let pid = child.id() as i32;
        self.spawned.push(child);
        Ok(pid)
    }

    fn wait_any_child(&mut self, nohang: bool) -> Result<Option<(i32, TimeoutOutcome)>, i32> {
        use std::os::unix::process::ExitStatusExt;
        if self.spawned.is_empty() {
            return Err(10);
        }
        loop {
            for idx in 0..self.spawned.len() {
                match self.spawned[idx].try_wait() {
                    Ok(Some(st)) => {
                        let pid = self.spawned[idx].id() as i32;
                        self.spawned.swap_remove(idx);
                        let outcome = if let Some(sig) = st.signal() {
                            TimeoutOutcome::Signaled {
                                timed_out: false,
                                sig,
                                coredump: false,
                            }
                        } else {
                            TimeoutOutcome::Exited {
                                timed_out: false,
                                code: st.code().unwrap_or(1),
                            }
                        };
                        return Ok(Some((pid, outcome)));
                    }
                    Ok(None) => {}
                    Err(e) => return Err(e.raw_os_error().unwrap_or(10)),
                }
            }
            if nohang {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn spawn_coprocess(
        &mut self,
        shell_cmd: &[u8],
        env_exact: Option<&[(&[u8], &[u8])]>,
        use_pty: bool,
        read_only_pipe: bool,
    ) -> Result<(i32, i32, i32), i32> {
        use std::os::unix::io::IntoRawFd;
        if use_pty {
            return Err(38);
        }
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.arg("-c").arg(OsStr::from_bytes(shell_cmd));
        if let Some(envp) = env_exact {
            cmd.env_clear();
            for (k, v) in envp {
                cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
            }
        }
        cmd.stdout(std::process::Stdio::piped());
        if read_only_pipe {
            cmd.stdin(std::process::Stdio::inherit());
        } else {
            cmd.stdin(std::process::Stdio::piped());
        }
        let mut child = cmd.spawn().map_err(|e| e.raw_os_error().unwrap_or(2))?;
        let rfd = child
            .stdout
            .take()
            .map(IntoRawFd::into_raw_fd)
            .ok_or(5)?;
        let wfd = if read_only_pipe {
            -1
        } else {
            child
                .stdin
                .take()
                .map(IntoRawFd::into_raw_fd)
                .ok_or(5)?
        };
        let pid = child.id() as i32;
        self.spawned.push(child);
        Ok((rfd, wfd, pid))
    }

    fn wait_pid_status(&mut self, pid: i32, nohang: bool) -> Result<Option<i32>, i32> {
        use std::os::unix::process::ExitStatusExt;
        let Some(idx) = self.spawned.iter().position(|c| c.id() as i32 == pid) else {
            return Err(10);
        };
        if nohang {
            match self.spawned[idx].try_wait() {
                Ok(Some(st)) => {
                    self.spawned.swap_remove(idx);
                    Ok(Some(st.into_raw()))
                }
                Ok(None) => Ok(None),
                Err(e) => Err(e.raw_os_error().unwrap_or(10)),
            }
        } else {
            let mut child = self.spawned.swap_remove(idx);
            let st = child.wait().map_err(|e| e.raw_os_error().unwrap_or(10))?;
            Ok(Some(st.into_raw()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn unix_std_pwrite_fd_roundtrip() {
        let mut path = std::env::temp_dir();
        path.push(format!("rustbox_sys_pwrite_test_{}.tmp", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .expect("open temp file");
        let fd = file.as_raw_fd();
        let mut sys = UnixStdSys::new();
        assert_eq!(sys.pwrite_fd(fd, b"hello", 0), Ok(5));
        assert_eq!(sys.pwrite_fd(fd, b"world", 7), Ok(5));
        assert_eq!(sys.pwrite_fd(fd, b"!", -1), Err(22));
        drop(file);
        let contents = std::fs::read(&path).expect("read temp file");
        let _ = std::fs::remove_file(&path);
        assert_eq!(contents, b"hello\0\0world");
    }
}
