// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{FileKind, SyncMode, SyncStep, Sys, UtsName};

pub struct UnixStdSys;

impl UnixStdSys {
    pub fn new() -> Self {
        Self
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
        std::io::stderr()
            .write_all(data)
            .map_err(|e| e.raw_os_error().unwrap_or(5))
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
        std::env::vars_os()
            .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }

    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
        std::env::var_os(OsStr::from_bytes(name)).map(|v| v.as_bytes().to_vec())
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
}
