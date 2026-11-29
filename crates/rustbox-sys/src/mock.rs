// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;

use crate::{FileKind, SyncMode, SyncStep, Sys, UtsName};

#[derive(Default)]
pub struct MockSys {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_is_tty: bool,
    pub stdin_is_tty: bool,
    pub tty_name_result: Option<Result<Vec<u8>, i32>>,
    pub files: BTreeMap<Vec<u8>, Vec<u8>>,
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
        self.unlinks.push(path.to_vec());
        Ok(())
    }

    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        self.files.get(path).cloned().ok_or(2)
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
        pid > 0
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
}
