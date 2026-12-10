// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::mem::ManuallyDrop;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use crate::{
    FileKind, FileStat, NET_AF_INET, NET_AF_INET6, NET_SOCK_DGRAM, NET_SOCK_STREAM, SockAddrIn4,
    SockAddrIn6, SyncMode, SyncStep, Sys, TimeoutOutcome, UtsName,
};

// POSIX credential queries in the hosted Unix runtime.
unsafe extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getgid() -> u32;
    fn getegid() -> u32;
    fn getgroups(size: i32, groups: *mut u32) -> i32;
}

#[cfg(not(target_os = "linux"))]
fn stdin_file() -> Result<std::fs::File, i32> {
    use std::os::fd::AsFd;
    std::io::stdin().as_fd().try_clone_to_owned()
        .map(std::fs::File::from).map_err(|e| e.raw_os_error().unwrap_or(5))
}

fn meta_to_filestat(meta: &std::fs::Metadata) -> FileStat {
    use std::os::unix::fs::MetadataExt;
    FileStat {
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
    }
}

pub struct UnixStdSys {
    spawned: Vec<std::process::Child>,
    stderr_error: bool,
    sanitized_env: Option<Vec<(Vec<u8>, Vec<u8>)>>,
    files: Mutex<BTreeMap<i32, std::fs::File>>,
    tcp_pending: Mutex<BTreeMap<i32, (i32, Option<(u32, u32)>)>>,
    tcp_streams: Mutex<BTreeMap<i32, std::net::TcpStream>>,
    udp_socks: Mutex<BTreeMap<i32, std::net::UdpSocket>>,
    next_net_fd: std::sync::atomic::AtomicI32,
}

impl UnixStdSys {
    pub fn new() -> Self {
        Self {
            spawned: Vec::new(),
            stderr_error: false,
            sanitized_env: None,
            files: Mutex::new(BTreeMap::new()),
            tcp_pending: Mutex::new(BTreeMap::new()),
            tcp_streams: Mutex::new(BTreeMap::new()),
            udp_socks: Mutex::new(BTreeMap::new()),
            next_net_fd: std::sync::atomic::AtomicI32::new(10_000),
        }
    }

    fn register_file(&self, file: std::fs::File) -> i32 {
        let fd = file.as_raw_fd();
        self.files.lock().unwrap().insert(fd, file);
        fd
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
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn open_path_cloexec(&self, path: &[u8]) -> Result<i32, i32> {
        const O_PATH: usize = 0o10000000;
        let fd = crate::linux_abi::openat_path(crate::AT_FDCWD as isize, path, O_PATH | crate::linux_abi::O_CLOEXEC, 0)?;
        // The kernel transferred ownership of the new descriptor.
        Ok(self.register_file(unsafe { std::fs::File::from_raw_fd(fd) }))
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn openat2_resolve(
        &mut self, dirfd: i32, path: &[u8], dd_flags: u32, write: bool,
        rdwr: bool, mode: u32, resolve: u64,
    ) -> Result<i32, i32> {
        use crate::linux_abi::{O_CLOEXEC, O_RDONLY, O_RDWR, O_WRONLY, dd_flags_to_linux, openat2_path};
        let access = if rdwr { O_RDWR } else if write { O_WRONLY } else { O_RDONLY };
        let flags = access | O_CLOEXEC | dd_flags_to_linux(dd_flags);
        let mode = if dd_flags & crate::DD_O_CREAT != 0 { (mode & 0o7777) as usize } else { 0 };
        let fd = openat2_path(dirfd, path, flags, mode, resolve)?;
        // The kernel transferred ownership of the new descriptor.
        Ok(self.register_file(unsafe { std::fs::File::from_raw_fd(fd) }))
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    crate::linux_abi::linux_archive_fd_ops!();

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn dd_clear_direct(&mut self, fd: i32) -> Result<(), i32> {
        crate::linux_abi::dd_clear_direct(fd)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn dd_set_fd_flags(&mut self, fd: i32, flags: u32) -> Result<(), i32> {
        crate::linux_abi::dd_set_fd_flags(fd, flags)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> {
        crate::linux_abi::fadvise(fd, offset, len, advice)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn euidaccess_at(&self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        crate::linux_abi::effective_access_at(dirfd, name, mode)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn unlink_at(&mut self, dirfd: i32, name: &[u8], remove_dir: bool) -> Result<(), i32> {
        crate::linux_abi::unlink_at(dirfd, name, remove_dir)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn fchmod_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        crate::linux_abi::fchmod_at(dirfd, name, mode)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn read_dir_fd(&mut self, fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        crate::linux_abi::read_dir_from_raw_fd(fd, false)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn openat_flags(
        &mut self, dirfd: i32, path: &[u8], access: u8, dd_flags: u32, mode: u32,
        cloexec: bool, above_stdio: bool,
    ) -> Result<i32, i32> {
        let fd = crate::linux_abi::openat_flags(dirfd, path, access, dd_flags, mode, cloexec, above_stdio)?;
        // The successful open transferred ownership of this descriptor to us.
        Ok(self.register_file(unsafe { std::fs::File::from_raw_fd(fd) }))
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn fstat_at(&self, dirfd: i32, name: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
        use crate::linux_abi::{O_CLOEXEC, O_NOFOLLOW, openat_path};
        const O_PATH: usize = 0o10000000;
        let flags = O_PATH | O_CLOEXEC | if follow_symlinks { 0 } else { O_NOFOLLOW };
        let fd = openat_path(dirfd as isize, name, flags, 0)?;
        // O_PATH pins the object (the link itself when requested) for fstat.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.metadata().map(|m| meta_to_filestat(&m)).map_err(|e| e.raw_os_error().unwrap_or(5))
    }

    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    fn openat_flags(
        &mut self,
        dirfd: i32,
        path: &[u8],
        access: u8,
        dd_flags: u32,
        mode: u32,
        _cloexec: bool,
        _above_stdio: bool,
    ) -> Result<i32, i32> {
        use std::os::unix::fs::OpenOptionsExt;
        if dirfd != crate::AT_FDCWD || (dd_flags & crate::DD_O_DIRECTORY) != 0 {
            return Err(38);
        }
        let p = Path::new(OsStr::from_bytes(path));
        let mut opts = std::fs::OpenOptions::new();
        match access {
            1 => { opts.write(true); }
            2 => { opts.read(true).write(true); }
            _ => { opts.read(true); }
        }
        if (dd_flags & crate::DD_O_APPEND) != 0 {
            opts.append(true);
        }
        if (dd_flags & crate::DD_O_CREAT) != 0 {
            opts.create(true).mode(mode & 0o7777);
            if (dd_flags & crate::DD_O_EXCL) != 0 {
                opts.create_new(true);
            }
        }
        if (dd_flags & crate::DD_O_TRUNC) != 0 {
            opts.truncate(true);
        }
        let mut cflags: i32 = 0;
        if (dd_flags & crate::DD_O_NOFOLLOW) != 0 {
            #[cfg(target_os = "macos")]
            { cflags |= 0x0100; }
            #[cfg(target_os = "linux")]
            { cflags |= 0o400000; }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            { return Err(38); }
        }
        if (dd_flags & crate::DD_O_NONBLOCK) != 0 {
            #[cfg(target_os = "macos")]
            { cflags |= 0x0004; }
            #[cfg(target_os = "linux")]
            { cflags |= 0o4000; }
        }
        if (dd_flags & crate::DD_O_NOCTTY) != 0 {
            #[cfg(target_os = "macos")]
            { cflags |= 0x20000; }
            #[cfg(target_os = "linux")]
            { cflags |= 0o400; }
        }
        if cflags != 0 {
            opts.custom_flags(cflags);
        }
        let f = opts.open(p).map_err(|e| e.raw_os_error().unwrap_or(5))?;
        Ok(self.register_file(f))
    }
    fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
        if self.tcp_streams.lock().unwrap().remove(&fd).is_some()
            || self.tcp_pending.lock().unwrap().remove(&fd).is_some()
            || self.udp_socks.lock().unwrap().remove(&fd).is_some()
        {
            return Ok(());
        }
        self.files.lock().unwrap().remove(&fd).map(|_| ()).ok_or(9)
    }
    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        #[cfg(not(target_os = "linux"))]
        if fd == 0 {
            return stdin_file()?.read(buf).map_err(|e| e.raw_os_error().unwrap_or(5));
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if (0..=2).contains(&fd) {
            return crate::linux_abi::read_from_fd(fd, buf);
        }
        if let Some(s) = self.tcp_streams.lock().unwrap().get_mut(&fd) {
            return s.read(buf).map_err(|e| e.raw_os_error().unwrap_or(5));
        }
        let mut map = self.files.lock().unwrap();
        let f = map.get_mut(&fd).ok_or(9)?;
        f.read(buf).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn write_fd_partial(&mut self, fd: i32, data: &[u8]) -> Result<usize, i32> {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if (0..=2).contains(&fd) {
            return crate::linux_abi::write_once(fd, data);
        }
        if let Some(s) = self.tcp_streams.lock().unwrap().get_mut(&fd) {
            return s.write(data).map_err(|e| e.raw_os_error().unwrap_or(5));
        }
        let mut map = self.files.lock().unwrap();
        let f = map.get_mut(&fd).ok_or(9)?;
        f.write(data).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if (0..=2).contains(&fd) {
            return crate::linux_abi::write_all_fd(fd, data);
        }
        if let Some(s) = self.tcp_streams.lock().unwrap().get_mut(&fd) {
            return s.write_all(data).map_err(|e| e.raw_os_error().unwrap_or(5));
        }
        let mut map = self.files.lock().unwrap();
        let f = map.get_mut(&fd).ok_or(9)?;
        f.write_all(data).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> {
        if fd < 0 { return Err(9); }
        if offset < 0 { return Err(22); }
        if let Some(f) = self.files.lock().unwrap().get(&fd) {
            return f.read_at(buf, offset as u64).map_err(|e| e.raw_os_error().unwrap_or(5));
        }
        let file = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
        file.read_at(buf, offset as u64).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> {
        #[cfg(not(target_os = "linux"))]
        if fd == 0 {
            return stdin_file()?.metadata().map(|m| meta_to_filestat(&m))
                .map_err(|e| e.raw_os_error().unwrap_or(5));
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if (0..=2).contains(&fd) {
            return crate::linux_abi::fstat_fd(fd);
        }
        let map = self.files.lock().unwrap();
        let f = map.get(&fd).ok_or(9)?;
        let meta = f.metadata().map_err(|e| e.raw_os_error().unwrap_or(5))?;
        Ok(meta_to_filestat(&meta))
    }
    fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
        use std::os::unix::fs::PermissionsExt;
        let map = self.files.lock().unwrap();
        let f = map.get(&fd).ok_or(9)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if (0..=2).contains(&fd) {
            return crate::linux_abi::ftruncate(fd, size);
        }
        if size < 0 { return Err(22); }
        let map = self.files.lock().unwrap();
        let f = map.get(&fd).ok_or(9)?;
        f.set_len(size as u64).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if (0..=2).contains(&fd) {
            return crate::linux_abi::fsync(fd, data_only);
        }
        let map = self.files.lock().unwrap();
        let f = map.get(&fd).ok_or(9)?;
        let res = if data_only { f.sync_data() } else { f.sync_all() };
        res.map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if (0..=2).contains(&fd) {
            return crate::linux_abi::lseek(fd, offset, whence);
        }
        let mut map = self.files.lock().unwrap();
        let f = map.get_mut(&fd).ok_or(9)?;
        let pos = match whence {
            0 => SeekFrom::Start(u64::try_from(offset).map_err(|_| 22)?),
            1 => SeekFrom::Current(offset),
            2 => SeekFrom::End(offset),
            _ => return Err(22),
        };
        f.seek(pos).map(|n| n as i64).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn flock_exclusive(&mut self, fd: i32) -> Result<(), i32> {
        let map = self.files.lock().unwrap();
        let f = map.get(&fd).ok_or(9)?;
        f.lock().map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn flock_exclusive_nb(&mut self, fd: i32) -> Result<(), i32> {
        let map = self.files.lock().unwrap();
        let f = map.get(&fd).ok_or(9)?;
        f.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => 11,
            std::fs::TryLockError::Error(ioe) => ioe.raw_os_error().unwrap_or(5),
        })
    }
    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| 22)?;
        Ok((d.as_secs() as i64, d.subsec_nanos() as i64))
    }
    fn linkat_follow(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        _follow_symlinks: bool,
    ) -> Result<(), i32> {
        let src = Path::new(OsStr::from_bytes(oldpath));
        let dst = Path::new(OsStr::from_bytes(newpath));
        std::fs::hard_link(src, dst).map_err(|e| e.raw_os_error().unwrap_or(1))
    }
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
    fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::remove_file(p).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::read(p).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn geteuid(&self) -> u32 {
        unsafe { geteuid() }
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
    fn replace_env_vars(&mut self, entries: Vec<(Vec<u8>, Vec<u8>)>) {
        self.sanitized_env = Some(entries);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn uname(&self) -> Result<UtsName, i32> {
        crate::linux_abi::uname()
    }
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    fn uname(&self) -> Result<UtsName, i32> {
        #[cfg(target_vendor = "apple")]
        type Native = [[u8; 256]; 5];
        #[cfg(target_os = "linux")]
        type Native = [[u8; 65]; 6];

        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            // The native ABI writes five fixed-width byte fields, plus domainname on Linux.
            unsafe extern "C" {
                #[link_name = "uname"]
                safe fn native_uname(out: &mut Native) -> i32;
            }
            let mut buf: Native = [[0; _]; _];
            if native_uname(&mut buf) != 0 {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
            }
            #[cfg(target_os = "linux")]
            let [fields @ .., _domain] = &buf;
            #[cfg(target_vendor = "apple")]
            let fields = &buf;
            Ok(UtsName::from_fields(fields))
        }
        #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
        Err(38)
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
    fn process_exists(&self, pid: i32) -> bool {
        pid > 0
    }
    #[cfg(target_os = "linux")]
    fn get_umask_checked(&mut self) -> Result<u32, i32> {
        let status = std::fs::read("/proc/thread-self/status")
            .map_err(|e| e.raw_os_error().unwrap_or(5))?;
        let field = status.split(|&b| b == b'\n')
            .find_map(|line| line.strip_prefix(b"Umask:")).ok_or(5)?;
        match field.trim_ascii() {
            [b'0', a @ b'0'..=b'7', b @ b'0'..=b'7', c @ b'0'..=b'7'] =>
                Ok(u32::from(*a - b'0') * 64 + u32::from(*b - b'0') * 8 + u32::from(*c - b'0')),
            _ => Err(5),
        }
    }

    fn get_umask(&mut self) -> u32 {
        #[cfg(target_os = "linux")]
        { self.get_umask_checked().unwrap_or(0o777) }
        #[cfg(not(target_os = "linux"))]
        { 0o022 }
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
        unsafe { getuid() }
    }
    fn getgid(&self) -> u32 {
        unsafe { getgid() }
    }
    fn getegid(&self) -> u32 {
        unsafe { getegid() }
    }
    fn getgroups(&self) -> Result<Vec<u32>, i32> {
        let count = unsafe { getgroups(0, core::ptr::null_mut()) };
        if count < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }
        let mut groups = vec![0; count as usize];
        if count > 0 {
            let n = unsafe { getgroups(count, groups.as_mut_ptr()) };
            if n < 0 {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
            }
            groups.truncate(n as usize);
        }
        Ok(groups)
    }
    fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(mode & 0o7777).create(OsStr::from_bytes(path))
            .map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::remove_dir(p).map_err(|e| e.raw_os_error().unwrap_or(2))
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
    fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
        let p = Path::new(OsStr::from_bytes(path));
        std::env::set_current_dir(p).map_err(|e| e.raw_os_error().unwrap_or(2))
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
    fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> {
        let tgt = Path::new(OsStr::from_bytes(target));
        let lnk = Path::new(OsStr::from_bytes(linkpath));
        std::os::unix::fs::symlink(tgt, lnk).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    fn rename_noreplace(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        noreplace: bool,
    ) -> Result<(), i32> {
        let old_p = Path::new(OsStr::from_bytes(oldpath));
        let new_p = Path::new(OsStr::from_bytes(newpath));
        if noreplace {
            std::fs::hard_link(old_p, new_p).map_err(|e| e.raw_os_error().unwrap_or(17))?;
            let _ = std::fs::remove_file(old_p);
            return Ok(());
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
    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        use std::os::unix::fs::PermissionsExt;
        let p = Path::new(OsStr::from_bytes(path));
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode & 0o7777))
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
    fn access_exec(&self, path: &[u8]) -> Result<(), i32> {
        self.euidaccess(path, 1)
    }
    fn getpid(&self) -> i32 {
        std::process::id() as i32
    }
    fn getppid(&self) -> i32 {
        std::os::unix::process::parent_id() as i32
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
    fn get_random_bytes(&self, buf: &mut [u8]) -> Result<(), i32> {
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        { crate::linux_abi::get_random_bytes(buf) }
        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        {
            let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.raw_os_error().unwrap_or(5))?;
            f.read_exact(buf).map_err(|e| e.raw_os_error().unwrap_or(5))
        }
    }
    fn net_socket(&mut self, domain: i32, sock_type: i32, _protocol: i32) -> Result<i32, i32> {
        use std::sync::atomic::Ordering;
        if domain != NET_AF_INET && domain != NET_AF_INET6 {
            return Err(97);
        }
        let fd = self.next_net_fd.fetch_add(1, Ordering::Relaxed);
        let base_type = sock_type & 0xf;
        if base_type == NET_SOCK_STREAM {
            self.tcp_pending.lock().unwrap().insert(fd, (domain, None));
            Ok(fd)
        } else if base_type == NET_SOCK_DGRAM {
            let bind_addr = if domain == NET_AF_INET6 { "[::]:0" } else { "0.0.0.0:0" };
            let sock = std::net::UdpSocket::bind(bind_addr).map_err(|e| e.raw_os_error().unwrap_or(5))?;
            self.udp_socks.lock().unwrap().insert(fd, sock);
            Ok(fd)
        } else {
            Err(94)
        }
    }
    fn net_set_timeout_ms(&mut self, fd: i32, recv_ms: u32, send_ms: u32) -> Result<(), i32> {
        let rdur = (recv_ms > 0).then(|| Duration::from_millis(u64::from(recv_ms)));
        let sdur = (send_ms > 0).then(|| Duration::from_millis(u64::from(send_ms)));
        if let Some(entry) = self.tcp_pending.lock().unwrap().get_mut(&fd) {
            entry.1 = Some((recv_ms, send_ms));
            return Ok(());
        }
        if let Some(s) = self.tcp_streams.lock().unwrap().get(&fd) {
            s.set_read_timeout(rdur).map_err(|e| e.raw_os_error().unwrap_or(22))?;
            s.set_write_timeout(sdur).map_err(|e| e.raw_os_error().unwrap_or(22))?;
            return Ok(());
        }
        if let Some(u) = self.udp_socks.lock().unwrap().get(&fd) {
            u.set_read_timeout(rdur).map_err(|e| e.raw_os_error().unwrap_or(22))?;
            u.set_write_timeout(sdur).map_err(|e| e.raw_os_error().unwrap_or(22))?;
            return Ok(());
        }
        Err(9)
    }
    fn net_connect_v4(&mut self, fd: i32, addr: SockAddrIn4, timeout_ms: u32) -> Result<(), i32> {
        let pending = self.tcp_pending.lock().unwrap().remove(&fd).ok_or(9)?;
        let sa = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::from(addr.ip),
            addr.port,
        ));
        let stream = if timeout_ms > 0 {
            std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(u64::from(timeout_ms)))
        } else {
            std::net::TcpStream::connect(sa)
        }
        .map_err(|e| e.raw_os_error().unwrap_or(111))?;
        if let Some((rm, sm)) = pending.1 {
            let _ = stream.set_read_timeout((rm > 0).then(|| Duration::from_millis(u64::from(rm))));
            let _ = stream.set_write_timeout((sm > 0).then(|| Duration::from_millis(u64::from(sm))));
        }
        self.tcp_streams.lock().unwrap().insert(fd, stream);
        Ok(())
    }
    fn net_connect_v6(&mut self, fd: i32, addr: SockAddrIn6, timeout_ms: u32) -> Result<(), i32> {
        let pending = self.tcp_pending.lock().unwrap().remove(&fd).ok_or(9)?;
        let sa = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::from(addr.ip),
            addr.port,
            addr.flowinfo,
            addr.scope_id,
        ));
        let stream = if timeout_ms > 0 {
            std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(u64::from(timeout_ms)))
        } else {
            std::net::TcpStream::connect(sa)
        }
        .map_err(|e| e.raw_os_error().unwrap_or(111))?;
        if let Some((rm, sm)) = pending.1 {
            let _ = stream.set_read_timeout((rm > 0).then(|| Duration::from_millis(u64::from(rm))));
            let _ = stream.set_write_timeout((sm > 0).then(|| Duration::from_millis(u64::from(sm))));
        }
        self.tcp_streams.lock().unwrap().insert(fd, stream);
        Ok(())
    }
    fn net_sendto_v4(&mut self, fd: i32, buf: &[u8], _flags: i32, addr: SockAddrIn4) -> Result<usize, i32> {
        let map = self.udp_socks.lock().unwrap();
        let u = map.get(&fd).ok_or(9)?;
        let sa = std::net::SocketAddrV4::new(std::net::Ipv4Addr::from(addr.ip), addr.port);
        u.send_to(buf, sa).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn net_sendto_v6(&mut self, fd: i32, buf: &[u8], _flags: i32, addr: SockAddrIn6) -> Result<usize, i32> {
        let map = self.udp_socks.lock().unwrap();
        let u = map.get(&fd).ok_or(9)?;
        let sa = std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::from(addr.ip),
            addr.port,
            addr.flowinfo,
            addr.scope_id,
        );
        u.send_to(buf, sa).map_err(|e| e.raw_os_error().unwrap_or(5))
    }
    fn net_recvfrom(&mut self, fd: i32, buf: &mut [u8], _flags: i32, timeout_ms: u32) -> Result<(usize, Vec<u8>, u16), i32> {
        let map = self.udp_socks.lock().unwrap();
        let u = map.get(&fd).ok_or(9)?;
        if timeout_ms > 0 {
            let _ = u.set_read_timeout(Some(Duration::from_millis(u64::from(timeout_ms))));
        }
        let (n, peer) = u.recv_from(buf).map_err(|e| e.raw_os_error().unwrap_or(11))?;
        let (ip_vec, port) = match peer {
            std::net::SocketAddr::V4(v4) => (v4.ip().octets().to_vec(), v4.port()),
            std::net::SocketAddr::V6(v6) => (v6.ip().octets().to_vec(), v6.port()),
        };
        Ok((n, ip_vec, port))
    }
    fn net_shutdown(&mut self, fd: i32, how: i32) -> Result<(), i32> {
        let map = self.tcp_streams.lock().unwrap();
        let s = map.get(&fd).ok_or(9)?;
        let mode = match how {
            0 => std::net::Shutdown::Read,
            1 => std::net::Shutdown::Write,
            _ => std::net::Shutdown::Both,
        };
        s.shutdown(mode).map_err(|e| e.raw_os_error().unwrap_or(22))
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

    #[test]
    fn unix_std_nofollow_fd_table_flock_and_atomic_rename_noreplace() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("rustbox_unix_std_sec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let real = dir.join("real.txt");
        let link = dir.join("link.txt");
        let dst = dir.join("dst.txt");
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");

        let mut sys = UnixStdSys::new();
        // 1. open_create_at_nofollow / open_at_nofollow MUST reject symlinks (never drop O_NOFOLLOW)
        assert!(sys.open_create_at_nofollow(crate::AT_FDCWD, link.as_os_str().as_bytes(), 0o600, true, false).is_err());
        assert!(!real.exists(), "O_NOFOLLOW must not create target through dangling symlink");

        let wfd = sys
            .open_create_at_nofollow(crate::AT_FDCWD, real.as_os_str().as_bytes(), 0o600, true, true)
            .expect("create real file");
        assert_eq!(sys.write_fd(wfd, b"payload"), Ok(()));
        assert_eq!(sys.flock_exclusive_nb(wfd), Ok(()));
        assert_eq!(sys.close_fd(wfd), Ok(()));
        assert_eq!(sys.close_fd(wfd), Err(9), "double close must fail with EBADF instead of UB");

        assert!(sys.open_at_nofollow(crate::AT_FDCWD, link.as_os_str().as_bytes(), false).is_err());
        let rfd = sys
            .open_at_nofollow(crate::AT_FDCWD, real.as_os_str().as_bytes(), false)
            .expect("open real file");
        let mut buf = [0u8; 16];
        assert_eq!(sys.read_fd(rfd, &mut buf), Ok(7));
        assert_eq!(&buf[..7], b"payload");
        assert_eq!(sys.close_fd(rfd), Ok(()));

        // 2. rename_noreplace(..., true) rejects existing dst without overwriting it, and moves onto missing dst
        std::fs::write(&dst, b"keep").expect("write existing dst");
        assert!(sys.rename_noreplace(real.as_os_str().as_bytes(), dst.as_os_str().as_bytes(), true).is_err());
        assert_eq!(std::fs::read(&dst).unwrap(), b"keep");
        assert_eq!(std::fs::read(&real).unwrap(), b"payload");

        std::fs::remove_file(&dst).unwrap();
        assert_eq!(sys.rename_noreplace(real.as_os_str().as_bytes(), dst.as_os_str().as_bytes(), true), Ok(()));
        assert!(!real.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
