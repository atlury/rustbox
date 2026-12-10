// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg_attr(feature = "freestanding", no_std)]

extern crate alloc;

use alloc::vec::Vec;

#[cfg(all(feature = "freestanding", target_os = "linux", target_arch = "x86_64"))]
pub mod freestanding;

pub mod mock;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod linux_abi;

#[cfg(all(not(all(target_os = "linux", target_arch = "x86_64")), not(feature = "freestanding")))]
mod unix_std;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtsName {
    pub sysname: Vec<u8>,
    pub nodename: Vec<u8>,
    pub release: Vec<u8>,
    pub version: Vec<u8>,
    pub machine: Vec<u8>,
}

#[cfg(any(target_os = "linux", target_vendor = "apple", test))]
fn cstr_field(buf: &[u8]) -> Vec<u8> {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    buf[..len].to_vec()
}

#[cfg(any(target_os = "linux", target_vendor = "apple", test))]
impl UtsName {
    fn from_fields<const N: usize>(fields: &[[u8; N]; 5]) -> Self {
        let [sysname, nodename, release, version, machine] = fields.each_ref().map(|f| cstr_field(f));
        Self { sysname, nodename, release, version, machine }
    }
}

#[cfg(test)]
#[test]
fn uname_fields_preserve_bytes_up_to_the_first_nul() {
    let u = UtsName::from_fields(&[
        [255, 0, 128], [0, 255, 0], [254, 128, 32], [1, 2, 0], [0, 0, 0],
    ]);
    assert_eq!(u.sysname, [255]);
    assert!(u.nodename.is_empty());
    assert_eq!(u.release, [254, 128, 32]);
    assert_eq!(u.version, [1, 2]);
    assert!(u.machine.is_empty());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Symlink,
    Dir,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMode {
    File,
    Data,
    FileSystem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncStep {
    Open,
    ResetNonblock,
    Sync,
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutOutcome {
    ExecFailed(i32),
    ForkFailed(i32),
    WaitFailed(i32),
    Exited { timed_out: bool, code: i32 },
    Signaled { timed_out: bool, sig: i32, coredump: bool },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: i64,
    pub blksize: i64,
    pub blocks_512: i64,
    pub atime_sec: i64,
    pub atime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub btime_sec: Option<i64>,
    pub btime_nsec: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatFsInfo {
    pub f_type: u64,
    pub bsize: u64,
    pub frsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub fsid: u64,
    pub namelen: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TermiosState {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 32],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedUclampAttr {
    pub sched_policy: u32,
    pub sched_flags: u64,
    pub sched_nice: i32,
    pub sched_priority: u32,
    pub sched_runtime: u64,
    pub sched_deadline: u64,
    pub sched_period: u64,
    pub sched_util_min: u32,
    pub sched_util_max: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrIn4 {
    pub ip: [u8; 4],
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrIn6 {
    pub ip: [u8; 16],
    pub port: u16,
    pub flowinfo: u32,
    pub scope_id: u32,
}

pub const NET_AF_INET: i32 = 2;
pub const NET_AF_INET6: i32 = 10;
pub const NET_SOCK_STREAM: i32 = 1;
pub const NET_SOCK_DGRAM: i32 = 2;

/// Quarantined OS boundary trait consumed by `rustbox-applets`.
pub trait Sys {
    fn openat_flags(
        &mut self,
        dirfd: i32,
        path: &[u8],
        access: u8,
        dd_flags: u32,
        mode: u32,
        cloexec: bool,
        above_stdio: bool,
    ) -> Result<i32, i32> {
        let _ = (dirfd, path, access, dd_flags, mode, cloexec, above_stdio);
        Err(38)
    }
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32>;
    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32>;
    fn take_stderr_error(&mut self) -> bool {
        false
    }
    fn flush_stdout(&mut self) -> Result<(), i32>;
    fn is_tty(&self, fd: i32) -> bool;
    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32>;
    fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        self.linkat_follow(oldpath, newpath, false)
    }
    fn unlink(&mut self, path: &[u8]) -> Result<(), i32>;
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32>;
    fn geteuid(&self) -> u32;
    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)>;
    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>>;
    fn uname(&self) -> Result<UtsName, i32>;
    fn sethostname(&mut self, _name: &[u8]) -> Result<(), i32> { Err(1) }
    fn get_niceness(&self) -> Result<i32, i32> { Ok(0) }
    fn set_niceness(&mut self, _niceval: i32) -> Result<(), i32> { Ok(()) }
    fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
        self.execvp_with_env(file, argv, &[])
    }
    fn nproc(&self, all: bool) -> usize;
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32>;
    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32>;
    fn getcwd(&self) -> Result<Vec<u8>, i32>;
    fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32>;
    fn sync_all(&mut self);
    fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)>;
    fn clock_realtime_sec(&self) -> Result<i64, i32> {
        self.clock_realtime_timespec().map(|(s, _)| s)
    }
    fn process_exists(&self, pid: i32) -> bool;
    fn get_umask(&mut self) -> u32;
    fn get_umask_checked(&mut self) -> Result<u32, i32> { Ok(self.get_umask()) }
    fn mkfifo(&mut self, _path: &[u8], _mode: u32) -> Result<(), i32> { Err(95) }
    fn mknod(&mut self, _path: &[u8], _kind_and_mode: u32, _dev: u64) -> Result<(), i32> { Err(95) }
    fn lchmod(&mut self, _path: &[u8], _mode: u32) -> Result<(), i32> { Err(95) }
    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32>;
    fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32>;
    fn getuid(&self) -> u32;
    fn getgid(&self) -> u32;
    fn getegid(&self) -> u32;
    fn getgroups(&self) -> Result<Vec<u32>, i32>;
    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
        self.get_random_bytes(buf)
    }
    fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        let fd = self.openat_flags(AT_FDCWD, path, 2, DD_O_CREAT | DD_O_EXCL, mode, true, false)?;
        let _ = self.close_fd(fd);
        Ok(())
    }
    fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32>;
    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32>;
    fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> {
        let fl = DD_O_NONBLOCK | if no_create { 0 } else { DD_O_CREAT };
        self.openat_flags(AT_FDCWD, path, 1, fl, 0o666, true, false)
    }
    fn fstat_fd(&self, _fd: i32) -> Result<FileStat, i32> { Err(9) }
    fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
        self.lseek_whence(fd, 0, 2)
    }
    fn ftruncate_fd(&mut self, _fd: i32, _size: i64) -> Result<(), i32> { Err(9) }
    fn close_fd(&mut self, _fd: i32) -> Result<(), i32> { Ok(()) }
    fn execvp_with_env(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
    ) -> i32;
    fn kill_signal(&mut self, _pid: i32, _sig: i32) -> Result<(), i32> { Err(1) }
    fn ignore_signal(&mut self, _sig: i32) {}
    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 0, 0, 0, true, true)
    }
    fn read_fd(&mut self, _fd: i32, _buf: &mut [u8]) -> Result<usize, i32> { Err(9) }
    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
        let fl = DD_O_CREAT | if append { DD_O_APPEND } else { DD_O_TRUNC };
        self.openat_flags(AT_FDCWD, path, 1, fl, 0o666, true, true)
    }
    fn write_fd(&mut self, _fd: i32, _data: &[u8]) -> Result<(), i32> { Err(9) }
    fn utimensat_path(
        &mut self,
        _fd: Option<i32>,
        _path: Option<&[u8]>,
        _times: Option<[(i64, i64); 2]>,
        _no_deref: bool,
    ) -> Result<(), i32> { Err(95) }
    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32>;
    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { Err(95) }
    fn chroot_dir(&mut self, _path: &[u8]) -> Result<(), i32> { Err(1) }
    fn chdir(&mut self, path: &[u8]) -> Result<(), i32>;
    fn setuid(&mut self, _uid: u32) -> Result<(), i32> { Err(1) }
    fn setgid(&mut self, _gid: u32) -> Result<(), i32> { Err(1) }
    fn setgroups(&mut self, _gids: &[u32]) -> Result<(), i32> { Err(1) }
    fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
        self.lseek_whence(fd, 0, 1)
    }
    fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> {
        self.lseek_whence(fd, offset, 0)
    }
    fn stdout_is_append(&self) -> bool { false }
    fn run_with_timeout(
        &mut self,
        command: &[u8],
        argv: &[&[u8]],
        timeout: Option<(u64, u32)>,
        kill_after: Option<(u64, u32)>,
        term_signal: i32,
        foreground: bool,
        verbose_term_msg: Option<&[u8]>,
        verbose_kill_msg: Option<&[u8]>,
    ) -> TimeoutOutcome;
    fn linkat_follow(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        follow_symlinks: bool,
    ) -> Result<(), i32>;
    fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32>;
    fn rename_noreplace(&mut self, oldpath: &[u8], newpath: &[u8], noreplace: bool)
    -> Result<(), i32>;
    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32>;
    fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32>;
    fn open_shred_write(&mut self, _path: &[u8], _force: bool) -> Result<i32, i32> { Err(95) }
    fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 0, DD_O_DIRECTORY | DD_O_NOCTTY | DD_O_NONBLOCK, 0, true, true)
    }
    fn fsync_fd(&mut self, _fd: i32, _data_only: bool) -> Result<(), i32> { Err(9) }
    fn statfs_info(&self, _path: &[u8]) -> Result<StatFsInfo, i32> { Err(95) }
    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32>;
    fn open_dd_output(
        &mut self,
        path: &[u8],
        creat: bool,
        excl: bool,
        trunc: bool,
        append: bool,
    ) -> Result<i32, i32> {
        let mut fl = 0u32;
        if creat { fl |= DD_O_CREAT; }
        if excl { fl |= DD_O_EXCL; }
        if trunc { fl |= DD_O_TRUNC; }
        if append { fl |= DD_O_APPEND; }
        self.open_dd_output_flags(path, fl, true)
    }
    fn run_filter_pipe(&mut self, shell_cmd: &[u8], file_env: &[u8], input: &[u8]) -> Result<i32, i32> {
        let mut merged = self.env_vars();
        if let Some(slot) = merged.iter_mut().find(|(k, _)| k.as_slice() == b"FILE") {
            slot.1 = file_env.to_vec();
        } else {
            merged.push((b"FILE".to_vec(), file_env.to_vec()));
        }
        let refs: Vec<(&[u8], &[u8])> = merged.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let (rc, _, _) = self.fork_exec_stdio(
            b"/bin/sh",
            &[b"/bin/sh", b"-c", shell_cmd],
            Some(&refs),
            Some(input),
            false,
            false,
            None,
        )?;
        Ok(rc)
    }
    fn chown_path(
        &mut self,
        _path: &[u8],
        _uid: Option<u32>,
        _gid: Option<u32>,
        _deref: bool,
    ) -> Result<(), i32> { Err(95) }
    fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 1, DD_O_CREAT | DD_O_APPEND, 0o600, true, false)
    }
    fn dup2_fd(&mut self, _oldfd: i32, _newfd: i32) -> Result<(), i32> { Err(95) }
    fn cpu_avx_support(&self) -> (bool, bool) { (false, false) }
    fn rename_exchange(&mut self, _oldpath: &[u8], _newpath: &[u8]) -> Result<(), i32> { Err(95) }
    fn open_create_mode(&mut self, path: &[u8], mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> {
        let fl = DD_O_CREAT | if trunc { DD_O_TRUNC } else { 0 } | if excl { DD_O_EXCL } else { 0 };
        self.openat_flags(AT_FDCWD, path, 1, fl, mode, true, true)
    }
    fn execvp_env_full(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: &[(&[u8], &[u8])],
        default_sigs: &[i32],
        ignore_sigs: &[i32],
        block_sigs: &[i32],
    ) -> i32;
    fn env_raw_entries(&self) -> Vec<Vec<u8>> {
        self.env_vars()
            .into_iter()
            .map(|(k, v)| {
                let mut item = Vec::with_capacity(k.len() + 1 + v.len());
                item.extend_from_slice(&k);
                item.push(b'=');
                item.extend_from_slice(&v);
                item
            })
            .collect()
    }
    fn execvp_raw_env(&mut self, file: &[u8], argv: &[&[u8]], env_raw: &[&[u8]]) -> i32 {
        let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(env_raw.len());
        for &entry in env_raw {
            if let Some(eq) = entry.iter().position(|&b| b == b'=') {
                pairs.push((&entry[..eq], &entry[eq + 1..]));
            }
        }
        self.execvp_env_full(file, argv, &pairs, &[], &[], &[])
    }
    fn env_apply_signals(
        &mut self,
        _actions: &[(i32, u8)],
        _block_sigs: &[i32],
        _unblock_sigs: &[i32],
    ) -> Result<Vec<(i32, bool, bool)>, (i32, i32, bool)> {
        Ok(Vec::new())
    }
    fn tcgetattr_fd(&self, _fd: i32) -> Result<TermiosState, i32> { Err(25) }
    fn tcsetattr_fd(&mut self, _fd: i32, _drain: bool, _state: &TermiosState) -> Result<(), i32> { Err(25) }
    fn tiocgwinsz_fd(&self, _fd: i32) -> Result<(u16, u16), i32> { Err(25) }
    fn tiocswinsz_fd(&mut self, _fd: i32, _rows: u16, _cols: u16) -> Result<(), i32> { Err(25) }
    fn fadvise_fd(&mut self, _fd: i32, _offset: i64, _len: i64, _advice: i32) -> Result<(), i32> { Ok(()) }
    fn setsid_exec(
        &mut self,
        _force_fork: bool,
        _wait_child: bool,
        _ctty: bool,
        _file: &[u8],
        _argv: &[&[u8]],
    ) -> Result<i32, (&'static [u8], i32)> { Err((b"setsid failed", 95)) }
    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 2, 0, 0, true, false)
    }
    fn pread_fd(&mut self, _fd: i32, _buf: &mut [u8], _offset: i64) -> Result<usize, i32> { Err(38) }
    fn fchmod_fd(&mut self, _fd: i32, _mode: u32) -> Result<(), i32> { Err(38) }
    fn pivot_root_paths(&mut self, _new_root: &[u8], _put_old: &[u8]) -> Result<(), i32> { Err(1) }
    fn fsfreeze_fd(&mut self, _fd: i32, _freeze: bool) -> Result<(), i32> { Err(25) }
    fn getpriority_who(&self, _which: i32, _who: u32) -> Result<i32, i32> { Err(38) }
    fn ioprio_get(&self, _which: i32, _who: i32) -> Result<i32, i32> { Err(38) }
    fn ioprio_set(&mut self, _which: i32, _who: i32, _ioprio: i32) -> Result<(), i32> { Err(38) }
    fn mount_move(&mut self, _src: &[u8], _target: &[u8]) -> Result<(), i32> { Err(1) }
    fn umount_flags(&mut self, _target: &[u8], _flags: i32) -> Result<(), i32> { Err(1) }
    fn cleanup_old_root_if_initramfs(&mut self, _cfd: i32) -> Result<(), i32> { Ok(()) }
    fn execv_direct(&mut self, _file: &[u8], _argv: &[&[u8]]) -> i32 { 2 }
    fn access_exec(&self, path: &[u8]) -> Result<(), i32>;
    fn getpid(&self) -> i32;
    fn getppid(&self) -> i32 {
        0
    }
    fn sched_getaffinity_bytes(&self, _pid: i32, _mask: &mut [u8]) -> Result<usize, i32> { Err(38) }
    fn sched_setaffinity_bytes(&mut self, _pid: i32, _mask: &[u8]) -> Result<(), i32> { Err(38) }
    fn sched_getattr_pid(&self, _pid: i32) -> Result<SchedUclampAttr, i32> { Err(38) }
    fn sched_setattr_pid(&mut self, _pid: i32, _attr: &SchedUclampAttr) -> Result<(), i32> { Err(38) }
    fn pidfd_open_pid(&self, _pid: i32) -> Result<i32, i32> { Err(38) }
    fn fstatfs_type(&self, _fd: i32) -> Result<u64, i32> { Err(38) }
    fn swapoff_path(&mut self, _path: &[u8]) -> Result<(), i32> { Err(38) }
    fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 2, if force { 0 } else { DD_O_EXCL }, 0, false, false)
    }
    fn blkdev_geometry(&self, _fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { Err((b"BLKGETSIZE64 ioctl failed", 25)) }
    fn blkdev_discard_range(&mut self, _fd: i32, _act: u8, _start: u64, _len: u64) -> Result<(), i32> { Err(25) }
    fn ioctl_val(&mut self, _fd: i32, _req: u64, _val: i64) -> Result<i32, i32> { Err(25) }
    fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 1, 0, 0, true, false)
    }
    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 0, if nonblock { DD_O_NONBLOCK } else { 0 }, 0, false, false)
    }
    fn blockdev_ioctl_typed(
        &mut self,
        _fd: i32,
        _ioc: u64,
        _kind: u8,
        _init_val: i64,
        _noptr: bool,
    ) -> Result<u64, i32> { Err(25) }
    fn blkdev_get_size_bytes(&self, _fd: i32) -> Result<u64, i32> { Err(25) }
    fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> {
        let acc = match mode_kind { 1 => 1, 2 => 2, _ => 0 };
        match self.openat_flags(AT_FDCWD, path, acc, DD_O_NOCTTY | DD_O_CREAT, 0o666, false, false) {
            Ok(fd) => Ok((fd, mode_kind)),
            Err(21) => self.openat_flags(AT_FDCWD, path, 0, DD_O_NOCTTY, 0, false, false).map(|fd| (fd, 0)),
            Err(e) => Err(e),
        }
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
    ) -> Result<(), i32> { Err(38) }
    fn fork_exec_wait_flock(
        &mut self,
        _close_fd: Option<i32>,
        _cmd: &[u8],
        _argv: &[&[u8]],
        _program_name: &[u8],
    ) -> Result<i32, i32> { Err(38) }
    fn page_size(&self) -> usize { 4096 }
    fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 2, if create { DD_O_CREAT } else { 0 }, 0o666, false, false)
    }
    fn fallocate_fd(
        &mut self,
        _fd: i32,
        _mode: i32,
        _offset: i64,
        _len: i64,
        _posix_mode: bool,
    ) -> Result<(), i32> { Err(38) }
    fn lseek_whence(&self, _fd: i32, _offset: i64, _whence: i32) -> Result<i64, i32> { Err(38) }
    fn sched_get_prio_range(&self, _policy: i32) -> Result<(i32, i32), i32> { Err(38) }
    fn sched_getscheduler_pid(&self, _pid: i32) -> Result<(i32, i32), (u8, i32)> { Err((0, 38)) }
    fn sched_setscheduler_pid(&mut self, _pid: i32, _policy: i32, _prio: i32) -> Result<(), i32> { Err(38) }
    fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, if write { 2 } else { 0 }, if excl { DD_O_EXCL } else { 0 }, 0, false, false)
    }
    fn fitrim_ioctl(&mut self, _fd: i32, _start: u64, _len: u64, _minlen: u64) -> Result<u64, i32> { Err(38) }
    fn prlimit64_call(
        &mut self,
        _pid: i32,
        _resource: i32,
        _new_lim: Option<(u64, u64)>,
    ) -> Result<(u64, u64), i32> { Err(38) }
    fn kill_sigqueue(&mut self, _pid: i32, _sig: i32, _value: i32) -> Result<(), i32> { Err(38) }
    fn pidfd_send_sig(&mut self, _pidfd: i32, _sig: i32, _value: Option<i32>) -> Result<(), i32> { Err(38) }
    fn clock_gettime_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> { Err(38) }
    fn clock_getres_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> { Err(38) }
    fn klogctl_call(&mut self, _syslog_type: i32, _level: i32) -> Result<i32, i32> { Err(38) }
    fn setns_fd(&mut self, _fd: i32, _nstype: i32) -> Result<(), i32> { Err(38) }
    fn fchdir_fd(&mut self, _fd: i32) -> Result<(), i32> { Err(38) }
    fn fork_exec_wait_ns(
        &mut self,
        _file: &[u8],
        _argv: &[&[u8]],
        _env_exact: Option<&[(&[u8], &[u8])]>,
    ) -> Result<i32, (u8, i32)> { Err((0, 38)) }
    fn prctl_op(&mut self, _option: i32, _arg2: u64, _arg3: u64, _arg4: u64, _arg5: u64) -> Result<i32, i32> { Err(38) }
    fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { Err(38) }
    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { Err(38) }
    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { Err(38) }
    fn setresuid_ids(&mut self, _r: u32, _e: u32, _s: u32) -> Result<(), i32> { Err(38) }
    fn setresgid_ids(&mut self, _r: u32, _e: u32, _s: u32) -> Result<(), i32> { Err(38) }
    fn capget_v3(&self, _pid: i32) -> Result<[(u32, u32, u32); 2], i32> { Err(38) }
    fn capset_v3(&mut self, _data: [(u32, u32, u32); 2]) -> Result<(), i32> { Err(38) }
    /// Return the mountinfo ID and the boot-unique mount ID of the same open object.
    fn mount_ids_fd(&self, _fd: i32) -> Result<(u64, u64), i32> { Err(38) }
    fn mount_fs(
        &mut self,
        _source: Option<&[u8]>,
        _target: &[u8],
        _fstype: Option<&[u8]>,
        _flags: u64,
        _data: Option<&[u8]>,
    ) -> Result<(), i32> { Err(38) }
    fn mount_fs_pinned(
        &mut self,
        source: Option<&[u8]>,
        target_fd: i32,
        target_path: &[u8],
        fstype: Option<&[u8]>,
        flags: u64,
        data: Option<&[u8]>,
    ) -> Result<(), i32> {
        let _ = target_fd;
        self.mount_fs(source, target_path, fstype, flags, data)
    }
    fn klogctl_read_buf(&mut self, _syslog_type: i32, _buf: &mut [u8]) -> Result<usize, i32> { Err(38) }
    fn swapon_path(&mut self, _path: &[u8], _swapflags: i32) -> Result<(), i32> { Err(38) }
    fn unshare_flags(&mut self, _flags: i32) -> Result<(), i32> { Err(1) }
    fn xattr_list(&self, _path: &[u8], _follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> { Err(38) }
    fn xattr_get(&self, _path: &[u8], _name: &[u8], _follow_symlinks: bool) -> Result<Vec<u8>, i32> { Err(38) }
    fn xattr_set(
        &mut self,
        _path: &[u8],
        _name: &[u8],
        _value: &[u8],
        _flags: i32,
        _follow_symlinks: bool,
    ) -> Result<(), i32> { Err(38) }
    fn xattr_remove(
        &mut self,
        _path: &[u8],
        _name: &[u8],
        _follow_symlinks: bool,
    ) -> Result<(), i32> { Err(38) }
    fn fork_exec_capture(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
        capture_stdout: bool,
        suppress_stderr: bool,
    ) -> Result<(i32, Vec<u8>), i32> {
        if env_overrides.is_empty() {
            let (rc, out, _) = self.fork_exec_stdio(file, argv, None, None, capture_stdout, suppress_stderr, None)?;
            return Ok((rc, out));
        }
        let mut merged = self.env_vars();
        for &(k, v) in env_overrides {
            if let Some(slot) = merged.iter_mut().find(|(ek, _)| ek.as_slice() == k) {
                slot.1 = v.to_vec();
            } else {
                merged.push((k.to_vec(), v.to_vec()));
            }
        }
        let refs: Vec<(&[u8], &[u8])> = merged.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let (rc, out, _) = self.fork_exec_stdio(file, argv, Some(&refs), None, capture_stdout, suppress_stderr, None)?;
        Ok((rc, out))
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
        let _ = (file, argv, env_exact, stdin_data, capture_stdout, capture_stderr, cwd);
        Err(38)
    }
    fn pwrite_fd(&mut self, fd: i32, data: &[u8], offset: i64) -> Result<usize, i32> {
        let _ = (fd, data, offset);
        Err(38)
    }
    fn net_socket(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<i32, i32> {
        let _ = (domain, sock_type, protocol);
        Err(38)
    }
    fn net_set_reuseaddr(&mut self, fd: i32, enable: bool) -> Result<(), i32> {
        let _ = (fd, enable);
        Err(38)
    }
    fn net_set_timeout_ms(&mut self, fd: i32, recv_ms: u32, send_ms: u32) -> Result<(), i32> {
        let _ = (fd, recv_ms, send_ms);
        Err(38)
    }
    fn net_set_ttl_hops(&mut self, fd: i32, is_v6: bool, ttl: i32) -> Result<(), i32> {
        let _ = (fd, is_v6, ttl);
        Err(38)
    }
    fn net_bind_v4(&mut self, fd: i32, addr: SockAddrIn4) -> Result<u16, i32> {
        let _ = (fd, addr);
        Err(38)
    }
    fn net_bind_v6(&mut self, fd: i32, addr: SockAddrIn6) -> Result<u16, i32> {
        let _ = (fd, addr);
        Err(38)
    }
    fn net_connect_v4(&mut self, fd: i32, addr: SockAddrIn4, timeout_ms: u32) -> Result<(), i32> {
        let _ = (fd, addr, timeout_ms);
        Err(38)
    }
    fn net_connect_v6(&mut self, fd: i32, addr: SockAddrIn6, timeout_ms: u32) -> Result<(), i32> {
        let _ = (fd, addr, timeout_ms);
        Err(38)
    }
    fn net_listen(&mut self, fd: i32, backlog: i32) -> Result<(), i32> {
        let _ = (fd, backlog);
        Err(38)
    }
    fn net_accept(&mut self, fd: i32, timeout_ms: u32) -> Result<(i32, Vec<u8>, u16), i32> {
        let _ = (fd, timeout_ms);
        Err(38)
    }
    fn net_sendto_v4(
        &mut self,
        fd: i32,
        buf: &[u8],
        flags: i32,
        addr: SockAddrIn4,
    ) -> Result<usize, i32> {
        let _ = (fd, buf, flags, addr);
        Err(38)
    }
    fn net_sendto_v6(
        &mut self,
        fd: i32,
        buf: &[u8],
        flags: i32,
        addr: SockAddrIn6,
    ) -> Result<usize, i32> {
        let _ = (fd, buf, flags, addr);
        Err(38)
    }
    fn net_recvfrom(
        &mut self,
        fd: i32,
        buf: &mut [u8],
        flags: i32,
        timeout_ms: u32,
    ) -> Result<(usize, Vec<u8>, u16), i32> {
        let _ = (fd, buf, flags, timeout_ms);
        Err(38)
    }
    fn net_poll_fds(&mut self, fds: &mut [(i32, i16, i16)], timeout_ms: i32) -> Result<usize, i32> {
        let _ = (fds, timeout_ms);
        Err(38)
    }
    fn net_shutdown(&mut self, fd: i32, how: i32) -> Result<(), i32> {
        let _ = (fd, how);
        Err(38)
    }
    fn spawn_exec(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        stdin_devnull: bool,
    ) -> Result<i32, i32> {
        let _ = (file, argv, stdin_devnull);
        Err(38)
    }
    fn wait_any_child(&mut self, nohang: bool) -> Result<Option<(i32, TimeoutOutcome)>, i32> {
        let _ = nohang;
        Err(38)
    }
    fn ignore_sigpipe_checked(&mut self) -> bool {
        false
    }
    fn spawn_filter_pipe(
        &mut self,
        _shell_cmd: &[u8],
        _file_env: &[u8],
        _default_sigpipe: bool,
    ) -> Result<(i32, i32), i32> {
        Err(38)
    }
    fn wait_filter_child(&mut self, _pid: i32) -> Result<(bool, i32), i32> {
        Err(38)
    }
    /// Spawn a `/bin/sh -c <shell_cmd>` child for a coprocess or streaming pipe.
    /// Returns `(read_fd, write_fd, pid)` where `write_fd == -1` when `read_only_pipe` is true.
    fn spawn_coprocess(
        &mut self,
        _shell_cmd: &[u8],
        _env_exact: Option<&[(&[u8], &[u8])]>,
        _use_pty: bool,
        _read_only_pipe: bool,
    ) -> Result<(i32, i32, i32), i32> {
        Err(38)
    }
    /// Wait for `pid` and return its raw Unix wait status (`Ok(None)` if `nohang` and still running).
    fn wait_pid_status(&mut self, _pid: i32, _nohang: bool) -> Result<Option<i32>, i32> {
        Err(38)
    }
    fn dd_install_sigusr1(&mut self, _enable_sigusr1: bool) {}
    fn dd_take_sigusr1(&mut self) -> u32 {
        0
    }
    fn open_dd_input_flags(&mut self, path: &[u8], flags: u32) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 0, flags, 0, true, true)
    }
    fn open_dd_output_flags(&mut self, path: &[u8], flags: u32, try_rdwr: bool) -> Result<i32, i32> {
        if try_rdwr {
            if let Ok(fd) = self.openat_flags(AT_FDCWD, path, 2, flags, 0o666, true, true) {
                return Ok(fd);
            }
        }
        self.openat_flags(AT_FDCWD, path, 1, flags, 0o666, true, true)
    }
    fn dd_set_fd_flags(&mut self, _fd: i32, _flags: u32) -> Result<(), i32> {
        Ok(())
    }
    fn dd_clear_direct(&mut self, _fd: i32) -> Result<(), i32> {
        Ok(())
    }
    fn write_fd_partial(&mut self, fd: i32, data: &[u8]) -> Result<usize, i32> {
        self.write_fd(fd, data).map(|()| data.len())
    }
    fn get_nofile_cur(&self) -> u64 {
        1024
    }
    fn get_random_bytes(&self, buf: &mut [u8]) -> Result<(), i32> {
        let _ = buf;
        Err(38)
    }
    fn reset_sigchld_default(&mut self) {}
    fn create_sort_temp_file(&mut self, _dir: &[u8]) -> Result<(i32, Vec<u8>), i32> {
        Err(38)
    }
    fn spawn_sort_compressor(
        &mut self,
        _prog: &[u8],
        _temp_fd: i32,
        _decompress: bool,
    ) -> Result<(i32, i32), i32> {
        Err(38)
    }
    fn inotify_init(&mut self) -> Result<i32, i32> {
        Err(38)
    }
    fn inotify_add_watch(&mut self, _fd: i32, _path: &[u8], _mask: u32) -> Result<i32, i32> {
        Err(38)
    }
    fn inotify_rm_watch(&mut self, _fd: i32, _wd: i32) -> Result<(), i32> {
        Err(38)
    }
    fn inotify_read_events(&mut self, _fd: i32) -> Result<Vec<InotifyEvent>, i32> {
        Err(38)
    }
    fn poll_tail(
        &mut self,
        _inotify_fd: Option<i32>,
        _monitor_stdout: bool,
        _timeout_ms: i32,
    ) -> Result<(bool, bool), i32> {
        Ok((false, false))
    }
    fn open_tail_read(&mut self, path: &[u8], nonblocking: bool) -> Result<i32, i32> {
        self.openat_flags(AT_FDCWD, path, 0, if nonblocking { DD_O_NONBLOCK } else { 0 }, 0, true, true)
    }
    fn open_dir_at(&mut self, dirfd: i32, name: &[u8], nofollow: bool) -> Result<i32, i32> {
        let fl = DD_O_DIRECTORY | if nofollow { DD_O_NOFOLLOW } else { 0 };
        self.openat_flags(dirfd, name, 0, fl, 0, true, true)
    }
    fn read_dir_fd(&mut self, _fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        Err(38)
    }
    fn fstat_at(&self, dirfd: i32, name: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
        if dirfd == AT_FDCWD {
            self.stat(name, follow_symlinks)
        } else {
            Err(38)
        }
    }
    fn unlink_at(&mut self, dirfd: i32, name: &[u8], remove_dir: bool) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            if remove_dir {
                self.rmdir(name)
            } else {
                self.unlink(name)
            }
        } else {
            Err(38)
        }
    }
    fn euidaccess_at(&self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            self.euidaccess(name, mode)
        } else {
            Err(38)
        }
    }
    fn fchmod_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            self.chmod_path(name, mode)
        } else {
            Err(38)
        }
    }
    fn ficlone_fd(&mut self, _dst_fd: i32, _src_fd: i32) -> Result<(), i32> {
        Err(95)
    }
    fn fork_process(&mut self) -> Result<i32, i32> {
        Err(38)
    }
    fn read_dir_raw_with_ino(&self, path: &[u8]) -> Result<Vec<(u64, Vec<u8>, u8)>, i32> {
        let ents = self.read_dir(path)?;
        Ok(ents.into_iter().map(|(n, dt)| (0, n, dt)).collect())
    }
    fn open_path_cloexec(&self, path: &[u8]) -> Result<i32, i32> {
        let _ = path;
        Err(38)
    }
    fn landlock_apply(
        &mut self,
        handled_fs: u64,
        rules: &[(i32, u64)],
    ) -> Result<(), (&'static [u8], i32)> {
        let _ = (handled_fs, rules);
        Err((b"landlock_create_ruleset failed", 38))
    }
    fn seccomp_apply_filter(&mut self, bpf_insns: &[u8]) -> Result<(), (&'static [u8], i32)> {
        let _ = bpf_insns;
        Err((b"Seccomp non-functional", 38))
    }
    fn loop_ctl_get_free(&mut self) -> Result<i32, i32> {
        Err(38)
    }
    fn loop_attach_file(
        &mut self,
        loop_path: &[u8],
        file_path: &[u8],
        read_only: bool,
        offset: u64,
        sizelimit: u64,
        block_size: u32,
        partscan: bool,
        autoclear: bool,
    ) -> Result<(), i32> {
        let _ = (
            loop_path, file_path, read_only, offset, sizelimit, block_size, partscan, autoclear,
        );
        Err(38)
    }
    fn fchown_fd(&mut self, fd: i32, uid: Option<u32>, gid: Option<u32>) -> Result<(), i32> {
        let _ = (fd, uid, gid);
        Err(38)
    }
    fn open_at_nofollow(&mut self, dirfd: i32, name: &[u8], write: bool) -> Result<i32, i32> {
        self.openat_flags(dirfd, name, if write { 1 } else { 0 }, DD_O_NOFOLLOW, 0, true, true)
    }
    fn open_create_at_nofollow(
        &mut self,
        dirfd: i32,
        name: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        let fl = DD_O_CREAT | DD_O_NOFOLLOW | if trunc { DD_O_TRUNC } else { 0 } | if excl { DD_O_EXCL } else { 0 };
        self.openat_flags(dirfd, name, 1, fl, mode, true, true)
    }
    fn mkdir_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            return self.mkdir(name, mode);
        }
        Err(38)
    }
    fn symlink_at(&mut self, target: &[u8], dirfd: i32, linkname: &[u8]) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            return self.symlink(target, linkname);
        }
        Err(38)
    }
    fn link_at(
        &mut self,
        olddirfd: i32,
        oldname: &[u8],
        newdirfd: i32,
        newname: &[u8],
        follow: bool,
    ) -> Result<(), i32> {
        if olddirfd == AT_FDCWD && newdirfd == AT_FDCWD {
            return self.linkat_follow(oldname, newname, follow);
        }
        Err(38)
    }
    fn flock_exclusive(&mut self, _fd: i32) -> Result<(), i32> {
        Err(38)
    }
    fn flock_exclusive_nb(&mut self, _fd: i32) -> Result<(), i32> {
        Err(38)
    }
    fn is_at_secure(&self) -> bool {
        self.getuid() != self.geteuid() || self.getgid() != self.getegid()
    }
    fn fchown_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        follow: bool,
    ) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            return self.chown_path(name, uid, gid, follow);
        }
        Err(38)
    }
    fn rename_at(
        &mut self,
        olddirfd: i32,
        oldname: &[u8],
        newdirfd: i32,
        newname: &[u8],
    ) -> Result<(), i32> {
        self.rename_noreplace_at(olddirfd, oldname, newdirfd, newname, false)
    }
    fn rename_noreplace_at(
        &mut self,
        olddirfd: i32,
        oldname: &[u8],
        newdirfd: i32,
        newname: &[u8],
        noreplace: bool,
    ) -> Result<(), i32> {
        if olddirfd == AT_FDCWD && newdirfd == AT_FDCWD {
            return self.rename_noreplace(oldname, newname, noreplace);
        }
        Err(38)
    }
    fn mkfifo_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            return self.mkfifo(name, mode);
        }
        Err(38)
    }
    fn mknod_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        kind_and_mode: u32,
        dev: u64,
    ) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            return self.mknod(name, kind_and_mode, dev);
        }
        Err(38)
    }
    fn utimensat_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        times: Option<[(i64, i64); 2]>,
        no_deref: bool,
    ) -> Result<(), i32> {
        if dirfd == AT_FDCWD {
            return self.utimensat_path(None, Some(name), times, no_deref);
        }
        Err(38)
    }
    fn setsid(&mut self) -> Result<i32, i32> {
        Err(38)
    }
    fn replace_env_vars(&mut self, entries: Vec<(Vec<u8>, Vec<u8>)>) {
        let _ = entries;
    }
    fn close_fds_from(&mut self, min_fd: i32) -> Result<(), i32> {
        let _ = min_fd;
        Err(38)
    }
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
        let _ = (dirfd, path, dd_flags, write, rdwr, mode, resolve_flags);
        Err(38)
    }
}

/// Blanket-delegating wrapper trait: implement `inner_sys` / `inner_sys_mut` and
/// override only the specific `Sys` methods you need to customize.
///
/// Note: `impl<T: SysOverride> Sys for T` only delegates required `Sys` methods
/// (plus `fork_exec_stdio`) so that composite `Sys` defaults (`fstat_at`,
/// `open_at_nofollow`, `write_fd_partial`, `utimensat_at`, etc.) route through
/// `self`'s overrides and non-overridden defaults (`take_stderr_error`,
/// `seccomp_apply_filter`, `landlock_apply`, etc.) inherit `Sys`'s safe defaults.
#[allow(clippy::too_many_arguments)]
pub trait SysOverride {
    fn inner_sys(&self) -> &dyn Sys;
    fn inner_sys_mut(&mut self) -> &mut dyn Sys;
    fn is_tty(&self, fd: i32) -> bool { self.inner_sys().is_tty(fd) }
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner_sys().read_file(path) }
    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> { self.inner_sys().lstat_kind(path) }
    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { self.inner_sys_mut().read_stdin(buf) }
    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> { self.inner_sys().stat(path, follow_symlinks) }
    fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.inner_sys().fstat_fd(fd) }
    fn close_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner_sys_mut().close_fd(fd) }
    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner_sys_mut().open_file_read(path) }
    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> { self.inner_sys_mut().read_fd(fd, buf) }
    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> { self.inner_sys_mut().open_write_target(path, append) }
    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> { self.inner_sys_mut().write_fd(fd, data) }
    fn utimensat_path(&mut self, fd: Option<i32>, path: Option<&[u8]>, times: Option<[(i64, i64); 2]>, no_deref: bool) -> Result<(), i32> { self.inner_sys_mut().utimensat_path(fd, path, times, no_deref) }
    fn chdir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner_sys_mut().chdir(path) }
    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner_sys().euidaccess(path, mode) }
    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner_sys_mut().open_file_rdwr(path) }
    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> { self.inner_sys_mut().pread_fd(fd, buf, offset) }
    fn getpid(&self) -> i32 { self.inner_sys().getpid() }
    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> {
        if nonblock { self.inner_sys_mut().open_ro_flags(path, true) } else { self.open_file_read(path) }
    }
    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> { self.inner_sys().lseek_whence(fd, offset, whence) }
    fn fork_exec_stdio(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>, stdin_data: Option<&[u8]>, capture_stdout: bool, capture_stderr: bool, cwd: Option<&[u8]>) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
        self.inner_sys_mut().fork_exec_stdio(file, argv, env_exact, stdin_data, capture_stdout, capture_stderr, cwd)
    }
}

#[allow(clippy::too_many_arguments)]
impl<T: SysOverride> Sys for T {
    fn openat_flags(&mut self, dirfd: i32, path: &[u8], access: u8, dd_flags: u32, mode: u32, cloexec: bool, above_stdio: bool) -> Result<i32, i32> {
        if dirfd != AT_FDCWD {
            return Err(38);
        }
        if access == 0 && (dd_flags & !DD_O_NONBLOCK & !DD_O_NOFOLLOW) == 0 {
            if (dd_flags & DD_O_NOFOLLOW) != 0 {
                if matches!(SysOverride::lstat_kind(self, path), Ok(FileKind::Symlink)) {
                    return Err(40);
                }
                return match self.inner_sys_mut().openat_flags(
                    AT_FDCWD,
                    path,
                    access,
                    dd_flags,
                    mode,
                    cloexec,
                    above_stdio,
                ) {
                    Err(2) => SysOverride::open_ro_flags(self, path, (dd_flags & DD_O_NONBLOCK) != 0),
                    other => other,
                };
            }
            return SysOverride::open_ro_flags(self, path, (dd_flags & DD_O_NONBLOCK) != 0);
        }
        if access == 1
            && (dd_flags & DD_O_CREAT) != 0
            && (dd_flags & (DD_O_APPEND | DD_O_TRUNC)) != 0
            && (dd_flags & (DD_O_EXCL | DD_O_NOFOLLOW)) == 0
            && mode == 0o666
        {
            return SysOverride::open_write_target(self, path, (dd_flags & DD_O_APPEND) != 0);
        }
        if access == 2 && dd_flags == 0 {
            return SysOverride::open_file_rdwr(self, path);
        }
        self.inner_sys_mut().openat_flags(AT_FDCWD, path, access, dd_flags, mode, cloexec, above_stdio)
    }
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.inner_sys_mut().write_stdout(data) }
    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.inner_sys_mut().write_stderr(data) }
    fn flush_stdout(&mut self) -> Result<(), i32> { self.inner_sys_mut().flush_stdout() }
    fn is_tty(&self, fd: i32) -> bool { SysOverride::is_tty(self, fd) }
    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.inner_sys().tty_name(fd) }
    fn unlink(&mut self, path: &[u8]) -> Result<(), i32> { self.inner_sys_mut().unlink(path) }
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> { SysOverride::read_file(self, path) }
    fn geteuid(&self) -> u32 { self.inner_sys().geteuid() }
    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.inner_sys().env_vars() }
    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> { self.inner_sys().env_var(name) }
    fn uname(&self) -> Result<UtsName, i32> { self.inner_sys().uname() }
    fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> { self.inner_sys_mut().sethostname(name) }
    fn get_niceness(&self) -> Result<i32, i32> { self.inner_sys().get_niceness() }
    fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> { self.inner_sys_mut().set_niceness(niceval) }
    fn nproc(&self, all: bool) -> usize { self.inner_sys().nproc(all) }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner_sys().readlink(path) }
    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> { SysOverride::lstat_kind(self, path) }
    fn getcwd(&self) -> Result<Vec<u8>, i32> { self.inner_sys().getcwd() }
    fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> { self.inner_sys().nanosleep(secs, nsecs) }
    fn sync_all(&mut self) { self.inner_sys_mut().sync_all() }
    fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> { self.inner_sys_mut().sync_file(path, mode) }
    fn process_exists(&self, pid: i32) -> bool { self.inner_sys().process_exists(pid) }
    fn get_umask(&mut self) -> u32 { self.inner_sys_mut().get_umask() }
    fn get_umask_checked(&mut self) -> Result<u32, i32> { self.inner_sys_mut().get_umask_checked() }
    fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner_sys_mut().mkfifo(path, mode) }
    fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> { self.inner_sys_mut().mknod(path, kind_and_mode, dev) }
    fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner_sys_mut().lchmod(path, mode) }
    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { SysOverride::read_stdin(self, buf) }
    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> { SysOverride::stat(self, path, follow_symlinks) }
    fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> { self.inner_sys().statfs_namelen(path) }
    fn getuid(&self) -> u32 { self.inner_sys().getuid() }
    fn getgid(&self) -> u32 { self.inner_sys().getgid() }
    fn getegid(&self) -> u32 { self.inner_sys().getegid() }
    fn getgroups(&self) -> Result<Vec<u32>, i32> { self.inner_sys().getgroups() }
    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> { self.inner_sys_mut().getrandom(buf) }
    fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner_sys_mut().mkdir(path, mode) }
    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner_sys_mut().rmdir(path) }
    fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { SysOverride::fstat_fd(self, fd) }
    fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> { self.inner_sys_mut().ftruncate_fd(fd, size) }
    fn close_fd(&mut self, fd: i32) -> Result<(), i32> { SysOverride::close_fd(self, fd) }
    fn execvp_with_env(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])]) -> i32 { self.inner_sys_mut().execvp_with_env(file, argv, env_overrides) }
    fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> { self.inner_sys_mut().kill_signal(pid, sig) }
    fn ignore_signal(&mut self, sig: i32) { self.inner_sys_mut().ignore_signal(sig) }
    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> { SysOverride::open_file_read(self, path) }
    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> { SysOverride::read_fd(self, fd, buf) }
    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> { SysOverride::open_write_target(self, path, append) }
    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> { SysOverride::write_fd(self, fd, data) }
    fn utimensat_path(&mut self, fd: Option<i32>, path: Option<&[u8]>, times: Option<[(i64, i64); 2]>, no_deref: bool) -> Result<(), i32> { SysOverride::utimensat_path(self, fd, path, times, no_deref) }
    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.inner_sys().clock_realtime_timespec() }
    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.inner_sys().clock_boottime_timespec() }
    fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner_sys_mut().chroot_dir(path) }
    fn chdir(&mut self, path: &[u8]) -> Result<(), i32> { SysOverride::chdir(self, path) }
    fn setuid(&mut self, uid: u32) -> Result<(), i32> { self.inner_sys_mut().setuid(uid) }
    fn setgid(&mut self, gid: u32) -> Result<(), i32> { self.inner_sys_mut().setgid(gid) }
    fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> { self.inner_sys_mut().setgroups(gids) }
    fn stdout_is_append(&self) -> bool { self.inner_sys().stdout_is_append() }
    fn run_with_timeout(&mut self, command: &[u8], argv: &[&[u8]], timeout: Option<(u64, u32)>, kill_after: Option<(u64, u32)>, term_signal: i32, foreground: bool, verbose_term_msg: Option<&[u8]>, verbose_kill_msg: Option<&[u8]>) -> TimeoutOutcome { self.inner_sys_mut().run_with_timeout(command, argv, timeout, kill_after, term_signal, foreground, verbose_term_msg, verbose_kill_msg) }
    fn linkat_follow(&mut self, oldpath: &[u8], newpath: &[u8], follow_symlinks: bool) -> Result<(), i32> { self.inner_sys_mut().linkat_follow(oldpath, newpath, follow_symlinks) }
    fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> { self.inner_sys_mut().symlink(target, linkpath) }
    fn rename_noreplace(&mut self, oldpath: &[u8], newpath: &[u8], noreplace: bool) -> Result<(), i32> { self.inner_sys_mut().rename_noreplace(oldpath, newpath, noreplace) }
    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> { SysOverride::euidaccess(self, path, mode) }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner_sys().read_dir(path) }
    fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> { self.inner_sys_mut().open_shred_write(path, force) }
    fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> { self.inner_sys_mut().fsync_fd(fd, data_only) }
    fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32> { self.inner_sys().statfs_info(path) }
    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner_sys_mut().chmod_path(path, mode) }
    fn chown_path(&mut self, path: &[u8], uid: Option<u32>, gid: Option<u32>, deref: bool) -> Result<(), i32> { self.inner_sys_mut().chown_path(path, uid, gid, deref) }
    fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32> { self.inner_sys_mut().dup2_fd(oldfd, newfd) }
    fn cpu_avx_support(&self) -> (bool, bool) { self.inner_sys().cpu_avx_support() }
    fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> { self.inner_sys_mut().rename_exchange(oldpath, newpath) }
    fn execvp_env_full(&mut self, file: &[u8], argv: &[&[u8]], env_exact: &[(&[u8], &[u8])], default_sigs: &[i32], ignore_sigs: &[i32], block_sigs: &[i32]) -> i32 { self.inner_sys_mut().execvp_env_full(file, argv, env_exact, default_sigs, ignore_sigs, block_sigs) }
    fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.inner_sys().tcgetattr_fd(fd) }
    fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &TermiosState) -> Result<(), i32> { self.inner_sys_mut().tcsetattr_fd(fd, drain, state) }
    fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.inner_sys().tiocgwinsz_fd(fd) }
    fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> { self.inner_sys_mut().tiocswinsz_fd(fd, rows, cols) }
    fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> { self.inner_sys_mut().fadvise_fd(fd, offset, len, advice) }
    fn setsid_exec(&mut self, force_fork: bool, wait_child: bool, ctty: bool, file: &[u8], argv: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.inner_sys_mut().setsid_exec(force_fork, wait_child, ctty, file, argv) }
    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> { SysOverride::open_file_rdwr(self, path) }
    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> { SysOverride::pread_fd(self, fd, buf, offset) }
    fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> { self.inner_sys_mut().fchmod_fd(fd, mode) }
    fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32> { self.inner_sys_mut().pivot_root_paths(new_root, put_old) }
    fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> { self.inner_sys_mut().fsfreeze_fd(fd, freeze) }
    fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32> { self.inner_sys().getpriority_who(which, who) }
    fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32> { self.inner_sys().ioprio_get(which, who) }
    fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32> { self.inner_sys_mut().ioprio_set(which, who, ioprio) }
    fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> { self.inner_sys_mut().mount_move(src, target) }
    fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> { self.inner_sys_mut().umount_flags(target, flags) }
    fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.inner_sys_mut().cleanup_old_root_if_initramfs(cfd) }
    fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.inner_sys_mut().execv_direct(file, argv) }
    fn access_exec(&self, path: &[u8]) -> Result<(), i32> { self.inner_sys().access_exec(path) }
    fn getpid(&self) -> i32 { SysOverride::getpid(self) }
    fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> { self.inner_sys().sched_getaffinity_bytes(pid, mask) }
    fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> { self.inner_sys_mut().sched_setaffinity_bytes(pid, mask) }
    fn sched_getattr_pid(&self, pid: i32) -> Result<SchedUclampAttr, i32> { self.inner_sys().sched_getattr_pid(pid) }
    fn sched_setattr_pid(&mut self, pid: i32, attr: &SchedUclampAttr) -> Result<(), i32> { self.inner_sys_mut().sched_setattr_pid(pid, attr) }
    fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> { self.inner_sys().pidfd_open_pid(pid) }
    fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.inner_sys().fstatfs_type(fd) }
    fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> { self.inner_sys_mut().swapoff_path(path) }
    fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.inner_sys().blkdev_geometry(fd) }
    fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32> { self.inner_sys_mut().blkdev_discard_range(fd, act, start, len) }
    fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> { self.inner_sys_mut().ioctl_val(fd, req, val) }
    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> { SysOverride::open_ro_flags(self, path, nonblock) }
    fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, kind: u8, init_val: i64, noptr: bool) -> Result<u64, i32> { self.inner_sys_mut().blockdev_ioctl_typed(fd, ioc, kind, init_val, noptr) }
    fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.inner_sys().blkdev_get_size_bytes(fd) }
    fn acquire_file_lock(&mut self, fd: i32, use_fcntl_ofd: bool, op: i32, nonblock: bool, start: i64, len: i64, timeout: Option<(i64, i64)>) -> Result<(), i32> { self.inner_sys_mut().acquire_file_lock(fd, use_fcntl_ofd, op, nonblock, start, len, timeout) }
    fn fork_exec_wait_flock(&mut self, close_fd: Option<i32>, cmd: &[u8], argv: &[&[u8]], program_name: &[u8]) -> Result<i32, i32> { self.inner_sys_mut().fork_exec_wait_flock(close_fd, cmd, argv, program_name) }
    fn page_size(&self) -> usize { self.inner_sys().page_size() }
    fn fallocate_fd(&mut self, fd: i32, mode: i32, offset: i64, len: i64, posix_mode: bool) -> Result<(), i32> { self.inner_sys_mut().fallocate_fd(fd, mode, offset, len, posix_mode) }
    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> { SysOverride::lseek_whence(self, fd, offset, whence) }
    fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> { self.inner_sys().sched_get_prio_range(policy) }
    fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> { self.inner_sys().sched_getscheduler_pid(pid) }
    fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> { self.inner_sys_mut().sched_setscheduler_pid(pid, policy, prio) }
    fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> { self.inner_sys_mut().fitrim_ioctl(fd, start, len, minlen) }
    fn prlimit64_call(&mut self, pid: i32, resource: i32, new_lim: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.inner_sys_mut().prlimit64_call(pid, resource, new_lim) }
    fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> { self.inner_sys_mut().kill_sigqueue(pid, sig, value) }
    fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> { self.inner_sys_mut().pidfd_send_sig(pidfd, sig, value) }
    fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.inner_sys().clock_gettime_id(clock_id) }
    fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.inner_sys().clock_getres_id(clock_id) }
    fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> { self.inner_sys_mut().klogctl_call(syslog_type, level) }
    fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> { self.inner_sys_mut().setns_fd(fd, nstype) }
    fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner_sys_mut().fchdir_fd(fd) }
    fn fork_exec_wait_ns(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.inner_sys_mut().fork_exec_wait_ns(file, argv, env_exact) }
    fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> { self.inner_sys_mut().prctl_op(option, arg2, arg3, arg4, arg5) }
    fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.inner_sys().prctl_get_pdeathsig() }
    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner_sys().getresuid_ids() }
    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner_sys().getresgid_ids() }
    fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner_sys_mut().setresuid_ids(r, e, s) }
    fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner_sys_mut().setresgid_ids(r, e, s) }
    fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> { self.inner_sys().capget_v3(pid) }
    fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> { self.inner_sys_mut().capset_v3(data) }
    fn mount_fs(&mut self, source: Option<&[u8]>, target: &[u8], fstype: Option<&[u8]>, flags: u64, data: Option<&[u8]>) -> Result<(), i32> { self.inner_sys_mut().mount_fs(source, target, fstype, flags, data) }
    fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> { self.inner_sys_mut().klogctl_read_buf(syslog_type, buf) }
    fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> { self.inner_sys_mut().swapon_path(path, swapflags) }
    fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> { self.inner_sys_mut().unshare_flags(flags) }
    fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> { self.inner_sys().xattr_list(path, follow_symlinks) }
    fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> { self.inner_sys().xattr_get(path, name, follow_symlinks) }
    fn xattr_set(&mut self, path: &[u8], name: &[u8], value: &[u8], flags: i32, follow_symlinks: bool) -> Result<(), i32> { self.inner_sys_mut().xattr_set(path, name, value, flags, follow_symlinks) }
    fn xattr_remove(&mut self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<(), i32> { self.inner_sys_mut().xattr_remove(path, name, follow_symlinks) }
    fn flock_exclusive(&mut self, fd: i32) -> Result<(), i32> { self.inner_sys_mut().flock_exclusive(fd) }
    fn flock_exclusive_nb(&mut self, fd: i32) -> Result<(), i32> { self.inner_sys_mut().flock_exclusive_nb(fd) }
    fn fork_exec_stdio(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>, stdin_data: Option<&[u8]>, capture_stdout: bool, capture_stderr: bool, cwd: Option<&[u8]>) -> Result<(i32, Vec<u8>, Vec<u8>), i32> { SysOverride::fork_exec_stdio(self, file, argv, env_exact, stdin_data, capture_stdout, capture_stderr, cwd) }
    fn get_random_bytes(&self, buf: &mut [u8]) -> Result<(), i32> { self.inner_sys().get_random_bytes(buf) }
    fn net_socket(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<i32, i32> { self.inner_sys_mut().net_socket(domain, sock_type, protocol) }
    fn net_set_reuseaddr(&mut self, fd: i32, enable: bool) -> Result<(), i32> { self.inner_sys_mut().net_set_reuseaddr(fd, enable) }
    fn net_set_timeout_ms(&mut self, fd: i32, recv_ms: u32, send_ms: u32) -> Result<(), i32> { self.inner_sys_mut().net_set_timeout_ms(fd, recv_ms, send_ms) }
    fn net_set_ttl_hops(&mut self, fd: i32, is_v6: bool, ttl: i32) -> Result<(), i32> { self.inner_sys_mut().net_set_ttl_hops(fd, is_v6, ttl) }
    fn net_bind_v4(&mut self, fd: i32, addr: SockAddrIn4) -> Result<u16, i32> { self.inner_sys_mut().net_bind_v4(fd, addr) }
    fn net_bind_v6(&mut self, fd: i32, addr: SockAddrIn6) -> Result<u16, i32> { self.inner_sys_mut().net_bind_v6(fd, addr) }
    fn net_connect_v4(&mut self, fd: i32, addr: SockAddrIn4, timeout_ms: u32) -> Result<(), i32> { self.inner_sys_mut().net_connect_v4(fd, addr, timeout_ms) }
    fn net_connect_v6(&mut self, fd: i32, addr: SockAddrIn6, timeout_ms: u32) -> Result<(), i32> { self.inner_sys_mut().net_connect_v6(fd, addr, timeout_ms) }
    fn net_listen(&mut self, fd: i32, backlog: i32) -> Result<(), i32> { self.inner_sys_mut().net_listen(fd, backlog) }
    fn net_accept(&mut self, fd: i32, timeout_ms: u32) -> Result<(i32, Vec<u8>, u16), i32> { self.inner_sys_mut().net_accept(fd, timeout_ms) }
    fn net_sendto_v4(&mut self, fd: i32, buf: &[u8], flags: i32, addr: SockAddrIn4) -> Result<usize, i32> { self.inner_sys_mut().net_sendto_v4(fd, buf, flags, addr) }
    fn net_sendto_v6(&mut self, fd: i32, buf: &[u8], flags: i32, addr: SockAddrIn6) -> Result<usize, i32> { self.inner_sys_mut().net_sendto_v6(fd, buf, flags, addr) }
    fn net_recvfrom(&mut self, fd: i32, buf: &mut [u8], flags: i32, timeout_ms: u32) -> Result<(usize, Vec<u8>, u16), i32> { self.inner_sys_mut().net_recvfrom(fd, buf, flags, timeout_ms) }
    fn net_poll_fds(&mut self, fds: &mut [(i32, i16, i16)], timeout_ms: i32) -> Result<usize, i32> { self.inner_sys_mut().net_poll_fds(fds, timeout_ms) }
    fn net_shutdown(&mut self, fd: i32, how: i32) -> Result<(), i32> { self.inner_sys_mut().net_shutdown(fd, how) }
}

pub const AT_FDCWD: i32 = -100;

pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;


#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub type OsSys = linux_x86_64::LinuxX86_64Sys;

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub type OsSys = unix_std::UnixStdSys;

pub const DD_O_APPEND: u32 = 1 << 0;
pub const DD_O_DIRECT: u32 = 1 << 1;
pub const DD_O_DIRECTORY: u32 = 1 << 2;
pub const DD_O_DSYNC: u32 = 1 << 3;
pub const DD_O_NOATIME: u32 = 1 << 4;
pub const DD_O_NOCTTY: u32 = 1 << 5;
pub const DD_O_NOFOLLOW: u32 = 1 << 6;
pub const DD_O_NONBLOCK: u32 = 1 << 7;
pub const DD_O_SYNC: u32 = 1 << 8;
pub const DD_O_CREAT: u32 = 1 << 9;
pub const DD_O_EXCL: u32 = 1 << 10;
pub const DD_O_TRUNC: u32 = 1 << 11;

pub const IN_ACCESS: u32 = 0x0000_0001;
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
pub const IN_UNMOUNT: u32 = 0x0000_2000;
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const IN_IGNORED: u32 = 0x0000_8000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: Vec<u8>,
}

pub struct AlignedBuf {
    raw: Vec<u8>,
    offset: usize,
    len: usize,
}

impl AlignedBuf {
    pub fn try_new(len: usize, align: usize) -> Option<Self> {
        let a = if align.is_power_of_two() && align > 0 { align } else { 1 };
        let cap = len.checked_add(a - 1)?;
        let mut raw = Vec::new();
        raw.try_reserve_exact(cap).ok()?;
        raw.resize(cap, 0);
        let addr = raw.as_ptr() as usize;
        let offset = (a - (addr & (a - 1))) & (a - 1);
        Some(Self { raw, offset, len })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.raw[self.offset..self.offset + self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.raw[self.offset..self.offset + self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

pub fn promote_exit_on_stderr_error(applet: &[u8], code: i32, sys: &mut dyn Sys) -> i32 {
    if sys.take_stderr_error() && code == 0 {
        match applet {
            b"sort" | b"tty" | b"expr" | b"printenv" => 2,
            b"nice" | b"nohup" | b"env" | b"stdbuf" | b"timeout" | b"chroot" => 125,
            _ => 1,
        }
    } else {
        code
    }
}

/// Restore the caller's SIGPIPE disposition after hosted Rust startup.
#[cfg(all(not(feature = "freestanding"), target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn reset_sigpipe() -> Result<(), i32> {
    linux_abi::restore_hosted_sigpipe()
}

#[cfg(test)]
mod sys_override_tests {
    use super::*;
    use alloc::vec;

    struct VirtualOverlayTestSys {
        inner: mock::MockSys,
        writes: Vec<(i32, Vec<u8>)>,
        touched: Vec<Vec<u8>>,
    }

    impl VirtualOverlayTestSys {
        fn new() -> Self {
            Self {
                inner: mock::MockSys::default(),
                writes: Vec::new(),
                touched: Vec::new(),
            }
        }
    }

    impl SysOverride for VirtualOverlayTestSys {
        fn inner_sys(&self) -> &dyn Sys {
            &self.inner
        }
        fn inner_sys_mut(&mut self) -> &mut dyn Sys {
            &mut self.inner
        }
        fn stat(&self, path: &[u8], _follow_symlinks: bool) -> Result<FileStat, i32> {
            if path == b"/virtual" {
                return Ok(FileStat {
                    ino: 999,
                    mode: 0o100644,
                    size: 42,
                    ..FileStat::default()
                });
            }
            self.inner.stat(path, _follow_symlinks)
        }
        fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> {
            if path == b"/virtual" {
                return Ok(());
            }
            self.inner.euidaccess(path, mode)
        }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
            if path == b"/virtual" {
                return Ok(90_001);
            }
            self.inner.open_file_read(path)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            if fd == 90_001 {
                self.writes.push((fd, data.to_vec()));
                return Ok(());
            }
            self.inner.write_fd(fd, data)
        }
        fn utimensat_path(
            &mut self,
            fd: Option<i32>,
            path: Option<&[u8]>,
            times: Option<[(i64, i64); 2]>,
            no_deref: bool,
        ) -> Result<(), i32> {
            if path == Some(b"/virtual".as_slice()) {
                self.touched.push(b"/virtual".to_vec());
                return Ok(());
            }
            self.inner.utimensat_path(fd, path, times, no_deref)
        }
    }

    #[test]
    fn sys_override_routes_composite_defaults_through_self() {
        let mut sys = VirtualOverlayTestSys::new();

        // Composite defaults on trait Sys must dispatch to VirtualOverlayTestSys overrides,
        // NOT bypass them directly to self.inner.
        let st = sys.fstat_at(AT_FDCWD, b"/virtual", true).expect("fstat_at must hit override");
        assert_eq!(st.ino, 999);
        assert_eq!(st.size, 42);

        assert_eq!(sys.euidaccess_at(AT_FDCWD, b"/virtual", 4), Ok(()));
        assert_eq!(sys.open_at_nofollow(AT_FDCWD, b"/virtual", false), Ok(90_001));
        sys.inner.symlinks.insert(b"/sym".to_vec(), b"/virtual".to_vec());
        assert_eq!(sys.open_at_nofollow(AT_FDCWD, b"/sym", false), Err(40));
        assert_eq!(sys.open_tail_read(b"/virtual", false), Ok(90_001));
        assert_eq!(sys.write_fd_partial(90_001, b"abc"), Ok(3));
        assert_eq!(sys.writes, vec![(90_001, b"abc".to_vec())]);
        assert_eq!(sys.utimensat_at(AT_FDCWD, b"/virtual", None, false), Ok(()));
        assert_eq!(sys.touched, vec![b"/virtual".to_vec()]);
    }

    #[test]
    fn sys_override_inherits_safe_defaults_without_leaking_to_inner() {
        let mut sys = VirtualOverlayTestSys::new();
        sys.inner.env.push((b"KEEP".to_vec(), b"1".to_vec()));

        // Non-overridden defaulted methods must inherit trait Sys defaults (ENOSYS / no-op / false)
        // rather than forwarding into inner (which could leak virtual fds or mutate parent state).
        assert!(!sys.take_stderr_error());
        assert_eq!(sys.landlock_apply(1, &[]).unwrap_err().1, 38);
        assert!(sys.inner.landlock_rules_applied.is_empty());

        assert_eq!(sys.seccomp_apply_filter(&[0u8; 8]).unwrap_err().1, 38);
        assert!(sys.inner.seccomp_filters_applied.is_empty());

        assert_eq!(sys.close_fds_from(3), Err(38));
        assert_eq!(sys.inner.closed_fds_from, None);

        sys.replace_env_vars(vec![(b"CLOBBER".to_vec(), b"1".to_vec())]);
        assert_eq!(sys.inner.env, vec![(b"KEEP".to_vec(), b"1".to_vec())]);
    }
}
