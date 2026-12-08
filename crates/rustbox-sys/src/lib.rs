// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg_attr(feature = "freestanding", no_std)]

extern crate alloc;

use alloc::vec::Vec;

#[cfg(all(feature = "freestanding", target_os = "linux", target_arch = "x86_64"))]
pub mod freestanding;

pub mod mock;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64;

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetlinkRoute {
    pub family: u8,
    pub dst_len: u8,
    pub table: u32,
    pub protocol: u8,
    pub scope: u8,
    pub rtm_type: u8,
    pub flags: u32,
    pub dst: Vec<u8>,
    pub gateway: Vec<u8>,
    pub prefsrc: Vec<u8>,
    pub dev: Vec<u8>,
    pub metric: Option<u32>,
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
pub struct FloppyParam {
    pub size: u32,
    pub sect: u32,
    pub head: u32,
    pub track: u32,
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
pub struct BlkZoneInfo {
    pub start: u64,
    pub len: u64,
    pub wp: u64,
    pub zone_type: u8,
    pub cond: u8,
    pub non_seq: u8,
    pub reset: u8,
    pub capacity: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtcDateTime {
    pub sec: i32,
    pub min: i32,
    pub hour: i32,
    pub mday: i32,
    pub mon: i32,
    pub year: i32,
    pub wday: i32,
    pub yday: i32,
    pub isdst: i32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtcWkalm {
    pub enabled: u8,
    pub pending: u8,
    pub time: RtcDateTime,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WatchdogDevInfo {
    pub options: u32,
    pub firmware_version: u32,
    pub identity: [u8; 32],
    pub status: Option<i32>,
    pub bootstatus: Option<i32>,
    pub timeout: Option<i32>,
    pub pretimeout: Option<i32>,
    pub timeleft: Option<i32>,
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FiemapExtent {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    pub flags: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfaceInfo {
    pub name: Vec<u8>,
    pub index: i32,
    pub flags: i16,
    pub mtu: i32,
    pub hwaddr: [u8; 6],
    pub ipv4: Option<[u8; 4]>,
    pub netmask: Option<[u8; 4]>,
    pub broadcast: Option<[u8; 4]>,
}

/// Quarantined OS boundary trait consumed by `rustbox-applets`.
pub trait Sys {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32>;
    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32>;
    fn take_stderr_error(&mut self) -> bool {
        false
    }
    fn flush_stdout(&mut self) -> Result<(), i32>;
    fn is_tty(&self, fd: i32) -> bool;
    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32>;
    fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32>;
    fn unlink(&mut self, path: &[u8]) -> Result<(), i32>;
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32>;
    fn geteuid(&self) -> u32;
    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)>;
    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>>;

    fn uname(&self) -> Result<UtsName, i32>;
    fn sethostname(&mut self, name: &[u8]) -> Result<(), i32>;
    fn get_niceness(&self) -> Result<i32, i32>;
    fn set_niceness(&mut self, niceval: i32) -> Result<(), i32>;
    fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32;
    fn nproc(&self, all: bool) -> usize;
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32>;
    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32>;
    fn getcwd(&self) -> Result<Vec<u8>, i32>;
    fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32>;
    fn sync_all(&mut self);
    fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)>;
    fn clock_realtime_sec(&self) -> Result<i64, i32>;
    fn process_exists(&self, pid: i32) -> bool;
    fn get_umask(&mut self) -> u32;
    fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32>;
    fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32>;
    fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32>;

    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32>;
    fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32>;
    fn getuid(&self) -> u32;
    fn getgid(&self) -> u32;
    fn getegid(&self) -> u32;
    fn getgroups(&self) -> Result<Vec<u32>, i32>;
    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32>;
    fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32>;
    fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32>;
    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32>;
    fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32>;
    fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32>;
    fn lseek_end(&self, fd: i32) -> Result<i64, i32>;
    fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32>;
    fn close_fd(&mut self, fd: i32) -> Result<(), i32>;
    fn execvp_with_env(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
    ) -> i32;
    fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32>;
    fn ignore_signal(&mut self, sig: i32);
    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32>;
    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32>;
    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32>;
    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32>;
    fn utimensat_path(
        &mut self,
        fd: Option<i32>,
        path: Option<&[u8]>,
        times: Option<[(i64, i64); 2]>,
        no_deref: bool,
    ) -> Result<(), i32>;
    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32>;
    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32>;
    fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32>;
    fn chdir(&mut self, path: &[u8]) -> Result<(), i32>;
    fn setuid(&mut self, uid: u32) -> Result<(), i32>;
    fn setgid(&mut self, gid: u32) -> Result<(), i32>;
    fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32>;
    fn lseek_cur(&self, fd: i32) -> Result<i64, i32>;
    fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32>;
    fn stdout_is_append(&self) -> bool;
    #[allow(clippy::too_many_arguments)]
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
    fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32>;
    fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32>;
    fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32>;
    fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32>;
    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32>;
    fn open_dd_output(
        &mut self,
        path: &[u8],
        creat: bool,
        excl: bool,
        trunc: bool,
        append: bool,
    ) -> Result<i32, i32>;
    fn run_filter_pipe(&mut self, shell_cmd: &[u8], file_env: &[u8], input: &[u8]) -> Result<i32, i32>;
    fn chown_path(
        &mut self,
        path: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        deref: bool,
    ) -> Result<(), i32>;
    fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32>;
    fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32>;
    fn cpu_avx_support(&self) -> (bool, bool);
    fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32>;
    fn open_create_mode(
        &mut self,
        path: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32>;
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
    fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32>;
    fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &TermiosState) -> Result<(), i32>;
    fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32>;
    fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32>;
    fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32>;
    fn reboot_cad(&mut self, hard: bool) -> Result<(), i32>;
    fn reboot_action(&mut self, cmd: u32) -> Result<(), i32> {
        let _ = cmd;
        Err(38)
    }
    fn setpgid_self(&mut self, foreground: bool) -> Result<(), (&'static [u8], i32)>;
    fn setsid_exec(
        &mut self,
        force_fork: bool,
        wait_child: bool,
        ctty: bool,
        file: &[u8],
        argv: &[&[u8]],
    ) -> Result<i32, (&'static [u8], i32)>;
    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32>;
    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32>;
    fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32>;
    fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32>;
    fn blkpg_part(
        &mut self,
        fd: i32,
        op: i32,
        pno: i32,
        start_bytes: i64,
        length_bytes: i64,
    ) -> Result<(), i32>;
    fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32>;
    fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32>;
    fn setpriority_who(&mut self, which: i32, who: u32, prio: i32) -> Result<(), i32>;
    fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32>;
    fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32>;
    fn copy_file_range_fd(
        &mut self,
        fd_in: i32,
        off_in: &mut i64,
        fd_out: i32,
        off_out: &mut i64,
        len: usize,
    ) -> Result<usize, i32>;
    fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32>;
    fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32>;
    fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32>;
    fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32;
    fn access_exec(&self, path: &[u8]) -> Result<(), i32>;
    fn raw_ioctl(
        &mut self,
        fd: i32,
        set: bool,
        raw_minor: i32,
        block_major: u64,
        block_minor: u64,
    ) -> Result<(u64, u64), i32>;
    fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32>;
    fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32>;
    fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32>;
    fn getpid(&self) -> i32;
    fn getppid(&self) -> i32 {
        0
    }
    fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32>;
    fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32>;
    fn sched_getattr_pid(&self, pid: i32) -> Result<SchedUclampAttr, i32>;
    fn sched_setattr_pid(&mut self, pid: i32, attr: &SchedUclampAttr) -> Result<(), i32>;
    fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32>;
    fn fstatfs_type(&self, fd: i32) -> Result<u64, i32>;
    fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32>;
    fn timerfd_open_monotonic(&mut self, sec: i64, nsec: i64)
        -> Result<i32, (&'static [u8], i32)>;
    fn epoll_create_cloexec(&mut self) -> Result<i32, i32>;
    fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32>;
    fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32>;
    fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32>;
    fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32>;
    fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32>;
    fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32>;
    fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32>;
    fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32>;
    fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32>;
    fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32>;
    fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32>;
    fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32>;
    fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)>;
    fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32>;
    fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32>;
    fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32>;
    fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32>;
    fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32>;
    fn acquire_pwd_lock(&mut self) -> Result<i32, i32>;
    fn run_editor_wait(&mut self, editor: &[u8], argv0: &[u8], file_arg: &[u8]) -> Result<i32, i32>;
    fn run_pty_replay(
        &mut self,
        shell: &[u8],
        command: Option<&[u8]>,
        echo: bool,
        steps: &[(u64, u32, Vec<u8>)],
    ) -> Result<i32, (&'static [u8], i32)>;
    fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32>;
    fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32>;
    fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32>;
    fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32>;
    fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32>;
    fn blkpr_ioctl(
        &mut self,
        fd: i32,
        cmd_id: u8,
        key: u64,
        oldkey: u64,
        pr_type: u32,
        flags: u32,
    ) -> Result<i32, i32>;
    #[allow(clippy::too_many_arguments)]
    fn ldattach_run(
        &mut self,
        dev: &[u8],
        ldisc: i32,
        speed: i32,
        bits: u8,
        parity: u8,
        stop: u8,
        set_iflag: u32,
        clr_iflag: u32,
        intro: Option<&[u8]>,
        pause_secs: u32,
        gsm_mtu: u32,
        debug: bool,
        prog_name: &[u8],
    ) -> Result<(), (u8, i32)>;
    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32>;
    fn blockdev_ioctl_typed(
        &mut self,
        fd: i32,
        ioc: u64,
        kind: u8,
        init_val: i64,
        noptr: bool,
    ) -> Result<u64, i32>;
    fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32>;
    fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32>;
    #[allow(clippy::too_many_arguments)]
    fn acquire_file_lock(
        &mut self,
        fd: i32,
        use_fcntl_ofd: bool,
        op: i32,
        nonblock: bool,
        start: i64,
        len: i64,
        timeout: Option<(i64, i64)>,
    ) -> Result<(), i32>;
    fn fork_exec_wait_flock(
        &mut self,
        close_fd: Option<i32>,
        cmd: &[u8],
        argv: &[&[u8]],
        program_name: &[u8],
    ) -> Result<i32, i32>;
    fn page_size(&self) -> usize;
    fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32>;
    fn fallocate_fd(
        &mut self,
        fd: i32,
        mode: i32,
        offset: i64,
        len: i64,
        posix_mode: bool,
    ) -> Result<(), i32>;
    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32>;
    fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32>;
    fn mincore_resident_pages(
        &self,
        fd: i32,
        file_size: u64,
        page_size: usize,
    ) -> Result<u64, (u8, i32)>;
    fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32>;
    fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)>;
    fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32>;
    fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)>;
    fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32>;
    fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32>;
    fn blkzone_report_ioctl(&self, fd: i32, sector: u64, nr_zones: u32)
        -> Result<Vec<BlkZoneInfo>, i32>;
    fn blkzone_range_ioctl(
        &mut self,
        fd: i32,
        op_cmd: u8,
        sector: u64,
        nr_sectors: u64,
    ) -> Result<(), i32>;
    fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32>;
    fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32>;
    fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32>;
    fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32>;
    fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32>;
    fn prlimit64_call(
        &mut self,
        pid: i32,
        resource: i32,
        new_lim: Option<(u64, u64)>,
    ) -> Result<(u64, u64), i32>;
    fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32>;
    fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32>;
    fn rtc_wkalm_set(&mut self, fd: i32, enabled: bool, dt: &RtcDateTime) -> Result<(), i32>;
    fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, aie_on: bool) -> Result<(), i32>;
    fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)>;
    fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32>;
    fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32>;
    fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32>;
    fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32>;
    fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32>;
    fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32>;
    fn enosys_environ_addr(&self) -> u64;
    fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32);
    fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32>;
    fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32>;
    fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32>;
    fn unix_stream_call_uuidd(
        &mut self,
        socket_path: &[u8],
        req: &[u8],
        max_reply: usize,
    ) -> Result<Vec<u8>, (&'static [u8], i32)>;
    fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32>;
    fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32>;
    fn unix_socket_connect(&mut self, socket_path: &[u8], sock_mode: u8) -> Result<i32, i32>;
    fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32>;
    fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32>;
    fn fork_exec_wait_ns(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: Option<&[(&[u8], &[u8])]>,
    ) -> Result<i32, (u8, i32)>;
    fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32>;
    fn prctl_get_pdeathsig(&self) -> Result<i32, i32>;
    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32>;
    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32>;
    fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32>;
    fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32>;
    fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32>;
    fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32>;
    fn mount_fs(
        &mut self,
        source: Option<&[u8]>,
        target: &[u8],
        fstype: Option<&[u8]>,
        flags: u64,
        data: Option<&[u8]>,
    ) -> Result<(), i32>;

    #[allow(clippy::too_many_arguments)]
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
    fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32>;
    fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32>;
    fn unshare_flags(&mut self, flags: i32) -> Result<(), i32>;
    #[allow(clippy::too_many_arguments)]
    fn run_pty_script(
        &mut self,
        shell: &[u8],
        command: Option<&[u8]>,
        exec_argv: Option<&[&[u8]]>,
        echo: bool,
        out_fd: Option<i32>,
        max_bytes: Option<u64>,
        flush: bool,
    ) -> Result<(i32, bool), (&'static [u8], i32)>;
    fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32>;
    fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32>;
    fn xattr_set(
        &mut self,
        path: &[u8],
        name: &[u8],
        value: &[u8],
        flags: i32,
        follow_symlinks: bool,
    ) -> Result<(), i32>;
    fn xattr_remove(
        &mut self,
        path: &[u8],
        name: &[u8],
        follow_symlinks: bool,
    ) -> Result<(), i32>;

    fn netlink_dump_routes(&self, family: u8) -> Result<Vec<NetlinkRoute>, i32>;

    fn fork_exec_capture(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
        capture_stdout: bool,
        suppress_stderr: bool,
    ) -> Result<(i32, Vec<u8>), i32>;

    #[allow(clippy::too_many_arguments)]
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
        let _ = (env_exact, stdin_data, capture_stderr, cwd);
        let (rc, out) = self.fork_exec_capture(file, argv, &[], capture_stdout, false)?;
        Ok((rc, out, Vec::new()))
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

    fn net_bind_unix(&mut self, fd: i32, path: &[u8]) -> Result<(), i32> {
        let _ = (fd, path);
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

    fn netlink_talk(&mut self, protocol: i32, req: &[u8]) -> Result<Vec<u8>, i32> {
        let _ = (protocol, req);
        Err(38)
    }

    fn net_list_ifaces(&self) -> Result<Vec<IfaceInfo>, i32> {
        Err(38)
    }

    fn net_configure_iface(
        &mut self,
        name: &[u8],
        set_flags: Option<(i16, i16)>,
        set_mtu: Option<i32>,
        set_ipv4: Option<[u8; 4]>,
        set_netmask: Option<[u8; 4]>,
    ) -> Result<(), i32> {
        let _ = (name, set_flags, set_mtu, set_ipv4, set_netmask);
        Err(38)
    }

    fn fs_ioc_getflags(&self, fd: i32) -> Result<u32, i32> {
        let _ = fd;
        Err(38)
    }

    fn fs_ioc_setflags(&mut self, fd: i32, flags: u32) -> Result<(), i32> {
        let _ = (fd, flags);
        Err(38)
    }

    fn fs_ioc_fiemap(
        &self,
        fd: i32,
        start: u64,
        length: u64,
        max_extents: usize,
    ) -> Result<Vec<FiemapExtent>, i32> {
        let _ = (fd, start, length, max_extents);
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

    fn open_dd_input_flags(&mut self, _path: &[u8], _flags: u32) -> Result<i32, i32> {
        Err(38)
    }

    fn open_dd_output_flags(
        &mut self,
        _path: &[u8],
        _flags: u32,
        _try_rdwr: bool,
    ) -> Result<i32, i32> {
        Err(38)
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

    fn open_tail_read(&mut self, path: &[u8], _nonblocking: bool) -> Result<i32, i32> {
        self.open_file_read(path)
    }

    fn open_dir_at(&mut self, _dirfd: i32, _name: &[u8], _nofollow: bool) -> Result<i32, i32> {
        Err(38)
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

    #[allow(clippy::too_many_arguments)]
    fn run_pty_script_ext(
        &mut self,
        shell: &[u8],
        command: Option<&[u8]>,
        exec_argv: Option<&[&[u8]]>,
        echo: bool,
        out_fd: Option<i32>,
        in_fd: Option<i32>,
        timing_fd: Option<i32>,
        timing_multi: bool,
        max_bytes: Option<u64>,
        flush: bool,
    ) -> Result<(i32, bool), (&'static [u8], i32)> {
        let _ = (in_fd, timing_fd, timing_multi);
        self.run_pty_script(shell, command, exec_argv, echo, out_fd, max_bytes, flush)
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

    #[allow(clippy::too_many_arguments)]
    fn uuidd_serve_daemon(
        &mut self,
        socket_path: &[u8],
        pidfile_path: Option<&[u8]>,
        timeout_secs: u32,
        daemonize: bool,
        quiet: bool,
        debug: bool,
    ) -> Result<(), (&'static [u8], i32)> {
        let _ = (socket_path, pidfile_path, timeout_secs, daemonize, quiet, debug);
        Err((b"uuidd daemon", 38))
    }

    fn init_module(&mut self, image: &[u8], params: &[u8]) -> Result<(), i32> {
        let _ = (image, params);
        Err(38)
    }

    fn delete_module(&mut self, name: &[u8], flags: u32) -> Result<(), i32> {
        let _ = (name, flags);
        Err(38)
    }

    fn loop_ctl_get_free(&mut self) -> Result<i32, i32> {
        Err(38)
    }

    #[allow(clippy::too_many_arguments)]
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

    fn spawn_pty_session(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
        rows: u16,
        cols: u16,
    ) -> Result<(i32, i32), i32> {
        let _ = (file, argv, env_overrides, rows, cols);
        Err(38)
    }

    fn daemonize_detach(&mut self) -> Result<(), i32> {
        Err(38)
    }

    fn set_fd_nonblock(&mut self, fd: i32, nonblock: bool) -> Result<(), i32> {
        let _ = (fd, nonblock);
        Err(38)
    }

    fn fchown_fd(&mut self, fd: i32, uid: Option<u32>, gid: Option<u32>) -> Result<(), i32> {
        let _ = (fd, uid, gid);
        Err(38)
    }

    fn open_at_nofollow(&mut self, dirfd: i32, name: &[u8], write: bool) -> Result<i32, i32> {
        if dirfd == AT_FDCWD && !write {
            return self.open_file_read(name);
        }
        if dirfd == AT_FDCWD && write {
            return self.open_wr_only_existing(name);
        }
        Err(38)
    }

    fn open_create_at_nofollow(
        &mut self,
        dirfd: i32,
        name: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        if dirfd == AT_FDCWD {
            return self.open_create_mode(name, mode, trunc, excl);
        }
        Err(38)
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

    fn flock_exclusive(&mut self, fd: i32) -> Result<(), i32> {
        let _ = fd;
        Ok(())
    }

    fn pipe_cloexec(&mut self) -> Result<(i32, i32), i32> {
        Err(38)
    }

    fn dup_cloexec(&mut self, oldfd: i32) -> Result<i32, i32> {
        let _ = oldfd;
        Err(38)
    }

    fn exit_process(&mut self, status: i32) -> Result<(), i32> {
        let _ = status;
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
        if olddirfd == AT_FDCWD && newdirfd == AT_FDCWD {
            return self.rename_noreplace(oldname, newname, false);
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

    fn unix_peer_uid(&self, fd: i32) -> Result<u32, i32> {
        let _ = fd;
        Err(38)
    }

    fn open_tty_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        write: bool,
        nonblock: bool,
    ) -> Result<i32, i32> {
        let _ = nonblock;
        self.open_at_nofollow(dirfd, name, write)
    }

    fn setsid(&mut self) -> Result<i32, i32> {
        Err(38)
    }

    fn vhangup(&mut self) -> Result<(), i32> {
        Err(38)
    }

    fn tiocsctty(&mut self, fd: i32, steal: bool) -> Result<(), i32> {
        let _ = (fd, steal);
        Err(38)
    }

    fn unset_env_var(&mut self, name: &[u8]) {
        let _ = name;
    }

    fn set_env_var(&mut self, name: &[u8], val: &[u8]) {
        let _ = (name, val);
    }

    fn replace_env_vars(&mut self, entries: Vec<(Vec<u8>, Vec<u8>)>) {
        let _ = entries;
    }

    fn close_fds_from(&mut self, min_fd: i32) -> Result<(), i32> {
        let _ = min_fd;
        Err(38)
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
        let _ = (dirfd, path, dd_flags, write, rdwr, mode, resolve_flags);
        Err(38)
    }
}

pub const AT_FDCWD: i32 = -100;

pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;

pub const LINUX_REBOOT_CMD_RESTART: u32 = 0x0123_4567;
pub const LINUX_REBOOT_CMD_HALT: u32 = 0xcdef_0123;
pub const LINUX_REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;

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

/// Restore default SIGPIPE disposition before executing any applet.
pub fn reset_sigpipe() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    linux_x86_64::reset_sigpipe();
}
