// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::*;

pub type nlink_t = u64;
#[repr(C)]
#[repr(align(16))]
#[derive(Clone, Copy, Debug)]
pub struct max_align_t {
    priv_: [f64; 4],
}
#[cfg(target_env = "gnu")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct pthread_attr_t {
    __size: [u64; 7],
}
pub const O_DIRECT: c_int = 0x4000;
pub const O_DIRECTORY: c_int = 0x10000;
pub const O_NOFOLLOW: c_int = 0x20000;
pub const SYS_brk: c_long = 12;
pub const SYS_capget: c_long = 125;
pub const SYS_capset: c_long = 126;
pub const SYS_clock_gettime: c_long = 228;
pub const SYS_clone: c_long = 56;
pub const SYS_close: c_long = 3;
pub const SYS_copy_file_range: c_long = 326;
pub const SYS_delete_module: c_long = 176;
pub const SYS_dup3: c_long = 292;
pub const SYS_execveat: c_long = 322;
pub const SYS_exit: c_long = 60;
pub const SYS_exit_group: c_long = 231;
pub const SYS_fadvise64: c_long = 221;
pub const SYS_fallocate: c_long = 285;
pub const SYS_fchmod: c_long = 91;
pub const SYS_fchown: c_long = 93;
pub const SYS_fchownat: c_long = 260;
pub const SYS_fcntl: c_long = 72;
pub const SYS_fdatasync: c_long = 75;
pub const SYS_fgetxattr: c_long = 193;
pub const SYS_finit_module: c_long = 313;
pub const SYS_flistxattr: c_long = 196;
pub const SYS_flock: c_long = 73;
pub const SYS_fremovexattr: c_long = 199;
pub const SYS_fsetxattr: c_long = 190;
pub const SYS_fstat: c_long = 5;
pub const SYS_fstatfs: c_long = 138;
pub const SYS_fsync: c_long = 74;
pub const SYS_ftruncate: c_long = 77;
pub const SYS_futex: c_long = 202;
pub const SYS_getcwd: c_long = 79;
pub const SYS_getdents64: c_long = 217;
pub const SYS_getpriority: c_long = 140;
pub const SYS_getrandom: c_long = 318;
pub const SYS_gettid: c_long = 186;
pub const SYS_getxattr: c_long = 191;
pub const SYS_ioctl: c_long = 16;
pub const SYS_ioprio_get: c_long = 252;
pub const SYS_ioprio_set: c_long = 251;
pub const SYS_keyctl: c_long = 250;
pub const SYS_kill: c_long = 62;
pub const SYS_linkat: c_long = 265;
pub const SYS_listxattr: c_long = 194;
pub const SYS_lseek: c_long = 8;
pub const SYS_madvise: c_long = 28;
pub const SYS_memfd_create: c_long = 319;
pub const SYS_mkdirat: c_long = 258;
pub const SYS_mknodat: c_long = 259;
pub const SYS_mmap: c_long = 9;
pub const SYS_mount: c_long = 165;
pub const SYS_mprotect: c_long = 10;
pub const SYS_mremap: c_long = 25;
pub const SYS_munmap: c_long = 11;
pub const SYS_nanosleep: c_long = 35;
pub const SYS_newfstatat: c_long = 262;
pub const SYS_openat: c_long = 257;
pub const SYS_pivot_root: c_long = 155;
pub const SYS_poll: c_long = 7;
pub const SYS_ppoll: c_long = 271;
pub const SYS_pread64: c_long = 17;
pub const SYS_prlimit64: c_long = 302;
pub const SYS_pwrite64: c_long = 18;
pub const SYS_read: c_long = 0;
pub const SYS_readlinkat: c_long = 267;
pub const SYS_reboot: c_long = 169;
pub const SYS_renameat: c_long = 264;
pub const SYS_renameat2: c_long = 316;
pub const SYS_rseq: c_long = 334;
pub const SYS_rt_sigaction: c_long = 13;
pub const SYS_rt_sigprocmask: c_long = 14;
pub const SYS_restart_syscall: c_long = 219;
pub const SYS_rt_sigreturn: c_long = 15;
pub const SYS_rt_sigtimedwait: c_long = 128;
pub const SYS_sched_getaffinity: c_long = 204;
pub const SYS_sched_getattr: c_long = 315;
pub const SYS_sched_setaffinity: c_long = 203;
pub const SYS_sched_setscheduler: c_long = 144;
pub const SYS_sendto: c_long = 44;
pub const SYS_set_robust_list: c_long = 273;
pub const SYS_sethostname: c_long = 170;
pub const SYS_setpriority: c_long = 141;
pub const SYS_shutdown: c_long = 48;
pub const SYS_sigaltstack: c_long = 131;
pub const SYS_statx: c_long = 332;
pub const SYS_swapoff: c_long = 168;
pub const SYS_swapon: c_long = 167;
pub const SYS_symlinkat: c_long = 266;
pub const SYS_sync: c_long = 162;
pub const SYS_syncfs: c_long = 306;
pub const SYS_syslog: c_long = 103;
pub const SYS_umask: c_long = 95;
pub const SYS_umount2: c_long = 166;
pub const SYS_uname: c_long = 63;
pub const SYS_unlinkat: c_long = 263;
pub const SYS_utimensat: c_long = 280;
pub const SYS_wait4: c_long = 61;
pub const SYS_write: c_long = 1;
pub const SYS_writev: c_long = 20;

pub type blksize_t = c_long;

#[cfg(not(target_env = "gnu"))]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct stat {
    pub st_dev: dev_t,
    pub st_ino: ino_t,
    pub st_nlink: nlink_t,
    pub st_mode: mode_t,
    pub st_uid: uid_t,
    pub st_gid: gid_t,
    __pad0: core::mem::MaybeUninit<c_int>,
    pub st_rdev: dev_t,
    pub st_size: off_t,
    pub st_blksize: blksize_t,
    pub st_blocks: blkcnt_t,
    pub st_atime: time_t,
    pub st_atime_nsec: c_long,
    pub st_mtime: time_t,
    pub st_mtime_nsec: c_long,
    pub st_ctime: time_t,
    pub st_ctime_nsec: c_long,
    __unused: core::mem::MaybeUninit<[c_long; 3]>,
}

#[cfg(target_env = "gnu")]
mod env_spec_gnu {
    use crate::*;
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct stat {
        pub st_dev: dev_t,
        pub st_ino: ino_t,
        pub st_nlink: nlink_t,
        pub st_mode: mode_t,
        pub st_uid: uid_t,
        pub st_gid: gid_t,
        __pad0: core::mem::MaybeUninit<c_int>,
        pub st_rdev: dev_t,
        pub st_size: off_t,
        pub st_blksize: blksize_t,
        pub st_blocks: blkcnt_t,
        pub st_atime: time_t,
        pub st_atime_nsec: i64,
        pub st_mtime: time_t,
        pub st_mtime_nsec: i64,
        pub st_ctime: time_t,
        pub st_ctime_nsec: i64,
        __unused: core::mem::MaybeUninit<[i64; 3]>,
    }
    extern "C" {
        #[link_name = "cfsetspeed@GLIBC_2.2.5"]
        pub fn cfsetspeed(termios: *mut termios, speed: speed_t) -> c_int;
    }
}
#[cfg(target_env = "gnu")]
pub use env_spec_gnu::*;
