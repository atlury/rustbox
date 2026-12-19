// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::*;

pub type nlink_t = u32;
#[repr(C)]
#[repr(align(16))]
#[derive(Clone, Copy, Debug)]
pub struct max_align_t {
    priv_: [f32; 8],
}
pub const O_DIRECT: c_int = 0x10000;
pub const O_DIRECTORY: c_int = 0x4000;
pub const O_NOFOLLOW: c_int = 0x8000;
pub const SYS_brk: c_long = 214;
pub const SYS_capget: c_long = 90;
pub const SYS_capset: c_long = 91;
pub const SYS_clock_gettime: c_long = 113;
pub const SYS_clone: c_long = 220;
pub const SYS_close: c_long = 57;
pub const SYS_copy_file_range: c_long = 285;
pub const SYS_delete_module: c_long = 106;
pub const SYS_dup3: c_long = 24;
pub const SYS_execveat: c_long = 281;
pub const SYS_exit: c_long = 93;
pub const SYS_exit_group: c_long = 94;
pub const SYS_fadvise64: c_long = 223;
pub const SYS_fallocate: c_long = 47;
pub const SYS_fchmod: c_long = 52;
pub const SYS_fchown: c_long = 55;
pub const SYS_fchownat: c_long = 54;
pub const SYS_fcntl: c_long = 25;
pub const SYS_fdatasync: c_long = 83;
pub const SYS_fgetxattr: c_long = 10;
pub const SYS_finit_module: c_long = 273;
pub const SYS_flistxattr: c_long = 13;
pub const SYS_flock: c_long = 32;
pub const SYS_fremovexattr: c_long = 16;
pub const SYS_fsetxattr: c_long = 7;
pub const SYS_fstat: c_long = 80;
pub const SYS_fstatfs: c_long = 44;
pub const SYS_fsync: c_long = 82;
pub const SYS_ftruncate: c_long = 46;
pub const SYS_futex: c_long = 98;
pub const SYS_getcwd: c_long = 17;
pub const SYS_getdents64: c_long = 61;
pub const SYS_getpriority: c_long = 141;
pub const SYS_getrandom: c_long = 278;
pub const SYS_gettid: c_long = 178;
pub const SYS_getxattr: c_long = 8;
pub const SYS_ioctl: c_long = 29;
pub const SYS_ioprio_get: c_long = 31;
pub const SYS_ioprio_set: c_long = 30;
pub const SYS_keyctl: c_long = 219;
pub const SYS_kill: c_long = 129;
pub const SYS_linkat: c_long = 37;
pub const SYS_listxattr: c_long = 11;
pub const SYS_lseek: c_long = 62;
pub const SYS_madvise: c_long = 233;
pub const SYS_memfd_create: c_long = 279;
pub const SYS_mkdirat: c_long = 34;
pub const SYS_mknodat: c_long = 33;
pub const SYS_mmap: c_long = 222;
pub const SYS_mount: c_long = 40;
pub const SYS_mprotect: c_long = 226;
pub const SYS_mremap: c_long = 216;
pub const SYS_munmap: c_long = 215;
pub const SYS_nanosleep: c_long = 101;
pub const SYS_newfstatat: c_long = 79;
pub const SYS_openat: c_long = 56;
pub const SYS_pivot_root: c_long = 41;
pub const SYS_ppoll: c_long = 73;
pub const SYS_pread64: c_long = 67;
pub const SYS_prlimit64: c_long = 261;
pub const SYS_pwrite64: c_long = 68;
pub const SYS_read: c_long = 63;
pub const SYS_readlinkat: c_long = 78;
pub const SYS_reboot: c_long = 142;
pub const SYS_renameat: c_long = 38;
pub const SYS_renameat2: c_long = 276;
pub const SYS_rseq: c_long = 293;
pub const SYS_rt_sigaction: c_long = 134;
pub const SYS_rt_sigprocmask: c_long = 135;
pub const SYS_restart_syscall: c_long = 128;
pub const SYS_rt_sigreturn: c_long = 139;
pub const SYS_rt_sigtimedwait: c_long = 137;
pub const SYS_sched_getaffinity: c_long = 123;
pub const SYS_sched_getattr: c_long = 275;
pub const SYS_sched_setaffinity: c_long = 122;
pub const SYS_sched_setscheduler: c_long = 119;
pub const SYS_sendto: c_long = 206;
pub const SYS_set_robust_list: c_long = 99;
pub const SYS_sethostname: c_long = 161;
pub const SYS_setpriority: c_long = 140;
pub const SYS_shutdown: c_long = 210;
pub const SYS_sigaltstack: c_long = 132;
pub const SYS_statx: c_long = 291;
pub const SYS_swapoff: c_long = 225;
pub const SYS_swapon: c_long = 224;
pub const SYS_symlinkat: c_long = 36;
pub const SYS_sync: c_long = 81;
pub const SYS_syncfs: c_long = 267;
pub const SYS_syslog: c_long = 116;
pub const SYS_umask: c_long = 166;
pub const SYS_umount2: c_long = 39;
pub const SYS_uname: c_long = 160;
pub const SYS_unlinkat: c_long = 35;
pub const SYS_utimensat: c_long = 88;
pub const SYS_wait4: c_long = 260;
pub const SYS_write: c_long = 64;
pub const SYS_writev: c_long = 66;

pub type blksize_t = c_int;

#[cfg(not(target_env = "gnu"))]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct stat {
    pub st_dev: dev_t,
    pub st_ino: ino_t,
    pub st_mode: mode_t,
    pub st_nlink: nlink_t,
    pub st_uid: uid_t,
    pub st_gid: gid_t,
    pub st_rdev: dev_t,
    __pad0: core::mem::MaybeUninit<c_ulong>,
    pub st_size: off_t,
    pub st_blksize: blksize_t,
    __pad1: core::mem::MaybeUninit<c_int>,
    pub st_blocks: blkcnt_t,
    pub st_atime: time_t,
    pub st_atime_nsec: c_long,
    pub st_mtime: time_t,
    pub st_mtime_nsec: c_long,
    pub st_ctime: time_t,
    pub st_ctime_nsec: c_long,
    __unused: core::mem::MaybeUninit<[c_uint; 2]>,
}

#[cfg(target_env = "gnu")]
mod env_spec_gnu {
    use crate::*;
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct pthread_attr_t {
        __size: [usize; 8],
    }
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct stat {
        pub st_dev: dev_t,
        pub st_ino: ino_t,
        pub st_mode: mode_t,
        pub st_nlink: nlink_t,
        pub st_uid: uid_t,
        pub st_gid: gid_t,
        pub st_rdev: dev_t,
        __pad1: core::mem::MaybeUninit<dev_t>,
        pub st_size: off_t,
        pub st_blksize: blksize_t,
        __pad2: core::mem::MaybeUninit<c_int>,
        pub st_blocks: blkcnt_t,
        pub st_atime: time_t,
        pub st_atime_nsec: c_long,
        pub st_mtime: time_t,
        pub st_mtime_nsec: c_long,
        pub st_ctime: time_t,
        pub st_ctime_nsec: c_long,
        __unused: core::mem::MaybeUninit<[c_int; 2]>,
    }
    extern "C" {
        #[link_name = "cfsetspeed@GLIBC_2.17"]
        pub fn cfsetspeed(termios: *mut termios, speed: speed_t) -> c_int;
    }
}
#[cfg(target_env = "gnu")]
pub use env_spec_gnu::*;
