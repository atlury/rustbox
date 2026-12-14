// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::*;

pub type nlink_t = u64;
#[repr(C)]
#[repr(align(16))]
#[derive(Clone, Copy, Debug)]
pub struct max_align_t {
    priv_: [f64; 4],
}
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

#[cfg(not(target_env = "gnu"))]
mod env_spec {
    use crate::*;
    pub type Ioctl = c_int;
    pub type blksize_t = c_long;
    pub type fsblkcnt_t = c_ulonglong;
    pub type fsfilcnt_t = c_ulonglong;
    pub type pthread_t = *mut c_void;
    pub type rlim_t = c_ulonglong;
    pub type suseconds_t = c_long;
    pub type time_t = c_long;
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct rusage {
        pub ru_utime: timeval,
        pub ru_stime: timeval,
        pub ru_maxrss: c_long,
        pub ru_ixrss: c_long,
        pub ru_idrss: c_long,
        pub ru_isrss: c_long,
        pub ru_minflt: c_long,
        pub ru_majflt: c_long,
        pub ru_nswap: c_long,
        pub ru_inblock: c_long,
        pub ru_oublock: c_long,
        pub ru_msgsnd: c_long,
        pub ru_msgrcv: c_long,
        pub ru_nsignals: c_long,
        pub ru_nvcsw: c_long,
        pub ru_nivcsw: c_long,
        __reserved: core::mem::MaybeUninit<[c_long; 16]>,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct sigset_t {
        __val: [c_ulong; 16],
    }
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
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct statfs {
        pub f_type: c_ulong,
        pub f_bsize: c_ulong,
        pub f_blocks: fsblkcnt_t,
        pub f_bfree: fsblkcnt_t,
        pub f_bavail: fsblkcnt_t,
        pub f_files: fsfilcnt_t,
        pub f_ffree: fsfilcnt_t,
        pub f_fsid: fsid_t,
        pub f_namelen: c_ulong,
        pub f_frsize: c_ulong,
        pub f_flags: c_ulong,
        pub f_spare: [c_ulong; 4],
    }
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct statx {
        pub stx_mask: u32,
        pub stx_blksize: u32,
        pub stx_attributes: u64,
        pub stx_nlink: u32,
        pub stx_uid: u32,
        pub stx_gid: u32,
        pub stx_mode: u16,
        __statx_pad1: core::mem::MaybeUninit<[u16; 1]>,
        pub stx_ino: u64,
        pub stx_size: u64,
        pub stx_blocks: u64,
        pub stx_attributes_mask: u64,
        pub stx_atime: statx_timestamp,
        pub stx_btime: statx_timestamp,
        pub stx_ctime: statx_timestamp,
        pub stx_mtime: statx_timestamp,
        pub stx_rdev_major: u32,
        pub stx_rdev_minor: u32,
        pub stx_dev_major: u32,
        pub stx_dev_minor: u32,
        pub stx_mnt_id: u64,
        pub stx_dio_mem_align: u32,
        pub stx_dio_offset_align: u32,
        pub stx_subvol: u64,
        pub stx_atomic_write_unit_min: u32,
        pub stx_atomic_write_unit_max: u32,
        pub stx_atomic_write_segments_max: u32,
        __statx_pad2: core::mem::MaybeUninit<[u32; 1]>,
        __statx_pad3: core::mem::MaybeUninit<[u64; 9]>,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct termios {
        pub c_iflag: tcflag_t,
        pub c_oflag: tcflag_t,
        pub c_cflag: tcflag_t,
        pub c_lflag: tcflag_t,
        pub c_line: cc_t,
        pub c_cc: [cc_t; NCCS],
        pub __c_ispeed: speed_t,
        pub __c_ospeed: speed_t,
    }
    pub const MAP_ANONYMOUS: c_int = MAP_ANON;
    pub const O_ACCMODE: c_int = 0o10000003;
    pub const PRIO_PGRP: c_int = 1;
    pub const PRIO_PROCESS: c_int = 0;
    pub const PRIO_USER: c_int = 2;
    pub const RLIMIT_AS: c_int = 9;
    pub const RLIMIT_CPU: c_int = 0;
    pub const RLIMIT_NOFILE: c_int = 7;
    pub const SHUT_WR: c_int = 1;
    pub const SIG_BLOCK: c_int = 0x000000;
    pub const SIG_UNBLOCK: c_int = 0x01;
    pub const SOCK_CLOEXEC: c_int = 0o2000000;
    pub const SOCK_DGRAM: c_int = 2;
    pub const SOCK_RAW: c_int = 3;
    pub const SOCK_STREAM: c_int = 1;
    extern "C" {
        pub fn cfsetspeed(termios: *mut termios, speed: speed_t) -> c_int;
        pub fn getrlimit(resource: c_int, rlim: *mut rlimit) -> c_int;
        pub fn setpriority(which: c_int, who: id_t, prio: c_int) -> c_int;
        pub fn setrlimit(resource: c_int, rlim: *const rlimit) -> c_int;
    }
}
#[cfg(not(target_env = "gnu"))]
pub use env_spec::*;

#[cfg(target_env = "gnu")]
mod env_spec_gnu {
    use crate::*;
    pub type Ioctl = c_ulong;
    pub type __fsword_t = i64;
    pub type __priority_which_t = c_uint;
    pub type __rlimit_resource_t = c_uint;
    pub type blksize_t = i64;
    pub type fsblkcnt_t = u64;
    pub type fsfilcnt_t = u64;
    pub type pthread_t = c_ulong;
    pub type rlim_t = u64;
    pub type suseconds_t = i64;
    pub type time_t = i64;
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct rusage {
        pub ru_utime: timeval,
        pub ru_stime: timeval,
        pub ru_maxrss: c_long,
        pub ru_ixrss: c_long,
        pub ru_idrss: c_long,
        pub ru_isrss: c_long,
        pub ru_minflt: c_long,
        pub ru_majflt: c_long,
        pub ru_nswap: c_long,
        pub ru_inblock: c_long,
        pub ru_oublock: c_long,
        pub ru_msgsnd: c_long,
        pub ru_msgrcv: c_long,
        pub ru_nsignals: c_long,
        pub ru_nvcsw: c_long,
        pub ru_nivcsw: c_long,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct sigset_t {
        __val: [u64; 16],
    }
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
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct statfs {
        pub f_type: __fsword_t,
        pub f_bsize: __fsword_t,
        pub f_blocks: fsblkcnt_t,
        pub f_bfree: fsblkcnt_t,
        pub f_bavail: fsblkcnt_t,
        pub f_files: fsfilcnt_t,
        pub f_ffree: fsfilcnt_t,
        pub f_fsid: fsid_t,
        pub f_namelen: __fsword_t,
        pub f_frsize: __fsword_t,
        f_spare: core::mem::MaybeUninit<[__fsword_t; 5]>,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct statx {
        pub stx_mask: u32,
        pub stx_blksize: u32,
        pub stx_attributes: u64,
        pub stx_nlink: u32,
        pub stx_uid: u32,
        pub stx_gid: u32,
        pub stx_mode: u16,
        __statx_pad1: core::mem::MaybeUninit<[u16; 1]>,
        pub stx_ino: u64,
        pub stx_size: u64,
        pub stx_blocks: u64,
        pub stx_attributes_mask: u64,
        pub stx_atime: statx_timestamp,
        pub stx_btime: statx_timestamp,
        pub stx_ctime: statx_timestamp,
        pub stx_mtime: statx_timestamp,
        pub stx_rdev_major: u32,
        pub stx_rdev_minor: u32,
        pub stx_dev_major: u32,
        pub stx_dev_minor: u32,
        pub stx_mnt_id: u64,
        pub stx_dio_mem_align: u32,
        pub stx_dio_offset_align: u32,
        pub stx_subvol: u64,
        pub stx_atomic_write_unit_min: u32,
        pub stx_atomic_write_unit_max: u32,
        pub stx_atomic_write_segments_max: u32,
        pub stx_dio_read_offset_align: u32,
        pub stx_atomic_write_unit_max_opt: u32,
        __statx_pad2: core::mem::MaybeUninit<[u32; 1]>,
        __statx_pad3: core::mem::MaybeUninit<[u64; 8]>,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct termios {
        pub c_iflag: tcflag_t,
        pub c_oflag: tcflag_t,
        pub c_cflag: tcflag_t,
        pub c_lflag: tcflag_t,
        pub c_line: cc_t,
        pub c_cc: [cc_t; NCCS],
        pub c_ispeed: speed_t,
        pub c_ospeed: speed_t,
    }
    pub const MAP_ANONYMOUS: c_int = 0x0020;
    pub const O_ACCMODE: c_int = 3;
    pub const PRIO_PGRP: __priority_which_t = 1;
    pub const PRIO_PROCESS: __priority_which_t = 0;
    pub const PRIO_USER: __priority_which_t = 2;
    pub const RLIMIT_AS: __rlimit_resource_t = 9;
    pub const RLIMIT_CPU: __rlimit_resource_t = 0;
    pub const RLIMIT_NOFILE: __rlimit_resource_t = 7;
    pub const SIG_BLOCK: c_int = 0;
    pub const SIG_UNBLOCK: c_int = 1;
    extern "C" {
        #[link_name = "cfsetspeed@GLIBC_2.2.5"]
        pub fn cfsetspeed(termios: *mut termios, speed: speed_t) -> c_int;
        pub fn getrlimit(resource: __rlimit_resource_t, rlim: *mut rlimit) -> c_int;
        pub fn setpriority(which: __priority_which_t, who: id_t, prio: c_int) -> c_int;
        pub fn setrlimit(resource: __rlimit_resource_t, rlim: *const rlimit) -> c_int;
    }
}
#[cfg(target_env = "gnu")]
pub use env_spec_gnu::*;
