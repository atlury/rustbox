// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal zero-fat Linux (`x86_64` & `aarch64`) ABI bindings for Rustbox.
#![no_std]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, unused_parens, clippy::identity_op)]

#[cfg(all(not(feature = "std"), target_env = "gnu"))]
#[link(name = "c")]
#[link(name = "m")]
#[link(name = "rt")]
#[link(name = "pthread")]
extern "C" {}

pub use core::ffi::{
    c_char, c_double, c_float, c_int, c_long, c_longlong, c_schar, c_short, c_uchar, c_uint,
    c_ulong, c_ulonglong, c_ushort, c_void,
};
pub type intptr_t = isize;
pub type uintptr_t = usize;
pub type size_t = usize;
pub type ssize_t = isize;

mod consts;
pub use consts::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(not(target_env = "gnu"))]
mod env_common {
    use crate::*;
    pub type Ioctl = c_int;
    pub type fsblkcnt_t = c_ulonglong;
    pub type fsfilcnt_t = c_ulonglong;
    pub type pthread_t = *mut c_void;
    pub type rlim_t = c_ulonglong;
    pub type suseconds_t = c_long;
    pub type time_t = c_long;
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct pthread_attr_t {
        __size: [u64; 7],
    }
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
pub use env_common::*;

#[cfg(target_env = "gnu")]
mod env_common_gnu {
    use crate::*;
    pub type Ioctl = c_ulong;
    pub type __fsword_t = i64;
    pub type __priority_which_t = c_uint;
    pub type __rlimit_resource_t = c_uint;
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
        pub fn getrlimit(resource: __rlimit_resource_t, rlim: *mut rlimit) -> c_int;
        pub fn setpriority(which: __priority_which_t, who: id_t, prio: c_int) -> c_int;
        pub fn setrlimit(resource: __rlimit_resource_t, rlim: *const rlimit) -> c_int;
    }
}
#[cfg(target_env = "gnu")]
pub use env_common_gnu::*;

pub type blkcnt_t = i64;
pub type cc_t = c_uchar;
pub type clockid_t = c_int;
pub type dev_t = u64;
pub type gid_t = u32;
pub type id_t = c_uint;
pub type in_addr_t = u32;
pub type in_port_t = u16;
pub type ino_t = u64;
pub type mode_t = u32;
pub type nfds_t = c_ulong;
pub type off_t = i64;
pub type pid_t = i32;
pub type sa_family_t = u16;
pub type sighandler_t = size_t;
pub type socklen_t = u32;
pub type speed_t = c_uint;
pub type tcflag_t = c_uint;
pub type uid_t = u32;
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DIR {
    _data: (),
    _marker: ::core::marker::PhantomData<(*mut u8,
    ::core::marker::PhantomPinned)>,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct dirent {
    pub d_ino: ino_t,
    pub d_off: off_t,
    pub d_reclen: c_ushort,
    pub d_type: c_uchar,
    pub d_name: [c_char; 256],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct flock {
    pub l_type: c_short,
    pub l_whence: c_short,
    pub l_start: off_t,
    pub l_len: off_t,
    pub l_pid: pid_t,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct fsid_t {
    __val: [c_int; 2],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct group {
    pub gr_name: *mut c_char,
    pub gr_passwd: *mut c_char,
    pub gr_gid: gid_t,
    pub gr_mem: *mut *mut c_char,
}
#[repr(C)]
#[repr(align(4))]
#[derive(Clone, Copy, Debug)]
pub struct in6_addr {
    pub s6_addr: [u8; 16],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct in_addr {
    pub s_addr: in_addr_t,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct iovec {
    pub iov_base: *mut c_void,
    pub iov_len: size_t,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct mount_attr {
    pub attr_set: u64,
    pub attr_clr: u64,
    pub propagation: u64,
    pub userns_fd: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct open_how {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct option {
    pub name: *const c_char,
    pub has_arg: c_int,
    pub flag: *mut c_int,
    pub val: c_int,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct pollfd {
    pub fd: c_int,
    pub events: c_short,
    pub revents: c_short,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct rlimit {
    pub rlim_cur: rlim_t,
    pub rlim_max: rlim_t,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sigaction {
    pub sa_sigaction: sighandler_t,
    pub sa_mask: sigset_t,
    pub sa_flags: c_int,
    pub sa_restorer: Option<extern "C" fn()>,
}
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub struct siginfo_t {
    pub si_signo: c_int,
    pub si_errno: c_int,
    pub si_code: c_int,
    _pad0: c_int,
    _fields: [i32; 28],
}
impl siginfo_t {
    #[inline]
    pub const unsafe fn si_pid(&self) -> pid_t {
        self._fields[0]
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sock_filter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sock_fprog {
    pub len: c_ushort,
    pub filter: *mut sock_filter,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sockaddr {
    pub sa_family: sa_family_t,
    pub sa_data: [c_char; 14],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sockaddr_in {
    pub sin_family: sa_family_t,
    pub sin_port: in_port_t,
    pub sin_addr: in_addr,
    pub sin_zero: [u8; 8],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sockaddr_in6 {
    pub sin6_family: sa_family_t,
    pub sin6_port: in_port_t,
    pub sin6_flowinfo: u32,
    pub sin6_addr: in6_addr,
    pub sin6_scope_id: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sockaddr_nl {
    pub nl_family: sa_family_t,
    nl_pad: core::mem::MaybeUninit<c_ushort>,
    pub nl_pid: u32,
    pub nl_groups: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct sockaddr_un {
    pub sun_family: sa_family_t,
    pub sun_path: [c_char; 108],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct statx_timestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    __statx_timestamp_pad1: core::mem::MaybeUninit<[i32; 1]>,
}
#[repr(C)]
pub struct sysinfo {
    pub uptime: c_long,
    pub loads: [c_ulong; 3],
    pub totalram: c_ulong,
    pub freeram: c_ulong,
    pub sharedram: c_ulong,
    pub bufferram: c_ulong,
    pub totalswap: c_ulong,
    pub freeswap: c_ulong,
    pub procs: c_ushort,
    pub pad: c_ushort,
    pub totalhigh: c_ulong,
    pub freehigh: c_ulong,
    pub mem_unit: c_uint,
    #[cfg(target_env = "musl")]
    reserved: [c_char; 256],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct timespec {
    pub tv_sec: time_t,
    pub tv_nsec: c_long,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct timeval {
    pub tv_sec: time_t,
    pub tv_usec: suseconds_t,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct tm {
    pub tm_sec: c_int,
    pub tm_min: c_int,
    pub tm_hour: c_int,
    pub tm_mday: c_int,
    pub tm_mon: c_int,
    pub tm_year: c_int,
    pub tm_wday: c_int,
    pub tm_yday: c_int,
    pub tm_isdst: c_int,
    pub tm_gmtoff: c_long,
    pub tm_zone: *const c_char,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ucred {
    pub pid: pid_t,
    pub uid: uid_t,
    pub gid: gid_t,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct utsname {
    pub sysname: [c_char; 65],
    pub nodename: [c_char; 65],
    pub release: [c_char; 65],
    pub version: [c_char; 65],
    pub machine: [c_char; 65],
    pub domainname: [c_char; 65],
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct winsize {
    pub ws_row: c_ushort,
    pub ws_col: c_ushort,
    pub ws_xpixel: c_ushort,
    pub ws_ypixel: c_ushort,
}
pub extern "C" fn SIGRTMAX() -> c_int {
            unsafe { __libc_current_sigrtmax() }
        }
pub extern "C" fn SIGRTMIN() -> c_int {
            unsafe { __libc_current_sigrtmin() }
        }
extern "C" {
    pub fn __errno_location() -> *mut c_int;
    pub fn __libc_current_sigrtmax() -> c_int;
    pub fn __libc_current_sigrtmin() -> c_int;
    pub fn _exit(status: c_int) -> !;
    pub fn abort() -> !;
    pub fn accept4(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t, flg: c_int) -> c_int;
    pub fn access(path: *const c_char, amode: c_int) -> c_int;
    pub fn bind(socket: c_int, address: *const sockaddr, address_len: socklen_t) -> c_int;
    pub fn calloc(nobj: size_t, size: size_t) -> *mut c_void;
    pub fn chdir(dir: *const c_char) -> c_int;
    pub fn chmod(path: *const c_char, mode: mode_t) -> c_int;
    pub fn chown(path: *const c_char, uid: uid_t, gid: gid_t) -> c_int;
    pub fn chroot(name: *const c_char) -> c_int;
    pub fn clock_getres(clk_id: clockid_t, tp: *mut timespec) -> c_int;
    pub fn clock_gettime(clk_id: clockid_t, tp: *mut timespec) -> c_int;
    pub fn clock_settime(clk_id: clockid_t, tp: *const timespec) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn closedir(dirp: *mut DIR) -> c_int;
    pub fn connect(socket: c_int, address: *const sockaddr, len: socklen_t) -> c_int;
    pub fn dirfd(dirp: *mut DIR) -> c_int;
    pub fn dirname(path: *mut c_char) -> *mut c_char;
    pub fn dup2(src: c_int, dst: c_int) -> c_int;
    pub fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int;
    pub fn execv(prog: *const c_char, argv: *const *const c_char) -> c_int;
    pub fn execve(prog: *const c_char, argv: *const *const c_char, envp: *const *const c_char) -> c_int;
    pub fn exit(status: c_int) -> !;
    pub fn fallocate(fd: c_int, mode: c_int, offset: off_t, len: off_t) -> c_int;
    pub fn fchdir(dirfd: c_int) -> c_int;
    pub fn fchmod(fd: c_int, mode: mode_t) -> c_int;
    pub fn fchown(fd: c_int, owner: uid_t, group: gid_t) -> c_int;
    pub fn fchownat(dirfd: c_int, pathname: *const c_char, owner: uid_t, group: gid_t, flags: c_int) -> c_int;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn fdatasync(fd: c_int) -> c_int;
    pub fn fdopendir(fd: c_int) -> *mut DIR;
    pub fn fgetxattr(filedes: c_int, name: *const c_char, value: *mut c_void, size: size_t) -> ssize_t;
    pub fn flistxattr(filedes: c_int, list: *mut c_char, size: size_t) -> ssize_t;
    pub fn flock(fd: c_int, operation: c_int) -> c_int;
    pub fn fork() -> pid_t;
    pub fn free(p: *mut c_void);
    pub fn fremovexattr(filedes: c_int, name: *const c_char) -> c_int;
    pub fn fsetxattr(filedes: c_int, name: *const c_char, value: *const c_void, size: size_t, flags: c_int) -> c_int;
    pub fn fstat(fildes: c_int, buf: *mut stat) -> c_int;
    pub fn fstatat(dirfd: c_int, pathname: *const c_char, buf: *mut stat, flags: c_int) -> c_int;
    pub fn fstatfs(fd: c_int, buf: *mut statfs) -> c_int;
    pub fn fsync(fd: c_int) -> c_int;
    pub fn ftruncate(fd: c_int, length: off_t) -> c_int;
    pub fn getauxval(type_: c_ulong) -> c_ulong;
    pub fn getegid() -> gid_t;
    pub fn getenv(s: *const c_char) -> *mut c_char;
    pub fn geteuid() -> uid_t;
    pub fn getgid() -> gid_t;
    pub fn getgroups(ngroups_max: c_int, groups: *mut gid_t) -> c_int;
    pub fn getpgrp() -> pid_t;
    pub fn getpid() -> pid_t;
    pub fn getppid() -> pid_t;
    pub fn getrandom(buf: *mut c_void, buflen: size_t, flags: c_uint) -> ssize_t;
    pub fn getresgid(rgid: *mut gid_t, egid: *mut gid_t, sgid: *mut gid_t) -> c_int;
    pub fn getresuid(ruid: *mut uid_t, euid: *mut uid_t, suid: *mut uid_t) -> c_int;
    pub fn getrusage(resource: c_int, usage: *mut rusage) -> c_int;
    pub fn getsockopt(sockfd: c_int, level: c_int, optname: c_int, optval: *mut c_void, optlen: *mut socklen_t) -> c_int;
    pub fn getuid() -> uid_t;
    pub fn getxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: size_t) -> ssize_t;
    pub fn gmtime_r(time_p: *const time_t, result: *mut tm) -> *mut tm;
    pub fn inotify_add_watch(fd: c_int, path: *const c_char, mask: u32) -> c_int;
    pub fn inotify_init1(flags: c_int) -> c_int;
    pub fn ioctl(fd: c_int, request: Ioctl, ...) -> c_int;
    pub fn isatty(fd: c_int) -> c_int;
    pub fn kill(pid: pid_t, sig: c_int) -> c_int;
    pub fn linkat(olddirfd: c_int, oldpath: *const c_char, newdirfd: c_int, newpath: *const c_char, flags: c_int) -> c_int;
    pub fn listen(socket: c_int, backlog: c_int) -> c_int;
    pub fn listxattr(path: *const c_char, list: *mut c_char, size: size_t) -> ssize_t;
    pub fn localtime_r(time_p: *const time_t, result: *mut tm) -> *mut tm;
    pub fn login_tty(fd: c_int) -> c_int;
    pub fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t;
    pub fn lstat(path: *const c_char, buf: *mut stat) -> c_int;
    pub fn malloc(size: size_t) -> *mut c_void;
    pub fn mkdir(path: *const c_char, mode: mode_t) -> c_int;
    pub fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: mode_t) -> c_int;
    pub fn mknodat(dirfd: c_int, pathname: *const c_char, mode: mode_t, dev: dev_t) -> c_int;
    pub fn mmap(addr: *mut c_void, len: size_t, prot: c_int, flags: c_int, fd: c_int, offset: off_t) -> *mut c_void;
    pub fn mount(src: *const c_char, target: *const c_char, fstype: *const c_char, flags: c_ulong, data: *const c_void) -> c_int;
    pub fn mprotect(addr: *mut c_void, len: size_t, prot: c_int) -> c_int;
    pub fn munmap(addr: *mut c_void, len: size_t) -> c_int;
    pub fn nanosleep(rqtp: *const timespec, rmtp: *mut timespec) -> c_int;
    #[link_name = "open"]
    pub fn open64(path: *const c_char, oflag: c_int, ...) -> c_int;
    pub fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    pub fn opendir(dirname: *const c_char) -> *mut DIR;
    pub fn openpty(amaster: *mut c_int, aslave: *mut c_int, name: *mut c_char, termp: *const termios, winp: *const winsize) -> c_int;
    pub fn pause() -> c_int;
    pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    pub fn poll(fds: *mut pollfd, nfds: nfds_t, timeout: c_int) -> c_int;
    pub fn posix_fadvise(fd: c_int, offset: off_t, len: off_t, advise: c_int) -> c_int;
    pub fn posix_memalign(memptr: *mut *mut c_void, align: size_t, size: size_t) -> c_int;
    pub fn prctl(option: c_int, ...) -> c_int;
    pub fn pread(fd: c_int, buf: *mut c_void, count: size_t, offset: off_t) -> ssize_t;
    pub fn printf(format: *const c_char, ...) -> c_int;
    pub fn pthread_attr_destroy(attr: *mut pthread_attr_t) -> c_int;
    pub fn pthread_attr_init(attr: *mut pthread_attr_t) -> c_int;
    pub fn pthread_attr_setstacksize(attr: *mut pthread_attr_t, stack_size: size_t) -> c_int;
    pub fn pthread_create(native: *mut pthread_t, attr: *const pthread_attr_t, f: extern "C" fn(*mut c_void) -> *mut c_void, value: *mut c_void) -> c_int;
    pub fn pthread_join(native: pthread_t, value: *mut *mut c_void) -> c_int;
    pub fn pwrite(fd: c_int, buf: *const c_void, count: size_t, offset: off_t) -> ssize_t;
    pub fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t;
    pub fn readdir(dirp: *mut DIR) -> *mut dirent;
    pub fn readlink(path: *const c_char, buf: *mut c_char, bufsz: size_t) -> ssize_t;
    pub fn readlinkat(dirfd: c_int, pathname: *const c_char, buf: *mut c_char, bufsiz: size_t) -> ssize_t;
    pub fn realloc(p: *mut c_void, size: size_t) -> *mut c_void;
    pub fn realpath(pathname: *const c_char, resolved: *mut c_char) -> *mut c_char;
    pub fn reboot(how_to: c_int) -> c_int;
    pub fn recvfrom(socket: c_int, buf: *mut c_void, len: size_t, flags: c_int, addr: *mut sockaddr, addrlen: *mut socklen_t) -> ssize_t;
    pub fn rename(oldname: *const c_char, newname: *const c_char) -> c_int;
    pub fn rmdir(path: *const c_char) -> c_int;
    pub fn send(socket: c_int, buf: *const c_void, len: size_t, flags: c_int) -> ssize_t;
    pub fn sendto(socket: c_int, buf: *const c_void, len: size_t, flags: c_int, addr: *const sockaddr, addrlen: socklen_t) -> ssize_t;
    pub fn setgid(gid: gid_t) -> c_int;
    pub fn setgroups(ngroups: size_t, ptr: *const gid_t) -> c_int;
    pub fn sethostname(name: *const c_char, len: size_t) -> c_int;
    pub fn setns(fd: c_int, nstype: c_int) -> c_int;
    pub fn setpgid(pid: pid_t, pgid: pid_t) -> c_int;
    pub fn setresgid(rgid: gid_t, egid: gid_t, sgid: gid_t) -> c_int;
    pub fn setresuid(ruid: uid_t, euid: uid_t, suid: uid_t) -> c_int;
    pub fn setsid() -> pid_t;
    pub fn setsockopt(socket: c_int, level: c_int, name: c_int, value: *const c_void, option_len: socklen_t) -> c_int;
    pub fn setuid(uid: uid_t) -> c_int;
    pub fn shutdown(socket: c_int, how: c_int) -> c_int;
    pub fn sigaction(signum: c_int, act: *const sigaction, oldact: *mut sigaction) -> c_int;
    pub fn sigaddset(set: *mut sigset_t, signum: c_int) -> c_int;
    pub fn sigdelset(set: *mut sigset_t, signum: c_int) -> c_int;
    pub fn sigemptyset(set: *mut sigset_t) -> c_int;
    pub fn sigismember(set: *const sigset_t, signum: c_int) -> c_int;
    pub fn signal(signum: c_int, handler: sighandler_t) -> sighandler_t;
    pub fn sigprocmask(how: c_int, set: *const sigset_t, oldset: *mut sigset_t) -> c_int;
    pub fn sigtimedwait(set: *const sigset_t, info: *mut siginfo_t, timeout: *const timespec) -> c_int;
    pub fn sleep(secs: c_uint) -> c_uint;
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn socketpair(domain: c_int, type_: c_int, protocol: c_int, socket_vector: *mut c_int) -> c_int;
    pub fn stat(path: *const c_char, buf: *mut stat) -> c_int;
    pub fn statfs(path: *const c_char, buf: *mut statfs) -> c_int;
    pub fn statx(dirfd: c_int, pathname: *const c_char, flags: c_int, mask: c_uint, statxbuf: *mut statx) -> c_int;
    pub fn symlink(path1: *const c_char, path2: *const c_char) -> c_int;
    pub fn symlinkat(target: *const c_char, newdirfd: c_int, linkpath: *const c_char) -> c_int;
    pub fn sync();
    pub fn syscall(num: c_long, ...) -> c_long;
    pub fn fpathconf(fd: c_int, name: c_int) -> c_long;
    pub fn sysinfo(info: *mut sysinfo) -> c_int;
    pub fn confstr(name: c_int, buf: *mut c_char, len: size_t) -> size_t;
    pub fn sysconf(name: c_int) -> c_long;
    pub fn tcgetattr(fd: c_int, termios: *mut termios) -> c_int;
    pub fn tcsetattr(fd: c_int, optional_actions: c_int, termios: *const termios) -> c_int;
    pub fn tcsetpgrp(fd: c_int, pgrp: pid_t) -> c_int;
    pub fn time(time: *mut time_t) -> time_t;
    pub fn timegm(tm: *mut tm) -> time_t;
    pub fn ttyname_r(fd: c_int, buf: *mut c_char, buflen: size_t) -> c_int;
    pub fn umask(mask: mode_t) -> mode_t;
    pub fn umount(target: *const c_char) -> c_int;
    pub fn umount2(target: *const c_char, flags: c_int) -> c_int;
    pub fn uname(buf: *mut utsname) -> c_int;
    pub fn unlink(c: *const c_char) -> c_int;
    pub fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    pub fn unshare(flags: c_int) -> c_int;
    pub fn wait(status: *mut c_int) -> pid_t;
    pub fn waitpid(pid: pid_t, status: *mut c_int, options: c_int) -> pid_t;
    pub fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t;
    pub fn writev(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t;
}

pub const fn makedev(major: c_uint, minor: c_uint) -> dev_t {
    let major = major as dev_t;
    let minor = minor as dev_t;
    let mut dev = 0;
    dev |= (major & 0x00000fff) << 8;
    dev |= (major & 0xfffff000) << 32;
    dev |= (minor & 0x000000ff) << 0;
    dev |= (minor & 0xffffff00) << 12;
    dev
}

pub const fn major(dev: dev_t) -> c_uint {
    let mut major = 0;
    major |= (dev & 0x00000000000fff00) >> 8;
    major |= (dev & 0xfffff00000000000) >> 32;
    major as c_uint
}

pub const fn minor(dev: dev_t) -> c_uint {
    let mut minor = 0;
    minor |= (dev & 0x00000000000000ff) >> 0;
    minor |= (dev & 0x00000ffffff00000) >> 12;
    minor as c_uint
}

pub const fn WIFSTOPPED(status: c_int) -> bool {
    (status & 0xff) == 0x7f
}

pub const fn WSTOPSIG(status: c_int) -> c_int {
    (status >> 8) & 0xff
}

pub const fn WIFCONTINUED(status: c_int) -> bool {
    status == 0xffff
}

pub const fn WIFSIGNALED(status: c_int) -> bool {
    ((status & 0x7f) + 1) as i8 >= 2
}

pub const fn WTERMSIG(status: c_int) -> c_int {
    status & 0x7f
}

pub const fn WIFEXITED(status: c_int) -> bool {
    (status & 0x7f) == 0
}

pub const fn WEXITSTATUS(status: c_int) -> c_int {
    (status >> 8) & 0xff
}

pub const fn WCOREDUMP(status: c_int) -> bool {
    (status & 0x80) != 0
}

pub const fn W_EXITCODE(ret: c_int, sig: c_int) -> c_int {
    (ret << 8) | sig
}

pub const fn W_STOPCODE(sig: c_int) -> c_int {
    (sig << 8) | 0x7f
}
pub use open64 as open;
