// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::asm;
#[cfg(not(feature = "freestanding"))]
use std::ffi::OsStr;
#[cfg(not(feature = "freestanding"))]
use std::os::unix::ffi::OsStrExt;

use crate::{
    DD_O_APPEND, DD_O_CREAT, DD_O_DIRECT, DD_O_DIRECTORY, DD_O_DSYNC, DD_O_EXCL, DD_O_NOATIME,
    DD_O_NOCTTY, DD_O_NOFOLLOW, DD_O_NONBLOCK, DD_O_SYNC, DD_O_TRUNC, FiemapExtent, FileKind,
    FileStat, FloppyParam, IfaceInfo, InotifyEvent, NetlinkRoute, SchedUclampAttr, SockAddrIn4,
    SockAddrIn6, StatFsInfo, SyncMode, SyncStep, Sys, TermiosState, TimeoutOutcome, UtsName,
};

const SYS_READ: usize = 0;
const SYS_WRITE: usize = 1;
const SYS_CLOSE: usize = 3;
const SYS_FSTAT: usize = 5;
const SYS_POLL: usize = 7;
const SYS_LSEEK: usize = 8;
const SYS_RT_SIGACTION: usize = 13;
const SYS_RT_SIGPROCMASK: usize = 14;
const SYS_IOCTL: usize = 16;
const SYS_PREAD64: usize = 17;
const SYS_PWRITE64: usize = 18;
const SYS_SHMGET: usize = 29;
const SYS_DUP2: usize = 33;
const SYS_NANOSLEEP: usize = 35;
const SYS_GETPID: usize = 39;
const SYS_SOCKET: usize = 41;
const SYS_CONNECT: usize = 42;
const SYS_SENDTO: usize = 44;
const SYS_RECVFROM: usize = 45;
const SYS_SHUTDOWN: usize = 48;
const SYS_BIND: usize = 49;
const SYS_LISTEN: usize = 50;
const SYS_GETSOCKNAME: usize = 51;
const SYS_SETSOCKOPT: usize = 54;
const SYS_GETSOCKOPT: usize = 55;
const SYS_FORK: usize = 57;
const SYS_EXECVE: usize = 59;
const SYS_WAIT4: usize = 61;
const SYS_KILL: usize = 62;
const SYS_UNAME: usize = 63;
const SYS_SEMGET: usize = 64;
const SYS_MSGGET: usize = 68;
const SYS_FCNTL: usize = 72;
const SYS_FSYNC: usize = 74;
const SYS_FDATASYNC: usize = 75;
const SYS_FTRUNCATE: usize = 77;
const SYS_GETCWD: usize = 79;
const SYS_CHDIR: usize = 80;
const SYS_LINK: usize = 86;
const SYS_UNLINK: usize = 87;
const SYS_FCHMOD: usize = 91;
const SYS_FCHOWN: usize = 93;
const SYS_GETEUID: usize = 107;
const SYS_GETUID: usize = 102;
const SYS_GETGID: usize = 104;
const SYS_SETUID: usize = 105;
const SYS_SETGID: usize = 106;
const SYS_GETEGID: usize = 108;
const SYS_SETPGID: usize = 109;
const SYS_GETPPID: usize = 110;
const SYS_GETPGRP: usize = 111;
const SYS_SETSID: usize = 112;
const SYS_GETPGID: usize = 121;
const SYS_GETGROUPS: usize = 115;
const SYS_SETGROUPS: usize = 116;
const SYS_STATFS: usize = 137;
const SYS_FSTATFS: usize = 138;
const SYS_GETPRIORITY: usize = 140;
const SYS_SETPRIORITY: usize = 141;
const SYS_PIVOT_ROOT: usize = 155;
const SYS_PRCTL: usize = 157;
const SYS_CHROOT: usize = 161;
const SYS_UMASK: usize = 95;
const SYS_GETRLIMIT: usize = 97;
const RLIMIT_NOFILE: usize = 7;
const SYS_SYSLOG: usize = 103;
const SYS_SYNC: usize = 162;
const SYS_MOUNT: usize = 165;
const SYS_UMOUNT2: usize = 166;
const SYS_SWAPON: usize = 167;
const SYS_SWAPOFF: usize = 168;
const SYS_REBOOT: usize = 169;
const SYS_SETHOSTNAME: usize = 170;
const SYS_SETXATTR: usize = 188;
const SYS_LSETXATTR: usize = 189;
const SYS_GETXATTR: usize = 191;
const SYS_LGETXATTR: usize = 192;
const SYS_LISTXATTR: usize = 194;
const SYS_LLISTXATTR: usize = 195;
const SYS_REMOVEXATTR: usize = 197;
const SYS_LREMOVEXATTR: usize = 198;
const ERANGE_ERR: i32 = 34;
const SYS_SCHED_SETAFFINITY: usize = 203;
const SYS_SCHED_GETAFFINITY: usize = 204;
const SYS_FADVISE64: usize = 221;
const SYS_CLOCK_GETTIME: usize = 228;
const SYS_GETDENTS64: usize = 217;
const SYS_EXIT_GROUP: usize = 231;
const SYS_EPOLL_WAIT: usize = 232;
const SYS_EPOLL_CTL: usize = 233;
const SYS_MQ_OPEN: usize = 240;
const SYS_IOPRIO_SET: usize = 251;
const SYS_IOPRIO_GET: usize = 252;
const SYS_OPENAT: usize = 257;
const SYS_MKDIRAT: usize = 258;
const SYS_MKNODAT: usize = 259;
const SYS_FCHOWNAT: usize = 260;
const SYS_NEWFSTATAT: usize = 262;
const SYS_UNLINKAT: usize = 263;
const SYS_LINKAT: usize = 265;
const SYS_SYMLINKAT: usize = 266;
const SYS_READLINKAT: usize = 267;
const SYS_FCHMODAT: usize = 268;
const SYS_FACCESSAT: usize = 269;
const SYS_INOTIFY_ADD_WATCH: usize = 254;
const SYS_INOTIFY_RM_WATCH: usize = 255;
const SYS_PPOLL: usize = 271;
const SYS_UNSHARE: usize = 272;
const SYS_UTIMENSAT: usize = 280;
const SYS_TIMERFD_CREATE: usize = 283;
const SYS_TIMERFD_SETTIME: usize = 286;
const SYS_ACCEPT4: usize = 288;
const SYS_EPOLL_CREATE1: usize = 291;
const SYS_PIPE2: usize = 293;
const SYS_INOTIFY_INIT1: usize = 294;
const IN_NONBLOCK: usize = 0o4000;
const IN_CLOEXEC: usize = 0o2000000;
const SYS_SYNCFS: usize = 306;
const SYS_SCHED_SETATTR: usize = 314;
const SYS_SCHED_GETATTR: usize = 315;
const SYS_RENAMEAT2: usize = 316;
const SYS_GETRANDOM: usize = 318;
const SYS_COPY_FILE_RANGE: usize = 326;
const SYS_STATX: usize = 332;
const SYS_PIDFD_OPEN: usize = 434;
const SYS_FACCESSAT2: usize = 439;

const AT_FDCWD: isize = -100;
const AT_SYMLINK_NOFOLLOW: usize = 0x100;
const AT_REMOVEDIR: usize = 0x200;
const AT_EACCESS: usize = 0x200;
const AT_SYMLINK_FOLLOW: usize = 0x400;
const STATX_BASIC_STATS: usize = 0x07ff;
const STATX_BTIME: usize = 0x0800;
const O_RDONLY: usize = 0;
const O_WRONLY: usize = 1;
const O_RDWR: usize = 2;
const O_CREAT: usize = 0o100;
const O_EXCL: usize = 0o200;
const O_NOCTTY: usize = 0o400;
const O_TRUNC: usize = 0o1000;
const O_APPEND: usize = 0o2000;
const O_NONBLOCK: usize = 0o4000;
const O_DSYNC: usize = 0o10000;
const O_DIRECT: usize = 0o40000;
const O_DIRECTORY: usize = 0o200000;
const O_NOFOLLOW: usize = 0o400000;
const O_NOATIME: usize = 0o1000000;
const O_CLOEXEC: usize = 0o2000000;
const O_SYNC: usize = 0o4010000;
const RENAME_NOREPLACE: usize = 1;
const SEEK_SET: usize = 0;
const SEEK_CUR: usize = 1;
const SEEK_END: usize = 2;
const F_GETFL: usize = 3;
const F_SETFL: usize = 4;
const F_DUPFD_CLOEXEC: usize = 1030;
const TCGETS: usize = 0x5401;
const TCSETS: usize = 0x5402;
const TCSETSW: usize = 0x5403;
const TIOCSCTTY: usize = 0x540E;
const TIOCSPGRP: usize = 0x5410;
const TIOCGWINSZ: usize = 0x5413;
const TIOCSWINSZ: usize = 0x5414;
const BLKPG: usize = 0x1269;
const FIFREEZE: usize = 0xc004_5877;
const FITHAW: usize = 0xc004_5878;
const FDGETPRM: usize = 0x8020_0204;
const FDFMTBEG: usize = 0x247;
const FDFMTTRK: usize = 0x400c_0248;
const FDFMTEND: usize = 0x249;
const RAW_SETBIND: usize = 0xac00;
const RAW_GETBIND: usize = 0xac01;
const MS_MOVE: usize = 0x2000;
const STATFS_RAMFS_MAGIC: u64 = 0x8584_58f6;
const STATFS_TMPFS_MAGIC: u64 = 0x0102_1994;
const SIGKILL: i32 = 9;
const SIGUSR1: usize = 10;
const SIGPIPE: usize = 13;
const SIGCONT: i32 = 18;
const SIGTTIN: usize = 21;
const SIGTTOU: usize = 22;
const SIG_BLOCK: usize = 0;
const SIG_UNBLOCK: usize = 1;
const SIG_SETMASK: usize = 2;
const PR_SET_PDEATHSIG: usize = 1;
const PR_SET_DUMPABLE: usize = 4;
const CLOCK_MONOTONIC: usize = 1;
const POLLIN: i16 = 1;
const POLLOUT: i16 = 4;
const POLLERR: i16 = 8;
const POLLHUP: i16 = 16;
const POLLNVAL: i16 = 32;
const S_IFIFO: u32 = 0o010000;

const EAGAIN: i32 = 11;
const EEXIST: i32 = 17;
const SIGCHLD: usize = 17;
const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const ENOEXEC: i32 = 8;
const EACCES: i32 = 13;
const ENOTDIR: i32 = 20;
const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;
const ENAMETOOLONG: i32 = 36;
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;
const ETIMEDOUT: i32 = 110;
const EINPROGRESS: i32 = 115;

const AF_UNIX: usize = 1;
const AF_INET: usize = 2;
const AF_INET6: usize = 10;
const AF_NETLINK: usize = 16;
const SOCK_DGRAM: usize = 2;
const SOCK_RAW: usize = 3;
const SOCK_CLOEXEC: usize = 0o2000000;
const SOL_SOCKET: usize = 1;
const SO_REUSEADDR: usize = 2;
const SO_ERROR: usize = 4;
const SO_RCVTIMEO: usize = 20;
const SO_SNDTIMEO: usize = 21;
const IPPROTO_IP: usize = 0;
const IP_TTL: usize = 2;
const IPPROTO_IPV6: usize = 41;
const IPV6_UNICAST_HOPS: usize = 16;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[inline]
unsafe fn syscall0(nr: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline]
unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline]
unsafe fn syscall2(nr: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline]
unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline]
unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline]
unsafe fn syscall5(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline]
unsafe fn syscall6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

fn cvt(ret: isize) -> Result<usize, i32> {
    if ret < 0 && ret >= -4095 {
        Err((-ret) as i32)
    } else {
        Ok(ret as usize)
    }
}

fn to_c_path(path: &[u8]) -> Result<Vec<u8>, i32> {
    if path.is_empty() || path.contains(&0) {
        return Err(ENOENT);
    }
    let mut c = Vec::with_capacity(path.len() + 1);
    c.extend_from_slice(path);
    c.push(0);
    Ok(c)
}

fn cstr_field(buf: &[u8]) -> Vec<u8> {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    buf[..len].to_vec()
}

fn clock_gettime_ts(clock_id: usize) -> Result<(i64, i64), i32> {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    cvt(unsafe {
        syscall2(
            SYS_CLOCK_GETTIME,
            clock_id,
            (&mut ts as *mut Timespec) as usize,
        )
    })?;
    Ok((ts.tv_sec, ts.tv_nsec))
}

fn write_all_fd(fd: i32, data: &[u8]) -> Result<(), i32> {
    let mut off = 0;
    while off < data.len() {
        let slice = &data[off..];
        let res = cvt(unsafe {
            syscall3(
                SYS_WRITE,
                fd as usize,
                slice.as_ptr() as usize,
                slice.len(),
            )
        });
        match res {
            Ok(0) => return Err(5),
            Ok(n) => off += n,
            Err(e) if e == EINTR => continue,
            Err(11) => {
                // Retry after POLLOUT when writing to a non-blocking fd returns EAGAIN.
                let mut pfd = RawPollFd {
                    fd,
                    events: 4, // POLLOUT
                    revents: 0,
                };
                loop {
                    match cvt(unsafe {
                        syscall5(
                            SYS_PPOLL,
                            (&mut pfd as *mut RawPollFd) as usize,
                            1,
                            0,
                            0,
                            8,
                        )
                    }) {
                        Ok(_) => break,
                        Err(pe) if pe == EINTR => continue,
                        Err(pe) => return Err(pe),
                    }
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn decode_file_stat(st: &[u8; 144]) -> FileStat {
    FileStat {
        dev: u64::from_le_bytes(st[0..8].try_into().unwrap()),
        ino: u64::from_le_bytes(st[8..16].try_into().unwrap()),
        nlink: u64::from_le_bytes(st[16..24].try_into().unwrap()),
        mode: u32::from_le_bytes(st[24..28].try_into().unwrap()),
        uid: u32::from_le_bytes(st[28..32].try_into().unwrap()),
        gid: u32::from_le_bytes(st[32..36].try_into().unwrap()),
        rdev: u64::from_le_bytes(st[40..48].try_into().unwrap()),
        size: i64::from_le_bytes(st[48..56].try_into().unwrap()),
        blksize: i64::from_le_bytes(st[56..64].try_into().unwrap()),
        blocks_512: i64::from_le_bytes(st[64..72].try_into().unwrap()),
        atime_sec: i64::from_le_bytes(st[72..80].try_into().unwrap()),
        atime_nsec: i64::from_le_bytes(st[80..88].try_into().unwrap()),
        mtime_sec: i64::from_le_bytes(st[88..96].try_into().unwrap()),
        mtime_nsec: i64::from_le_bytes(st[96..104].try_into().unwrap()),
        ctime_sec: i64::from_le_bytes(st[104..112].try_into().unwrap()),
        ctime_nsec: i64::from_le_bytes(st[112..120].try_into().unwrap()),
        btime_sec: None,
        btime_nsec: 0,
    }
}

fn gnu_dev_makedev(major: u32, minor: u32) -> u64 {
    let maj = u64::from(major);
    let min = u64::from(minor);
    (min & 0xff)
        | ((maj & 0xfff) << 8)
        | ((min & !0xff) << 12)
        | ((maj & !0xfff) << 32)
}

fn decode_statx(stx: &[u8; 256]) -> FileStat {
    let mask = u32::from_le_bytes(stx[0..4].try_into().unwrap());
    let blksize = i64::from(u32::from_le_bytes(stx[4..8].try_into().unwrap()));
    let nlink = u64::from(u32::from_le_bytes(stx[16..20].try_into().unwrap()));
    let uid = u32::from_le_bytes(stx[20..24].try_into().unwrap());
    let gid = u32::from_le_bytes(stx[24..28].try_into().unwrap());
    let mode = u32::from(u16::from_le_bytes(stx[28..30].try_into().unwrap()));
    let ino = u64::from_le_bytes(stx[32..40].try_into().unwrap());
    let size = i64::from_le_bytes(stx[40..48].try_into().unwrap());
    let blocks_512 = i64::from_le_bytes(stx[48..56].try_into().unwrap());
    let atime_sec = i64::from_le_bytes(stx[64..72].try_into().unwrap());
    let atime_nsec = i64::from(u32::from_le_bytes(stx[72..76].try_into().unwrap()));
    let (btime_sec, btime_nsec) = if (mask & (STATX_BTIME as u32)) != 0 {
        (
            Some(i64::from_le_bytes(stx[80..88].try_into().unwrap())),
            i64::from(u32::from_le_bytes(stx[88..92].try_into().unwrap())),
        )
    } else {
        (None, 0)
    };
    let ctime_sec = i64::from_le_bytes(stx[96..104].try_into().unwrap());
    let ctime_nsec = i64::from(u32::from_le_bytes(stx[104..108].try_into().unwrap()));
    let mtime_sec = i64::from_le_bytes(stx[112..120].try_into().unwrap());
    let mtime_nsec = i64::from(u32::from_le_bytes(stx[120..124].try_into().unwrap()));
    let rdev_maj = u32::from_le_bytes(stx[128..132].try_into().unwrap());
    let rdev_min = u32::from_le_bytes(stx[132..136].try_into().unwrap());
    let dev_maj = u32::from_le_bytes(stx[136..140].try_into().unwrap());
    let dev_min = u32::from_le_bytes(stx[140..144].try_into().unwrap());
    FileStat {
        dev: gnu_dev_makedev(dev_maj, dev_min),
        ino,
        nlink,
        mode,
        uid,
        gid,
        rdev: gnu_dev_makedev(rdev_maj, rdev_min),
        size,
        blksize,
        blocks_512,
        atime_sec,
        atime_nsec,
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        btime_sec,
        btime_nsec,
    }
}

fn stat_at_single(dirfd: isize, c_path_ptr: usize, follow_symlinks: bool) -> Result<FileStat, i32> {
    let flags = if follow_symlinks {
        0
    } else {
        AT_SYMLINK_NOFOLLOW
    };
    let mut stx = [0u8; 256];
    match cvt(unsafe {
        syscall5(
            SYS_STATX,
            dirfd as usize,
            c_path_ptr,
            flags,
            STATX_BASIC_STATS | STATX_BTIME,
            stx.as_mut_ptr() as usize,
        )
    }) {
        Ok(_) => return Ok(decode_statx(&stx)),
        Err(ENOSYS) => {}
        Err(e) => return Err(e),
    }
    let mut st = [0u8; 144];
    cvt(unsafe {
        syscall4(
            SYS_NEWFSTATAT,
            dirfd as usize,
            c_path_ptr,
            st.as_mut_ptr() as usize,
            flags,
        )
    })?;
    Ok(decode_file_stat(&st))
}

fn read_from_fd(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    loop {
        match cvt(unsafe {
            syscall3(
                SYS_READ,
                fd as isize as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        }) {
            Ok(n) => return Ok(n),
            Err(e) if e == EINTR => continue,
            Err(e) => return Err(e),
        }
    }
}

fn set_signal_disposition(sig: usize, handler: usize) {
    #[repr(C)]
    struct KernelSigaction {
        sa_handler: usize,
        sa_flags: usize,
        sa_restorer: usize,
        sa_mask: u64,
    }
    let act = KernelSigaction {
        sa_handler: handler,
        sa_flags: 0,
        sa_restorer: 0,
        sa_mask: 0,
    };
    let _ = unsafe {
        syscall4(
            SYS_RT_SIGACTION,
            sig,
            (&act as *const KernelSigaction) as usize,
            0,
            8,
        )
    };
}

pub fn reset_sigpipe() {
    set_signal_disposition(SIGPIPE, 0);
}

static DD_SIGUSR1_COUNT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

extern "C" fn dd_on_sigusr1(_sig: i32) {
    DD_SIGUSR1_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
}

#[unsafe(naked)]
unsafe extern "C" fn dd_sigreturn_trampoline() {
    core::arch::naked_asm!("mov rax, 15", "syscall");
}

fn dd_flags_to_linux(flags: u32) -> usize {
    let mut out = 0usize;
    if (flags & DD_O_APPEND) != 0 {
        out |= O_APPEND;
    }
    if (flags & DD_O_DIRECT) != 0 {
        out |= O_DIRECT;
    }
    if (flags & DD_O_DIRECTORY) != 0 {
        out |= O_DIRECTORY;
    }
    if (flags & DD_O_DSYNC) != 0 {
        out |= O_DSYNC;
    }
    if (flags & DD_O_NOATIME) != 0 {
        out |= O_NOATIME;
    }
    if (flags & DD_O_NOCTTY) != 0 {
        out |= O_NOCTTY;
    }
    if (flags & DD_O_NOFOLLOW) != 0 {
        out |= O_NOFOLLOW;
    }
    if (flags & DD_O_NONBLOCK) != 0 {
        out |= O_NONBLOCK;
    }
    if (flags & DD_O_SYNC) != 0 {
        out |= O_SYNC;
    }
    if (flags & DD_O_CREAT) != 0 {
        out |= O_CREAT;
    }
    if (flags & DD_O_EXCL) != 0 {
        out |= O_EXCL;
    }
    if (flags & DD_O_TRUNC) != 0 {
        out |= O_TRUNC;
    }
    out
}

static STDERR_WRITE_ERROR: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn move_fd_above_stdio(fd: i32) -> i32 {
    if (0..=2).contains(&fd) {
        if let Ok(new_fd) = cvt(unsafe {
            syscall3(SYS_FCNTL, fd as usize, F_DUPFD_CLOEXEC, 3)
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as usize) };
            return new_fd as i32;
        }
    }
    fd
}

pub struct LinuxX86_64Sys {
    sanitized_env: Option<Vec<(Vec<u8>, Vec<u8>)>>,
}

fn execve_with_raw_cstrs(
    file: &[u8],
    argv: &[&[u8]],
    env_cstrs: Vec<Vec<u8>>,
    path_lookup: Vec<u8>,
) -> i32 {
    if file.is_empty() || file.contains(&0) {
        return ENOENT;
    }
    let mut env_ptrs: Vec<*const u8> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(core::ptr::null());

    let mut arg_cstrs: Vec<Vec<u8>> = Vec::with_capacity(argv.len());
    for &a in argv {
        let mut s = Vec::with_capacity(a.len() + 1);
        s.extend_from_slice(a);
        s.push(0);
        arg_cstrs.push(s);
    }
    let mut arg_ptrs: Vec<*const u8> = arg_cstrs.iter().map(|s| s.as_ptr()).collect();
    arg_ptrs.push(core::ptr::null());

    let try_exec = |path_c: &[u8]| -> i32 {
        let err = cvt(unsafe {
            syscall3(
                SYS_EXECVE,
                path_c.as_ptr() as usize,
                arg_ptrs.as_ptr() as usize,
                env_ptrs.as_ptr() as usize,
            )
        })
        .unwrap_err();
        if err == ENOEXEC {
            let mut sh_args: Vec<*const u8> = Vec::with_capacity(arg_ptrs.len() + 2);
            sh_args.push(b"/bin/sh\0".as_ptr());
            sh_args.push(path_c.as_ptr());
            if arg_ptrs.len() > 1 {
                sh_args.extend_from_slice(&arg_ptrs[1..]);
            } else {
                sh_args.push(core::ptr::null());
            }
            let _ = unsafe {
                syscall3(
                    SYS_EXECVE,
                    b"/bin/sh\0".as_ptr() as usize,
                    sh_args.as_ptr() as usize,
                    env_ptrs.as_ptr() as usize,
                )
            };
        }
        err
    };

    if file.contains(&b'/') {
        if let Ok(c) = to_c_path(file) {
            return try_exec(&c);
        }
        return ENOENT;
    }

    let mut seen_eacces = false;
    let mut last_err = ENOENT;
    for dir in path_lookup.split(|&b| b == b':') {
        let mut full = Vec::with_capacity(dir.len() + 1 + file.len() + 1);
        if dir.is_empty() {
            full.extend_from_slice(file);
        } else {
            full.extend_from_slice(dir);
            if !dir.ends_with(b"/") {
                full.push(b'/');
            }
            full.extend_from_slice(file);
        }
        full.push(0);
        let err = try_exec(&full);
        if err == EACCES {
            seen_eacces = true;
            last_err = err;
        } else if err != ENOENT {
            return err;
        }
    }
    if seen_eacces { EACCES } else { last_err }
}

fn execve_with_env_pairs(
    file: &[u8],
    argv: &[&[u8]],
    env_pairs: Vec<(Vec<u8>, Vec<u8>)>,
    path_lookup: Vec<u8>,
) -> i32 {
    let mut env_cstrs: Vec<Vec<u8>> = Vec::with_capacity(env_pairs.len());
    for (kb, vb) in env_pairs {
        let mut item = Vec::with_capacity(kb.len() + 1 + vb.len() + 1);
        item.extend_from_slice(&kb);
        item.push(b'=');
        item.extend_from_slice(&vb);
        item.push(0);
        env_cstrs.push(item);
    }
    execve_with_raw_cstrs(file, argv, env_cstrs, path_lookup)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KernelTermios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KernelWinsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

impl LinuxX86_64Sys {
    pub fn new() -> Self {
        STDERR_WRITE_ERROR.store(false, core::sync::atomic::Ordering::Relaxed);
        Self {
            sanitized_env: None,
        }
    }

    fn raw_os_env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        #[cfg(feature = "freestanding")]
        {
            crate::freestanding::boot_env_vars()
        }
        #[cfg(not(feature = "freestanding"))]
        {
            std::env::vars_os()
                .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect()
        }
    }

    fn ensure_sanitized_env_mut(&mut self) -> &mut Vec<(Vec<u8>, Vec<u8>)> {
        if self.sanitized_env.is_none() {
            self.sanitized_env = Some(self.raw_os_env_vars());
        }
        self.sanitized_env.as_mut().unwrap()
    }
}

impl Default for LinuxX86_64Sys {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxX86_64Sys {
    fn affinity_count(&self) -> Option<usize> {
        let mut mask = [0u8; 128];
        let n = cvt(unsafe {
            syscall3(
                SYS_SCHED_GETAFFINITY,
                0,
                mask.len(),
                mask.as_mut_ptr() as usize,
            )
        })
        .ok()?;
        let count: usize = mask[..n.min(mask.len())]
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum();
        if count > 0 { Some(count) } else { None }
    }

    fn cgroup_v2_quota(&self) -> Option<usize> {
        let data = self.read_file(b"/sys/fs/cgroup/cpu.max").ok()?;
        let mut parts = data.split(|b| b.is_ascii_whitespace()).filter(|s| !s.is_empty());
        let quota_b = parts.next()?;
        let period_b = parts.next()?;
        if quota_b == b"max" {
            return None;
        }
        let quota: u64 = core::str::from_utf8(quota_b).ok()?.parse().ok()?;
        let period: u64 = core::str::from_utf8(period_b).ok()?.parse().ok()?;
        if period == 0 {
            return None;
        }
        let limit = ((quota + period - 1) / period).max(1) as usize;
        Some(limit)
    }

    fn cpuinfo_count(&self) -> Option<usize> {
        let data = self.read_file(b"/proc/cpuinfo").ok()?;
        let count = data
            .split(|&b| b == b'\n')
            .filter(|line| line.starts_with(b"processor"))
            .count();
        if count > 0 { Some(count) } else { None }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawTimeval {
    tv_sec: i64,
    tv_usec: i64,
}

fn add_ms_to_timespec(sec: i64, nsec: i64, ms: u64) -> (i64, i64) {
    let add_sec = (ms / 1000) as i64;
    let add_nsec = ((ms % 1000) * 1_000_000) as i64;
    let total_nsec = nsec + add_nsec;
    (sec + add_sec + total_nsec / 1_000_000_000, total_nsec % 1_000_000_000)
}

fn remaining_timespec(now_sec: i64, now_nsec: i64, dl_sec: i64, dl_nsec: i64) -> Timespec {
    let mut rem_sec = dl_sec - now_sec;
    let mut rem_nsec = dl_nsec - now_nsec;
    if rem_nsec < 0 {
        rem_sec -= 1;
        rem_nsec += 1_000_000_000;
    }
    if rem_sec < 0 {
        Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }
    } else {
        Timespec {
            tv_sec: rem_sec,
            tv_nsec: rem_nsec,
        }
    }
}

fn ppoll_wait_fd(fd: i32, events: i16, timeout_ms: u32) -> Result<(), i32> {
    if timeout_ms == 0 {
        return Ok(());
    }
    let deadline = clock_gettime_ts(CLOCK_MONOTONIC)
        .ok()
        .map(|(sec, nsec)| add_ms_to_timespec(sec, nsec, timeout_ms as u64));
    let mut pfd = RawPollFd {
        fd,
        events,
        revents: 0,
    };
    loop {
        let ts = if let Some((d_sec, d_nsec)) = deadline {
            match clock_gettime_ts(CLOCK_MONOTONIC) {
                Ok((n_sec, n_nsec)) => {
                    let rem = remaining_timespec(n_sec, n_nsec, d_sec, d_nsec);
                    if rem.tv_sec == 0 && rem.tv_nsec == 0 {
                        return Err(ETIMEDOUT);
                    }
                    rem
                }
                Err(_) => Timespec {
                    tv_sec: (timeout_ms / 1000) as i64,
                    tv_nsec: ((timeout_ms % 1000) as i64) * 1_000_000,
                },
            }
        } else {
            Timespec {
                tv_sec: (timeout_ms / 1000) as i64,
                tv_nsec: ((timeout_ms % 1000) as i64) * 1_000_000,
            }
        };
        pfd.revents = 0;
        match cvt(unsafe {
            syscall5(
                SYS_PPOLL,
                (&mut pfd as *mut RawPollFd) as usize,
                1,
                (&ts as *const Timespec) as usize,
                0,
                8,
            )
        }) {
            Ok(0) => return Err(ETIMEDOUT),
            Ok(_) => return Ok(()),
            Err(e) if e == EINTR => continue,
            Err(e) => return Err(e),
        }
    }
}

fn encode_sockaddr_in4(addr: SockAddrIn4) -> [u8; 16] {
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    raw[2..4].copy_from_slice(&addr.port.to_be_bytes());
    raw[4..8].copy_from_slice(&addr.ip);
    raw
}

fn encode_sockaddr_in6(addr: SockAddrIn6) -> [u8; 28] {
    let mut raw = [0u8; 28];
    raw[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
    raw[2..4].copy_from_slice(&addr.port.to_be_bytes());
    raw[4..8].copy_from_slice(&addr.flowinfo.to_be_bytes());
    raw[8..24].copy_from_slice(&addr.ip);
    raw[24..28].copy_from_slice(&addr.scope_id.to_ne_bytes());
    raw
}

fn decode_sockaddr(buf: &[u8], len: usize) -> (Vec<u8>, u16) {
    let n = len.min(buf.len());
    if n < 2 {
        return (Vec::new(), 0);
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
    match family {
        AF_INET if n >= 8 => (
            buf[4..8].to_vec(),
            u16::from_be_bytes([buf[2], buf[3]]),
        ),
        AF_INET6 if n >= 24 => (
            buf[8..24].to_vec(),
            u16::from_be_bytes([buf[2], buf[3]]),
        ),
        AF_UNIX if n > 2 => {
            if buf[2] == 0 {
                (buf[2..n].to_vec(), 0)
            } else {
                (cstr_field(&buf[2..n]), 0)
            }
        }
        _ => (Vec::new(), 0),
    }
}

fn setsockopt_raw(
    fd: i32,
    level: usize,
    optname: usize,
    optval: *const u8,
    optlen: usize,
) -> Result<(), i32> {
    cvt(unsafe {
        syscall5(
            SYS_SETSOCKOPT,
            fd as isize as usize,
            level,
            optname,
            optval as usize,
            optlen,
        )
    })?;
    Ok(())
}

fn connect_raw(fd: i32, raw: &[u8], timeout_ms: u32) -> Result<(), i32> {
    if timeout_ms == 0 {
        cvt(unsafe {
            syscall3(
                SYS_CONNECT,
                fd as isize as usize,
                raw.as_ptr() as usize,
                raw.len(),
            )
        })?;
        return Ok(());
    }
    let orig_flags = cvt(unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_GETFL, 0) })?;
    let changed = (orig_flags & O_NONBLOCK) == 0;
    if changed {
        cvt(unsafe {
            syscall3(
                SYS_FCNTL,
                fd as isize as usize,
                F_SETFL,
                orig_flags | O_NONBLOCK,
            )
        })?;
    }
    let res = (|| -> Result<(), i32> {
        match cvt(unsafe {
            syscall3(
                SYS_CONNECT,
                fd as isize as usize,
                raw.as_ptr() as usize,
                raw.len(),
            )
        }) {
            Ok(_) => Ok(()),
            Err(e) if e == EINPROGRESS || e == EINTR => {
                ppoll_wait_fd(fd, POLLOUT, timeout_ms)?;
                let mut so_err: i32 = 0;
                let mut optlen: u32 = core::mem::size_of::<i32>() as u32;
                cvt(unsafe {
                    syscall5(
                        SYS_GETSOCKOPT,
                        fd as isize as usize,
                        SOL_SOCKET,
                        SO_ERROR,
                        (&mut so_err as *mut i32) as usize,
                        (&mut optlen as *mut u32) as usize,
                    )
                })?;
                if so_err != 0 {
                    Err(so_err)
                } else {
                    Ok(())
                }
            }
            Err(e) => Err(e),
        }
    })();
    if changed {
        let _ = unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_SETFL, orig_flags) };
    }
    res
}

fn make_ifreq(name: &[u8]) -> Result<[u8; 40], i32> {
    if name.is_empty() || name.len() >= 16 || name.contains(&0) {
        return Err(EINVAL);
    }
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name);
    Ok(ifr)
}

fn ifreq_ioctl(sock: usize, req: usize, ifr: &mut [u8; 40]) -> Result<(), i32> {
    cvt(unsafe { syscall3(SYS_IOCTL, sock, req, ifr.as_mut_ptr() as usize) })?;
    Ok(())
}

fn parse_ascii_i32(bytes: &[u8]) -> Option<i32> {
    let trimmed = core::str::from_utf8(bytes).ok()?.trim();
    trimmed.parse::<i32>().ok()
}

fn read_dir_entries_from_raw_fd(fd: i32, keep_dots: bool) -> Result<Vec<(u64, Vec<u8>, u8)>, i32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let res = cvt(unsafe {
            syscall3(
                SYS_GETDENTS64,
                fd as isize as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        });
        let n = match res {
            Ok(0) => break,
            Ok(n) => n,
            Err(ENOENT) => break,
            Err(e) => return Err(e),
        };
        let mut off = 0usize;
        while off + 19 <= n {
            let reclen = u16::from_le_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen < 19 || off + reclen > n {
                break;
            }
            let d_ino = u64::from_le_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]);
            let d_type = buf[off + 18];
            let name_slice = &buf[off + 19..off + reclen];
            let name = cstr_field(name_slice);
            if keep_dots || (name != b"." && name != b"..") {
                out.push((d_ino, name, d_type));
            }
            off += reclen;
        }
    }
    Ok(out)
}

fn read_dir_from_raw_fd(fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
    read_dir_entries_from_raw_fd(fd, false)
        .map(|ents| ents.into_iter().map(|(_, name, dt)| (name, dt)).collect())
}

impl Sys for LinuxX86_64Sys {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
        write_all_fd(1, data)
    }

    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
        let res = write_all_fd(2, data);
        if res.is_err() {
            STDERR_WRITE_ERROR.store(true, core::sync::atomic::Ordering::Relaxed);
        }
        res
    }

    fn take_stderr_error(&mut self) -> bool {
        STDERR_WRITE_ERROR.swap(false, core::sync::atomic::Ordering::Relaxed)
    }

    fn flush_stdout(&mut self) -> Result<(), i32> {
        Ok(())
    }

    fn is_tty(&self, fd: i32) -> bool {
        let mut termios = [0u8; 64];
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as usize,
                TCGETS,
                termios.as_mut_ptr() as usize,
            )
        })
        .is_ok()
    }

    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> {
        if !self.is_tty(fd) {
            return Err(ENOTTY);
        }
        let path = format!("/proc/self/fd/{fd}\0");
        let mut buf = vec![0u8; 4096];
        let n = cvt(unsafe {
            syscall4(
                SYS_READLINKAT,
                AT_FDCWD as usize,
                path.as_ptr() as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        })?;
        buf.truncate(n);
        Ok(buf)
    }

    fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        let old_c = to_c_path(oldpath)?;
        let new_c = to_c_path(newpath)?;
        cvt(unsafe {
            syscall2(
                SYS_LINK,
                old_c.as_ptr() as usize,
                new_c.as_ptr() as usize,
            )
        })
        .map(|_| ())
    }

    fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe { syscall1(SYS_UNLINK, c_path.as_ptr() as usize) }).map(|_| ())
    }

    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDONLY | O_CLOEXEC,
                0,
            )
        })? as i32;

        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let res = cvt(unsafe {
                syscall3(
                    SYS_READ,
                    fd as usize,
                    chunk.as_mut_ptr() as usize,
                    chunk.len(),
                )
            });
            match res {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(e) if e == EINTR => continue,
                Err(e) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, fd as usize) };
                    return Err(e);
                }
            }
        }
        let _ = unsafe { syscall1(SYS_CLOSE, fd as usize) };
        Ok(out)
    }

    fn geteuid(&self) -> u32 {
        (unsafe { syscall1(SYS_GETEUID, 0) }) as u32
    }

    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        if let Some(ref env) = self.sanitized_env {
            return env.clone();
        }
        self.raw_os_env_vars()
    }

    fn env_raw_entries(&self) -> Vec<Vec<u8>> {
        if let Some(ref env) = self.sanitized_env {
            return env
                .iter()
                .map(|(k, v)| {
                    let mut item = Vec::with_capacity(k.len() + 1 + v.len());
                    item.extend_from_slice(k);
                    item.push(b'=');
                    item.extend_from_slice(v);
                    item
                })
                .collect();
        }
        #[cfg(feature = "freestanding")]
        {
            crate::freestanding::boot_raw_env_entries()
        }
        #[cfg(not(feature = "freestanding"))]
        {
            std::env::vars_os()
                .map(|(k, v)| {
                    let mut item = Vec::from(k.as_bytes());
                    item.push(b'=');
                    item.extend_from_slice(v.as_bytes());
                    item
                })
                .collect()
        }
    }

    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
        if name.contains(&0) || name.contains(&b'=') {
            return None;
        }
        if let Some(ref env) = self.sanitized_env {
            return env
                .iter()
                .rfind(|(k, _)| k.as_slice() == name)
                .map(|(_, v)| v.clone());
        }
        #[cfg(feature = "freestanding")]
        {
            crate::freestanding::boot_env_var(name)
        }
        #[cfg(not(feature = "freestanding"))]
        {
            std::env::var_os(OsStr::from_bytes(name)).map(|v| v.as_bytes().to_vec())
        }
    }

    fn uname(&self) -> Result<UtsName, i32> {
        let mut buf = [0u8; 65 * 6];
        cvt(unsafe { syscall1(SYS_UNAME, buf.as_mut_ptr() as usize) })?;
        Ok(UtsName {
            sysname: cstr_field(&buf[0..65]),
            nodename: cstr_field(&buf[65..130]),
            release: cstr_field(&buf[130..195]),
            version: cstr_field(&buf[195..260]),
            machine: cstr_field(&buf[260..325]),
        })
    }

    fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> {
        cvt(unsafe { syscall2(SYS_SETHOSTNAME, name.as_ptr() as usize, name.len()) }).map(|_| ())
    }

    fn get_niceness(&self) -> Result<i32, i32> {
        let ret = cvt(unsafe { syscall2(SYS_GETPRIORITY, 0, 0) })?;
        Ok(20 - (ret as i32))
    }

    fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> {
        cvt(unsafe { syscall3(SYS_SETPRIORITY, 0, 0, niceval as isize as usize) }).map(|_| ())
    }

    fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
        self.execvp_with_env(file, argv, &[])
    }

    fn execvp_with_env(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
    ) -> i32 {
        let mut env_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (kb, vb) in self.env_vars() {
            if kb.contains(&0) || vb.contains(&0) {
                continue;
            }
            if let Some((_, new_v)) = env_overrides.iter().rfind(|(ok, _)| *ok == kb.as_slice()) {
                if !new_v.contains(&0) {
                    env_pairs.push((kb, new_v.to_vec()));
                }
            } else {
                env_pairs.push((kb, vb));
            }
        }
        for (ok, ov) in env_overrides {
            if ok.contains(&0) || ov.contains(&0) {
                continue;
            }
            if !env_pairs.iter().any(|(k, _)| k.as_slice() == *ok) {
                env_pairs.push((ok.to_vec(), ov.to_vec()));
            }
        }
        let path_env = self.env_var(b"PATH").unwrap_or_else(|| b"/bin:/usr/bin".to_vec());
        execve_with_env_pairs(file, argv, env_pairs, path_env)
    }

    fn nproc(&self, all: bool) -> usize {
        if all {
            return self
                .cpuinfo_count()
                .or_else(|| self.affinity_count())
                .unwrap_or(1)
                .max(1);
        }
        let aff = self.affinity_count().unwrap_or(1);
        match self.cgroup_v2_quota() {
            Some(quota) => aff.min(quota).max(1),
            None => aff.max(1),
        }
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let c_path = to_c_path(path)?;
        let mut size = 256usize;
        loop {
            let mut buf = vec![0u8; size];
            let n = cvt(unsafe {
                syscall4(
                    SYS_READLINKAT,
                    AT_FDCWD as usize,
                    c_path.as_ptr() as usize,
                    buf.as_mut_ptr() as usize,
                    buf.len(),
                )
            })?;
            if n < buf.len() || size >= 65536 {
                buf.truncate(n);
                return Ok(buf);
            }
            size *= 2;
        }
    }

    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> {
        let c_path = to_c_path(path)?;
        let mut st = [0u8; 144];
        cvt(unsafe {
            syscall4(
                SYS_NEWFSTATAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                st.as_mut_ptr() as usize,
                AT_SYMLINK_NOFOLLOW,
            )
        })?;
        let mode = u32::from_le_bytes([st[24], st[25], st[26], st[27]]);
        match mode & 0o170000 {
            0o120000 => Ok(FileKind::Symlink),
            0o040000 => Ok(FileKind::Dir),
            _ => Ok(FileKind::Other),
        }
    }

    fn getcwd(&self) -> Result<Vec<u8>, i32> {
        let mut buf = vec![0u8; 4096];
        let n = cvt(unsafe { syscall2(SYS_GETCWD, buf.as_mut_ptr() as usize, buf.len()) })?;
        if n > 0 && buf[n - 1] == 0 {
            buf.truncate(n - 1);
        } else {
            buf.truncate(n);
        }
        Ok(buf)
    }

    fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> {
        let mut req = Timespec {
            tv_sec: secs.min(i64::MAX as u64) as i64,
            tv_nsec: nsecs as i64,
        };
        let mut rem = Timespec { tv_sec: 0, tv_nsec: 0 };
        loop {
            match cvt(unsafe {
                syscall2(
                    SYS_NANOSLEEP,
                    (&req as *const Timespec) as usize,
                    (&mut rem as *mut Timespec) as usize,
                )
            }) {
                Ok(_) => return Ok(()),
                Err(e) if e == EINTR => req = rem,
                Err(e) => return Err(e),
            }
        }
    }

    fn sync_all(&mut self) {
        let _ = unsafe { syscall1(SYS_SYNC, 0) };
    }

    fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> {
        let c_path = to_c_path(path).map_err(|e| (SyncStep::Open, e))?;
        let mut fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDONLY | O_NONBLOCK | O_CLOEXEC,
                0,
            )
        });
        if let Err(rd_err) = fd {
            let wr_fd = cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    c_path.as_ptr() as usize,
                    O_WRONLY | O_NONBLOCK | O_CLOEXEC,
                    0,
                )
            });
            match wr_fd {
                Ok(v) => fd = Ok(v),
                Err(_) => return Err((SyncStep::Open, rd_err)),
            }
        }
        let fd = fd.unwrap() as i32;

        let mut res: Result<(), (SyncStep, i32)> = Ok(());
        let fl = cvt(unsafe { syscall3(SYS_FCNTL, fd as usize, F_GETFL, 0) });
        match fl {
            Ok(flags) => {
                if let Err(e) = cvt(unsafe {
                    syscall3(SYS_FCNTL, fd as usize, F_SETFL, flags & !O_NONBLOCK)
                }) {
                    res = Err((SyncStep::ResetNonblock, e));
                }
            }
            Err(e) => {
                res = Err((SyncStep::ResetNonblock, e));
            }
        }

        if res.is_ok() {
            let nr = match mode {
                SyncMode::File => SYS_FSYNC,
                SyncMode::Data => SYS_FDATASYNC,
                SyncMode::FileSystem => SYS_SYNCFS,
            };
            if let Err(e) = cvt(unsafe { syscall1(nr, fd as usize) }) {
                res = Err((SyncStep::Sync, e));
            }
        }

        if let Err(e) = cvt(unsafe { syscall1(SYS_CLOSE, fd as usize) }) {
            if res.is_ok() {
                res = Err((SyncStep::Close, e));
            }
        }
        res
    }

    fn clock_realtime_sec(&self) -> Result<i64, i32> {
        Ok(clock_gettime_ts(0)?.0)
    }

    fn process_exists(&self, pid: i32) -> bool {
        if pid <= 0 {
            return false;
        }
        match cvt(unsafe { syscall2(SYS_KILL, pid as isize as usize, 0) }) {
            Ok(_) => true,
            Err(e) => e == EPERM,
        }
    }

    fn get_umask(&mut self) -> u32 {
        let mask = unsafe { syscall1(SYS_UMASK, 0) } as u32;
        let _ = unsafe { syscall1(SYS_UMASK, mask as usize) };
        mask
    }

    fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        self.mknod(path, S_IFIFO | (mode & 0o7777), 0)
    }

    fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall4(
                SYS_MKNODAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                kind_and_mode as usize,
                dev as usize,
            )
        })?;
        Ok(())
    }

    fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        const ELOOP_ERR: i32 = 40;
        const O_PATH_FLAG: usize = 0o1000_0000;
        let c_path = to_c_path(path)?;
        // Race-free symlink-rejecting chmod: open with O_NOFOLLOW first, then fchmod(fd).
        match cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            )
        }) {
            Ok(fd) => {
                let res = cvt(unsafe { syscall2(SYS_FCHMOD, fd, (mode & 0o7777) as usize) });
                let _ = unsafe { syscall1(SYS_CLOSE, fd) };
                res?;
                return Ok(());
            }
            Err(ELOOP_ERR) => return Err(EOPNOTSUPP),
            Err(e) if e != EACCES && e != 6 && e != EPERM => return Err(e),
            Err(_) => {}
        }
        // Fallback for non-readable or special files: open O_PATH | O_NOFOLLOW and chmod via /proc/self/fd/<fd>.
        let fd = match cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_PATH_FLAG | O_NOFOLLOW | O_CLOEXEC,
                0,
            )
        }) {
            Ok(fd) => fd,
            Err(ELOOP_ERR) => return Err(EOPNOTSUPP),
            Err(e) => return Err(e),
        };
        let proc_path = format!("/proc/self/fd/{fd}\0");
        let res = cvt(unsafe {
            syscall3(
                SYS_FCHMODAT,
                AT_FDCWD as usize,
                proc_path.as_ptr() as usize,
                (mode & 0o7777) as usize,
            )
        });
        let _ = unsafe { syscall1(SYS_CLOSE, fd) };
        res?;
        Ok(())
    }

    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        read_from_fd(0, buf)
    }

    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
        let c_path = to_c_path(path)?;
        stat_at_single(AT_FDCWD, c_path.as_ptr() as usize, follow_symlinks)
    }

    fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> {
        let c_path = to_c_path(path)?;
        let mut sfs = [0u8; 120];
        cvt(unsafe {
            syscall2(SYS_STATFS, c_path.as_ptr() as usize, sfs.as_mut_ptr() as usize)
        })?;
        let namelen = i64::from_le_bytes(sfs[64..72].try_into().unwrap());
        if namelen <= 0 {
            Ok(255)
        } else {
            Ok(namelen as usize)
        }
    }

    fn getuid(&self) -> u32 {
        unsafe { syscall1(SYS_GETUID, 0) as u32 }
    }

    fn getgid(&self) -> u32 {
        unsafe { syscall1(SYS_GETGID, 0) as u32 }
    }

    fn getegid(&self) -> u32 {
        unsafe { syscall1(SYS_GETEGID, 0) as u32 }
    }

    fn getgroups(&self) -> Result<Vec<u32>, i32> {
        let n = cvt(unsafe { syscall2(SYS_GETGROUPS, 0, 0) })?;
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u32; n];
        let actual = cvt(unsafe { syscall2(SYS_GETGROUPS, n, buf.as_mut_ptr() as usize) })?;
        buf.truncate(actual);
        Ok(buf)
    }

    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
        let mut off = 0usize;
        while off < buf.len() {
            match cvt(unsafe {
                syscall3(
                    SYS_GETRANDOM,
                    buf[off..].as_mut_ptr() as usize,
                    buf.len() - off,
                    0,
                )
            }) {
                Ok(0) => return Err(5),
                Ok(n) => off += n,
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
                (mode & 0o7777) as usize,
            )
        })? as usize;
        let _ = unsafe { syscall1(SYS_CLOSE, fd) };
        Ok(())
    }

    fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall3(
                SYS_MKDIRAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                (mode & 0o7777) as usize,
            )
        })?;
        Ok(())
    }

    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall3(
                SYS_UNLINKAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                AT_REMOVEDIR,
            )
        })?;
        Ok(())
    }

    fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let flags = O_WRONLY | O_NONBLOCK | O_CLOEXEC | if no_create { 0 } else { O_CREAT };
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                flags,
                0o666,
            )
        })?;
        Ok(fd as i32)
    }

    fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> {
        let mut st = [0u8; 144];
        cvt(unsafe { syscall2(SYS_FSTAT, fd as isize as usize, st.as_mut_ptr() as usize) })?;
        Ok(decode_file_stat(&st))
    }

    fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
        let pos = cvt(unsafe { syscall3(SYS_LSEEK, fd as isize as usize, 0, SEEK_END) })?;
        Ok(pos as i64)
    }

    fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> {
        cvt(unsafe { syscall2(SYS_FTRUNCATE, fd as isize as usize, size as isize as usize) })?;
        Ok(())
    }

    fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
        cvt(unsafe { syscall1(SYS_CLOSE, fd as isize as usize) })?;
        Ok(())
    }

    fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> {
        cvt(unsafe { syscall2(SYS_KILL, pid as isize as usize, sig as isize as usize) })?;
        Ok(())
    }

    fn ignore_signal(&mut self, sig: i32) {
        if sig > 0 {
            set_signal_disposition(sig as usize, 1);
        }
    }

    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDONLY | O_CLOEXEC,
                0,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        read_from_fd(fd, buf)
    }

    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let flags = O_WRONLY | O_CREAT | O_CLOEXEC | if append { O_APPEND } else { O_TRUNC };
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                flags,
                0o666,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
        write_all_fd(fd, data)
    }

    fn utimensat_path(
        &mut self,
        fd: Option<i32>,
        path: Option<&[u8]>,
        times: Option<[(i64, i64); 2]>,
        no_deref: bool,
    ) -> Result<(), i32> {
        let dfd = fd.map(|f| f as isize as usize).unwrap_or(AT_FDCWD as usize);
        let c_path = match path {
            Some(p) => Some(to_c_path(p)?),
            None => None,
        };
        let path_ptr = c_path
            .as_ref()
            .map(|c| c.as_ptr() as usize)
            .unwrap_or(0);
        let ts_buf = times.map(|[(as0, an0), (ms0, mn0)]| {
            [
                Timespec {
                    tv_sec: as0,
                    tv_nsec: an0,
                },
                Timespec {
                    tv_sec: ms0,
                    tv_nsec: mn0,
                },
            ]
        });
        let ts_ptr = ts_buf
            .as_ref()
            .map(|b| b.as_ptr() as usize)
            .unwrap_or(0);
        let flags = if path.is_some() && no_deref {
            AT_SYMLINK_NOFOLLOW
        } else {
            0
        };
        cvt(unsafe { syscall4(SYS_UTIMENSAT, dfd, path_ptr, ts_ptr, flags) })?;
        Ok(())
    }

    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
        clock_gettime_ts(0)
    }

    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
        clock_gettime_ts(7)
    }

    fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe { syscall1(SYS_CHROOT, c_path.as_ptr() as usize) })?;
        Ok(())
    }

    fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe { syscall1(SYS_CHDIR, c_path.as_ptr() as usize) })?;
        Ok(())
    }

    fn setuid(&mut self, uid: u32) -> Result<(), i32> {
        cvt(unsafe { syscall1(SYS_SETUID, uid as usize) })?;
        Ok(())
    }

    fn setgid(&mut self, gid: u32) -> Result<(), i32> {
        cvt(unsafe { syscall1(SYS_SETGID, gid as usize) })?;
        Ok(())
    }

    fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> {
        let ptr = if gids.is_empty() {
            0
        } else {
            gids.as_ptr() as usize
        };
        cvt(unsafe { syscall2(SYS_SETGROUPS, gids.len(), ptr) })?;
        Ok(())
    }

    fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
        let pos = cvt(unsafe { syscall3(SYS_LSEEK, fd as isize as usize, 0, SEEK_CUR) })?;
        Ok(pos as i64)
    }

    fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> {
        let pos = cvt(unsafe {
            syscall3(SYS_LSEEK, fd as isize as usize, offset as isize as usize, SEEK_SET)
        })?;
        Ok(pos as i64)
    }

    fn stdout_is_append(&self) -> bool {
        match cvt(unsafe { syscall2(SYS_FCNTL, 1, F_GETFL) }) {
            Ok(flags) => (flags & O_APPEND) != 0,
            Err(_) => false,
        }
    }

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
    ) -> TimeoutOutcome {
        let _ = self.flush_stdout();
        if !foreground {
            let _ = unsafe { syscall2(SYS_SETPGID, 0, 0) };
        }
        set_signal_disposition(SIGTTIN, 1);
        set_signal_disposition(SIGTTOU, 1);
        // Reset SIGCHLD to SIG_DFL so wait4/pidfd_open can observe the child even if inherited SIG_IGN.
        set_signal_disposition(SIGCHLD, 0);

        let mut pipe_fds = [-1i32; 2];
        let has_pipe = cvt(unsafe {
            syscall2(SYS_PIPE2, pipe_fds.as_mut_ptr() as usize, O_CLOEXEC)
        })
        .is_ok();

        let timeout_pid = unsafe { syscall0(SYS_GETPID) } as i32;
        let child_pid_res = cvt(unsafe { syscall0(SYS_FORK) });
        let child_pid = match child_pid_res {
            Ok(p) => p as i32,
            Err(e) => {
                if has_pipe {
                    let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                    let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                }
                return TimeoutOutcome::ForkFailed(e);
            }
        };

        if child_pid == 0 {
            if has_pipe {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
            }
            let _ = unsafe { syscall2(SYS_PRCTL, PR_SET_PDEATHSIG, term_signal as isize as usize) };
            if (unsafe { syscall0(SYS_GETPPID) } as i32) != timeout_pid {
                if has_pipe {
                    let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                }
                unsafe { syscall1(SYS_EXIT_GROUP, 125) };
            }
            set_signal_disposition(SIGTTIN, 0);
            set_signal_disposition(SIGTTOU, 0);
            let errno = self.execvp(command, argv);
            if has_pipe {
                let _ = write_all_fd(pipe_fds[1], &errno.to_le_bytes());
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
            }
            let code = if errno == ENOENT { 127usize } else { 126usize };
            unsafe { syscall1(SYS_EXIT_GROUP, code) };
            unreachable!();
        }

        set_signal_disposition(SIGPIPE, 1);
        let mut exec_err_buf = [0u8; 4];
        let mut exec_err_read = 0usize;
        if has_pipe {
            let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
            while exec_err_read < 4 {
                match read_from_fd(pipe_fds[0], &mut exec_err_buf[exec_err_read..]) {
                    Ok(0) => break,
                    Ok(n) => exec_err_read += n,
                    Err(e) if e == EINTR => continue,
                    Err(_) => break,
                }
            }
            let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
        }

        let wait_child = |pid: i32| -> Result<i32, i32> {
            let mut wstatus: i32 = 0;
            loop {
                match cvt(unsafe {
                    syscall4(
                        SYS_WAIT4,
                        pid as isize as usize,
                        (&mut wstatus as *mut i32) as usize,
                        0,
                        0,
                    )
                }) {
                    Ok(_) => return Ok(wstatus),
                    Err(e) if e == EINTR => continue,
                    Err(e) => return Err(e),
                }
            }
        };

        if exec_err_read == 4 {
            let exec_errno = i32::from_le_bytes(exec_err_buf);
            let _ = wait_child(child_pid);
            return TimeoutOutcome::ExecFailed(exec_errno);
        }

        let mut timed_out = false;
        if let Some(dur) = timeout {
            let pidfd = match cvt(unsafe {
                syscall2(SYS_PIDFD_OPEN, child_pid as isize as usize, 0)
            }) {
                Ok(fd) => fd as i32,
                Err(e) => return TimeoutOutcome::WaitFailed(e),
            };

            let wait_pidfd = |fd: i32, d: (u64, u32)| -> bool {
                #[repr(C)]
                struct PollFd {
                    fd: i32,
                    events: i16,
                    revents: i16,
                }
                let mut now = Timespec { tv_sec: 0, tv_nsec: 0 };
                let _ = unsafe {
                    syscall2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (&mut now as *mut Timespec) as usize)
                };
                let add_sec = i64::try_from(d.0).unwrap_or(i64::MAX / 4).min(i64::MAX / 4);
                let mut dl_nsec = now.tv_nsec + i64::from(d.1);
                let mut dl_sec = now.tv_sec.saturating_add(add_sec);
                if dl_nsec >= 1_000_000_000 {
                    dl_sec = dl_sec.saturating_add(1);
                    dl_nsec -= 1_000_000_000;
                }
                loop {
                    let mut cur = Timespec { tv_sec: 0, tv_nsec: 0 };
                    let _ = unsafe {
                        syscall2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (&mut cur as *mut Timespec) as usize)
                    };
                    if cur.tv_sec > dl_sec || (cur.tv_sec == dl_sec && cur.tv_nsec >= dl_nsec) {
                        return false;
                    }
                    let mut rem_sec = dl_sec - cur.tv_sec;
                    let mut rem_nsec = dl_nsec - cur.tv_nsec;
                    if rem_nsec < 0 {
                        rem_sec -= 1;
                        rem_nsec += 1_000_000_000;
                    }
                    let rem = Timespec {
                        tv_sec: rem_sec,
                        tv_nsec: rem_nsec,
                    };
                    let mut pfd = PollFd {
                        fd,
                        events: POLLIN,
                        revents: 0,
                    };
                    match cvt(unsafe {
                        syscall5(
                            SYS_PPOLL,
                            (&mut pfd as *mut PollFd) as usize,
                            1,
                            (&rem as *const Timespec) as usize,
                            0,
                            8,
                        )
                    }) {
                        Ok(0) => return false,
                        Ok(_) => return true,
                        Err(e) if e == EINTR => continue,
                        Err(_) => return false,
                    }
                }
            };

            let send_target_sig = |sig: i32| {
                let _ = unsafe {
                    syscall2(SYS_KILL, child_pid as isize as usize, sig as isize as usize)
                };
                if !foreground {
                    if sig != SIGKILL {
                        set_signal_disposition(sig as usize, 1);
                    }
                    let _ = unsafe { syscall2(SYS_KILL, 0, sig as isize as usize) };
                    if sig != SIGKILL && sig != SIGCONT {
                        let _ = unsafe {
                            syscall2(SYS_KILL, child_pid as isize as usize, SIGCONT as usize)
                        };
                        set_signal_disposition(SIGCONT as usize, 1);
                        let _ = unsafe { syscall2(SYS_KILL, 0, SIGCONT as usize) };
                    }
                }
            };

            if !wait_pidfd(pidfd, dur) {
                timed_out = true;
                if let Some(msg) = verbose_term_msg {
                    let _ = write_all_fd(2, msg);
                }
                send_target_sig(term_signal);
                if let Some(ka) = kill_after {
                    if !wait_pidfd(pidfd, ka) {
                        if let Some(kmsg) = verbose_kill_msg {
                            let _ = write_all_fd(2, kmsg);
                        }
                        send_target_sig(SIGKILL);
                    }
                }
            }
            let _ = unsafe { syscall1(SYS_CLOSE, pidfd as isize as usize) };
        }

        let wstatus = match wait_child(child_pid) {
            Ok(st) => st,
            Err(e) => return TimeoutOutcome::WaitFailed(e),
        };

        if (wstatus & 0x7f) == 0 {
            TimeoutOutcome::Exited {
                timed_out,
                code: (wstatus >> 8) & 0xff,
            }
        } else {
            let sig = wstatus & 0x7f;
            let coredump = (wstatus & 0x80) != 0;
            if !timed_out && sig > 0 && sig <= 64 {
                let _ = unsafe { syscall2(SYS_PRCTL, PR_SET_DUMPABLE, 0) };
                set_signal_disposition(sig as usize, 0);
                let mask: u64 = 1u64 << ((sig - 1) as u32);
                let _ = unsafe {
                    syscall4(
                        SYS_RT_SIGPROCMASK,
                        SIG_UNBLOCK,
                        (&mask as *const u64) as usize,
                        0,
                        8,
                    )
                };
                let _ = unsafe {
                    syscall2(SYS_KILL, timeout_pid as isize as usize, sig as isize as usize)
                };
            }
            TimeoutOutcome::Signaled {
                timed_out,
                sig,
                coredump,
            }
        }
    }

    fn linkat_follow(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        follow_symlinks: bool,
    ) -> Result<(), i32> {
        let old_c = to_c_path(oldpath)?;
        let new_c = to_c_path(newpath)?;
        let flags = if follow_symlinks { AT_SYMLINK_FOLLOW } else { 0 };
        cvt(unsafe {
            syscall5(
                SYS_LINKAT,
                AT_FDCWD as usize,
                old_c.as_ptr() as usize,
                AT_FDCWD as usize,
                new_c.as_ptr() as usize,
                flags,
            )
        })
        .map(|_| ())
    }

    fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> {
        let tgt_c = to_c_path(target)?;
        let link_c = to_c_path(linkpath)?;
        cvt(unsafe {
            syscall3(
                SYS_SYMLINKAT,
                tgt_c.as_ptr() as usize,
                AT_FDCWD as usize,
                link_c.as_ptr() as usize,
            )
        })
        .map(|_| ())
    }

    fn rename_noreplace(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        noreplace: bool,
    ) -> Result<(), i32> {
        let old_c = to_c_path(oldpath)?;
        let new_c = to_c_path(newpath)?;
        let flags = if noreplace { RENAME_NOREPLACE } else { 0 };
        cvt(unsafe {
            syscall5(
                SYS_RENAMEAT2,
                AT_FDCWD as usize,
                old_c.as_ptr() as usize,
                AT_FDCWD as usize,
                new_c.as_ptr() as usize,
                flags,
            )
        })
        .map(|_| ())
    }

    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        match cvt(unsafe {
            syscall4(
                SYS_FACCESSAT2,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                mode as usize,
                AT_EACCESS,
            )
        }) {
            Ok(_) => Ok(()),
            Err(e) if e == ENOSYS => cvt(unsafe {
                syscall3(
                    SYS_FACCESSAT,
                    AT_FDCWD as usize,
                    c_path.as_ptr() as usize,
                    mode as usize,
                )
            })
            .map(|_| ()),
            Err(e) => Err(e),
        }
    }

    fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                0,
            )
        })? as i32;
        let res = read_dir_from_raw_fd(fd);
        let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
        res
    }

    fn read_dir_raw_with_ino(&self, path: &[u8]) -> Result<Vec<(u64, Vec<u8>, u8)>, i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                0,
            )
        })? as i32;
        let res = read_dir_entries_from_raw_fd(fd, true);
        let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
        res
    }

    fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let flags = O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC;
        let mut fd_res = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                flags,
                0,
            )
        });
        if fd_res == Err(EACCES) && force {
            if cvt(unsafe {
                syscall3(
                    SYS_FCHMODAT,
                    AT_FDCWD as usize,
                    c_path.as_ptr() as usize,
                    0o200,
                )
            })
            .is_ok()
            {
                fd_res = cvt(unsafe {
                    syscall4(
                        SYS_OPENAT,
                        AT_FDCWD as usize,
                        c_path.as_ptr() as usize,
                        flags,
                        0,
                    )
                });
            }
        }
        let fd = fd_res? as i32;
        let fl = match cvt(unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_GETFL, 0) }) {
            Ok(v) => v,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
                return Err(e);
            }
        };
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_FCNTL,
                fd as isize as usize,
                F_SETFL,
                fl & !O_NONBLOCK,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            return Err(e);
        }
        Ok(fd)
    }

    fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDONLY | O_DIRECTORY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC,
                0,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> {
        let nr = if data_only { SYS_FDATASYNC } else { SYS_FSYNC };
        cvt(unsafe { syscall1(nr, fd as isize as usize) }).map(|_| ())
    }

    fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32> {
        let c_path = to_c_path(path)?;
        let mut sfs = [0u8; 120];
        cvt(unsafe {
            syscall2(SYS_STATFS, c_path.as_ptr() as usize, sfs.as_mut_ptr() as usize)
        })?;
        Ok(StatFsInfo {
            f_type: u64::from_le_bytes(sfs[0..8].try_into().unwrap()),
            bsize: u64::from_le_bytes(sfs[8..16].try_into().unwrap()),
            blocks: u64::from_le_bytes(sfs[16..24].try_into().unwrap()),
            bfree: u64::from_le_bytes(sfs[24..32].try_into().unwrap()),
            bavail: u64::from_le_bytes(sfs[32..40].try_into().unwrap()),
            files: u64::from_le_bytes(sfs[40..48].try_into().unwrap()),
            ffree: u64::from_le_bytes(sfs[48..56].try_into().unwrap()),
            fsid: u64::from_le_bytes(sfs[56..64].try_into().unwrap()),
            namelen: u64::from_le_bytes(sfs[64..72].try_into().unwrap()),
            frsize: u64::from_le_bytes(sfs[72..80].try_into().unwrap()),
        })
    }

    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall3(
                SYS_FCHMODAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                (mode & 0o7777) as usize,
            )
        })?;
        Ok(())
    }

    fn open_dd_output(
        &mut self,
        path: &[u8],
        creat: bool,
        excl: bool,
        trunc: bool,
        append: bool,
    ) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let mut flags = O_RDWR | O_CLOEXEC;
        if creat {
            flags |= O_CREAT;
        }
        if excl {
            flags |= O_EXCL;
        }
        if trunc {
            flags |= O_TRUNC;
        }
        if append {
            flags |= O_APPEND;
        }
        let mut fd_res = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                flags,
                0o666,
            )
        });
        if fd_res.is_err() {
            let mut wr_flags = O_WRONLY | O_CLOEXEC;
            if creat {
                wr_flags |= O_CREAT;
            }
            if excl {
                wr_flags |= O_EXCL;
            }
            if trunc {
                wr_flags |= O_TRUNC;
            }
            if append {
                wr_flags |= O_APPEND;
            }
            fd_res = cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    c_path.as_ptr() as usize,
                    wr_flags,
                    0o666,
                )
            });
        }
        Ok(move_fd_above_stdio(fd_res? as i32))
    }

    fn run_filter_pipe(&mut self, shell_cmd: &[u8], file_env: &[u8], input: &[u8]) -> Result<i32, i32> {
        let mut pipe_fds = [0i32; 2];
        cvt(unsafe {
            syscall2(SYS_PIPE2, pipe_fds.as_mut_ptr() as usize, O_CLOEXEC)
        })?;
        let pid_res = cvt(unsafe { syscall0(SYS_FORK) });
        let pid = match pid_res {
            Ok(p) => p as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                return Err(e);
            }
        };
        if pid == 0 {
            let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
            let _ = unsafe { syscall2(SYS_DUP2, pipe_fds[0] as isize as usize, 0) };
            if pipe_fds[0] > 0 {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
            }
            let code = self.execvp_with_env(
                b"/bin/sh",
                &[b"/bin/sh", b"-c", shell_cmd],
                &[(b"FILE", file_env)],
            );
            unsafe { syscall1(SYS_EXIT_GROUP, code as isize as usize) };
            loop {}
        }
        let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
        // Ignore SIGPIPE while writing to the child pipe so early child exit returns EPIPE
        // instead of terminating the parent process, then restore the previous disposition.
        #[repr(C)]
        struct KernelSigaction {
            sa_handler: usize,
            sa_flags: usize,
            sa_restorer: usize,
            sa_mask: u64,
        }
        let mut old_pipe = KernelSigaction {
            sa_handler: 0,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        let ign_pipe = KernelSigaction {
            sa_handler: 1,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        let saved_pipe = cvt(unsafe {
            syscall4(
                SYS_RT_SIGACTION,
                SIGPIPE,
                (&ign_pipe as *const KernelSigaction) as usize,
                (&mut old_pipe as *mut KernelSigaction) as usize,
                8,
            )
        })
        .is_ok();
        let wr_res = write_all_fd(pipe_fds[1], input);
        let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
        if saved_pipe {
            let _ = unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    SIGPIPE,
                    (&old_pipe as *const KernelSigaction) as usize,
                    0,
                    8,
                )
            };
        }
        let mut status = 0i32;
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_WAIT4,
                    pid as isize as usize,
                    (&mut status as *mut i32) as usize,
                    0,
                    0,
                )
            }) {
                Ok(_) => break,
                Err(EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
        if let Err(e) = wr_res {
            if e != 32 {
                return Err(e);
            }
        }
        if (status & 0x7f) == 0 {
            Ok((status >> 8) & 0xff)
        } else {
            Ok(128 + (status & 0x7f))
        }
    }

    fn ignore_sigpipe_checked(&mut self) -> bool {
        #[repr(C)]
        struct KernelSigaction {
            sa_handler: usize,
            sa_flags: usize,
            sa_restorer: usize,
            sa_mask: u64,
        }
        let mut old = KernelSigaction {
            sa_handler: 0,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        let new_act = KernelSigaction {
            sa_handler: 1,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        let _ = unsafe {
            syscall4(
                SYS_RT_SIGACTION,
                SIGPIPE,
                (&new_act as *const KernelSigaction) as usize,
                (&mut old as *mut KernelSigaction) as usize,
                8,
            )
        };
        old.sa_handler == 0
    }

    fn spawn_filter_pipe(
        &mut self,
        shell_cmd: &[u8],
        file_env: &[u8],
        default_sigpipe: bool,
    ) -> Result<(i32, i32), i32> {
        let mut pipe_fds = [0i32; 2];
        cvt(unsafe {
            syscall2(SYS_PIPE2, pipe_fds.as_mut_ptr() as usize, O_CLOEXEC)
        })?;
        let pid_res = cvt(unsafe { syscall0(SYS_FORK) });
        let pid = match pid_res {
            Ok(p) => p as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                return Err(e);
            }
        };
        if pid == 0 {
            if default_sigpipe {
                set_signal_disposition(SIGPIPE, 0);
            }
            let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
            let _ = unsafe { syscall2(SYS_DUP2, pipe_fds[0] as isize as usize, 0) };
            if pipe_fds[0] > 0 {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
            }
            let shell = self.env_var(b"SHELL").unwrap_or_else(|| b"/bin/sh".to_vec());
            let argv0 = match shell.iter().rposition(|&b| b == b'/') {
                Some(idx) if idx + 1 < shell.len() => shell[idx + 1..].to_vec(),
                _ => shell.clone(),
            };
            let code = self.execvp_with_env(
                &shell,
                &[&argv0, b"-c", shell_cmd],
                &[(b"FILE", file_env)],
            );
            unsafe { syscall1(SYS_EXIT_GROUP, code as isize as usize) };
            loop {}
        }
        let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
        let write_fd = move_fd_above_stdio(pipe_fds[1]);
        Ok((write_fd, pid))
    }

    fn wait_filter_child(&mut self, pid: i32) -> Result<(bool, i32), i32> {
        let mut status = 0i32;
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_WAIT4,
                    pid as isize as usize,
                    (&mut status as *mut i32) as usize,
                    0,
                    0,
                )
            }) {
                Ok(_) => break,
                Err(EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
        if (status & 0x7f) == 0 {
            Ok((false, (status >> 8) & 0xff))
        } else {
            Ok((true, status & 0x7f))
        }
    }

    fn spawn_coprocess(
        &mut self,
        shell_cmd: &[u8],
        env_exact: Option<&[(&[u8], &[u8])]>,
        use_pty: bool,
        read_only_pipe: bool,
    ) -> Result<(i32, i32, i32), i32> {
        let close_fd_raw = |fd: i32| {
            if fd >= 0 {
                let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            }
        };
        let run_shell_child = |this: &mut Self| -> ! {
            set_signal_disposition(SIGPIPE, 0);
            let argv: [&[u8]; 3] = [b"sh", b"-c", shell_cmd];
            let err = if let Some(envp) = env_exact {
                this.execvp_env_full(b"/bin/sh", &argv, envp, &[], &[], &[])
            } else {
                this.execvp(b"/bin/sh", &argv)
            };
            let code = if err == ENOENT { 127 } else { 126 };
            unsafe { syscall1(SYS_EXIT_GROUP, code) };
            loop {}
        };

        if read_only_pipe {
            let mut ctop = [-1i32; 2];
            cvt(unsafe { syscall2(SYS_PIPE2, ctop.as_mut_ptr() as usize, O_CLOEXEC) })?;
            let pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
                Ok(p) => p as i32,
                Err(e) => {
                    close_fd_raw(ctop[0]);
                    close_fd_raw(ctop[1]);
                    return Err(e);
                }
            };
            if pid == 0 {
                close_fd_raw(ctop[0]);
                if ctop[1] != 1 {
                    let _ = unsafe { syscall2(SYS_DUP2, ctop[1] as isize as usize, 1) };
                    close_fd_raw(ctop[1]);
                }
                run_shell_child(self);
            }
            close_fd_raw(ctop[1]);
            let rfd = move_fd_above_stdio(ctop[0]);
            return Ok((rfd, -1, pid));
        }

        if use_pty {
            const TIOCSPTLCK: usize = 0x4004_5431;
            const TIOCGPTN: usize = 0x8004_5430;
            let master = cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    b"/dev/ptmx\0".as_ptr() as usize,
                    O_RDWR | O_NOCTTY | O_CLOEXEC,
                    0,
                )
            })? as i32;
            let unlock: i32 = 0;
            if let Err(e) = cvt(unsafe {
                syscall3(
                    SYS_IOCTL,
                    master as isize as usize,
                    TIOCSPTLCK,
                    (&unlock as *const i32) as usize,
                )
            }) {
                close_fd_raw(master);
                return Err(e);
            }
            let mut pty_nr: u32 = 0;
            if let Err(e) = cvt(unsafe {
                syscall3(
                    SYS_IOCTL,
                    master as isize as usize,
                    TIOCGPTN,
                    (&mut pty_nr as *mut u32) as usize,
                )
            }) {
                close_fd_raw(master);
                return Err(e);
            }
            let slave_path = format!("/dev/pts/{pty_nr}\0");
            let slave = match cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    slave_path.as_ptr() as usize,
                    O_RDWR,
                    0,
                )
            }) {
                Ok(fd) => fd as i32,
                Err(e) => {
                    close_fd_raw(master);
                    return Err(e);
                }
            };
            if let Ok(mut tio) = self.tcgetattr_fd(slave) {
                tio.c_iflag &= !(0x0020 | 0x0080 | 0x0040 | 0x1000);
                tio.c_iflag |= 0x0100 | 0x0004 | 0x0002 | 0x0400;
                tio.c_oflag &= !0x0001;
                tio.c_cflag &= !0x0030;
                tio.c_cflag |= 0x0080 | 0x0030 | 0x0800;
                tio.c_lflag &= !(0x0008 | 0x0010 | 0x0020 | 0x0080 | 0x0100);
                tio.c_lflag |= 0x0001;
                tio.c_cc[0] = 0o003;
                tio.c_cc[1] = 0o034;
                tio.c_cc[2] = 0o177;
                tio.c_cc[3] = 0o025;
                tio.c_cc[4] = 0o004;
                let _ = self.tcsetattr_fd(slave, false, &tio);
            }
            let pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
                Ok(p) => p as i32,
                Err(e) => {
                    close_fd_raw(slave);
                    close_fd_raw(master);
                    return Err(e);
                }
            };
            if pid == 0 {
                let _ = unsafe { syscall0(SYS_SETSID) };
                let _ = unsafe { syscall3(SYS_IOCTL, slave as isize as usize, TIOCSCTTY, 0) };
                close_fd_raw(master);
                if slave != 1 {
                    let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 1) };
                }
                if slave != 0 {
                    let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 0) };
                }
                if slave > 1 {
                    close_fd_raw(slave);
                }
                run_shell_child(self);
            }
            close_fd_raw(slave);
            let dup_master = match cvt(unsafe {
                syscall3(SYS_FCNTL, master as isize as usize, F_DUPFD_CLOEXEC, 3)
            }) {
                Ok(fd) => fd as i32,
                Err(e) => {
                    close_fd_raw(master);
                    return Err(e);
                }
            };
            let read_fd = move_fd_above_stdio(master);
            return Ok((read_fd, dup_master, pid));
        }

        let mut ptoc = [-1i32; 2];
        let mut ctop = [-1i32; 2];
        cvt(unsafe { syscall2(SYS_PIPE2, ptoc.as_mut_ptr() as usize, O_CLOEXEC) })?;
        if let Err(e) = cvt(unsafe { syscall2(SYS_PIPE2, ctop.as_mut_ptr() as usize, O_CLOEXEC) }) {
            close_fd_raw(ptoc[0]);
            close_fd_raw(ptoc[1]);
            return Err(e);
        }
        let pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(p) => p as i32,
            Err(e) => {
                close_fd_raw(ptoc[0]);
                close_fd_raw(ptoc[1]);
                close_fd_raw(ctop[0]);
                close_fd_raw(ctop[1]);
                return Err(e);
            }
        };
        if pid == 0 {
            close_fd_raw(ptoc[1]);
            close_fd_raw(ctop[0]);
            if ctop[1] != 1 {
                let _ = unsafe { syscall2(SYS_DUP2, ctop[1] as isize as usize, 1) };
                close_fd_raw(ctop[1]);
            }
            if ptoc[0] != 0 {
                let _ = unsafe { syscall2(SYS_DUP2, ptoc[0] as isize as usize, 0) };
                close_fd_raw(ptoc[0]);
            }
            run_shell_child(self);
        }
        close_fd_raw(ptoc[0]);
        close_fd_raw(ctop[1]);
        let rfd = move_fd_above_stdio(ctop[0]);
        let wfd = move_fd_above_stdio(ptoc[1]);
        Ok((rfd, wfd, pid))
    }

    fn wait_pid_status(&mut self, pid: i32, nohang: bool) -> Result<Option<i32>, i32> {
        let mut status = 0i32;
        let flags = if nohang { 1usize } else { 0usize };
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_WAIT4,
                    pid as isize as usize,
                    (&mut status as *mut i32) as usize,
                    flags,
                    0,
                )
            }) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(status)),
                Err(EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn dd_install_sigusr1(&mut self, enable_sigusr1: bool) {
        DD_SIGUSR1_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
        if !enable_sigusr1 {
            return;
        }
        #[repr(C)]
        struct KernelSigaction {
            sa_handler: usize,
            sa_flags: usize,
            sa_restorer: usize,
            sa_mask: u64,
        }
        const SA_RESTORER: usize = 0x0400_0000;
        let act = KernelSigaction {
            sa_handler: dd_on_sigusr1 as *const () as usize,
            sa_flags: SA_RESTORER,
            sa_restorer: dd_sigreturn_trampoline as *const () as usize,
            sa_mask: 1u64 << (SIGUSR1 - 1),
        };
        let _ = unsafe {
            syscall4(
                SYS_RT_SIGACTION,
                SIGUSR1,
                (&act as *const KernelSigaction) as usize,
                0,
                8,
            )
        };
    }

    fn dd_take_sigusr1(&mut self) -> u32 {
        DD_SIGUSR1_COUNT.swap(0, core::sync::atomic::Ordering::SeqCst)
    }

    fn open_dd_input_flags(&mut self, path: &[u8], flags: u32) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let open_flags = O_RDONLY | O_CLOEXEC | dd_flags_to_linux(flags);
        let fd = loop {
            match cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    c_path.as_ptr() as usize,
                    open_flags,
                    0,
                )
            }) {
                Ok(fd) => break fd as i32,
                Err(EINTR) => continue,
                Err(e) => return Err(e),
            }
        };
        Ok(move_fd_above_stdio(fd))
    }

    fn open_dd_output_flags(
        &mut self,
        path: &[u8],
        flags: u32,
        try_rdwr: bool,
    ) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let common_flags = O_CLOEXEC | dd_flags_to_linux(flags);
        let open_mode = |mode_bits: usize| -> Result<i32, i32> {
            loop {
                match cvt(unsafe {
                    syscall4(
                        SYS_OPENAT,
                        AT_FDCWD as usize,
                        c_path.as_ptr() as usize,
                        mode_bits | common_flags,
                        0o666,
                    )
                }) {
                    Ok(fd) => return Ok(fd as i32),
                    Err(EINTR) => continue,
                    Err(e) => return Err(e),
                }
            }
        };
        let fd = if try_rdwr {
            match open_mode(O_RDWR) {
                Ok(f) => f,
                Err(_) => open_mode(O_WRONLY)?,
            }
        } else {
            open_mode(O_WRONLY)?
        };
        Ok(move_fd_above_stdio(fd))
    }

    fn dd_set_fd_flags(&mut self, fd: i32, flags: u32) -> Result<(), i32> {
        let add = flags & !(DD_O_NOCTTY | DD_O_NOFOLLOW);
        if add == 0 {
            return Ok(());
        }
        let old_flags = cvt(unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_GETFL, 0) })?;
        let mut new_flags = old_flags | dd_flags_to_linux(add);
        if new_flags == old_flags && (add & DD_O_DIRECTORY) == 0 {
            return Ok(());
        }
        if (add & DD_O_DIRECTORY) != 0 {
            let st = self.fstat_fd(fd)?;
            if (st.mode & 0o170000) != 0o040000 {
                return Err(ENOTDIR);
            }
            new_flags &= !O_DIRECTORY;
        }
        if new_flags != old_flags {
            cvt(unsafe {
                syscall3(SYS_FCNTL, fd as isize as usize, F_SETFL, new_flags)
            })?;
        }
        Ok(())
    }

    fn dd_clear_direct(&mut self, fd: i32) -> Result<(), i32> {
        let old_flags = cvt(unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_GETFL, 0) })?;
        cvt(unsafe {
            syscall3(SYS_FCNTL, fd as isize as usize, F_SETFL, old_flags & !O_DIRECT)
        })?;
        Ok(())
    }

    fn write_fd_partial(&mut self, fd: i32, data: &[u8]) -> Result<usize, i32> {
        if data.is_empty() {
            return Ok(0);
        }
        cvt(unsafe {
            syscall3(
                SYS_WRITE,
                fd as isize as usize,
                data.as_ptr() as usize,
                data.len(),
            )
        })
    }

    fn get_nofile_cur(&self) -> u64 {
        let mut rlim = [1024u64; 2];
        if cvt(unsafe {
            syscall2(SYS_GETRLIMIT, RLIMIT_NOFILE, rlim.as_mut_ptr() as usize)
        })
        .is_ok()
        {
            rlim[0]
        } else {
            1024
        }
    }

    fn get_random_bytes(&self, buf: &mut [u8]) -> Result<(), i32> {
        let mut off = 0usize;
        while off < buf.len() {
            match cvt(unsafe {
                syscall3(
                    SYS_GETRANDOM,
                    buf[off..].as_mut_ptr() as usize,
                    buf.len() - off,
                    0,
                )
            }) {
                Ok(n) if n > 0 => off += n,
                Ok(_) => break,
                Err(EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn reset_sigchld_default(&mut self) {
        set_signal_disposition(SIGCHLD, 0);
    }

    fn create_sort_temp_file(&mut self, dir: &[u8]) -> Result<(i32, Vec<u8>), i32> {
        let mut seed_buf = [0u8; 8];
        if self.get_random_bytes(&mut seed_buf).is_err() {
            let pid = self.getpid() as u64;
            let (sec, nsec) = self.clock_gettime_id(CLOCK_MONOTONIC as i32).unwrap_or((1, 1));
            let mix = pid ^ (sec as u64).rotate_left(17) ^ (nsec as u64);
            seed_buf = mix.to_ne_bytes();
        }
        let mut state = u64::from_ne_bytes(seed_buf) | 1;
        let slash = if dir.ends_with(b"/") { &b""[..] } else { &b"/"[..] };
        const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        for attempt in 0..128usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut x = state.wrapping_add(attempt as u64);
            let mut path = Vec::with_capacity(dir.len() + slash.len() + 11);
            path.extend_from_slice(dir);
            path.extend_from_slice(slash);
            path.extend_from_slice(b"sort");
            for _ in 0..6 {
                path.push(ALPHABET[(x % 62) as usize]);
                x /= 62;
            }
            let c_path = to_c_path(&path)?;
            let res = cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    c_path.as_ptr() as usize,
                    O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
                    0o600,
                )
            });
            match res {
                Ok(raw_fd) => {
                    let mut out_fd = raw_fd as i32;
                    if out_fd <= 2 {
                        match cvt(unsafe { syscall3(SYS_FCNTL, raw_fd, F_DUPFD_CLOEXEC, 3) }) {
                            Ok(dup_fd) => {
                                let _ = unsafe { syscall1(SYS_CLOSE, raw_fd) };
                                out_fd = dup_fd as i32;
                            }
                            Err(e) => {
                                let _ = unsafe { syscall1(SYS_CLOSE, raw_fd) };
                                let _ = self.unlink(&path);
                                return Err(e);
                            }
                        }
                    }
                    return Ok((out_fd, path));
                }
                Err(EEXIST) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(EEXIST)
    }

    fn spawn_sort_compressor(
        &mut self,
        prog: &[u8],
        temp_fd: i32,
        decompress: bool,
    ) -> Result<(i32, i32), i32> {
        self.reset_sigchld_default();
        if decompress {
            let _ = self.lseek_set(temp_fd, 0);
        }
        let mut data_fds = [0i32; 2];
        cvt(unsafe { syscall2(SYS_PIPE2, data_fds.as_mut_ptr() as usize, O_CLOEXEC) })?;
        let mut err_fds = [0i32; 2];
        if let Err(e) = cvt(unsafe { syscall2(SYS_PIPE2, err_fds.as_mut_ptr() as usize, O_CLOEXEC) }) {
            let _ = unsafe { syscall1(SYS_CLOSE, data_fds[0] as isize as usize) };
            let _ = unsafe { syscall1(SYS_CLOSE, data_fds[1] as isize as usize) };
            return Err(e);
        }
        let pid_res = cvt(unsafe { syscall0(SYS_FORK) });
        let pid = match pid_res {
            Ok(p) => p as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, data_fds[0] as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, data_fds[1] as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, err_fds[0] as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, err_fds[1] as isize as usize) };
                return Err(e);
            }
        };
        if pid == 0 {
            set_signal_disposition(SIGPIPE, 0);
            set_signal_disposition(SIGCHLD, 0);
            let _ = unsafe { syscall1(SYS_CLOSE, err_fds[0] as isize as usize) };
            if decompress {
                let _ = unsafe { syscall1(SYS_CLOSE, data_fds[0] as isize as usize) };
                let _ = unsafe { syscall2(SYS_DUP2, temp_fd as isize as usize, 0) };
                if temp_fd != 0 {
                    let _ = unsafe { syscall1(SYS_CLOSE, temp_fd as isize as usize) };
                }
                let _ = unsafe { syscall2(SYS_DUP2, data_fds[1] as isize as usize, 1) };
                if data_fds[1] != 1 {
                    let _ = unsafe { syscall1(SYS_CLOSE, data_fds[1] as isize as usize) };
                }
                let err = self.execvp(prog, &[prog, b"-d"]);
                let _ = write_all_fd(err_fds[1], &err.to_ne_bytes());
            } else {
                let _ = unsafe { syscall1(SYS_CLOSE, data_fds[1] as isize as usize) };
                let _ = unsafe { syscall2(SYS_DUP2, data_fds[0] as isize as usize, 0) };
                if data_fds[0] != 0 {
                    let _ = unsafe { syscall1(SYS_CLOSE, data_fds[0] as isize as usize) };
                }
                let _ = unsafe { syscall2(SYS_DUP2, temp_fd as isize as usize, 1) };
                if temp_fd != 1 {
                    let _ = unsafe { syscall1(SYS_CLOSE, temp_fd as isize as usize) };
                }
                let err = self.execvp(prog, &[prog]);
                let _ = write_all_fd(err_fds[1], &err.to_ne_bytes());
            }
            let _ = unsafe { syscall1(SYS_CLOSE, err_fds[1] as isize as usize) };
            unsafe { syscall1(SYS_EXIT_GROUP, 127) };
            loop {}
        }
        let _ = unsafe { syscall1(SYS_CLOSE, err_fds[1] as isize as usize) };
        let parent_fd = if decompress {
            let _ = unsafe { syscall1(SYS_CLOSE, data_fds[1] as isize as usize) };
            data_fds[0]
        } else {
            let _ = unsafe { syscall1(SYS_CLOSE, data_fds[0] as isize as usize) };
            data_fds[1]
        };
        let mut ebuf = [0u8; 4];
        let en = read_from_fd(err_fds[0], &mut ebuf).unwrap_or(0);
        let _ = unsafe { syscall1(SYS_CLOSE, err_fds[0] as isize as usize) };
        if en == 4 {
            let errno = i32::from_ne_bytes(ebuf);
            let _ = unsafe { syscall1(SYS_CLOSE, parent_fd as isize as usize) };
            let _ = self.wait_filter_child(pid);
            return Err(errno);
        }
        Ok((parent_fd, pid))
    }

    fn inotify_init(&mut self) -> Result<i32, i32> {
        cvt(unsafe { syscall1(SYS_INOTIFY_INIT1, IN_NONBLOCK | IN_CLOEXEC) }).map(|fd| fd as i32)
    }

    fn inotify_add_watch(&mut self, fd: i32, path: &[u8], mask: u32) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall3(
                SYS_INOTIFY_ADD_WATCH,
                fd as isize as usize,
                c_path.as_ptr() as usize,
                mask as usize,
            )
        })
        .map(|wd| wd as i32)
    }

    fn inotify_rm_watch(&mut self, fd: i32, wd: i32) -> Result<(), i32> {
        cvt(unsafe {
            syscall2(
                SYS_INOTIFY_RM_WATCH,
                fd as isize as usize,
                wd as isize as usize,
            )
        })?;
        Ok(())
    }

    fn inotify_read_events(&mut self, fd: i32) -> Result<Vec<InotifyEvent>, i32> {
        let mut raw = [0u8; 4096];
        let mut out = Vec::new();
        loop {
            match read_from_fd(fd, &mut raw) {
                Ok(0) => break,
                Ok(n) => {
                    let mut off = 0usize;
                    while off + 16 <= n {
                        let wd = i32::from_ne_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
                        let mask = u32::from_ne_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
                        let cookie = u32::from_ne_bytes([raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11]]);
                        let len = u32::from_ne_bytes([raw[off + 12], raw[off + 13], raw[off + 14], raw[off + 15]]) as usize;
                        off += 16;
                        let name_end = (off + len).min(n);
                        let raw_name = &raw[off..name_end];
                        let nul_pos = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
                        out.push(InotifyEvent {
                            wd,
                            mask,
                            cookie,
                            name: raw_name[..nul_pos].to_vec(),
                        });
                        off = name_end;
                    }
                    if !out.is_empty() {
                        break;
                    }
                }
                Err(e) if e == EAGAIN => break,
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn poll_tail(
        &mut self,
        inotify_fd: Option<i32>,
        monitor_stdout: bool,
        timeout_ms: i32,
    ) -> Result<(bool, bool), i32> {
        let mut pfds = [
            RawPollFd { fd: -1, events: 0, revents: 0 },
            RawPollFd { fd: -1, events: 0, revents: 0 },
        ];
        let mut nfds = 0usize;
        let mut ino_idx = None;
        let mut out_idx = None;
        if let Some(fd) = inotify_fd {
            ino_idx = Some(nfds);
            pfds[nfds] = RawPollFd { fd, events: POLLIN, revents: 0 };
            nfds += 1;
        }
        if monitor_stdout {
            out_idx = Some(nfds);
            pfds[nfds] = RawPollFd { fd: 1, events: 0, revents: 0 };
            nfds += 1;
        }
        if nfds == 0 {
            return Ok((false, false));
        }
        loop {
            match cvt(unsafe {
                syscall3(
                    SYS_POLL,
                    pfds.as_mut_ptr() as usize,
                    nfds,
                    timeout_ms as isize as usize,
                )
            }) {
                Ok(_) => break,
                Err(EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
        let fd_ready = ino_idx.is_some_and(|i| (pfds[i].revents & POLLIN) != 0);
        let stdout_broken =
            out_idx.is_some_and(|i| (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
        Ok((fd_ready, stdout_broken))
    }

    fn open_tail_read(&mut self, path: &[u8], nonblocking: bool) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let flags = O_RDONLY | O_CLOEXEC | if nonblocking { O_NONBLOCK } else { 0 };
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                flags,
                0,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn open_dir_at(&mut self, dirfd: i32, name: &[u8], nofollow: bool) -> Result<i32, i32> {
        let c_name = to_c_path(name)?;
        let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | if nofollow { O_NOFOLLOW } else { 0 };
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                flags,
                0,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn read_dir_fd(&mut self, fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        read_dir_from_raw_fd(fd)
    }

    fn fstat_at(&self, dirfd: i32, name: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
        let c_name = to_c_path(name)?;
        stat_at_single(dirfd as isize, c_name.as_ptr() as usize, follow_symlinks)
    }

    fn unlink_at(&mut self, dirfd: i32, name: &[u8], remove_dir: bool) -> Result<(), i32> {
        let c_name = to_c_path(name)?;
        let flags = if remove_dir { AT_REMOVEDIR } else { 0 };
        cvt(unsafe {
            syscall3(
                SYS_UNLINKAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                flags,
            )
        })?;
        Ok(())
    }

    fn euidaccess_at(&self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        let c_name = to_c_path(name)?;
        match cvt(unsafe {
            syscall4(
                SYS_FACCESSAT2,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                mode as usize,
                AT_EACCESS,
            )
        }) {
            Ok(_) => Ok(()),
            Err(e) if e == ENOSYS || e == EPERM => cvt(unsafe {
                syscall3(
                    SYS_FACCESSAT,
                    dirfd as isize as usize,
                    c_name.as_ptr() as usize,
                    mode as usize,
                )
            })
            .map(|_| ()),
            Err(e) => Err(e),
        }
    }

    fn fchmod_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        let c_name = to_c_path(name)?;
        cvt(unsafe {
            syscall3(
                SYS_FCHMODAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                (mode & 0o7777) as usize,
            )
        })?;
        Ok(())
    }

    fn ficlone_fd(&mut self, dst_fd: i32, src_fd: i32) -> Result<(), i32> {
        const FICLONE: usize = 0x4004_9409;
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                dst_fd as isize as usize,
                FICLONE,
                src_fd as isize as usize,
            )
        })?;
        Ok(())
    }

    fn chown_path(
        &mut self,
        path: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        deref: bool,
    ) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        let raw_uid = uid.unwrap_or(u32::MAX) as usize;
        let raw_gid = gid.unwrap_or(u32::MAX) as usize;
        let flags = if deref { 0 } else { AT_SYMLINK_NOFOLLOW };
        cvt(unsafe {
            syscall5(
                SYS_FCHOWNAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                raw_uid,
                raw_gid,
                flags,
            )
        })?;
        Ok(())
    }

    fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
                0o600,
            )
        })?;
        Ok(fd as i32)
    }

    fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32> {
        cvt(unsafe { syscall2(SYS_DUP2, oldfd as isize as usize, newfd as isize as usize) })?;
        Ok(())
    }

    fn cpu_avx_support(&self) -> (bool, bool) {
        #[allow(unused_unsafe)]
        let (mut avx2, mut avx512) = unsafe {
            let l0 = core::arch::x86_64::__cpuid(0);
            if l0.eax < 7 {
                (false, false)
            } else {
                let l1 = core::arch::x86_64::__cpuid(1);
                let has_osxsave = (l1.ecx & (1 << 27)) != 0;
                let has_avx = (l1.ecx & (1 << 28)) != 0;
                if !has_osxsave || !has_avx {
                    (false, false)
                } else {
                    let xcr0 = core::arch::x86_64::_xgetbv(0);
                    let os_avx = (xcr0 & 0x6) == 0x6;
                    let os_avx512 = (xcr0 & 0xe6) == 0xe6;
                    let l7 = core::arch::x86_64::__cpuid_count(7, 0);
                    let a2 = os_avx && (l7.ebx & (1 << 5)) != 0;
                    let a512f = (l7.ebx & (1 << 16)) != 0;
                    let a512bw = (l7.ebx & (1 << 30)) != 0;
                    (a2, os_avx512 && a512f && a512bw)
                }
            }
        };
        if let Some(tunables) = self.env_var(b"GLIBC_TUNABLES") {
            for item in tunables.split(|&b| b == b':') {
                if let Some(rest) = item.strip_prefix(b"glibc.cpu.hwcaps=") {
                    for tok in rest.split(|&b| b == b',') {
                        if tok == b"-AVX2" {
                            avx2 = false;
                        } else if tok == b"-AVX512F" || tok == b"-AVX512BW" {
                            avx512 = false;
                        }
                    }
                }
            }
        }
        (avx2, avx512)
    }

    fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        let c_old = to_c_path(oldpath)?;
        let c_new = to_c_path(newpath)?;
        cvt(unsafe {
            syscall5(
                SYS_RENAMEAT2,
                AT_FDCWD as usize,
                c_old.as_ptr() as usize,
                AT_FDCWD as usize,
                c_new.as_ptr() as usize,
                2, // RENAME_EXCHANGE
            )
        })?;
        Ok(())
    }

    fn open_create_mode(
        &mut self,
        path: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let mut flags = O_WRONLY | O_CREAT | O_CLOEXEC;
        if trunc {
            flags |= O_TRUNC;
        }
        if excl {
            flags |= O_EXCL;
        }
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                flags,
                (mode & 0o7777) as usize,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn execvp_env_full(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: &[(&[u8], &[u8])],
        default_sigs: &[i32],
        ignore_sigs: &[i32],
        block_sigs: &[i32],
    ) -> i32 {
        for &sig in default_sigs {
            if (1..=64).contains(&sig) {
                set_signal_disposition(sig as usize, 0);
            }
        }
        for &sig in ignore_sigs {
            if (1..=64).contains(&sig) {
                set_signal_disposition(sig as usize, 1);
            }
        }
        if !block_sigs.is_empty() {
            let mut mask = 0u64;
            for &sig in block_sigs {
                if (1..=64).contains(&sig) {
                    mask |= 1u64 << ((sig - 1) as u32);
                }
            }
            if mask != 0 {
                let _ = unsafe {
                    syscall4(
                        SYS_RT_SIGPROCMASK,
                        SIG_BLOCK,
                        (&mask as *const u64) as usize,
                        0,
                        8,
                    )
                };
            }
        }
        let mut env_pairs = Vec::with_capacity(env_exact.len());
        let mut path_lookup = None;
        for &(k, v) in env_exact {
            if k.contains(&0) || v.contains(&0) {
                continue;
            }
            if k == b"PATH" {
                path_lookup = Some(v.to_vec());
            }
            env_pairs.push((k.to_vec(), v.to_vec()));
        }
        let path_env = path_lookup.unwrap_or_else(|| b"/bin:/usr/bin".to_vec());
        execve_with_env_pairs(file, argv, env_pairs, path_env)
    }

    fn execvp_raw_env(&mut self, file: &[u8], argv: &[&[u8]], env_raw: &[&[u8]]) -> i32 {
        let mut env_cstrs: Vec<Vec<u8>> = Vec::with_capacity(env_raw.len());
        let mut path_lookup = None;
        for &entry in env_raw {
            if entry.contains(&0) {
                continue;
            }
            if path_lookup.is_none() {
                if let Some(p) = entry.strip_prefix(b"PATH=") {
                    path_lookup = Some(p.to_vec());
                }
            }
            let mut item = Vec::with_capacity(entry.len() + 1);
            item.extend_from_slice(entry);
            item.push(0);
            env_cstrs.push(item);
        }
        let path_env = path_lookup.unwrap_or_else(|| b"/bin:/usr/bin".to_vec());
        execve_with_raw_cstrs(file, argv, env_cstrs, path_env)
    }

    fn env_apply_signals(
        &mut self,
        actions: &[(i32, u8)],
        block_sigs: &[i32],
        unblock_sigs: &[i32],
    ) -> Result<Vec<(i32, bool, bool)>, (i32, i32, bool)> {
        #[repr(C)]
        struct KernelSigaction {
            sa_handler: usize,
            sa_flags: usize,
            sa_restorer: usize,
            sa_mask: u64,
        }
        for &(sig, mode) in actions {
            if !(1..=64).contains(&sig) {
                continue;
            }
            let noerr = mode == 3 || mode == 4;
            let handler = if mode == 1 || mode == 3 { 0 } else { 1 };
            let mut cur = KernelSigaction {
                sa_handler: 0,
                sa_flags: 0,
                sa_restorer: 0,
                sa_mask: 0,
            };
            if let Err(errno) = cvt(unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    sig as usize,
                    0,
                    (&mut cur as *mut KernelSigaction) as usize,
                    8,
                )
            }) {
                if !noerr {
                    return Err((errno, sig, false));
                }
                continue;
            }
            cur.sa_handler = handler;
            if let Err(errno) = cvt(unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    sig as usize,
                    (&cur as *const KernelSigaction) as usize,
                    0,
                    8,
                )
            }) {
                if !noerr {
                    return Err((errno, sig, false));
                }
            }
        }
        let mut mask: u64 = 0;
        if let Err(errno) = cvt(unsafe {
            syscall4(
                SYS_RT_SIGPROCMASK,
                0,
                0,
                (&mut mask as *mut u64) as usize,
                8,
            )
        }) {
            return Err((errno, 0, true));
        }
        for &sig in unblock_sigs {
            if (1..=64).contains(&sig) {
                mask &= !(1u64 << ((sig - 1) as u32));
            }
        }
        for &sig in block_sigs {
            if (1..=64).contains(&sig) {
                mask |= 1u64 << ((sig - 1) as u32);
            }
        }
        if !block_sigs.is_empty() || !unblock_sigs.is_empty() {
            if let Err(errno) = cvt(unsafe {
                syscall4(
                    SYS_RT_SIGPROCMASK,
                    SIG_SETMASK,
                    (&mask as *const u64) as usize,
                    0,
                    8,
                )
            }) {
                return Err((errno, 0, true));
            }
        }
        let mut out = Vec::with_capacity(64);
        for sig in 1i32..=64 {
            let mut cur = KernelSigaction {
                sa_handler: 0,
                sa_flags: 0,
                sa_restorer: 0,
                sa_mask: 0,
            };
            if cvt(unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    sig as usize,
                    0,
                    (&mut cur as *mut KernelSigaction) as usize,
                    8,
                )
            })
            .is_err()
            {
                continue;
            }
            let ignored = cur.sa_handler == 1;
            let blocked = ((mask >> ((sig - 1) as u32)) & 1) != 0;
            out.push((sig, blocked, ignored));
        }
        Ok(out)
    }

    fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> {
        let mut kt = KernelTermios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0u8; 19],
        };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                TCGETS,
                (&mut kt as *mut KernelTermios) as usize,
            )
        })?;
        let mut c_cc = [0u8; 32];
        c_cc[..19].copy_from_slice(&kt.c_cc);
        Ok(TermiosState {
            c_iflag: kt.c_iflag,
            c_oflag: kt.c_oflag,
            c_cflag: kt.c_cflag,
            c_lflag: kt.c_lflag,
            c_line: kt.c_line,
            c_cc,
        })
    }

    fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &TermiosState) -> Result<(), i32> {
        let mut c_cc = [0u8; 19];
        c_cc.copy_from_slice(&state.c_cc[..19]);
        let kt = KernelTermios {
            c_iflag: state.c_iflag,
            c_oflag: state.c_oflag,
            c_cflag: state.c_cflag,
            c_lflag: state.c_lflag,
            c_line: state.c_line,
            c_cc,
        };
        let req = if drain { TCSETSW } else { TCSETS };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                req,
                (&kt as *const KernelTermios) as usize,
            )
        })?;
        Ok(())
    }

    fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> {
        let mut ws = KernelWinsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                TIOCGWINSZ,
                (&mut ws as *mut KernelWinsize) as usize,
            )
        })?;
        Ok((ws.ws_row, ws.ws_col))
    }

    fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> {
        let mut ws = KernelWinsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                TIOCSWINSZ,
                (&mut ws as *mut KernelWinsize) as usize,
            )
        })?;
        Ok(())
    }

    fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> {
        cvt(unsafe {
            syscall4(
                SYS_FADVISE64,
                fd as isize as usize,
                offset as usize,
                len as usize,
                advice as isize as usize,
            )
        })?;
        Ok(())
    }

    fn reboot_cad(&mut self, hard: bool) -> Result<(), i32> {
        let cmd = if hard { 0x89abcdefusize } else { 0usize };
        cvt(unsafe { syscall4(SYS_REBOOT, 0xfee1deadusize, 672274793usize, cmd, 0) })?;
        Ok(())
    }

    fn reboot_action(&mut self, cmd: u32) -> Result<(), i32> {
        cvt(unsafe {
            syscall4(
                SYS_REBOOT,
                0xfee1deadusize,
                672274793usize,
                cmd as usize,
                0,
            )
        })?;
        Ok(())
    }

    fn setpgid_self(&mut self, foreground: bool) -> Result<(), (&'static [u8], i32)> {
        if let Err(e) = cvt(unsafe { syscall2(SYS_SETPGID, 0, 0) }) {
            return Err((b"setpgid failed", e));
        }
        if foreground {
            if let Ok(c_tty) = to_c_path(b"/dev/tty") {
                if let Ok(fd) = cvt(unsafe {
                    syscall4(
                        SYS_OPENAT,
                        AT_FDCWD as usize,
                        c_tty.as_ptr() as usize,
                        O_RDONLY | O_CLOEXEC,
                        0,
                    )
                }) {
                    let block_mask: u64 = 1u64 << (SIGTTOU - 1);
                    let mut old_mask: u64 = 0;
                    if let Err(e) = cvt(unsafe {
                        syscall4(
                            SYS_RT_SIGPROCMASK,
                            SIG_BLOCK,
                            (&block_mask as *const u64) as usize,
                            (&mut old_mask as *mut u64) as usize,
                            8,
                        )
                    }) {
                        let _ = unsafe { syscall1(SYS_CLOSE, fd) };
                        return Err((b"sigprocmask failed", e));
                    }
                    let pgrp = unsafe { syscall1(SYS_GETPGID, 0) } as i32;
                    if let Err(e) = cvt(unsafe {
                        syscall3(
                            SYS_IOCTL,
                            fd,
                            TIOCSPGRP,
                            (&pgrp as *const i32) as usize,
                        )
                    }) {
                        let _ = unsafe { syscall1(SYS_CLOSE, fd) };
                        return Err((b"tcsetpgrp failed", e));
                    }
                    if let Err(e) = cvt(unsafe {
                        syscall4(
                            SYS_RT_SIGPROCMASK,
                            SIG_SETMASK,
                            (&old_mask as *const u64) as usize,
                            0,
                            8,
                        )
                    }) {
                        let _ = unsafe { syscall1(SYS_CLOSE, fd) };
                        return Err((b"sigprocmask failed", e));
                    }
                    let _ = unsafe { syscall1(SYS_CLOSE, fd) };
                }
            }
        }
        Ok(())
    }

    fn setsid_exec(
        &mut self,
        force_fork: bool,
        wait_child: bool,
        ctty: bool,
        file: &[u8],
        argv: &[&[u8]],
    ) -> Result<i32, (&'static [u8], i32)> {
        let pid = unsafe { syscall0(SYS_GETPID) } as isize;
        let pgrp = unsafe { syscall0(SYS_GETPGRP) } as isize;
        if force_fork || pgrp == pid {
            let child_pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
                Ok(p) => p as i32,
                Err(e) => return Err((b"fork", e)),
            };
            if child_pid > 0 {
                if !wait_child {
                    return Ok(0);
                }
                let mut status = 0i32;
                loop {
                    match cvt(unsafe {
                        syscall4(
                            SYS_WAIT4,
                            child_pid as isize as usize,
                            (&mut status as *mut i32) as usize,
                            0,
                            0,
                        )
                    }) {
                        Ok(_) => break,
                        Err(EINTR) => continue,
                        Err(e) => return Err((b"wait", e)),
                    }
                }
                if (status & 0x7f) == 0 {
                    return Ok((status >> 8) & 0xff);
                }
                return Err((b"child did not exit normally", child_pid));
            }
        }
        if let Err(e) = cvt(unsafe { syscall0(SYS_SETSID) }) {
            return Err((b"setsid failed", e));
        }
        if ctty {
            if let Err(e) = cvt(unsafe { syscall3(SYS_IOCTL, 0, TIOCSCTTY, 1) }) {
                return Err((b"failed to set the controlling terminal", e));
            }
        }
        let err = self.execvp_with_env(file, argv, &[]);
        Err((b"exec", err))
    }

    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_RDWR | O_CLOEXEC,
                0,
            )
        })?;
        Ok(fd as i32)
    }

    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> {
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_PREAD64,
                    fd as isize as usize,
                    buf.as_mut_ptr() as usize,
                    buf.len(),
                    offset as usize,
                )
            }) {
                Ok(n) => return Ok(n),
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
        cvt(unsafe { syscall2(SYS_FCHMOD, fd as isize as usize, (mode & 0o7777) as usize) })?;
        Ok(())
    }

    fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32> {
        let c_new = to_c_path(new_root)?;
        let c_old = to_c_path(put_old)?;
        cvt(unsafe {
            syscall2(
                SYS_PIVOT_ROOT,
                c_new.as_ptr() as usize,
                c_old.as_ptr() as usize,
            )
        })?;
        Ok(())
    }

    fn blkpg_part(
        &mut self,
        fd: i32,
        op: i32,
        pno: i32,
        start_bytes: i64,
        length_bytes: i64,
    ) -> Result<(), i32> {
        #[repr(C)]
        struct BlkpgPartition {
            start: i64,
            length: i64,
            pno: i32,
            devname: [u8; 64],
            volname: [u8; 64],
        }
        #[repr(C)]
        struct BlkpgIoctlArg {
            op: i32,
            flags: i32,
            datalen: i32,
            data: *mut BlkpgPartition,
        }
        let mut part = BlkpgPartition {
            start: start_bytes,
            length: length_bytes,
            pno,
            devname: [0u8; 64],
            volname: [0u8; 64],
        };
        let arg = BlkpgIoctlArg {
            op,
            flags: 0,
            datalen: core::mem::size_of::<BlkpgPartition>() as i32,
            data: &mut part as *mut BlkpgPartition,
        };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                BLKPG,
                (&arg as *const BlkpgIoctlArg) as usize,
            )
        })?;
        Ok(())
    }

    fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> {
        let req = if freeze { FIFREEZE } else { FITHAW };
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, req, 0) })?;
        Ok(())
    }

    fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32> {
        let raw = cvt(unsafe {
            syscall2(SYS_GETPRIORITY, which as isize as usize, who as usize)
        })?;
        Ok(20 - (raw as i32))
    }

    fn setpriority_who(&mut self, which: i32, who: u32, prio: i32) -> Result<(), i32> {
        cvt(unsafe {
            syscall3(
                SYS_SETPRIORITY,
                which as isize as usize,
                who as usize,
                prio as isize as usize,
            )
        })?;
        Ok(())
    }

    fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32> {
        let r = cvt(unsafe {
            syscall2(SYS_IOPRIO_GET, which as isize as usize, who as isize as usize)
        })?;
        Ok(r as i32)
    }

    fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32> {
        cvt(unsafe {
            syscall3(
                SYS_IOPRIO_SET,
                which as isize as usize,
                who as isize as usize,
                ioprio as isize as usize,
            )
        })?;
        Ok(())
    }

    fn copy_file_range_fd(
        &mut self,
        fd_in: i32,
        off_in: &mut i64,
        fd_out: i32,
        off_out: &mut i64,
        len: usize,
    ) -> Result<usize, i32> {
        cvt(unsafe {
            syscall6(
                SYS_COPY_FILE_RANGE,
                fd_in as isize as usize,
                (off_in as *mut i64) as usize,
                fd_out as isize as usize,
                (off_out as *mut i64) as usize,
                len,
                0,
            )
        })
    }

    fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> {
        let c_src = to_c_path(src)?;
        let c_tgt = to_c_path(target)?;
        cvt(unsafe {
            syscall5(
                SYS_MOUNT,
                c_src.as_ptr() as usize,
                c_tgt.as_ptr() as usize,
                0,
                MS_MOVE,
                0,
            )
        })?;
        Ok(())
    }

    fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> {
        let c_tgt = to_c_path(target)?;
        cvt(unsafe { syscall2(SYS_UMOUNT2, c_tgt.as_ptr() as usize, flags as usize) })?;
        Ok(())
    }

    fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> {
        fn remove_dir_fd_iterative(root_dfd: i32) {
            const MAX_DEPTH: usize = 512;
            let mut st_root = [0u8; 144];
            if cvt(unsafe {
                syscall2(SYS_FSTAT, root_dfd as isize as usize, st_root.as_mut_ptr() as usize)
            })
            .is_err()
            {
                return;
            }
            let root_dev = decode_file_stat(&st_root).dev;
            struct Frame {
                dfd: i32,
                parent_and_name: Option<(i32, Vec<u8>)>,
                pending_dirs: Vec<Vec<u8>>,
            }
            let scan_dir = |dfd: i32, root_dev: u64| -> Vec<Vec<u8>> {
                let mut subdirs = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = match cvt(unsafe {
                        syscall3(SYS_GETDENTS64, dfd as isize as usize, buf.as_mut_ptr() as usize, buf.len())
                    }) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let mut off = 0usize;
                    while off + 19 <= n {
                        let reclen = u16::from_le_bytes([buf[off + 16], buf[off + 17]]) as usize;
                        if reclen < 19 || off + reclen > n {
                            break;
                        }
                        let name = cstr_field(&buf[off + 19..off + reclen]);
                        if name != b"." && name != b".." {
                            if let Ok(c_name) = to_c_path(&name) {
                                let mut st = [0u8; 144];
                                if cvt(unsafe {
                                    syscall4(
                                        SYS_NEWFSTATAT,
                                        dfd as isize as usize,
                                        c_name.as_ptr() as usize,
                                        st.as_mut_ptr() as usize,
                                        AT_SYMLINK_NOFOLLOW,
                                    )
                                })
                                .is_ok()
                                {
                                    let decoded = decode_file_stat(&st);
                                    if decoded.dev == root_dev {
                                        let is_dir = (decoded.mode & 0o170000) == 0o040000;
                                        if is_dir {
                                            subdirs.push(c_name);
                                        } else {
                                            let _ = unsafe {
                                                syscall3(
                                                    SYS_UNLINKAT,
                                                    dfd as isize as usize,
                                                    c_name.as_ptr() as usize,
                                                    0,
                                                )
                                            };
                                        }
                                    }
                                }
                            }
                        }
                        off += reclen;
                    }
                }
                subdirs
            };

            let mut stack: Vec<Frame> = Vec::new();
            stack.push(Frame {
                dfd: root_dfd,
                parent_and_name: None,
                pending_dirs: scan_dir(root_dfd, root_dev),
            });
            while let Some(top) = stack.last_mut() {
                if let Some(c_name) = top.pending_dirs.pop() {
                    let parent_dfd = top.dfd;
                    if stack.len() >= MAX_DEPTH {
                        continue;
                    }
                    if let Ok(child_raw) = cvt(unsafe {
                        syscall4(
                            SYS_OPENAT,
                            parent_dfd as isize as usize,
                            c_name.as_ptr() as usize,
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                            0,
                        )
                    }) {
                        let child_fd = child_raw as i32;
                        let mut st_child = [0u8; 144];
                        let same_dev = cvt(unsafe {
                            syscall2(SYS_FSTAT, child_fd as isize as usize, st_child.as_mut_ptr() as usize)
                        })
                        .is_ok_and(|_| decode_file_stat(&st_child).dev == root_dev);
                        if same_dev {
                            let child_subs = scan_dir(child_fd, root_dev);
                            if child_subs.is_empty() {
                                let _ = unsafe { syscall1(SYS_CLOSE, child_fd as isize as usize) };
                                let _ = unsafe {
                                    syscall3(
                                        SYS_UNLINKAT,
                                        parent_dfd as isize as usize,
                                        c_name.as_ptr() as usize,
                                        AT_REMOVEDIR,
                                    )
                                };
                            } else {
                                stack.push(Frame {
                                    dfd: child_fd,
                                    parent_and_name: Some((parent_dfd, c_name)),
                                    pending_dirs: child_subs,
                                });
                            }
                        } else {
                            let _ = unsafe { syscall1(SYS_CLOSE, child_fd as isize as usize) };
                        }
                    }
                } else {
                    let done = stack.pop().unwrap();
                    if let Some((parent_dfd, c_name)) = done.parent_and_name {
                        let _ = unsafe { syscall1(SYS_CLOSE, done.dfd as isize as usize) };
                        let _ = unsafe {
                            syscall3(
                                SYS_UNLINKAT,
                                parent_dfd as isize as usize,
                                c_name.as_ptr() as usize,
                                AT_REMOVEDIR,
                            )
                        };
                    }
                }
            }
        }

        match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(0) => {
                let mut sfs = [0u8; 120];
                if cvt(unsafe {
                    syscall2(SYS_FSTATFS, cfd as isize as usize, sfs.as_mut_ptr() as usize)
                })
                .is_ok()
                {
                    let f_type = u64::from_le_bytes(sfs[0..8].try_into().unwrap());
                    if f_type == STATFS_RAMFS_MAGIC || f_type == STATFS_TMPFS_MAGIC {
                        remove_dir_fd_iterative(cfd);
                    }
                }
                let _ = unsafe { syscall1(SYS_CLOSE, cfd as isize as usize) };
                unsafe { syscall1(SYS_EXIT_GROUP, 0) };
                loop {}
            }
            Ok(_) => {
                let _ = unsafe { syscall1(SYS_CLOSE, cfd as isize as usize) };
                Ok(())
            }
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, cfd as isize as usize) };
                Err(e)
            }
        }
    }

    fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
        let Ok(c_file) = to_c_path(file) else {
            return ENOENT;
        };
        let mut arg_cstrs: Vec<Vec<u8>> = Vec::with_capacity(argv.len());
        for &a in argv {
            let mut s = Vec::with_capacity(a.len() + 1);
            s.extend_from_slice(a);
            s.push(0);
            arg_cstrs.push(s);
        }
        let mut arg_ptrs: Vec<*const u8> = arg_cstrs.iter().map(|s| s.as_ptr()).collect();
        arg_ptrs.push(core::ptr::null());
        let env = self.env_vars();
        let mut env_cstrs = Vec::with_capacity(env.len());
        for (k, v) in env {
            if k.contains(&0) || v.contains(&0) {
                continue;
            }
            let mut item = Vec::with_capacity(k.len() + v.len() + 2);
            item.extend_from_slice(&k);
            item.push(b'=');
            item.extend_from_slice(&v);
            item.push(0);
            env_cstrs.push(item);
        }
        let mut env_ptrs: Vec<*const u8> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(core::ptr::null());
        let err = cvt(unsafe {
            syscall3(
                SYS_EXECVE,
                c_file.as_ptr() as usize,
                arg_ptrs.as_ptr() as usize,
                env_ptrs.as_ptr() as usize,
            )
        })
        .unwrap_err();
        if err == ENOEXEC {
            let mut sh_args: Vec<*const u8> = Vec::with_capacity(arg_ptrs.len() + 2);
            sh_args.push(b"/bin/sh\0".as_ptr());
            sh_args.push(c_file.as_ptr());
            if arg_ptrs.len() > 1 {
                sh_args.extend_from_slice(&arg_ptrs[1..]);
            } else {
                sh_args.push(core::ptr::null());
            }
            let _ = unsafe {
                syscall3(
                    SYS_EXECVE,
                    b"/bin/sh\0".as_ptr() as usize,
                    sh_args.as_ptr() as usize,
                    env_ptrs.as_ptr() as usize,
                )
            };
        }
        err
    }

    fn access_exec(&self, path: &[u8]) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall3(SYS_FACCESSAT, AT_FDCWD as usize, c_path.as_ptr() as usize, 1)
        })?;
        Ok(())
    }

    fn raw_ioctl(
        &mut self,
        fd: i32,
        set: bool,
        raw_minor: i32,
        block_major: u64,
        block_minor: u64,
    ) -> Result<(u64, u64), i32> {
        #[repr(C)]
        struct RawConfigRequest {
            raw_minor: i32,
            block_major: u64,
            block_minor: u64,
        }
        let mut rq = RawConfigRequest {
            raw_minor,
            block_major,
            block_minor,
        };
        let req = if set { RAW_SETBIND } else { RAW_GETBIND };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                req,
                (&mut rq as *mut RawConfigRequest) as usize,
            )
        })?;
        Ok((rq.block_major, rq.block_minor))
    }

    fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> {
        #[repr(C)]
        struct FloppyStruct {
            size: u32,
            sect: u32,
            head: u32,
            track: u32,
            stretch: u32,
            gap: u8,
            rate: u8,
            spec1: u8,
            fmt_gap: u8,
            name: *const u8,
        }
        let mut param = FloppyStruct {
            size: 0,
            sect: 0,
            head: 0,
            track: 0,
            stretch: 0,
            gap: 0,
            rate: 0,
            spec1: 0,
            fmt_gap: 0,
            name: core::ptr::null(),
        };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                FDGETPRM,
                (&mut param as *mut FloppyStruct) as usize,
            )
        })?;
        Ok(FloppyParam {
            size: param.size,
            sect: param.sect,
            head: param.head,
            track: param.track,
        })
    }

    fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32> {
        let req = if begin { FDFMTBEG } else { FDFMTEND };
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, req, 0) })?;
        Ok(())
    }

    fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32> {
        #[repr(C)]
        struct FormatDescr {
            device: u32,
            head: u32,
            track: u32,
        }
        let descr = FormatDescr {
            device: 0,
            head,
            track,
        };
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                FDFMTTRK,
                (&descr as *const FormatDescr) as usize,
            )
        })?;
        Ok(())
    }

    fn getpid(&self) -> i32 {
        unsafe { syscall0(SYS_GETPID) as i32 }
    }

    fn getppid(&self) -> i32 {
        unsafe { syscall0(SYS_GETPPID) as i32 }
    }

    fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> {
        cvt(unsafe {
            syscall3(
                SYS_SCHED_GETAFFINITY,
                pid as isize as usize,
                mask.len(),
                mask.as_mut_ptr() as usize,
            )
        })
    }

    fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> {
        cvt(unsafe {
            syscall3(
                SYS_SCHED_SETAFFINITY,
                pid as isize as usize,
                mask.len(),
                mask.as_ptr() as usize,
            )
        })?;
        Ok(())
    }

    fn sched_getattr_pid(&self, pid: i32) -> Result<SchedUclampAttr, i32> {
        #[repr(C)]
        struct RawSchedAttr {
            size: u32,
            sched_policy: u32,
            sched_flags: u64,
            sched_nice: i32,
            sched_priority: u32,
            sched_runtime: u64,
            sched_deadline: u64,
            sched_period: u64,
            sched_util_min: u32,
            sched_util_max: u32,
        }
        let mut raw = RawSchedAttr {
            size: core::mem::size_of::<RawSchedAttr>() as u32,
            sched_policy: 0,
            sched_flags: 0,
            sched_nice: 0,
            sched_priority: 0,
            sched_runtime: 0,
            sched_deadline: 0,
            sched_period: 0,
            sched_util_min: 0,
            sched_util_max: 0,
        };
        cvt(unsafe {
            syscall4(
                SYS_SCHED_GETATTR,
                pid as isize as usize,
                (&mut raw as *mut RawSchedAttr) as usize,
                core::mem::size_of::<RawSchedAttr>(),
                0,
            )
        })?;
        Ok(SchedUclampAttr {
            sched_policy: raw.sched_policy,
            sched_flags: raw.sched_flags,
            sched_nice: raw.sched_nice,
            sched_priority: raw.sched_priority,
            sched_runtime: raw.sched_runtime,
            sched_deadline: raw.sched_deadline,
            sched_period: raw.sched_period,
            sched_util_min: raw.sched_util_min,
            sched_util_max: raw.sched_util_max,
        })
    }

    fn sched_setattr_pid(&mut self, pid: i32, attr: &SchedUclampAttr) -> Result<(), i32> {
        #[repr(C)]
        struct RawSchedAttr {
            size: u32,
            sched_policy: u32,
            sched_flags: u64,
            sched_nice: i32,
            sched_priority: u32,
            sched_runtime: u64,
            sched_deadline: u64,
            sched_period: u64,
            sched_util_min: u32,
            sched_util_max: u32,
        }
        let raw = RawSchedAttr {
            size: core::mem::size_of::<RawSchedAttr>() as u32,
            sched_policy: attr.sched_policy,
            sched_flags: attr.sched_flags,
            sched_nice: attr.sched_nice,
            sched_priority: attr.sched_priority,
            sched_runtime: attr.sched_runtime,
            sched_deadline: attr.sched_deadline,
            sched_period: attr.sched_period,
            sched_util_min: attr.sched_util_min,
            sched_util_max: attr.sched_util_max,
        };
        cvt(unsafe {
            syscall3(
                SYS_SCHED_SETATTR,
                pid as isize as usize,
                (&raw as *const RawSchedAttr) as usize,
                0,
            )
        })?;
        Ok(())
    }

    fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> {
        cvt(unsafe { syscall2(SYS_PIDFD_OPEN, pid as isize as usize, 0) }).map(|fd| fd as i32)
    }

    fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> {
        let mut buf = [0u64; 16];
        cvt(unsafe {
            syscall2(
                SYS_FSTATFS,
                fd as isize as usize,
                buf.as_mut_ptr() as usize,
            )
        })?;
        Ok(buf[0])
    }

    fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32> {
        cvt(unsafe { syscall3(SYS_IOCTL, pidfd as isize as usize, cmd as usize, 0) })
            .map(|fd| fd as i32)
    }

    fn timerfd_open_monotonic(
        &mut self,
        sec: i64,
        nsec: i64,
    ) -> Result<i32, (&'static [u8], i32)> {
        const TFD_CLOEXEC: usize = 0o2000000;
        let fd = cvt(unsafe { syscall2(SYS_TIMERFD_CREATE, CLOCK_MONOTONIC, TFD_CLOEXEC) })
            .map_err(|e| (&b"could not create timerfd"[..], e))? as i32;
        #[repr(C)]
        struct RawItimerspec {
            it_interval: Timespec,
            it_value: Timespec,
        }
        let timer = RawItimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec {
                tv_sec: sec,
                tv_nsec: nsec,
            },
        };
        if let Err(e) = cvt(unsafe {
            syscall4(
                SYS_TIMERFD_SETTIME,
                fd as isize as usize,
                0,
                (&timer as *const RawItimerspec) as usize,
                0,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            return Err((b"could not set timer", e));
        }
        Ok(fd)
    }

    fn epoll_create_cloexec(&mut self) -> Result<i32, i32> {
        const EPOLL_CLOEXEC: usize = 0o2000000;
        cvt(unsafe { syscall1(SYS_EPOLL_CREATE1, EPOLL_CLOEXEC) }).map(|fd| fd as i32)
    }

    fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32> {
        const EPOLL_CTL_ADD: usize = 1;
        const EPOLLIN: u32 = 1;
        #[repr(C, packed)]
        struct RawEpollEvent {
            events: u32,
            data: u64,
        }
        let mut ev = RawEpollEvent {
            events: EPOLLIN,
            data: tag,
        };
        cvt(unsafe {
            syscall4(
                SYS_EPOLL_CTL,
                epfd as isize as usize,
                EPOLL_CTL_ADD,
                fd as isize as usize,
                (&mut ev as *mut RawEpollEvent) as usize,
            )
        })?;
        Ok(())
    }

    fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32> {
        const EPOLL_CTL_DEL: usize = 2;
        cvt(unsafe {
            syscall4(
                SYS_EPOLL_CTL,
                epfd as isize as usize,
                EPOLL_CTL_DEL,
                fd as isize as usize,
                0,
            )
        })?;
        Ok(())
    }

    fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32> {
        #[repr(C, packed)]
        struct RawEpollEvent {
            events: u32,
            data: u64,
        }
        let mut ev = RawEpollEvent { events: 0, data: 0 };
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_EPOLL_WAIT,
                    epfd as isize as usize,
                    (&mut ev as *mut RawEpollEvent) as usize,
                    1,
                    (-1isize) as usize,
                )
            }) {
                Ok(_) => return Ok(ev.data),
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32> {
        cvt(unsafe {
            syscall3(
                SYS_SHMGET,
                key as isize as usize,
                size,
                shmflg as isize as usize,
            )
        })
        .map(|id| id as i32)
    }

    fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32> {
        cvt(unsafe { syscall2(SYS_MSGGET, key as isize as usize, msgflg as isize as usize) })
            .map(|id| id as i32)
    }

    fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> {
        cvt(unsafe {
            syscall3(
                SYS_SEMGET,
                key as isize as usize,
                nsems as isize as usize,
                semflg as isize as usize,
            )
        })
        .map(|id| id as i32)
    }

    fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32> {
        let stripped = name.strip_prefix(b"/").unwrap_or(name);
        if stripped.is_empty() || stripped.contains(&b'/') || stripped.contains(&0) {
            return Err(22);
        }
        let c_name = to_c_path(stripped)?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_MQ_OPEN,
                c_name.as_ptr() as usize,
                O_RDWR | O_CREAT,
                (mode & 0o7777) as usize,
                0,
            )
        })? as i32;
        let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
        Ok(())
    }

    fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe { syscall1(SYS_SWAPOFF, c_path.as_ptr() as usize) })?;
        Ok(())
    }

    fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> {
        const F_GETPIPE_SZ: usize = 1032;
        cvt(unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_GETPIPE_SZ, 0) })
            .map(|v| v as i32)
    }

    fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32> {
        const F_SETPIPE_SZ: usize = 1031;
        cvt(unsafe {
            syscall3(
                SYS_FCNTL,
                fd as isize as usize,
                F_SETPIPE_SZ,
                size as isize as usize,
            )
        })
        .map(|v| v as i32)
    }

    fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> {
        const FIONREAD: usize = 0x541b;
        let mut val: i32 = 0;
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                FIONREAD,
                (&mut val as *mut i32) as usize,
            )
        })?;
        Ok(val)
    }

    fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        let flags = O_RDWR | if force { 0 } else { O_EXCL };
        cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                flags,
                0,
            )
        })
        .map(|fd| fd as i32)
    }

    fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> {
        const BLKGETSIZE64: usize = 0x8008_1272;
        const BLKSSZGET: usize = 0x1268;
        let mut blksize: u64 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                BLKGETSIZE64,
                (&mut blksize as *mut u64) as usize,
            )
        }) {
            return Err((b"BLKGETSIZE64 ioctl failed", e));
        }
        let mut secsize: i32 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                BLKSSZGET,
                (&mut secsize as *mut i32) as usize,
            )
        }) {
            return Err((b"BLKSSZGET ioctl failed", e));
        }
        Ok((blksize, secsize))
    }

    fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32> {
        const BLKDISCARD: usize = 0x1277;
        const BLKSECDISCARD: usize = 0x127d;
        const BLKZEROOUT: usize = 0x127f;
        let req = match act {
            1 => BLKZEROOUT,
            2 => BLKSECDISCARD,
            _ => BLKDISCARD,
        };
        let range = [start, len];
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                req,
                range.as_ptr() as usize,
            )
        })?;
        Ok(())
    }

    fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_WRONLY | O_NONBLOCK,
                0,
            )
        })
        .map(|fd| fd as i32)
    }

    fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32> {
        let mut val = init;
        let rv = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                req as usize,
                (&mut val as *mut i32) as usize,
            )
        })?;
        Ok((rv as i32, val))
    }

    fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> {
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                req as usize,
                val as isize as usize,
            )
        })
        .map(|rv| rv as i32)
    }

    fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        match cvt(unsafe {
            syscall4(
                SYS_FACCESSAT2,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                0,
                AT_SYMLINK_NOFOLLOW,
            )
        }) {
            Ok(_) => Ok(()),
            Err(38) | Err(22) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn acquire_pwd_lock(&mut self) -> Result<i32, i32> {
        const F_SETLKW: usize = 7;
        const F_WRLCK: i16 = 1;
        #[repr(C)]
        struct RawFlock {
            l_type: i16,
            l_whence: i16,
            l_start: i64,
            l_len: i64,
            l_pid: i32,
        }
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                b"/etc/.pwd.lock\0".as_ptr() as usize,
                O_WRONLY | O_CREAT | O_CLOEXEC,
                0o600,
            )
        })? as i32;
        let fl = RawFlock {
            l_type: F_WRLCK,
            l_whence: 0,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_FCNTL,
                fd as isize as usize,
                F_SETLKW,
                (&fl as *const RawFlock) as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            return Err(e);
        }
        Ok(fd)
    }

    fn run_editor_wait(&mut self, editor: &[u8], argv0: &[u8], file_arg: &[u8]) -> Result<i32, i32> {
        const WUNTRACED: usize = 2;
        const SIGSTOP: i32 = 19;
        match cvt(unsafe { syscall0(SYS_FORK) })? {
            0 => {
                let err = self.execvp(editor, &[argv0, file_arg]);
                let code = if err == ENOENT { 127 } else { 126 };
                unsafe { syscall1(SYS_EXIT_GROUP, code) };
                loop {}
            }
            child_u => {
                let child = child_u as i32;
                let mut wstatus: i32 = 0;
                loop {
                    match cvt(unsafe {
                        syscall4(
                            SYS_WAIT4,
                            child as isize as usize,
                            (&mut wstatus as *mut i32) as usize,
                            WUNTRACED,
                            0,
                        )
                    }) {
                        Ok(_) => {
                            if (wstatus & 0xff) == 0x7f {
                                let _ = unsafe { syscall2(SYS_KILL, 0, SIGSTOP as usize) };
                                let _ = unsafe {
                                    syscall2(SYS_KILL, child as isize as usize, SIGCONT as usize)
                                };
                                continue;
                            }
                            return Ok(wstatus);
                        }
                        Err(e) if e == EINTR => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    fn run_pty_replay(
        &mut self,
        shell: &[u8],
        command: Option<&[u8]>,
        echo: bool,
        steps: &[(u64, u32, Vec<u8>)],
    ) -> Result<i32, (&'static [u8], i32)> {
        const TIOCSPTLCK: usize = 0x4004_5431;
        const TIOCGPTN: usize = 0x8004_5430;
        const ECHO_FLAG: u32 = 0o10;

        let master = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                b"/dev/ptmx\0".as_ptr() as usize,
                O_RDWR | O_NOCTTY | O_CLOEXEC,
                0,
            )
        })
        .map_err(|e| (&b"failed to create pseudo-terminal"[..], e))? as i32;

        let unlock: i32 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                master as isize as usize,
                TIOCSPTLCK,
                (&unlock as *const i32) as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
            return Err((b"failed to create pseudo-terminal", e));
        }

        let mut pty_nr: u32 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                master as isize as usize,
                TIOCGPTN,
                (&mut pty_nr as *mut u32) as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
            return Err((b"failed to create pseudo-terminal", e));
        }

        let slave_path = format!("/dev/pts/{pty_nr}\0");
        let slave = match cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                slave_path.as_ptr() as usize,
                O_RDWR | O_NOCTTY,
                0,
            )
        }) {
            Ok(fd) => fd as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                return Err((b"failed to create pseudo-terminal", e));
            }
        };

        if let Ok(mut tio) = self.tcgetattr_fd(slave) {
            if echo {
                tio.c_lflag |= ECHO_FLAG;
            } else {
                tio.c_lflag &= !ECHO_FLAG;
            }
            let _ = self.tcsetattr_fd(slave, false, &tio);
        }

        let child = match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(0) => {
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                let _ = unsafe { syscall0(SYS_SETSID) };
                let _ = unsafe { syscall3(SYS_IOCTL, slave as isize as usize, TIOCSCTTY, 0) };
                let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 0) };
                let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 1) };
                let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 2) };
                if slave > 2 {
                    let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };
                }
                let shname = shell.rsplit(|&b| b == b'/').next().unwrap_or(shell);
                let err = match command {
                    Some(cmd) => self.execvp(shell, &[shname, b"-c", cmd]),
                    None => self.execvp(shell, &[shname, b"-i"]),
                };
                let code = if err == ENOENT { 127 } else { 126 };
                unsafe { syscall1(SYS_EXIT_GROUP, code) };
                loop {}
            }
            Ok(pid) => pid as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                return Err((b"cannot create child process", e));
            }
        };

        let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };

        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        let mut buf = [0u8; 4096];
        let mut step_idx = 0usize;
        let mut deadline = Timespec { tv_sec: 0, tv_nsec: 0 };
        let _ = unsafe {
            syscall2(
                SYS_CLOCK_GETTIME,
                CLOCK_MONOTONIC,
                (&mut deadline as *mut Timespec) as usize,
            )
        };
        if let Some((sec, nsec, _)) = steps.first() {
            deadline.tv_sec = deadline.tv_sec.saturating_add(*sec as i64);
            deadline.tv_nsec += *nsec as i64;
            if deadline.tv_nsec >= 1_000_000_000 {
                deadline.tv_sec += 1;
                deadline.tv_nsec -= 1_000_000_000;
            }
        }
        let mut sent_eof = false;

        loop {
            let mut rem_ts = Timespec { tv_sec: 0, tv_nsec: 0 };
            let use_timeout = if step_idx < steps.len() {
                let mut now = Timespec { tv_sec: 0, tv_nsec: 0 };
                let _ = unsafe {
                    syscall2(
                        SYS_CLOCK_GETTIME,
                        CLOCK_MONOTONIC,
                        (&mut now as *mut Timespec) as usize,
                    )
                };
                if now.tv_sec > deadline.tv_sec
                    || (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)
                {
                    let _ = write_all_fd(master, &steps[step_idx].2);
                    step_idx += 1;
                    if let Some((sec, nsec, _)) = steps.get(step_idx) {
                        deadline.tv_sec = now.tv_sec.saturating_add(*sec as i64);
                        deadline.tv_nsec = now.tv_nsec + (*nsec as i64);
                        if deadline.tv_nsec >= 1_000_000_000 {
                            deadline.tv_sec += 1;
                            deadline.tv_nsec -= 1_000_000_000;
                        }
                    }
                    continue;
                }
                let mut rs = deadline.tv_sec - now.tv_sec;
                let mut rn = deadline.tv_nsec - now.tv_nsec;
                if rn < 0 {
                    rs -= 1;
                    rn += 1_000_000_000;
                }
                rem_ts = Timespec { tv_sec: rs, tv_nsec: rn };
                true
            } else {
                if !sent_eof {
                    let _ = write_all_fd(master, &[4u8]);
                    sent_eof = true;
                }
                false
            };

            let mut pfd = PollFd {
                fd: master,
                events: POLLIN,
                revents: 0,
            };
            let ts_ptr = if use_timeout {
                (&rem_ts as *const Timespec) as usize
            } else {
                0
            };
            match cvt(unsafe {
                syscall5(SYS_PPOLL, (&mut pfd as *mut PollFd) as usize, 1, ts_ptr, 0, 8)
            }) {
                Ok(0) => continue,
                Ok(_) => {
                    match cvt(unsafe {
                        syscall3(SYS_READ, master as isize as usize, buf.as_mut_ptr() as usize, buf.len())
                    }) {
                        Ok(0) => break,
                        Ok(n) => {
                            let _ = write_all_fd(1, &buf[..n]);
                        }
                        Err(_) => break,
                    }
                }
                Err(e) if e == EINTR => continue,
                Err(_) => break,
            }
        }

        let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
        let mut wstatus: i32 = 0;
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_WAIT4,
                    child as isize as usize,
                    (&mut wstatus as *mut i32) as usize,
                    0,
                    0,
                )
            }) {
                Ok(_) => break,
                Err(e) if e == EINTR => continue,
                Err(_) => break,
            }
        }
        Ok(wstatus)
    }

    fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32> {
        const PR_SCHED_CORE: usize = 62;
        const PR_SCHED_CORE_GET: i32 = 0;
        let mut cookie: u64 = 0;
        let arg5 = if cmd == PR_SCHED_CORE_GET {
            (&mut cookie as *mut u64) as usize
        } else {
            0
        };
        cvt(unsafe {
            syscall5(
                SYS_PRCTL,
                PR_SCHED_CORE,
                cmd as isize as usize,
                pid as isize as usize,
                scope as isize as usize,
                arg5,
            )
        })?;
        Ok(cookie)
    }

    fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> {
        let mut nul = Vec::with_capacity(path.len() + 1);
        nul.extend_from_slice(path);
        nul.push(0);
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                nul.as_ptr() as usize,
                O_WRONLY | O_CLOEXEC,
                0,
            )
        })?;
        Ok(fd as i32)
    }

    fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> {
        let mut nul = Vec::with_capacity(path.len() + 1);
        nul.extend_from_slice(path);
        nul.push(0);
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                nul.as_ptr() as usize,
                O_WRONLY | O_NONBLOCK | O_CLOEXEC,
                0,
            )
        })?;
        Ok(fd as i32)
    }

    fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let mut pipe_fds = [-1i32; 2];
        cvt(unsafe { syscall2(SYS_PIPE2, pipe_fds.as_mut_ptr() as usize, O_CLOEXEC) })?;
        match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(0) => {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                if pipe_fds[1] != 1 {
                    let _ = unsafe { syscall2(SYS_DUP2, pipe_fds[1] as isize as usize, 1) };
                    let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                }
                let _ = self.execvp(b"zcat", &[b"zcat", path]);
                unsafe { syscall1(SYS_EXIT_GROUP, 1) };
                loop {}
            }
            Ok(pid) => {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                let mut out = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match self.read_fd(pipe_fds[0], &mut buf) {
                        Ok(0) => break,
                        Ok(n) => out.extend_from_slice(&buf[..n]),
                        Err(e) => {
                            let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                            let mut wst = 0i32;
                            let _ = unsafe {
                                syscall4(SYS_WAIT4, pid as usize, (&mut wst as *mut i32) as usize, 0, 0)
                            };
                            return Err(e);
                        }
                    }
                }
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                let mut wst = 0i32;
                let _ = unsafe {
                    syscall4(SYS_WAIT4, pid as usize, (&mut wst as *mut i32) as usize, 0, 0)
                };
                if ((wst & 0x7f) != 0) || (((wst >> 8) & 0xff) != 0) {
                    return Err(ENOENT);
                }
                Ok(out)
            }
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                Err(e)
            }
        }
    }

    fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32> {
        if let Some(flags) = restore_flags {
            cvt(unsafe { syscall3(SYS_FCNTL, 0, F_SETFL, flags as isize as usize) })?;
            return Ok(flags);
        }
        let saved = cvt(unsafe { syscall3(SYS_FCNTL, 0, F_GETFL, 0) })? as i32;
        let next = if enable {
            saved | (O_NONBLOCK as i32)
        } else {
            saved & !(O_NONBLOCK as i32)
        };
        cvt(unsafe { syscall3(SYS_FCNTL, 0, F_SETFL, next as isize as usize) })?;
        Ok(saved)
    }

    fn blkpr_ioctl(
        &mut self,
        fd: i32,
        cmd_id: u8,
        key: u64,
        oldkey: u64,
        pr_type: u32,
        flags: u32,
    ) -> Result<i32, i32> {
        #[repr(C)]
        struct PrRegistration {
            old_key: u64,
            new_key: u64,
            flags: u32,
            pad: u32,
        }
        #[repr(C)]
        struct PrReservation {
            key: u64,
            pr_type: u32,
            flags: u32,
        }
        #[repr(C)]
        struct PrPreempt {
            old_key: u64,
            new_key: u64,
            pr_type: u32,
            flags: u32,
        }
        #[repr(C)]
        struct PrClear {
            key: u64,
            flags: u32,
            pad: u32,
        }
        let ret = match cmd_id {
            0 => {
                let mut arg = PrRegistration {
                    old_key: oldkey,
                    new_key: key,
                    flags,
                    pad: 0,
                };
                cvt(unsafe {
                    syscall3(SYS_IOCTL, fd as isize as usize, 0x4018_70c8, (&mut arg as *mut PrRegistration) as usize)
                })?
            }
            1 | 2 => {
                let req = if cmd_id == 1 { 0x4010_70c9 } else { 0x4010_70ca };
                let mut arg = PrReservation {
                    key,
                    pr_type,
                    flags,
                };
                cvt(unsafe {
                    syscall3(SYS_IOCTL, fd as isize as usize, req, (&mut arg as *mut PrReservation) as usize)
                })?
            }
            3 | 4 => {
                let req = if cmd_id == 3 { 0x4018_70cb } else { 0x4018_70cc };
                let mut arg = PrPreempt {
                    old_key: oldkey,
                    new_key: key,
                    pr_type,
                    flags,
                };
                cvt(unsafe {
                    syscall3(SYS_IOCTL, fd as isize as usize, req, (&mut arg as *mut PrPreempt) as usize)
                })?
            }
            5 => {
                let mut arg = PrClear { key, flags, pad: 0 };
                cvt(unsafe {
                    syscall3(SYS_IOCTL, fd as isize as usize, 0x4010_70cd, (&mut arg as *mut PrClear) as usize)
                })?
            }
            _ => return Err(22),
        };
        Ok(ret as i32)
    }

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
        _prog_name: &[u8],
    ) -> Result<(), (u8, i32)> {
        const SYS_PAUSE: usize = 34;
        const TIOCSETD: usize = 0x5423;
        const TCGETS2: usize = 0x802c_542a;
        const TCSETSF2: usize = 0x402c_542e;
        const GSMIOC_GETCONF: usize = 0x804c_4700;
        const GSMIOC_SETCONF: usize = 0x404c_4701;
        const N_GSM0710: i32 = 21;
        #[repr(C)]
        struct KernelTermios2 {
            c_iflag: u32,
            c_oflag: u32,
            c_cflag: u32,
            c_lflag: u32,
            c_line: u8,
            c_cc: [u8; 19],
            c_ispeed: u32,
            c_ospeed: u32,
        }
        #[repr(C)]
        struct GsmConfig {
            adaption: u32,
            encapsulation: u32,
            initiator: u32,
            t1: u32,
            t2: u32,
            t3: u32,
            n2: u32,
            mru: u32,
            mtu: u32,
            k: u32,
            i: u32,
            unused: [u32; 8],
        }

        let mut nul = Vec::with_capacity(dev.len() + 1);
        nul.extend_from_slice(dev);
        nul.push(0);
        let fd = cvt(unsafe {
            syscall4(SYS_OPENAT, AT_FDCWD as usize, nul.as_ptr() as usize, O_RDWR | O_NOCTTY, 0)
        })
        .map_err(|e| (0u8, e))? as i32;

        if self.tcgetattr_fd(fd).is_err() {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            return Err((1u8, ENOTTY));
        }

        let mut kt2 = KernelTermios2 {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0u8; 19],
            c_ispeed: 0,
            c_ospeed: 0,
        };
        if let Err(e) = cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, TCGETS2, (&mut kt2 as *mut KernelTermios2) as usize)
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            return Err((2u8, e));
        }

        // cfmakeraw
        kt2.c_iflag &= !(0x0001 | 0x0002 | 0x0008 | 0x0020 | 0x0040 | 0x0080 | 0x0100 | 0x0400);
        kt2.c_oflag &= !0x0001;
        kt2.c_lflag &= !(0x0008 | 0x0040 | 0x0002 | 0x0001 | 0x8000);
        kt2.c_cflag &= !(48 | 256);
        kt2.c_cflag |= 48;
        if speed != 0 {
            kt2.c_cflag &= !0o010017;
            kt2.c_cflag |= 0o010000; // BOTHER
            kt2.c_ispeed = speed as u32;
            kt2.c_ospeed = speed as u32;
        }
        match stop {
            b'1' => kt2.c_cflag &= !64,
            b'2' => kt2.c_cflag |= 64,
            _ => {}
        }
        match bits {
            b'7' => kt2.c_cflag = (kt2.c_cflag & !48) | 32,
            b'8' => kt2.c_cflag = (kt2.c_cflag & !48) | 48,
            _ => {}
        }
        match parity {
            b'n' => kt2.c_cflag &= !(256 | 512),
            b'e' => {
                kt2.c_cflag |= 256;
                kt2.c_cflag &= !512;
            }
            b'o' => kt2.c_cflag |= 256 | 512,
            _ => {}
        }
        kt2.c_cflag |= 128; // CREAD
        kt2.c_iflag |= set_iflag;
        kt2.c_iflag &= !clr_iflag;

        if let Err(e) = cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, TCSETSF2, (&kt2 as *const KernelTermios2) as usize)
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            return Err((3u8, e));
        }

        if let Some(cmd) = intro {
            if !cmd.is_empty() {
                if let Err(e) = write_all_fd(fd, cmd) {
                    let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
                    return Err((4u8, e));
                }
                if pause_secs > 0 {
                    let _ = self.nanosleep(u64::from(pause_secs), 0);
                }
            }
        }

        if let Err(e) = cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, TIOCSETD, (&ldisc as *const i32) as usize)
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            return Err((5u8, e));
        }

        if ldisc == N_GSM0710 {
            let mut gc = GsmConfig {
                adaption: 0,
                encapsulation: 0,
                initiator: 0,
                t1: 0,
                t2: 0,
                t3: 0,
                n2: 0,
                mru: 0,
                mtu: 0,
                k: 0,
                i: 0,
                unused: [0u32; 8],
            };
            let _ = unsafe {
                syscall3(SYS_IOCTL, fd as isize as usize, GSMIOC_GETCONF, (&mut gc as *mut GsmConfig) as usize)
            };
            gc.initiator = 1;
            gc.encapsulation = 0;
            gc.mru = gsm_mtu;
            gc.mtu = gsm_mtu;
            let _ = unsafe {
                syscall3(SYS_IOCTL, fd as isize as usize, GSMIOC_SETCONF, (&gc as *const GsmConfig) as usize)
            };
        }

        if !debug {
            match cvt(unsafe { syscall0(SYS_FORK) }) {
                Ok(0) => {
                    let _ = unsafe { syscall0(SYS_SETSID) };
                    if let Ok(nullfd) = cvt(unsafe {
                        syscall4(SYS_OPENAT, AT_FDCWD as usize, b"/dev/null\0".as_ptr() as usize, O_RDWR, 0)
                    }) {
                        let nfd = nullfd as i32;
                        let _ = unsafe { syscall2(SYS_DUP2, nfd as isize as usize, 0) };
                        let _ = unsafe { syscall2(SYS_DUP2, nfd as isize as usize, 1) };
                        let _ = unsafe { syscall2(SYS_DUP2, nfd as isize as usize, 2) };
                        if nfd > 2 {
                            let _ = unsafe { syscall1(SYS_CLOSE, nfd as isize as usize) };
                        }
                    }
                }
                Ok(_) => unsafe { syscall1(SYS_EXIT_GROUP, 0); loop {} },
                Err(e) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
                    return Err((6u8, e));
                }
            }
        }
        let _ = unsafe { syscall0(SYS_PAUSE) };
        let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
        Ok(())
    }

    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> {
        let mut nul = Vec::with_capacity(path.len() + 1);
        nul.extend_from_slice(path);
        nul.push(0);
        let flags = O_RDONLY | if nonblock { O_NONBLOCK } else { 0 };
        let fd = cvt(unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, nul.as_ptr() as usize, flags, 0) })?;
        Ok(fd as i32)
    }

    fn blockdev_ioctl_typed(
        &mut self,
        fd: i32,
        ioc: u64,
        kind: u8,
        init_val: i64,
        noptr: bool,
    ) -> Result<u64, i32> {
        match kind {
            0 => {
                cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc as usize, 0) })?;
                Ok(0)
            }
            1 => {
                let mut v = init_val as u16;
                cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc as usize, (&mut v as *mut u16) as usize) })?;
                Ok(u64::from(v))
            }
            2 => {
                let mut v = init_val as i32;
                let arg = if noptr { v as isize as usize } else { (&mut v as *mut i32) as usize };
                cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc as usize, arg) })?;
                Ok(v as i64 as u64)
            }
            3 => {
                let mut v = init_val as u32;
                cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc as usize, (&mut v as *mut u32) as usize) })?;
                Ok(u64::from(v))
            }
            4 => {
                let mut v = init_val as i64;
                cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc as usize, (&mut v as *mut i64) as usize) })?;
                Ok(v as u64)
            }
            5 | 7 => {
                let mut v = init_val as u64;
                cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc as usize, (&mut v as *mut u64) as usize) })?;
                Ok(v)
            }
            6 => {
                let mut v = init_val;
                cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc as usize, (&mut v as *mut i64) as usize) })?;
                Ok(v as u64)
            }
            _ => Err(22),
        }
    }

    fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> {
        const BLKGETSIZE64: usize = 0x8008_1272;
        const BLKGETSIZE: usize = 0x1260;
        let mut bytes = 0u64;
        if cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, BLKGETSIZE64, (&mut bytes as *mut u64) as usize)
        })
        .is_ok()
        {
            return Ok(bytes);
        }
        let mut sects = 0u64;
        cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, BLKGETSIZE, (&mut sects as *mut u64) as usize)
        })?;
        Ok(sects << 9)
    }

    fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> {
        const EISDIR: i32 = 21;
        let mut nul = Vec::with_capacity(path.len() + 1);
        nul.extend_from_slice(path);
        nul.push(0);
        let access_flag = match mode_kind {
            1 => O_WRONLY,
            2 => O_RDWR,
            _ => O_RDONLY,
        };
        let fl = access_flag | O_NOCTTY | O_CREAT;
        match cvt(unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, nul.as_ptr() as usize, fl, 0o666) }) {
            Ok(fd) => Ok((fd as i32, mode_kind)),
            Err(e) if e == EISDIR => {
                let fd = cvt(unsafe {
                    syscall4(SYS_OPENAT, AT_FDCWD as usize, nul.as_ptr() as usize, O_RDONLY | O_NOCTTY, 0)
                })?;
                Ok((fd as i32, 0))
            }
            Err(e) => Err(e),
        }
    }

    fn acquire_file_lock(
        &mut self,
        fd: i32,
        use_fcntl_ofd: bool,
        op: i32,
        nonblock: bool,
        start: i64,
        len: i64,
        timeout: Option<(i64, i64)>,
    ) -> Result<(), i32> {
        use core::sync::atomic::{AtomicBool, Ordering};
        const SYS_SETITIMER: usize = 38;
        const SYS_FLOCK: usize = 73;
        const SIGALRM: usize = 14;
        const SA_RESTORER: usize = 0x0400_0000;
        const ETIMEDOUT: i32 = 110;
        const F_OFD_SETLK: usize = 37;
        const F_OFD_SETLKW: usize = 38;

        #[repr(C)]
        struct KernelSigaction {
            sa_handler: usize,
            sa_flags: usize,
            sa_restorer: usize,
            sa_mask: u64,
        }
        #[repr(C)]
        struct Itimerval {
            it_interval_sec: i64,
            it_interval_usec: i64,
            it_value_sec: i64,
            it_value_usec: i64,
        }
        #[repr(C)]
        struct RawFlock {
            l_type: i16,
            l_whence: i16,
            l_start: i64,
            l_len: i64,
            l_pid: i32,
        }

        static TIMEOUT_EXPIRED: AtomicBool = AtomicBool::new(false);
        extern "C" fn on_alarm(_sig: i32) {
            TIMEOUT_EXPIRED.store(true, Ordering::SeqCst);
        }
        #[unsafe(naked)]
        unsafe extern "C" fn rt_sigreturn_trampoline() {
            core::arch::naked_asm!("mov rax, 15", "syscall");
        }

        let mut old_sa = KernelSigaction {
            sa_handler: 0,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        let mut old_it = Itimerval {
            it_interval_sec: 0,
            it_interval_usec: 0,
            it_value_sec: 0,
            it_value_usec: 0,
        };
        let mut armed = false;
        TIMEOUT_EXPIRED.store(false, Ordering::SeqCst);

        if let Some((sec, usec)) = timeout {
            let new_sa = KernelSigaction {
                sa_handler: on_alarm as *const () as usize,
                sa_flags: SA_RESTORER,
                sa_restorer: rt_sigreturn_trampoline as *const () as usize,
                sa_mask: 0,
            };
            cvt(unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    SIGALRM,
                    (&new_sa as *const KernelSigaction) as usize,
                    (&mut old_sa as *mut KernelSigaction) as usize,
                    8,
                )
            })?;
            let new_it = Itimerval {
                it_interval_sec: 0,
                it_interval_usec: if sec > 0 || usec > 0 { 10_000 } else { 0 },
                it_value_sec: sec,
                it_value_usec: usec,
            };
            if let Err(e) = cvt(unsafe {
                syscall3(
                    SYS_SETITIMER,
                    0,
                    (&new_it as *const Itimerval) as usize,
                    (&mut old_it as *mut Itimerval) as usize,
                )
            }) {
                let _ = unsafe {
                    syscall4(
                        SYS_RT_SIGACTION,
                        SIGALRM,
                        (&old_sa as *const KernelSigaction) as usize,
                        0,
                        8,
                    )
                };
                return Err(e);
            }
            armed = true;
        }

        let res = loop {
            if armed && TIMEOUT_EXPIRED.load(Ordering::SeqCst) {
                break Err(ETIMEDOUT);
            }
            let step = if !use_fcntl_ofd {
                let how = op | if nonblock { 4 } else { 0 };
                cvt(unsafe { syscall2(SYS_FLOCK, fd as isize as usize, how as isize as usize) })
            } else {
                let l_type = match op {
                    1 => 0i16, // F_RDLCK
                    2 => 1i16, // F_WRLCK
                    _ => 2i16, // F_UNLCK
                };
                let arg = RawFlock {
                    l_type,
                    l_whence: 0,
                    l_start: start,
                    l_len: len,
                    l_pid: 0,
                };
                let cmd = if nonblock { F_OFD_SETLK } else { F_OFD_SETLKW };
                cvt(unsafe {
                    syscall3(SYS_FCNTL, fd as isize as usize, cmd, (&arg as *const RawFlock) as usize)
                })
            };
            match res_step(step) {
                Ok(()) => break Ok(()),
                Err(e) if e == EINTR => {
                    if TIMEOUT_EXPIRED.load(Ordering::SeqCst) {
                        break Err(ETIMEDOUT);
                    }
                    continue;
                }
                Err(e) => break Err(e),
            }
        };

        fn res_step(r: Result<usize, i32>) -> Result<(), i32> {
            r.map(|_| ())
        }

        if armed {
            let _ = unsafe {
                syscall3(
                    SYS_SETITIMER,
                    0,
                    (&old_it as *const Itimerval) as usize,
                    0,
                )
            };
            let _ = unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    SIGALRM,
                    (&old_sa as *const KernelSigaction) as usize,
                    0,
                    8,
                )
            };
        }
        res
    }

    fn fork_exec_wait_flock(
        &mut self,
        close_fd: Option<i32>,
        cmd: &[u8],
        argv: &[&[u8]],
        _program_name: &[u8],
    ) -> Result<i32, i32> {
        const SIGCHLD: usize = 17;
        set_signal_disposition(SIGCHLD, 0);
        match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(0) => {
                if let Some(fd) = close_fd {
                    let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
                }
                let e = self.execvp(cmd, argv);
                let code = if e == 12 { 71 } else { 69 };
                unsafe { syscall1(SYS_EXIT_GROUP, code) };
                loop {}
            }
            Ok(pid) => {
                let mut wstatus: i32 = 0;
                loop {
                    match cvt(unsafe {
                        syscall4(
                            SYS_WAIT4,
                            pid as usize,
                            (&mut wstatus as *mut i32) as usize,
                            0,
                            0,
                        )
                    }) {
                        Ok(_) => {
                            let sig = wstatus & 0x7f;
                            if sig == 0 {
                                return Ok((wstatus >> 8) & 0xff);
                            }
                            return Ok(sig + 128);
                        }
                        Err(e) if e == EINTR => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            Err(e) => Err(e),
        }
    }

    fn page_size(&self) -> usize {
        4096
    }

    fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> {
        let mut nul = Vec::with_capacity(path.len() + 1);
        nul.extend_from_slice(path);
        nul.push(0);
        let flags = O_RDWR | if create { O_CREAT } else { 0 };
        let fd = cvt(unsafe {
            syscall4(SYS_OPENAT, AT_FDCWD as usize, nul.as_ptr() as usize, flags, 0o666)
        })?;
        Ok(fd as i32)
    }

    fn fallocate_fd(
        &mut self,
        fd: i32,
        mode: i32,
        offset: i64,
        len: i64,
        posix_mode: bool,
    ) -> Result<(), i32> {
        const SYS_FALLOCATE: usize = 285;
        let res = cvt(unsafe {
            syscall4(
                SYS_FALLOCATE,
                fd as isize as usize,
                mode as isize as usize,
                offset as usize,
                len as usize,
            )
        });
        match res {
            Ok(_) => Ok(()),
            Err(e) if posix_mode && mode == 0 && (e == EOPNOTSUPP || e == ENOSYS) => {
                if offset < 0 || len <= 0 {
                    return Err(EINVAL);
                }
                let st = self.fstat_fd(fd)?;
                if (st.mode & 0o170000) != 0o100000 {
                    return Err(19); // ENODEV
                }
                let target = offset.checked_add(len).ok_or(27)?; // EFBIG
                let step = st.blksize.clamp(512, 65536);
                let zero = [0u8; 1];
                let alloc_range = |start: i64, end_excl: i64| -> Result<(), i32> {
                    if start >= end_excl {
                        return Ok(());
                    }
                    let mut p = start;
                    while p < end_excl {
                        cvt(unsafe {
                            syscall4(
                                SYS_PWRITE64,
                                fd as isize as usize,
                                zero.as_ptr() as usize,
                                1,
                                p as usize,
                            )
                        })?;
                        let next = p.saturating_add(step);
                        if next >= end_excl && p + 1 < end_excl {
                            p = end_excl - 1;
                        } else {
                            p = next;
                        }
                    }
                    Ok(())
                };

                let mut pos = offset;
                while pos < target {
                    if pos < st.size {
                        match self.lseek_whence(fd, pos, 3) {
                            Ok(data_off) => {
                                let hole_end = data_off.min(target);
                                if hole_end > pos {
                                    alloc_range(pos, hole_end)?;
                                }
                                if data_off >= target {
                                    break;
                                }
                                match self.lseek_whence(fd, data_off, 4) {
                                    Ok(next_hole) if next_hole > data_off => {
                                        pos = next_hole;
                                    }
                                    Ok(_) | Err(6) => {
                                        pos = st.size;
                                    }
                                    Err(_) => return Err(e),
                                }
                            }
                            Err(6) => {
                                alloc_range(pos, target)?;
                                break;
                            }
                            Err(_) => return Err(e),
                        }
                    } else {
                        alloc_range(pos, target)?;
                        break;
                    }
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
        let pos = cvt(unsafe {
            syscall3(SYS_LSEEK, fd as isize as usize, offset as usize, whence as isize as usize)
        })?;
        Ok(pos as i64)
    }

    fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> {
        const SYS_CACHESTAT: usize = 451;
        #[repr(C)]
        struct CachestatRange {
            off: u64,
            len: u64,
        }
        #[repr(C)]
        struct Cachestat {
            nr_cache: u64,
            nr_dirty: u64,
            nr_writeback: u64,
            nr_evicted: u64,
            nr_recently_evicted: u64,
        }
        let range = CachestatRange { off: 0, len: 0 };
        let mut out = Cachestat {
            nr_cache: 0,
            nr_dirty: 0,
            nr_writeback: 0,
            nr_evicted: 0,
            nr_recently_evicted: 0,
        };
        cvt(unsafe {
            syscall4(
                SYS_CACHESTAT,
                fd as isize as usize,
                (&range as *const CachestatRange) as usize,
                (&mut out as *mut Cachestat) as usize,
                0,
            )
        })?;
        Ok([
            out.nr_cache,
            out.nr_dirty,
            out.nr_writeback,
            out.nr_evicted,
            out.nr_recently_evicted,
        ])
    }

    fn mincore_resident_pages(
        &self,
        fd: i32,
        file_size: u64,
        page_size: usize,
    ) -> Result<u64, (u8, i32)> {
        const SYS_MMAP: usize = 9;
        const SYS_MUNMAP: usize = 11;
        const SYS_MINCORE: usize = 27;
        const PROT_READ: usize = 1;
        const MAP_PRIVATE: usize = 2;

        if file_size == 0 || page_size == 0 {
            return Ok(0);
        }
        // Always size the mincore() output vector against the true kernel page size
        // (4096 on Linux x86_64, or AT_PAGESZ) so caller-supplied page_size > kernel_ps
        // can never cause the kernel to write past the end of `vec`.
        #[cfg(feature = "freestanding")]
        let kernel_ps = crate::freestanding::boot_page_size().max(4096);
        #[cfg(not(feature = "freestanding"))]
        let kernel_ps = 4096usize;

        let max_pages = 32768usize;
        let window_size = (max_pages as u64).saturating_mul(kernel_ps as u64);
        let mut total = 0u64;
        let mut offset = 0u64;
        let mut vec = vec![0u8; max_pages];
        while offset < file_size {
            let chunk_len = (file_size - offset).min(window_size) as usize;
            let n_pages = chunk_len.div_ceil(kernel_ps).min(vec.len());
            let addr = cvt(unsafe {
                syscall6(
                    SYS_MMAP,
                    0,
                    chunk_len,
                    PROT_READ,
                    MAP_PRIVATE,
                    fd as isize as usize,
                    offset as usize,
                )
            })
            .map_err(|e| (0u8, e))?;
            let mc = cvt(unsafe {
                syscall3(SYS_MINCORE, addr, chunk_len, vec.as_mut_ptr() as usize)
            });
            let _ = unsafe { syscall2(SYS_MUNMAP, addr, chunk_len) };
            if let Err(e) = mc {
                return Err((1u8, e));
            }
            for &b in &vec[..n_pages] {
                if (b & 1) != 0 {
                    total += 1;
                }
            }
            offset += chunk_len as u64;
        }
        Ok(total)
    }

    fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> {
        const SYS_SCHED_GET_PRIORITY_MAX: usize = 146;
        const SYS_SCHED_GET_PRIORITY_MIN: usize = 147;
        let min = cvt(unsafe { syscall1(SYS_SCHED_GET_PRIORITY_MIN, policy as isize as usize) })? as i32;
        let max = cvt(unsafe { syscall1(SYS_SCHED_GET_PRIORITY_MAX, policy as isize as usize) })? as i32;
        Ok((min, max))
    }

    fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> {
        const SYS_SCHED_GETPARAM: usize = 143;
        const SYS_SCHED_GETSCHEDULER: usize = 145;
        #[repr(C)]
        struct SchedParam {
            sched_priority: i32,
        }
        let policy = cvt(unsafe { syscall1(SYS_SCHED_GETSCHEDULER, pid as isize as usize) })
            .map_err(|e| (0u8, e))? as i32;
        let mut param = SchedParam { sched_priority: 0 };
        cvt(unsafe {
            syscall2(
                SYS_SCHED_GETPARAM,
                pid as isize as usize,
                (&mut param as *mut SchedParam) as usize,
            )
        })
        .map_err(|e| (1u8, e))?;
        Ok((policy, param.sched_priority))
    }

    fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> {
        const SYS_SCHED_SETSCHEDULER: usize = 144;
        #[repr(C)]
        struct SchedParam {
            sched_priority: i32,
        }
        let param = SchedParam { sched_priority: prio };
        cvt(unsafe {
            syscall3(
                SYS_SCHED_SETSCHEDULER,
                pid as isize as usize,
                policy as isize as usize,
                (&param as *const SchedParam) as usize,
            )
        })?;
        Ok(())
    }

    fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)> {
        let flags = if rdonly { O_RDONLY } else { O_RDWR };
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                b"/dev/rfkill\0".as_ptr() as usize,
                flags,
                0,
            )
        })
        .map_err(|e| (0u8, e))? as i32;
        if nonblock {
            if let Err(e) = cvt(unsafe {
                syscall3(SYS_FCNTL, fd as isize as usize, F_SETFL, O_NONBLOCK)
            }) {
                let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
                return Err((1u8, e));
            }
        }
        Ok(fd)
    }

    fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> {
        const SYS_PERSONALITY: usize = 135;
        let ret = cvt(unsafe { syscall1(SYS_PERSONALITY, persona as usize) })?;
        Ok(ret as i32)
    }

    fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> {
        let mut c_path = Vec::with_capacity(path.len() + 1);
        c_path.extend_from_slice(path);
        c_path.push(0);
        let mut flags = if write { O_RDWR } else { O_RDONLY };
        if excl {
            flags |= O_EXCL;
        }
        let fd = cvt(unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, c_path.as_ptr() as usize, flags, 0) })?;
        Ok(fd as i32)
    }

    fn blkzone_report_ioctl(
        &self,
        fd: i32,
        sector: u64,
        nr_zones: u32,
    ) -> Result<Vec<crate::BlkZoneInfo>, i32> {
        const BLKREPORTZONE: usize = 0xc010_1282;
        let cnt = nr_zones.max(1) as usize;
        let mut buf = vec![0u8; 16 + cnt * 64];
        buf[0..8].copy_from_slice(&sector.to_le_bytes());
        buf[8..12].copy_from_slice(&nr_zones.to_le_bytes());
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, BLKREPORTZONE, buf.as_mut_ptr() as usize) })?;
        let got = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        let actual = got.min(cnt);
        let mut zones = Vec::with_capacity(actual);
        for i in 0..actual {
            let off = 16 + i * 64;
            let z = &buf[off..off + 64];
            zones.push(crate::BlkZoneInfo {
                start: u64::from_le_bytes(z[0..8].try_into().unwrap()),
                len: u64::from_le_bytes(z[8..16].try_into().unwrap()),
                wp: u64::from_le_bytes(z[16..24].try_into().unwrap()),
                zone_type: z[24],
                cond: z[25],
                non_seq: z[26],
                reset: z[27],
                capacity: u64::from_le_bytes(z[32..40].try_into().unwrap()),
            });
        }
        Ok(zones)
    }

    fn blkzone_range_ioctl(
        &mut self,
        fd: i32,
        op_cmd: u8,
        sector: u64,
        nr_sectors: u64,
    ) -> Result<(), i32> {
        let ioc = match op_cmd {
            0 => 0x4010_1283usize, // BLKRESETZONE
            1 => 0x4010_1286usize, // BLKOPENZONE
            2 => 0x4010_1287usize, // BLKCLOSEZONE
            3 => 0x4010_1288usize, // BLKFINISHZONE
            _ => return Err(22),
        };
        let mut range = [0u8; 16];
        range[0..8].copy_from_slice(&sector.to_le_bytes());
        range[8..16].copy_from_slice(&nr_sectors.to_le_bytes());
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc, range.as_mut_ptr() as usize) })?;
        Ok(())
    }

    fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32> {
        const SYS_SHMCTL: usize = 31;
        const SYS_SEMCTL: usize = 66;
        const SYS_MSGCTL: usize = 71;
        const IPC_RMID: usize = 0;
        match kind {
            0 => {
                cvt(unsafe { syscall3(SYS_SHMCTL, id as isize as usize, IPC_RMID, 0) })?;
            }
            1 => {
                cvt(unsafe { syscall3(SYS_MSGCTL, id as isize as usize, IPC_RMID, 0) })?;
            }
            2 => {
                cvt(unsafe { syscall4(SYS_SEMCTL, id as isize as usize, 0, IPC_RMID, 0) })?;
            }
            _ => return Err(22),
        }
        Ok(())
    }

    fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32> {
        const SYS_SHMCTL: usize = 31;
        const SYS_SEMCTL: usize = 66;
        const SYS_MSGCTL: usize = 71;
        let mut buf = [0u8; 256];
        let ret = match kind {
            0 => cvt(unsafe { syscall3(SYS_SHMCTL, 0, 14, buf.as_mut_ptr() as usize) })?, // SHM_INFO
            1 => cvt(unsafe { syscall3(SYS_MSGCTL, 0, 12, buf.as_mut_ptr() as usize) })?, // MSG_INFO
            2 => cvt(unsafe { syscall4(SYS_SEMCTL, 0, 0, 19, buf.as_mut_ptr() as usize) })?, // SEM_INFO
            _ => return Err(22),
        };
        Ok(ret as i32)
    }

    fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32> {
        const SYS_SHMCTL: usize = 31;
        const SYS_SEMCTL: usize = 66;
        const SYS_MSGCTL: usize = 71;
        let mut buf = [0u8; 256];
        let id = match kind {
            0 => cvt(unsafe {
                syscall3(SYS_SHMCTL, idx as isize as usize, 13, buf.as_mut_ptr() as usize)
            })?, // SHM_STAT
            1 => cvt(unsafe {
                syscall3(SYS_MSGCTL, idx as isize as usize, 11, buf.as_mut_ptr() as usize)
            })?, // MSG_STAT
            2 => cvt(unsafe {
                syscall4(SYS_SEMCTL, idx as isize as usize, 0, 18, buf.as_mut_ptr() as usize)
            })?, // SEM_STAT
            _ => return Err(22),
        };
        let key = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        Ok((id as i32, key))
    }

    fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32> {
        let stripped = name.strip_prefix(b"/").unwrap_or(name);
        if stripped.is_empty()
            || stripped == b"."
            || stripped == b".."
            || stripped.contains(&b'/')
            || stripped.contains(&0)
        {
            return Err(EINVAL);
        }
        match kind {
            0 | 1 => {
                // Pin /dev/shm with O_DIRECTORY | O_NOFOLLOW so traversal cannot escape /dev/shm.
                let shm_fd = cvt(unsafe {
                    syscall4(
                        SYS_OPENAT,
                        AT_FDCWD as usize,
                        b"/dev/shm\0".as_ptr() as usize,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                        0,
                    )
                })? as i32;
                let mut leaf = Vec::with_capacity(4 + stripped.len() + 1);
                if kind == 1 {
                    leaf.extend_from_slice(b"sem.");
                }
                leaf.extend_from_slice(stripped);
                leaf.push(0);
                let res = cvt(unsafe {
                    syscall3(SYS_UNLINKAT, shm_fd as isize as usize, leaf.as_ptr() as usize, 0)
                });
                let _ = unsafe { syscall1(SYS_CLOSE, shm_fd as isize as usize) };
                res?;
            }
            2 => {
                // POSIX mqueue uses mq_unlink(stripped)
                const SYS_MQ_UNLINK: usize = 241;
                let mut c_name = Vec::with_capacity(stripped.len() + 1);
                c_name.extend_from_slice(stripped);
                c_name.push(0);
                cvt(unsafe { syscall1(SYS_MQ_UNLINK, c_name.as_ptr() as usize) })?;
            }
            _ => return Err(EINVAL),
        }
        Ok(())
    }

    fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> {
        const FITRIM: usize = 0xc018_5879;
        let mut range = [start, len, minlen];
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, FITRIM, range.as_mut_ptr() as usize) })?;
        Ok(range[1])
    }

    fn prlimit64_call(
        &mut self,
        pid: i32,
        resource: i32,
        new_lim: Option<(u64, u64)>,
    ) -> Result<(u64, u64), i32> {
        const SYS_PRLIMIT64: usize = 302;
        let new_arr: [u64; 2];
        let new_ptr = match new_lim {
            Some((cur, max)) => {
                new_arr = [cur, max];
                new_arr.as_ptr() as usize
            }
            None => 0,
        };
        let mut old_arr = [0u64; 2];
        cvt(unsafe {
            syscall4(
                SYS_PRLIMIT64,
                pid as isize as usize,
                resource as isize as usize,
                new_ptr,
                old_arr.as_mut_ptr() as usize,
            )
        })?;
        Ok((old_arr[0], old_arr[1]))
    }

    fn rtc_read_time(&self, fd: i32) -> Result<crate::RtcDateTime, i32> {
        const RTC_RD_TIME: usize = 0x8024_7009;
        let mut buf = [0i32; 9];
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, RTC_RD_TIME, buf.as_mut_ptr() as usize) })?;
        Ok(crate::RtcDateTime {
            sec: buf[0],
            min: buf[1],
            hour: buf[2],
            mday: buf[3],
            mon: buf[4],
            year: buf[5],
            wday: buf[6],
            yday: buf[7],
            isdst: buf[8],
        })
    }

    fn rtc_wkalm_rd(&self, fd: i32) -> Result<crate::RtcWkalm, i32> {
        const RTC_WKALM_RD: usize = 0x8028_7010;
        let mut buf = [0u8; 40];
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, RTC_WKALM_RD, buf.as_mut_ptr() as usize) })?;
        let mut tm = [0i32; 9];
        for i in 0..9 {
            let off = 4 + i * 4;
            tm[i] = i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        }
        Ok(crate::RtcWkalm {
            enabled: buf[0],
            pending: buf[1],
            time: crate::RtcDateTime {
                sec: tm[0],
                min: tm[1],
                hour: tm[2],
                mday: tm[3],
                mon: tm[4],
                year: tm[5],
                wday: tm[6],
                yday: tm[7],
                isdst: tm[8],
            },
        })
    }

    fn rtc_wkalm_set(
        &mut self,
        fd: i32,
        enabled: bool,
        dt: &crate::RtcDateTime,
    ) -> Result<(), i32> {
        const RTC_WKALM_SET: usize = 0x4028_700f;
        let mut buf = [0u8; 40];
        buf[0] = u8::from(enabled);
        let tm = [dt.sec, dt.min, dt.hour, dt.mday, dt.mon, dt.year, dt.wday, dt.yday, dt.isdst];
        for (i, v) in tm.iter().enumerate() {
            buf[4 + i * 4..8 + i * 4].copy_from_slice(&v.to_ne_bytes());
        }
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, RTC_WKALM_SET, buf.as_mut_ptr() as usize) })?;
        Ok(())
    }

    fn rtc_alarm_set(
        &mut self,
        fd: i32,
        dt: &crate::RtcDateTime,
        aie_on: bool,
    ) -> Result<(), i32> {
        const RTC_ALM_SET: usize = 0x4024_7007;
        const RTC_AIE_ON: usize = 0x7001;
        const RTC_AIE_OFF: usize = 0x7002;
        let mut tm = [dt.sec, dt.min, dt.hour, dt.mday, dt.mon, dt.year, dt.wday, dt.yday, dt.isdst];
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, RTC_ALM_SET, tm.as_mut_ptr() as usize) })?;
        let aie_ioc = if aie_on { RTC_AIE_ON } else { RTC_AIE_OFF };
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, aie_ioc, 0) })?;
        Ok(())
    }

    fn wdctl_read_info(&self, fd: i32) -> Result<crate::WatchdogDevInfo, (&'static [u8], i32)> {
        const WDIOC_GETSUPPORT: usize = 0x8028_5700;
        const WDIOC_GETSTATUS: usize = 0x8004_5701;
        const WDIOC_GETBOOTSTATUS: usize = 0x8004_5702;
        const WDIOC_GETTIMEOUT: usize = 0x8004_5707;
        const WDIOC_GETPRETIMEOUT: usize = 0x8004_5709;
        const WDIOC_GETTIMELEFT: usize = 0x8004_570a;
        let mut ident = [0u8; 40];
        cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, WDIOC_GETSUPPORT, ident.as_mut_ptr() as usize)
        })
        .map_err(|e| (b"cannot read information about watchdog".as_slice(), e))?;
        let options = u32::from_ne_bytes([ident[0], ident[1], ident[2], ident[3]]);
        let firmware_version = u32::from_ne_bytes([ident[4], ident[5], ident[6], ident[7]]);
        let mut identity = [0u8; 32];
        identity.copy_from_slice(&ident[8..40]);
        let get_opt_int = |ioc: usize| -> Option<i32> {
            let mut val = 0i32;
            cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, ioc, &mut val as *mut i32 as usize) })
                .ok()
                .map(|_| val)
        };
        Ok(crate::WatchdogDevInfo {
            options,
            firmware_version,
            identity,
            status: get_opt_int(WDIOC_GETSTATUS),
            bootstatus: get_opt_int(WDIOC_GETBOOTSTATUS),
            timeout: get_opt_int(WDIOC_GETTIMEOUT),
            pretimeout: get_opt_int(WDIOC_GETPRETIMEOUT),
            timeleft: get_opt_int(WDIOC_GETTIMELEFT),
        })
    }

    fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32> {
        const WDIOC_SETTIMEOUT: usize = 0xc004_5706;
        let mut val = timeout;
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, WDIOC_SETTIMEOUT, &mut val as *mut i32 as usize) })?;
        Ok(val)
    }

    fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32> {
        const WDIOC_SETPRETIMEOUT: usize = 0xc004_5708;
        let mut val = pretimeout;
        cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, WDIOC_SETPRETIMEOUT, &mut val as *mut i32 as usize)
        })?;
        Ok(val)
    }

    fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32> {
        const WDIOC_SETOPTIONS: usize = 0x8004_5704;
        let mut val = flags;
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, WDIOC_SETOPTIONS, &mut val as *mut i32 as usize) })?;
        Ok(())
    }

    fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> {
        const WDIOC_KEEPALIVE: usize = 0x8004_5705;
        let mut dummy = 0i32;
        cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, WDIOC_KEEPALIVE, &mut dummy as *mut i32 as usize) })?;
        Ok(())
    }

    fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> {
        const SYS_RT_SIGQUEUEINFO: usize = 129;
        let mut si = [0u8; 128];
        si[0..4].copy_from_slice(&sig.to_ne_bytes());
        si[8..12].copy_from_slice(&(-1i32).to_ne_bytes()); // SI_QUEUE
        si[16..20].copy_from_slice(&self.getpid().to_ne_bytes());
        si[20..24].copy_from_slice(&self.getuid().to_ne_bytes());
        si[24..28].copy_from_slice(&value.to_ne_bytes());
        cvt(unsafe {
            syscall3(SYS_RT_SIGQUEUEINFO, pid as isize as usize, sig as isize as usize, si.as_mut_ptr() as usize)
        })?;
        Ok(())
    }

    fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> {
        const SYS_PIDFD_SEND_SIGNAL: usize = 424;
        let mut si = [0u8; 128];
        let si_ptr = match value {
            Some(v) => {
                si[0..4].copy_from_slice(&sig.to_ne_bytes());
                si[8..12].copy_from_slice(&(-1i32).to_ne_bytes());
                si[16..20].copy_from_slice(&self.getpid().to_ne_bytes());
                si[20..24].copy_from_slice(&self.getuid().to_ne_bytes());
                si[24..28].copy_from_slice(&v.to_ne_bytes());
                si.as_mut_ptr() as usize
            }
            None => 0,
        };
        cvt(unsafe {
            syscall4(SYS_PIDFD_SEND_SIGNAL, pidfd as isize as usize, sig as isize as usize, si_ptr, 0)
        })?;
        Ok(())
    }

    fn enosys_environ_addr(&self) -> u64 {
        #[cfg(feature = "freestanding")]
        {
            crate::freestanding::boot_envp_addr()
        }
        #[cfg(not(feature = "freestanding"))]
        {
            unsafe extern "C" {
                static environ: *const *const u8;
            }
            (unsafe { environ }) as usize as u64
        }
    }

    fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32) {
        const SYS_PRCTL: usize = 157;
        const SYS_SECCOMP: usize = 317;
        const PR_GET_SECCOMP: usize = 21;
        const PR_SET_SECCOMP: usize = 22;
        const PR_SET_NO_NEW_PRIVS: usize = 38;
        const SECCOMP_MODE_FILTER: usize = 2;
        const SECCOMP_SET_MODE_FILTER: usize = 1;
        const SECCOMP_FILTER_FLAG_SPEC_ALLOW: usize = 4;

        if bpf_insns.is_empty() || bpf_insns.len() % 8 != 0 || bpf_insns.len() / 8 > 4096 {
            return (3, EINVAL);
        }
        if let Err(22) = cvt(unsafe { syscall1(SYS_PRCTL, PR_GET_SECCOMP) }) {
            return (1, 22);
        }
        if let Err(e) = cvt(unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }) {
            return (2, e);
        }
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const u8,
        }
        let prog = SockFprog {
            len: (bpf_insns.len() / 8) as u16,
            filter: bpf_insns.as_ptr(),
        };
        let prog_ptr = (&prog as *const SockFprog) as usize;
        if let Err(e) = cvt(unsafe {
            syscall3(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_SPEC_ALLOW, prog_ptr)
        }) {
            if cvt(unsafe { syscall3(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0, prog_ptr) }).is_err()
                && cvt(unsafe { syscall3(SYS_PRCTL, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog_ptr) })
                    .is_err()
            {
                return (3, e);
            }
        }
        let rc = self.execvp(file, argv);
        (4, rc)
    }

    fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> {
        const SYS_SHMCTL: usize = 31;
        const SYS_SEMCTL: usize = 66;
        const SYS_MSGCTL: usize = 71;
        let mut buf = [0u8; 256];
        let ret = match kind {
            0 => cvt(unsafe {
                syscall3(SYS_SHMCTL, id as isize as usize, cmd as isize as usize, buf.as_mut_ptr() as usize)
            })?,
            1 => cvt(unsafe {
                syscall3(SYS_MSGCTL, id as isize as usize, cmd as isize as usize, buf.as_mut_ptr() as usize)
            })?,
            2 => cvt(unsafe {
                syscall4(SYS_SEMCTL, id as isize as usize, 0, cmd as isize as usize, buf.as_mut_ptr() as usize)
            })?,
            _ => return Err(22),
        };
        Ok((ret as i32, buf))
    }

    fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32> {
        const SYS_CLOCK_GETTIME: usize = 228;
        let mut ts = [0i64; 2];
        cvt(unsafe { syscall2(SYS_CLOCK_GETTIME, clock_id as isize as usize, ts.as_mut_ptr() as usize) })?;
        Ok((ts[0], ts[1]))
    }

    fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32> {
        const SYS_CLOCK_GETRES: usize = 229;
        let mut ts = [0i64; 2];
        cvt(unsafe { syscall2(SYS_CLOCK_GETRES, clock_id as isize as usize, ts.as_mut_ptr() as usize) })?;
        Ok((ts[0], ts[1]))
    }

    fn unix_stream_call_uuidd(
        &mut self,
        socket_path: &[u8],
        req: &[u8],
        max_reply: usize,
    ) -> Result<Vec<u8>, (&'static [u8], i32)> {
        const SYS_READ: usize = 0;
        const SYS_WRITE: usize = 1;
        const SYS_SOCKET: usize = 41;
        const SYS_CONNECT: usize = 42;
        if socket_path.len() >= 108 {
            return Err((b"connect", 36));
        }
        let s = cvt(unsafe { syscall3(SYS_SOCKET, 1, 1, 0) })
            .map_err(|e| (b"socket".as_slice(), e))? as i32;
        let mut addr = [0u8; 110];
        addr[0..2].copy_from_slice(&1u16.to_ne_bytes());
        addr[2..2 + socket_path.len()].copy_from_slice(socket_path);
        if let Err(e) = cvt(unsafe {
            syscall3(SYS_CONNECT, s as isize as usize, addr.as_ptr() as usize, addr.len())
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
            return Err((b"connect", e));
        }
        let mut woff = 0usize;
        while woff < req.len() {
            match cvt(unsafe {
                syscall3(SYS_WRITE, s as isize as usize, req[woff..].as_ptr() as usize, req.len() - woff)
            }) {
                Ok(0) => break,
                Ok(n) => woff += n,
                Err(4) => continue,
                Err(e) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
                    return Err((b"write", e));
                }
            }
        }
        let mut rlen_buf = [0u8; 4];
        let mut roff = 0usize;
        while roff < 4 {
            match cvt(unsafe {
                syscall3(SYS_READ, s as isize as usize, rlen_buf[roff..].as_mut_ptr() as usize, 4 - roff)
            }) {
                Ok(0) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
                    return Err((b"read count", 0));
                }
                Ok(n) => roff += n,
                Err(4) => continue,
                Err(e) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
                    return Err((b"read count", e));
                }
            }
        }
        let reply_len = i32::from_ne_bytes(rlen_buf);
        if reply_len < 0 || (reply_len as usize) > max_reply {
            let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
            return Err((b"bad response length", 0));
        }
        let mut reply = vec![0u8; reply_len as usize];
        let mut got = 0usize;
        while got < reply.len() {
            match cvt(unsafe {
                syscall3(SYS_READ, s as isize as usize, reply[got..].as_mut_ptr() as usize, reply.len() - got)
            }) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(4) => continue,
                Err(e) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
                    return Err((b"read", e));
                }
            }
        }
        let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
        reply.truncate(got);
        Ok(reply)
    }

    fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> {
        const TIOCLINUX: usize = 0x541c;
        let ret = cvt(unsafe {
            syscall3(SYS_IOCTL, fd as isize as usize, TIOCLINUX, arg.as_mut_ptr() as usize)
        })?;
        Ok(ret as i32)
    }

    fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> {
        const SYS_SYSLOG: usize = 103;
        let ret = cvt(unsafe {
            syscall3(SYS_SYSLOG, syslog_type as isize as usize, 0, level as isize as usize)
        })?;
        Ok(ret as i32)
    }

    fn unix_socket_connect(&mut self, socket_path: &[u8], sock_mode: u8) -> Result<i32, i32> {
        const SYS_SOCKET: usize = 41;
        const SYS_CONNECT: usize = 42;
        const AF_UNIX: usize = 1;
        const SOCK_STREAM: usize = 1;
        const SOCK_DGRAM: usize = 2;
        const EPROTOTYPE: i32 = 91;
        if socket_path.len() >= 108 || socket_path.contains(&0) {
            return Err(36);
        }
        let mut addr = [0u8; 110];
        addr[0..2].copy_from_slice(&1u16.to_ne_bytes());
        addr[2..2 + socket_path.len()].copy_from_slice(socket_path);
        let addr_len = 2 + socket_path.len() + 1;
        let try_connect = |stype: usize| -> Result<i32, i32> {
            let s = cvt(unsafe { syscall3(SYS_SOCKET, AF_UNIX, stype, 0) })? as i32;
            match cvt(unsafe { syscall3(SYS_CONNECT, s as isize as usize, addr.as_ptr() as usize, addr_len) }) {
                Ok(_) => Ok(s),
                Err(e) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
                    Err(e)
                }
            }
        };
        match sock_mode {
            1 => try_connect(SOCK_DGRAM),
            2 => try_connect(SOCK_STREAM),
            _ => match try_connect(SOCK_DGRAM) {
                Ok(fd) => Ok(fd),
                Err(EPROTOTYPE) => try_connect(SOCK_STREAM),
                Err(e) => Err(e),
            },
        }
    }

    fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> {
        const SYS_SETNS: usize = 308;
        cvt(unsafe { syscall2(SYS_SETNS, fd as isize as usize, nstype as isize as usize) })?;
        Ok(())
    }

    fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> {
        const SYS_FCHDIR: usize = 81;
        cvt(unsafe { syscall1(SYS_FCHDIR, fd as isize as usize) })?;
        Ok(())
    }

    fn fork_exec_wait_ns(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: Option<&[(&[u8], &[u8])]>,
    ) -> Result<i32, (u8, i32)> {
        const SIGCHLD: usize = 17;
        set_signal_disposition(SIGCHLD, 0);
        let pid = cvt(unsafe { syscall0(SYS_FORK) }).map_err(|e| (0u8, e))? as i32;
        if pid == 0 {
            let err = match env_exact {
                Some(vars) => self.execvp_env_full(file, argv, vars, &[], &[], &[]),
                None => self.execvp(file, argv),
            };
            let code = if err == 2 { 127 } else { 126 };
            unsafe { syscall1(SYS_EXIT_GROUP, code) };
            loop {}
        }
        let mut status: i32 = 0;
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_WAIT4,
                    pid as isize as usize,
                    (&mut status as *mut i32) as usize,
                    2, // WUNTRACED
                    0,
                )
            }) {
                Ok(r) if r as i32 == pid && (status & 0xff) == 0x7f => {
                    let me = unsafe { syscall0(SYS_GETPID) } as usize;
                    let _ = unsafe { syscall2(SYS_KILL, me, 19) }; // SIGSTOP
                    let _ = unsafe { syscall2(SYS_KILL, pid as isize as usize, 18) }; // SIGCONT
                }
                Ok(_) => {
                    if (status & 0x7f) == 0 {
                        return Ok((status >> 8) & 0xff);
                    }
                    let sig = status & 0x7f;
                    let me = unsafe { syscall0(SYS_GETPID) } as usize;
                    let _ = unsafe { syscall2(SYS_KILL, me, sig as usize) };
                    return Err((1u8, 128 + sig));
                }
                Err(e) if e == EINTR => continue,
                Err(e) => return Err((1u8, e)),
            }
        }
    }

    fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> {
        let ret = cvt(unsafe {
            syscall5(
                SYS_PRCTL,
                option as isize as usize,
                arg2 as usize,
                arg3 as usize,
                arg4 as usize,
                arg5 as usize,
            )
        })?;
        Ok(ret as i32)
    }

    fn prctl_get_pdeathsig(&self) -> Result<i32, i32> {
        const PR_GET_PDEATHSIG: usize = 2;
        let mut sig: i32 = 0;
        cvt(unsafe {
            syscall5(SYS_PRCTL, PR_GET_PDEATHSIG, (&mut sig as *mut i32) as usize, 0, 0, 0)
        })?;
        Ok(sig)
    }

    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> {
        const SYS_GETRESUID: usize = 118;
        let (mut r, mut e, mut s) = (0u32, 0u32, 0u32);
        cvt(unsafe {
            syscall3(
                SYS_GETRESUID,
                (&mut r as *mut u32) as usize,
                (&mut e as *mut u32) as usize,
                (&mut s as *mut u32) as usize,
            )
        })?;
        Ok((r, e, s))
    }

    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> {
        const SYS_GETRESGID: usize = 120;
        let (mut r, mut e, mut s) = (0u32, 0u32, 0u32);
        cvt(unsafe {
            syscall3(
                SYS_GETRESGID,
                (&mut r as *mut u32) as usize,
                (&mut e as *mut u32) as usize,
                (&mut s as *mut u32) as usize,
            )
        })?;
        Ok((r, e, s))
    }

    fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        const SYS_SETRESUID: usize = 117;
        cvt(unsafe { syscall3(SYS_SETRESUID, r as usize, e as usize, s as usize) })?;
        Ok(())
    }

    fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        const SYS_SETRESGID: usize = 119;
        cvt(unsafe { syscall3(SYS_SETRESGID, r as usize, e as usize, s as usize) })?;
        Ok(())
    }

    fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> {
        const SYS_CAPGET: usize = 125;
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let mut hdr = CapHeader {
            version: 0x2008_0522,
            pid,
        };
        let mut data = [
            CapData { effective: 0, permitted: 0, inheritable: 0 },
            CapData { effective: 0, permitted: 0, inheritable: 0 },
        ];
        cvt(unsafe {
            syscall2(
                SYS_CAPGET,
                (&mut hdr as *mut CapHeader) as usize,
                data.as_mut_ptr() as usize,
            )
        })?;
        Ok([
            (data[0].effective, data[0].permitted, data[0].inheritable),
            (data[1].effective, data[1].permitted, data[1].inheritable),
        ])
    }

    fn capset_v3(&mut self, caps: [(u32, u32, u32); 2]) -> Result<(), i32> {
        const SYS_CAPSET: usize = 126;
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let mut hdr = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [
            CapData { effective: caps[0].0, permitted: caps[0].1, inheritable: caps[0].2 },
            CapData { effective: caps[1].0, permitted: caps[1].1, inheritable: caps[1].2 },
        ];
        cvt(unsafe {
            syscall2(
                SYS_CAPSET,
                (&mut hdr as *mut CapHeader) as usize,
                data.as_ptr() as usize,
            )
        })?;
        Ok(())
    }

    fn mount_fs(
        &mut self,
        source: Option<&[u8]>,
        target: &[u8],
        fstype: Option<&[u8]>,
        flags: u64,
        data: Option<&[u8]>,
    ) -> Result<(), i32> {
        let c_src = source.map(to_c_path).transpose()?;
        let c_tgt = to_c_path(target)?;
        let c_fs = fstype.map(to_c_path).transpose()?;
        let c_data = data.map(to_c_path).transpose()?;
        cvt(unsafe {
            syscall5(
                SYS_MOUNT,
                c_src.as_ref().map_or(0, |v| v.as_ptr() as usize),
                c_tgt.as_ptr() as usize,
                c_fs.as_ref().map_or(0, |v| v.as_ptr() as usize),
                flags as usize,
                c_data.as_ref().map_or(0, |v| v.as_ptr() as usize),
            )
        })?;
        Ok(())
    }

    fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let n = cvt(unsafe {
            syscall3(
                SYS_SYSLOG,
                syslog_type as isize as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        })?;
        Ok(n)
    }

    fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        cvt(unsafe { syscall2(SYS_SWAPON, c_path.as_ptr() as usize, swapflags as isize as usize) })?;
        Ok(())
    }

    fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> {
        cvt(unsafe { syscall1(SYS_UNSHARE, flags as isize as usize) })?;
        Ok(())
    }

    fn run_pty_script(
        &mut self,
        shell: &[u8],
        command: Option<&[u8]>,
        exec_argv: Option<&[&[u8]]>,
        echo: bool,
        out_fd: Option<i32>,
        max_bytes: Option<u64>,
        flush: bool,
    ) -> Result<(i32, bool), (&'static [u8], i32)> {
        self.run_pty_script_ext(
            shell,
            command,
            exec_argv,
            echo,
            out_fd,
            None,
            None,
            false,
            max_bytes,
            flush,
        )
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
        const TIOCSPTLCK: usize = 0x4004_5431;
        const TIOCGPTN: usize = 0x8004_5430;
        const ECHO_FLAG: u32 = 0o10;
        const ICANON_FLAG: u32 = 0o2;
        const SIGTERM: usize = 15;

        let master = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                b"/dev/ptmx\0".as_ptr() as usize,
                O_RDWR | O_NOCTTY | O_CLOEXEC,
                0,
            )
        })
        .map_err(|e| (&b"failed to create pseudo-terminal"[..], e))? as i32;

        let unlock: i32 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                master as isize as usize,
                TIOCSPTLCK,
                (&unlock as *const i32) as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
            return Err((b"failed to create pseudo-terminal", e));
        }

        let mut pty_nr: u32 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                master as isize as usize,
                TIOCGPTN,
                (&mut pty_nr as *mut u32) as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
            return Err((b"failed to create pseudo-terminal", e));
        }

        let slave_path = format!("/dev/pts/{pty_nr}\0");
        let slave = match cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                slave_path.as_ptr() as usize,
                O_RDWR | O_NOCTTY,
                0,
            )
        }) {
            Ok(fd) => fd as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                return Err((b"failed to create pseudo-terminal", e));
            }
        };

        if let Ok(mut tio) = self.tcgetattr_fd(slave) {
            if echo {
                tio.c_lflag |= ECHO_FLAG;
            } else {
                tio.c_lflag &= !ECHO_FLAG;
            }
            let _ = self.tcsetattr_fd(slave, false, &tio);
        }

        let child = match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(0) => {
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                for extra in [out_fd, in_fd, timing_fd].into_iter().flatten() {
                    if extra > 2 {
                        let _ = unsafe { syscall1(SYS_CLOSE, extra as isize as usize) };
                    }
                }
                let _ = unsafe { syscall0(SYS_SETSID) };
                let _ = unsafe { syscall3(SYS_IOCTL, slave as isize as usize, TIOCSCTTY, 0) };
                let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 0) };
                let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 1) };
                let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, 2) };
                if slave > 2 {
                    let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };
                }
                let err = if let Some(argv) = exec_argv {
                    if argv.is_empty() {
                        ENOENT
                    } else {
                        self.execvp(argv[0], argv)
                    }
                } else {
                    let shname = shell.rsplit(|&b| b == b'/').next().unwrap_or(shell);
                    match command {
                        Some(cmd) => self.execvp(shell, &[shname, b"-c", cmd]),
                        None => self.execvp(shell, &[shname, b"-i"]),
                    }
                };
                let code = if err == ENOENT { 127 } else { 126 };
                unsafe { syscall1(SYS_EXIT_GROUP, code) };
                loop {}
            }
            Ok(pid) => pid as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                return Err((b"cannot create child process", e));
            }
        };

        let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };

        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        let mut buf = [0u8; 4096];
        let mut written_bytes = 0u64;
        let mut limit_exceeded = false;
        let mut stdin_open = true;
        let mut last_timing = clock_gettime_ts(1).unwrap_or((0, 0));

        let emit_timing_line = |last: &mut (i64, i64), stream_id: u8, nbytes: usize| {
            let Some(tfd) = timing_fd else {
                return;
            };
            let should_emit = if timing_multi {
                (stream_id == b'I' && in_fd.is_some()) || (stream_id == b'O' && out_fd.is_some())
            } else {
                stream_id == b'O' && out_fd.is_some()
            };
            if !should_emit {
                return;
            }
            let now = clock_gettime_ts(1).unwrap_or(*last);
            let mut dsec = now.0 - last.0;
            let mut dnsec = now.1 - last.1;
            if dnsec < 0 {
                dsec -= 1;
                dnsec += 1_000_000_000;
            }
            if dsec < 0 {
                dsec = 0;
                dnsec = 0;
            }
            *last = now;
            let dusec = dnsec / 1000;
            let line = if timing_multi {
                format!("{} {}.{:06} {}\n", stream_id as char, dsec, dusec, nbytes)
            } else {
                format!("{}.{:06} {}\n", dsec, dusec, nbytes)
            };
            let _ = write_all_fd(tfd, line.as_bytes());
            if flush {
                let _ = unsafe { syscall1(SYS_FSYNC, tfd as isize as usize) };
            }
        };

        let send_eof_if_canon = |master_fd: i32| {
            let mut send_veof = false;
            let mut eof_ch = 0x04u8;
            if let Ok(tio) = self.tcgetattr_fd(master_fd) {
                if (tio.c_lflag & ICANON_FLAG) != 0 {
                    send_veof = true;
                    if tio.c_cc[4] != 0 {
                        eof_ch = tio.c_cc[4];
                    }
                }
            }
            if send_veof {
                let _ = write_all_fd(master_fd, &[eof_ch]);
            }
        };

        loop {
            let mut pfds = [
                PollFd { fd: master, events: POLLIN, revents: 0 },
                PollFd { fd: 0, events: POLLIN, revents: 0 },
            ];
            let nfds = if stdin_open { 2 } else { 1 };
            match cvt(unsafe { syscall5(SYS_PPOLL, pfds.as_mut_ptr() as usize, nfds, 0, 0, 8) }) {
                Ok(0) => continue,
                Ok(_) => {
                    if stdin_open && pfds[1].revents != 0 {
                        if (pfds[1].revents & POLLIN) != 0 {
                            match cvt(unsafe {
                                syscall3(SYS_READ, 0, buf.as_mut_ptr() as usize, buf.len())
                            }) {
                                Ok(0) | Err(_) => {
                                    stdin_open = false;
                                    send_eof_if_canon(master);
                                }
                                Ok(n) => {
                                    let chunk = &buf[..n];
                                    let _ = write_all_fd(master, chunk);
                                    if let Some(ifd) = in_fd {
                                        let _ = write_all_fd(ifd, chunk);
                                        if flush {
                                            let _ = unsafe { syscall1(SYS_FSYNC, ifd as isize as usize) };
                                        }
                                        emit_timing_line(&mut last_timing, b'I', n);
                                    }
                                }
                            }
                        } else {
                            stdin_open = false;
                            send_eof_if_canon(master);
                        }
                    }
                    if pfds[0].revents != 0 {
                        if (pfds[0].revents & POLLIN) != 0 {
                            match cvt(unsafe {
                                syscall3(SYS_READ, master as isize as usize, buf.as_mut_ptr() as usize, buf.len())
                            }) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let chunk = &buf[..n];
                                    let _ = write_all_fd(1, chunk);
                                    if let Some(ofd) = out_fd {
                                        if let Some(limit) = max_bytes {
                                            let next_total = written_bytes.saturating_add(chunk.len() as u64);
                                            if next_total > limit {
                                                let rem = (limit - written_bytes) as usize;
                                                if rem > 0 {
                                                    let _ = write_all_fd(ofd, &chunk[..rem]);
                                                    emit_timing_line(&mut last_timing, b'O', rem);
                                                }
                                                limit_exceeded = true;
                                                let _ = unsafe { syscall2(SYS_KILL, child as isize as usize, SIGTERM) };
                                                break;
                                            }
                                            written_bytes = next_total;
                                        }
                                        let _ = write_all_fd(ofd, chunk);
                                        if flush {
                                            let _ = unsafe { syscall1(SYS_FSYNC, ofd as isize as usize) };
                                        }
                                        emit_timing_line(&mut last_timing, b'O', chunk.len());
                                    }
                                }
                            }
                        } else if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 {
                            break;
                        }
                    }
                }
                Err(e) if e == EINTR => continue,
                Err(_) => break,
            }
        }

        let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
        let mut wstatus: i32 = 0;
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_WAIT4,
                    child as isize as usize,
                    (&mut wstatus as *mut i32) as usize,
                    0,
                    0,
                )
            }) {
                Ok(_) => break,
                Err(e) if e == EINTR => continue,
                Err(_) => break,
            }
        }
        let code = if (wstatus & 0x7f) == 0 {
            (wstatus >> 8) & 0xff
        } else {
            128 + (wstatus & 0x7f)
        };
        Ok((code, limit_exceeded))
    }

    fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> {
        let c_path = to_c_path(path)?;
        let nr = if follow_symlinks {
            SYS_LISTXATTR
        } else {
            SYS_LLISTXATTR
        };
        let mut cap = cvt(unsafe { syscall3(nr, c_path.as_ptr() as usize, 0, 0) })?;
        if cap == 0 {
            return Ok(Vec::new());
        }
        for _ in 0..8 {
            let mut buf = vec![0u8; cap];
            match cvt(unsafe {
                syscall3(nr, c_path.as_ptr() as usize, buf.as_mut_ptr() as usize, buf.len())
            }) {
                Ok(n) => {
                    buf.truncate(n);
                    let names = buf
                        .split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_vec())
                        .collect();
                    return Ok(names);
                }
                Err(e) if e == ERANGE_ERR => {
                    cap = cvt(unsafe { syscall3(nr, c_path.as_ptr() as usize, 0, 0) })?
                        .max(cap.saturating_mul(2).max(256));
                }
                Err(e) => return Err(e),
            }
        }
        Err(ERANGE_ERR)
    }

    fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> {
        let c_path = to_c_path(path)?;
        let c_name = to_c_path(name)?;
        let nr = if follow_symlinks {
            SYS_GETXATTR
        } else {
            SYS_LGETXATTR
        };
        let mut cap = cvt(unsafe {
            syscall4(nr, c_path.as_ptr() as usize, c_name.as_ptr() as usize, 0, 0)
        })?;
        if cap == 0 {
            return Ok(Vec::new());
        }
        for _ in 0..8 {
            let mut buf = vec![0u8; cap];
            match cvt(unsafe {
                syscall4(
                    nr,
                    c_path.as_ptr() as usize,
                    c_name.as_ptr() as usize,
                    buf.as_mut_ptr() as usize,
                    buf.len(),
                )
            }) {
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Err(e) if e == ERANGE_ERR => {
                    cap = cvt(unsafe {
                        syscall4(nr, c_path.as_ptr() as usize, c_name.as_ptr() as usize, 0, 0)
                    })?
                    .max(cap.saturating_mul(2).max(256));
                }
                Err(e) => return Err(e),
            }
        }
        Err(ERANGE_ERR)
    }

    fn xattr_set(
        &mut self,
        path: &[u8],
        name: &[u8],
        value: &[u8],
        flags: i32,
        follow_symlinks: bool,
    ) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        let c_name = to_c_path(name)?;
        let nr = if follow_symlinks {
            SYS_SETXATTR
        } else {
            SYS_LSETXATTR
        };
        cvt(unsafe {
            syscall5(
                nr,
                c_path.as_ptr() as usize,
                c_name.as_ptr() as usize,
                value.as_ptr() as usize,
                value.len(),
                flags as isize as usize,
            )
        })
        .map(|_| ())
    }

    fn xattr_remove(
        &mut self,
        path: &[u8],
        name: &[u8],
        follow_symlinks: bool,
    ) -> Result<(), i32> {
        let c_path = to_c_path(path)?;
        let c_name = to_c_path(name)?;
        let nr = if follow_symlinks {
            SYS_REMOVEXATTR
        } else {
            SYS_LREMOVEXATTR
        };
        cvt(unsafe { syscall2(nr, c_path.as_ptr() as usize, c_name.as_ptr() as usize) }).map(|_| ())
    }

    fn netlink_dump_routes(&self, family: u8) -> Result<Vec<NetlinkRoute>, i32> {
        const SYS_SOCKET: usize = 41;
        const SYS_SENDTO: usize = 44;
        const SYS_RECVFROM: usize = 45;
        const SYS_BIND: usize = 49;
        const AF_NETLINK: usize = 16;
        const SOCK_RAW_CLOEXEC: usize = 3 | 0x80000;
        const NETLINK_ROUTE: usize = 0;
        const NLM_F_REQUEST: u16 = 0x0001;
        const NLM_F_MULTI: u16 = 0x0002;
        const NLM_F_DUMP: u16 = 0x0300;
        const NLMSG_NOOP: u16 = 1;
        const NLMSG_ERROR: u16 = 2;
        const NLMSG_DONE: u16 = 3;
        const RTM_NEWLINK: u16 = 16;
        const RTM_GETLINK: u16 = 18;
        const RTM_NEWROUTE: u16 = 24;
        const RTM_GETROUTE: u16 = 26;
        const IFLA_IFNAME: u16 = 3;
        const RTA_DST: u16 = 1;
        const RTA_OIF: u16 = 4;
        const RTA_GATEWAY: u16 = 5;
        const RTA_PRIORITY: u16 = 6;
        const RTA_PREFSRC: u16 = 7;
        const RTA_TABLE: u16 = 15;

        fn nl_dump_messages(fd: usize, msg_type: u16, seq: u32, payload: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, i32> {
            let total_len = (16 + payload.len()) as u32;
            let mut req = Vec::with_capacity(total_len as usize);
            req.extend_from_slice(&total_len.to_ne_bytes());
            req.extend_from_slice(&msg_type.to_ne_bytes());
            req.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            req.extend_from_slice(&seq.to_ne_bytes());
            req.extend_from_slice(&0u32.to_ne_bytes());
            req.extend_from_slice(payload);

            let mut addr = [0u8; 12];
            addr[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            cvt(unsafe {
                syscall6(
                    SYS_SENDTO,
                    fd,
                    req.as_ptr() as usize,
                    req.len(),
                    0,
                    addr.as_ptr() as usize,
                    addr.len(),
                )
            })?;

            let mut out = Vec::new();
            let mut buf = vec![0u8; 32768];
            'outer: loop {
                let n = cvt(unsafe {
                    syscall6(
                        SYS_RECVFROM,
                        fd,
                        buf.as_mut_ptr() as usize,
                        buf.len(),
                        0,
                        0,
                        0,
                    )
                })?;
                if n == 0 {
                    break;
                }
                let mut offset = 0usize;
                let mut seen_multi = false;
                while offset + 16 <= n {
                    let msg_len = u32::from_ne_bytes([
                        buf[offset],
                        buf[offset + 1],
                        buf[offset + 2],
                        buf[offset + 3],
                    ]) as usize;
                    let nl_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
                    let nl_flags = u16::from_ne_bytes([buf[offset + 6], buf[offset + 7]]);
                    if (nl_flags & NLM_F_MULTI) != 0 {
                        seen_multi = true;
                    }
                    if msg_len < 16 || offset + msg_len > n {
                        break;
                    }
                    let body = &buf[offset + 16..offset + msg_len];
                    if nl_type == NLMSG_DONE {
                        break 'outer;
                    }
                    if nl_type == NLMSG_ERROR {
                        if body.len() >= 4 {
                            let err = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                            if err < 0 {
                                return Err(-err);
                            }
                        }
                        break 'outer;
                    }
                    if nl_type != NLMSG_NOOP {
                        out.push((nl_type, body.to_vec()));
                    }
                    let aligned = (msg_len + 3) & !3;
                    if aligned == 0 {
                        break;
                    }
                    offset += aligned;
                }
                if !seen_multi {
                    break;
                }
            }
            Ok(out)
        }

        fn parse_attrs(mut slice: &[u8]) -> Vec<(u16, &[u8])> {
            let mut attrs = Vec::new();
            while slice.len() >= 4 {
                let len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
                let kind = u16::from_ne_bytes([slice[2], slice[3]]) & 0x3fff;
                if len < 4 || len > slice.len() {
                    break;
                }
                attrs.push((kind, &slice[4..len]));
                let aligned = (len + 3) & !3;
                if aligned >= slice.len() {
                    break;
                }
                slice = &slice[aligned..];
            }
            attrs
        }

        let fd = cvt(unsafe { syscall3(SYS_SOCKET, AF_NETLINK, SOCK_RAW_CLOEXEC, NETLINK_ROUTE) })?;
        let res = (|| -> Result<Vec<NetlinkRoute>, i32> {
            let mut bind_addr = [0u8; 12];
            bind_addr[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            cvt(unsafe { syscall3(SYS_BIND, fd, bind_addr.as_ptr() as usize, bind_addr.len()) })?;

            let link_req = [0u8; 16];
            let link_msgs = nl_dump_messages(fd, RTM_GETLINK, 1, &link_req)?;
            let mut ifnames: Vec<(u32, Vec<u8>)> = Vec::new();
            for (nl_type, body) in link_msgs {
                if nl_type == RTM_NEWLINK && body.len() >= 16 {
                    let ifi_index = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
                    for (kind, val) in parse_attrs(&body[16..]) {
                        if kind == IFLA_IFNAME {
                            let name = val.split(|&b| b == 0).next().unwrap_or(val);
                            ifnames.push((ifi_index, name.to_vec()));
                        }
                    }
                }
            }

            let mut route_req = [0u8; 12];
            route_req[0] = family;
            let route_msgs = nl_dump_messages(fd, RTM_GETROUTE, 2, &route_req)?;
            let mut routes = Vec::new();
            for (nl_type, body) in route_msgs {
                if nl_type != RTM_NEWROUTE || body.len() < 12 {
                    continue;
                }
                let rtm_family = body[0];
                if family != 0 && rtm_family != family {
                    continue;
                }
                let dst_len = body[1];
                let mut table = body[4] as u32;
                let protocol = body[5];
                let scope = body[6];
                let rtm_type = body[7];
                let flags = u32::from_ne_bytes([body[8], body[9], body[10], body[11]]);
                let mut dst = Vec::new();
                let mut gateway = Vec::new();
                let mut prefsrc = Vec::new();
                let mut dev = Vec::new();
                let mut metric = None;

                for (kind, val) in parse_attrs(&body[12..]) {
                    match kind {
                        RTA_DST => dst = val.to_vec(),
                        RTA_GATEWAY => gateway = val.to_vec(),
                        RTA_PREFSRC => prefsrc = val.to_vec(),
                        RTA_PRIORITY if val.len() >= 4 => {
                            metric = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                        }
                        RTA_TABLE if val.len() >= 4 => {
                            table = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        RTA_OIF if val.len() >= 4 => {
                            let idx = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                            if let Some((_, name)) = ifnames.iter().find(|(i, _)| *i == idx) {
                                dev = name.clone();
                            }
                        }
                        _ => {}
                    }
                }

                routes.push(NetlinkRoute {
                    family: rtm_family,
                    dst_len,
                    table,
                    protocol,
                    scope,
                    rtm_type,
                    flags,
                    dst,
                    gateway,
                    prefsrc,
                    dev,
                    metric,
                });
            }
            Ok(routes)
        })();
        unsafe { syscall1(SYS_CLOSE, fd) };
        res
    }

    fn fork_exec_capture(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
        capture_stdout: bool,
        suppress_stderr: bool,
    ) -> Result<(i32, Vec<u8>), i32> {
        let mut pfd = [-1i32; 2];
        if capture_stdout {
            cvt(unsafe { syscall2(SYS_PIPE2, pfd.as_mut_ptr() as usize, 0) })?;
        }
        let pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(p) => p,
            Err(e) => {
                if capture_stdout {
                    unsafe {
                        syscall1(SYS_CLOSE, pfd[0] as usize);
                        syscall1(SYS_CLOSE, pfd[1] as usize);
                    }
                }
                return Err(e);
            }
        };
        if pid == 0 {
            if capture_stdout {
                unsafe {
                    syscall1(SYS_CLOSE, pfd[0] as usize);
                    if pfd[1] != 1 {
                        syscall2(SYS_DUP2, pfd[1] as usize, 1);
                        syscall1(SYS_CLOSE, pfd[1] as usize);
                    }
                }
            }
            if suppress_stderr {
                if let Ok(nfd) = cvt(unsafe {
                    syscall4(
                        SYS_OPENAT,
                        AT_FDCWD as usize,
                        b"/dev/null\0".as_ptr() as usize,
                        2,
                        0,
                    )
                }) {
                    if nfd != 2 {
                        unsafe {
                            syscall2(SYS_DUP2, nfd, 2);
                            syscall1(SYS_CLOSE, nfd);
                        }
                    }
                }
            }
            let rc = self.execvp_with_env(file, argv, env_overrides);
            unsafe { syscall1(SYS_EXIT_GROUP, rc as usize) };
            unreachable!();
        }
        let mut out = Vec::new();
        if capture_stdout {
            unsafe { syscall1(SYS_CLOSE, pfd[1] as usize) };
            let mut buf = [0u8; 4096];
            loop {
                match cvt(unsafe {
                    syscall3(SYS_READ, pfd[0] as usize, buf.as_mut_ptr() as usize, buf.len())
                }) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(4) => continue,
                    Err(_) => break,
                }
            }
            unsafe { syscall1(SYS_CLOSE, pfd[0] as usize) };
        }
        let mut status: i32 = 0;
        loop {
            match cvt(unsafe { syscall4(SYS_WAIT4, pid, (&mut status as *mut i32) as usize, 0, 0) }) {
                Ok(_) => break,
                Err(4) => continue,
                Err(e) => return Err(e),
            }
        }
        let code = if (status & 0x7f) == 0 {
            (status >> 8) & 0xff
        } else {
            128 + (status & 0x7f)
        };
        Ok((code, out))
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
        let mut in_p = [-1i32; 2];
        let mut out_p = [-1i32; 2];
        let mut err_p = [-1i32; 2];

        let close_pair = |p: [i32; 2]| {
            if p[0] >= 0 {
                unsafe { syscall1(SYS_CLOSE, p[0] as usize) };
            }
            if p[1] >= 0 {
                unsafe { syscall1(SYS_CLOSE, p[1] as usize) };
            }
        };

        if stdin_data.is_some() {
            if let Err(e) = cvt(unsafe { syscall2(SYS_PIPE2, in_p.as_mut_ptr() as usize, 0) }) {
                return Err(e);
            }
        }
        if capture_stdout {
            if let Err(e) = cvt(unsafe { syscall2(SYS_PIPE2, out_p.as_mut_ptr() as usize, 0) }) {
                close_pair(in_p);
                return Err(e);
            }
        }
        if capture_stderr {
            if let Err(e) = cvt(unsafe { syscall2(SYS_PIPE2, err_p.as_mut_ptr() as usize, 0) }) {
                close_pair(in_p);
                close_pair(out_p);
                return Err(e);
            }
        }

        let pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(p) => p,
            Err(e) => {
                close_pair(in_p);
                close_pair(out_p);
                close_pair(err_p);
                return Err(e);
            }
        };

        if pid == 0 {
            if stdin_data.is_some() {
                unsafe {
                    syscall1(SYS_CLOSE, in_p[1] as usize);
                    if in_p[0] != 0 {
                        syscall2(SYS_DUP2, in_p[0] as usize, 0);
                        syscall1(SYS_CLOSE, in_p[0] as usize);
                    }
                }
            }
            if capture_stdout {
                unsafe {
                    syscall1(SYS_CLOSE, out_p[0] as usize);
                    if out_p[1] != 1 {
                        syscall2(SYS_DUP2, out_p[1] as usize, 1);
                        syscall1(SYS_CLOSE, out_p[1] as usize);
                    }
                }
            }
            if capture_stderr {
                unsafe {
                    syscall1(SYS_CLOSE, err_p[0] as usize);
                    if err_p[1] != 2 {
                        syscall2(SYS_DUP2, err_p[1] as usize, 2);
                        syscall1(SYS_CLOSE, err_p[1] as usize);
                    }
                }
            }
            if let Some(dir) = cwd {
                if self.chdir(dir).is_err() {
                    unsafe { syscall1(SYS_EXIT_GROUP, 126) };
                    unreachable!();
                }
            }
            let errno = if let Some(envp) = env_exact {
                self.execvp_env_full(file, argv, envp, &[], &[], &[])
            } else {
                self.execvp(file, argv)
            };
            let code = if errno == ENOENT { 127 } else { 126 };
            unsafe { syscall1(SYS_EXIT_GROUP, code) };
            unreachable!();
        }

        if stdin_data.is_some() {
            unsafe { syscall1(SYS_CLOSE, in_p[0] as usize) };
        }
        if capture_stdout {
            unsafe { syscall1(SYS_CLOSE, out_p[1] as usize) };
        }
        if capture_stderr {
            unsafe { syscall1(SYS_CLOSE, err_p[1] as usize) };
        }

        let set_nonblock = |fd: i32| {
            if let Ok(fl) = cvt(unsafe { syscall3(SYS_FCNTL, fd as usize, F_GETFL, 0) }) {
                let _ = unsafe { syscall3(SYS_FCNTL, fd as usize, F_SETFL, fl | O_NONBLOCK) };
            }
        };

        let mut in_open = false;
        let mut in_bytes: &[u8] = &[];
        let mut in_off = 0usize;
        if let Some(data) = stdin_data {
            if data.is_empty() {
                unsafe { syscall1(SYS_CLOSE, in_p[1] as usize) };
            } else {
                set_nonblock(in_p[1]);
                in_open = true;
                in_bytes = data;
            }
        }
        let mut out_open = capture_stdout;
        let mut err_open = capture_stderr;
        if out_open {
            set_nonblock(out_p[0]);
        }
        if err_open {
            set_nonblock(err_p[0]);
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut buf = [0u8; 4096];

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        const POLLOUT: i16 = 4;
        const EAGAIN_ERR: i32 = 11;
        const EPIPE_ERR: i32 = 32;

        #[repr(C)]
        struct KernelSigaction {
            sa_handler: usize,
            sa_flags: usize,
            sa_restorer: usize,
            sa_mask: u64,
        }
        let mut old_pipe = KernelSigaction {
            sa_handler: 0,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        let ign_pipe = KernelSigaction {
            sa_handler: 1,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        let saved_pipe = if in_open {
            cvt(unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    SIGPIPE,
                    (&ign_pipe as *const KernelSigaction) as usize,
                    (&mut old_pipe as *mut KernelSigaction) as usize,
                    8,
                )
            })
            .is_ok()
        } else {
            false
        };

        while in_open || out_open || err_open {
            let mut pfds = [PollFd { fd: -1, events: 0, revents: 0 }; 3];
            let mut tags = [0u8; 3];
            let mut nfds = 0usize;
            if in_open {
                pfds[nfds] = PollFd { fd: in_p[1], events: POLLOUT, revents: 0 };
                tags[nfds] = 1;
                nfds += 1;
            }
            if out_open {
                pfds[nfds] = PollFd { fd: out_p[0], events: POLLIN, revents: 0 };
                tags[nfds] = 2;
                nfds += 1;
            }
            if err_open {
                pfds[nfds] = PollFd { fd: err_p[0], events: POLLIN, revents: 0 };
                tags[nfds] = 3;
                nfds += 1;
            }
            match cvt(unsafe { syscall5(SYS_PPOLL, pfds.as_mut_ptr() as usize, nfds, 0, 0, 8) }) {
                Ok(_) => {}
                Err(e) if e == EINTR => continue,
                Err(_) => break,
            }
            for k in 0..nfds {
                if pfds[k].revents == 0 {
                    continue;
                }
                match tags[k] {
                    1 => {
                        match cvt(unsafe {
                            syscall3(
                                SYS_WRITE,
                                in_p[1] as usize,
                                in_bytes[in_off..].as_ptr() as usize,
                                in_bytes.len() - in_off,
                            )
                        }) {
                            Ok(n) => {
                                in_off += n;
                                if in_off >= in_bytes.len() {
                                    unsafe { syscall1(SYS_CLOSE, in_p[1] as usize) };
                                    in_open = false;
                                }
                            }
                            Err(EINTR) | Err(EAGAIN_ERR) => {}
                            Err(EPIPE_ERR) | Err(_) => {
                                unsafe { syscall1(SYS_CLOSE, in_p[1] as usize) };
                                in_open = false;
                            }
                        }
                    }
                    2 => {
                        loop {
                            match cvt(unsafe {
                                syscall3(SYS_READ, out_p[0] as usize, buf.as_mut_ptr() as usize, buf.len())
                            }) {
                                Ok(0) => {
                                    unsafe { syscall1(SYS_CLOSE, out_p[0] as usize) };
                                    out_open = false;
                                    break;
                                }
                                Ok(n) => out.extend_from_slice(&buf[..n]),
                                Err(EINTR) => continue,
                                Err(EAGAIN_ERR) => break,
                                Err(_) => {
                                    unsafe { syscall1(SYS_CLOSE, out_p[0] as usize) };
                                    out_open = false;
                                    break;
                                }
                            }
                        }
                    }
                    3 => {
                        loop {
                            match cvt(unsafe {
                                syscall3(SYS_READ, err_p[0] as usize, buf.as_mut_ptr() as usize, buf.len())
                            }) {
                                Ok(0) => {
                                    unsafe { syscall1(SYS_CLOSE, err_p[0] as usize) };
                                    err_open = false;
                                    break;
                                }
                                Ok(n) => err.extend_from_slice(&buf[..n]),
                                Err(EINTR) => continue,
                                Err(EAGAIN_ERR) => break,
                                Err(_) => {
                                    unsafe { syscall1(SYS_CLOSE, err_p[0] as usize) };
                                    err_open = false;
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if saved_pipe {
            let _ = unsafe {
                syscall4(
                    SYS_RT_SIGACTION,
                    SIGPIPE,
                    (&old_pipe as *const KernelSigaction) as usize,
                    0,
                    8,
                )
            };
        }
        if in_open {
            unsafe { syscall1(SYS_CLOSE, in_p[1] as usize) };
        }
        if out_open {
            unsafe { syscall1(SYS_CLOSE, out_p[0] as usize) };
        }
        if err_open {
            unsafe { syscall1(SYS_CLOSE, err_p[0] as usize) };
        }

        let mut status: i32 = 0;
        loop {
            match cvt(unsafe { syscall4(SYS_WAIT4, pid, (&mut status as *mut i32) as usize, 0, 0) }) {
                Ok(_) => break,
                Err(4) => continue,
                Err(e) => return Err(e),
            }
        }
        let code = if (status & 0x7f) == 0 {
            (status >> 8) & 0xff
        } else {
            128 + (status & 0x7f)
        };
        Ok((code, out, err))
    }

    fn pwrite_fd(&mut self, fd: i32, data: &[u8], offset: i64) -> Result<usize, i32> {
        if offset < 0 {
            return Err(EINVAL);
        }
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_PWRITE64,
                    fd as isize as usize,
                    data.as_ptr() as usize,
                    data.len(),
                    offset as usize,
                )
            }) {
                Ok(n) => return Ok(n),
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn net_socket(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<i32, i32> {
        let fd = cvt(unsafe {
            syscall3(
                SYS_SOCKET,
                domain as isize as usize,
                (sock_type as isize as usize) | SOCK_CLOEXEC,
                protocol as isize as usize,
            )
        })?;
        Ok(fd as i32)
    }

    fn net_set_reuseaddr(&mut self, fd: i32, enable: bool) -> Result<(), i32> {
        let val: i32 = i32::from(enable);
        setsockopt_raw(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&val as *const i32) as *const u8,
            core::mem::size_of::<i32>(),
        )
    }

    fn net_set_timeout_ms(&mut self, fd: i32, recv_ms: u32, send_ms: u32) -> Result<(), i32> {
        let rtv = RawTimeval {
            tv_sec: (recv_ms / 1000) as i64,
            tv_usec: ((recv_ms % 1000) * 1000) as i64,
        };
        setsockopt_raw(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&rtv as *const RawTimeval) as *const u8,
            core::mem::size_of::<RawTimeval>(),
        )?;
        let stv = RawTimeval {
            tv_sec: (send_ms / 1000) as i64,
            tv_usec: ((send_ms % 1000) * 1000) as i64,
        };
        setsockopt_raw(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            (&stv as *const RawTimeval) as *const u8,
            core::mem::size_of::<RawTimeval>(),
        )
    }

    fn net_set_ttl_hops(&mut self, fd: i32, is_v6: bool, ttl: i32) -> Result<(), i32> {
        let (level, opt) = if is_v6 {
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
        } else {
            (IPPROTO_IP, IP_TTL)
        };
        setsockopt_raw(
            fd,
            level,
            opt,
            (&ttl as *const i32) as *const u8,
            core::mem::size_of::<i32>(),
        )
    }

    fn net_bind_v4(&mut self, fd: i32, addr: SockAddrIn4) -> Result<u16, i32> {
        let raw = encode_sockaddr_in4(addr);
        cvt(unsafe {
            syscall3(
                SYS_BIND,
                fd as isize as usize,
                raw.as_ptr() as usize,
                raw.len(),
            )
        })?;
        let mut bound = [0u8; 16];
        let mut len: u32 = bound.len() as u32;
        cvt(unsafe {
            syscall3(
                SYS_GETSOCKNAME,
                fd as isize as usize,
                bound.as_mut_ptr() as usize,
                (&mut len as *mut u32) as usize,
            )
        })?;
        if (len as usize) < 4 {
            return Err(EINVAL);
        }
        Ok(u16::from_be_bytes([bound[2], bound[3]]))
    }

    fn net_bind_v6(&mut self, fd: i32, addr: SockAddrIn6) -> Result<u16, i32> {
        let raw = encode_sockaddr_in6(addr);
        cvt(unsafe {
            syscall3(
                SYS_BIND,
                fd as isize as usize,
                raw.as_ptr() as usize,
                raw.len(),
            )
        })?;
        let mut bound = [0u8; 28];
        let mut len: u32 = bound.len() as u32;
        cvt(unsafe {
            syscall3(
                SYS_GETSOCKNAME,
                fd as isize as usize,
                bound.as_mut_ptr() as usize,
                (&mut len as *mut u32) as usize,
            )
        })?;
        if (len as usize) < 4 {
            return Err(EINVAL);
        }
        Ok(u16::from_be_bytes([bound[2], bound[3]]))
    }

    fn net_bind_unix(&mut self, fd: i32, path: &[u8]) -> Result<(), i32> {
        if path.is_empty() {
            return Err(EINVAL);
        }
        let mut addr = [0u8; 110];
        addr[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        let addr_len = if path[0] == 0 {
            if path.len() > 108 {
                return Err(ENAMETOOLONG);
            }
            addr[2..2 + path.len()].copy_from_slice(path);
            2 + path.len()
        } else {
            if path.len() >= 108 || path.contains(&0) {
                return Err(ENAMETOOLONG);
            }
            addr[2..2 + path.len()].copy_from_slice(path);
            2 + path.len() + 1
        };
        cvt(unsafe {
            syscall3(
                SYS_BIND,
                fd as isize as usize,
                addr.as_ptr() as usize,
                addr_len,
            )
        })?;
        Ok(())
    }

    fn net_connect_v4(&mut self, fd: i32, addr: SockAddrIn4, timeout_ms: u32) -> Result<(), i32> {
        let raw = encode_sockaddr_in4(addr);
        connect_raw(fd, &raw, timeout_ms)
    }

    fn net_connect_v6(&mut self, fd: i32, addr: SockAddrIn6, timeout_ms: u32) -> Result<(), i32> {
        let raw = encode_sockaddr_in6(addr);
        connect_raw(fd, &raw, timeout_ms)
    }

    fn net_listen(&mut self, fd: i32, backlog: i32) -> Result<(), i32> {
        cvt(unsafe { syscall2(SYS_LISTEN, fd as isize as usize, backlog as isize as usize) })?;
        Ok(())
    }

    fn net_accept(&mut self, fd: i32, timeout_ms: u32) -> Result<(i32, Vec<u8>, u16), i32> {
        if timeout_ms > 0 {
            ppoll_wait_fd(fd, POLLIN, timeout_ms)?;
        }
        let mut addr = [0u8; 128];
        let mut addrlen: u32;
        let new_fd = loop {
            addrlen = addr.len() as u32;
            match cvt(unsafe {
                syscall4(
                    SYS_ACCEPT4,
                    fd as isize as usize,
                    addr.as_mut_ptr() as usize,
                    (&mut addrlen as *mut u32) as usize,
                    SOCK_CLOEXEC,
                )
            }) {
                Ok(n) => break n as i32,
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        };
        let (peer_ip, peer_port) = decode_sockaddr(&addr, addrlen as usize);
        Ok((new_fd, peer_ip, peer_port))
    }

    fn net_sendto_v4(
        &mut self,
        fd: i32,
        buf: &[u8],
        flags: i32,
        addr: SockAddrIn4,
    ) -> Result<usize, i32> {
        let raw = encode_sockaddr_in4(addr);
        loop {
            match cvt(unsafe {
                syscall6(
                    SYS_SENDTO,
                    fd as isize as usize,
                    buf.as_ptr() as usize,
                    buf.len(),
                    flags as isize as usize,
                    raw.as_ptr() as usize,
                    raw.len(),
                )
            }) {
                Ok(n) => return Ok(n),
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn net_sendto_v6(
        &mut self,
        fd: i32,
        buf: &[u8],
        flags: i32,
        addr: SockAddrIn6,
    ) -> Result<usize, i32> {
        let raw = encode_sockaddr_in6(addr);
        loop {
            match cvt(unsafe {
                syscall6(
                    SYS_SENDTO,
                    fd as isize as usize,
                    buf.as_ptr() as usize,
                    buf.len(),
                    flags as isize as usize,
                    raw.as_ptr() as usize,
                    raw.len(),
                )
            }) {
                Ok(n) => return Ok(n),
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn net_recvfrom(
        &mut self,
        fd: i32,
        buf: &mut [u8],
        flags: i32,
        timeout_ms: u32,
    ) -> Result<(usize, Vec<u8>, u16), i32> {
        if timeout_ms > 0 {
            ppoll_wait_fd(fd, POLLIN, timeout_ms)?;
        }
        let mut addr = [0u8; 128];
        let mut addrlen: u32;
        let n = loop {
            addrlen = addr.len() as u32;
            match cvt(unsafe {
                syscall6(
                    SYS_RECVFROM,
                    fd as isize as usize,
                    buf.as_mut_ptr() as usize,
                    buf.len(),
                    flags as isize as usize,
                    addr.as_mut_ptr() as usize,
                    (&mut addrlen as *mut u32) as usize,
                )
            }) {
                Ok(n) => break n,
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        };
        let (peer_ip, peer_port) = decode_sockaddr(&addr, addrlen as usize);
        Ok((n, peer_ip, peer_port))
    }

    fn net_poll_fds(&mut self, fds: &mut [(i32, i16, i16)], timeout_ms: i32) -> Result<usize, i32> {
        let mut pfds: Vec<RawPollFd> = fds
            .iter()
            .map(|&(fd, events, _)| RawPollFd {
                fd,
                events,
                revents: 0,
            })
            .collect();
        let deadline = if timeout_ms > 0 {
            clock_gettime_ts(CLOCK_MONOTONIC)
                .ok()
                .map(|(sec, nsec)| add_ms_to_timespec(sec, nsec, timeout_ms as u64))
        } else {
            None
        };
        let ready = loop {
            let ts = if timeout_ms < 0 {
                None
            } else if timeout_ms == 0 {
                Some(Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                })
            } else if let Some((d_sec, d_nsec)) = deadline {
                match clock_gettime_ts(CLOCK_MONOTONIC) {
                    Ok((n_sec, n_nsec)) => {
                        let rem = remaining_timespec(n_sec, n_nsec, d_sec, d_nsec);
                        if rem.tv_sec == 0 && rem.tv_nsec == 0 {
                            for dst in fds.iter_mut() {
                                dst.2 = 0;
                            }
                            return Ok(0);
                        }
                        Some(rem)
                    }
                    Err(_) => Some(Timespec {
                        tv_sec: (timeout_ms / 1000) as i64,
                        tv_nsec: ((timeout_ms % 1000) as i64) * 1_000_000,
                    }),
                }
            } else {
                Some(Timespec {
                    tv_sec: (timeout_ms / 1000) as i64,
                    tv_nsec: ((timeout_ms % 1000) as i64) * 1_000_000,
                })
            };
            let ts_ptr = match &ts {
                Some(t) => (t as *const Timespec) as usize,
                None => 0,
            };
            let ptr = if pfds.is_empty() {
                0
            } else {
                pfds.as_mut_ptr() as usize
            };
            match cvt(unsafe { syscall5(SYS_PPOLL, ptr, pfds.len(), ts_ptr, 0, 8) }) {
                Ok(n) => break n,
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        };
        for (dst, src) in fds.iter_mut().zip(pfds.iter()) {
            dst.2 = src.revents;
        }
        Ok(ready)
    }

    fn net_shutdown(&mut self, fd: i32, how: i32) -> Result<(), i32> {
        cvt(unsafe { syscall2(SYS_SHUTDOWN, fd as isize as usize, how as isize as usize) })?;
        Ok(())
    }

    fn netlink_talk(&mut self, protocol: i32, req: &[u8]) -> Result<Vec<u8>, i32> {
        const NLMSG_NOOP: u16 = 1;
        const NLMSG_ERROR: u16 = 2;
        const NLMSG_DONE: u16 = 3;
        const NLM_F_MULTI: u16 = 0x0002;

        let fd = cvt(unsafe {
            syscall3(
                SYS_SOCKET,
                AF_NETLINK,
                SOCK_RAW | SOCK_CLOEXEC,
                protocol as isize as usize,
            )
        })?;
        let res = (|| -> Result<Vec<u8>, i32> {
            let mut bind_addr = [0u8; 12];
            bind_addr[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            cvt(unsafe {
                syscall3(SYS_BIND, fd, bind_addr.as_ptr() as usize, bind_addr.len())
            })?;

            let mut peer_addr = [0u8; 12];
            peer_addr[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            loop {
                match cvt(unsafe {
                    syscall6(
                        SYS_SENDTO,
                        fd,
                        req.as_ptr() as usize,
                        req.len(),
                        0,
                        peer_addr.as_ptr() as usize,
                        peer_addr.len(),
                    )
                }) {
                    Ok(_) => break,
                    Err(e) if e == EINTR => continue,
                    Err(e) => return Err(e),
                }
            }

            let mut out = Vec::new();
            let mut buf = vec![0u8; 32768];
            'outer: loop {
                let n = loop {
                    match cvt(unsafe {
                        syscall6(
                            SYS_RECVFROM,
                            fd,
                            buf.as_mut_ptr() as usize,
                            buf.len(),
                            0,
                            0,
                            0,
                        )
                    }) {
                        Ok(n) => break n,
                        Err(e) if e == EINTR => continue,
                        Err(e) => return Err(e),
                    }
                };
                if n == 0 {
                    break;
                }
                let mut offset = 0usize;
                let mut seen_multi = false;
                while offset + 16 <= n {
                    let msg_len = u32::from_ne_bytes([
                        buf[offset],
                        buf[offset + 1],
                        buf[offset + 2],
                        buf[offset + 3],
                    ]) as usize;
                    let nl_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
                    let nl_flags = u16::from_ne_bytes([buf[offset + 6], buf[offset + 7]]);
                    if (nl_flags & NLM_F_MULTI) != 0 {
                        seen_multi = true;
                    }
                    if msg_len < 16 || offset + msg_len > n {
                        break;
                    }
                    if nl_type == NLMSG_DONE {
                        break 'outer;
                    }
                    if nl_type == NLMSG_ERROR {
                        if msg_len >= 20 {
                            let err = i32::from_ne_bytes([
                                buf[offset + 16],
                                buf[offset + 17],
                                buf[offset + 18],
                                buf[offset + 19],
                            ]);
                            if err != 0 {
                                return Err(if err < 0 { -err } else { err });
                            }
                        }
                        break 'outer;
                    }
                    if nl_type != NLMSG_NOOP {
                        out.extend_from_slice(&buf[offset..offset + msg_len]);
                        let aligned_len = (msg_len + 3) & !3;
                        if aligned_len > msg_len {
                            out.resize(out.len() + (aligned_len - msg_len), 0);
                        }
                    }
                    let aligned = (msg_len + 3) & !3;
                    if aligned == 0 {
                        break;
                    }
                    offset += aligned;
                }
                if !seen_multi {
                    break;
                }
            }
            Ok(out)
        })();
        unsafe { syscall1(SYS_CLOSE, fd) };
        res
    }

    fn net_list_ifaces(&self) -> Result<Vec<IfaceInfo>, i32> {
        const SIOCGIFCONF: usize = 0x8912;
        const SIOCGIFFLAGS: usize = 0x8913;
        const SIOCGIFADDR: usize = 0x8915;
        const SIOCGIFBRDADDR: usize = 0x8919;
        const SIOCGIFNETMASK: usize = 0x891B;
        const SIOCGIFMTU: usize = 0x8921;
        const SIOCGIFHWADDR: usize = 0x8927;
        const SIOCGIFINDEX: usize = 0x8933;
        const IFF_BROADCAST: i16 = 0x2;

        #[repr(C)]
        struct IfConf {
            ifc_len: i32,
            _pad: i32,
            ifc_buf: usize,
        }

        let sock = cvt(unsafe { syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) })?;
        let res = (|| -> Result<Vec<IfaceInfo>, i32> {
            let mut names: Vec<Vec<u8>> = Vec::new();
            let mut cap = 64usize;
            loop {
                let mut reqs = vec![0u8; cap * 40];
                let mut ifc = IfConf {
                    ifc_len: reqs.len() as i32,
                    _pad: 0,
                    ifc_buf: reqs.as_mut_ptr() as usize,
                };
                if cvt(unsafe {
                    syscall3(
                        SYS_IOCTL,
                        sock,
                        SIOCGIFCONF,
                        (&mut ifc as *mut IfConf) as usize,
                    )
                })
                .is_err()
                {
                    break;
                }
                let used = (ifc.ifc_len.max(0) as usize).min(reqs.len());
                if used >= reqs.len() && cap < 4096 {
                    cap *= 2;
                    continue;
                }
                let count = used / 40;
                for i in 0..count {
                    let name = cstr_field(&reqs[i * 40..i * 40 + 16]);
                    if !name.is_empty() && !names.iter().any(|existing| existing == &name) {
                        names.push(name);
                    }
                }
                break;
            }

            if let Ok(entries) = self.read_dir(b"/sys/class/net") {
                for (name, _) in entries {
                    if !name.is_empty() && !names.iter().any(|existing| existing == &name) {
                        names.push(name);
                    }
                }
            }

            let mut out = Vec::new();
            for name in names {
                let Ok(base_ifr) = make_ifreq(&name) else {
                    continue;
                };

                let mut ifr = base_ifr;
                let index = if ifreq_ioctl(sock, SIOCGIFINDEX, &mut ifr).is_ok() {
                    i32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]])
                } else {
                    let mut p = Vec::with_capacity(15 + name.len() + 8);
                    p.extend_from_slice(b"/sys/class/net/");
                    p.extend_from_slice(&name);
                    p.extend_from_slice(b"/ifindex");
                    match self.read_file(&p).ok().and_then(|b| parse_ascii_i32(&b)) {
                        Some(idx) => idx,
                        None => continue,
                    }
                };

                let mut flags = 0i16;
                ifr = base_ifr;
                if ifreq_ioctl(sock, SIOCGIFFLAGS, &mut ifr).is_ok() {
                    flags = i16::from_ne_bytes([ifr[16], ifr[17]]);
                }

                let mut mtu = 0i32;
                ifr = base_ifr;
                if ifreq_ioctl(sock, SIOCGIFMTU, &mut ifr).is_ok() {
                    mtu = i32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
                }

                let mut hwaddr = [0u8; 6];
                ifr = base_ifr;
                if ifreq_ioctl(sock, SIOCGIFHWADDR, &mut ifr).is_ok() {
                    hwaddr.copy_from_slice(&ifr[18..24]);
                }

                let mut ipv4 = None;
                ifr = base_ifr;
                if ifreq_ioctl(sock, SIOCGIFADDR, &mut ifr).is_ok()
                    && u16::from_ne_bytes([ifr[16], ifr[17]]) as usize == AF_INET
                {
                    ipv4 = Some([ifr[20], ifr[21], ifr[22], ifr[23]]);
                }

                let mut netmask = None;
                ifr = base_ifr;
                if ifreq_ioctl(sock, SIOCGIFNETMASK, &mut ifr).is_ok()
                    && u16::from_ne_bytes([ifr[16], ifr[17]]) as usize == AF_INET
                {
                    netmask = Some([ifr[20], ifr[21], ifr[22], ifr[23]]);
                }

                let mut broadcast = None;
                if (flags & IFF_BROADCAST) != 0 {
                    ifr = base_ifr;
                    if ifreq_ioctl(sock, SIOCGIFBRDADDR, &mut ifr).is_ok()
                        && u16::from_ne_bytes([ifr[16], ifr[17]]) as usize == AF_INET
                    {
                        broadcast = Some([ifr[20], ifr[21], ifr[22], ifr[23]]);
                    }
                }

                out.push(IfaceInfo {
                    name,
                    index,
                    flags,
                    mtu,
                    hwaddr,
                    ipv4,
                    netmask,
                    broadcast,
                });
            }
            Ok(out)
        })();
        unsafe { syscall1(SYS_CLOSE, sock) };
        res
    }

    fn net_configure_iface(
        &mut self,
        name: &[u8],
        set_flags: Option<(i16, i16)>,
        set_mtu: Option<i32>,
        set_ipv4: Option<[u8; 4]>,
        set_netmask: Option<[u8; 4]>,
    ) -> Result<(), i32> {
        const SIOCGIFFLAGS: usize = 0x8913;
        const SIOCSIFFLAGS: usize = 0x8914;
        const SIOCSIFADDR: usize = 0x8916;
        const SIOCSIFNETMASK: usize = 0x891C;
        const SIOCSIFMTU: usize = 0x8922;

        let base_ifr = make_ifreq(name)?;
        let sock = cvt(unsafe { syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) })?;
        let res = (|| -> Result<(), i32> {
            if let Some(ip) = set_ipv4 {
                let mut ifr = base_ifr;
                ifr[16..18].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
                ifr[20..24].copy_from_slice(&ip);
                ifreq_ioctl(sock, SIOCSIFADDR, &mut ifr)?;
            }
            if let Some(mask) = set_netmask {
                let mut ifr = base_ifr;
                ifr[16..18].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
                ifr[20..24].copy_from_slice(&mask);
                ifreq_ioctl(sock, SIOCSIFNETMASK, &mut ifr)?;
            }
            if let Some(mtu) = set_mtu {
                let mut ifr = base_ifr;
                ifr[16..20].copy_from_slice(&mtu.to_ne_bytes());
                ifreq_ioctl(sock, SIOCSIFMTU, &mut ifr)?;
            }
            if let Some((set_bits, clr_bits)) = set_flags {
                let mut ifr = base_ifr;
                ifreq_ioctl(sock, SIOCGIFFLAGS, &mut ifr)?;
                let cur = i16::from_ne_bytes([ifr[16], ifr[17]]);
                let next = (cur & !clr_bits) | set_bits;
                ifr[16..18].copy_from_slice(&next.to_ne_bytes());
                ifreq_ioctl(sock, SIOCSIFFLAGS, &mut ifr)?;
            }
            Ok(())
        })();
        unsafe { syscall1(SYS_CLOSE, sock) };
        res
    }

    fn fs_ioc_getflags(&self, fd: i32) -> Result<u32, i32> {
        const FS_IOC_GETFLAGS: usize = 0x8008_6601;
        let mut flags: u64 = 0;
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                FS_IOC_GETFLAGS,
                (&mut flags as *mut u64) as usize,
            )
        })?;
        Ok(flags as u32)
    }

    fn fs_ioc_setflags(&mut self, fd: i32, flags: u32) -> Result<(), i32> {
        const FS_IOC_SETFLAGS: usize = 0x4008_6602;
        let val: u64 = flags as u64;
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                FS_IOC_SETFLAGS,
                (&val as *const u64) as usize,
            )
        })?;
        Ok(())
    }

    fn fs_ioc_fiemap(
        &self,
        fd: i32,
        start: u64,
        length: u64,
        max_extents: usize,
    ) -> Result<Vec<FiemapExtent>, i32> {
        const FS_IOC_FIEMAP: usize = 0xC020_660B;
        if max_extents == 0 || length == 0 {
            return Ok(Vec::new());
        }
        let count = max_extents.min(1_048_576);
        let mut words = vec![0u64; 4 + count * 7];
        let buf = unsafe {
            core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, words.len() * 8)
        };
        buf[0..8].copy_from_slice(&start.to_ne_bytes());
        buf[8..16].copy_from_slice(&length.to_ne_bytes());
        buf[24..28].copy_from_slice(&(count as u32).to_ne_bytes());
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                FS_IOC_FIEMAP,
                buf.as_mut_ptr() as usize,
            )
        })?;
        let mapped = u32::from_ne_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
        let n = mapped.min(count);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let base = 32 + i * 56;
            out.push(FiemapExtent {
                logical: u64::from_ne_bytes(buf[base..base + 8].try_into().unwrap()),
                physical: u64::from_ne_bytes(buf[base + 8..base + 16].try_into().unwrap()),
                length: u64::from_ne_bytes(buf[base + 16..base + 24].try_into().unwrap()),
                flags: u32::from_ne_bytes(buf[base + 40..base + 44].try_into().unwrap()),
            });
        }
        Ok(out)
    }

    fn spawn_exec(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        stdin_devnull: bool,
    ) -> Result<i32, i32> {
        let _ = self.flush_stdout();
        let mut pipe_fds = [-1i32; 2];
        cvt(unsafe { syscall2(SYS_PIPE2, pipe_fds.as_mut_ptr() as usize, O_CLOEXEC) })?;

        let pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(p) => p as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
                return Err(e);
            }
        };

        if pid == 0 {
            let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };
            if stdin_devnull {
                if let Ok(dn) = cvt(unsafe {
                    syscall4(
                        SYS_OPENAT,
                        AT_FDCWD as usize,
                        b"/dev/null\0".as_ptr() as usize,
                        O_RDONLY,
                        0,
                    )
                }) {
                    let dn_fd = dn as i32;
                    if dn_fd != 0 {
                        let _ = unsafe { syscall2(SYS_DUP2, dn_fd as usize, 0) };
                        let _ = unsafe { syscall1(SYS_CLOSE, dn_fd as isize as usize) };
                    }
                }
            }
            let errno = self.execvp(file, argv);
            let _ = write_all_fd(pipe_fds[1], &errno.to_le_bytes());
            let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
            let code = if errno == ENOENT { 127usize } else { 126usize };
            unsafe { syscall1(SYS_EXIT_GROUP, code) };
            unreachable!();
        }

        let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[1] as isize as usize) };
        let mut exec_err_buf = [0u8; 4];
        let mut exec_err_read = 0usize;
        while exec_err_read < 4 {
            match read_from_fd(pipe_fds[0], &mut exec_err_buf[exec_err_read..]) {
                Ok(0) => break,
                Ok(n) => exec_err_read += n,
                Err(_) => break,
            }
        }
        let _ = unsafe { syscall1(SYS_CLOSE, pipe_fds[0] as isize as usize) };

        if exec_err_read == 4 {
            let mut st = 0i32;
            loop {
                match cvt(unsafe {
                    syscall4(SYS_WAIT4, pid as isize as usize, (&mut st as *mut i32) as usize, 0, 0)
                }) {
                    Err(e) if e == EINTR => continue,
                    _ => break,
                }
            }
            return Err(i32::from_le_bytes(exec_err_buf));
        }
        Ok(pid)
    }

    fn wait_any_child(&mut self, nohang: bool) -> Result<Option<(i32, TimeoutOutcome)>, i32> {
        let flags = if nohang { 1usize } else { 0usize };
        let mut wstatus = 0i32;
        loop {
            match cvt(unsafe {
                syscall4(
                    SYS_WAIT4,
                    (-1isize) as usize,
                    (&mut wstatus as *mut i32) as usize,
                    flags,
                    0,
                )
            }) {
                Ok(0) => return Ok(None),
                Ok(pid) => {
                    let sig = wstatus & 0x7f;
                    let out = if sig == 0 {
                        TimeoutOutcome::Exited {
                            timed_out: false,
                            code: (wstatus >> 8) & 0xff,
                        }
                    } else {
                        TimeoutOutcome::Signaled {
                            timed_out: false,
                            sig,
                            coredump: (wstatus & 0x80) != 0,
                        }
                    };
                    return Ok(Some((pid as i32, out)));
                }
                Err(e) if e == EINTR => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn fork_process(&mut self) -> Result<i32, i32> {
        cvt(unsafe { syscall0(SYS_FORK) }).map(|v| v as i32)
    }

    fn open_path_cloexec(&self, path: &[u8]) -> Result<i32, i32> {
        const O_PATH_FLAG: usize = 0o1000_0000;
        let c_path = to_c_path(path)?;
        cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_path.as_ptr() as usize,
                O_PATH_FLAG | O_CLOEXEC,
                0,
            )
        })
        .map(|fd| fd as i32)
    }

    fn landlock_apply(
        &mut self,
        handled_fs: u64,
        rules: &[(i32, u64)],
    ) -> Result<(), (&'static [u8], i32)> {
        const SYS_LANDLOCK_CREATE_RULESET: usize = 444;
        const SYS_LANDLOCK_ADD_RULE: usize = 445;
        const SYS_LANDLOCK_RESTRICT_SELF: usize = 446;
        const LANDLOCK_CREATE_RULESET_VERSION: usize = 1;
        const LANDLOCK_RULE_PATH_BENEATH: usize = 1;
        const SYS_PRCTL: usize = 157;
        const PR_SET_NO_NEW_PRIVS: usize = 38;

        if handled_fs == 0 {
            return Ok(());
        }
        let abi = cvt(unsafe {
            syscall3(SYS_LANDLOCK_CREATE_RULESET, 0, 0, LANDLOCK_CREATE_RULESET_VERSION)
        })
        .unwrap_or(1);
        let mut abi_mask = 0x1fffu64;
        if abi >= 2 {
            abi_mask |= 1u64 << 13;
        }
        if abi >= 3 {
            abi_mask |= 1u64 << 14;
        }
        if abi >= 5 {
            abi_mask |= 1u64 << 15;
        }

        #[repr(C)]
        struct LandlockRulesetAttr {
            handled_access_fs: u64,
        }
        let ruleset_attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs & abi_mask,
        };
        let rs_fd = cvt(unsafe {
            syscall3(
                SYS_LANDLOCK_CREATE_RULESET,
                (&ruleset_attr as *const LandlockRulesetAttr) as usize,
                core::mem::size_of::<LandlockRulesetAttr>(),
                0,
            )
        })
        .map_err(|e| (&b"landlock_create_ruleset failed"[..], e))? as i32;

        #[repr(C, packed)]
        struct LandlockPathBeneathAttr {
            allowed_access: u64,
            parent_fd: i32,
        }
        for &(parent_fd, allowed) in rules {
            let rule_attr = LandlockPathBeneathAttr {
                allowed_access: allowed & abi_mask,
                parent_fd,
            };
            if let Err(e) = cvt(unsafe {
                syscall4(
                    SYS_LANDLOCK_ADD_RULE,
                    rs_fd as isize as usize,
                    LANDLOCK_RULE_PATH_BENEATH,
                    (&rule_attr as *const LandlockPathBeneathAttr) as usize,
                    0,
                )
            }) {
                let _ = unsafe { syscall1(SYS_CLOSE, rs_fd as isize as usize) };
                return Err((b"adding landlock rule failed", e));
            }
        }

        if let Err(e) = cvt(unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }) {
            let _ = unsafe { syscall1(SYS_CLOSE, rs_fd as isize as usize) };
            return Err((b"disallow granting new privileges for landlock failed", e));
        }
        if let Err(e) = cvt(unsafe {
            syscall2(SYS_LANDLOCK_RESTRICT_SELF, rs_fd as isize as usize, 0)
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, rs_fd as isize as usize) };
            return Err((b"landlock_restrict_self failed", e));
        }
        let _ = unsafe { syscall1(SYS_CLOSE, rs_fd as isize as usize) };
        Ok(())
    }

    fn seccomp_apply_filter(&mut self, bpf_insns: &[u8]) -> Result<(), (&'static [u8], i32)> {
        const SYS_PRCTL: usize = 157;
        const SYS_SECCOMP: usize = 317;
        const PR_GET_SECCOMP: usize = 21;
        const PR_SET_SECCOMP: usize = 22;
        const PR_SET_NO_NEW_PRIVS: usize = 38;
        const SECCOMP_MODE_FILTER: usize = 2;
        const SECCOMP_SET_MODE_FILTER: usize = 1;
        const SECCOMP_FILTER_FLAG_SPEC_ALLOW: usize = 4;

        if bpf_insns.is_empty() || bpf_insns.len() % 8 != 0 || bpf_insns.len() / 8 > 4096 {
            return Err((b"invalid filter", EINVAL));
        }
        if let Err(22) = cvt(unsafe { syscall1(SYS_PRCTL, PR_GET_SECCOMP) }) {
            return Err((b"Seccomp non-functional", 22));
        }
        if let Err(e) = cvt(unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }) {
            return Err((b"Could not run prctl(PR_SET_NO_NEW_PRIVS)", e));
        }
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const u8,
        }
        let prog = SockFprog {
            len: (bpf_insns.len() / 8) as u16,
            filter: bpf_insns.as_ptr(),
        };
        let prog_ptr = (&prog as *const SockFprog) as usize;
        if let Err(e) = cvt(unsafe {
            syscall3(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_SPEC_ALLOW, prog_ptr)
        }) {
            if let Err(e2) = cvt(unsafe {
                syscall3(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0, prog_ptr)
            }) {
                if cvt(unsafe { syscall3(SYS_PRCTL, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog_ptr) }).is_err() {
                    return Err((b"Could not load seccomp filter", if e2 != 0 { e2 } else { e }));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn uuidd_serve_daemon(
        &mut self,
        socket_path: &[u8],
        pidfile_path: Option<&[u8]>,
        timeout_secs: u32,
        daemonize: bool,
        _quiet: bool,
        _debug: bool,
    ) -> Result<(), (&'static [u8], i32)> {
        const SYS_READ: usize = 0;
        const SYS_SOCKET: usize = 41;
        const SYS_ACCEPT4: usize = 288;
        const SYS_BIND: usize = 49;
        const SYS_LISTEN: usize = 50;
        const SYS_SIGNALFD4: usize = 289;
        const SYS_RT_SIGPROCMASK: usize = 14;
        const SFD_CLOEXEC: usize = 0o200_0000;
        const SOCK_CLOEXEC: usize = 0o200_0000;
        const GREGORIAN_OFFSET: u64 = 0x01B2_1DD2_1381_4000;

        if socket_path.len() >= 108 {
            return Err((b"socket path too long", 36));
        }
        if self.unix_stream_call_uuidd(socket_path, &[0], 64).is_ok() {
            return Err((b"uuidd daemon is already running", 17));
        }

        let pid_fd = if let Some(pp) = pidfile_path {
            let cp = to_c_path(pp).map_err(|e| (&b"pidfile"[..], e))?;
            let pfd = cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    cp.as_ptr() as usize,
                    O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
                    0o644,
                )
            })
            .map_err(|e| (&b"cannot open pidfile"[..], e))? as i32;
            let mut st = [0u8; 144];
            if cvt(unsafe { syscall2(SYS_FSTAT, pfd as isize as usize, st.as_mut_ptr() as usize) }).is_err()
                || (decode_file_stat(&st).mode & 0o170000) != 0o100000
            {
                let _ = unsafe { syscall1(SYS_CLOSE, pfd as isize as usize) };
                return Err((b"pidfile is not a regular file", EINVAL));
            }
            Some(pfd)
        } else {
            None
        };

        if let Ok(cp) = to_c_path(socket_path) {
            let mut st = [0u8; 144];
            if cvt(unsafe {
                syscall4(
                    SYS_NEWFSTATAT,
                    AT_FDCWD as usize,
                    cp.as_ptr() as usize,
                    st.as_mut_ptr() as usize,
                    AT_SYMLINK_NOFOLLOW,
                )
            })
            .is_ok()
            {
                if (decode_file_stat(&st).mode & 0o170000) != 0o140000 {
                    if let Some(pfd) = pid_fd {
                        let _ = unsafe { syscall1(SYS_CLOSE, pfd as isize as usize) };
                    }
                    return Err((b"socket path exists and is not a socket", EEXIST));
                }
                let _ = unsafe { syscall3(SYS_UNLINKAT, AT_FDCWD as usize, cp.as_ptr() as usize, 0) };
            }
        }
        let s = cvt(unsafe { syscall3(SYS_SOCKET, 1, 1 | SOCK_CLOEXEC, 0) })
            .map_err(|e| (&b"socket"[..], e))? as i32;
        let mut addr = [0u8; 110];
        addr[0..2].copy_from_slice(&1u16.to_ne_bytes());
        addr[2..2 + socket_path.len()].copy_from_slice(socket_path);
        if let Err(e) = cvt(unsafe {
            syscall3(SYS_BIND, s as isize as usize, addr.as_ptr() as usize, 2 + socket_path.len() + 1)
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
            if let Some(pfd) = pid_fd {
                let _ = unsafe { syscall1(SYS_CLOSE, pfd as isize as usize) };
            }
            return Err((b"couldn't bind unix socket", e));
        }
        if let Err(e) = cvt(unsafe { syscall2(SYS_LISTEN, s as isize as usize, 128) }) {
            let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
            if let Some(pfd) = pid_fd {
                let _ = unsafe { syscall1(SYS_CLOSE, pfd as isize as usize) };
            }
            return Err((b"couldn't listen on unix socket", e));
        }

        if daemonize {
            match cvt(unsafe { syscall0(SYS_FORK) }) {
                Ok(0) => {
                    let _ = unsafe { syscall0(SYS_SETSID) };
                    if let Ok(null_fd) = cvt(unsafe {
                        syscall4(SYS_OPENAT, AT_FDCWD as usize, b"/dev/null\0".as_ptr() as usize, O_RDWR, 0)
                    }) {
                        let nfd = null_fd as i32;
                        let _ = unsafe { syscall2(SYS_DUP2, nfd as isize as usize, 0) };
                        let _ = unsafe { syscall2(SYS_DUP2, nfd as isize as usize, 1) };
                        let _ = unsafe { syscall2(SYS_DUP2, nfd as isize as usize, 2) };
                        if nfd > 2 {
                            let _ = unsafe { syscall1(SYS_CLOSE, nfd as isize as usize) };
                        }
                    }
                }
                Ok(_) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
                    if let Some(pfd) = pid_fd {
                        let _ = unsafe { syscall1(SYS_CLOSE, pfd as isize as usize) };
                    }
                    return Ok(());
                }
                Err(e) => {
                    let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
                    if let Some(pfd) = pid_fd {
                        let _ = unsafe { syscall1(SYS_CLOSE, pfd as isize as usize) };
                    }
                    return Err((b"fork", e));
                }
            }
        }

        let my_pid = self.getpid();
        if let Some(pfd) = pid_fd {
            let line = format!("{my_pid:8}\n");
            let _ = unsafe { syscall2(SYS_FTRUNCATE, pfd as isize as usize, 0) };
            let _ = write_all_fd(pfd, line.as_bytes());
            let _ = unsafe { syscall1(SYS_CLOSE, pfd as isize as usize) };
        }

        let sigmask: u64 = (1u64 << 0) // SIGHUP
            | (1u64 << 1) // SIGINT
            | (1u64 << 12) // SIGPIPE
            | (1u64 << 13) // SIGALRM
            | (1u64 << 14); // SIGTERM
        let _ = unsafe {
            syscall4(SYS_RT_SIGPROCMASK, 0, (&sigmask as *const u64) as usize, 0, 8)
        };
        let sigfd = cvt(unsafe {
            syscall4(
                SYS_SIGNALFD4,
                (-1isize) as usize,
                (&sigmask as *const u64) as usize,
                8,
                SFD_CLOEXEC,
            )
        })
        .unwrap_or(usize::MAX) as i32;

        let mut urandom_seed = [0u8; 8];
        if let Err(e) = self.getrandom(&mut urandom_seed) {
            let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
            if sigfd >= 0 {
                let _ = unsafe { syscall1(SYS_CLOSE, sigfd as isize as usize) };
            }
            return Err((b"getrandom failed", e));
        }
        let mut node = [urandom_seed[0], urandom_seed[1], urandom_seed[2], urandom_seed[3], urandom_seed[4], urandom_seed[5]];
        node[0] |= 0x01;
        let clock_seq = u16::from_le_bytes([urandom_seed[6], urandom_seed[7]]) & 0x3fff;
        let mut last_ticks = 0u64;

        let next_v1_uuid = |node: &[u8; 6], clock_seq: u16, last_ticks: &mut u64, count: u64| -> [u8; 16] {
            let (sec, nsec) = clock_gettime_ts(0).unwrap_or((1_700_000_000, 0));
            let now_ticks = (sec.max(0) as u64)
                .saturating_mul(10_000_000)
                .saturating_add((nsec.max(0) as u64) / 100)
                .saturating_add(GREGORIAN_OFFSET);
            let start = if now_ticks > *last_ticks { now_ticks } else { *last_ticks + 1 };
            *last_ticks = start.saturating_add(count.saturating_sub(1));
            let t_low = (start & 0xffff_ffff) as u32;
            let t_mid = ((start >> 32) & 0xffff) as u16;
            let t_hi = (((start >> 48) & 0x0fff) as u16) | 0x1000;
            let cseq = clock_seq | 0x8000;
            let mut uu = [0u8; 16];
            uu[0..4].copy_from_slice(&t_low.to_be_bytes());
            uu[4..6].copy_from_slice(&t_mid.to_be_bytes());
            uu[6..8].copy_from_slice(&t_hi.to_be_bytes());
            uu[8..10].copy_from_slice(&cseq.to_be_bytes());
            uu[10..16].copy_from_slice(node);
            uu
        };

        let gen_v4_uuid = |sys: &mut LinuxX86_64Sys| -> Result<[u8; 16], i32> {
            let mut uu = [0u8; 16];
            sys.getrandom(&mut uu)?;
            uu[6] = (uu[6] & 0x0f) | 0x40;
            uu[8] = (uu[8] & 0x3f) | 0x80;
            Ok(uu)
        };

        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        let ts_timeout = Timespec {
            tv_sec: i64::from(timeout_secs),
            tv_nsec: 0,
        };
        let mut reply_buf = vec![0u8; 4096];

        loop {
            let mut pfds = [
                PollFd { fd: sigfd, events: POLLIN, revents: 0 },
                PollFd { fd: s, events: POLLIN, revents: 0 },
            ];
            let tsp = if timeout_secs > 0 {
                (&ts_timeout as *const Timespec) as usize
            } else {
                0
            };
            let pr = cvt(unsafe { syscall5(SYS_PPOLL, pfds.as_mut_ptr() as usize, 2, tsp, 0, 8) });
            match pr {
                Ok(0) => break,
                Err(e) if e == EINTR || e == EAGAIN => continue,
                Err(_) => break,
                Ok(_) => {}
            }
            if pfds[0].revents != 0 {
                let mut siginfo = [0u8; 128];
                if let Ok(128) = cvt(unsafe {
                    syscall3(SYS_READ, sigfd as isize as usize, siginfo.as_mut_ptr() as usize, 128)
                }) {
                    let signo = u32::from_ne_bytes([siginfo[0], siginfo[1], siginfo[2], siginfo[3]]);
                    if signo != 13 {
                        break;
                    }
                }
            }
            if pfds[1].revents == 0 {
                continue;
            }
            let ns = match cvt(unsafe {
                syscall4(SYS_ACCEPT4, s as isize as usize, 0, 0, SOCK_CLOEXEC)
            }) {
                Ok(fd) => fd as i32,
                Err(_) => continue,
            };
            // Bound client socket reads/writes so a stalled client cannot DoS the daemon.
            let cli_tv: [i64; 2] = [5, 0];
            const SO_SNDTIMEO_OPT: usize = 21;
            let _ = unsafe {
                syscall5(
                    SYS_SETSOCKOPT,
                    ns as isize as usize,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    cli_tv.as_ptr() as usize,
                    core::mem::size_of::<[i64; 2]>(),
                )
            };
            let _ = unsafe {
                syscall5(
                    SYS_SETSOCKOPT,
                    ns as isize as usize,
                    SOL_SOCKET,
                    SO_SNDTIMEO_OPT,
                    cli_tv.as_ptr() as usize,
                    core::mem::size_of::<[i64; 2]>(),
                )
            };

            let mut op: u8 = 0;
            let got_op = cvt(unsafe {
                syscall3(SYS_READ, ns as isize as usize, (&mut op as *mut u8) as usize, 1)
            });
            if got_op != Ok(1) {
                let _ = unsafe { syscall1(SYS_CLOSE, ns as isize as usize) };
                continue;
            }
            let mut num: i32 = 1;
            if op == 4 || op == 5 {
                let mut nbuf = [0u8; 4];
                let mut off = 0usize;
                while off < 4 {
                    match cvt(unsafe {
                        syscall3(SYS_READ, ns as isize as usize, nbuf[off..].as_mut_ptr() as usize, 4 - off)
                    }) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => off += n,
                    }
                }
                if off < 4 {
                    let _ = unsafe { syscall1(SYS_CLOSE, ns as isize as usize) };
                    continue;
                }
                num = i32::from_ne_bytes(nbuf);
            }

            let reply_len: usize = match op {
                0 => {
                    let msg = format!("{my_pid}\0");
                    let n = msg.len();
                    reply_buf[..n].copy_from_slice(msg.as_bytes());
                    n
                }
                1 => {
                    reply_buf[..2].copy_from_slice(b"5\0");
                    2
                }
                2 => {
                    let uu = next_v1_uuid(&node, clock_seq, &mut last_ticks, 1);
                    reply_buf[..16].copy_from_slice(&uu);
                    16
                }
                3 => {
                    let Ok(uu) = gen_v4_uuid(self) else {
                        let _ = unsafe { syscall1(SYS_CLOSE, ns as isize as usize) };
                        continue;
                    };
                    reply_buf[..16].copy_from_slice(&uu);
                    16
                }
                4 => {
                    let count = if num < 1 { 1 } else { num as u64 };
                    let uu = next_v1_uuid(&node, clock_seq, &mut last_ticks, count);
                    reply_buf[..16].copy_from_slice(&uu);
                    reply_buf[16..20].copy_from_slice(&num.to_ne_bytes());
                    20
                }
                5 => {
                    let max_n = ((reply_buf.len() - 4) / 16) as i32;
                    let n = num.clamp(1, max_n);
                    reply_buf[..4].copy_from_slice(&n.to_ne_bytes());
                    let mut rng_ok = true;
                    for k in 0..(n as usize) {
                        match gen_v4_uuid(self) {
                            Ok(uu) => {
                                reply_buf[4 + k * 16..4 + (k + 1) * 16].copy_from_slice(&uu);
                            }
                            Err(_) => {
                                rng_ok = false;
                                break;
                            }
                        }
                    }
                    if !rng_ok {
                        let _ = unsafe { syscall1(SYS_CLOSE, ns as isize as usize) };
                        continue;
                    }
                    4 + (n as usize) * 16
                }
                _ => {
                    let _ = unsafe { syscall1(SYS_CLOSE, ns as isize as usize) };
                    continue;
                }
            };

            let rlen_i32 = reply_len as i32;
            let _ = write_all_fd(ns, &rlen_i32.to_ne_bytes());
            let _ = write_all_fd(ns, &reply_buf[..reply_len]);
            let _ = unsafe { syscall1(SYS_CLOSE, ns as isize as usize) };
        }

        let _ = unsafe { syscall1(SYS_CLOSE, s as isize as usize) };
        if sigfd >= 0 {
            let _ = unsafe { syscall1(SYS_CLOSE, sigfd as isize as usize) };
        }
        if let Ok(cp) = to_c_path(socket_path) {
            let _ = unsafe { syscall3(SYS_UNLINKAT, AT_FDCWD as usize, cp.as_ptr() as usize, 0) };
        }
        if let Some(pp) = pidfile_path {
            if let Ok(cp) = to_c_path(pp) {
                let _ = unsafe { syscall3(SYS_UNLINKAT, AT_FDCWD as usize, cp.as_ptr() as usize, 0) };
            }
        }
        if daemonize {
            unsafe { syscall1(SYS_EXIT_GROUP, 0) };
            loop {}
        }
        Ok(())
    }

    fn init_module(&mut self, image: &[u8], params: &[u8]) -> Result<(), i32> {
        const SYS_INIT_MODULE: usize = 175;
        if params.contains(&0) {
            return Err(22);
        }
        let mut c_params = Vec::with_capacity(params.len() + 1);
        c_params.extend_from_slice(params);
        c_params.push(0);
        cvt(unsafe {
            syscall3(
                SYS_INIT_MODULE,
                image.as_ptr() as usize,
                image.len(),
                c_params.as_ptr() as usize,
            )
        })?;
        Ok(())
    }

    fn delete_module(&mut self, name: &[u8], flags: u32) -> Result<(), i32> {
        const SYS_DELETE_MODULE: usize = 176;
        let c_name = to_c_path(name)?;
        cvt(unsafe { syscall2(SYS_DELETE_MODULE, c_name.as_ptr() as usize, flags as usize) })?;
        Ok(())
    }

    fn loop_ctl_get_free(&mut self) -> Result<i32, i32> {
        const LOOP_CTL_GET_FREE: usize = 0x4c82;
        let c_ctl = to_c_path(b"/dev/loop-control")?;
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_ctl.as_ptr() as usize,
                O_RDWR | O_CLOEXEC,
                0,
            )
        })? as i32;
        let idx = cvt(unsafe { syscall3(SYS_IOCTL, fd as isize as usize, LOOP_CTL_GET_FREE, 0) });
        let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
        idx.map(|n| n as i32)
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
        const LOOP_SET_FD: usize = 0x4c00;
        const LOOP_CLR_FD: usize = 0x4c01;
        const LOOP_SET_STATUS64: usize = 0x4c04;
        const LOOP_SET_BLOCK_SIZE: usize = 0x4c09;

        #[repr(C)]
        struct KernelLoopInfo64 {
            lo_device: u64,
            lo_inode: u64,
            lo_rdevice: u64,
            lo_offset: u64,
            lo_sizelimit: u64,
            lo_number: u32,
            lo_encrypt_type: u32,
            lo_encrypt_key_size: u32,
            lo_flags: u32,
            lo_file_name: [u8; 64],
            lo_crypt_name: [u8; 64],
            lo_encrypt_key: [u8; 32],
            lo_init: [u64; 2],
        }

        let c_file = to_c_path(file_path)?;
        let c_loop = to_c_path(loop_path)?;
        let open_flags = (if read_only { O_RDONLY } else { O_RDWR }) | O_CLOEXEC;
        let file_fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_file.as_ptr() as usize,
                open_flags,
                0,
            )
        })? as i32;
        let loop_fd = match cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                c_loop.as_ptr() as usize,
                open_flags,
                0,
            )
        }) {
            Ok(fd) => fd as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, file_fd as isize as usize) };
                return Err(e);
            }
        };

        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                loop_fd as isize as usize,
                LOOP_SET_FD,
                file_fd as isize as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, loop_fd as isize as usize) };
            let _ = unsafe { syscall1(SYS_CLOSE, file_fd as isize as usize) };
            return Err(e);
        }

        let mut info = KernelLoopInfo64 {
            lo_device: 0,
            lo_inode: 0,
            lo_rdevice: 0,
            lo_offset: offset,
            lo_sizelimit: sizelimit,
            lo_number: 0,
            lo_encrypt_type: 0,
            lo_encrypt_key_size: 0,
            lo_flags: (if read_only { 1 } else { 0 })
                | (if autoclear { 4 } else { 0 })
                | (if partscan { 8 } else { 0 }),
            lo_file_name: [0u8; 64],
            lo_crypt_name: [0u8; 64],
            lo_encrypt_key: [0u8; 32],
            lo_init: [0u64; 2],
        };
        let ncopy = file_path.len().min(63);
        info.lo_file_name[..ncopy].copy_from_slice(&file_path[..ncopy]);

        let status_res = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                loop_fd as isize as usize,
                LOOP_SET_STATUS64,
                (&info as *const KernelLoopInfo64) as usize,
            )
        });
        let final_res = match status_res {
            Ok(_) if block_size != 0 => cvt(unsafe {
                syscall3(
                    SYS_IOCTL,
                    loop_fd as isize as usize,
                    LOOP_SET_BLOCK_SIZE,
                    block_size as usize,
                )
            })
            .map(|_| ()),
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = final_res {
            let _ = unsafe { syscall3(SYS_IOCTL, loop_fd as isize as usize, LOOP_CLR_FD, 0) };
            let _ = unsafe { syscall1(SYS_CLOSE, loop_fd as isize as usize) };
            let _ = unsafe { syscall1(SYS_CLOSE, file_fd as isize as usize) };
            return Err(e);
        }
        let _ = unsafe { syscall1(SYS_CLOSE, loop_fd as isize as usize) };
        let _ = unsafe { syscall1(SYS_CLOSE, file_fd as isize as usize) };
        Ok(())
    }

    fn spawn_pty_session(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
        rows: u16,
        cols: u16,
    ) -> Result<(i32, i32), i32> {
        const TIOCSPTLCK: usize = 0x4004_5431;
        const TIOCGPTN: usize = 0x8004_5430;
        let master = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                b"/dev/ptmx\0".as_ptr() as usize,
                O_RDWR | O_NOCTTY | O_CLOEXEC,
                0,
            )
        })? as i32;

        let unlock: i32 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                master as isize as usize,
                TIOCSPTLCK,
                (&unlock as *const i32) as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
            return Err(e);
        }

        let mut pty_nr: u32 = 0;
        if let Err(e) = cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                master as isize as usize,
                TIOCGPTN,
                (&mut pty_nr as *mut u32) as usize,
            )
        }) {
            let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
            return Err(e);
        }

        let slave_path = format!("/dev/pts/{pty_nr}\0");
        let slave = match cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                slave_path.as_ptr() as usize,
                O_RDWR | O_NOCTTY,
                0,
            )
        }) {
            Ok(fd) => fd as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                return Err(e);
            }
        };

        let _ = self.tiocswinsz_fd(slave, rows.max(1), cols.max(1));
        if let Ok(mut tio) = self.tcgetattr_fd(slave) {
            tio.c_iflag = 0x0500; // ICRNL | IXON
            tio.c_oflag = 0x0005; // OPOST | ONLCR
            tio.c_cflag = 0x00bf; // CS8 | CREAD | HUPCL | B38400
            tio.c_lflag = 0x8a3b; // ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN
            tio.c_cc[0] = 0o003;
            tio.c_cc[1] = 0o034;
            tio.c_cc[2] = 0o177;
            tio.c_cc[3] = 0o025;
            tio.c_cc[4] = 0o004;
            let _ = self.tcsetattr_fd(slave, false, &tio);
        }

        let pid = match cvt(unsafe { syscall0(SYS_FORK) }) {
            Ok(p) => p as i32,
            Err(e) => {
                let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };
                let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
                return Err(e);
            }
        };

        if pid == 0 {
            let _ = unsafe { syscall0(SYS_SETSID) };
            let _ = unsafe { syscall3(SYS_IOCTL, slave as isize as usize, TIOCSCTTY, 0) };
            let _ = unsafe { syscall1(SYS_CLOSE, master as isize as usize) };
            for target_fd in [0usize, 1, 2] {
                if slave as usize != target_fd {
                    let _ = unsafe { syscall2(SYS_DUP2, slave as isize as usize, target_fd) };
                }
            }
            if slave > 2 {
                let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };
            }
            for s in 1..=31 {
                set_signal_disposition(s, 0);
            }
            let err = if env_overrides.is_empty() {
                self.execvp(file, argv)
            } else {
                self.execvp_with_env(file, argv, env_overrides)
            };
            let code = if err == ENOENT { 127 } else { 126 };
            unsafe { syscall1(SYS_EXIT_GROUP, code) };
            loop {}
        }

        let _ = unsafe { syscall1(SYS_CLOSE, slave as isize as usize) };
        let mfd = move_fd_above_stdio(master);
        let _ = self.set_fd_nonblock(mfd, true);
        Ok((mfd, pid))
    }

    fn daemonize_detach(&mut self) -> Result<(), i32> {
        let _ = unsafe { syscall0(SYS_SETSID) };
        let null_fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                b"/dev/null\0".as_ptr() as usize,
                O_RDWR,
                0,
            )
        })? as i32;
        for target in [0usize, 1, 2] {
            if null_fd as usize != target {
                let _ = unsafe { syscall2(SYS_DUP2, null_fd as isize as usize, target) };
            }
        }
        if null_fd > 2 {
            let _ = unsafe { syscall1(SYS_CLOSE, null_fd as isize as usize) };
        }
        Ok(())
    }

    fn set_fd_nonblock(&mut self, fd: i32, nonblock: bool) -> Result<(), i32> {
        let flags = cvt(unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_GETFL, 0) })? as i32;
        let next = if nonblock {
            flags | (O_NONBLOCK as i32)
        } else {
            flags & !(O_NONBLOCK as i32)
        };
        cvt(unsafe { syscall3(SYS_FCNTL, fd as isize as usize, F_SETFL, next as isize as usize) })?;
        Ok(())
    }

    fn fchown_fd(&mut self, fd: i32, uid: Option<u32>, gid: Option<u32>) -> Result<(), i32> {
        let raw_uid = uid.unwrap_or(u32::MAX) as usize;
        let raw_gid = gid.unwrap_or(u32::MAX) as usize;
        cvt(unsafe { syscall3(SYS_FCHOWN, fd as isize as usize, raw_uid, raw_gid) })?;
        Ok(())
    }

    fn open_at_nofollow(&mut self, dirfd: i32, name: &[u8], write: bool) -> Result<i32, i32> {
        let c_name = to_c_path(name)?;
        let flags = O_NOFOLLOW | O_CLOEXEC | if write { O_WRONLY } else { O_RDONLY };
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                flags,
                0,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn open_create_at_nofollow(
        &mut self,
        dirfd: i32,
        name: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        let c_name = to_c_path(name)?;
        let mut flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC;
        if trunc {
            flags |= O_TRUNC;
        }
        if excl {
            flags |= O_EXCL;
        }
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                flags,
                (mode & 0o7777) as usize,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn mkdir_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        let c_name = to_c_path(name)?;
        cvt(unsafe {
            syscall3(
                SYS_MKDIRAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                (mode & 0o7777) as usize,
            )
        })?;
        Ok(())
    }

    fn symlink_at(&mut self, target: &[u8], dirfd: i32, linkname: &[u8]) -> Result<(), i32> {
        let c_target = to_c_path(target)?;
        let c_link = to_c_path(linkname)?;
        cvt(unsafe {
            syscall3(
                SYS_SYMLINKAT,
                c_target.as_ptr() as usize,
                dirfd as isize as usize,
                c_link.as_ptr() as usize,
            )
        })?;
        Ok(())
    }

    fn link_at(
        &mut self,
        olddirfd: i32,
        oldname: &[u8],
        newdirfd: i32,
        newname: &[u8],
        follow: bool,
    ) -> Result<(), i32> {
        let c_old = to_c_path(oldname)?;
        let c_new = to_c_path(newname)?;
        let flags = if follow { AT_SYMLINK_FOLLOW } else { 0 };
        cvt(unsafe {
            syscall5(
                SYS_LINKAT,
                olddirfd as isize as usize,
                c_old.as_ptr() as usize,
                newdirfd as isize as usize,
                c_new.as_ptr() as usize,
                flags,
            )
        })?;
        Ok(())
    }

    fn flock_exclusive(&mut self, fd: i32) -> Result<(), i32> {
        const SYS_FLOCK: usize = 73;
        const LOCK_EX: usize = 2;
        loop {
            match cvt(unsafe { syscall2(SYS_FLOCK, fd as isize as usize, LOCK_EX) }) {
                Ok(_) => return Ok(()),
                Err(EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn pipe_cloexec(&mut self) -> Result<(i32, i32), i32> {
        let mut fds = [0i32; 2];
        cvt(unsafe { syscall2(SYS_PIPE2, fds.as_mut_ptr() as usize, O_CLOEXEC) })?;
        Ok((move_fd_above_stdio(fds[0]), move_fd_above_stdio(fds[1])))
    }

    fn dup_cloexec(&mut self, oldfd: i32) -> Result<i32, i32> {
        let fd = cvt(unsafe { syscall3(SYS_FCNTL, oldfd as isize as usize, F_DUPFD_CLOEXEC, 3) })?;
        Ok(fd as i32)
    }

    fn exit_process(&mut self, status: i32) -> Result<(), i32> {
        unsafe { syscall1(SYS_EXIT_GROUP, status as isize as usize) };
        unreachable!()
    }

    fn is_at_secure(&self) -> bool {
        #[cfg(feature = "freestanding")]
        if crate::freestanding::boot_at_secure() {
            return true;
        }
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
        let c_name = to_c_path(name)?;
        let raw_uid = uid.unwrap_or(u32::MAX) as usize;
        let raw_gid = gid.unwrap_or(u32::MAX) as usize;
        let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
        cvt(unsafe {
            syscall5(
                SYS_FCHOWNAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                raw_uid,
                raw_gid,
                flags,
            )
        })?;
        Ok(())
    }

    fn rename_at(
        &mut self,
        olddirfd: i32,
        oldname: &[u8],
        newdirfd: i32,
        newname: &[u8],
    ) -> Result<(), i32> {
        let c_old = to_c_path(oldname)?;
        let c_new = to_c_path(newname)?;
        cvt(unsafe {
            syscall5(
                SYS_RENAMEAT2,
                olddirfd as isize as usize,
                c_old.as_ptr() as usize,
                newdirfd as isize as usize,
                c_new.as_ptr() as usize,
                0,
            )
        })?;
        Ok(())
    }

    fn mkfifo_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
        let c_name = to_c_path(name)?;
        cvt(unsafe {
            syscall4(
                SYS_MKNODAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                (0o010000 | (mode & 0o7777)) as usize,
                0,
            )
        })?;
        Ok(())
    }

    fn mknod_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        kind_and_mode: u32,
        dev: u64,
    ) -> Result<(), i32> {
        let c_name = to_c_path(name)?;
        cvt(unsafe {
            syscall4(
                SYS_MKNODAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                kind_and_mode as usize,
                dev as usize,
            )
        })?;
        Ok(())
    }

    fn utimensat_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        times: Option<[(i64, i64); 2]>,
        no_deref: bool,
    ) -> Result<(), i32> {
        let c_name = to_c_path(name)?;
        let flags = if no_deref { AT_SYMLINK_NOFOLLOW } else { 0 };
        let ts_buf: [Timespec; 2] = match times {
            Some([(s0, ns0), (s1, ns1)]) => [
                Timespec { tv_sec: s0, tv_nsec: ns0 },
                Timespec { tv_sec: s1, tv_nsec: ns1 },
            ],
            None => [
                Timespec { tv_sec: 0, tv_nsec: 0 },
                Timespec { tv_sec: 0, tv_nsec: 0 },
            ],
        };
        let ts_ptr = if times.is_some() {
            ts_buf.as_ptr() as usize
        } else {
            0
        };
        cvt(unsafe {
            syscall4(
                SYS_UTIMENSAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                ts_ptr,
                flags,
            )
        })?;
        Ok(())
    }

    fn unix_peer_uid(&self, fd: i32) -> Result<u32, i32> {
        const SO_PEERCRED: usize = 17;
        #[repr(C)]
        struct Ucred {
            pid: i32,
            uid: u32,
            gid: u32,
        }
        let mut cred = Ucred { pid: -1, uid: u32::MAX, gid: u32::MAX };
        let mut len = core::mem::size_of::<Ucred>() as u32;
        cvt(unsafe {
            syscall5(
                SYS_GETSOCKOPT,
                fd as isize as usize,
                SOL_SOCKET,
                SO_PEERCRED,
                (&mut cred as *mut Ucred) as usize,
                (&mut len as *mut u32) as usize,
            )
        })?;
        if (len as usize) < core::mem::size_of::<Ucred>() {
            return Err(EINVAL);
        }
        Ok(cred.uid)
    }

    fn open_tty_at(
        &mut self,
        dirfd: i32,
        name: &[u8],
        write: bool,
        nonblock: bool,
    ) -> Result<i32, i32> {
        let c_name = to_c_path(name)?;
        let mut flags = O_NOCTTY | O_NOFOLLOW | O_CLOEXEC | if write { O_WRONLY } else { O_RDWR };
        if nonblock {
            flags |= O_NONBLOCK;
        }
        let fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                dirfd as isize as usize,
                c_name.as_ptr() as usize,
                flags,
                0,
            )
        })?;
        Ok(move_fd_above_stdio(fd as i32))
    }

    fn setsid(&mut self) -> Result<i32, i32> {
        let sid = cvt(unsafe { syscall0(SYS_SETSID) })?;
        Ok(sid as i32)
    }

    fn vhangup(&mut self) -> Result<(), i32> {
        const SYS_VHANGUP: usize = 153;
        cvt(unsafe { syscall0(SYS_VHANGUP) })?;
        Ok(())
    }

    fn tiocsctty(&mut self, fd: i32, steal: bool) -> Result<(), i32> {
        cvt(unsafe {
            syscall3(
                SYS_IOCTL,
                fd as isize as usize,
                TIOCSCTTY,
                if steal { 1 } else { 0 },
            )
        })?;
        Ok(())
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

    fn close_fds_from(&mut self, min_fd: i32) -> Result<(), i32> {
        const SYS_CLOSE_RANGE: usize = 436;
        if min_fd < 0 {
            return Err(EINVAL);
        }
        match cvt(unsafe {
            syscall3(SYS_CLOSE_RANGE, min_fd as usize, u32::MAX as usize, 0)
        }) {
            Ok(_) => return Ok(()),
            Err(38) | Err(22) => {}
            Err(e) => return Err(e),
        }
        // Fallback 1: enumerate /proc/self/fd without touching stdio or the dirfd itself.
        if let Ok(dirfd) = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                AT_FDCWD as usize,
                b"/proc/self/fd\0".as_ptr() as usize,
                O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                0,
            )
        }) {
            let dirfd = dirfd as i32;
            let mut to_close: Vec<i32> = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = match cvt(unsafe {
                    syscall3(
                        SYS_GETDENTS64,
                        dirfd as isize as usize,
                        buf.as_mut_ptr() as usize,
                        buf.len(),
                    )
                }) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut pos = 0usize;
                while pos + 19 <= n {
                    let reclen = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
                    if reclen == 0 || pos + reclen > n {
                        break;
                    }
                    let name_start = pos + 19;
                    let name_end = buf[name_start..pos + reclen]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|i| name_start + i)
                        .unwrap_or(pos + reclen);
                    let name = &buf[name_start..name_end];
                    if !name.is_empty() && name.iter().all(|b| b.is_ascii_digit()) {
                        let mut val: i64 = 0;
                        for &b in name {
                            val = val.saturating_mul(10).saturating_add((b - b'0') as i64);
                        }
                        if val >= min_fd as i64 && val <= i32::MAX as i64 {
                            let fd = val as i32;
                            if fd != dirfd {
                                to_close.push(fd);
                            }
                        }
                    }
                    pos += reclen;
                }
            }
            for fd in to_close {
                let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
            }
            let _ = unsafe { syscall1(SYS_CLOSE, dirfd as isize as usize) };
            return Ok(());
        }
        // Fallback 2 (N84): when both close_range and /proc/self/fd are unavailable,
        // query RLIMIT_NOFILE and close every descriptor up to the real soft limit (up to
        // a 65536 ceiling). If RLIMIT_NOFILE exceeds 65536 or cannot be queried, fail closed
        // with EMFILE/ENOSYS rather than falsely returning Ok with high fds potentially open.
        const EMFILE: i32 = 24;
        const MAX_SAFE_BRUTE_CLOSE: u64 = 65536;
        let mut rlim = [0u64; 2];
        if cvt(unsafe {
            syscall2(SYS_GETRLIMIT, RLIMIT_NOFILE, rlim.as_mut_ptr() as usize)
        })
        .is_err()
        {
            return Err(38);
        }
        let soft = rlim[0];
        let limit = soft.min(MAX_SAFE_BRUTE_CLOSE) as i32;
        for fd in min_fd..limit {
            let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
        }
        if soft > MAX_SAFE_BRUTE_CLOSE {
            return Err(EMFILE);
        }
        Ok(())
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
        const SYS_OPENAT2: usize = 437;
        const EXDEV: i32 = 18;
        const ELOOP: i32 = 40;

        let c_path = to_c_path(path)?;
        let mut flags: u64 = if rdwr {
            O_RDWR as u64
        } else if write {
            O_WRONLY as u64
        } else {
            O_RDONLY as u64
        };
        flags |= O_CLOEXEC as u64;
        if (dd_flags & DD_O_APPEND) != 0 {
            flags |= O_APPEND as u64;
        }
        if (dd_flags & DD_O_CREAT) != 0 {
            flags |= O_CREAT as u64;
        }
        if (dd_flags & DD_O_DIRECTORY) != 0 {
            flags |= O_DIRECTORY as u64;
        }
        if (dd_flags & DD_O_EXCL) != 0 {
            flags |= O_EXCL as u64;
        }
        if (dd_flags & DD_O_NOCTTY) != 0 {
            flags |= O_NOCTTY as u64;
        }
        if (dd_flags & DD_O_NOFOLLOW) != 0 {
            flags |= O_NOFOLLOW as u64;
        }
        if (dd_flags & DD_O_NONBLOCK) != 0 {
            flags |= O_NONBLOCK as u64;
        }
        if (dd_flags & DD_O_TRUNC) != 0 {
            flags |= O_TRUNC as u64;
        }
        if (dd_flags & DD_O_SYNC) != 0 {
            flags |= 0o4010000;
        }
        if (dd_flags & DD_O_DSYNC) != 0 {
            flags |= 0o0010000;
        }
        if (dd_flags & DD_O_DIRECT) != 0 {
            flags |= 0o0040000;
        }

        let open_mode = if (dd_flags & DD_O_CREAT) != 0 {
            (mode & 0o7777) as u64
        } else {
            0u64
        };

        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        let how = OpenHow {
            flags,
            mode: open_mode,
            resolve: resolve_flags,
        };
        match cvt(unsafe {
            syscall4(
                SYS_OPENAT2,
                dirfd as isize as usize,
                c_path.as_ptr() as usize,
                (&how as *const OpenHow) as usize,
                core::mem::size_of::<OpenHow>(),
            )
        }) {
            Ok(fd) => return Ok(move_fd_above_stdio(fd as i32)),
            Err(38) => {}
            Err(e) => return Err(e),
        }

        // Fallback for Linux < 5.6 lacking SYS_openat2 (N79): walk every directory component
        // through pinned descriptors with O_NOFOLLOW | O_DIRECTORY and verify st_dev on every
        // hop when RESOLVE_NO_XDEV is requested (never fall back to a single multi-component openat).
        let beneath = (resolve_flags & crate::RESOLVE_BENEATH) != 0;
        let in_root = (resolve_flags & crate::RESOLVE_IN_ROOT) != 0;
        let no_symlinks = (resolve_flags & crate::RESOLVE_NO_SYMLINKS) != 0;
        let no_magic = (resolve_flags & crate::RESOLVE_NO_MAGICLINKS) != 0;
        let no_xdev = (resolve_flags & crate::RESOLVE_NO_XDEV) != 0;

        if path.is_empty() {
            return Err(ENOENT);
        }
        if beneath && path.starts_with(b"/") {
            return Err(EXDEV);
        }
        if no_magic
            && path.starts_with(b"/proc/")
            && (path.windows(4).any(|w| w == b"/fd/")
                || path.ends_with(b"/exe")
                || path.ends_with(b"/root")
                || path.ends_with(b"/cwd"))
        {
            return Err(ELOOP);
        }

        // Collect clean path components; reject upward escapes when RESOLVE_BENEATH/IN_ROOT is set.
        let mut comps: Vec<&[u8]> = Vec::new();
        for comp in path.split(|&b| b == b'/') {
            if comp.is_empty() || comp == b"." {
                continue;
            }
            if comp == b".." {
                if beneath || no_symlinks {
                    return Err(EXDEV);
                }
                if in_root {
                    let _ = comps.pop();
                    continue;
                }
                comps.push(comp);
            } else {
                comps.push(comp);
            }
        }

        // Determine starting descriptor and baseline st_dev (for RESOLVE_NO_XDEV).
        let mut cur_fd: i32;
        let mut owned_cur = false;
        if path.starts_with(b"/") && !in_root {
            cur_fd = cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    AT_FDCWD as usize,
                    b"/\0".as_ptr() as usize,
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                    0,
                )
            })? as i32;
            owned_cur = true;
        } else {
            cur_fd = dirfd;
        }

        let base_dev = if no_xdev {
            let st_res = if cur_fd == AT_FDCWD as i32 {
                let mut st = [0u8; 144];
                cvt(unsafe {
                    syscall4(
                        SYS_NEWFSTATAT,
                        AT_FDCWD as usize,
                        b".\0".as_ptr() as usize,
                        st.as_mut_ptr() as usize,
                        0,
                    )
                })
                .map(|_| u64::from_ne_bytes(st[0..8].try_into().unwrap_or([0; 8])))
            } else {
                let mut st = [0u8; 144];
                cvt(unsafe { syscall2(SYS_FSTAT, cur_fd as isize as usize, st.as_mut_ptr() as usize) })
                    .map(|_| u64::from_ne_bytes(st[0..8].try_into().unwrap_or([0; 8])))
            };
            match st_res {
                Ok(d) => Some(d),
                Err(e) => {
                    if owned_cur {
                        let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
                    }
                    return Err(e);
                }
            }
        } else {
            None
        };

        if comps.is_empty() {
            // Path was "." or "/"
            let final_flags = (flags as usize) | if no_symlinks { O_NOFOLLOW } else { 0 };
            let fd = cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    cur_fd as isize as usize,
                    b".\0".as_ptr() as usize,
                    final_flags,
                    open_mode as usize,
                )
            });
            if owned_cur {
                let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
            }
            return fd.map(|f| move_fd_above_stdio(f as i32));
        }

        // Walk intermediate components through pinned no-follow directory fds.
        let step_flags = O_RDONLY
            | O_DIRECTORY
            | O_CLOEXEC
            | if no_symlinks || beneath || no_xdev { O_NOFOLLOW } else { 0 };
        for &comp in &comps[..comps.len() - 1] {
            let c_comp = match to_c_path(comp) {
                Ok(c) => c,
                Err(e) => {
                    if owned_cur {
                        let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
                    }
                    return Err(e);
                }
            };
            let next_fd = match cvt(unsafe {
                syscall4(
                    SYS_OPENAT,
                    cur_fd as isize as usize,
                    c_comp.as_ptr() as usize,
                    step_flags,
                    0,
                )
            }) {
                Ok(fd) => fd as i32,
                Err(e) => {
                    if owned_cur {
                        let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
                    }
                    return Err(e);
                }
            };
            if let Some(expected_dev) = base_dev {
                let mut st = [0u8; 144];
                let dev_ok = cvt(unsafe {
                    syscall2(SYS_FSTAT, next_fd as isize as usize, st.as_mut_ptr() as usize)
                })
                .ok()
                .map(|_| u64::from_ne_bytes(st[0..8].try_into().unwrap_or([0; 8])))
                    == Some(expected_dev);
                if !dev_ok {
                    let _ = unsafe { syscall1(SYS_CLOSE, next_fd as isize as usize) };
                    if owned_cur {
                        let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
                    }
                    return Err(EXDEV);
                }
            }
            if owned_cur {
                let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
            }
            cur_fd = next_fd;
            owned_cur = true;
        }

        // Open the final component strictly relative to the pinned parent fd.
        let last = comps[comps.len() - 1];
        let c_last = match to_c_path(last) {
            Ok(c) => c,
            Err(e) => {
                if owned_cur {
                    let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
                }
                return Err(e);
            }
        };
        let final_flags = (flags as usize) | if no_symlinks { O_NOFOLLOW } else { 0 };
        let res_fd = cvt(unsafe {
            syscall4(
                SYS_OPENAT,
                cur_fd as isize as usize,
                c_last.as_ptr() as usize,
                final_flags,
                open_mode as usize,
            )
        });
        if owned_cur {
            let _ = unsafe { syscall1(SYS_CLOSE, cur_fd as isize as usize) };
        }
        let fd = res_fd? as i32;
        if let Some(expected_dev) = base_dev {
            let mut st = [0u8; 144];
            let dev_ok = cvt(unsafe {
                syscall2(SYS_FSTAT, fd as isize as usize, st.as_mut_ptr() as usize)
            })
            .ok()
            .map(|_| u64::from_ne_bytes(st[0..8].try_into().unwrap_or([0; 8])))
                == Some(expected_dev);
            if !dev_ok {
                let _ = unsafe { syscall1(SYS_CLOSE, fd as isize as usize) };
                return Err(EXDEV);
            }
        }
        Ok(move_fd_above_stdio(fd))
    }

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
        // N82: mount directly through the kernel-pinned descriptor magic link `/proc/self/fd/<fd>`
        // so attacker-replaceable parent directory renames cannot redirect the mount target.
        let fd_path = format!("/proc/self/fd/{target_fd}");
        if self.stat(b"/proc/self/fd", false).is_ok() {
            return self.mount_fs(source, fd_path.as_bytes(), fstype, flags, data);
        }
        // Proc-less initramfs fallback: re-verify lstat(target_path) matches fstat(target_fd)
        // immediately before mounting, failing closed with ESTALE (116) on mismatch.
        let pinned = self.fstat_fd(target_fd)?;
        let cur = self.stat(target_path, false)?;
        if cur.dev != pinned.dev || cur.ino != pinned.ino {
            return Err(116);
        }
        self.mount_fs(source, target_path, fstype, flags, data)
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn linux_tcp_loopback_roundtrip() {
        let mut sys = LinuxX86_64Sys::new();
        let srv = sys.net_socket(AF_INET as i32, 1, 0).unwrap();
        sys.net_set_reuseaddr(srv, true).unwrap();
        let port = sys
            .net_bind_v4(
                srv,
                SockAddrIn4 {
                    ip: [127, 0, 0, 1],
                    port: 0,
                },
            )
            .unwrap();
        assert!(port > 0);
        sys.net_listen(srv, 4).unwrap();

        let cli = sys.net_socket(AF_INET as i32, 1, 0).unwrap();
        sys.net_connect_v4(
            cli,
            SockAddrIn4 {
                ip: [127, 0, 0, 1],
                port,
            },
            2000,
        )
        .unwrap();

        let (conn, peer_ip, peer_port) = sys.net_accept(srv, 2000).unwrap();
        assert_eq!(peer_ip, vec![127, 0, 0, 1]);
        assert!(peer_port > 0);

        sys.write_fd(cli, b"ping").unwrap();
        let mut poll_fds = [(conn, POLLIN, 0)];
        let ready = sys.net_poll_fds(&mut poll_fds, 2000).unwrap();
        assert_eq!(ready, 1);
        assert_ne!(poll_fds[0].2 & POLLIN, 0);

        let mut buf = [0u8; 16];
        let n = sys.read_fd(conn, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");

        sys.net_shutdown(cli, 2).unwrap();
        sys.close_fd(conn).unwrap();
        sys.close_fd(cli).unwrap();
        sys.close_fd(srv).unwrap();
    }

    #[test]
    fn linux_udp_loopback_sendto_recvfrom() {
        let mut sys = LinuxX86_64Sys::new();
        let rx = sys.net_socket(AF_INET as i32, SOCK_DGRAM as i32, 0).unwrap();
        let rx_port = sys
            .net_bind_v4(
                rx,
                SockAddrIn4 {
                    ip: [127, 0, 0, 1],
                    port: 0,
                },
            )
            .unwrap();
        let tx = sys.net_socket(AF_INET as i32, SOCK_DGRAM as i32, 0).unwrap();
        let sent = sys
            .net_sendto_v4(
                tx,
                b"hello-udp",
                0,
                SockAddrIn4 {
                    ip: [127, 0, 0, 1],
                    port: rx_port,
                },
            )
            .unwrap();
        assert_eq!(sent, 9);
        let mut buf = [0u8; 32];
        let (n, peer_ip, peer_port) = sys.net_recvfrom(rx, &mut buf, 0, 2000).unwrap();
        assert_eq!(&buf[..n], b"hello-udp");
        assert_eq!(peer_ip, vec![127, 0, 0, 1]);
        assert!(peer_port > 0);
        sys.close_fd(tx).unwrap();
        sys.close_fd(rx).unwrap();
    }

    #[test]
    fn linux_pwrite_fd_temp_file() {
        let mut sys = LinuxX86_64Sys::new();
        let pid = sys.getpid();
        let path = format!("/tmp/rustbox_sys_pwrite_{}.tmp", pid).into_bytes();
        let fd = sys.open_create_mode(&path, 0o600, true, false).unwrap();
        assert_eq!(sys.pwrite_fd(fd, b"abc", 0), Ok(3));
        assert_eq!(sys.pwrite_fd(fd, b"xy", 5), Ok(2));
        sys.close_fd(fd).unwrap();

        let rd = sys.open_file_read(&path).unwrap();
        let mut buf = [0u8; 16];
        let n = sys.pread_fd(rd, &mut buf, 0).unwrap();
        assert_eq!(&buf[..n], b"abc\0\0xy");
        sys.close_fd(rd).unwrap();
        let _ = sys.unlink(&path);
    }
}
