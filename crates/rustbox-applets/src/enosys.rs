// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_u64_or_err, seccomp_ret_errno,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const FIOCLEX_NR: u64 = 0x5451; // 21585

const SYSCALLS: [(&[u8], i64); 373] = [
    (b"read", 0), (b"write", 1), (b"open", 2), (b"close", 3), (b"stat", 4),
    (b"fstat", 5), (b"lstat", 6), (b"poll", 7), (b"lseek", 8), (b"mmap", 9),
    (b"mprotect", 10), (b"munmap", 11), (b"brk", 12), (b"rt_sigaction", 13), (b"rt_sigprocmask", 14),
    (b"rt_sigreturn", 15), (b"ioctl", 16), (b"pread64", 17), (b"pwrite64", 18), (b"readv", 19),
    (b"writev", 20), (b"access", 21), (b"pipe", 22), (b"select", 23), (b"sched_yield", 24),
    (b"mremap", 25), (b"msync", 26), (b"mincore", 27), (b"madvise", 28), (b"shmget", 29),
    (b"shmat", 30), (b"shmctl", 31), (b"dup", 32), (b"dup2", 33), (b"pause", 34),
    (b"nanosleep", 35), (b"getitimer", 36), (b"alarm", 37), (b"setitimer", 38), (b"getpid", 39),
    (b"sendfile", 40), (b"socket", 41), (b"connect", 42), (b"accept", 43), (b"sendto", 44),
    (b"recvfrom", 45), (b"sendmsg", 46), (b"recvmsg", 47), (b"shutdown", 48), (b"bind", 49),
    (b"listen", 50), (b"getsockname", 51), (b"getpeername", 52), (b"socketpair", 53), (b"setsockopt", 54),
    (b"getsockopt", 55), (b"clone", 56), (b"fork", 57), (b"vfork", 58), (b"execve", 59),
    (b"exit", 60), (b"wait4", 61), (b"kill", 62), (b"uname", 63), (b"semget", 64),
    (b"semop", 65), (b"semctl", 66), (b"shmdt", 67), (b"msgget", 68), (b"msgsnd", 69),
    (b"msgrcv", 70), (b"msgctl", 71), (b"fcntl", 72), (b"flock", 73), (b"fsync", 74),
    (b"fdatasync", 75), (b"truncate", 76), (b"ftruncate", 77), (b"getdents", 78), (b"getcwd", 79),
    (b"chdir", 80), (b"fchdir", 81), (b"rename", 82), (b"mkdir", 83), (b"rmdir", 84),
    (b"creat", 85), (b"link", 86), (b"unlink", 87), (b"symlink", 88), (b"readlink", 89),
    (b"chmod", 90), (b"fchmod", 91), (b"chown", 92), (b"fchown", 93), (b"lchown", 94),
    (b"umask", 95), (b"gettimeofday", 96), (b"getrlimit", 97), (b"getrusage", 98), (b"sysinfo", 99),
    (b"times", 100), (b"ptrace", 101), (b"getuid", 102), (b"syslog", 103), (b"getgid", 104),
    (b"setuid", 105), (b"setgid", 106), (b"geteuid", 107), (b"getegid", 108), (b"setpgid", 109),
    (b"getppid", 110), (b"getpgrp", 111), (b"setsid", 112), (b"setreuid", 113), (b"setregid", 114),
    (b"getgroups", 115), (b"setgroups", 116), (b"setresuid", 117), (b"getresuid", 118), (b"setresgid", 119),
    (b"getresgid", 120), (b"getpgid", 121), (b"setfsuid", 122), (b"setfsgid", 123), (b"getsid", 124),
    (b"capget", 125), (b"capset", 126), (b"rt_sigpending", 127), (b"rt_sigtimedwait", 128), (b"rt_sigqueueinfo", 129),
    (b"rt_sigsuspend", 130), (b"sigaltstack", 131), (b"utime", 132), (b"mknod", 133), (b"uselib", 134),
    (b"personality", 135), (b"ustat", 136), (b"statfs", 137), (b"fstatfs", 138), (b"sysfs", 139),
    (b"getpriority", 140), (b"setpriority", 141), (b"sched_setparam", 142), (b"sched_getparam", 143), (b"sched_setscheduler", 144),
    (b"sched_getscheduler", 145), (b"sched_get_priority_max", 146), (b"sched_get_priority_min", 147), (b"sched_rr_get_interval", 148), (b"mlock", 149),
    (b"munlock", 150), (b"mlockall", 151), (b"munlockall", 152), (b"vhangup", 153), (b"modify_ldt", 154),
    (b"pivot_root", 155), (b"_sysctl", 156), (b"prctl", 157), (b"arch_prctl", 158), (b"adjtimex", 159),
    (b"setrlimit", 160), (b"chroot", 161), (b"sync", 162), (b"acct", 163), (b"settimeofday", 164),
    (b"mount", 165), (b"umount2", 166), (b"swapon", 167), (b"swapoff", 168), (b"reboot", 169),
    (b"sethostname", 170), (b"setdomainname", 171), (b"iopl", 172), (b"ioperm", 173), (b"create_module", 174),
    (b"init_module", 175), (b"delete_module", 176), (b"get_kernel_syms", 177), (b"query_module", 178), (b"quotactl", 179),
    (b"nfsservctl", 180), (b"getpmsg", 181), (b"putpmsg", 182), (b"afs_syscall", 183), (b"tuxcall", 184),
    (b"security", 185), (b"gettid", 186), (b"readahead", 187), (b"setxattr", 188), (b"lsetxattr", 189),
    (b"fsetxattr", 190), (b"getxattr", 191), (b"lgetxattr", 192), (b"fgetxattr", 193), (b"listxattr", 194),
    (b"llistxattr", 195), (b"flistxattr", 196), (b"removexattr", 197), (b"lremovexattr", 198), (b"fremovexattr", 199),
    (b"tkill", 200), (b"time", 201), (b"futex", 202), (b"sched_setaffinity", 203), (b"sched_getaffinity", 204),
    (b"set_thread_area", 205), (b"io_setup", 206), (b"io_destroy", 207), (b"io_getevents", 208), (b"io_submit", 209),
    (b"io_cancel", 210), (b"get_thread_area", 211), (b"lookup_dcookie", 212), (b"epoll_create", 213), (b"epoll_ctl_old", 214),
    (b"epoll_wait_old", 215), (b"remap_file_pages", 216), (b"getdents64", 217), (b"set_tid_address", 218), (b"restart_syscall", 219),
    (b"semtimedop", 220), (b"fadvise64", 221), (b"timer_create", 222), (b"timer_settime", 223), (b"timer_gettime", 224),
    (b"timer_getoverrun", 225), (b"timer_delete", 226), (b"clock_settime", 227), (b"clock_gettime", 228), (b"clock_getres", 229),
    (b"clock_nanosleep", 230), (b"exit_group", 231), (b"epoll_wait", 232), (b"epoll_ctl", 233), (b"tgkill", 234),
    (b"utimes", 235), (b"vserver", 236), (b"mbind", 237), (b"set_mempolicy", 238), (b"get_mempolicy", 239),
    (b"mq_open", 240), (b"mq_unlink", 241), (b"mq_timedsend", 242), (b"mq_timedreceive", 243), (b"mq_notify", 244),
    (b"mq_getsetattr", 245), (b"kexec_load", 246), (b"waitid", 247), (b"add_key", 248), (b"request_key", 249),
    (b"keyctl", 250), (b"ioprio_set", 251), (b"ioprio_get", 252), (b"inotify_init", 253), (b"inotify_add_watch", 254),
    (b"inotify_rm_watch", 255), (b"migrate_pages", 256), (b"openat", 257), (b"mkdirat", 258), (b"mknodat", 259),
    (b"fchownat", 260), (b"futimesat", 261), (b"newfstatat", 262), (b"unlinkat", 263), (b"renameat", 264),
    (b"linkat", 265), (b"symlinkat", 266), (b"readlinkat", 267), (b"fchmodat", 268), (b"faccessat", 269),
    (b"pselect6", 270), (b"ppoll", 271), (b"unshare", 272), (b"set_robust_list", 273), (b"get_robust_list", 274),
    (b"splice", 275), (b"tee", 276), (b"sync_file_range", 277), (b"vmsplice", 278), (b"move_pages", 279),
    (b"utimensat", 280), (b"epoll_pwait", 281), (b"signalfd", 282), (b"timerfd_create", 283), (b"eventfd", 284),
    (b"fallocate", 285), (b"timerfd_settime", 286), (b"timerfd_gettime", 287), (b"accept4", 288), (b"signalfd4", 289),
    (b"eventfd2", 290), (b"epoll_create1", 291), (b"dup3", 292), (b"pipe2", 293), (b"inotify_init1", 294),
    (b"preadv", 295), (b"pwritev", 296), (b"rt_tgsigqueueinfo", 297), (b"perf_event_open", 298), (b"recvmmsg", 299),
    (b"fanotify_init", 300), (b"fanotify_mark", 301), (b"prlimit64", 302), (b"name_to_handle_at", 303), (b"open_by_handle_at", 304),
    (b"clock_adjtime", 305), (b"syncfs", 306), (b"sendmmsg", 307), (b"setns", 308), (b"getcpu", 309),
    (b"process_vm_readv", 310), (b"process_vm_writev", 311), (b"kcmp", 312), (b"finit_module", 313), (b"sched_setattr", 314),
    (b"sched_getattr", 315), (b"renameat2", 316), (b"seccomp", 317), (b"getrandom", 318), (b"memfd_create", 319),
    (b"kexec_file_load", 320), (b"bpf", 321), (b"execveat", 322), (b"userfaultfd", 323), (b"membarrier", 324),
    (b"mlock2", 325), (b"copy_file_range", 326), (b"preadv2", 327), (b"pwritev2", 328), (b"pkey_mprotect", 329),
    (b"pkey_alloc", 330), (b"pkey_free", 331), (b"statx", 332), (b"io_pgetevents", 333), (b"rseq", 334),
    (b"pidfd_send_signal", 424), (b"io_uring_setup", 425), (b"io_uring_enter", 426), (b"io_uring_register", 427), (b"open_tree", 428),
    (b"move_mount", 429), (b"fsopen", 430), (b"fsconfig", 431), (b"fsmount", 432), (b"fspick", 433),
    (b"pidfd_open", 434), (b"clone3", 435), (b"close_range", 436), (b"openat2", 437), (b"pidfd_getfd", 438),
    (b"faccessat2", 439), (b"process_madvise", 440), (b"epoll_pwait2", 441), (b"mount_setattr", 442), (b"quotactl_fd", 443),
    (b"landlock_create_ruleset", 444), (b"landlock_add_rule", 445), (b"landlock_restrict_self", 446), (b"memfd_secret", 447), (b"process_mrelease", 448),
    (b"futex_waitv", 449), (b"set_mempolicy_home_node", 450), (b"cachestat", 451), (b"fchmodat2", 452), (b"map_shadow_stack", 453),
    (b"futex_wake", 454), (b"futex_wait", 455), (b"futex_requeue", 456), (b"statmount", 457), (b"listmount", 458),
    (b"lsm_get_self_attr", 459), (b"lsm_set_self_attr", 460), (b"lsm_list_modules", 461),
];

const ERRNOS: [(&[u8], u16); 134] = [
    (b"E2BIG", 7), (b"EACCES", 13), (b"EADDRINUSE", 98), (b"EADDRNOTAVAIL", 99),
    (b"EADV", 68), (b"EAFNOSUPPORT", 97), (b"EAGAIN", 11), (b"EALREADY", 114),
    (b"EBADE", 52), (b"EBADF", 9), (b"EBADFD", 77), (b"EBADMSG", 74),
    (b"EBADR", 53), (b"EBADRQC", 56), (b"EBADSLT", 57), (b"EBFONT", 59),
    (b"EBUSY", 16), (b"ECANCELED", 125), (b"ECHILD", 10), (b"ECHRNG", 44),
    (b"ECOMM", 70), (b"ECONNABORTED", 103), (b"ECONNREFUSED", 111), (b"ECONNRESET", 104),
    (b"EDEADLK", 35), (b"EDEADLOCK", 35), (b"EDESTADDRREQ", 89), (b"EDOM", 33),
    (b"EDOTDOT", 73), (b"EDQUOT", 122), (b"EEXIST", 17), (b"EFAULT", 14),
    (b"EFBIG", 27), (b"EHOSTDOWN", 112), (b"EHOSTUNREACH", 113), (b"EHWPOISON", 133),
    (b"EIDRM", 43), (b"EILSEQ", 84), (b"EINPROGRESS", 115), (b"EINTR", 4),
    (b"EINVAL", 22), (b"EIO", 5), (b"EISCONN", 106), (b"EISDIR", 21),
    (b"EISNAM", 120), (b"EKEYEXPIRED", 127), (b"EKEYREJECTED", 129), (b"EKEYREVOKED", 128),
    (b"EL2HLT", 51), (b"EL2NSYNC", 45), (b"EL3HLT", 46), (b"EL3RST", 47),
    (b"ELIBACC", 79), (b"ELIBBAD", 80), (b"ELIBEXEC", 83), (b"ELIBMAX", 82),
    (b"ELIBSCN", 81), (b"ELNRNG", 48), (b"ELOOP", 40), (b"EMEDIUMTYPE", 124),
    (b"EMFILE", 24), (b"EMLINK", 31), (b"EMSGSIZE", 90), (b"EMULTIHOP", 72),
    (b"ENAMETOOLONG", 36), (b"ENAVAIL", 119), (b"ENETDOWN", 100), (b"ENETRESET", 102),
    (b"ENETUNREACH", 101), (b"ENFILE", 23), (b"ENOANO", 55), (b"ENOBUFS", 105),
    (b"ENOCSI", 50), (b"ENODATA", 61), (b"ENODEV", 19), (b"ENOENT", 2),
    (b"ENOEXEC", 8), (b"ENOKEY", 126), (b"ENOLCK", 37), (b"ENOLINK", 67),
    (b"ENOMEDIUM", 123), (b"ENOMEM", 12), (b"ENOMSG", 42), (b"ENONET", 64),
    (b"ENOPKG", 65), (b"ENOPROTOOPT", 92), (b"ENOSPC", 28), (b"ENOSR", 63),
    (b"ENOSTR", 60), (b"ENOSYS", 38), (b"ENOTBLK", 15), (b"ENOTCONN", 107),
    (b"ENOTDIR", 20), (b"ENOTEMPTY", 39), (b"ENOTNAM", 118), (b"ENOTRECOVERABLE", 131),
    (b"ENOTSOCK", 88), (b"ENOTSUP", 95), (b"ENOTTY", 25), (b"ENOTUNIQ", 76),
    (b"ENXIO", 6), (b"EOPNOTSUPP", 95), (b"EOVERFLOW", 75), (b"EOWNERDEAD", 130),
    (b"EPERM", 1), (b"EPFNOSUPPORT", 96), (b"EPIPE", 32), (b"EPROTO", 71),
    (b"EPROTONOSUPPORT", 93), (b"EPROTOTYPE", 91), (b"ERANGE", 34), (b"EREMCHG", 78),
    (b"EREMOTE", 66), (b"EREMOTEIO", 121), (b"ERESTART", 85), (b"ERFKILL", 132),
    (b"EROFS", 30), (b"ESHUTDOWN", 108), (b"ESOCKTNOSUPPORT", 94), (b"ESPIPE", 29),
    (b"ESRCH", 3), (b"ESRMNT", 69), (b"ESTALE", 116), (b"ESTRPIPE", 86),
    (b"ETIME", 62), (b"ETIMEDOUT", 110), (b"ETOOMANYREFS", 109), (b"ETXTBSY", 26),
    (b"EUCLEAN", 117), (b"EUNATCH", 49), (b"EUSERS", 87), (b"EWOULDBLOCK", 11),
    (b"EXDEV", 18), (b"EXFULL", 54),
];

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("enosys");
    format!(
        concat!(
            "\nUsage:\n {prog} [options] <command>\n\n",
            "Block certain system calls while running a command.\n\n",
            "Options:\n",
            " -s, --syscall <name>|<nr>    system call to block\n",
            " -i, --ioctl <name>|<nr>      ioctl to block\n",
            " -l, --list                   list known system calls\n",
            " -m, --list-ioctl             list known ioctls\n",
            " -d, --dump[=<file>]          dump bytecode of seccomp filter\n\n",
            " -h, --help              display this help\n",
            " -V, --version           display version\n\n",
            "For more details see enosys(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn push_insn(out: &mut Vec<u8>, code: u16, jt: u8, jf: u8, k: u32) {
    out.extend_from_slice(&code.to_le_bytes());
    out.push(jt);
    out.push(jf);
    out.extend_from_slice(&k.to_le_bytes());
}

fn resolve_errno(program_name: &[u8], s: &[u8]) -> Result<u16, Vec<u8>> {
    if let Some((_, code)) = ERRNOS.iter().find(|&&(n, _)| n == s) {
        return Ok(*code);
    }
    match parse_ul_u64_or_err(program_name, s, b"Unknown errno") {
        Ok(v) if v <= u16::MAX as u64 => Ok(v as u16),
        _ => {
            let ns = core::str::from_utf8(s).unwrap_or("");
            Err(format_ul_warnx(program_name, format!("Unknown errno {ns}").as_bytes()))
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 7] = [
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "syscall", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "ioctl", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
        OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "list-ioctl", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
        OptSpec { long: "dump", short: Some(b'd'), arg_kind: OptArgKind::Optional, val: b'd' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut blocked_syscalls: Vec<(i64, u16)> = Vec::new();
    let mut blocked_ioctls: Vec<(u64, u16)> = Vec::new();
    let mut dump_target: Option<Option<Vec<u8>>> = None;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                    1
                } else {
                    0
                };
            }
            OptEvent::Version => {
                let ver = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'h' as i32 => {
                    return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'V' as i32 => {
                    let ver = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
                }
                x if x == b'l' as i32 => {
                    let mut list: Vec<(&[u8], i64)> = SYSCALLS.to_vec();
                    list.sort_by_key(|a| a.0);
                    let mut out = Vec::new();
                    for (name, nr) in list {
                        let ns = core::str::from_utf8(name).unwrap_or("");
                        out.extend_from_slice(format!("{nr:5} {ns}\n").as_bytes());
                    }
                    return if write_stdout_checked(sys, program_name, &out, 1).is_err() { 1 } else { 0 };
                }
                x if x == b'm' as i32 => {
                    let line = format!("{FIOCLEX_NR:5} FIOCLEX\n");
                    return if write_stdout_checked(sys, program_name, line.as_bytes(), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'd' as i32 => {
                    dump_target = Some(
                        arg.as_deref()
                            .map(|v| v.strip_prefix(b"=").unwrap_or(v).to_vec()),
                    );
                }
                x if x == b's' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    let (sc_part, err_val) = if let Some(pos) = a.iter().position(|&b| b == b':') {
                        match resolve_errno(program_name, &a[pos + 1..]) {
                            Ok(e) => (&a[..pos], e),
                            Err(msg) => { emit_stderr(sys, &msg); return 1; }
                        }
                    } else {
                        (a, 38u16)
                    };
                    if let Some(&(_, nr)) = SYSCALLS.iter().find(|&&(n, _)| n == sc_part) {
                        blocked_syscalls.push((nr, err_val));
                    } else if let Ok(nr) = parse_ul_u64_or_err(program_name, sc_part, b"Unknown syscall") {
                        blocked_syscalls.push((nr as i64, err_val));
                    } else {
                        let s = core::str::from_utf8(sc_part).unwrap_or("");
                        emit_stderr(sys, &format_ul_warnx(program_name, format!("Unknown syscall {s}").as_bytes()));
                        return 1;
                    }
                }
                x if x == b'i' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    let (io_part, err_val) = if let Some(pos) = a.iter().position(|&b| b == b':') {
                        match resolve_errno(program_name, &a[pos + 1..]) {
                            Ok(e) => (&a[..pos], e),
                            Err(msg) => { emit_stderr(sys, &msg); return 1; }
                        }
                    } else {
                        (a, 25u16)
                    };
                    if io_part == b"FIOCLEX" {
                        blocked_ioctls.push((FIOCLEX_NR, err_val));
                    } else if let Ok(nr) = parse_ul_u64_or_err(program_name, io_part, b"Unknown ioctl") {
                        blocked_ioctls.push((nr, err_val));
                    } else {
                        let s = core::str::from_utf8(io_part).unwrap_or("");
                        emit_stderr(sys, &format_ul_warnx(program_name, format!("Unknown ioctl {s}").as_bytes()));
                        return 1;
                    }
                }
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() && dump_target.is_none() {
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let mut bpf = Vec::new();
    push_insn(&mut bpf, BPF_LD_W_ABS, 0, 0, 4);
    push_insn(&mut bpf, BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64);
    push_insn(&mut bpf, BPF_RET_K, 0, 0, SECCOMP_RET_TRAP);
    push_insn(&mut bpf, BPF_LD_W_ABS, 0, 0, 0);

    for &(nr, err) in &blocked_syscalls {
        push_insn(&mut bpf, BPF_JMP_JEQ_K, 0, 1, nr as u32);
        push_insn(&mut bpf, BPF_RET_K, 0, 0, seccomp_ret_errno(u32::from(err)));
    }

    if !blocked_ioctls.is_empty() {
        let n_io = blocked_ioctls.len();
        push_insn(&mut bpf, BPF_JMP_JEQ_K, 0, (1 + n_io * 2) as u8, 16);
        push_insn(&mut bpf, BPF_LD_W_ABS, 0, 0, 24);
        for &(cmd, err) in &blocked_ioctls {
            push_insn(&mut bpf, BPF_JMP_JEQ_K, 0, 1, cmd as u32);
            push_insn(&mut bpf, BPF_RET_K, 0, 0, seccomp_ret_errno(u32::from(err)));
        }
    }

    let _ = sys.enosys_environ_addr();
    push_insn(&mut bpf, BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);

    if let Some(target) = dump_target {
        match target {
            None => {
                return if write_stdout_checked(sys, program_name, &bpf, 1).is_err() { 1 } else { 0 };
            }
            Some(path) => {
                let fd = match sys.open_create_mode(&path, 0o644, true, false) {
                    Ok(fd) => fd,
                    Err(errno) => {
                        let mut msg = b"cannot open ".to_vec();
                        msg.extend_from_slice(&path);
                        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                        return 1;
                    }
                };
                if let Err(errno) = sys.write_fd(fd, &bpf) {
                    let _ = sys.close_fd(fd);
                    emit_stderr(sys, &format_ul_warn(program_name, b"write failed", errno));
                    return 1;
                }
                let _ = sys.close_fd(fd);
                return 0;
            }
        }
    }

    let cmd = parsed.operands[0];
    let (_status, errno) = sys.enosys_exec(&bpf, cmd, &parsed.operands);
    let (exit_code, msg) = format_ul_errexec(program_name, cmd, errno);
    emit_stderr(sys, &msg);
    exit_code
}
