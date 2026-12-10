// SPDX-License-Identifier: GPL-3.0-or-later
//! Generated Linux x86_64 Seccomp-BPF and Landlock effect-class profiles
//! (rustbox-security-plan Section 10 / Phase 4 / Delta N77).
//!
//! All filters enforce:
//! - strict architecture verification (`AUDIT_ARCH_X86_64`)
//! - explicit x32 compat syscall rejection (`nr & __X32_SYSCALL_BIT != 0`)
//! - default-deny (`SECCOMP_RET_ERRNO | EPERM`)
//! - request-level `ioctl` allowlists and `openat` read-only flag enforcement on
//!   read-only profiles (`PureFilter`, `FilesystemReader`, `BlockInspector`,
//!   `TerminalReader`, `ProcessInspector`)
//! - Landlock write/mutate + ABI-5 `IOCTL_DEV` confinement where supported

use alloc::vec::Vec;

/// Classic BPF instruction encoding (`struct sock_filter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }

    pub fn push_le_bytes(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.code.to_le_bytes());
        out.push(self.jt);
        out.push(self.jf);
        out.extend_from_slice(&self.k.to_le_bytes());
    }
}

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
pub const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x0005_0026;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

const SECCOMP_DATA_NR_OFF: u32 = 0;
const SECCOMP_DATA_ARCH_OFF: u32 = 4;
const SECCOMP_DATA_ARG0_LO_OFF: u32 = 16;
const SECCOMP_DATA_ARG0_HI_OFF: u32 = 20;
const SECCOMP_DATA_ARG1_LO_OFF: u32 = 24;
const SECCOMP_DATA_ARG1_HI_OFF: u32 = 28;
const SECCOMP_DATA_ARG2_LO_OFF: u32 = 32;
const SECCOMP_DATA_ARG2_HI_OFF: u32 = 36;

const SYS_IOCTL: u32 = 16;
const SYS_SOCKET: u32 = 41;
const SYS_OPENAT: u32 = 257;
const SYS_OPENAT2: u32 = 437;

/// Linux x86_64 `openat(2)` flags that request write, creation, truncation,
/// append, or tmpfile mutation:
/// `O_WRONLY (0x1) | O_RDWR (0x2) | O_CREAT (0x40) | O_TRUNC (0x200) | O_APPEND (0x400) | __O_TMPFILE (0x400000)`.
pub const OPEN_WRITE_FLAGS_MASK: u32 = 0x0040_0643;

/// Landlock write/mutation access bits (ABI v1..v3).
pub const LANDLOCK_FS_WRITE_MUTATE_BASE_MASK: u64 = (1 << 1) // WRITE_FILE
    | (1 << 4)  // REMOVE_DIR
    | (1 << 5)  // REMOVE_FILE
    | (1 << 6)  // MAKE_CHAR
    | (1 << 7)  // MAKE_DIR
    | (1 << 8)  // MAKE_REG
    | (1 << 9)  // MAKE_SOCK
    | (1 << 10) // MAKE_FIFO
    | (1 << 11) // MAKE_BLOCK
    | (1 << 12) // MAKE_SYM
    | (1 << 13) // REFER (ABI v2)
    | (1 << 14); // TRUNCATE (ABI v3)

/// Landlock write/mutation access bits including ABI-5 `LANDLOCK_ACCESS_FS_IOCTL_DEV`
/// (masked down cleanly by `linux_x86_64::landlock_apply` on ABI v1..v4 kernels).
pub const LANDLOCK_FS_WRITE_MUTATE_MASK: u64 = LANDLOCK_FS_WRITE_MUTATE_BASE_MASK | (1 << 15);

/// Reviewed read-only ioctl allowlists (never include TIOCSTI, BLKDISCARD, BLKRRPART, etc.).
const PURE_FILTER_IOCTLS: &[u32] = &[
    0x5401, // TCGETS
    0x5413, // TIOCGWINSZ
];

const FS_READER_IOCTLS: &[u32] = &[
    0x5401,      // TCGETS
    0x5413,      // TIOCGWINSZ
    0x541B,      // FIONREAD
    0x8008_6601, // FS_IOC_GETFLAGS
    0xC020_660B, // FS_IOC_FIEMAP
];

const TERMINAL_READER_IOCTLS: &[u32] = &[
    0x5401,      // TCGETS
    0x5402,      // TCSETS
    0x5403,      // TCSETSW
    0x5404,      // TCSETSF
    0x540F,      // TIOCGPGRP
    0x5410,      // TIOCSPGRP
    0x5413,      // TIOCGWINSZ
    0x5414,      // TIOCSWINSZ
    0x541B,      // FIONREAD
    0x802C_542A, // TCGETS2
    0x402C_542E, // TCSETSF2
];

const BLOCK_INSPECTOR_IOCTLS: &[u32] = &[
    0x0301,      // HDIO_GETGEO
    0x125E,      // BLKROGET
    0x1260,      // BLKGETSIZE
    0x1267,      // BLKSECTGET
    0x1268,      // BLKSSZGET
    0x1278,      // BLKIOMIN
    0x1279,      // BLKIOOPT
    0x127A,      // BLKALIGNOFF
    0x127B,      // BLKPBSZGET
    0x127C,      // BLKDISCARDZEROES
    0x127E,      // BLKROTATIONAL
    0x1284,      // BLKGETZONESZ
    0x1285,      // BLKGETNRZONES
    0x4C05,      // LOOP_GET_STATUS64
    0x5326,      // CDROM_DRIVE_STATUS
    0x5331,      // CDROM_GET_CAPABILITY
    0x5401,      // TCGETS
    0x5413,      // TIOCGWINSZ
    0x541B,      // FIONREAD
    0x8008_1270, // BLKBSZGET
    0x8008_1272, // BLKGETSIZE64
];

/// Effect-class sandbox profile corresponding to `SyscallClass` (with `TerminalReader`
/// specialization for TTY-controlling readers `less`/`more`/`stty`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxProfile {
    PureFilter,
    FilesystemReader,
    TerminalReader,
    FilesystemWriter,
    NetworkClient,
    BuildTool,
    ArchiveToolNoChild,
    ArchiveToolWithChild,
    ProcessInspector,
    BlockInspector,
    BlockMutator,
    MountAdmin,
}

// Reviewed Linux x86_64 syscall numbers grouped by capability tier.
const BASE_RUNTIME_SYSCALLS: &[u32] = &[
    0,   // read
    1,   // write
    3,   // close
    5,   // fstat
    7,   // poll
    8,   // lseek
    9,   // mmap
    10,  // mprotect
    11,  // munmap
    12,  // brk
    13,  // rt_sigaction
    14,  // rt_sigprocmask
    15,  // rt_sigreturn
    17,  // pread64
    19,  // readv
    20,  // writev
    25,  // mremap
    28,  // madvise
    32,  // dup
    33,  // dup2
    35,  // nanosleep
    39,  // getpid
    60,  // exit
    72,  // fcntl
    95,  // umask
    97,  // getrlimit
    102, // getuid
    104, // getgid
    107, // geteuid
    108, // getegid
    110, // getppid
    111, // getpgrp
    115, // getgroups
    118, // getresuid
    120, // getresgid
    121, // getpgid
    125, // capget
    131, // sigaltstack
    157, // prctl
    186, // gettid
    202, // futex
    204, // sched_getaffinity
    221, // fadvise64
    228, // clock_gettime
    229, // clock_getres
    230, // clock_nanosleep
    231, // exit_group
    271, // ppoll
    292, // dup3
    302, // prlimit64
    318, // getrandom
    334, // rseq
    436, // close_range
];

// Read-only filesystem metadata/open syscalls (NOTE: `ioctl` (16), `openat` (257),
// and `openat2` (437) are handled explicitly per-profile so read-only profiles enforce
// argument-level ioctl allowlists and read-only `openat` flags!).
const FS_READ_CORE_SYSCALLS: &[u32] = &[
    4,   // stat
    6,   // lstat
    21,  // access
    22,  // pipe
    23,  // select
    40,  // sendfile
    63,  // uname
    73,  // flock
    78,  // getdents
    79,  // getcwd
    80,  // chdir
    81,  // fchdir
    89,  // readlink
    99,  // sysinfo
    137, // statfs
    138, // fstatfs
    191, // getxattr
    192, // lgetxattr
    193, // fgetxattr
    194, // listxattr
    195, // llistxattr
    196, // flistxattr
    217, // getdents64
    232, // epoll_wait
    233, // epoll_ctl
    254, // inotify_add_watch
    255, // inotify_rm_watch
    262, // newfstatat
    267, // readlinkat
    269, // faccessat
    270, // pselect6
    275, // splice
    283, // timerfd_create
    286, // timerfd_settime
    291, // epoll_create1
    293, // pipe2
    294, // inotify_init1
    326, // copy_file_range
    332, // statx
    439, // faccessat2
];

const FS_UNRESTRICTED_OPEN_IOCTL_SYSCALLS: &[u32] = &[
    16,  // ioctl
    257, // openat
    437, // openat2
];

const FS_WRITE_SYSCALLS: &[u32] = &[
    18,  // pwrite64
    74,  // fsync
    75,  // fdatasync
    76,  // truncate
    77,  // ftruncate
    82,  // rename
    83,  // mkdir
    84,  // rmdir
    85,  // creat
    86,  // link
    87,  // unlink
    88,  // symlink
    90,  // chmod
    91,  // fchmod
    92,  // chown
    93,  // fchown
    94,  // lchown
    162, // sync
    188, // setxattr
    189, // lsetxattr
    190, // fsetxattr
    197, // removexattr
    198, // lremovexattr
    199, // fremovexattr
    227, // clock_settime (date -s)
    258, // mkdirat
    259, // mknodat
    260, // fchownat
    263, // unlinkat
    264, // renameat
    265, // linkat
    266, // symlinkat
    268, // fchmodat
    280, // utimensat
    285, // fallocate
    306, // syncfs
    316, // renameat2
    452, // fchmodat2
];

const CHILD_EXEC_SYSCALLS: &[u32] = &[
    2,   // open (legacy glibc/ld.so child startup)
    36,  // getitimer
    37,  // alarm
    38,  // setitimer
    56,  // clone
    57,  // fork
    58,  // vfork
    59,  // execve
    61,  // wait4
    62,  // kill
    98,  // getrusage
    100, // times
    109, // setpgid
    112, // setsid
    127, // rt_sigpending
    128, // rt_sigtimedwait
    130, // rt_sigsuspend
    140, // getpriority
    141, // setpriority
    158, // arch_prctl (x86_64 glibc/musl child TLS initialization)
    160, // setrlimit
    200, // tkill
    218, // set_tid_address (glibc/musl child startup)
    234, // tgkill
    247, // waitid
    273, // set_robust_list (glibc/musl child startup)
    295, // preadv
    296, // pwritev
    322, // execveat
    424, // pidfd_send_signal
    434, // pidfd_open
    435, // clone3
];

const PROCESS_INSPECTOR_SYSCALLS: &[u32] = &[
    62,  // kill
    103, // syslog (dmesg)
    129, // rt_sigqueueinfo
    140, // getpriority
    141, // setpriority
    142, // sched_setparam
    143, // sched_getparam
    144, // sched_setscheduler
    145, // sched_getscheduler
    146, // sched_get_priority_max
    147, // sched_get_priority_min
    160, // setrlimit
    203, // sched_setaffinity
    251, // ioprio_set
    252, // ioprio_get
    314, // sched_setattr
    315, // sched_getattr
    424, // pidfd_send_signal
    434, // pidfd_open
];

const BLOCK_MUTATOR_EXTRA_SYSCALLS: &[u32] = &[
    167, // swapon
    168, // swapoff
];

/// Client-only IPv4/IPv6 TCP/UDP syscalls (`SYS_SOCKET` itself is argument-filtered by
/// `emit_network_socket_guard` to allow ONLY `AF_INET`/`AF_INET6` + `SOCK_STREAM`/`SOCK_DGRAM`;
/// inbound server syscalls `listen`/`accept`/`accept4` are strictly omitted).
const NETWORK_CLIENT_SYSCALLS: &[u32] = &[
    42, // connect
    44, // sendto
    45, // recvfrom
    46, // sendmsg
    47, // recvmsg
    48, // shutdown
    49, // bind
    51, // getsockname
    52, // getpeername
    54, // setsockopt
    55, // getsockopt
];

const MOUNT_ADMIN_EXTRA_SYSCALLS: &[u32] = &[
    105, // setuid
    106, // setgid
    113, // setreuid
    114, // setregid
    116, // setgroups
    117, // setresuid
    119, // setresgid
    126, // capset
    135, // personality
    155, // pivot_root
    161, // chroot
    165, // mount
    166, // umount2
    170, // sethostname
    272, // unshare
    308, // setns
    317, // seccomp
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    442, // mount_setattr
    444, // landlock_create_ruleset
    445, // landlock_add_rule
    446, // landlock_restrict_self
];

fn ioctl_allowlist_for(profile: SandboxProfile) -> Option<&'static [u32]> {
    match profile {
        SandboxProfile::PureFilter | SandboxProfile::ProcessInspector => Some(PURE_FILTER_IOCTLS),
        SandboxProfile::FilesystemReader | SandboxProfile::NetworkClient => Some(FS_READER_IOCTLS),
        SandboxProfile::TerminalReader => Some(TERMINAL_READER_IOCTLS),
        SandboxProfile::BlockInspector => Some(BLOCK_INSPECTOR_IOCTLS),
        SandboxProfile::FilesystemWriter
        | SandboxProfile::BuildTool
        | SandboxProfile::ArchiveToolNoChild
        | SandboxProfile::ArchiveToolWithChild
        | SandboxProfile::BlockMutator
        | SandboxProfile::MountAdmin => None,
    }
}

fn enforces_readonly_openat(profile: SandboxProfile) -> bool {
    matches!(
        profile,
        SandboxProfile::FilesystemReader
            | SandboxProfile::BlockInspector
            | SandboxProfile::ProcessInspector
    )
}

/// Return the sorted, deduplicated unconditional x86_64 syscall allowlist for a profile.
pub fn allowed_syscalls(profile: SandboxProfile) -> Vec<u32> {
    let mut nrs = Vec::new();
    nrs.extend_from_slice(BASE_RUNTIME_SYSCALLS);
    match profile {
        SandboxProfile::PureFilter => {}
        SandboxProfile::FilesystemReader | SandboxProfile::BlockInspector => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
        }
        SandboxProfile::TerminalReader => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
            nrs.push(SYS_OPENAT); // Needs O_RDWR on /dev/tty; ioctls remain strictly allowlisted.
        }
        SandboxProfile::ProcessInspector => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
            nrs.extend_from_slice(PROCESS_INSPECTOR_SYSCALLS);
        }
        SandboxProfile::FilesystemWriter | SandboxProfile::ArchiveToolNoChild => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
            nrs.extend_from_slice(FS_UNRESTRICTED_OPEN_IOCTL_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
        }
        SandboxProfile::NetworkClient => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
            nrs.push(SYS_OPENAT);
            nrs.push(SYS_OPENAT2);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
            nrs.extend_from_slice(NETWORK_CLIENT_SYSCALLS);
        }
        SandboxProfile::ArchiveToolWithChild | SandboxProfile::BuildTool => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
            nrs.extend_from_slice(FS_UNRESTRICTED_OPEN_IOCTL_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
            nrs.extend_from_slice(CHILD_EXEC_SYSCALLS);
        }
        SandboxProfile::BlockMutator => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
            nrs.extend_from_slice(FS_UNRESTRICTED_OPEN_IOCTL_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
            nrs.extend_from_slice(BLOCK_MUTATOR_EXTRA_SYSCALLS);
        }
        SandboxProfile::MountAdmin => {
            nrs.extend_from_slice(FS_READ_CORE_SYSCALLS);
            nrs.extend_from_slice(FS_UNRESTRICTED_OPEN_IOCTL_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
            nrs.extend_from_slice(CHILD_EXEC_SYSCALLS);
            nrs.extend_from_slice(MOUNT_ADMIN_EXTRA_SYSCALLS);
        }
    }
    nrs.sort_unstable();
    nrs.dedup();
    nrs
}

/// Emit a self-contained BPF sub-block that checks `nr == SYS_IOCTL` and allows
/// ONLY request codes in `allowed_reqs` (`args[1]` low 32 bits).
/// Leaves accumulator == `nr` when `nr != SYS_IOCTL`.
fn emit_ioctl_allowlist_guard(insns: &mut Vec<SockFilter>, allowed_reqs: &[u32]) {
    let k = allowed_reqs.len();
    assert!(k <= 200, "ioctl allowlist fits in u8 jump");
    // Block size after the initial JEQ is: 1 (LD arg1) + k (JEQ checks) + 2 (DENY, ALLOW) = k + 3.
    let skip_if_not_ioctl = (k + 3) as u8;
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, skip_if_not_ioctl, SYS_IOCTL));
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG1_LO_OFF));
    for (i, &req) in allowed_reqs.iter().enumerate() {
        let jump_to_allow = (k - i) as u8;
        insns.push(SockFilter::new(BPF_JMP_JEQ_K, jump_to_allow, 0, req));
    }
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
}

/// Emit a self-contained BPF sub-block for read-only profiles:
/// - `openat` (257): reject if `(args[2] & OPEN_WRITE_FLAGS_MASK) != 0` with `EPERM`, else ALLOW
/// - `openat2` (437): return `ENOSYS` so callers fall back cleanly to flag-checked `openat`
/// Leaves accumulator == `nr` when `nr` is neither `openat` nor `openat2`.
fn emit_readonly_open_guards(insns: &mut Vec<SockFilter>) {
    // openat(dirfd, pathname, flags, mode): block write/create/trunc/append/tmpfile flags.
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, 4, SYS_OPENAT));
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG2_LO_OFF));
    insns.push(SockFilter::new(BPF_JMP_JSET_K, 0, 1, OPEN_WRITE_FLAGS_MASK));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));

    // openat2 takes flags via pointer; return ENOSYS so safe_fs falls back to checked openat.
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, 1, SYS_OPENAT2));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_ENOSYS));
}

/// Emit a self-contained BPF sub-block for `NetworkClient` that allows `socket(domain, type, proto)`
/// ONLY for:
/// - `domain` in `{AF_INET (2), AF_INET6 (10)}` (with `ARG0_HI == 0`)
/// - `type` in `{SOCK_STREAM (1), SOCK_DGRAM (2)}` optionally OR'd with `SOCK_NONBLOCK (0x800)`
///   and/or `SOCK_CLOEXEC (0x80000)` (with `ARG1_HI == 0`)
/// - `protocol` in `{0, IPPROTO_TCP (6)}` for `SOCK_STREAM` and `{0, IPPROTO_UDP (17)}` for
///   `SOCK_DGRAM` (with `ARG2_HI == 0`)
/// blocking `AF_UNIX`, `AF_NETLINK`, `AF_PACKET`, `SOCK_RAW`, `IPPROTO_ICMP`/`IPPROTO_ICMPV6`,
/// `IPPROTO_SCTP`, `IPPROTO_DCCP`, `IPPROTO_L2TP`, and `IPPROTO_UDPLITE` with `EPERM`.
fn emit_network_socket_guard(insns: &mut Vec<SockFilter>) {
    const STREAM_TYPES: [u32; 4] = [1, 1 | 0x80000, 1 | 0x800, 1 | 0x80800];
    const DGRAM_TYPES: [u32; 4] = [2, 2 | 0x80000, 2 | 0x800, 2 | 0x80800];
    const STREAM_PROTO_IDX: usize = 19;
    const DGRAM_PROTO_IDX: usize = 22;
    const DENY_IDX: usize = 25;
    const ALLOW_IDX: usize = 26;
    const SUB_LEN: usize = 27;

    let goto = |from: usize, to: usize| -> u8 { (to - from - 1) as u8 };

    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, SUB_LEN as u8, SYS_SOCKET));
    let base = insns.len();

    // [0..5] Require upper 32 bits of args[0..2] == 0.
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG0_HI_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, goto(1, DENY_IDX), 0));
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG1_HI_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, goto(3, DENY_IDX), 0));
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG2_HI_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, goto(5, DENY_IDX), 0));

    // [6..8] Require domain in {AF_INET (2), AF_INET6 (10)}.
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG0_LO_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 1, 0, 2));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, goto(8, DENY_IDX), 10));

    // [9..18] Dispatch on socket type to STREAM vs DGRAM protocol check.
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG1_LO_OFF));
    for (idx, &ty) in STREAM_TYPES.iter().enumerate() {
        insns.push(SockFilter::new(BPF_JMP_JEQ_K, goto(10 + idx, STREAM_PROTO_IDX), 0, ty));
    }
    for (idx, &ty) in DGRAM_TYPES.iter().enumerate() {
        insns.push(SockFilter::new(BPF_JMP_JEQ_K, goto(14 + idx, DGRAM_PROTO_IDX), 0, ty));
    }
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM)); // [18]

    // [19..21] SOCK_STREAM protocol in {0, IPPROTO_TCP (6)}.
    debug_assert_eq!(insns.len() - base, STREAM_PROTO_IDX);
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG2_LO_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, goto(20, ALLOW_IDX), 0, 0));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, goto(21, ALLOW_IDX), goto(21, DENY_IDX), 6));

    // [22..24] SOCK_DGRAM protocol in {0, IPPROTO_UDP (17)}.
    debug_assert_eq!(insns.len() - base, DGRAM_PROTO_IDX);
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG2_LO_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, goto(23, ALLOW_IDX), 0, 0));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, goto(24, ALLOW_IDX), 0, 17));

    // [25..26] Terminal DENY / ALLOW.
    debug_assert_eq!(insns.len() - base, DENY_IDX);
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
    debug_assert_eq!(insns.len() - base, SUB_LEN);
}

/// Generate a classic Linux x86_64 Seccomp-BPF filter program as `Vec<SockFilter>`.
pub fn build_seccomp_instructions(profile: SandboxProfile) -> Vec<SockFilter> {
    let allow = allowed_syscalls(profile);
    let mut insns = Vec::with_capacity(allow.len() + 64);

    // 1. Verify architecture == AUDIT_ARCH_X86_64 (kill on arch mismatch).
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_THREAD));

    // 2. Load syscall number and explicitly reject x32 compat bit (>= 0x40000000).
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR_OFF));
    insns.push(SockFilter::new(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));

    // 3. Enforce request-level ioctl allowlist on read-only, terminal, and network-client profiles (N77).
    if let Some(reqs) = ioctl_allowlist_for(profile) {
        emit_ioctl_allowlist_guard(&mut insns, reqs);
    }

    // 4. Enforce read-only openat flags & openat2->ENOSYS on read-only profiles (N77).
    if enforces_readonly_openat(profile) {
        emit_readonly_open_guards(&mut insns);
    }

    // 4b. Enforce AF_INET/AF_INET6 + SOCK_STREAM/SOCK_DGRAM socket guard on NetworkClient.
    if profile == SandboxProfile::NetworkClient {
        emit_network_socket_guard(&mut insns);
    }

    // 5. Chunked allowlist jumps (max 200 per chunk so `jt: u8` never overflows).
    const CHUNK_MAX: usize = 200;
    let total_chunks = allow.len().div_ceil(CHUNK_MAX);
    for (ci, chunk) in allow.chunks(CHUNK_MAX).enumerate() {
        let is_last = ci + 1 == total_chunks;
        let k = chunk.len();
        for (i, &nr) in chunk.iter().enumerate() {
            let jump_to_allow = (k - i) as u8;
            insns.push(SockFilter::new(BPF_JMP_JEQ_K, jump_to_allow, 0, nr));
        }
        if is_last {
            insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
        } else {
            insns.push(SockFilter::new(BPF_JMP_JA, 0, 0, 1));
        }
        insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
    }

    insns
}

/// Encode the generated Seccomp-BPF program as raw little-endian bytes suitable
/// for `Sys::seccomp_apply_filter`.
pub fn build_seccomp_bpf(profile: SandboxProfile) -> Vec<u8> {
    let insns = build_seccomp_instructions(profile);
    let mut bytes = Vec::with_capacity(insns.len() * 8);
    for insn in insns {
        insn.push_le_bytes(&mut bytes);
    }
    bytes
}

/// Deterministic classic BPF evaluator for verifying generated seccomp filters
/// against synthetic `struct seccomp_data` records.
pub fn eval_seccomp_bpf(insns: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&nr.to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    for (i, &arg) in args.iter().enumerate() {
        let off = 16 + i * 8;
        data[off..off + 8].copy_from_slice(&arg.to_le_bytes());
    }

    let mut acc: u32 = 0;
    let mut pc: usize = 0;
    let mut steps = 0usize;
    while pc < insns.len() && steps <= insns.len() + 8 {
        steps += 1;
        let insn = insns[pc];
        match insn.code {
            BPF_LD_W_ABS => {
                let off = insn.k as usize;
                assert!(off + 4 <= data.len(), "BPF load out of bounds: {off}");
                acc = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
                pc += 1;
            }
            BPF_JMP_JA => {
                pc = pc + 1 + insn.k as usize;
            }
            BPF_JMP_JEQ_K => {
                let delta = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                pc = pc + 1 + delta;
            }
            BPF_JMP_JGE_K => {
                let delta = if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                pc = pc + 1 + delta;
            }
            BPF_JMP_JSET_K => {
                let delta = if (acc & insn.k) != 0 { insn.jt } else { insn.jf } as usize;
                pc = pc + 1 + delta;
            }
            BPF_RET_K => return insn.k,
            other => panic!("unexpected BPF opcode {other:#x} at pc={pc}"),
        }
    }
    panic!("BPF program terminated without RET");
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYS_READ: u32 = 0;
    const SYS_WRITE: u32 = 1;
    const SYS_CONNECT: u32 = 42;
    const SYS_ACCEPT: u32 = 43;
    const SYS_LISTEN: u32 = 50;
    const SYS_FORK: u32 = 57;
    const SYS_EXECVE: u32 = 59;
    const SYS_PTRACE: u32 = 101;
    const SYS_MOUNT: u32 = 165;
    const SYS_UMOUNT2: u32 = 166;
    const SYS_SWAPON: u32 = 167;
    const SYS_REBOOT: u32 = 169;
    const SYS_INIT_MODULE: u32 = 175;
    const SYS_EXIT_GROUP: u32 = 231;
    const SYS_UNLINKAT: u32 = 263;
    const SYS_UNSHARE: u32 = 272;
    const SYS_ACCEPT4: u32 = 288;
    const SYS_BPF: u32 = 321;

    const O_RDONLY: u64 = 0;
    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;
    const O_CREAT: u64 = 0x40;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    const O_CLOEXEC: u64 = 0x80000;
    const O_DIRECTORY: u64 = 0x10000;
    const O_TMPFILE: u64 = 0x410000;

    const TCGETS: u64 = 0x5401;
    const TCSETSW: u64 = 0x5403;
    const TIOCSTI: u64 = 0x5412;
    const BLKGETSIZE64: u64 = 0x8008_1272;
    const BLKDISCARD: u64 = 0x1277;
    const BLKRRPART: u64 = 0x125F;
    const BLKROSET: u64 = 0x125D;
    const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;

    #[test]
    fn all_profiles_reject_non_x86_64_arch_and_x32_syscalls() {
        let all_profiles = [
            SandboxProfile::PureFilter,
            SandboxProfile::FilesystemReader,
            SandboxProfile::TerminalReader,
            SandboxProfile::FilesystemWriter,
            SandboxProfile::NetworkClient,
            SandboxProfile::BuildTool,
            SandboxProfile::ArchiveToolNoChild,
            SandboxProfile::ArchiveToolWithChild,
            SandboxProfile::ProcessInspector,
            SandboxProfile::BlockInspector,
            SandboxProfile::BlockMutator,
            SandboxProfile::MountAdmin,
        ];
        for profile in all_profiles {
            let insns = build_seccomp_instructions(profile);
            assert!(insns.len() < 4096);
            let bytes = build_seccomp_bpf(profile);
            assert_eq!(bytes.len(), insns.len() * 8);

            assert_eq!(
                eval_seccomp_bpf(&insns, 0x4000_0003, SYS_READ, [0; 6]),
                SECCOMP_RET_KILL_THREAD,
                "profile {profile:?} must reject i386 arch"
            );
            assert_eq!(
                eval_seccomp_bpf(&insns, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | SYS_READ, [0; 6]),
                SECCOMP_RET_ERRNO_EPERM,
                "profile {profile:?} must reject x32 bit"
            );
            for forbidden in [SYS_PTRACE, SYS_INIT_MODULE, SYS_REBOOT, SYS_BPF] {
                assert_eq!(
                    eval_seccomp_bpf(&insns, AUDIT_ARCH_X86_64, forbidden, [0; 6]),
                    SECCOMP_RET_ERRNO_EPERM,
                    "profile {profile:?} must block syscall {forbidden}"
                );
            }
            for required in [SYS_READ, SYS_WRITE, SYS_EXIT_GROUP] {
                assert_eq!(
                    eval_seccomp_bpf(&insns, AUDIT_ARCH_X86_64, required, [0; 6]),
                    SECCOMP_RET_ALLOW
                );
            }
        }
    }

    #[test]
    fn effect_classes_enforce_strict_positive_and_negative_boundaries() {
        // PureFilter: allows read/write/TCGETS, blocks openat/unlinkat/socket/execve/mount/TIOCSTI.
        let pf = build_seccomp_instructions(SandboxProfile::PureFilter);
        assert_eq!(eval_seccomp_bpf(&pf, AUDIT_ARCH_X86_64, SYS_IOCTL, [1, TCGETS, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&pf, AUDIT_ARCH_X86_64, SYS_IOCTL, [0, TIOCSTI, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        for denied in [SYS_OPENAT, SYS_UNLINKAT, SYS_SOCKET, SYS_CONNECT, SYS_FORK, SYS_EXECVE, SYS_MOUNT, SYS_SWAPON] {
            assert_eq!(eval_seccomp_bpf(&pf, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // N77: FilesystemReader allows ONLY read-only openat & read-only ioctls; blocks write opens & dangerous ioctls!
        let fsr = build_seccomp_instructions(SandboxProfile::FilesystemReader);
        assert_eq!(eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, SYS_OPENAT, [0, 0, O_RDONLY | O_CLOEXEC | O_DIRECTORY, 0, 0, 0]), SECCOMP_RET_ALLOW);
        for bad_flags in [O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND, O_TMPFILE, O_WRONLY | O_CREAT] {
            assert_eq!(
                eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, SYS_OPENAT, [0, 0, bad_flags, 0, 0, 0]),
                SECCOMP_RET_ERRNO_EPERM,
                "FilesystemReader must deny openat with flags {bad_flags:#x}"
            );
        }
        assert_eq!(eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, SYS_OPENAT2, [0; 6]), SECCOMP_RET_ERRNO_ENOSYS);
        assert_eq!(eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, SYS_IOCTL, [3, FS_IOC_GETFLAGS, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        for bad_ioctl in [TIOCSTI, FS_IOC_SETFLAGS, BLKDISCARD, BLKRRPART, BLKROSET] {
            assert_eq!(
                eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, SYS_IOCTL, [3, bad_ioctl, 0, 0, 0, 0]),
                SECCOMP_RET_ERRNO_EPERM,
                "FilesystemReader must deny ioctl {bad_ioctl:#x}"
            );
        }
        for denied in [SYS_UNLINKAT, SYS_SOCKET, SYS_FORK, SYS_EXECVE, SYS_MOUNT, SYS_UNSHARE] {
            assert_eq!(eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // N77: TerminalReader allows TTY tcsets/winsz, denies TIOCSTI, BLKDISCARD, unlinkat, socket, execve!
        let tr = build_seccomp_instructions(SandboxProfile::TerminalReader);
        assert_eq!(eval_seccomp_bpf(&tr, AUDIT_ARCH_X86_64, SYS_IOCTL, [0, TCSETSW, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&tr, AUDIT_ARCH_X86_64, SYS_IOCTL, [0, TIOCSTI, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&tr, AUDIT_ARCH_X86_64, SYS_IOCTL, [3, BLKDISCARD, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        for denied in [SYS_UNLINKAT, SYS_SOCKET, SYS_EXECVE, SYS_MOUNT] {
            assert_eq!(eval_seccomp_bpf(&tr, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // N77: BlockInspector allows read-only openat & BLKGETSIZE64, blocks O_RDWR & destructive block ioctls!
        let bi = build_seccomp_instructions(SandboxProfile::BlockInspector);
        assert_eq!(eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, SYS_OPENAT, [0, 0, O_RDONLY | O_CLOEXEC, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, SYS_OPENAT, [0, 0, O_RDWR, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, SYS_OPENAT2, [0; 6]), SECCOMP_RET_ERRNO_ENOSYS);
        assert_eq!(eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, SYS_IOCTL, [3, BLKGETSIZE64, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        for bad_blk_ioctl in [BLKDISCARD, BLKRRPART, BLKROSET, TIOCSTI] {
            assert_eq!(
                eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, SYS_IOCTL, [3, bad_blk_ioctl, 0, 0, 0, 0]),
                SECCOMP_RET_ERRNO_EPERM,
                "BlockInspector must deny destructive ioctl {bad_blk_ioctl:#x}"
            );
        }
        for denied in [SYS_UNLINKAT, SYS_SWAPON, SYS_MOUNT, SYS_SOCKET, SYS_EXECVE] {
            assert_eq!(eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // FilesystemWriter & ArchiveToolNoChild: allow openat(O_WRONLY)/unlinkat, block socket/execve/mount.
        for prof in [SandboxProfile::FilesystemWriter, SandboxProfile::ArchiveToolNoChild] {
            let fsw = build_seccomp_instructions(prof);
            assert_eq!(eval_seccomp_bpf(&fsw, AUDIT_ARCH_X86_64, SYS_OPENAT, [0, 0, O_WRONLY | O_CREAT, 0, 0, 0]), SECCOMP_RET_ALLOW);
            assert_eq!(eval_seccomp_bpf(&fsw, AUDIT_ARCH_X86_64, SYS_UNLINKAT, [0; 6]), SECCOMP_RET_ALLOW);
            for denied in [SYS_SOCKET, SYS_FORK, SYS_EXECVE, SYS_MOUNT, SYS_UMOUNT2, SYS_UNSHARE] {
                assert_eq!(eval_seccomp_bpf(&fsw, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
            }
        }

        // ArchiveToolWithChild (tar) & BuildTool (install/sed/split/sort): allow execve + arch_prctl, still block socket/mount!
        for prof in [SandboxProfile::ArchiveToolWithChild, SandboxProfile::BuildTool] {
            let p = build_seccomp_instructions(prof);
            assert_eq!(eval_seccomp_bpf(&p, AUDIT_ARCH_X86_64, SYS_EXECVE, [0; 6]), SECCOMP_RET_ALLOW);
            assert_eq!(eval_seccomp_bpf(&p, AUDIT_ARCH_X86_64, 158 /* arch_prctl */, [0; 6]), SECCOMP_RET_ALLOW);
            for denied in [SYS_SOCKET, SYS_CONNECT, SYS_MOUNT, SYS_UMOUNT2, SYS_UNSHARE] {
                assert_eq!(eval_seccomp_bpf(&p, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
            }
        }

        // BlockMutator: allows swapon/ioctl/unlinkat, blocks mount/socket/execve/unshare.
        let bm = build_seccomp_instructions(SandboxProfile::BlockMutator);
        assert_eq!(eval_seccomp_bpf(&bm, AUDIT_ARCH_X86_64, SYS_SWAPON, [0; 6]), SECCOMP_RET_ALLOW);
        for denied in [SYS_MOUNT, SYS_UMOUNT2, SYS_SOCKET, SYS_EXECVE, SYS_UNSHARE] {
            assert_eq!(eval_seccomp_bpf(&bm, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // MountAdmin: allows mount/umount2/unshare, still blocks socket/ptrace/init_module/bpf.
        let ma = build_seccomp_instructions(SandboxProfile::MountAdmin);
        assert_eq!(eval_seccomp_bpf(&ma, AUDIT_ARCH_X86_64, SYS_MOUNT, [0; 6]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&ma, AUDIT_ARCH_X86_64, SYS_UMOUNT2, [0; 6]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&ma, AUDIT_ARCH_X86_64, SYS_UNSHARE, [0; 6]), SECCOMP_RET_ALLOW);
        for denied in [SYS_SOCKET, SYS_CONNECT, SYS_PTRACE, SYS_INIT_MODULE, SYS_BPF] {
            assert_eq!(eval_seccomp_bpf(&ma, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // NetworkClient (curl/wget): allows AF_INET/AF_INET6 STREAM(TCP/0) & DGRAM(UDP/0) + connect/sendto/recvfrom,
        // blocks AF_UNIX/AF_NETLINK/AF_PACKET/SOCK_RAW, IPPROTO_ICMP/ICMPV6/SCTP/DCCP/L2TP, upper-32-bit smuggling,
        // listen/accept/accept4, execve/fork, mount, TIOCSTI!
        let nc = build_seccomp_instructions(SandboxProfile::NetworkClient);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2, 1 | 0x80000, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2, 1 | 0x80000, 6 /* IPPROTO_TCP */, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [10, 2 | 0x80000, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [10, 2 | 0x80800, 17 /* IPPROTO_UDP */, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_CONNECT, [0; 6]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [1 /* AF_UNIX */, 1, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [16 /* AF_NETLINK */, 2, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [17 /* AF_PACKET */, 3, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2 /* AF_INET */, 3 /* SOCK_RAW */, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        // Block unprivileged ping sockets & exotic kernel transport protocols!
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2, 2, 1 /* IPPROTO_ICMP */, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [10, 2, 58 /* IPPROTO_ICMPV6 */, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2, 1, 132 /* IPPROTO_SCTP */, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2, 1, 17 /* TCP stream w/ UDP proto */, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2, 2, 6 /* UDP dgram w/ TCP proto */, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_SOCKET, [2 | (1u64 << 32), 1, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, SYS_IOCTL, [0, TIOCSTI, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM);
        for denied in [SYS_LISTEN, SYS_ACCEPT, SYS_ACCEPT4, SYS_FORK, SYS_EXECVE, SYS_MOUNT, SYS_UMOUNT2, SYS_UNSHARE, SYS_PTRACE, SYS_BPF] {
            assert_eq!(eval_seccomp_bpf(&nc, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }
    }
}
