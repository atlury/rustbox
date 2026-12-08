// SPDX-License-Identifier: GPL-3.0-or-later
//! Generated Linux x86_64 Seccomp-BPF and Landlock effect-class profiles
//! (rustbox-security-plan Section 10 / Phase 4).
//!
//! All filters enforce:
//! - strict architecture verification (`AUDIT_ARCH_X86_64`)
//! - explicit x32 compat syscall rejection (`nr & __X32_SYSCALL_BIT != 0`)
//! - default-deny (`SECCOMP_RET_ERRNO | EPERM`)
//! - narrow per-effect-class allowlists with zero hand-maintained raw hex blobs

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
const BPF_RET_K: u16 = 0x06;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

const SECCOMP_DATA_NR_OFF: u32 = 0;
const SECCOMP_DATA_ARCH_OFF: u32 = 4;
const SECCOMP_DATA_ARG1_LO_OFF: u32 = 24;

const TCGETS: u32 = 0x5401;
const TIOCGWINSZ: u32 = 0x5413;

/// Landlock write/mutation access bits (ABI v1..v3).
/// Creating a ruleset handling ONLY these mutation bits with zero path rules
/// permits read-only filesystem traversal while blocking all writes, unlinks,
/// creations, renames, and truncations in the Linux kernel.
pub const LANDLOCK_FS_WRITE_MUTATE_MASK: u64 = (1 << 1) // WRITE_FILE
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

/// Effect-class sandbox profile corresponding 1:1 to `SyscallClass` in the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxProfile {
    PureFilter,
    FilesystemReader,
    FilesystemWriter,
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

const FS_READ_SYSCALLS: &[u32] = &[
    4,   // stat
    6,   // lstat
    16,  // ioctl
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
    257, // openat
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
    437, // openat2
    439, // faccessat2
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

/// Return the sorted, deduplicated x86_64 syscall allowlist for a sandbox profile.
pub fn allowed_syscalls(profile: SandboxProfile) -> Vec<u32> {
    let mut nrs = Vec::new();
    nrs.extend_from_slice(BASE_RUNTIME_SYSCALLS);
    match profile {
        SandboxProfile::PureFilter => {}
        SandboxProfile::FilesystemReader | SandboxProfile::BlockInspector => {
            nrs.extend_from_slice(FS_READ_SYSCALLS);
        }
        SandboxProfile::FilesystemWriter | SandboxProfile::ArchiveToolNoChild => {
            nrs.extend_from_slice(FS_READ_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
        }
        SandboxProfile::ArchiveToolWithChild | SandboxProfile::BuildTool => {
            nrs.extend_from_slice(FS_READ_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
            nrs.extend_from_slice(CHILD_EXEC_SYSCALLS);
        }
        SandboxProfile::ProcessInspector => {
            nrs.extend_from_slice(FS_READ_SYSCALLS);
            nrs.extend_from_slice(PROCESS_INSPECTOR_SYSCALLS);
        }
        SandboxProfile::BlockMutator => {
            nrs.extend_from_slice(FS_READ_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
            nrs.extend_from_slice(BLOCK_MUTATOR_EXTRA_SYSCALLS);
        }
        SandboxProfile::MountAdmin => {
            nrs.extend_from_slice(FS_READ_SYSCALLS);
            nrs.extend_from_slice(FS_WRITE_SYSCALLS);
            nrs.extend_from_slice(CHILD_EXEC_SYSCALLS);
            nrs.extend_from_slice(MOUNT_ADMIN_EXTRA_SYSCALLS);
        }
    }
    nrs.sort_unstable();
    nrs.dedup();
    nrs
}

/// Generate a classic Linux x86_64 Seccomp-BPF filter program as `Vec<SockFilter>`.
pub fn build_seccomp_instructions(profile: SandboxProfile) -> Vec<SockFilter> {
    let allow = allowed_syscalls(profile);
    let mut insns = Vec::with_capacity(allow.len() + 24);

    // 1. Verify architecture == AUDIT_ARCH_X86_64 (kill on arch mismatch).
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH_OFF));
    insns.push(SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_THREAD));

    // 2. Load syscall number and explicitly reject x32 compat bit (>= 0x40000000).
    insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR_OFF));
    insns.push(SockFilter::new(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT));
    insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));

    // 3. PureFilter allows ioctl ONLY for read-only terminal queries (TCGETS / TIOCGWINSZ).
    if profile == SandboxProfile::PureFilter {
        const SYS_IOCTL: u32 = 16;
        insns.push(SockFilter::new(BPF_JMP_JEQ_K, 0, 5, SYS_IOCTL));
        insns.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG1_LO_OFF));
        insns.push(SockFilter::new(BPF_JMP_JEQ_K, 2, 0, TCGETS));
        insns.push(SockFilter::new(BPF_JMP_JEQ_K, 1, 0, TIOCGWINSZ));
        insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
        insns.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
    }

    // 4. Chunked allowlist jumps (max 200 per chunk so `jt: u8` never overflows).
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
    while pc < insns.len() && steps <= insns.len() + 4 {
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
    const SYS_IOCTL: u32 = 16;
    const SYS_SOCKET: u32 = 41;
    const SYS_CONNECT: u32 = 42;
    const SYS_FORK: u32 = 57;
    const SYS_EXECVE: u32 = 59;
    const SYS_PTRACE: u32 = 101;
    const SYS_MOUNT: u32 = 165;
    const SYS_UMOUNT2: u32 = 166;
    const SYS_SWAPON: u32 = 167;
    const SYS_REBOOT: u32 = 169;
    const SYS_INIT_MODULE: u32 = 175;
    const SYS_EXIT_GROUP: u32 = 231;
    const SYS_OPENAT: u32 = 257;
    const SYS_UNLINKAT: u32 = 263;
    const SYS_UNSHARE: u32 = 272;
    const SYS_BPF: u32 = 321;

    #[test]
    fn all_profiles_reject_non_x86_64_arch_and_x32_syscalls() {
        let all_profiles = [
            SandboxProfile::PureFilter,
            SandboxProfile::FilesystemReader,
            SandboxProfile::FilesystemWriter,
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

            // Wrong arch (e.g. AUDIT_ARCH_I386 = 0x40000003) -> KILL.
            assert_eq!(
                eval_seccomp_bpf(&insns, 0x4000_0003, SYS_READ, [0; 6]),
                SECCOMP_RET_KILL_THREAD,
                "profile {profile:?} must reject i386 arch"
            );
            // x32 compat syscall (0x40000000 | read) -> EPERM.
            assert_eq!(
                eval_seccomp_bpf(&insns, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | SYS_READ, [0; 6]),
                SECCOMP_RET_ERRNO_EPERM,
                "profile {profile:?} must reject x32 bit"
            );
            // Universal forbidden kernel-compromise syscalls -> EPERM across ALL profiles!
            for forbidden in [SYS_PTRACE, SYS_INIT_MODULE, SYS_REBOOT, SYS_BPF] {
                assert_eq!(
                    eval_seccomp_bpf(&insns, AUDIT_ARCH_X86_64, forbidden, [0; 6]),
                    SECCOMP_RET_ERRNO_EPERM,
                    "profile {profile:?} must block syscall {forbidden}"
                );
            }
            // Runtime read/write/exit_group -> ALLOW across ALL profiles.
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
        assert_eq!(eval_seccomp_bpf(&pf, AUDIT_ARCH_X86_64, SYS_IOCTL, [1, TCGETS as u64, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval_seccomp_bpf(&pf, AUDIT_ARCH_X86_64, SYS_IOCTL, [0, 0x5412, 0, 0, 0, 0]), SECCOMP_RET_ERRNO_EPERM); // TIOCSTI blocked!
        for denied in [SYS_OPENAT, SYS_UNLINKAT, SYS_SOCKET, SYS_CONNECT, SYS_FORK, SYS_EXECVE, SYS_MOUNT, SYS_SWAPON] {
            assert_eq!(eval_seccomp_bpf(&pf, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // FilesystemReader: allows openat, blocks unlinkat/socket/execve/mount.
        let fsr = build_seccomp_instructions(SandboxProfile::FilesystemReader);
        assert_eq!(eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, SYS_OPENAT, [0; 6]), SECCOMP_RET_ALLOW);
        for denied in [SYS_UNLINKAT, SYS_SOCKET, SYS_FORK, SYS_EXECVE, SYS_MOUNT, SYS_UNSHARE] {
            assert_eq!(eval_seccomp_bpf(&fsr, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // FilesystemWriter & ArchiveToolNoChild: allow openat/unlinkat, block socket/execve/mount.
        for prof in [SandboxProfile::FilesystemWriter, SandboxProfile::ArchiveToolNoChild] {
            let fsw = build_seccomp_instructions(prof);
            assert_eq!(eval_seccomp_bpf(&fsw, AUDIT_ARCH_X86_64, SYS_OPENAT, [0; 6]), SECCOMP_RET_ALLOW);
            assert_eq!(eval_seccomp_bpf(&fsw, AUDIT_ARCH_X86_64, SYS_UNLINKAT, [0; 6]), SECCOMP_RET_ALLOW);
            for denied in [SYS_SOCKET, SYS_FORK, SYS_EXECVE, SYS_MOUNT, SYS_UMOUNT2, SYS_UNSHARE] {
                assert_eq!(eval_seccomp_bpf(&fsw, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
            }
        }

        // ArchiveToolWithChild (tar): allows execve for compressor child, still blocks socket/mount/unshare!
        let tar = build_seccomp_instructions(SandboxProfile::ArchiveToolWithChild);
        assert_eq!(eval_seccomp_bpf(&tar, AUDIT_ARCH_X86_64, SYS_EXECVE, [0; 6]), SECCOMP_RET_ALLOW);
        for denied in [SYS_SOCKET, SYS_CONNECT, SYS_MOUNT, SYS_UMOUNT2, SYS_UNSHARE] {
            assert_eq!(eval_seccomp_bpf(&tar, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
        }

        // BlockInspector: allows openat/ioctl, blocks unlinkat/swapon/mount/socket/execve.
        let bi = build_seccomp_instructions(SandboxProfile::BlockInspector);
        assert_eq!(eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, SYS_OPENAT, [0; 6]), SECCOMP_RET_ALLOW);
        for denied in [SYS_UNLINKAT, SYS_SWAPON, SYS_MOUNT, SYS_SOCKET, SYS_EXECVE] {
            assert_eq!(eval_seccomp_bpf(&bi, AUDIT_ARCH_X86_64, denied, [0; 6]), SECCOMP_RET_ERRNO_EPERM);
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
    }
}
