//! Linux ABI for the short-lived generator process.
use super::{Fd, failure};
use alloc::{string::String, vec};
use core::mem::size_of;
use libc::{sock_filter, sock_fprog};

const WRITE: u64 = 1 << 1;
const MAKE_REG: u64 = 1 << 8;
const TRUNCATE: u64 = 1 << 14;

#[repr(C, packed)]
struct PathBeneath {
    access: u64,
    parent: i32,
}

/// Landlock ABI 3 covers truncation. Only the pinned directories holding the
/// requested outputs acquire file creation and write access.
pub(super) fn confine(dirs: &[Fd]) -> Result<(), String> {
    let handled = (TRUNCATE << 1) - 1;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &handled,
            size_of::<u64>(),
            0,
        )
    };
    if fd < 0 {
        return Err(failure("landlock_create_ruleset"));
    }
    let rules = Fd(fd as i32);
    for dir in dirs {
        let rule = PathBeneath {
            access: WRITE | MAKE_REG | TRUNCATE,
            parent: dir.0,
        };
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.0, 1, &rule, 0) } != 0 {
            return Err(failure("landlock_add_rule"));
        }
    }
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.0, 0) } != 0 {
        return Err(failure("landlock_restrict_self"));
    }
    drop(rules);
    filter(dirs)
}

fn ins(code: u16, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

fn filter(dirs: &[Fd]) -> Result<(), String> {
    // seccomp_data has nr at 0, arch at 4 and six 64-bit args at 16.
    const LOAD: u16 = 0x20;
    const EQUAL: u16 = 0x15;
    const RET: u16 = 0x06;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    let mut code = vec![
        ins(LOAD, 0, 0, 4),
        ins(EQUAL, 1, 0, ARCH),
        ins(RET, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        ins(LOAD, 0, 0, 0),
    ];
    let deny = ins(RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let allow = ins(RET, 0, 0, libc::SECCOMP_RET_ALLOW);
    if dirs.is_empty() {
        // Empty output set: inherited stdout/stderr and anonymous allocator mappings only.
        code.extend([
            ins(EQUAL, 0, 5, libc::SYS_write as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 2, 0, 1),
            ins(EQUAL, 1, 0, 2),
            deny,
            allow,
            ins(EQUAL, 0, 4, libc::SYS_mmap as u32),
            ins(LOAD, 0, 0, 40),
            ins(0x45, 1, 0, libc::MAP_ANONYMOUS as u32), // BPF_JSET
            deny,
            allow,
        ]);
    } else {
        for nr in [
            libc::SYS_write,
            libc::SYS_ftruncate,
            libc::SYS_flock,
            libc::SYS_mmap,
        ] {
            code.extend([ins(EQUAL, 0, 1, nr as u32), allow]);
        }
    }
    for nr in [
        libc::SYS_read,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
    ] {
        code.push(ins(EQUAL, 0, 1, nr as u32));
        code.push(ins(RET, 0, 0, libc::SECCOMP_RET_ALLOW));
    }
    // The only path lookup after confinement is openat with the exact
    // write-only flags and a descriptor pinned before reading the grammar.
    code.extend([
        ins(EQUAL, 1, 0, libc::SYS_openat as u32),
        deny,
        ins(LOAD, 0, 0, 32),
        ins(EQUAL, 1, 0, super::OUTPUT_FLAGS as u32),
        deny,
        ins(LOAD, 0, 0, 16),
    ]);
    for dir in dirs {
        code.push(ins(EQUAL, 0, 1, dir.0 as u32));
        code.push(ins(RET, 0, 0, libc::SECCOMP_RET_ALLOW));
    }
    code.push(deny);
    let prog = sock_fprog {
        len: code
            .len()
            .try_into()
            .map_err(|_| "seccomp program too long")?,
        filter: code.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog) } != 0 {
        return Err(failure("seccomp"));
    }
    Ok(())
}

pub(super) fn drop_caps() -> Result<(), String> {
    // Linux capability ABI v3 takes two sets of 32-bit capability masks.
    let header = [0x20080522u32, 0];
    let empty = [0u32; 6];
    if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), empty.as_ptr()) } != 0 {
        return Err(failure("capset"));
    }
    Ok(())
}
