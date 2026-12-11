//! Linux ABI for the short-lived generator process.
use super::{Fd, failure};
use alloc::{string::String, vec};
use core::mem::size_of;
use libc::{sock_filter, sock_fprog};

const WRITE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const MAKE_REG: u64 = 1 << 8;
const TRUNCATE: u64 = 1 << 14;

#[repr(C, packed)]
struct PathBeneath {
    access: u64,
    parent: i32,
}

/// Landlock ABI 3 covers truncation. Only the pinned directories holding the
/// requested outputs acquire file creation and write access.
pub(super) fn confine(
    dirs: &[Fd],
    proc_fds: Option<&Fd>,
    build_root: Option<&Fd>,
) -> Result<(), String> {
    restrict(
        dirs,
        proc_fds,
        build_root,
        None,
        None,
        &[],
        false,
        None,
        false,
    )
}

pub(super) fn for_rewrite(dir: &Fd, member_dir: Option<&Fd>, temp: i32) -> Result<(), String> {
    restrict(
        core::slice::from_ref(dir),
        None,
        member_dir,
        Some(temp),
        None,
        &[],
        false,
        None,
        false,
    )
}

pub(super) fn for_streams(inputs: &[&Fd], root: Option<&Fd>) -> Result<(), String> {
    restrict(
        &[],
        None,
        root,
        None,
        Some(inputs),
        root.map_or(&[], core::slice::from_ref),
        false,
        None,
        false,
    )
}

pub(super) fn for_metadata(dirs: &[Fd], enumerate: bool, audit: Option<i32>) -> Result<(), String> {
    restrict(
        &[],
        None,
        None,
        None,
        Some(&dirs.iter().collect::<alloc::vec::Vec<_>>()),
        dirs,
        enumerate,
        audit,
        false,
    )
}

pub(super) fn for_trees(inputs: &[&Fd], roots: &[Fd]) -> Result<(), String> {
    restrict(&[], None, None, None, Some(inputs), roots, true, None, true)
}

fn ruleset() -> Result<Fd, String> {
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
    Ok(Fd(fd as i32))
}

fn seal(rules: &Fd) -> Result<(), String> {
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.0, 0) } != 0 {
        return Err(failure("landlock_restrict_self"));
    }
    Ok(())
}

/// Only the publication coordinator retains these directory rights. Script
/// parsing and execution occur in a child with a second, empty ruleset.
pub(super) fn edit_directories(dirs: &[Fd]) -> Result<(), String> {
    let rules = ruleset()?;
    for dir in dirs {
        let rule = PathBeneath {
            parent: dir.0,
            access: READ_DIR | READ_FILE | WRITE | MAKE_REG | (1 << 5),
        };
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.0, 1, &rule, 0) } != 0 {
            return Err(failure("confine edit directory"));
        }
    }
    seal(&rules)
}

fn restrict(
    dirs: &[Fd],
    proc_fds: Option<&Fd>,
    build_root: Option<&Fd>,
    temp: Option<i32>,
    inputs: Option<&[&Fd]>,
    lookup_dirs: &[Fd],
    enumerate: bool,
    audit: Option<i32>,
    trees: bool,
) -> Result<(), String> {
    let rules = ruleset()?;
    let read_root = if proc_fds.is_some() && build_root.is_none() {
        let fd = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(failure("pin read root"));
        }
        Some(Fd(fd))
    } else {
        None
    };
    if let Some(root) = build_root.or(read_root.as_ref()) {
        let rule = PathBeneath {
            access: READ_FILE | READ_DIR,
            parent: root.0,
        };
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.0, 1, &rule, 0) } != 0 {
            return Err(failure("landlock_add_read_rule"));
        }
    }
    let files = inputs
        .unwrap_or_default()
        .iter()
        .copied()
        .map(|fd| (fd, READ_FILE));
    let roots = lookup_dirs
        .iter()
        .filter(|_| trees)
        .map(|fd| (fd, READ_FILE | READ_DIR));
    for (input, access) in files.chain(roots) {
        let rule = PathBeneath {
            access,
            parent: input.0,
        };
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.0, 1, &rule, 0) } != 0 {
            return Err(failure("landlock_add_stream_rule"));
        }
    }
    for dir in dirs {
        let rule = PathBeneath {
            access: WRITE | MAKE_REG | TRUNCATE | (if temp.is_some() { 1 << 5 } else { 0 }),
            parent: dir.0,
        };
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.0, 1, &rule, 0) } != 0 {
            return Err(failure("landlock_add_rule"));
        }
    }
    seal(&rules)?;
    drop(rules);
    filter(
        dirs,
        proc_fds,
        proc_fds.is_some() || build_root.is_some(),
        temp,
        inputs.is_some(),
        lookup_dirs,
        enumerate,
        audit,
        trees,
    )
}

fn ins(code: u16, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

fn filter(
    dirs: &[Fd],
    proc_fds: Option<&Fd>,
    allow_input: bool,
    temp: Option<i32>,
    streams: bool,
    lookup_dirs: &[Fd],
    enumerate: bool,
    audit: Option<i32>,
    trees: bool,
) -> Result<(), String> {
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
    if let Some(temp) = temp {
        // renameat must use the pinned directory for both names.
        let dir = dirs[0].0 as u32;
        code.extend([
            ins(EQUAL, 0, 4, libc::SYS_fchmod as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 1, 0, temp as u32),
            deny,
            allow,
            ins(EQUAL, 0, 7, libc::SYS_renameat as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 1, 0, dir),
            deny,
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 1, 0, dir),
            deny,
            allow,
            ins(EQUAL, 0, 4, libc::SYS_unlinkat as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 1, 0, dir),
            deny,
            allow,
        ]);
    }
    if let Some(fd) = proc_fds {
        code.extend([
            ins(EQUAL, 0, 4, libc::SYS_readlinkat as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 1, 0, fd.0 as u32),
            deny,
            allow,
        ]);
    }
    if !lookup_dirs.is_empty() {
        let skip =
            u8::try_from(lookup_dirs.len() + 3).map_err(|_| "too many lookup directories")?;
        for syscall in [
            Some(libc::SYS_openat2),
            (enumerate && !trees).then_some(libc::SYS_getdents64),
        ]
        .into_iter()
        .flatten()
        {
            code.extend([ins(EQUAL, 0, skip, syscall as u32), ins(LOAD, 0, 0, 16)]);
            for (idx, dir) in lookup_dirs.iter().enumerate() {
                code.push(ins(EQUAL, (lookup_dirs.len() - idx) as u8, 0, dir.0 as u32));
            }
            code.extend([deny, allow]);
        }
    }
    if trees {
        // init closed inherited descriptors above stderr. Opening a readable
        // directory now requires Landlock READ_DIR beneath a pinned root.
        code.extend([
            ins(EQUAL, 0, 4, libc::SYS_getdents64 as u32),
            ins(LOAD, 0, 0, 16),
            ins(0x35, 1, 0, 3),
            deny,
            allow,
        ]);
    }
    if streams {
        // Only stdin's shared offset needs restoring after buffered read-ahead.
        code.extend([
            ins(EQUAL, 0, 4, libc::SYS_lseek as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 1, 0, 0),
            deny,
            allow,
        ]);
    }
    if dirs.is_empty() {
        // Without output directories, writes need stdout, stderr, or the pinned audit log.
        let extra = u8::from(audit.is_some());
        code.extend([
            ins(EQUAL, 0, 5 + extra, libc::SYS_write as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 2 + extra, 0, 1),
            ins(EQUAL, 1 + extra, 0, 2),
        ]);
        if let Some(fd) = audit {
            code.push(ins(EQUAL, 1, 0, fd as u32));
        }
        code.extend([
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
            libc::SYS_lseek,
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
    // Generators only open their pinned outputs. Archive construction may
    // additionally open regular inputs read-only after confinement.
    code.extend([ins(EQUAL, 1, 0, libc::SYS_openat as u32), deny]);
    if streams {
        code.extend([
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 0, 1, libc::O_CLOEXEC as u32),
            allow,
        ]);
    }
    if allow_input {
        code.extend([
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 0, 1, super::INPUT_FLAGS as u32),
            allow,
        ]);
    }
    code.push(ins(LOAD, 0, 0, 32));
    if proc_fds.is_some() {
        code.extend([
            ins(EQUAL, 3, 0, super::OUTPUT_FLAGS as u32),
            ins(EQUAL, 2, 0, super::ARCHIVE_FLAGS as u32),
            ins(EQUAL, 1, 0, super::ARCHIVE_CREATE_FLAGS as u32),
            deny,
        ]);
    } else {
        code.extend([ins(EQUAL, 1, 0, super::OUTPUT_FLAGS as u32), deny]);
    }
    code.push(ins(LOAD, 0, 0, 16));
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
