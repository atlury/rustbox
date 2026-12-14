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

pub(super) fn for_files(
    job: super::primitives::Job,
    src: &[&Fd],
    dst: &[&Fd],
    reads: &[&Fd],
    proc_fd: i32,
) -> Result<(), String> {
    use super::primitives::Job;
    let rules = ruleset()?;
    let add = |f: &Fd, access: u64| -> Result<(), String> {
        if access == 0 {
            return Ok(());
        }
        let rule = PathBeneath {
            parent: f.0,
            access,
        };
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.0, 1, &rule, 0) } < 0 {
            Err(failure("confine file operand"))
        } else {
            Ok(())
        }
    };
    const REFER: u64 = 1 << 13;
    const REMOVE: u64 = (1 << 4) | (1 << 5);
    for f in reads {
        let dir = super::stat(f.0)?.st_mode & libc::S_IFMT == libc::S_IFDIR;
        add(f, READ_FILE | if dir { READ_DIR } else { 0 })?;
    }
    for f in src {
        add(
            f,
            match job {
                Job::Move => REFER | REMOVE,
                Job::Link | Job::Copy => REFER,
                Job::Install | Job::Compress | Job::Extract | Job::Inspect | Job::Insert | Job::Unload => 0,
            },
        )?;
    }
    for f in dst {
        let access = match job {
            Job::Inspect | Job::Insert | Job::Unload => return Err("read-only job has outputs".into()),
            Job::Link => REFER | REMOVE | MAKE_REG | (1 << 12) | READ_DIR,
            Job::Install | Job::Compress => {
                READ_DIR | READ_FILE | WRITE | MAKE_REG | TRUNCATE | REMOVE | (1 << 7) | REFER
            }
            Job::Extract => READ_DIR | READ_FILE | WRITE | MAKE_REG | REMOVE | (1 << 7) | (1 << 12) | REFER,
            Job::Copy | Job::Move => ((TRUNCATE << 1) - 1) & !1,
        };
        add(f, access)?;
    }
    seal(&rules)?;
    drop(rules);
    let roots = src
        .iter()
        .chain(dst)
        .chain(reads)
        .copied()
        .collect::<alloc::vec::Vec<_>>();
    filter(
        &[],
        None,
        false,
        None,
        true,
        &[],
        false,
        Some(ExtraIo::Files(job, proc_fd)),
        false,
        &roots,
    )
}
pub(super) fn for_attributes(op: super::primitives::AttrOp) -> Result<(), String> {
    for_simple(ExtraIo::Attrs(op))
}
pub(super) fn for_removal(parents: &[&Fd], trees: &[Fd]) -> Result<(), String> {
    restrict(
        &[],
        None,
        None,
        None,
        Some(parents),
        trees,
        false,
        Some(ExtraIo::Remove),
        true,
    )
}
pub(super) fn for_listing(dirs: &[&Fd], slot: Option<i32>, search:bool) -> Result<(), String> {
    restrict(
        &[],
        None,
        None,
        None,
        Some(dirs),
        &[],
        false,
        Some(ExtraIo::Listing(slot,search)),
        false,
    )
}
pub(super) fn for_wipe(dirs:&[&Fd],files:&[i32],remove:bool)->Result<(),String>{
    restrict(&[],None,None,None,Some(dirs),&[],false,Some(ExtraIo::Wipe{files,remove}),false)
}
pub(super) fn for_pager(inputs:&[&Fd],tty:i32)->Result<(),String>{
    restrict(&[],None,None,None,Some(inputs),&[],false,Some(ExtraIo::Terminal(tty,true)),false)
}
pub(super) fn for_terminal(fd:i32,changing:bool)->Result<(),String>{for_simple(ExtraIo::Terminal(fd,changing))}
pub(super) fn for_resize(parents: &[&Fd], write:bool, entropy:bool, reads:&[&Fd]) -> Result<(), String> {
    restrict(
        &[],
        None,
        None,
        None,
        Some(parents),
        &[],
        false,
        Some(ExtraIo::Resize{write,entropy,reads}),
        false,
    )
}
pub(super) fn for_touch(op: super::primitives::AttrOp, parents: &[&Fd]) -> Result<(), String> {
    restrict(
        &[],
        None,
        None,
        None,
        Some(parents),
        &[],
        false,
        Some(ExtraIo::Attrs(op)),
        false,
    )
}
pub(super) fn for_entries(op: super::primitives::EntryOp, dirs: &[&Fd]) -> Result<(), String> {
    restrict(
        &[],
        None,
        None,
        None,
        Some(dirs),
        &[],
        false,
        Some(ExtraIo::Entries(op)),
        false,
    )
}
pub(super) fn for_split(dir: &Fd, proc_fd: i32, cleanup: bool) -> Result<(), String> {
    restrict(
        core::slice::from_ref(dir),
        None,
        None,
        None,
        None,
        &[],
        false,
        Some(ExtraIo::Pieces(proc_fd,cleanup)),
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

pub(super) fn for_samples(inputs: &[&Fd]) -> Result<(), String> {
    restrict(&[], None, None, None, Some(inputs), &[], false,
        Some(ExtraIo::Process(super::primitives::Access::Sleep)), false)
}
pub(super) fn for_streams(inputs: &[&Fd], root: Option<&Fd>) -> Result<(), String> {
    generator_streams(inputs, root, None)
}

pub(super) fn generator_streams(
    inputs: &[&Fd],
    root: Option<&Fd>,
    sink: Option<i32>,
) -> Result<(), String> {
    restrict(
        &[],
        None,
        root,
        None,
        Some(inputs),
        root.map_or(&[], core::slice::from_ref),
        false,
        sink.map(ExtraIo::Audit),
        false,
    )
}

pub(super) fn for_timeout(child: i32, monitor: i32, group: bool) -> Result<(), String> {
    for_simple(ExtraIo::Timeout { child, monitor, group })
}
pub(super) fn for_resolver(fds:[i32;6])->Result<(),String> {
    for_simple(ExtraIo::Resolver(fds, false))
}
pub(super) fn for_peer(fd: i32) -> Result<(), String> {
    for_simple(ExtraIo::Resolver([fd, -1, -1, -1, -1, -1], true))
}
pub(super) fn for_sessions(inputs: &[&Fd]) -> Result<(), String> {
    restrict(&[], None, None, None, Some(inputs), &[], false, Some(ExtraIo::Sessions), false)
}
pub(super) fn for_paths() -> Result<(), String> {
    for_simple(ExtraIo::Paths)
}
pub(super) fn for_predicate() -> Result<(), String> {
    for_simple(ExtraIo::Predicate)
}
pub(super) fn for_process(access: super::primitives::Access) -> Result<(), String> {
    use super::primitives::Access;
    if matches!(access, Access::Mount | Access::Unmount | Access::UnmountReadOnly | Access::SwapOn | Access::SwapOff) {
        // Mount operations change the namespace itself. No file opens are
        // needed after loading the table. Allow only the selected operation.
        return filter(&[], None, false, None, false, &[], false, Some(ExtraIo::Process(access)), false, &[]);
    }
    for_simple(ExtraIo::Process(access))
}
pub(super) fn for_disks(fds: &[i32]) -> Result<(), String> {
    if fds.len() > 128 { return Err("too many disks".into()); }
    for_simple(ExtraIo::Disks(fds))
}
pub(super) fn for_volume(fd:i32,request:u32)->Result<(),String>{
    for_simple(ExtraIo::Volume(fd,request))
}
pub(super) fn for_allocate(fd:i32,mode:u8)->Result<(),String>{
    for_simple(ExtraIo::Allocate(fd,mode))
}
pub(super) fn for_disk_write(fd: i32) -> Result<(), String> {
    for_simple(ExtraIo::DiskWrite(fd))
}
pub(super) fn for_priority() -> Result<(),String> { for_simple(ExtraIo::Priority) }
fn for_simple(extra: ExtraIo) -> Result<(), String> {
    restrict(
        &[],
        None,
        None,
        None,
        Some(&[]),
        &[],
        false,
        Some(extra),
        false,
    )
}

pub(super) fn for_relabel(dir: &Fd, source:i32, temp:i32) -> Result<(), String> {
    restrict(core::slice::from_ref(dir), None, None, Some(temp), Some(&[]), &[], false,
             Some(ExtraIo::Relabel(source)), false)
}

pub(super) fn for_sort(inputs: &[&Fd], files: Option<&[Fd; 2]>, dir: Option<&Fd>, temp: Option<i32>) -> Result<(), String> {
    restrict(
        dir.map_or(&[], core::slice::from_ref), None, None, temp, Some(inputs), &[], false,
        files.map(|f| ExtraIo::Sort([f[0].0, f[1].0])), false,
    )
}

#[derive(Clone, Copy)]
enum ExtraIo<'a> {
    Listing(Option<i32>,bool),
    Resize{write:bool,entropy:bool,reads:&'a [&'a Fd]},
    Wipe{files:&'a [i32],remove:bool},
    Terminal(i32,bool),
    Files(super::primitives::Job, i32),
    Remove,
    Attrs(super::primitives::AttrOp),
    Entries(super::primitives::EntryOp),
    Pieces(i32,bool),
    Process(super::primitives::Access),
    Predicate,
    Timeout { child: i32, monitor: i32, group: bool },
    Sessions,
    Resolver([i32;6], bool),
    Paths,
    Audit(i32),
    Sort([i32; 2]),
    Relabel(i32),
    Disks(&'a [i32]),
    Allocate(i32,u8),
    DiskWrite(i32),
    Volume(i32,u32),
    TaskSignal(i32),
    Priority,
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
        audit.map(ExtraIo::Audit),
        false,
    )
}

pub(super) fn for_task_signal(root: &Fd, signal: i32) -> Result<(), String> {
    restrict(&[], None, None, None, Some(&[]), core::slice::from_ref(root), true, Some(ExtraIo::TaskSignal(signal)), true)
}

pub(super) fn for_proc_sample(root: &Fd) -> Result<(), String> {
    restrict(&[], None, None, None, Some(&[]), core::slice::from_ref(root), true,
        Some(ExtraIo::Process(super::primitives::Access::Sleep)), true)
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
    edit_tree(dirs, |_| false)
}

pub(super) fn edit_tree(dirs: &[Fd], mkdir: impl Fn(usize) -> bool) -> Result<(), String> {
    let rules = ruleset()?;
    for (i, dir) in dirs.iter().enumerate() {
        let directory_ops = if mkdir(i) { (1 << 7) | (1 << 4) } else { 0 };
        let rule = PathBeneath {
            parent: dir.0,
            access: READ_DIR | READ_FILE | WRITE | MAKE_REG | (1 << 5) | directory_ops,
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
    extra_io: Option<ExtraIo<'_>>,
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
    let files = inputs.unwrap_or_default().iter().copied().map(|fd| {
        (
            fd,
            match extra_io {
                Some(ExtraIo::Wipe{..}) => MAKE_REG | (1 << 5),
                Some(ExtraIo::Remove) => (1 << 4) | (1 << 5),
                Some(ExtraIo::Listing(..)) => READ_DIR,
                Some(ExtraIo::Resize{..}) => MAKE_REG | WRITE | TRUNCATE,
                Some(ExtraIo::Attrs(super::primitives::AttrOp::Touch(_))) => MAKE_REG | WRITE,
                Some(ExtraIo::Entries(op)) => {
                    use super::primitives::EntryOp::*;
                    match op {
                        MakeDir => 1 << 7,
                        Fifo => 1 << 10,
                        BlockNode => 1 << 11,
                        CharNode => 1 << 6,
                        RemoveDir => READ_DIR | (1 << 4),
                        TempDir => (1 << 7) | (1 << 4),
                        TempFile => MAKE_REG | WRITE | (1 << 5),
                        TempName => 0,
                    }
                }
                _ => READ_FILE,
            },
        )
    });
    let roots = lookup_dirs.iter().filter(|_| trees).map(|fd| {
        (
            fd,
            if matches!(extra_io, Some(ExtraIo::Remove)) {
                READ_DIR | (1 << 4) | (1 << 5)
            } else {
                READ_FILE | READ_DIR
            },
        )
    });
    let reads=match extra_io {Some(ExtraIo::Resize{reads,..})=>reads,_=>&[][..]};
    for (input, access) in files.chain(roots).chain(reads.iter().map(|&fd|(fd,READ_FILE))) {
        if access == 0 {
            continue;
        }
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
            access: WRITE | MAKE_REG | TRUNCATE | (if temp.is_some() || matches!(extra_io, Some(ExtraIo::Pieces(_,true))) { 1 << 5 } else { 0 }),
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
        extra_io,
        trees,
        inputs.unwrap_or_default(),
    )
}

fn ins(code: u16, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

const BPF_LOAD: u16 = 0x20;
const BPF_EQUAL: u16 = 0x15;
const BPF_JGE: u16 = 0x35;
const BPF_JSET: u16 = 0x45;
const BPF_JA: u16 = 0x05;
const BPF_RET: u16 = 0x06;

/// Emit `if nr == syscall { if mem[offset] in vals { allow } else { deny } }`,
/// preserving accumulator `A = nr` on syscall mismatch.
fn emit_arg_in(
    code: &mut alloc::vec::Vec<sock_filter>,
    syscall: libc::c_long,
    offset: u32,
    vals: &[u32],
) -> Result<(), String> {
    let deny = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let allow = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ALLOW);
    if vals.is_empty() {
        code.extend([ins(BPF_EQUAL, 0, 1, syscall as u32), deny]);
        return Ok(());
    }
    let skip = u8::try_from(vals.len() + 3).map_err(|_| "seccomp argument set too large")?;
    code.extend([
        ins(BPF_EQUAL, 0, skip, syscall as u32),
        ins(BPF_LOAD, 0, 0, offset),
    ]);
    for (idx, &val) in vals.iter().enumerate() {
        code.push(ins(BPF_EQUAL, (vals.len() - idx) as u8, 0, val));
    }
    code.extend([deny, allow]);
    Ok(())
}

/// Emit `if nr == syscall { if mem[offset] == val { allow } else { deny } }`.
fn emit_arg_eq(
    code: &mut alloc::vec::Vec<sock_filter>,
    syscall: libc::c_long,
    offset: u32,
    val: u32,
) {
    let deny = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let allow = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ALLOW);
    code.extend([
        ins(BPF_EQUAL, 0, 4, syscall as u32),
        ins(BPF_LOAD, 0, 0, offset),
        ins(BPF_EQUAL, 1, 0, val),
        deny,
        allow,
    ]);
}

/// Emit `if nr == syscall { if mem[off1] == val1 && mem[off2] == val2 { allow } else { deny } }`.
fn emit_arg2_eq(
    code: &mut alloc::vec::Vec<sock_filter>,
    syscall: libc::c_long,
    (off1, val1): (u32, u32),
    (off2, val2): (u32, u32),
) {
    let deny = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let allow = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ALLOW);
    code.extend([
        ins(BPF_EQUAL, 0, 6, syscall as u32),
        ins(BPF_LOAD, 0, 0, off1),
        ins(BPF_EQUAL, 0, 2, val1),
        ins(BPF_LOAD, 0, 0, off2),
        ins(BPF_EQUAL, 1, 0, val2),
        deny,
        allow,
    ]);
}

/// Emit `if nr == syscall { if (mem[16] as u32) >= min_fd { allow } else { deny } }`.
fn emit_fd_min(code: &mut alloc::vec::Vec<sock_filter>, syscall: libc::c_long, min_fd: u32) {
    let deny = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let allow = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ALLOW);
    code.extend([
        ins(BPF_EQUAL, 0, 4, syscall as u32),
        ins(BPF_LOAD, 0, 0, 16),
        ins(BPF_JGE, 1, 0, min_fd),
        deny,
        allow,
    ]);
}

enum BpfBstOp {
    JeqAllow { k: u32, jf_miss: bool },
    JgeRight { k: u32, right_idx: usize },
}

fn build_allow_bst(nrs: &[u32], ops: &mut alloc::vec::Vec<BpfBstOp>) {
    match nrs.len() {
        0 => {}
        1 => ops.push(BpfBstOp::JeqAllow {
            k: nrs[0],
            jf_miss: true,
        }),
        2 => {
            ops.push(BpfBstOp::JeqAllow {
                k: nrs[0],
                jf_miss: false,
            });
            ops.push(BpfBstOp::JeqAllow {
                k: nrs[1],
                jf_miss: true,
            });
        }
        len => {
            let mid = len / 2;
            let jge_pos = ops.len();
            ops.push(BpfBstOp::JgeRight {
                k: nrs[mid],
                right_idx: 0,
            });
            build_allow_bst(&nrs[..mid], ops);
            let right_idx = ops.len();
            ops[jge_pos] = BpfBstOp::JgeRight {
                k: nrs[mid],
                right_idx,
            };
            let right = &nrs[mid + 1..];
            ops.push(BpfBstOp::JeqAllow {
                k: nrs[mid],
                jf_miss: right.is_empty(),
            });
            if !right.is_empty() {
                build_allow_bst(right, ops);
            }
        }
    }
}

/// Compile a deduplicated, sorted set of unconditional-allow syscall numbers into
/// an O(log2 K) balanced `BPF_JGE` binary search tree preserving accumulator `A` on miss.
fn emit_allow_tree(
    code: &mut alloc::vec::Vec<sock_filter>,
    allow_nrs: &mut alloc::vec::Vec<u32>,
) -> Result<(), String> {
    const EQUAL: u16 = 0x15;
    const JGE: u16 = 0x35;
    const JA: u16 = 0x05;
    const RET: u16 = 0x06;
    allow_nrs.sort_unstable();
    allow_nrs.dedup();
    if allow_nrs.is_empty() {
        return Ok(());
    }
    if allow_nrs.len() <= 2 {
        for &nr in allow_nrs.iter() {
            code.push(ins(EQUAL, 0, 1, nr));
            code.push(ins(RET, 0, 0, libc::SECCOMP_RET_ALLOW));
        }
        return Ok(());
    }
    let mut ops = alloc::vec::Vec::with_capacity(allow_nrs.len() * 2);
    build_allow_bst(allow_nrs, &mut ops);
    let m = ops.len();
    let miss_idx = m;
    let allow_idx = m + 1;
    if allow_idx > u8::MAX as usize {
        return Err("seccomp allow tree exceeds 8-bit jump span".into());
    }
    for (i, op) in ops.into_iter().enumerate() {
        match op {
            BpfBstOp::JeqAllow { k, jf_miss } => {
                let jt = (allow_idx - (i + 1)) as u8;
                let jf = if jf_miss {
                    (miss_idx - (i + 1)) as u8
                } else {
                    0
                };
                code.push(ins(EQUAL, jt, jf, k));
            }
            BpfBstOp::JgeRight { k, right_idx } => {
                let jt = (right_idx - (i + 1)) as u8;
                code.push(ins(JGE, jt, 0, k));
            }
        }
    }
    code.push(ins(JA, 0, 0, 1));
    code.push(ins(RET, 0, 0, libc::SECCOMP_RET_ALLOW));
    Ok(())
}

fn filter(
    dirs: &[Fd],
    proc_fds: Option<&Fd>,
    allow_input: bool,
    temp: Option<i32>,
    streams: bool,
    lookup_dirs: &[Fd],
    enumerate: bool,
    extra_io: Option<ExtraIo<'_>>,
    trees: bool,
    input_pins: &[&Fd],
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
    let uncond_read = !matches!(extra_io, Some(ExtraIo::Attrs(_)));
    let uncond_write = !dirs.is_empty()
        || matches!(
            extra_io,
            Some(
                ExtraIo::Process(super::primitives::Access::Tee | super::primitives::Access::Dd)
            )
        )
        || matches!(
            extra_io,
            Some(ExtraIo::Files(job, _))
                if !matches!(
                    job,
                    super::primitives::Job::Inspect
                        | super::primitives::Job::Insert
                        | super::primitives::Job::Unload
                        | super::primitives::Job::Link
                )
        );
    // Hoist the top unconditional hot-path syscalls immediately after architecture validation.
    if uncond_read {
        code.extend([ins(EQUAL, 0, 1, libc::SYS_read as u32), allow]);
    }
    if uncond_write {
        code.extend([ins(EQUAL, 0, 1, libc::SYS_write as u32), allow]);
    }
    for hot in [
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_brk,
        libc::SYS_futex,
    ] {
        code.extend([ins(EQUAL, 0, 1, hot as u32), allow]);
    }
    let mut allow_nrs = alloc::vec::Vec::with_capacity(32);
    let has_protected_page = matches!(
        extra_io,
        Some(ExtraIo::Attrs(_) | ExtraIo::Files(..) | ExtraIo::Listing(..))
    );
    if has_protected_page {
        // Reserve the low read-only page used for immutable syscall arguments.
        let empty = super::primitives::attributes::empty_path() as usize;
        for (nr, flag) in [
            (libc::SYS_mmap, libc::MAP_FIXED),
            (libc::SYS_mremap, libc::MREMAP_FIXED),
        ] {
            code.extend([
                ins(EQUAL, 0, 4, nr as u32),
                ins(LOAD, 0, 0, 40),
                ins(BPF_JSET, 0, 1, flag as u32),
                deny,
                ins(LOAD, 0, 0, 0),
            ]);
        }
        for nr in [libc::SYS_munmap, libc::SYS_mremap, libc::SYS_madvise] {
            code.extend([
                ins(EQUAL, 0, 6, nr as u32),
                ins(LOAD, 0, 0, 20),
                ins(0x25, 3, 0, 0),
                ins(LOAD, 0, 0, 16),
                ins(0x25, 1, 0, empty as u32),
                deny,
                allow,
            ]);
        }
    }
    if matches!(extra_io, Some(ExtraIo::Files(..) | ExtraIo::Listing(..))) {
        // Reject alternate resolve flags, absolute lookup roots, and larger open_how extensions.
        let mut sub = vec![
            ins(LOAD, 0, 0, 40),
            ins(EQUAL, 1, 0, size_of::<libc::open_how>() as u32),
            deny,
            ins(LOAD, 0, 0, 36),
            ins(EQUAL, 1, 0, 0),
            deny,
            ins(LOAD, 0, 0, 32),
        ];
        let how = super::primitives::attributes::LOOKUPS;
        for i in 0..how.len() {
            sub.push(ins(
                EQUAL,
                (how.len() - i) as u8,
                0,
                super::primitives::attributes::lookup_arg(i) as usize as u32,
            ));
        }
        sub.extend([deny, ins(LOAD, 0, 0, 16)]);
        for fd in input_pins {
            sub.extend([ins(EQUAL, 0, 1, fd.0 as u32), allow]);
        }
        sub.push(deny);
        code.extend([
            ins(EQUAL, 1, 0, libc::SYS_openat2 as u32),
            ins(BPF_JA, 0, 0, sub.len() as u32),
        ]);
        code.extend(sub);
    }
    if let Some(temp) = temp {
        if let Some(ExtraIo::Relabel(source)) = extra_io {
            emit_arg_eq(&mut code, libc::SYS_fsync, 16, temp as u32);
            emit_arg2_eq(&mut code, libc::SYS_fcntl, (16, source as u32), (24, libc::F_GETLEASE as u32));
        }
        // renameat must use the pinned directory for both names.
        let dir = dirs[0].0 as u32;
        emit_arg_eq(&mut code, libc::SYS_fchmod, 16, temp as u32);
        emit_arg2_eq(&mut code, libc::SYS_renameat, (16, dir), (32, dir));
        emit_arg_eq(&mut code, libc::SYS_unlinkat, 16, dir);
    }
    if let Some(fd) = proc_fds {
        emit_arg_eq(&mut code, libc::SYS_readlinkat, 16, fd.0 as u32);
    }
    if !lookup_dirs.is_empty() {
        let dir_fds: alloc::vec::Vec<u32> = lookup_dirs.iter().map(|d| d.0 as u32).collect();
        for syscall in [
            Some(libc::SYS_openat2),
            (enumerate && !trees).then_some(libc::SYS_getdents64),
        ]
        .into_iter()
        .flatten()
        {
            emit_arg_in(&mut code, syscall, 16, &dir_fds)
                .map_err(|_| "too many lookup directories")?;
        }
    }
    if trees {
        // init closed inherited descriptors above stderr. Opening a readable
        // directory now requires Landlock READ_DIR beneath a pinned root.
        emit_fd_min(&mut code, libc::SYS_getdents64, 3);
    }
    if matches!(extra_io, Some(ExtraIo::Pieces(_, true))) {
        emit_arg2_eq(&mut code, libc::SYS_unlinkat, (16, dirs[0].0 as u32), (32, 0));
    }
    if streams
        && !matches!(
            extra_io,
            Some(
                ExtraIo::Process(super::primitives::Access::Dd)
                    | ExtraIo::Files(..)
                    | ExtraIo::Wipe { .. }
            )
        )
    {
        // Only stdin's shared offset needs restoring after buffered read-ahead.
        emit_arg_eq(&mut code, libc::SYS_lseek, 16, 0);
    }
    if streams && !matches!(extra_io, Some(ExtraIo::Sort(_))) {
        // Owned read-only Reader descriptors (fd >= 3) support offset-free pread64.
        emit_fd_min(&mut code, libc::SYS_pread64, 3);
    }
    if let Some(ExtraIo::Sort(fds)) = extra_io {
        let pair = [fds[0] as u32, fds[1] as u32];
        for nr in [libc::SYS_pread64, libc::SYS_pwrite64] {
            emit_arg_in(&mut code, nr, 16, &pair)?;
        }
    }
    if let Some(ExtraIo::Resolver(fds, interactive)) = extra_io {
        if interactive {
            allow_nrs.push(libc::SYS_getrandom as u32);
            emit_arg2_eq(&mut code, libc::SYS_shutdown, (16, fds[0] as u32), (24, libc::SHUT_WR as u32));
            allow_nrs.push(libc::SYS_ppoll as u32);
            #[cfg(target_arch = "x86_64")]
            allow_nrs.push(libc::SYS_poll as u32);
        }
        // send() is sendto() with no destination. A packet can only go
        // to a socket's preconnected address, even under a raw syscall.
        let fds: alloc::vec::Vec<_> = fds.into_iter().filter(|&fd| fd >= 0).collect();
        let n = fds.len() as u8;
        code.extend([
            ins(EQUAL, 0, 9 + n, libc::SYS_sendto as u32),
            ins(LOAD, 0, 0, 48),
            ins(EQUAL, 1, 0, 0),
            deny,
            ins(LOAD, 0, 0, 52),
            ins(EQUAL, 1, 0, 0),
            deny,
            ins(LOAD, 0, 0, 16),
        ]);
        for (i, fd) in fds.iter().enumerate() {
            code.push(ins(EQUAL, n - i as u8, 0, *fd as u32));
        }
        code.extend([deny, allow]);
        allow_nrs.push(libc::SYS_clock_gettime as u32);
    }
    if dirs.is_empty() {
        // Without output directories, writes need stdout, stderr, or the pinned audit log.
        // Sort can access only its two pre-opened anonymous scratch inodes.
        let audit = match extra_io {
            Some(ExtraIo::TaskSignal(signal)) => {
                for (nr, arg) in [
                    (libc::SYS_pidfd_open, 0),
                    (libc::SYS_pidfd_send_signal, signal),
                ] {
                    emit_arg_eq(&mut code, nr, 24, arg as u32);
                }
                None
            }
            Some(ExtraIo::Volume(fd, request)) => {
                emit_arg2_eq(&mut code, libc::SYS_ioctl, (16, fd as u32), (24, request));
                None
            }
            Some(ExtraIo::Allocate(fd,mode)) => {
                emit_arg2_eq(&mut code, libc::SYS_fallocate, (16, fd as u32), (24, mode as u32));
                None
            }
            Some(ExtraIo::DiskWrite(fd)) => {
                for call in [libc::SYS_pread64, libc::SYS_pwrite64, libc::SYS_fsync] {
                    emit_arg_eq(&mut code, call, 16, fd as u32);
                }
                None
            }
            Some(ExtraIo::Priority) => {
                allow_nrs.extend([libc::SYS_getpriority as u32, libc::SYS_setpriority as u32]);
                None
            }
            Some(ExtraIo::Disks(fds)) => {
                let raw_fds: alloc::vec::Vec<u32> = fds.iter().map(|&fd| fd as u32).collect();
                emit_arg_in(&mut code, libc::SYS_pread64, 16, &raw_fds)?;
                None
            }
            Some(ExtraIo::Sort(_) | ExtraIo::Relabel(_)) => None,
            Some(ExtraIo::Process(access)) => {
                use super::primitives::Access;
                let calls: &[libc::c_long] = match access {
                    Access::UnmountReadOnly => &[libc::SYS_mount_setattr],
                    Access::Tee => &[
                        libc::SYS_ppoll,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_poll,
                    ],
                    Access::Dd => &[
                        libc::SYS_clock_gettime,
                        libc::SYS_lseek,
                        libc::SYS_ftruncate,
                        libc::SYS_fadvise64,
                        libc::SYS_fdatasync,
                        libc::SYS_fsync,
                    ],
                    _ => &[],
                };
                for &nr in calls {
                    allow_nrs.push(nr as u32);
                }
                if matches!(access, Access::Dd) {
                    emit_arg_in(
                        &mut code,
                        libc::SYS_fcntl,
                        24,
                        &[libc::F_SETFL as u32, libc::F_GETFL as u32],
                    )?;
                }
                match access {
                    Access::Tee | Access::Dd => {}
                    Access::Signal => allow_nrs.push(libc::SYS_kill as u32),
                    Access::SetHostname => allow_nrs.push(libc::SYS_sethostname as u32),
                    Access::Mount => allow_nrs.push(libc::SYS_mount as u32),
                    Access::Unmount | Access::UnmountReadOnly => {
                        allow_nrs.push(libc::SYS_umount2 as u32)
                    }
                    Access::SwapOn => allow_nrs.push(libc::SYS_swapon as u32),
                    Access::SwapOff => allow_nrs.push(libc::SYS_swapoff as u32),
                    Access::SyncAll => allow_nrs.push(libc::SYS_sync as u32),
                    Access::SyncFile => allow_nrs.push(libc::SYS_fsync as u32),
                    Access::SyncData => allow_nrs.push(libc::SYS_fdatasync as u32),
                    Access::SyncFs => allow_nrs.push(libc::SYS_syncfs as u32),
                    Access::Sleep => allow_nrs.push(libc::SYS_nanosleep as u32),
                    super::primitives::Access::Uname => allow_nrs.push(libc::SYS_uname as u32),
                    _ => return Err("unexpected process operation".into()),
                }
                None
            }
            Some(ExtraIo::Timeout {
                child,
                monitor,
                group,
            }) => {
                for nr in [
                    libc::SYS_clock_gettime,
                    libc::SYS_rt_sigtimedwait,
                    libc::SYS_rt_sigaction,
                    libc::SYS_rt_sigprocmask,
                ] {
                    allow_nrs.push(nr as u32);
                }
                let targets = [child as u32, monitor as u32, (-monitor) as u32];
                for (nr, targets) in [
                    (libc::SYS_wait4, &targets[..1]),
                    (libc::SYS_kill, &targets[..if group { 3 } else { 2 }]),
                ] {
                    emit_arg_in(&mut code, nr, 16, targets)?;
                }
                None
            }
            Some(ExtraIo::Resolver(..)) => None,
            Some(ExtraIo::Sessions) => {
                emit_arg_eq(&mut code, libc::SYS_kill, 24, 0);
                None
            }
            Some(ExtraIo::Predicate) => {
                allow_nrs.push(libc::SYS_faccessat2 as u32);
                None
            }
            Some(ExtraIo::Paths) => {
                for nr in [
                    libc::SYS_readlinkat,
                    libc::SYS_getcwd,
                    libc::SYS_statx,
                    libc::SYS_fstatfs,
                ] {
                    allow_nrs.push(nr as u32);
                }
                None
            }
            Some(ExtraIo::Audit(fd)) => Some(fd),
            Some(ExtraIo::Files(
                job @ (super::primitives::Job::Inspect
                | super::primitives::Job::Insert
                | super::primitives::Job::Unload),
                _,
            )) => {
                use super::primitives::Job;
                // Read-only file access. Each active operation gets one additional call.
                if job == Job::Insert {
                    emit_arg_in(&mut code, libc::SYS_finit_module, 32, &[0, 4])?;
                } else if job == Job::Unload {
                    emit_arg_eq(&mut code, libc::SYS_delete_module, 24, libc::O_NONBLOCK as u32);
                }
                None
            }
            Some(ExtraIo::Files(job, _)) => {
                use super::primitives::Job;
                let data = job != Job::Link;
                for nr in [
                    libc::SYS_getcwd,
                    libc::SYS_getdents64,
                    libc::SYS_readlinkat,
                    libc::SYS_renameat2,
                    libc::SYS_unlinkat,
                ] {
                    allow_nrs.push(nr as u32);
                }
                if job == Job::Compress {
                    // GNU libc registers restartable sequences for each new worker.
                    #[cfg(target_env = "gnu")]
                    allow_nrs.push(libc::SYS_rseq as u32);
                    for nr in [
                        libc::SYS_rt_sigprocmask,
                        libc::SYS_rt_sigaction,
                        libc::SYS_gettid,
                        libc::SYS_set_robust_list,
                        libc::SYS_sigaltstack,
                    ] {
                        allow_nrs.push(nr as u32);
                    }
                    let flags = libc::CLONE_VM
                        | libc::CLONE_FS
                        | libc::CLONE_FILES
                        | libc::CLONE_SIGHAND
                        | libc::CLONE_THREAD
                        | libc::CLONE_SYSVSEM
                        | libc::CLONE_SETTLS
                        | libc::CLONE_PARENT_SETTID
                        | libc::CLONE_CHILD_CLEARTID;
                    emit_arg_in(
                        &mut code,
                        libc::SYS_clone,
                        16,
                        &[flags as u32, (flags | libc::CLONE_DETACHED) as u32],
                    )?;
                    code.extend([
                        // Let libc fall back to the restricted clone call.
                        ins(EQUAL, 0, 1, libc::SYS_clone3 as u32),
                        ins(RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
                        ins(EQUAL, 0, 10, libc::SYS_mprotect as u32),
                        ins(LOAD, 0, 0, 20),
                        ins(0x25, 3, 0, 0),
                        ins(LOAD, 0, 0, 16),
                        ins(
                            0x25,
                            1,
                            0,
                            super::primitives::attributes::empty_path() as usize as u32,
                        ),
                        deny,
                        ins(LOAD, 0, 0, 32),
                        ins(EQUAL, 2, 0, libc::PROT_NONE as u32),
                        ins(EQUAL, 1, 0, (libc::PROT_READ | libc::PROT_WRITE) as u32),
                        deny,
                        allow,
                    ]);
                }
                if !matches!(job, Job::Install | Job::Compress) {
                    for nr in [libc::SYS_linkat, libc::SYS_symlinkat] {
                        allow_nrs.push(nr as u32);
                    }
                }
                if data {
                    for nr in [
                        libc::SYS_mkdirat,
                        libc::SYS_faccessat2,
                        libc::SYS_lseek,
                        libc::SYS_umask,
                    ] {
                        allow_nrs.push(nr as u32);
                    }
                    emit_arg_eq(&mut code, libc::SYS_copy_file_range, 56, 0);
                    for nr in [
                        libc::SYS_fchmod,
                        libc::SYS_fchown,
                        libc::SYS_ftruncate,
                        libc::SYS_flistxattr,
                        libc::SYS_fgetxattr,
                        libc::SYS_fsetxattr,
                        libc::SYS_fremovexattr,
                    ] {
                        emit_fd_min(&mut code, nr, 3);
                    }
                    code.extend([
                        ins(EQUAL, 0, 8, libc::SYS_utimensat as u32),
                        ins(LOAD, 0, 0, 16),
                        ins(BPF_JGE, 0, 4, 3),
                        ins(LOAD, 0, 0, 24),
                        ins(EQUAL, 0, 2, 0),
                        ins(LOAD, 0, 0, 28),
                        ins(EQUAL, 1, 0, 0),
                        deny,
                        allow,
                    ]);
                    if !matches!(job, Job::Install | Job::Compress | Job::Extract) {
                        allow_nrs.push(libc::SYS_mknodat as u32);
                        emit_arg_eq(&mut code, libc::SYS_ioctl, 24, 0x40049409);
                    }
                }
                None
            }
            Some(ExtraIo::Listing(slot, search)) => {
                use super::primitives::attributes::{attr_path, empty_path};
                for (nr, offset, ptr) in [
                    (libc::SYS_statx, 24, empty_path()),
                    (libc::SYS_readlinkat, 24, empty_path()),
                    (libc::SYS_faccessat2, 24, empty_path()),
                    (libc::SYS_getxattr, 16, attr_path()),
                    (libc::SYS_listxattr, 16, attr_path()),
                ] {
                    if nr == libc::SYS_faccessat2 && !search {
                        continue;
                    }
                    if slot.is_none()
                        && nr != libc::SYS_statx
                        && !(search && matches!(nr, libc::SYS_readlinkat | libc::SYS_faccessat2))
                    {
                        continue;
                    }
                    let addr = ptr as usize as u64;
                    emit_arg2_eq(
                        &mut code,
                        nr,
                        (offset + 4, (addr >> 32) as u32),
                        (offset, addr as u32),
                    );
                }
                if let Some(slot) = slot {
                    emit_arg_eq(&mut code, libc::SYS_dup3, 24, slot as u32);
                }
                emit_fd_min(&mut code, libc::SYS_getdents64, 3);
                None
            }
            Some(ExtraIo::Terminal(fd, changing)) => {
                let mut requests = vec![libc::TCGETS as u32, libc::TIOCGWINSZ as u32];
                if changing {
                    requests.extend([
                        libc::TCSETS as u32,
                        libc::TCSETSW as u32,
                        libc::TIOCSWINSZ as u32,
                    ]);
                }
                let n = requests.len() as u8;
                code.extend([
                    ins(EQUAL, 0, n + 6, libc::SYS_ioctl as u32),
                    ins(LOAD, 0, 0, 16),
                    ins(EQUAL, 1, 0, fd as u32),
                    deny,
                    ins(LOAD, 0, 0, 24),
                ]);
                for (i, r) in requests.into_iter().enumerate() {
                    code.push(ins(EQUAL, n - i as u8, 0, r));
                }
                code.extend([deny, allow]);
                None
            }
            Some(ExtraIo::Wipe { files, remove }) => {
                // Match each descriptor together with its operation. A failed
                // descriptor match reloads the syscall number for the next rule.
                let mut one_fd = |nr: libc::c_long, fd: i32| {
                    code.extend([
                        ins(EQUAL, 0, 4, nr as u32),
                        ins(LOAD, 0, 0, 16),
                        ins(EQUAL, 0, 1, fd as u32),
                        allow,
                        ins(LOAD, 0, 0, 0),
                    ]);
                };
                for &fd in files {
                    for nr in [
                        libc::SYS_lseek,
                        libc::SYS_write,
                        libc::SYS_fdatasync,
                        libc::SYS_fsync,
                    ] {
                        one_fd(nr, fd);
                    }
                    if remove {
                        one_fd(libc::SYS_ftruncate, fd);
                    }
                }
                for dir in input_pins {
                    one_fd(libc::SYS_fsync, dir.0);
                }
                allow_nrs.push(libc::SYS_getrandom as u32);
                for dir in input_pins {
                    for (nr, arg, flags) in [
                        (libc::SYS_unlinkat, 32, 0),
                        (libc::SYS_newfstatat, 40, libc::AT_SYMLINK_NOFOLLOW as u32),
                    ] {
                        code.extend([
                            ins(EQUAL, 0, 6, nr as u32),
                            ins(LOAD, 0, 0, 16),
                            ins(EQUAL, 0, 3, dir.0 as u32),
                            ins(LOAD, 0, 0, arg),
                            ins(EQUAL, 0, 1, flags),
                            allow,
                            ins(LOAD, 0, 0, 0),
                        ]);
                    }
                    code.extend([
                        ins(EQUAL, 0, 8, libc::SYS_renameat2 as u32),
                        ins(LOAD, 0, 0, 16),
                        ins(EQUAL, 0, 5, dir.0 as u32),
                        ins(LOAD, 0, 0, 32),
                        ins(EQUAL, 0, 3, dir.0 as u32),
                        ins(LOAD, 0, 0, 48),
                        ins(EQUAL, 0, 1, libc::RENAME_NOREPLACE as u32),
                        allow,
                        ins(LOAD, 0, 0, 0),
                    ]);
                }
                None
            }
            Some(ExtraIo::Resize { write, entropy, .. }) => {
                if entropy {
                    allow_nrs.push(libc::SYS_getrandom as u32);
                }
                if write {
                    code.extend([
                        ins(EQUAL, 0, 4, libc::SYS_write as u32),
                        ins(LOAD, 0, 0, 16),
                        ins(EQUAL, 0, 1, 0),
                        deny,
                        allow,
                    ]);
                }
                emit_fd_min(&mut code, libc::SYS_ftruncate, 3);
                None
            }
            Some(ExtraIo::Remove) => {
                for nr in [
                    libc::SYS_getdents64,
                    libc::SYS_unlinkat,
                    libc::SYS_faccessat2,
                ] {
                    allow_nrs.push(nr as u32);
                }
                None
            }
            Some(ExtraIo::Attrs(op)) => {
                use super::primitives::AttrOp::*;
                // All data and metadata handles above stderr were pinned before sealing.
                // No subsequent path opens, fd duplication, or mmap of a file is allowed.
                if matches!(op, Mode | Acl) {
                    emit_fd_min(&mut code, libc::SYS_fchmod, 3);
                }
                for nr in [libc::SYS_fgetxattr, libc::SYS_flistxattr] {
                    if matches!(op, Read | Xattr | Acl) {
                        emit_fd_min(&mut code, nr, 3);
                    }
                }
                if matches!(op, Xattr | Acl) {
                    for nr in [libc::SYS_fsetxattr, libc::SYS_fremovexattr] {
                        emit_fd_min(&mut code, nr, 3);
                    }
                }
                // *at calls accept only the immutable empty string on the protected page.
                let empty = super::primitives::attributes::empty_path() as u64;
                if let Touch(stdout) = op {
                    code.extend([
                        ins(EQUAL, 0, 3, libc::SYS_utimensat as u32),
                        ins(LOAD, 0, 0, 16),
                        ins(EQUAL, 0, 1, 2),
                        deny,
                        ins(LOAD, 0, 0, 0),
                    ]);
                    for parent in input_pins {
                        // The other metadata handles are operands. Parents grant creation only.
                        code.extend([
                            ins(EQUAL, 0, 3, libc::SYS_utimensat as u32),
                            ins(LOAD, 0, 0, 16),
                            ins(EQUAL, 0, 1, parent.0 as u32),
                            deny,
                            ins(LOAD, 0, 0, 0),
                        ]);
                    }
                    code.push(ins(LOAD, 0, 0, 0));
                    let min_fd = if stdout { 1 } else { 3 };
                    code.extend([
                        ins(EQUAL, 0, 9, libc::SYS_utimensat as u32),
                        ins(LOAD, 0, 0, 16),
                        ins(BPF_JGE, 5, 0, 0x80000000),
                        ins(BPF_JGE, 0, 4, min_fd),
                        ins(LOAD, 0, 0, 24),
                        ins(EQUAL, 0, 2, empty as u32),
                        ins(LOAD, 0, 0, 28),
                        ins(EQUAL, 1, 0, 0),
                        deny,
                        allow,
                    ]);
                }
                for nr in [
                    matches!(op, Mode | Acl).then_some(452),
                    matches!(op, Owner).then_some(libc::SYS_fchownat),
                ]
                .into_iter()
                .flatten()
                {
                    code.extend([
                        ins(EQUAL, 0, 9, nr as u32),
                        ins(LOAD, 0, 0, 16),
                        ins(BPF_JGE, 5, 0, 0x80000000),
                        ins(BPF_JGE, 0, 4, 3),
                        ins(LOAD, 0, 0, 24),
                        ins(EQUAL, 0, 2, empty as u32),
                        ins(LOAD, 0, 0, 28),
                        ins(EQUAL, 1, 0, (empty >> 32) as u32),
                        deny,
                        allow,
                    ]);
                }
                emit_arg_eq(&mut code, libc::SYS_read, 16, 0);
                None
            }
            Some(ExtraIo::Entries(op)) => {
                use super::primitives::EntryOp::*;
                if matches!(op, MakeDir | TempDir) {
                    allow_nrs.push(libc::SYS_mkdirat as u32);
                }
                if matches!(op, Fifo | BlockNode | CharNode) {
                    allow_nrs.push(libc::SYS_mknodat as u32);
                }
                if matches!(op, MakeDir | Fifo | BlockNode | CharNode) {
                    allow_nrs.push(libc::SYS_umask as u32);
                }
                if matches!(op, TempFile | TempDir | TempName) {
                    allow_nrs.push(libc::SYS_getrandom as u32);
                }
                if matches!(op, RemoveDir) {
                    allow_nrs.push(libc::SYS_getdents64 as u32);
                }
                if matches!(op, RemoveDir | TempDir | TempFile) {
                    emit_arg_eq(
                        &mut code,
                        libc::SYS_unlinkat,
                        32,
                        if matches!(op, TempFile) {
                            0
                        } else {
                            libc::AT_REMOVEDIR as u32
                        },
                    );
                }
                None
            }
            Some(ExtraIo::Pieces(..)) => return Err("missing output directory".into()),
            None => None,
        };
        if !uncond_write {
            match audit {
                Some(fd) => emit_arg_in(&mut code, libc::SYS_write, 16, &[1, 2, fd as u32])?,
                None => emit_arg_in(&mut code, libc::SYS_write, 16, &[1, 2])?,
            }
        }
        code.extend([
            ins(EQUAL, 0, 4, libc::SYS_mmap as u32),
            ins(LOAD, 0, 0, 40),
            ins(BPF_JSET, 1, 0, libc::MAP_ANONYMOUS as u32),
            deny,
            allow,
        ]);
    } else {
        allow_nrs.extend([
            libc::SYS_writev as u32,
            libc::SYS_ftruncate as u32,
            libc::SYS_flock as u32,
            libc::SYS_lseek as u32,
            libc::SYS_mmap as u32,
        ]);
    }
    if !has_protected_page {
        allow_nrs.extend([
            libc::SYS_mremap as u32,
            libc::SYS_munmap as u32,
            libc::SYS_madvise as u32,
        ]);
    }
    allow_nrs.extend([
        libc::SYS_exit as u32,
        libc::SYS_exit_group as u32,
        libc::SYS_rt_sigreturn as u32,
    ]);
    emit_allow_tree(&mut code, &mut allow_nrs)?;
    // Generators only open their pinned outputs. Archive construction may
    // additionally open regular inputs read-only after confinement.
    code.extend([ins(EQUAL, 1, 0, libc::SYS_openat as u32), deny]);
    if let Some(ExtraIo::Files(job, proc_fd)) = extra_io {
        let read_only = matches!(job, super::primitives::Job::Inspect | super::primitives::Job::Insert | super::primitives::Job::Unload);
        if !read_only && job != super::primitives::Job::Link {
            code.extend([
                ins(LOAD, 0, 0, 32),
                ins(EQUAL, 0, 1, super::primitives::entries::EXCLUSIVE as u32),
                allow,
            ]);
        }
        let pin = libc::O_PATH | libc::O_CLOEXEC;
        let flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
        code.extend([
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 6, 0, pin as u32),
            ins(EQUAL, 5, 0, (pin | libc::O_NOFOLLOW) as u32),
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 0, 4, proc_fd as u32),
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 1, 0, flags as u32),
            ins(EQUAL, 0, 1, if read_only { flags } else { flags | libc::O_WRONLY } as u32),
            allow,
            deny,
        ]);
    } else if matches!(extra_io, Some(ExtraIo::Remove)) {
        use super::primitives::removal::{DIR, PIN};
        code.extend([
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 2, 0, PIN as u32),
            ins(EQUAL, 1, 0, DIR as u32),
            deny,
            allow,
        ]);
    } else if matches!(
        extra_io,
        Some(ExtraIo::Resize{..} | ExtraIo::Attrs(super::primitives::AttrOp::Touch(_)))
    ) {
        if let Some(ExtraIo::Resize{reads,..})=extra_io && !reads.is_empty(){
            code.extend([ins(LOAD,0,0,32),ins(EQUAL,0,1,libc::O_CLOEXEC as u32),allow]);
        }
        code.extend([
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 1, 0, super::primitives::entries::EXCLUSIVE as u32),
            deny,
            ins(LOAD, 0, 0, 16),
        ]);
        for p in input_pins {
            code.extend([ins(EQUAL, 0, 1, p.0 as u32), allow]);
        }
        code.push(deny);
    } else if matches!(extra_io, Some(ExtraIo::Attrs(_) | ExtraIo::Listing(..))) {
        code.push(deny);
    } else if let Some(ExtraIo::Entries(op)) = extra_io {
        use super::primitives::{
            EntryOp::*,
            entries::{DIRECTORY, EXCLUSIVE},
        };
        code.push(ins(LOAD, 0, 0, 32));
        for flags in match op {
            MakeDir => &[DIRECTORY | libc::O_NOFOLLOW][..],
            RemoveDir => &[
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ][..],
            TempFile => &[EXCLUSIVE][..],
            TempName => &[libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC][..],
            TempDir | Fifo | BlockNode | CharNode => &[][..],
        } {
            code.extend([ins(EQUAL, 0, 1, *flags as u32), allow]);
        }
        code.push(deny);
    } else if let Some(ExtraIo::Pieces(proc_fd,_)) = extra_io {
        use super::primitives::split::{CREATE, PIN, REOPEN};
        code.extend([
            ins(LOAD, 0, 0, 16),
            ins(EQUAL, 0, 5, dirs[0].0 as u32),
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 2, 0, PIN as u32),
            ins(EQUAL, 1, 0, CREATE as u32),
            deny,
            allow,
            ins(EQUAL, 0, 2, proc_fd as u32),
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 1, 0, REOPEN as u32),
            deny,
            allow,
        ]);
    } else if matches!(extra_io, Some(ExtraIo::Paths | ExtraIo::Predicate)) {
        let pin = (libc::O_PATH | libc::O_CLOEXEC) as u32;
        code.extend([
            ins(LOAD, 0, 0, 32),
            ins(EQUAL, 2, 0, pin),
            ins(EQUAL, 1, 0, pin | libc::O_NOFOLLOW as u32),
            deny,
            allow,
        ]);
    } else if streams {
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

pub(super) fn limit_caps(operation: super::Startup) -> Result<(), String> {
    // Linux capability ABI v3 takes two sets of 32-bit capability masks.
    let header = [0x20080522u32, 0];
    let mut caps = [0u32; 6];
    let mask:u64 = match operation {
        super::Startup::Dhcp => (1 << 12) | (1 << 10), // NET_ADMIN, NET_BIND_SERVICE
        super::Startup::FileCaps => 1 << 31, // CAP_SETFCAP
        super::Startup::Clock => 1 << 25, // CAP_SYS_TIME
        super::Startup::Network => 1 << 12, // CAP_NET_ADMIN
        super::Startup::KernelLog => 1<<34, // CAP_SYSLOG
        super::Startup::Ordinary | super::Startup::InheritCpu => 0,
        super::Startup::Ownership => (1 << 0) | (1 << 3), // CHOWN and FOWNER
        super::Startup::Priority => 1 << 23, // CAP_SYS_NICE
        super::Startup::Signal => 1 << 5, // KILL
        // Exec wrappers inherit the caller's existing authority.
        super::Startup::BootRoot | super::Startup::Execute | super::Startup::Niceness => return Ok(()),
        super::Startup::SwitchUser => (1 << 7) | (1 << 6), // SETUID, SETGID
        super::Startup::ChangeRoot => (1 << 18) | (1 << 7) | (1 << 6), // SYS_CHROOT, SETUID, SETGID
        super::Startup::Module => 1 << 16, // CAP_SYS_MODULE
        super::Startup::DeviceNode => 1 << 27, // CAP_MKNOD
        super::Startup::Hostname | super::Startup::Mount => 1 << 21, // CAP_SYS_ADMIN
    };
    if mask != 0 {
        let mut current = [0u32; 6];
        if unsafe { libc::syscall(libc::SYS_capget, header.as_ptr(), current.as_mut_ptr()) } != 0 {
            return Err(failure("capget"));
        }
        for (i,bits) in [(0,mask as u32),(3,(mask>>32) as u32)]{
            caps[i] = current[i] & bits;
            caps[i+1] = caps[i];
        }
    }
    if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), caps.as_ptr()) } != 0 {
        return Err(failure("capset"));
    }
    Ok(())
}
