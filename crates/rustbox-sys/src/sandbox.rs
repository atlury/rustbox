//! Linux Landlock + seccomp-cBPF confinement for short-lived generator and primitive processes.
use super::{
    Fd, failure,
    primitives::{Access, AttrOp, EntryOp, Job},
};
use alloc::{string::String, vec, vec::Vec};
use core::{mem::size_of, slice};
use libc::{sock_filter, sock_fprog};

const WRITE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const MAKE_REG: u64 = 1 << 8;
const TRUNCATE: u64 = 1 << 14;
const REFER: u64 = 1 << 13;
const REMOVE: u64 = (1 << 4) | (1 << 5);

const BPF_JA: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_TAX: u16 = 0x07;
const BPF_EQUAL: u16 = 0x15;
const BPF_EQUAL_X: u16 = 0x1d;
const BPF_LOAD: u16 = 0x20;
const BPF_JGT: u16 = 0x25;
const BPF_JGE: u16 = 0x35;
const BPF_JSET: u16 = 0x45;

#[repr(C, packed)]
struct PathBeneath {
    access: u64,
    parent: i32,
}

#[derive(Clone, Copy)]
enum ExtraIo<'a> {
    Listing(Option<i32>, bool),
    Resize { write: bool, entropy: bool, reads: &'a [&'a Fd] },
    Wipe { files: &'a [i32], remove: bool },
    Terminal(i32, bool),
    Files(Job, i32, bool, bool), // job, proc fd, rename only, exchange
    Remove,
    Attrs(AttrOp),
    Entries(EntryOp),
    Pieces(i32, bool),
    Process(Access),
    Predicate,
    Timeout { child: i32, monitor: i32, group: bool, reporter: i32 },
    Sessions,
    Resolver([i32; 6], bool),
    Paths,
    Audit(i32),
    Sort([i32; 2]),
    Relabel(i32),
    Disks(&'a [i32]),
    Allocate(i32, u8),
    DiskWrite(i32),
    Volume(i32, u32),
    TaskSignal(i32),
    Priority,
}

struct SandboxSpec<'a> {
    dirs: &'a [Fd],
    proc_fds: Option<&'a Fd>,
    build_root: Option<&'a Fd>,
    temp: Option<i32>,
    inputs: Option<&'a [&'a Fd]>,
    lookup_dirs: &'a [Fd],
    enumerate: bool,
    extra_io: Option<ExtraIo<'a>>,
    trees: bool,
}

impl<'a> SandboxSpec<'a> {
    const EMPTY: Self = Self {
        dirs: &[],
        proc_fds: None,
        build_root: None,
        temp: None,
        inputs: None,
        lookup_dirs: &[],
        enumerate: false,
        extra_io: None,
        trees: false,
    };

    #[inline(always)]
    fn simple(extra: ExtraIo<'a>) -> Result<(), String> {
        Self { inputs: Some(&[]), extra_io: Some(extra), ..Self::EMPTY }.apply()
    }

    #[inline(always)]
    fn apply(self) -> Result<(), String> {
        restrict(
            self.dirs,
            self.proc_fds,
            self.build_root,
            self.temp,
            self.inputs,
            self.lookup_dirs,
            self.enumerate,
            self.extra_io,
            self.trees,
        )
    }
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
        let fd =
            unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(failure("pin read root"));
        }
        Some(Fd(fd))
    } else {
        None
    };
    if let Some(root) = build_root.or(read_root.as_ref()) {
        add_rule(&rules, root.0, READ_FILE | READ_DIR, "landlock_add_read_rule")?;
    }
    let in_access = match extra_io {
        Some(ExtraIo::Wipe { .. }) => MAKE_REG | (1 << 5),
        Some(ExtraIo::Remove) => REMOVE,
        Some(ExtraIo::Listing(..)) => READ_DIR,
        Some(ExtraIo::Resize { .. }) => MAKE_REG | WRITE | TRUNCATE,
        Some(ExtraIo::Attrs(AttrOp::Touch(_))) => MAKE_REG | WRITE,
        Some(ExtraIo::Entries(op)) => match op {
            EntryOp::MakeDir => 1 << 7,
            EntryOp::Fifo => 1 << 10,
            EntryOp::BlockNode => 1 << 11,
            EntryOp::CharNode => 1 << 6,
            EntryOp::RemoveDir => READ_DIR | (1 << 4),
            EntryOp::TempDir => (1 << 7) | (1 << 4),
            EntryOp::TempFile => MAKE_REG | WRITE | (1 << 5),
            EntryOp::TempName => 0,
        },
        _ => READ_FILE,
    };
    let tree_access = if matches!(extra_io, Some(ExtraIo::Remove)) {
        READ_DIR | REMOVE
    } else {
        READ_FILE | READ_DIR
    };
    let reads = match extra_io {
        Some(ExtraIo::Resize { reads, .. }) => reads,
        _ => &[],
    };
    let files = inputs.unwrap_or_default().iter().map(|fd| (fd.0, in_access));
    let roots = lookup_dirs.iter().filter(|_| trees).map(|fd| (fd.0, tree_access));
    for (fd, access) in files.chain(roots).chain(reads.iter().map(|fd| (fd.0, READ_FILE))) {
        add_rule(&rules, fd, access, "landlock_add_stream_rule")?;
    }
    let dir_unlink = if temp.is_some() || matches!(extra_io, Some(ExtraIo::Pieces(_, true))) {
        1 << 5
    } else {
        0
    };
    for dir in dirs {
        add_rule(&rules, dir.0, WRITE | MAKE_REG | TRUNCATE | dir_unlink, "landlock_add_rule")?;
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

fn ruleset() -> Result<Fd, String> {
    let handled = (TRUNCATE << 1) - 1;
    let fd = unsafe {
        libc::syscall(libc::SYS_landlock_create_ruleset, &handled, size_of::<u64>(), 0)
    };
    if fd < 0 { Err(failure("landlock_create_ruleset")) } else { Ok(Fd(fd as i32)) }
}

fn add_rule(rules: &Fd, parent: i32, access: u64, ctx: &'static str) -> Result<(), String> {
    if access == 0 {
        return Ok(());
    }
    let rule = PathBeneath { access, parent };
    if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.0, 1, &rule, 0) } != 0 {
        Err(failure(ctx))
    } else {
        Ok(())
    }
}

fn seal(rules: &Fd) -> Result<(), String> {
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.0, 0) } != 0 {
        Err(failure("landlock_restrict_self"))
    } else {
        Ok(())
    }
}

pub(super) fn confine(
    dirs: &[Fd],
    proc_fds: Option<&Fd>,
    build_root: Option<&Fd>,
) -> Result<(), String> {
    SandboxSpec { dirs, proc_fds, build_root, ..SandboxSpec::EMPTY }.apply()
}

pub(super) fn for_files(
    job: Job,
    src: &[&Fd],
    dst: &[&Fd],
    reads: &[&Fd],
    proc_fd: i32,
    exchange: bool,
) -> Result<(), String> {
    let rules = ruleset()?;
    // A reparented file must not acquire extra access at the destination.
    // Keep writable output files for batches that may need a copy.
    // The IDs refer to the already pinned parents, not the operand strings.
    let mut rename_only = job == Job::Move;
    let exchange = rename_only && exchange;
    let mut mount = None;
    if rename_only && !exchange {
        // Multi-source moves share a pinned destination directory. Remember
        // its mount even when the first source is on another filesystem.
        for dir in dst.iter().chain(src) {
            let id = pinned_mount_id(dir)?;
            if let Some(first) = mount {
                if first != id {
                    rename_only = false;
                    break;
                }
            } else {
                mount = Some(id);
            }
        }
    }
    if rename_only {
        limit_caps(super::Startup::Ordinary)?;
    }
    const MAKE_NON_DIR: u64 = (1 << 6) | MAKE_REG | (0xf << 9);
    const MAKE_DIR: u64 = 1 << 7;
    const SWAP: u64 = REFER | REMOVE | MAKE_DIR | MAKE_NON_DIR;
    let mut tree = false;
    for f in reads {
        let kind = super::stat(f.0)?.st_mode & libc::S_IFMT;
        let dir = kind == libc::S_IFDIR;
        tree |= dir;
        let mut access = READ_FILE;
        if dir {
            access |= READ_DIR;
            if rename_only {
                // Match destination creation rights on the moved tree itself,
                // without granting them on its parent or other source entries.
                access |= MAKE_DIR | MAKE_NON_DIR;
            }
        }
        if !rename_only && (dir || kind == libc::S_IFREG) {
            if let Some(target) = mount {
                // Match the destination on the local pin alone. A tree must
                // also carry the entry creation bits across the rename.
                // Creation resolves only through output slots and writable
                // opens require O_CREAT|O_EXCL in the move filter.
                if pinned_mount_id(f)? == target {
                    access |= WRITE | TRUNCATE;
                    if dir {
                        access |= MAKE_DIR | MAKE_NON_DIR;
                    }
                }
            }
        }
        add_rule(&rules, f.0, access, "confine file operand")?;
    }
    let src_access = match job {
        Job::Move if exchange => SWAP,
        Job::Move => REFER | REMOVE,
        Job::Link | Job::Copy => REFER,
        Job::Install | Job::Compress | Job::Extract | Job::Inspect | Job::Insert | Job::Unload => 0,
    };
    for f in src {
        add_rule(&rules, f.0, src_access, "confine file operand")?;
    }
    for f in dst {
        let access = match job {
            Job::Inspect | Job::Insert | Job::Unload => return Err("read-only job has outputs".into()),
            Job::Link => REFER | REMOVE | MAKE_REG | (1 << 12) | READ_DIR,
            Job::Install | Job::Compress => {
                READ_DIR | READ_FILE | WRITE | MAKE_REG | TRUNCATE | REMOVE | (1 << 7) | REFER
            }
            Job::Extract => READ_DIR | READ_FILE | WRITE | MAKE_REG | REMOVE | (1 << 7) | (1 << 12) | REFER,
            Job::Move if exchange => SWAP,
            Job::Move if rename_only => {
                // Entry creation rights for char, regular, socket, FIFO, block
                // and symlink. Retain directory reads for numbered backups.
                READ_DIR | REFER | REMOVE | MAKE_NON_DIR | if tree { MAKE_DIR } else { 0 }
            }
            Job::Copy | Job::Move => ((TRUNCATE << 1) - 1) & !1,
        };
        add_rule(&rules, f.0, access, "confine file operand")?;
    }
    seal(&rules)?;
    drop(rules);
    let roots: Vec<&Fd> = src.iter().chain(dst).chain(reads).copied().collect();
    filter(&[], None, false, None, true, &[], false, Some(ExtraIo::Files(job, proc_fd, rename_only, exchange)), false, &roots)
}

pub(super) fn for_attributes(op: AttrOp) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::Attrs(op))
}
pub(super) fn for_removal(parents: &[&Fd], trees: &[Fd]) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(parents),
        lookup_dirs: trees,
        extra_io: Some(ExtraIo::Remove),
        trees: true,
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_listing(dirs: &[&Fd], slot: Option<i32>, search: bool) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(dirs),
        extra_io: Some(ExtraIo::Listing(slot, search)),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_wipe(dirs: &[&Fd], files: &[i32], remove: bool) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(dirs),
        extra_io: Some(ExtraIo::Wipe { files, remove }),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_pager(inputs: &[&Fd], tty: i32) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(inputs),
        extra_io: Some(ExtraIo::Terminal(tty, true)),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_terminal(fd: i32, changing: bool) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::Terminal(fd, changing))
}
pub(super) fn for_resize(parents: &[&Fd], write: bool, entropy: bool, reads: &[&Fd]) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(parents),
        extra_io: Some(ExtraIo::Resize { write, entropy, reads }),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_touch(op: AttrOp, parents: &[&Fd]) -> Result<(), String> {
    SandboxSpec { inputs: Some(parents), extra_io: Some(ExtraIo::Attrs(op)), ..SandboxSpec::EMPTY }.apply()
}
pub(super) fn for_entries(op: EntryOp, dirs: &[&Fd]) -> Result<(), String> {
    SandboxSpec { inputs: Some(dirs), extra_io: Some(ExtraIo::Entries(op)), ..SandboxSpec::EMPTY }.apply()
}
pub(super) fn for_split(dir: &Fd, proc_fd: i32, cleanup: bool) -> Result<(), String> {
    SandboxSpec {
        dirs: slice::from_ref(dir),
        extra_io: Some(ExtraIo::Pieces(proc_fd, cleanup)),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_rewrite(dir: &Fd, member_dir: Option<&Fd>, temp: i32) -> Result<(), String> {
    SandboxSpec {
        dirs: slice::from_ref(dir),
        build_root: member_dir,
        temp: Some(temp),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_samples(inputs: &[&Fd]) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(inputs),
        extra_io: Some(ExtraIo::Process(Access::Sleep)),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_streams(inputs: &[&Fd], root: Option<&Fd>) -> Result<(), String> {
    generator_streams(inputs, root, None)
}
pub(super) fn generator_streams(inputs: &[&Fd], root: Option<&Fd>, sink: Option<i32>) -> Result<(), String> {
    SandboxSpec {
        build_root: root,
        inputs: Some(inputs),
        lookup_dirs: root.map_or(&[], slice::from_ref),
        extra_io: sink.map(ExtraIo::Audit),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_timeout(child: i32, monitor: i32, group: bool, reporter: i32) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::Timeout { child, monitor, group, reporter })
}
pub(super) fn for_resolver(fds: [i32; 6]) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::Resolver(fds, false))
}
pub(super) fn for_peer(fd: i32) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::Resolver([fd, -1, -1, -1, -1, -1], true))
}
pub(super) fn for_sessions(inputs: &[&Fd]) -> Result<(), String> {
    SandboxSpec { inputs: Some(inputs), extra_io: Some(ExtraIo::Sessions), ..SandboxSpec::EMPTY }.apply()
}
pub(super) fn for_paths() -> Result<(), String> { SandboxSpec::simple(ExtraIo::Paths) }
pub(super) fn for_predicate() -> Result<(), String> { SandboxSpec::simple(ExtraIo::Predicate) }
pub(super) fn for_process(access: Access) -> Result<(), String> {
    if matches!(
        access,
        Access::Mount | Access::Unmount | Access::UnmountReadOnly | Access::SwapOn | Access::SwapOff
    ) {
        return filter(&[], None, false, None, false, &[], false, Some(ExtraIo::Process(access)), false, &[]);
    }
    SandboxSpec::simple(ExtraIo::Process(access))
}
pub(super) fn for_disks(fds: &[i32]) -> Result<(), String> {
    if fds.len() > 128 {
        return Err("too many disks".into());
    }
    SandboxSpec::simple(ExtraIo::Disks(fds))
}
pub(super) fn for_volume(fd: i32, request: u32) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::Volume(fd, request))
}
pub(super) fn for_allocate(fd: i32, mode: u8) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::Allocate(fd, mode))
}
pub(super) fn for_disk_write(fd: i32) -> Result<(), String> {
    SandboxSpec::simple(ExtraIo::DiskWrite(fd))
}
pub(super) fn for_priority() -> Result<(), String> { SandboxSpec::simple(ExtraIo::Priority) }
pub(super) fn for_relabel(dir: &Fd, source: i32, temp: i32) -> Result<(), String> {
    SandboxSpec {
        dirs: slice::from_ref(dir),
        temp: Some(temp),
        inputs: Some(&[]),
        extra_io: Some(ExtraIo::Relabel(source)),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_sort(
    inputs: &[&Fd],
    files: Option<&[Fd; 2]>,
    dir: Option<&Fd>,
    temp: Option<i32>,
) -> Result<(), String> {
    SandboxSpec {
        dirs: dir.map_or(&[], slice::from_ref),
        temp,
        inputs: Some(inputs),
        extra_io: files.map(|f| ExtraIo::Sort([f[0].0, f[1].0])),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_metadata(dirs: &[Fd], enumerate: bool, audit: Option<i32>) -> Result<(), String> {
    let refs: Vec<&Fd> = dirs.iter().collect();
    SandboxSpec {
        inputs: Some(&refs),
        lookup_dirs: dirs,
        enumerate,
        extra_io: audit.map(ExtraIo::Audit),
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_task_signal(root: &Fd, signal: i32) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(&[]),
        lookup_dirs: slice::from_ref(root),
        enumerate: true,
        extra_io: Some(ExtraIo::TaskSignal(signal)),
        trees: true,
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_proc_sample(root: &Fd) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(&[]),
        lookup_dirs: slice::from_ref(root),
        enumerate: true,
        extra_io: Some(ExtraIo::Process(Access::Sleep)),
        trees: true,
        ..SandboxSpec::EMPTY
    }
    .apply()
}
pub(super) fn for_trees(inputs: &[&Fd], roots: &[Fd]) -> Result<(), String> {
    SandboxSpec {
        inputs: Some(inputs),
        lookup_dirs: roots,
        enumerate: true,
        trees: true,
        ..SandboxSpec::EMPTY
    }
    .apply()
}

pub(super) fn edit_directories(dirs: &[Fd]) -> Result<(), String> {
    edit_tree(dirs, |_| false)
}

pub(super) fn edit_tree(dirs: &[Fd], mkdir: impl Fn(usize) -> bool) -> Result<(), String> {
    let rules = ruleset()?;
    for (i, dir) in dirs.iter().enumerate() {
        let dir_ops = if mkdir(i) { (1 << 7) | (1 << 4) } else { 0 };
        add_rule(
            &rules,
            dir.0,
            READ_DIR | READ_FILE | WRITE | MAKE_REG | (1 << 5) | dir_ops,
            "confine edit directory",
        )?;
    }
    seal(&rules)
}

#[inline]
const fn ins(code: u16, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

const DENY: sock_filter = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
const ALLOW: sock_filter = ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ALLOW);

/// Emit `if nr == syscall { body... }` with automatic `jf = body.len()` offset calculation,
/// preserving accumulator `A = nr` on syscall mismatch.
fn emit_on_syscall(
    code: &mut Vec<sock_filter>,
    syscall: libc::c_long,
    body: &[sock_filter],
) -> Result<(), String> {
    let skip = u8::try_from(body.len()).map_err(|_| "seccomp guard block exceeds 8-bit jump")?;
    code.push(ins(BPF_EQUAL, 0, skip, syscall as u32));
    code.extend_from_slice(body);
    Ok(())
}

/// Emit `if nr == syscall { if mem[offset] in vals { allow } else { deny } }`,
/// preserving accumulator `A = nr` on syscall mismatch.
fn emit_arg_in(
    code: &mut Vec<sock_filter>,
    syscall: libc::c_long,
    offset: u32,
    vals: &[u32],
) -> Result<(), String> {
    if vals.is_empty() {
        code.extend([ins(BPF_EQUAL, 0, 1, syscall as u32), DENY]);
        return Ok(());
    }
    let skip = u8::try_from(vals.len() + 3).map_err(|_| "seccomp argument set too large")?;
    code.extend([ins(BPF_EQUAL, 0, skip, syscall as u32), ins(BPF_LOAD, 0, 0, offset)]);
    for (idx, &val) in vals.iter().enumerate() {
        code.push(ins(BPF_EQUAL, (vals.len() - idx) as u8, 0, val));
    }
    code.extend([DENY, ALLOW]);
    Ok(())
}

/// Emit `if nr == syscall { if mem[offset] == val { allow } else { deny } }`.
fn emit_arg_eq(code: &mut Vec<sock_filter>, syscall: libc::c_long, offset: u32, val: u32) {
    code.extend([
        ins(BPF_EQUAL, 0, 4, syscall as u32),
        ins(BPF_LOAD, 0, 0, offset),
        ins(BPF_EQUAL, 1, 0, val),
        DENY,
        ALLOW,
    ]);
}

/// Emit `if nr == syscall { if mem[off1] == val1 && mem[off2] == val2 { allow } else { deny } }`.
fn emit_arg2_eq(
    code: &mut Vec<sock_filter>,
    syscall: libc::c_long,
    (off1, val1): (u32, u32),
    (off2, val2): (u32, u32),
) {
    code.extend([
        ins(BPF_EQUAL, 0, 6, syscall as u32),
        ins(BPF_LOAD, 0, 0, off1),
        ins(BPF_EQUAL, 0, 2, val1),
        ins(BPF_LOAD, 0, 0, off2),
        ins(BPF_EQUAL, 1, 0, val2),
        DENY,
        ALLOW,
    ]);
}

/// Emit `if nr == syscall { if (mem[16] as u32) >= min_fd { allow } else { deny } }`.
fn emit_fd_min(code: &mut Vec<sock_filter>, syscall: libc::c_long, min_fd: u32) {
    code.extend([
        ins(BPF_EQUAL, 0, 4, syscall as u32),
        ins(BPF_LOAD, 0, 0, 16),
        ins(BPF_JGE, 1, 0, min_fd),
        DENY,
        ALLOW,
    ]);
}

enum BpfBstOp {
    JeqAllow { k: u32, jf_miss: bool },
    JgeRight { k: u32, right_idx: usize },
}

fn build_allow_bst(nrs: &[u32], ops: &mut Vec<BpfBstOp>) {
    match nrs.len() {
        0 => {}
        1 => ops.push(BpfBstOp::JeqAllow { k: nrs[0], jf_miss: true }),
        2 => {
            ops.push(BpfBstOp::JeqAllow { k: nrs[0], jf_miss: false });
            ops.push(BpfBstOp::JeqAllow { k: nrs[1], jf_miss: true });
        }
        len => {
            let mid = len / 2;
            let jge_pos = ops.len();
            ops.push(BpfBstOp::JgeRight { k: nrs[mid], right_idx: 0 });
            build_allow_bst(&nrs[..mid], ops);
            ops[jge_pos] = BpfBstOp::JgeRight { k: nrs[mid], right_idx: ops.len() };
            let right = &nrs[mid + 1..];
            ops.push(BpfBstOp::JeqAllow { k: nrs[mid], jf_miss: right.is_empty() });
            if !right.is_empty() {
                build_allow_bst(right, ops);
            }
        }
    }
}

/// Compile a deduplicated, sorted set of unconditional-allow syscall numbers into
/// an O(log2 K) balanced `BPF_JGE` binary search tree preserving accumulator `A` on miss.
fn emit_allow_tree(code: &mut Vec<sock_filter>, allow_nrs: &mut Vec<u32>) -> Result<(), String> {
    allow_nrs.sort_unstable();
    allow_nrs.dedup();
    if allow_nrs.is_empty() {
        return Ok(());
    }
    if allow_nrs.len() <= 2 {
        for &nr in allow_nrs.iter() {
            code.extend([ins(BPF_EQUAL, 0, 1, nr), ALLOW]);
        }
        return Ok(());
    }
    let mut ops = Vec::with_capacity(allow_nrs.len() * 2);
    build_allow_bst(allow_nrs, &mut ops);
    let m = ops.len();
    let allow_idx = m + 1;
    if allow_idx > u8::MAX as usize {
        return Err("seccomp allow tree exceeds 8-bit jump span".into());
    }
    for (i, op) in ops.into_iter().enumerate() {
        match op {
            BpfBstOp::JeqAllow { k, jf_miss } => {
                let jt = (allow_idx - (i + 1)) as u8;
                let jf = if jf_miss { (m - (i + 1)) as u8 } else { 0 };
                code.push(ins(BPF_EQUAL, jt, jf, k));
            }
            BpfBstOp::JgeRight { k, right_idx } => {
                code.push(ins(BPF_JGE, (right_idx - (i + 1)) as u8, 0, k));
            }
        }
    }
    code.extend([ins(BPF_JA, 0, 0, 1), ALLOW]);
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
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;

    let mut code = vec![
            ins(BPF_LOAD, 0, 0, 4),
            ins(BPF_EQUAL, 1, 0, ARCH),
            ins(BPF_RET, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
            ins(BPF_LOAD, 0, 0, 0),
        ];
        let uncond_read = !matches!(extra_io, Some(ExtraIo::Attrs(_)));
        let uncond_write = !dirs.is_empty()
            || matches!(extra_io, Some(ExtraIo::Process(Access::Tee | Access::Dd)))
            || matches!(
                extra_io,
                Some(ExtraIo::Files(job, _, false, _))
                    if !matches!(job, Job::Inspect | Job::Insert | Job::Unload | Job::Link)
            );
        if uncond_read {
            code.extend([ins(BPF_EQUAL, 0, 1, libc::SYS_read as u32), ALLOW]);
        }
        if uncond_write {
            code.extend([ins(BPF_EQUAL, 0, 1, libc::SYS_write as u32), ALLOW]);
        }
        for hot in [libc::SYS_close, libc::SYS_fstat, libc::SYS_brk, libc::SYS_futex] {
            code.extend([ins(BPF_EQUAL, 0, 1, hot as u32), ALLOW]);
        }
        let mut allow_nrs = Vec::with_capacity(32);
        let has_protected_page = matches!(
            extra_io,
            Some(ExtraIo::Attrs(_) | ExtraIo::Files(..) | ExtraIo::Listing(..))
        );
        if has_protected_page {
            let empty = super::primitives::attributes::empty_path() as usize as u32;
            for (nr, flag) in [
                (libc::SYS_mmap, libc::MAP_FIXED),
                (libc::SYS_mremap, libc::MREMAP_FIXED),
            ] {
                emit_on_syscall(
                    &mut code,
                    nr,
                    &[
                        ins(BPF_LOAD, 0, 0, 40),
                        ins(BPF_JSET, 0, 1, flag as u32),
                        DENY,
                        ins(BPF_LOAD, 0, 0, 0),
                    ],
                )?;
            }
            for nr in [libc::SYS_munmap, libc::SYS_mremap, libc::SYS_madvise] {
                emit_on_syscall(
                    &mut code,
                    nr,
                    &[
                        ins(BPF_LOAD, 0, 0, 20),
                        ins(BPF_JGT, 3, 0, 0),
                        ins(BPF_LOAD, 0, 0, 16),
                        ins(BPF_JGT, 1, 0, empty),
                        DENY,
                        ALLOW,
                    ],
                )?;
            }
        }
        if matches!(extra_io, Some(ExtraIo::Files(..) | ExtraIo::Listing(..))) {
            let mut sub = vec![
                ins(BPF_LOAD, 0, 0, 40),
                ins(BPF_EQUAL, 1, 0, size_of::<libc::open_how>() as u32),
                DENY,
                ins(BPF_LOAD, 0, 0, 36),
                ins(BPF_EQUAL, 1, 0, 0),
                DENY,
                ins(BPF_LOAD, 0, 0, 32),
            ];
            let how = super::primitives::attributes::LOOKUPS;
            for i in 0..how.len() {
                sub.push(ins(
                    BPF_EQUAL,
                    (how.len() - i) as u8,
                    0,
                    super::primitives::attributes::lookup_arg(i) as usize as u32,
                ));
            }
            sub.extend([DENY, ins(BPF_LOAD, 0, 0, 16)]);
            for fd in input_pins {
                sub.extend([ins(BPF_EQUAL, 0, 1, fd.0 as u32), ALLOW]);
            }
            sub.push(DENY);
            code.extend([
                ins(BPF_EQUAL, 1, 0, libc::SYS_openat2 as u32),
                ins(BPF_JA, 0, 0, sub.len() as u32),
            ]);
            code.extend(sub);
        }
        if let Some(temp) = temp {
            if let Some(ExtraIo::Relabel(source)) = extra_io {
                emit_arg_eq(&mut code, libc::SYS_fsync, 16, temp as u32);
                emit_arg2_eq(
                    &mut code,
                    libc::SYS_fcntl,
                    (16, source as u32),
                    (24, libc::F_GETLEASE as u32),
                );
            }
            let dir = dirs[0].0 as u32;
            emit_arg_eq(&mut code, libc::SYS_fchmod, 16, temp as u32);
            emit_arg2_eq(&mut code, libc::SYS_renameat, (16, dir), (32, dir));
            emit_arg_eq(&mut code, libc::SYS_unlinkat, 16, dir);
        }
        if let Some(fd) = proc_fds {
            emit_arg_eq(&mut code, libc::SYS_readlinkat, 16, fd.0 as u32);
        }
        if !lookup_dirs.is_empty() {
            let dir_fds: Vec<u32> = lookup_dirs.iter().map(|d| d.0 as u32).collect();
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
            emit_fd_min(&mut code, libc::SYS_getdents64, 3);
        }
        if matches!(extra_io, Some(ExtraIo::Pieces(_, true))) {
            emit_arg2_eq(&mut code, libc::SYS_unlinkat, (16, dirs[0].0 as u32), (32, 0));
        }
        if streams
            && !matches!(
                extra_io,
                Some(ExtraIo::Process(Access::Dd) | ExtraIo::Files(..) | ExtraIo::Wipe { .. })
            )
        {
            emit_arg_eq(&mut code, libc::SYS_lseek, 16, 0);
        }
        if streams && !matches!(extra_io, Some(ExtraIo::Sort(_))) {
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
                allow_nrs.extend([libc::SYS_getrandom as u32, libc::SYS_ppoll as u32]);
                #[cfg(target_arch = "x86_64")]
                allow_nrs.push(libc::SYS_poll as u32);
                emit_arg2_eq(
                    &mut code,
                    libc::SYS_shutdown,
                    (16, fds[0] as u32),
                    (24, libc::SHUT_WR as u32),
                );
            }
            let fds: Vec<_> = fds.into_iter().filter(|&fd| fd >= 0).collect();
            let n = fds.len() as u8;
            let mut body = vec![
                ins(BPF_LOAD, 0, 0, 48),
                ins(BPF_EQUAL, 1, 0, 0),
                DENY,
                ins(BPF_LOAD, 0, 0, 52),
                ins(BPF_EQUAL, 1, 0, 0),
                DENY,
                ins(BPF_LOAD, 0, 0, 16),
            ];
            for (i, fd) in fds.iter().enumerate() {
                body.push(ins(BPF_EQUAL, n - i as u8, 0, *fd as u32));
            }
            body.extend([DENY, ALLOW]);
            emit_on_syscall(&mut code, libc::SYS_sendto, &body)?;
            allow_nrs.push(libc::SYS_clock_gettime as u32);
        }
        if dirs.is_empty() {
            let audit = match extra_io {
                Some(ExtraIo::TaskSignal(signal)) => {
                    for (nr, arg) in [(libc::SYS_pidfd_open, 0), (libc::SYS_pidfd_send_signal, signal)] {
                        emit_arg_eq(&mut code, nr, 24, arg as u32);
                    }
                    None
                }
                Some(ExtraIo::Volume(fd, request)) => {
                    emit_arg2_eq(&mut code, libc::SYS_ioctl, (16, fd as u32), (24, request));
                    None
                }
                Some(ExtraIo::Allocate(fd, mode)) => {
                    emit_arg2_eq(&mut code, libc::SYS_fallocate, (16, fd as u32), (24, mode as u32));
                    None
                }
                Some(ExtraIo::DiskWrite(fd)) => {
                    for call in [libc::SYS_pread64, libc::SYS_pwrite64, libc::SYS_fsync, libc::SYS_lseek] {
                        emit_arg_eq(&mut code, call, 16, fd as u32);
                    }
                    None
                }
                Some(ExtraIo::Priority) => {
                    allow_nrs.extend([libc::SYS_getpriority as u32, libc::SYS_setpriority as u32]);
                    None
                }
                Some(ExtraIo::Disks(fds)) => {
                    let raw_fds: Vec<u32> = fds.iter().map(|&fd| fd as u32).collect();
                    emit_arg_in(&mut code, libc::SYS_pread64, 16, &raw_fds)?;
                    None
                }
                Some(ExtraIo::Sort(_) | ExtraIo::Relabel(_) | ExtraIo::Resolver(..)) => None,
                Some(ExtraIo::Process(access)) => {
                    let calls: &[libc::c_long] = match access {
                        Access::UnmountReadOnly => &[libc::SYS_mount_setattr, libc::SYS_umount2],
                        Access::Unmount => &[libc::SYS_umount2],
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
                        Access::Signal => &[libc::SYS_kill],
                        Access::SetHostname => &[libc::SYS_sethostname],
                        Access::Mount => &[libc::SYS_mount],
                        Access::SwapOn => &[libc::SYS_swapon],
                        Access::SwapOff => &[libc::SYS_swapoff],
                        Access::SyncAll => &[libc::SYS_sync],
                        Access::SyncFile => &[libc::SYS_fsync],
                        Access::SyncData => &[libc::SYS_fdatasync],
                        Access::SyncFs => &[libc::SYS_syncfs],
                        Access::Sleep => &[libc::SYS_nanosleep, libc::SYS_restart_syscall],
                        Access::Uname => &[libc::SYS_uname],
                        _ => return Err("unexpected process operation".into()),
                    };
                    allow_nrs.extend(calls.iter().map(|&nr| nr as u32));
                    if matches!(access, Access::Dd) {
                        emit_arg_in(
                            &mut code,
                            libc::SYS_fcntl,
                            24,
                            &[libc::F_SETFL as u32, libc::F_GETFL as u32],
                        )?;
                    }
                    None
                }
                Some(ExtraIo::Timeout { child, monitor, group, reporter }) => {
                    allow_nrs.extend([
                        libc::SYS_clock_gettime as u32,
                        libc::SYS_rt_sigtimedwait as u32,
                        libc::SYS_rt_sigaction as u32,
                        libc::SYS_rt_sigprocmask as u32,
                    ]);
                    let targets = [child as u32, monitor as u32, (-monitor) as u32];
                    let children = [child as u32, reporter as u32];
                    emit_arg_in(&mut code, libc::SYS_wait4, 16, &children[..if reporter > 0 { 2 } else { 1 }])?;
                    emit_arg_in(&mut code, libc::SYS_kill, 16, &targets[..if group { 3 } else { 2 }])?;
                    None
                }
                Some(ExtraIo::Sessions) => {
                    emit_arg_eq(&mut code, libc::SYS_kill, 24, 0);
                    None
                }
                Some(ExtraIo::Predicate) => {
                    allow_nrs.push(libc::SYS_faccessat2 as u32);
                    None
                }
                Some(ExtraIo::Paths) => {
                    allow_nrs.extend([
                        libc::SYS_readlinkat as u32,
                        libc::SYS_getcwd as u32,
                        libc::SYS_statx as u32,
                        libc::SYS_fstatfs as u32,
                    ]);
                    None
                }
                Some(ExtraIo::Audit(fd)) => Some(fd),
                Some(ExtraIo::Files(job @ (Job::Inspect | Job::Insert | Job::Unload), ..)) => {
                    if job == Job::Insert {
                        emit_arg_in(&mut code, libc::SYS_finit_module, 32, &[0, 4])?;
                    } else if job == Job::Unload {
                        emit_arg_eq(&mut code, libc::SYS_delete_module, 24, libc::O_NONBLOCK as u32);
                    }
                    None
                }
                Some(ExtraIo::Files(Job::Move, _, true, exchange)) => {
                    // Landlock requires MAKE rights for renames. Do not enable
                    // mkdir, mknod or symlink here. Only exchange needs flag 2.
                    if exchange {
                        emit_arg_eq(&mut code, libc::SYS_renameat2, 48, 2);
                    } else {
                        emit_arg_in(&mut code, libc::SYS_renameat2, 48, &[0, libc::RENAME_NOREPLACE])?;
                        allow_nrs.extend([
                            libc::SYS_getcwd as u32,
                            libc::SYS_getdents64 as u32,
                            libc::SYS_readlinkat as u32,
                            libc::SYS_unlinkat as u32,
                            libc::SYS_linkat as u32,
                            libc::SYS_faccessat2 as u32,
                        ]);
                    }
                    None
                }
                Some(ExtraIo::Files(job, proc_fd, ..)) => {
                    allow_nrs.extend([
                        libc::SYS_getcwd as u32,
                        libc::SYS_getdents64 as u32,
                        libc::SYS_readlinkat as u32,
                        libc::SYS_renameat2 as u32,
                        libc::SYS_unlinkat as u32,
                    ]);
                    if job == Job::Compress {
                        #[cfg(target_env = "gnu")]
                        allow_nrs.push(libc::SYS_rseq as u32);
                        allow_nrs.extend([
                            libc::SYS_rt_sigprocmask as u32,
                            libc::SYS_rt_sigaction as u32,
                            libc::SYS_gettid as u32,
                            libc::SYS_set_robust_list as u32,
                            libc::SYS_sigaltstack as u32,
                        ]);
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
                        emit_on_syscall(
                            &mut code,
                            libc::SYS_clone3,
                            &[ins(BPF_RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32)],
                        )?;
                        emit_on_syscall(
                            &mut code,
                            libc::SYS_mprotect,
                            &[
                                ins(BPF_LOAD, 0, 0, 20),
                                ins(BPF_JGT, 3, 0, 0),
                                ins(BPF_LOAD, 0, 0, 16),
                                ins(
                                    BPF_JGT,
                                    1,
                                    0,
                                    super::primitives::attributes::empty_path() as usize as u32,
                                ),
                                DENY,
                                ins(BPF_LOAD, 0, 0, 32),
                                ins(BPF_EQUAL, 2, 0, libc::PROT_NONE as u32),
                                ins(BPF_EQUAL, 1, 0, (libc::PROT_READ | libc::PROT_WRITE) as u32),
                                DENY,
                                ALLOW,
                            ],
                        )?;
                    }
                    if !matches!(job, Job::Install | Job::Compress) {
                        allow_nrs.extend([libc::SYS_linkat as u32, libc::SYS_symlinkat as u32]);
                    } else {
                        emit_fd_min(&mut code, libc::SYS_fsync, 3);
                    }
                    if job != Job::Link {
                        allow_nrs.extend([
                            libc::SYS_mkdirat as u32,
                            libc::SYS_faccessat2 as u32,
                            libc::SYS_lseek as u32,
                            libc::SYS_umask as u32,
                        ]);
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
                        if matches!(job, Job::Copy | Job::Move) {
                            emit_link_metadata(&mut code, input_pins, proc_fd)?;
                        }
                        emit_on_syscall(
                            &mut code,
                            libc::SYS_utimensat,
                            &[
                                ins(BPF_LOAD, 0, 0, 16),
                                ins(BPF_JGE, 0, 4, 3),
                                ins(BPF_LOAD, 0, 0, 24),
                                ins(BPF_EQUAL, 0, 2, 0),
                                ins(BPF_LOAD, 0, 0, 28),
                                ins(BPF_EQUAL, 1, 0, 0),
                                DENY,
                                ALLOW,
                            ],
                        )?;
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
                        if (nr == libc::SYS_faccessat2 && !search)
                            || (slot.is_none()
                                && nr != libc::SYS_statx
                                && !(search && matches!(nr, libc::SYS_readlinkat | libc::SYS_faccessat2)))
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
                    let mut body = vec![
                        ins(BPF_LOAD, 0, 0, 16),
                        ins(BPF_EQUAL, 1, 0, fd as u32),
                        DENY,
                        ins(BPF_LOAD, 0, 0, 24),
                    ];
                    for (i, r) in requests.into_iter().enumerate() {
                        body.push(ins(BPF_EQUAL, n - i as u8, 0, r));
                    }
                    body.extend([DENY, ALLOW]);
                    emit_on_syscall(&mut code, libc::SYS_ioctl, &body)?;
                    None
                }
                Some(ExtraIo::Wipe { files, remove }) => {
                    let push_fds = |out: &mut Vec<sock_filter>, fds: &[i32]| {
                        for chunk in fds.chunks(253) {
                            for (idx, &fd) in chunk.iter().enumerate() {
                                out.push(ins(BPF_EQUAL, (chunk.len() - idx) as u8, 0, fd as u32));
                            }
                            out.extend([ins(BPF_JA, 0, 0, 1), ALLOW]);
                        }
                    };
                    let dir_fds: Vec<i32> = input_pins.iter().map(|d| d.0).collect();
                    let mut check_file_fds = Vec::with_capacity(files.len() + 8);
                    push_fds(&mut check_file_fds, files);
                    check_file_fds.push(DENY);

                    let file_nrs: &[libc::c_long] = if remove {
                        &[
                            libc::SYS_lseek,
                            libc::SYS_write,
                            libc::SYS_fdatasync,
                            libc::SYS_ftruncate,
                        ]
                    } else {
                        &[libc::SYS_lseek, libc::SYS_write, libc::SYS_fdatasync]
                    };

                    let mut fsync_sub = vec![ins(BPF_LOAD, 0, 0, 16)];
                    push_fds(&mut fsync_sub, &dir_fds);
                    fsync_sub.push(ins(BPF_JA, 0, 0, (file_nrs.len() + 2) as u32));
                    // Permit diagnostics only for write(2, ...). Restore nr for target checks.
                    code.extend([
                        ins(BPF_EQUAL, 0, 4, libc::SYS_write as u32),
                        ins(BPF_LOAD, 0, 0, 16),
                        ins(BPF_EQUAL, 0, 1, 2),
                        ALLOW,
                        ins(BPF_LOAD, 0, 0, 0),
                        ins(BPF_EQUAL, 1, 0, libc::SYS_fsync as u32),
                        ins(BPF_JA, 0, 0, fsync_sub.len() as u32),
                    ]);
                    code.extend(fsync_sub);
                    for (idx, &nr) in file_nrs.iter().enumerate() {
                        code.push(ins(BPF_EQUAL, (file_nrs.len() - idx) as u8, 0, nr as u32));
                    }
                    code.extend([
                        ins(BPF_JA, 0, 0, (1 + check_file_fds.len()) as u32),
                        ins(BPF_LOAD, 0, 0, 16),
                    ]);
                    code.extend(check_file_fds);

                    allow_nrs.push(libc::SYS_getrandom as u32);
                    if !dir_fds.is_empty() {
                        let mut rest = Vec::with_capacity(dir_fds.len() + 8);
                        rest.push(ins(BPF_LOAD, 0, 0, 16));
                        push_fds(&mut rest, &dir_fds);
                        rest.push(DENY);
                        code.extend([
                            ins(BPF_EQUAL, 0, 4, libc::SYS_unlinkat as u32),
                            ins(BPF_LOAD, 0, 0, 32),
                            ins(BPF_EQUAL, 1, 0, 0),
                            DENY,
                            ins(BPF_JA, 0, 0, 15),
                            ins(BPF_EQUAL, 0, 4, libc::SYS_newfstatat as u32),
                            ins(BPF_LOAD, 0, 0, 40),
                            ins(BPF_EQUAL, 1, 0, libc::AT_SYMLINK_NOFOLLOW as u32),
                            DENY,
                            ins(BPF_JA, 0, 0, 10),
                            ins(BPF_EQUAL, 1, 0, libc::SYS_renameat2 as u32),
                            ins(BPF_JA, 0, 0, (8 + rest.len()) as u32),
                            ins(BPF_LOAD, 0, 0, 48),
                            ins(BPF_EQUAL, 1, 0, libc::RENAME_NOREPLACE as u32),
                            DENY,
                            ins(BPF_LOAD, 0, 0, 32),
                            ins(BPF_TAX, 0, 0, 0),
                            ins(BPF_LOAD, 0, 0, 16),
                            ins(BPF_EQUAL_X, 1, 0, 0),
                            DENY,
                        ]);
                        code.extend(rest);
                    }
                    None
                }
                Some(ExtraIo::Resize { write, entropy, .. }) => {
                    if entropy {
                        allow_nrs.push(libc::SYS_getrandom as u32);
                    }
                    if write {
                        emit_on_syscall(
                            &mut code,
                            libc::SYS_write,
                            &[ins(BPF_LOAD, 0, 0, 16), ins(BPF_EQUAL, 0, 1, 0), DENY, ALLOW],
                        )?;
                    }
                    emit_fd_min(&mut code, libc::SYS_ftruncate, 3);
                    None
                }
                Some(ExtraIo::Remove) => {
                    allow_nrs.extend([
                        libc::SYS_getdents64 as u32,
                        libc::SYS_unlinkat as u32,
                        libc::SYS_faccessat2 as u32,
                    ]);
                    None
                }
                Some(ExtraIo::Attrs(op)) => {
                    if matches!(op, AttrOp::Mode | AttrOp::Acl) {
                        emit_fd_min(&mut code, libc::SYS_fchmod, 3);
                    }
                    if matches!(op, AttrOp::Read | AttrOp::Xattr | AttrOp::Acl) {
                        for nr in [libc::SYS_fgetxattr, libc::SYS_flistxattr] {
                            emit_fd_min(&mut code, nr, 3);
                        }
                    }
                    if matches!(op, AttrOp::Xattr | AttrOp::Acl) {
                        for nr in [libc::SYS_fsetxattr, libc::SYS_fremovexattr] {
                            emit_fd_min(&mut code, nr, 3);
                        }
                    }
                    let empty = super::primitives::attributes::empty_path() as u64;
                    let emit_empty_path_at =
                        |code: &mut Vec<sock_filter>, nr: libc::c_long, min_fd: u32, hi: u32| {
                            emit_on_syscall(
                                code,
                                nr,
                                &[
                                    ins(BPF_LOAD, 0, 0, 16),
                                    ins(BPF_JGE, 5, 0, 0x80000000),
                                    ins(BPF_JGE, 0, 4, min_fd),
                                    ins(BPF_LOAD, 0, 0, 24),
                                    ins(BPF_EQUAL, 0, 2, empty as u32),
                                    ins(BPF_LOAD, 0, 0, 28),
                                    ins(BPF_EQUAL, 1, 0, hi),
                                    DENY,
                                    ALLOW,
                                ],
                            )
                        };
                    if let AttrOp::Touch(stdout) = op {
                        for &bad_fd in [2].iter().chain(input_pins.iter().map(|p| &p.0)) {
                            emit_on_syscall(
                                &mut code,
                                libc::SYS_utimensat,
                                &[
                                    ins(BPF_LOAD, 0, 0, 16),
                                    ins(BPF_EQUAL, 0, 1, bad_fd as u32),
                                    DENY,
                                    ins(BPF_LOAD, 0, 0, 0),
                                ],
                            )?;
                        }
                        emit_empty_path_at(
                            &mut code,
                            libc::SYS_utimensat,
                            if stdout { 1 } else { 3 },
                            0,
                        )?;
                    }
                    for nr in [
                        matches!(op, AttrOp::Mode | AttrOp::Acl).then_some(452),
                        matches!(op, AttrOp::Owner).then_some(libc::SYS_fchownat),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        emit_empty_path_at(&mut code, nr, 3, (empty >> 32) as u32)?;
                    }
                    emit_arg_eq(&mut code, libc::SYS_read, 16, 0);
                    None
                }
                Some(ExtraIo::Entries(op)) => {
                    if matches!(op, EntryOp::MakeDir | EntryOp::TempDir) {
                        allow_nrs.push(libc::SYS_mkdirat as u32);
                    }
                    if matches!(op, EntryOp::Fifo | EntryOp::BlockNode | EntryOp::CharNode) {
                        allow_nrs.push(libc::SYS_mknodat as u32);
                    }
                    if matches!(
                        op,
                        EntryOp::MakeDir | EntryOp::Fifo | EntryOp::BlockNode | EntryOp::CharNode
                    ) {
                        allow_nrs.push(libc::SYS_umask as u32);
                    }
                    if matches!(op, EntryOp::TempFile | EntryOp::TempDir | EntryOp::TempName) {
                        allow_nrs.push(libc::SYS_getrandom as u32);
                    }
                    if matches!(op, EntryOp::RemoveDir) {
                        allow_nrs.push(libc::SYS_getdents64 as u32);
                    }
                    if matches!(op, EntryOp::RemoveDir | EntryOp::TempDir | EntryOp::TempFile) {
                        emit_arg_eq(
                            &mut code,
                            libc::SYS_unlinkat,
                            32,
                            if matches!(op, EntryOp::TempFile) {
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
            emit_on_syscall(
                &mut code,
                libc::SYS_mmap,
                &[
                    ins(BPF_LOAD, 0, 0, 40),
                    ins(BPF_JSET, 1, 0, libc::MAP_ANONYMOUS as u32),
                    DENY,
                    ALLOW,
                ],
            )?;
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

        // Terminal openat policy: all non-openat syscalls deny immediately here.
        code.extend([ins(BPF_EQUAL, 1, 0, libc::SYS_openat as u32), DENY]);
        if let Some(ExtraIo::Files(job, proc_fd, rename_only, _)) = extra_io {
            let read_only = rename_only || matches!(job, Job::Inspect | Job::Insert | Job::Unload);
            if !read_only && job != Job::Link {
                code.extend([
                    ins(BPF_LOAD, 0, 0, 32),
                    ins(BPF_EQUAL, 0, 1, super::primitives::entries::EXCLUSIVE as u32),
                    ALLOW,
                ]);
            }
            let pin = libc::O_PATH | libc::O_CLOEXEC;
            let flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
            code.extend([
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 6, 0, pin as u32),
                ins(BPF_EQUAL, 5, 0, (pin | libc::O_NOFOLLOW) as u32),
                ins(BPF_LOAD, 0, 0, 16),
                ins(BPF_EQUAL, 0, 4, proc_fd as u32),
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 1, 0, flags as u32),
                ins(BPF_EQUAL, 0, 1, if read_only || job == Job::Move { flags } else { flags | libc::O_WRONLY } as u32),
                ALLOW,
                DENY,
            ]);
        } else if matches!(extra_io, Some(ExtraIo::Remove)) {
            use super::primitives::removal::{DIR, PIN};
            code.extend([
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 2, 0, PIN as u32),
                ins(BPF_EQUAL, 1, 0, DIR as u32),
                DENY,
                ALLOW,
            ]);
        } else if matches!(extra_io, Some(ExtraIo::Resize { .. } | ExtraIo::Attrs(AttrOp::Touch(_)))) {
            if let Some(ExtraIo::Resize { reads, .. }) = extra_io && !reads.is_empty() {
                code.extend([
                    ins(BPF_LOAD, 0, 0, 32),
                    ins(BPF_EQUAL, 0, 1, libc::O_CLOEXEC as u32),
                    ALLOW,
                ]);
            }
            code.extend([
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 1, 0, super::primitives::entries::EXCLUSIVE as u32),
                DENY,
                ins(BPF_LOAD, 0, 0, 16),
            ]);
            for p in input_pins {
                code.extend([ins(BPF_EQUAL, 0, 1, p.0 as u32), ALLOW]);
            }
            code.push(DENY);
        } else if matches!(extra_io, Some(ExtraIo::Attrs(_) | ExtraIo::Listing(..))) {
            code.push(DENY);
        } else if let Some(ExtraIo::Entries(op)) = extra_io {
            use super::primitives::entries::{DIRECTORY, EXCLUSIVE};
            code.push(ins(BPF_LOAD, 0, 0, 32));
            for &flags in match op {
                EntryOp::MakeDir => &[DIRECTORY | libc::O_NOFOLLOW][..],
                EntryOp::RemoveDir => &[
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ][..],
                EntryOp::TempFile => &[EXCLUSIVE][..],
                EntryOp::TempName => &[libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC][..],
                EntryOp::TempDir | EntryOp::Fifo | EntryOp::BlockNode | EntryOp::CharNode => &[],
            } {
                code.extend([ins(BPF_EQUAL, 0, 1, flags as u32), ALLOW]);
            }
            code.push(DENY);
        } else if let Some(ExtraIo::Pieces(proc_fd, _)) = extra_io {
            use super::primitives::split::{CREATE, PIN, REOPEN};
            code.extend([
                ins(BPF_LOAD, 0, 0, 16),
                ins(BPF_EQUAL, 0, 5, dirs[0].0 as u32),
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 2, 0, PIN as u32),
                ins(BPF_EQUAL, 1, 0, CREATE as u32),
                DENY,
                ALLOW,
                ins(BPF_EQUAL, 0, 2, proc_fd as u32),
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 1, 0, REOPEN as u32),
                DENY,
                ALLOW,
            ]);
        } else if matches!(extra_io, Some(ExtraIo::Paths | ExtraIo::Predicate)) {
            let pin = (libc::O_PATH | libc::O_CLOEXEC) as u32;
            code.extend([
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 2, 0, pin),
                ins(BPF_EQUAL, 1, 0, pin | libc::O_NOFOLLOW as u32),
                DENY,
                ALLOW,
            ]);
        } else if streams {
            code.extend([
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 0, 1, libc::O_CLOEXEC as u32),
                ALLOW,
            ]);
        }
        if allow_input {
            code.extend([
                ins(BPF_LOAD, 0, 0, 32),
                ins(BPF_EQUAL, 0, 1, super::INPUT_FLAGS as u32),
                ALLOW,
            ]);
        }
        code.push(ins(BPF_LOAD, 0, 0, 32));
        if proc_fds.is_some() {
            code.extend([
                ins(BPF_EQUAL, 3, 0, super::OUTPUT_FLAGS as u32),
                ins(BPF_EQUAL, 2, 0, super::ARCHIVE_FLAGS as u32),
                ins(BPF_EQUAL, 1, 0, super::ARCHIVE_CREATE_FLAGS as u32),
                DENY,
            ]);
        } else {
            code.extend([ins(BPF_EQUAL, 1, 0, super::OUTPUT_FLAGS as u32), DENY]);
        }
        code.push(ins(BPF_LOAD, 0, 0, 16));
        for dir in dirs {
            code.extend([ins(BPF_EQUAL, 0, 1, dir.0 as u32), ALLOW]);
        }
        code.push(DENY);

        let prog = sock_fprog {
            len: code.len().try_into().map_err(|_| "seccomp program too long")?,
            filter: code.as_mut_ptr(),
        };
        if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog) } != 0 {
            return Err(failure("seccomp"));
        }
        Ok(())
}

pub(super) fn limit_caps(operation: super::Startup) -> Result<(), String> {
    let header = [0x20080522u32, 0];
    let mut caps = [0u32; 6];
    let mask: u64 = match operation {
        super::Startup::Dhcp => (1 << 12) | (1 << 10),
        super::Startup::FileCaps => 1 << 31,
        super::Startup::Clock => 1 << 25,
        super::Startup::Network => 1 << 12,
        super::Startup::KernelLog => 1 << 34,
        super::Startup::Ordinary | super::Startup::InheritCpu => 0,
        super::Startup::Ownership | super::Startup::Transfer => (1 << 0) | (1 << 3),
        super::Startup::Priority => 1 << 23,
        super::Startup::Signal => 1 << 5,
        super::Startup::BootRoot | super::Startup::Execute | super::Startup::Niceness => return Ok(()),
        super::Startup::SwitchUser => (1 << 7) | (1 << 6),
        super::Startup::ChangeRoot => (1 << 18) | (1 << 7) | (1 << 6),
        super::Startup::Module => 1 << 16,
        super::Startup::DeviceNode => 1 << 27,
        super::Startup::Hostname | super::Startup::Mount => 1 << 21,
    };
    if mask != 0 {
        let mut current = [0u32; 6];
        if unsafe { libc::syscall(libc::SYS_capget, header.as_ptr(), current.as_mut_ptr()) } != 0 {
            return Err(failure("capget"));
        }
        for (i, bits) in [(0, mask as u32), (3, (mask >> 32) as u32)] {
            caps[i] = current[i] & bits;
            caps[i + 1] = caps[i];
        }
    }
    if unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), caps.as_ptr()) } != 0 {
        return Err(failure("capset"));
    }
    Ok(())
}

// Compare pinned mounts, including bind mounts of the same device.
fn pinned_mount_id(pin: &Fd) -> Result<u64, String> {
    let mut st = core::mem::MaybeUninit::<libc::statx>::zeroed();
    // AT_EMPTY_PATH requests the already open object. The kernel fills
    // the statx buffer on success and identifies valid fields in stx_mask.
    if unsafe {
        libc::syscall(
            libc::SYS_statx,
            pin.0,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            st.as_mut_ptr(),
        )
    } != 0 {
        return Err(failure("statx move operand"));
    }
    let st = unsafe { st.assume_init() };
    if st.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err("missing move operand mount ID".into());
    }
    Ok(st.stx_mnt_id)
}

// A link pin can occupy a hole below the highest preparation descriptor.
// Exclude each live operand and /proc pin. Compress the dense prefix so
// ordinary large batches do not pay two comparisons per pin per syscall.
fn emit_link_metadata(
    code: &mut Vec<sock_filter>,
    pins: &[&Fd],
    proc_fd: i32,
) -> Result<(), String> {
    let mut reserved = Vec::with_capacity(pins.len() + 1);
    reserved.push(proc_fd as u32);
    for pin in pins {
        reserved.push(pin.0 as u32);
    }
    reserved.sort_unstable();
    let mut first = 3;
    for &fd in &reserved {
        if fd == first {
            first += 1;
        }
    }
    let page = super::primitives::attributes::empty_path() as usize;
    for (nr, flags) in [(libc::SYS_utimensat, 40), (libc::SYS_fchownat, 48)] {
        let mut guard = Vec::new();
        for &fd in &reserved {
            if fd < first {
                continue;
            }
            if guard.is_empty() {
                guard.push(ins(BPF_LOAD, 0, 0, 16));
            }
            guard.extend([ins(BPF_EQUAL, 0, 1, fd), DENY]);
            if guard.len() == 201 {
                guard.push(ins(BPF_LOAD, 0, 0, 0));
                emit_on_syscall(code, nr, &guard)?;
                guard.clear();
            }
        }
        if !guard.is_empty() {
            guard.push(ins(BPF_LOAD, 0, 0, 0));
            emit_on_syscall(code, nr, &guard)?;
        }
        // Check both halves of the immutable empty pathname and require
        // no-follow, descriptor-only flags. A different low word falls
        // through to the existing null-path time rule or default denial.
        emit_on_syscall(code, nr, &[
            ins(BPF_LOAD, 0, 0, 24),
            ins(BPF_EQUAL, 0, 9, page as u32),
            ins(BPF_LOAD, 0, 0, 28),
            ins(BPF_EQUAL, 0, 6, (page >> 32) as u32),
            ins(BPF_LOAD, 0, 0, 16),
            ins(BPF_JGE, 4, 0, 0x80000000),
            ins(BPF_JGE, 0, 3, first),
            ins(BPF_LOAD, 0, 0, flags),
            ins(BPF_EQUAL, 0, 1, (libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) as u32),
            ALLOW,
            DENY,
            ins(BPF_LOAD, 0, 0, 0),
        ])?;
    }
    Ok(())
}
