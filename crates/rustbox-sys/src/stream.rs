//! Read-only input operands for sed and grep. Pin permissions without connecting to FIFOs.
//! Each actual open happens on demand under Landlock and seccomp.
use super::{Fd, errno, failure, path, sandbox, stat};
use alloc::{string::String, vec::Vec};

pub struct Operand(Result<Option<Fd>, String>);
pub struct Reader(pub(crate) Option<Fd>);

pub(crate) fn file_reader(name: &[u8]) -> Result<Reader, i32> {
    let pin = pin_file(name)?;
    let st = super::stat_raw(pin.0)?;
    if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        return Err(libc::EISDIR);
    }
    Operand(check_input_type(pin, &st)).open().map_err(|_| libc::EACCES)
}

/// Regular images and explicitly named block devices only. Never connect to a FIFO.
pub struct Disk(Reader, u64, i32);

impl Disk {
    fn open(name: &[u8]) -> Result<Self, String> {
        let pin = pin_file(name).map_err(|e| alloc::format!("open disk: Linux errno {e}"))?;
        let st = stat(pin.0)?;
        if !matches!(st.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFBLK) {
            return Err("expected an image or block device".into());
        }
        Self::measure(reopen(&pin)?, st.st_mode & libc::S_IFMT == libc::S_IFBLK)
    }
    fn measure(input: Reader, block: bool) -> Result<Self,String> {
        let end = unsafe { libc::lseek(input.descriptor(), 0, libc::SEEK_END) };
        if end < 0 { return Err(failure("disk size")); }
        let mut unit = 512i32;
        if block
            && unsafe { libc::ioctl(input.descriptor(), 0x1268, &raw mut unit) } < 0 {
            return Err(failure("BLKSSZGET"));
        }
        Ok(Self(input, end as u64, unit))
    }
    pub fn size(&self) -> u64 { self.1 }
    pub fn logical_sector(&self) -> i32 { self.2 }
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let limit = self.1.saturating_sub(offset).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < limit {
            let dst = &mut buf[done..limit];
            let n = unsafe {
                libc::pread(self.0.descriptor(), dst.as_mut_ptr().cast(), dst.len(), (offset + done as u64) as i64)
            };
            if n < 0 && errno() == libc::EINTR { continue; }
            if n < 0 { return Err(failure("read disk")); }
            if n == 0 { return Err("short disk read".into()); }
            done += n as usize;
        }
        Ok(done)
    }
}

pub fn disks(names: &[&[u8]]) -> Result<Vec<Result<Disk, String>>, String> {
    if names.len() > 128 { return Err("too many disks".into()); }
    let inputs: Vec<_> = names.iter().map(|name| Disk::open(name)).collect();
    let fds: Vec<_> = inputs.iter().flatten().map(|d| d.0.descriptor()).collect();
    sandbox::for_disks(&fds)?;
    Ok(inputs)
}

pub struct BuildRoot(pub(super) Fd);

pub fn confine(names: &[&[u8]]) -> Result<Vec<Operand>, String> {
    confine_with_root(names, None).map(|(operands, _)| operands)
}

/// Timed reports reopen the same pinned procfs files at each sample.
pub fn samples(names: &[&[u8]]) -> Result<Vec<Operand>, String> {
    let inputs: Vec<_> = names.iter().map(|name| Operand(pin_input(name))).collect();
    sandbox::for_samples(&inputs.iter().filter_map(Operand::pin).collect::<Vec<_>>())?;
    Ok(inputs)
}

/// Scratch inodes have no directory entries and disappear on the last close.
pub struct SortScratch([Fd; 2]);
#[derive(Clone, Copy)]
pub enum ScratchSide {
    First,
    Second,
}
impl SortScratch {
    pub fn read_at(&self, side: ScratchSide, offset: i64, buf: &mut [u8]) -> Result<usize, String> {
        loop {
            // SAFETY: buf is writable for buf.len() bytes and we own the descriptor.
            let n = unsafe {
                libc::pread(
                    self.0[side as usize].0,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    offset,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            if errno() != libc::EINTR {
                return Err(failure("read sort scratch"));
            }
        }
    }
    pub fn write_at(
        &self,
        side: ScratchSide,
        offset: &mut i64,
        mut bytes: &[u8],
    ) -> Result<(), String> {
        while !bytes.is_empty() {
            // SAFETY: bytes is live and the descriptor is an owned temporary inode.
            let n = unsafe {
                libc::pwrite(
                    self.0[side as usize].0,
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    *offset,
                )
            };
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            if n <= 0 {
                return Err(failure("write sort scratch"));
            }
            *offset = offset
                .checked_add(n as i64)
                .ok_or("sort scratch offset overflow")?;
            bytes = &bytes[n as usize..];
        }
        Ok(())
    }
}

/// Opening scratch can fail on a read-only rootfs. In-memory sorting still works.
pub fn sort_inputs(
    names: &[&[u8]],
    directory: &[u8],
) -> Result<(Vec<Operand>, Result<SortScratch, String>), String> {
    prepare_sort(names, directory, None, None)
}

type SortInputs = (Vec<Operand>, Result<SortScratch, String>);
/// Use the same atomic publication as sort, without allocating spill files.
pub fn filter_output(
    input: &[u8], output: &[u8], run: impl FnOnce(Reader, i32) -> Result<(), String>,
) -> Result<(), String> {
    let operand = Operand(pin_input(input));
    super::rewrite::sorted(output, libc::LOCK_EX | libc::LOCK_NB, |dir, fd| {
        sandbox::for_sort(operand.pin().as_slice(), None, Some(dir), Some(fd))?;
        run(operand.open()?, fd)
    })
}

pub fn sort_output(
    names: &[&[u8]], directory: &[u8], output: Option<&[u8]>,
    run: impl FnOnce(SortInputs, i32) -> Result<(), String>
) -> Result<(), String> {
    if let Some(name) = output {
        super::rewrite::sorted(name, libc::LOCK_EX | libc::LOCK_NB, |dir, fd| {
            run(prepare_sort(names, directory, Some(dir), Some(fd))?, fd)
        })
    } else {
        run(sort_inputs(names, directory)?, 1)
    }
}

fn prepare_sort(names: &[&[u8]], directory: &[u8], dir: Option<&Fd>, temp: Option<i32>) -> Result<SortInputs, String> {
    let operands: Vec<_> = names.iter().map(|name| Operand(pin_input(name))).collect();
    let pins: Vec<_> = operands.iter().filter_map(Operand::pin).collect();
    let scratch = super::pin_directory(directory).and_then(|dir| {
        let open = || {
            // O_EXCL with O_TMPFILE also prohibits linking the inode into the directory.
            let fd = unsafe {
                libc::openat(
                    dir.0,
                    c".".as_ptr(),
                    libc::O_TMPFILE | libc::O_EXCL | libc::O_RDWR | libc::O_CLOEXEC,
                    0o600 as libc::mode_t as libc::c_uint,
                )
            };
            // Some overlay filesystems lack O_TMPFILE. An anonymous memory
            // file has the same last-close lifetime and no pathname.
            let fd = if fd < 0 && errno() == libc::EOPNOTSUPP {
                unsafe { libc::syscall(libc::SYS_memfd_create, c"sort".as_ptr(), libc::MFD_CLOEXEC) as i32 }
            } else { fd };
            if fd < 0 {
                Err(failure("open sort scratch"))
            } else {
                Ok(Fd(fd))
            }
        };
        Ok(SortScratch([open()?, open()?]))
    });
    sandbox::for_sort(&pins, scratch.as_ref().ok().map(|s| &s.0), dir, temp)?;
    Ok((operands, scratch))
}
pub fn confine_with_root(
    names: &[&[u8]],
    root: Option<&[u8]>,
) -> Result<(Vec<Operand>, Option<BuildRoot>), String> {
    generator_inputs(names, root, None)
}

pub(super) fn generator_inputs(
    names: &[&[u8]],
    root: Option<&[u8]>,
    sink: Option<i32>,
) -> Result<(Vec<Operand>, Option<BuildRoot>), String> {
    let root = root.map(super::pin_directory).transpose()?;
    let operands: Vec<_> = names.iter().map(|name| Operand(pin_input(name))).collect();
    let pins: Vec<_> = operands.iter().filter_map(Operand::pin).collect();
    sandbox::generator_streams(&pins, root.as_ref(), sink)?;
    Ok((operands, root.map(BuildRoot)))
}
/// Pin the optional audit ID and both candidate databases before confinement.
/// An error on the unselected database must not prevent a successful lookup.
pub fn login_inputs(utmp: &[u8]) -> Result<(Option<Operand>, Operand, Operand), String> {
    let uid = database_input(b"/proc/self/loginuid", true, "loginuid")?;
    let passwd = Operand::explicit(b"/etc/passwd");
    let sessions = Operand::explicit(utmp);
    let mut pins = Vec::new();
    for file in [uid.as_ref(), Some(&passwd), Some(&sessions)] {
        if let Some(pin) = file.and_then(Operand::pin) {
            pins.push(pin);
        }
    }
    sandbox::for_streams(&pins, None)?;
    Ok((uid, passwd, sessions))
}

/// Check the pinned live database before opening it. Only an explicit input
/// can assume a cooperating pipe writer.
pub fn session_input(name: &[u8], live: bool) -> Result<Option<Operand>, String> {
    let file = database_input(name, live, "login database")?;
    if live && let Some(input) = &file && input.regular_size()?.is_none() {
        return Err("expected regular login database".into());
    }
    Ok(file)
}

/// Only the implicit live database may be absent. A dash is a literal filename here.
pub fn login_records(name: &[u8], live: bool) -> Result<Option<Operand>, String> {
    let file = session_input(name, live)?;
    let pins: Vec<_> = file.iter().filter_map(Operand::pin).collect();
    if live { sandbox::for_sessions(&pins)?; } else { sandbox::for_streams(&pins, None)?; }
    Ok(file)
}
pub fn database_input(name: &[u8], optional: bool, label: &str) -> Result<Option<Operand>, String> {
    let file = match pin_file(name) {
        Ok(fd) => Some(Operand(Ok(check_input(fd)?))),
        Err(libc::ENOENT) if optional => None,
        Err(e) => return Err(alloc::format!("pin {label}: Linux errno {e}")),
    };
    Ok(file)
}
fn pin_input(name: &[u8]) -> Result<Option<Fd>, String> {
    if name == b"-" {
        return Ok(None);
    }
    check_input(pin_file(name).map_err(|e| alloc::format!("pin input: Linux errno {e}"))?)
}
pub(super) fn pin_file(name: &[u8]) -> Result<Fd, i32> {
    let name = alloc::ffi::CString::new(name).map_err(|_| libc::EINVAL)?;
    let raw = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 { Err(errno()) } else { Ok(Fd(raw)) }
}
fn check_input(fd: Fd) -> Result<Option<Fd>, String> {
    let st = stat(fd.0)?;
    check_input_type(fd, &st)
}
fn anonymous_pipe(fd: &Fd) -> bool {
    let mut fs = core::mem::MaybeUninit::zeroed();
    const PIPEFS_MAGIC: libc::c_long = 0x50495045;
    unsafe { libc::fstatfs(fd.0, fs.as_mut_ptr()) == 0 && fs.assume_init().f_type as libc::c_long == PIPEFS_MAGIC }
}
fn check_input_type(fd: Fd, st: &libc::stat) -> Result<Option<Fd>, String> {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => {}
        libc::S_IFCHR if st.st_rdev == libc::makedev(1, 3) => {}
        libc::S_IFIFO => {
            if stat(0).is_ok_and(|stdin| (stdin.st_dev, stdin.st_ino) == (st.st_dev, st.st_ino))
                && anonymous_pipe(&fd) {
                return Ok(None);
            }
        }
        _ => return Err("expected a regular file, FIFO or null device".into()),
    }
    Ok(Some(fd))
}

pub enum SearchInput {
    File(Operand),
    Directory(usize),
}

pub struct SearchRoots(Vec<Fd>);

/// Pin a process before re-reading its identity. A recycled PID never receives
/// the signal through this descriptor.
pub struct TaskHandle(Fd);

pub fn signal_tree(signal: i32) -> Result<SearchRoots, String> {
    let root = super::pin_directory(b"/proc")?;
    sandbox::for_task_signal(&root, signal)?;
    Ok(SearchRoots(alloc::vec![root]))
}

impl TaskHandle {
    pub fn open(pid: u32) -> Result<Self, i32> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 { Err(errno()) } else { Ok(Self(Fd(fd as i32))) }
    }
    pub fn send(&self, signal: i32) -> Result<(), i32> {
        let rc = unsafe {
            libc::syscall(libc::SYS_pidfd_send_signal, self.0.0, signal, core::ptr::null::<libc::siginfo_t>(), 0)
        };
        if rc < 0 { Err(errno()) } else { Ok(()) }
    }
}

/// Apply one selection to the calling thread immediately before exec.
/// A single pidfd setns joins all selected namespaces together.
pub fn namespaces(pid: Option<u32>, selection: &[u8]) -> Result<(), String> {
    let mut flags = 0;
    for item in selection {
        flags |= match item {
            b'u' => libc::CLONE_NEWUTS,
            b'i' => libc::CLONE_NEWIPC,
            b'n' => libc::CLONE_NEWNET,
            b'm' => libc::CLONE_NEWNS,
            b'C' => libc::CLONE_NEWCGROUP,
            _ => return Err("invalid namespace selection".into()),
        };
    }
    if flags == 0 { return Err("empty namespace selection".into()); }
    if let Some(pid) = pid {
        let task = TaskHandle::open(pid).map_err(|e| alloc::format!("target PID: Linux errno {e}"))?;
        if unsafe { libc::setns(task.0.0, flags) } != 0 { return Err(failure("setns")); }
    } else {
        if unsafe { libc::unshare(flags) } != 0 { return Err(failure("unshare")); }
        if flags & libc::CLONE_NEWNS != 0 && unsafe {
            libc::mount(core::ptr::null(), c"/".as_ptr(), core::ptr::null(),
                        libc::MS_PRIVATE | libc::MS_REC, core::ptr::null())
        } != 0 { return Err(failure("make mounts private")); }
    }
    Ok(())
}

pub fn search_inputs(
    patterns: &[&[u8]],
    data: &[&[u8]],
    recursive: bool,
) -> Result<(Vec<Operand>, Vec<SearchInput>, SearchRoots), String> {
    let scripts: Vec<_> = patterns.iter().map(|s| Operand(pin_input(s))).collect();
    let mut roots = Vec::new();
    let files: Vec<_> = data
        .iter()
        .map(|name| {
            if recursive
                && *name != b"-"
                && let Ok(dir) = super::pin_directory(name)
            {
                let i = roots.len();
                roots.push(dir);
                SearchInput::Directory(i)
            } else {
                SearchInput::File(Operand(pin_input(name)))
            }
        })
        .collect();
    let pins: Vec<_> = scripts
        .iter()
        .filter_map(Operand::pin)
        .chain(files.iter().filter_map(|entry| match entry {
            SearchInput::File(f) => f.pin(),
            SearchInput::Directory(_) => None,
        }))
        .collect();
    if roots.is_empty() {
        sandbox::for_streams(&pins, None)?;
    } else {
        sandbox::for_trees(&pins, &roots)?;
    }
    Ok((scripts, files, SearchRoots(roots)))
}

impl Operand {
    pub fn explicit(name:&[u8])->Self {Self(pin_input(name))}
    pub(super) fn stdin() -> Self {
        Self(Ok(None))
    }
    pub(crate) fn pin(&self) -> Option<&Fd> {
        let fd = self.0.as_ref().ok()?.as_ref()?;
        // An inherited anonymous pipe has no filesystem path for a Landlock rule.
        if stat(fd.0).is_ok_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFIFO) && anonymous_pipe(fd) {
            return None;
        }
        Some(fd)
    }
    /// Size of a pinned regular input, without connecting to a FIFO.
    pub fn regular_size(&self) -> Result<Option<u64>, String> {
        let fd = self
            .0
            .as_ref()
            .map_err(Clone::clone)?
            .as_ref()
            .map_or(0, |pin| pin.0);
        let st = stat(fd)?;
        Ok((st.st_mode & libc::S_IFMT == libc::S_IFREG).then_some(st.st_size.max(0) as u64))
    }
    /// Configuration files have no cooperating writer. Check the same pin we reopen.
    pub(super) fn open_regular(&self) -> Result<Reader, i32> {
        if !matches!(self.regular_size(), Ok(Some(_))) {
            return Err(libc::EACCES);
        }
        self.open().map_err(|_| libc::EIO)
    }
    pub fn open(&self) -> Result<Reader, String> {
        match self.0.as_ref().map_err(Clone::clone)? {
            Some(pin) => reopen(pin),
            None => Ok(Reader::stdin()),
        }
    }
}
impl Reader {
    pub fn stdin() -> Self { Self(None) }
    pub fn modified(&self)->Result<(i64,i64),String>{let st=stat(self.descriptor())?;Ok((st.st_mtime,st.st_mtime_nsec))}
    pub(super) fn descriptor(&self) -> i32 {
        self.0.as_ref().map_or(0, |fd| fd.0)
    }
    /// Detect a regular input aliased to stdout, including through a hard link.
    pub fn same_regular_stdout(&self) -> Result<bool, String> {
        let output = stat(1)?;
        if output.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Ok(false);
        }
        let input = stat(self.descriptor())?;
        Ok((input.st_dev, input.st_ino) == (output.st_dev, output.st_ino))
    }
    pub fn read(&self, bytes: &mut [u8]) -> Result<usize, String> {
        self.read_until(bytes, ||false)
    }
    pub fn read_until(&self, bytes:&mut [u8], stopped:impl Fn()->bool) -> Result<usize,String> {
        loop {
            if stopped(){return Ok(0)}
            let n = unsafe {
                libc::read(
                    self.0.as_ref().map_or(0, |fd| fd.0),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            if errno() != libc::EINTR {
                return Err(failure("read"));
            }
        }
    }
    pub fn rewind_stdin(&self, unread: usize) {
        if self.0.is_none() && unread != 0 {
            // Pipes have no offset. Seekable stdin is shared with the parent.
            unsafe {
                libc::lseek(0, -(unread as i64), libc::SEEK_CUR);
            }
        }
    }
    /// Return `(st_size, st_blocks)` when this `Reader` owns a regular file (`fd >= 3`).
    pub fn regular_size_and_blocks(&self) -> Option<(u64, i64)> {
        let fd = self.0.as_ref()?.0;
        let st = super::stat_raw(fd).ok()?;
        if (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_size >= 0 {
            Some((st.st_size as u64, st.st_blocks as i64))
        } else {
            None
        }
    }
    /// Positional read on an owned file descriptor (`fd >= 3`) without mutating file offset.
    pub fn read_at(&self, offset: u64, mut dst: &mut [u8]) -> Result<usize, String> {
        let fd = self.0.as_ref().ok_or("cannot pread stdin")?.0;
        let mut total = 0usize;
        while !dst.is_empty() {
            let Ok(off) = i64::try_from(offset.saturating_add(total as u64)) else {
                break;
            };
            // SAFETY: `dst` is writable for `dst.len()` bytes and `fd` is owned by `self`.
            let n = unsafe { libc::pread(fd, dst.as_mut_ptr().cast(), dst.len(), off) };
            if n < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(failure("pread"));
            }
            if n == 0 {
                break;
            }
            total += n as usize;
            dst = &mut dst[n as usize..];
        }
        Ok(total)
    }
}
pub fn exit(status: i32) -> ! {
    unsafe { libc::_exit(status) }
}

impl BuildRoot {
    pub fn matches_type(&self, name: &[u8], directory: bool) -> Result<bool, String> {
        let Some(pin) = rooted_pin(&self.0, name)? else {
            return Ok(false);
        };
        Ok(stat(pin.0)?.st_mode & libc::S_IFMT
            == if directory {
                libc::S_IFDIR
            } else {
                libc::S_IFREG
            })
    }
    pub fn open(&self, name: &[u8]) -> Result<Reader, String> {
        rooted_reader(&self.0, name)?.ok_or_else(|| "pin build input: Linux errno 2".into())
    }
}

pub(super) fn rooted_reader(dir: &Fd, name: &[u8]) -> Result<Option<Reader>, String> {
    let Some(pin) = rooted_pin(dir, name)? else {
        return Ok(None);
    };
    if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err("expected a regular build input".into());
    }
    reopen(&pin).map(Some)
}

fn rooted_pin(dir: &Fd, name: &[u8]) -> Result<Option<Fd>, String> {
    // Pin without opening a device or FIFO. Resolve the entire lookup under
    // the selected root even when a directory is concurrently renamed.
    let scope = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
    optional_open(dir, name, libc::O_PATH, scope, "pin build input")
}

/// Keep the pinned procfs root across samples. Sleeping is the only extra operation.
pub fn sample_proc() -> Result<SearchRoots, String> {
    let root = super::pin_directory(b"/proc")?;
    sandbox::for_proc_sample(&root)?;
    Ok(SearchRoots(alloc::vec![root]))
}

impl SearchRoots {
    pub fn directories(&self, root: usize) -> Result<Vec<Vec<u8>>, String> {
        let dir = self.0.get(root).ok_or("invalid search root")?;
        let listing = tree_open(dir, b".", libc::O_DIRECTORY | libc::O_RDONLY)?;
        let entries = super::primitives::attributes::dir_entries(listing.0)
            .map_err(|e| alloc::format!("enumerate directory: Linux errno {e}"))?;
        Ok(entries.into_iter().filter_map(|(name, kind)| (kind == libc::DT_DIR).then_some(name)).collect())
    }

    /// Relative children for a two-root comparison. Reject special files
    /// instead of reporting two trees equal after silently skipping them.
    pub fn children(&self, root: usize, rel: &[u8]) -> Result<Vec<(Vec<u8>, bool)>, String> {
        let dir = self.0.get(root).ok_or("invalid search root")?;
        let listing = tree_open(dir, rel, libc::O_DIRECTORY | libc::O_RDONLY)?;
        super::primitives::attributes::dir_entries(listing.0)
            .map_err(|e| alloc::format!("enumerate directory: Linux errno {e}"))?
            .into_iter().map(|(name, kind)| {
                let directory = match kind {
                    libc::DT_REG => false,
                    libc::DT_DIR => true,
                    libc::DT_UNKNOWN => {
                        let pin = tree_open(&listing, &name, libc::O_PATH | libc::O_NOFOLLOW)?;
                        match stat(pin.0)?.st_mode & libc::S_IFMT {
                            libc::S_IFREG => false,
                            libc::S_IFDIR => true,
                            _ => return Err("unsupported tree entry".into()),
                        }
                    }
                    _ => return Err("unsupported tree entry".into()),
                };
                Ok((name, directory))
            }).collect()
    }

    pub fn regular(&self, root: usize, rel: &[u8]) -> Result<Operand, String> {
        let dir = self.0.get(root).ok_or("invalid search root")?;
        let pin = tree_open(dir, rel, libc::O_PATH | libc::O_NOFOLLOW)?;
        if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err("expected regular tree input".into());
        }
        Ok(Operand(Ok(Some(pin))))
    }

    /// Walk from the original root descriptor on every lookup, including after
    /// a directory rename. Never open a discovered FIFO, device or symlink.
    pub fn walk(
        &self,
        root: usize,
        include: impl Fn(&[u8]) -> bool,
        mut visit: impl FnMut(&[u8], Result<Reader, String>) -> Result<bool, String>,
    ) -> Result<bool, String> {
        let dir = self.0.get(root).ok_or("invalid search root")?;
        let mut pending = alloc::vec![(Vec::<u8>::new(), libc::DT_DIR)];
        let mut buf = [0; 8192];
        while let Some((relative, kind)) = pending.pop() {
            let name = if relative.is_empty() {
                b"."
            } else {
                relative.as_slice()
            };
            let handle = (|| {
                if kind != libc::DT_DIR {
                    let pin = tree_open(dir, name, libc::O_PATH | libc::O_NOFOLLOW)?;
                    match stat(pin.0)?.st_mode & libc::S_IFMT {
                        libc::S_IFREG => {
                            return Ok(if include(name.rsplit(|&b| b == b'/').next().unwrap()) {
                                Some(reopen(&pin)?)
                            } else {
                                None
                            });
                        }
                        libc::S_IFDIR => {}
                        _ => return Ok(None),
                    }
                }
                let listing = tree_open(dir, name, libc::O_DIRECTORY | libc::O_RDONLY)?;
                let start = pending.len();
                loop {
                    let n = unsafe {
                        libc::syscall(libc::SYS_getdents64, listing.0, buf.as_mut_ptr(), buf.len())
                    };
                    if n < 0 {
                        if errno() == libc::EINTR {
                            continue;
                        }
                        return Err(failure("enumerate directory"));
                    }
                    if n == 0 {
                        break;
                    }
                    let mut records = &buf[..n as usize];
                    while !records.is_empty() {
                        let (ty, leaf) = super::metadata::dirent(&mut records)?;
                        if leaf == b"." || leaf == b".." {
                            continue;
                        }
                        if !matches!(ty, libc::DT_DIR | libc::DT_UNKNOWN)
                            && !(ty == libc::DT_REG && include(leaf))
                        {
                            continue;
                        }
                        let mut child = relative.clone();
                        if !child.is_empty() {
                            child.push(b'/');
                        }
                        child.extend_from_slice(leaf);
                        pending.push((child, ty));
                    }
                }
                // A stack gives depth-first traversal in directory-stream order.
                pending[start..].reverse();
                Ok(None)
            })();
            if let Some(reader) = handle.transpose()
                && visit(name, reader)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub(super) fn tree_open(dir: &Fd, rel: &[u8], flags: i32) -> Result<Fd, String> {
    tree_lookup(dir, rel, flags)?.ok_or_else(|| "open search entry: Linux errno 2".into())
}

pub(super) fn tree_lookup(dir: &Fd, rel: &[u8], flags: i32) -> Result<Option<Fd>, String> {
    optional_open(dir, rel, flags, TREE_SCOPE, "open search entry")
}

const TREE_SCOPE: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;

fn optional_open(dir: &Fd, name: &[u8], flags: i32, scope: u64, op: &str) -> Result<Option<Fd>, String> {
    match relative_fd(dir, &path(name)?, flags, scope) {
        Ok(fd) => Ok(Some(fd)),
        Err(libc::ENOENT) => Ok(None),
        Err(e) => Err(alloc::format!("{op}: Linux errno {e}")),
    }
}

fn relative_fd(dir: &Fd, name: &core::ffi::CStr, flags: i32, scope: u64) -> Result<Fd, i32> {
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = scope;
    // The directory, terminated path and initialized options live through the call.
    let fd = unsafe {
        libc::syscall(libc::SYS_openat2, dir.0, name.as_ptr(), &how, size_of_val(&how))
    };
    if fd < 0 { Err(errno()) } else { Ok(Fd(fd as i32)) }
}

pub(super) fn reopen(pin: &Fd) -> Result<Reader, String> {
    let name = crate::proc_fd_cstr(pin.0);
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        Err(failure("open input"))
    } else {
        Ok(Reader(Some(Fd(raw as i32))))
    }
}

/// Read only the explicitly named script through its verified inode before
/// starting per-file editor workers. Script bytes are parsed inside confinement.
pub fn edit_script(name: &[u8]) -> Result<Vec<u8>, String> {
    let reader = Operand(pin_input(name)).open()?;
    let fd = reader.descriptor();
    super::read_bytes(fd, 64 << 20, "script exceeds 64 MiB", &stat(fd)?)
}

pub(super) fn named_reader(name:&[u8])->Result<Reader,String>{Operand(pin_input(name)).open()}

mod diff;
pub use diff::DiffKind;
mod storage;
pub use storage::*;

/// Read a snapshot before applying the ordinary stream parser restrictions.
/// SYSLOG_ACTION_READ_ALL leaves the kernel's ring and cursor unchanged.
pub fn kernel_log()->Result<Vec<u8>,String>{
    let capacity=unsafe{libc::syscall(libc::SYS_syslog,10,core::ptr::null_mut::<u8>(),0)};
    if capacity<0{return Err(failure("kernel log size"))}
    if capacity>16<<20{return Err("kernel log exceeds 16 MiB".into())}
    let mut bytes=alloc::vec![0u8;capacity as usize];
    let n=unsafe{libc::syscall(libc::SYS_syslog,3,bytes.as_mut_ptr(),capacity)};
    if n<0{return Err(failure("kernel log snapshot"))}
    sandbox::for_streams(&[],None)?;
    bytes.truncate(n as usize);
    Ok(bytes)
}

impl SearchRoots {
    pub fn bus_addresses(&self, usb:bool)->Result<Vec<Vec<u8>>,String>{
        let dir=self.0.first().ok_or("missing sysfs")?;
        let d=tree_open(dir,if usb{b"bus/usb/devices"}else{b"bus/pci/devices"},libc::O_DIRECTORY|libc::O_RDONLY)?;
        Ok(super::primitives::attributes::dir_entries(d.0)
            .map_err(|e|alloc::format!("enumerate bus: Linux errno {e}"))?
            .into_iter().map(|(name,_)|name).collect())
    }
    pub fn bus_attribute(&self,usb:bool,slot:&str,key:&str)->Result<Reader,String>{
        let dir=self.0.first().ok_or("missing sysfs")?;
        let bus=if usb{"usb"}else{"pci"};
        let name=alloc::format!("bus/{bus}/devices/{slot}/{key}");
        rooted_reader(dir,name.as_bytes())?.ok_or_else(||"missing bus attribute".into())
    }
}

mod descriptors;
pub use descriptors::descriptor_names;
