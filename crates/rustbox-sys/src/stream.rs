//! Read-only input operands for sed and grep. Pin permissions without connecting to FIFOs.
//! Each actual open happens on demand under Landlock and seccomp.
use super::{Fd, errno, failure, path, sandbox, stat};
use alloc::{string::String, vec::Vec};

pub struct Operand(Result<Option<Fd>, String>);
pub struct Reader(Option<Fd>);

pub struct BuildRoot(Fd);

pub fn confine(names: &[&[u8]]) -> Result<Vec<Operand>, String> {
    confine_with_root(names, None).map(|(operands, _)| operands)
}

pub fn confine_with_root(
    names: &[&[u8]],
    root: Option<&[u8]>,
) -> Result<(Vec<Operand>, Option<BuildRoot>), String> {
    let root = root.map(super::pin_directory).transpose()?;
    let operands: Vec<_> = names.iter().map(|name| Operand(pin_input(name))).collect();
    let pins: Vec<_> = operands.iter().filter_map(Operand::pin).collect();
    sandbox::for_streams(&pins, root.as_ref())?;
    Ok((operands, root.map(BuildRoot)))
}
fn pin_input(name: &[u8]) -> Result<Option<Fd>, String> {
    if name == b"-" {
        return Ok(None);
    }
    let name = path(name)?;
    let raw = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(failure("pin input"));
    }
    let fd = Fd(raw);
    let st = stat(fd.0)?;
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => {}
        libc::S_IFCHR if st.st_rdev == libc::makedev(1, 3) => {}
        libc::S_IFIFO => {
            // Landlock path rules cannot name an anonymous pipe. Only
            // the inherited stdin pipe already has read authority.
            if fd.0 != 0
                && stat(0).is_ok_and(|stdin| (stdin.st_dev, stdin.st_ino) == (st.st_dev, st.st_ino))
            {
                let mut fs = core::mem::MaybeUninit::uninit();
                if unsafe { libc::fstatfs(fd.0, fs.as_mut_ptr()) } != 0 {
                    return Err(failure("inspect input filesystem"));
                }
                const PIPEFS_MAGIC: libc::c_long = 0x50495045;
                if unsafe { fs.assume_init() }.f_type as libc::c_long == PIPEFS_MAGIC {
                    return Ok(None);
                }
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
    pub(super) fn stdin() -> Self {
        Self(Ok(None))
    }
    fn pin(&self) -> Option<&Fd> {
        self.0.as_ref().ok()?.as_ref()
    }
    pub fn open(&self) -> Result<Reader, String> {
        match self.0.as_ref().map_err(Clone::clone)? {
            Some(pin) => reopen(pin),
            None => Ok(Reader(None)),
        }
    }
}
impl Reader {
    pub(super) fn descriptor(&self) -> i32 {
        self.0.as_ref().map_or(0, |fd| fd.0)
    }
    pub fn read(&self, bytes: &mut [u8]) -> Result<usize, String> {
        loop {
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
}
pub fn exit(status: i32) -> ! {
    unsafe { libc::_exit(status) }
}

impl BuildRoot {
    pub fn open(&self, name: &[u8]) -> Result<Reader, String> {
        rooted_reader(&self.0, name)?.ok_or_else(|| "pin build input: Linux errno 2".into())
    }
}

pub(super) fn rooted_reader(dir: &Fd, name: &[u8]) -> Result<Option<Reader>, String> {
    // Pin without opening a device or FIFO. Resolve the entire lookup under
    // the selected root even when a directory is concurrently renamed.
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.0,
            path(name)?.as_ptr(),
            &how,
            core::mem::size_of_val(&how),
        )
    };
    if raw < 0 {
        if errno() == libc::ENOENT {
            return Ok(None);
        }
        return Err(failure("pin build input"));
    }
    let pin = Fd(raw as i32);
    if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err("expected a regular build input".into());
    }
    // Reopen the verified inode while its descriptor is still owned.
    reopen(&pin).map(Some)
}

impl SearchRoots {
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

fn tree_open(dir: &Fd, rel: &[u8], flags: i32) -> Result<Fd, String> {
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.0,
            path(rel)?.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    if fd < 0 {
        Err(failure("open search entry"))
    } else {
        Ok(Fd(fd as i32))
    }
}

pub(super) fn reopen(pin: &Fd) -> Result<Reader, String> {
    let name = path(alloc::format!("/proc/self/fd/{}", pin.0).as_bytes())?;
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
