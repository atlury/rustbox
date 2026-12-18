//! Operand-scoped directory entries shared by cp, install, ln and mv.
use super::{AT_FDCWD, FileKind, FileStat, Sys};
use crate::{
    Fd, errno,
    paths::{Inode, Paths},
    sandbox,
};
use alloc::{ffi::CString, string::String, vec::Vec};
use core::{
    mem,
    ops::{Deref, DerefMut},
};
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Job {
    Copy,
    Install,
    Link,
    Move,
    Extract,
    Compress,
    Inspect,
    Insert,
    Unload,
}
/// An output slot resolved once without following the final symlink.
/// Both updates use the same descriptor even if the name changes.
pub struct OutputLink {
    pin: Inode,
}

impl OutputLink {
    pub fn times(&self, ts: [(i64, i64); 2]) -> Result<(), i32> {
        let times = ts.map(|(tv_sec, tv_nsec)| libc::timespec { tv_sec, tv_nsec });
        raw(unsafe {
            libc::syscall(libc::SYS_utimensat, self.pin.0.0, super::attributes::empty_path(),
                          times.as_ptr(), libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) as i32
        }).map(drop)
    }
    pub fn owner(&self, uid: u32, gid: u32) -> Result<(), i32> {
        raw(unsafe {
            libc::fchownat(self.pin.0.0, super::attributes::empty_path(), uid, gid,
                           libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW)
        }).map(drop)
    }
}

struct Slot {
    path: Vec<u8>,
    base: Vec<u8>,
    dir: Fd,
    rel: Vec<u8>,
}
pub struct Files<'a> {
    sys: &'a mut Sys,
    job: Job,
    sealed: bool,
    ancestors: bool,
    source_pins: Vec<(Vec<u8>, Vec<u8>, Inode)>,
    inputs: Vec<Slot>,
    outputs: Vec<Slot>,
    suffix: Vec<u8>,
    proc: Fd,
    link_errors: Vec<(Vec<u8>, bool, i32)>,
    exchange: bool,
    copy_links: bool,
}
impl Deref for Files<'_> {
    type Target = Sys;
    fn deref(&self) -> &Sys {
        self.sys
    }
}
impl DerefMut for Files<'_> {
    fn deref_mut(&mut self) -> &mut Sys {
        self.sys
    }
}
fn null_device(st: &FileStat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFCHR && st.st_rdev == libc::makedev(1, 3)
}
fn raw(v: i32) -> Result<i32, i32> {
    if v < 0 { Err(errno()) } else { Ok(v) }
}
fn c(p: &[u8]) -> Result<CString, i32> {
    CString::new(p).map_err(|_| libc::EINVAL)
}
fn parts(p: &[u8]) -> (&[u8], &[u8]) {
    match p.iter().rposition(|&b| b == b'/') {
        Some(0) => (b"/", &p[1..]),
        Some(i) => (&p[..i], &p[i + 1..]),
        None => (b".", p),
    }
}
// Only for matching slots. Linux must still see a final slash or dot at lookup.
fn clean(p: &[u8]) -> Vec<u8> {
    let mut r = Vec::new();
    if p.starts_with(b"/") {
        r.push(b'/')
    }
    for s in p
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty() && *s != b".")
    {
        if !r.is_empty() && !r.ends_with(b"/") {
            r.push(b'/')
        }
        r.extend_from_slice(s)
    }
    if r.is_empty() && !p.is_empty() {
        r.push(b'.')
    }
    r
}
fn ending(p: &[u8]) -> &'static [u8] {
    let end = p.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    if p[..end].ends_with(b"/.") {
        b"/."
    } else if end < p.len() {
        b"/"
    } else {
        b""
    }
}
fn under<'a>(path: &'a [u8], root: &[u8]) -> Option<&'a [u8]> {
    if path == root {
        return Some(b"");
    }
    if root == b"." && !path.starts_with(b"/") {
        return Some(path);
    }
    if root == b"/" {
        return path.strip_prefix(b"/");
    }
    path.strip_prefix(root)?.strip_prefix(b"/")
}
fn cat(p: &[u8], s: &[u8]) -> Vec<u8> {
    if s.is_empty() {
        return p.to_vec();
    }
    let mut r = p.to_vec();
    if !r.is_empty() && !r.ends_with(b"/") {
        r.push(b'/')
    }
    r.extend_from_slice(s);
    r
}
fn within(p: &[u8]) -> bool {
    !p.starts_with(b"/") && !p.split(|&b| b == b'/').any(|v| v == b"..")
}
pub(super) fn at2(dir: i32, name: &[u8], flags: i32) -> Result<Fd, i32> {
    use super::attributes::{LOOKUPS, lookup_arg};
    let idx = LOOKUPS
        .iter()
        .position(|f| *f == flags)
        .ok_or(libc::EINVAL)?;
    raw(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            c(name)?.as_ptr(),
            lookup_arg(idx),
            mem::size_of::<libc::open_how>(),
        ) as i32
    })
    .map(Fd)
}
impl Slot {
    fn new(p: &[u8], parents: bool) -> Result<Self, i32> {
        let path = clean(p);
        let (mut base, mut rel) = parts(&path);
        if path == b"/" || path == b"." {
            base = &path;
            rel = b"."
        }
        let mut rest = rel.to_vec();
        loop {
            match super::entries::pin(base) {
                Ok(dir) => {
                    if !within(&rest) {
                        return Err(libc::EXDEV);
                    }
                    return Ok(Self {
                        base: base.to_vec(),
                        rel: rest,
                        dir,
                        path,
                    });
                }
                Err(libc::ENOENT) if parents && !matches!(base, b"/" | b".") => {
                    let (next, leaf) = parts(base);
                    rest = cat(leaf, &rest);
                    base = next;
                }
                Err(e) => return Err(e),
            }
        }
    }
    fn relative(&self, p: &[u8], suffix: &[u8], parents: bool) -> Option<Vec<u8>> {
        if let Some(child) = under(p, &self.path) {
            return within(child).then(|| cat(&self.rel, child));
        }
        if let Some(s) = p.strip_prefix(self.path.as_slice())
            && !s.is_empty()
            && !s.contains(&b'/')
            && (s == suffix
                || s.strip_prefix(b".~")
                    .and_then(|n| n.strip_suffix(b"~"))
                    .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit)))
        {
            let mut r = self.rel.clone();
            r.extend_from_slice(s);
            return Some(r);
        }
        if parents && under(&self.path, p).is_some() {
            let r = under(p, &self.base)?;
            if !r.is_empty() && within(r) {
                return Some(r.to_vec());
            }
        }
        None
    }
}
impl<'a> Files<'a> {
    pub fn new(sys: &'a mut Sys, job: Job) -> Result<Self, String> {
        Ok(Self {
            sys,
            job,
            sealed: false,
            ancestors: false,
            source_pins: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            suffix: Vec::new(),
            proc: crate::pin_directory(b"/proc/self/fd")?,
            link_errors: Vec::new(),
            exchange: false,
            copy_links: false,
        })
    }
    pub fn paths(&self) -> Paths {
        Paths(())
    }
    /// Grant publication below the directory itself, never its parent.
    pub fn output_tree(&mut self, root: &[u8]) -> Result<(), String> {
        if self.sealed || self.job != Job::Extract {
            return Err("invalid directory grant".into());
        }
        let path = clean(root);
        self.outputs.push(Slot {
            path: path.clone(), base: path, rel: b".".to_vec(),
            dir: crate::pin_directory(root)?,
        });
        Ok(())
    }
    /// Only a move with --exchange may install an entry in the source parent.
    pub fn set_exchange(&mut self, exchange: bool) {
        self.exchange = exchange && matches!(self.job, Job::Move);
    }
    pub fn set_copy_links(&mut self, copy_links: bool) {
        self.copy_links = copy_links && matches!(self.job, Job::Copy);
    }
    pub fn prepare(
        &mut self,
        src: &[&[u8]],
        dst: &[Vec<u8>],
        suffix: &[u8],
        parents: bool,
        anchor: Option<&[u8]>,
    ) -> Result<(), String> {
        // Preserve failed link operands separately from grants. Symbolic
        // links do not require the source to resolve, and a batch may
        // still have usable operands after one failed parent lookup.
        self.link_errors.clear();
        self.inputs.clear();
        for s in src {
            match Slot::new(s, false) {
                Ok(slot) => self.inputs.push(slot),
                Err(e) if self.job == Job::Link => self.link_errors.push((clean(s), false, e)),
                Err(_) => {}
            }
        }
        let anchored = anchor
            .map(|root| {
                let path = clean(root);
                if let Ok(dir) = crate::pin_directory(root) {
                    Ok(Slot {
                        path: path.clone(),
                        base: path,
                        dir,
                        rel: b".".to_vec(),
                    })
                } else {
                    Slot::new(root, parents)
                }
            })
            .transpose()
            .map_err(|e| alloc::format!("pin destination directory: Linux errno {e}"))?;
        for d in dst {
            if let Some(a) = &anchored {
                let p = clean(d);
                let child = under(&p, &a.path)
                    .filter(|v| within(v))
                    .ok_or("destination leaves the selected directory")?;
                let dir = raw(unsafe { libc::fcntl(a.dir.0, libc::F_DUPFD_CLOEXEC, 3) })
                    .map(Fd)
                    .map_err(|_| "pin destination")?;
                self.outputs.push(Slot {
                    rel: cat(&a.rel, child),
                    path: p,
                    base: a.base.clone(),
                    dir,
                });
            } else {
                match Slot::new(d, parents) {
                    Ok(slot) => self.outputs.push(slot),
                    Err(e) if self.job == Job::Link => self.link_errors.push((clean(d), true, e)),
                    Err(_) => {}
                }
            }
        }
        self.suffix = suffix.to_vec();
        self.ancestors = parents;

        if self.job != Job::Link && !self.exchange {
            for p in src {
                // Following even a dangling link can change its access time
                // before a no-follow copy samples the source metadata.
                let follow = !matches!(self.job, Job::Move) && !self.copy_links;
                if let Ok(pin) = self.paths().pin(p, follow) {
                    let st = pin.metadata().map_err(|_| "cannot inspect file operand")?;
                    if matches!(st.st_mode & libc::S_IFMT, libc::S_IFDIR | libc::S_IFREG) || null_device(&st) {
                        self.source_pins.push((p.to_vec(), clean(p), pin))
                    }
                }
            }
        }
        let ip = self.inputs.iter().map(|s| &s.dir).collect::<Vec<_>>();
        let op = self.outputs.iter().map(|s| &s.dir).collect::<Vec<_>>();

        let reads = self
            .source_pins
            .iter()
            .map(|(_, _, p)| &p.0)
            .collect::<Vec<_>>();
        super::attributes::pin_page(None, self.job == Job::Extract)?;
        sandbox::for_files(self.job, &ip, &op, &reads, self.proc.0, self.exchange)?;
        self.sealed = true;
        Ok(())
    }
    fn slot(&self, p: &[u8], write: bool) -> Result<(&Fd, Vec<u8>), i32> {
        if !self.sealed {
            return Err(libc::EPERM);
        }
        let p = clean(p);
        for s in &self.outputs {
            if let Some(r) = s.relative(&p, &self.suffix, self.ancestors) {
                return Ok((&s.dir, r));
            }
        }
        // A move may remove or rename an input, never create under it
        // solely because it has a source pin. Keep all destination lookups
        // on the output slots, even for a mixed-mount batch.
        if !write {
            for (_, cleaned, pin) in &self.source_pins {
                if let Some(child) = under(&p, cleaned)
                    && !child.is_empty()
                    && within(child)
                {
                    return Ok((&pin.0, child.to_vec()));
                }
            }
            for s in &self.inputs {
                if let Some(child) = under(&p, &s.path)
                    && within(child)
                {
                    return Ok((&s.dir, cat(&s.rel, child)));
                }
            }
        }
        // No grant matched. Only reproduce an error for the same
        // operand and access direction. Never retry the lookup by name.
        for (path, output, error) in &self.link_errors {
            if *output == write && *path == p {
                return Err(*error);
            }
        }
        Err(libc::EACCES)
    }
    fn entry(&self, p: &[u8], write: bool) -> Result<(Fd, CString), i32> {
        let (d, r) = self.slot(p, write)?;
        let (dir, leaf) = parts(&r);
        let suffix = ending(p);
        if leaf.is_empty() || leaf == b"." || leaf == b".." || suffix == b"/." {
            return Err(libc::EINVAL);
        }
        let parent = at2(d.0, dir, libc::O_PATH | libc::O_DIRECTORY)?;
        let start = r.len() - leaf.len();
        let mut name = r;
        name.extend_from_slice(suffix);
        Ok((parent, c(&name[start..])?))
    }
    fn inode(&self, p: &[u8], follow: bool, write: bool) -> Result<Inode, i32> {
        let (d, mut r) = self.slot(p, write)?;
        r.extend_from_slice(ending(p));
        at2(
            d.0,
            &r,
            libc::O_PATH | if follow { 0 } else { libc::O_NOFOLLOW },
        )
        .map(Inode)
    }
    pub fn stat(&self, p: &[u8], follow: bool) -> Result<FileStat, i32> {
        if !self.sealed {
            return Sys::reference_stat(p, follow);
        }
        if follow && let Some((_, _, pin)) = self.source_pins.iter().find(|(n, _, _)| n == p) {
            return pin.metadata();
        }
        match self.slot(p, false) {
            Ok(_) => self.inode(p, follow, false)?.metadata(),
            Err(_) => self.paths().pin(p, follow)?.metadata(),
        }
    }
    pub fn lstat_kind(&self, p: &[u8]) -> Result<FileKind, i32> {
        Ok(match self.stat(p, false)?.st_mode & libc::S_IFMT {
            libc::S_IFDIR => FileKind::Dir,
            libc::S_IFLNK => FileKind::Symlink,
            _ => FileKind::Other,
        })
    }
    pub fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> {
        self.inode(p, false, false)?.target()
    }
    pub fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        let p = clean(p);
        let fd = if let Some(s) = self.outputs.iter().find(|s| s.base == p) {
            at2(s.dir.0, b".", libc::O_RDONLY | libc::O_DIRECTORY)?
        } else {
            let (d, r) = self.slot(&p, false)?;
            at2(d.0, &r, libc::O_RDONLY | libc::O_DIRECTORY)?
        };
        super::attributes::dir_entries(fd.0)
    }
    fn data(&self, p: &[u8], write: bool, regular: bool) -> Result<Fd, i32> {
        if !write && let Some((_, _, pin)) = self.source_pins.iter().find(|(n, _, _)| n == p) {
            return self.reopen_data(pin, false, regular);
        }
        let pin = self.inode(p, true, write)?;
        self.reopen_data(&pin, write, regular)
    }
    fn reopen_data(&self, pin: &Inode, write: bool, regular: bool) -> Result<Fd, i32> {
        let st = pin.metadata()?;
        let ty = st.st_mode & libc::S_IFMT;
        if ty != libc::S_IFREG && (regular || ty != libc::S_IFDIR) && (write || !null_device(&st)) {
            return Err(if ty == libc::S_IFDIR {
                libc::EISDIR
            } else {
                libc::EINVAL
            });
        }
        let n = crate::fd_num_cstr(pin.0.0);
        let flags = libc::O_NONBLOCK
            | libc::O_CLOEXEC
            | if write && regular {
                libc::O_WRONLY
            } else {
                libc::O_RDONLY
            };
        raw(unsafe { libc::syscall(libc::SYS_openat, self.proc.0, n.as_ptr(), flags) as i32 })
            .map(Fd)
    }
    pub fn regular_bytes(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let file = self.data(path, false, true)?;
        let mut bytes = Vec::new();
        let mut buf = [0u8; 32768];
        loop {
            let n = self.read_fd(file.0, &mut buf)?;
            if n == 0 {
                return Ok(bytes);
            }
            if bytes.len() + n > 256 << 20 {
                return Err(libc::EFBIG);
            }
            bytes.extend_from_slice(&buf[..n]);
        }
    }
    pub fn regular_pread<T>(
        &self,
        path: &[u8],
        f: impl FnOnce(&dyn Fn(u64, &mut [u8]) -> Result<usize, i32>) -> Option<T>,
    ) -> Result<Option<T>, i32> {
        let file = self.data(path, false, true)?;
        let pread = |mut offset: u64, mut buf: &mut [u8]| -> Result<usize, i32> {
            let mut total = 0usize;
            while !buf.is_empty() {
                let off = i64::try_from(offset).map_err(|_| libc::EINVAL)?;
                let n = unsafe {
                    libc::syscall(
                        libc::SYS_pread64,
                        file.0,
                        buf.as_mut_ptr(),
                        buf.len(),
                        off,
                    )
                };
                if n < 0 {
                    let e = super::errno();
                    if e == libc::EINTR {
                        continue;
                    }
                    return Err(e);
                }
                if n == 0 {
                    break;
                }
                let k = n as usize;
                total += k;
                offset += k as u64;
                buf = &mut buf[k..];
            }
            Ok(total)
        };
        Ok(f(&pread))
    }
    // Only the normal kernel checks are supported. No force or ignore-version flags.
    pub fn insert_module(&self, path: &[u8], parameters: &[u8], compressed: bool) -> Result<(), i32> {
        if self.job != Job::Insert || !self.sealed { return Err(libc::EPERM); }
        let fd = self.data(path, false, true)?;
        let args = c(parameters)?;
        let flags = if compressed { 4u32 } else { 0 }; // MODULE_INIT_COMPRESSED_FILE
        // SAFETY: the pinned regular file and NUL-terminated parameters outlive the call.
        raw(unsafe { libc::syscall(libc::SYS_finit_module, fd.0, args.as_ptr(), flags) } as i32).map(drop)
    }
    pub fn remove_module(&self, name: &[u8]) -> Result<(), i32> {
        if self.job != Job::Unload || !self.sealed { return Err(libc::EPERM); }
        let name = c(name)?;
        // SAFETY: the kernel reads the live CString and receives no force flag.
        raw(unsafe { libc::syscall(libc::SYS_delete_module, name.as_ptr(), libc::O_NONBLOCK) } as i32).map(drop)
    }
    pub fn open_file_read(&self, p: &[u8]) -> Result<i32, i32> {
        self.data(p, false, true).map(take)
    }
    pub fn open_wr_only_existing(&self, p: &[u8]) -> Result<i32, i32> {
        self.data(p, true, true).map(take)
    }
    pub fn open_truncate_target(&self, p: &[u8], _: bool) -> Result<i32, i32> {
        let f = self.data(p, true, true)?;
        self.ftruncate_fd(f.0, 0)?;
        Ok(take(f))
    }
    pub fn open_create_mode(
        &self,
        p: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        let (d, n) = self.entry(p, true)?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_openat,
                d.0,
                n.as_ptr(),
                super::entries::EXCLUSIVE,
                mode & 0o7777,
            ) as i32
        };
        match raw(rc).map(Fd) {
            Ok(fd) => Ok(take(fd)),
            Err(libc::EEXIST) if !excl => {
                if trunc {
                    self.open_truncate_target(p, true)
                } else {
                    self.open_wr_only_existing(p)
                }
            }
            Err(e) => Err(e),
        }
    }
    pub fn mkdir(&self, p: &[u8], m: u32) -> Result<(), i32> {
        let (d, n) = self.entry(p, true)?;
        raw(unsafe { libc::mkdirat(d.0, n.as_ptr(), m) }).map(drop)
    }
    pub fn unlink_at(&self, fd: i32, p: &[u8], dir: bool) -> Result<(), i32> {
        if fd != AT_FDCWD {
            return Err(libc::EPERM);
        }
        let (d, n) = self.entry(p, !matches!(self.job, Job::Move))?;
        raw(unsafe { libc::unlinkat(d.0, n.as_ptr(), if dir { libc::AT_REMOVEDIR } else { 0 }) })
            .map(drop)
    }
    pub fn unlink(&self, p: &[u8]) -> Result<(), i32> {
        self.unlink_at(AT_FDCWD, p, false)
    }
    pub fn rmdir(&self, p: &[u8]) -> Result<(), i32> {
        self.unlink_at(AT_FDCWD, p, true)
    }
    pub fn symlink(&self, src: &[u8], dst: &[u8]) -> Result<(), i32> {
        let (d, n) = self.entry(dst, true)?;
        raw(unsafe { libc::symlinkat(c(src)?.as_ptr(), d.0, n.as_ptr()) }).map(drop)
    }
    pub fn linkat_follow(&self, src: &[u8], dst: &[u8], follow: bool) -> Result<(), i32> {
        let (a, s) = self.entry(src, false)?;
        let (b, d) = self.entry(dst, true)?;
        raw(unsafe {
            libc::linkat(
                a.0,
                s.as_ptr(),
                b.0,
                d.as_ptr(),
                if follow { libc::AT_SYMLINK_FOLLOW } else { 0 },
            )
        })
        .map(drop)
    }
    fn rename_flags(&self, src: &[u8], dst: &[u8], flags: u32) -> Result<(), i32> {
        let (a, s) = self.entry(src, !matches!(self.job, Job::Move))?;
        let (b, d) = self.entry(dst, true)?;
        raw(unsafe {
            libc::syscall(libc::SYS_renameat2, a.0, s.as_ptr(), b.0, d.as_ptr(), flags) as i32
        })
        .map(drop)
    }
    pub fn rename_noreplace(&self, s: &[u8], d: &[u8], no: bool) -> Result<(), i32> {
        self.rename_flags(s, d, u32::from(no))
    }
    pub fn rename_exchange(&self, s: &[u8], d: &[u8]) -> Result<(), i32> {
        self.rename_flags(s, d, 2)
    }
    pub fn mkfifo(&self, p: &[u8], m: u32) -> Result<(), i32> {
        self.mknod(p, libc::S_IFIFO | m, 0)
    }
    pub fn mknod(&self, p: &[u8], m: u32, dev: u64) -> Result<(), i32> {
        let (d, n) = self.entry(p, true)?;
        raw(unsafe { libc::mknodat(d.0, n.as_ptr(), m, dev) }).map(drop)
    }
    pub fn euidaccess(&self, p: &[u8], mode: i32) -> Result<(), i32> {
        self.inode(p, true, false)?.check_access(mode)
    }
    pub fn lseek_whence(&self, f: i32, n: i64, w: i32) -> Result<i64, i32> {
        let p = unsafe { libc::lseek(f, n, w) };
        if p < 0 { Err(errno()) } else { Ok(p) }
    }
    pub fn ficlone_fd(&self, d: i32, s: i32) -> Result<(), i32> {
        raw(unsafe { libc::ioctl(d, 0x40049409, s) }).map(drop)
    }
    pub fn copy_file_range_fd(&self, src_fd: i32, dst_fd: i32, len: usize) -> Result<usize, i32> {
        loop {
            let n = unsafe {
                libc::syscall(
                    libc::SYS_copy_file_range,
                    src_fd,
                    core::ptr::null_mut::<libc::off_t>(),
                    dst_fd,
                    core::ptr::null_mut::<libc::off_t>(),
                    len,
                    0u32,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
    }
    pub fn chmod_path(&self, p: &[u8], m: u32) -> Result<(), i32> {
        self.install_metadata(p, None, None, m)
    }
    pub fn install_metadata(&self, p: &[u8], u: Option<u32>, g: Option<u32>, mode: u32) -> Result<(), i32> {
        // Keep one handle across chown. The new owner may be the only one
        // permitted to open the private 0600 file afterwards.
        let fd = self.writable_meta(p)?;
        if u.is_some() || g.is_some() {
            Self::set_owner(&fd, u, g)?;
        }
        raw(unsafe { libc::fchmod(fd.0, mode) }).map(drop)
    }
    pub fn output_link(&self, p: &[u8]) -> Result<OutputLink, i32> {
        if !matches!(self.job, Job::Copy | Job::Move) {
            return Err(libc::EPERM);
        }
        let pin = self.inode(p, false, true)?;
        if pin.metadata()?.st_mode & libc::S_IFMT != libc::S_IFLNK {
            return Err(libc::EINVAL);
        }
        Ok(OutputLink { pin })
    }
    fn writable_meta(&self, p: &[u8]) -> Result<Fd, i32> {
        let inode = self.inode(p, false, true)?;
        let t = inode.metadata()?.st_mode & libc::S_IFMT;
        if t == libc::S_IFDIR {
            return self.reopen_data(&inode, false, false);
        }
        if t != libc::S_IFREG {
            return Err(libc::EOPNOTSUPP);
        }
        self.reopen_data(&inode, true, true)
            .or_else(|_| self.reopen_data(&inode, false, true))
    }
    pub fn chown_path(
        &self,
        p: &[u8],
        u: Option<u32>,
        g: Option<u32>,
        follow: bool,
    ) -> Result<(), i32> {
        if !follow && self.lstat_kind(p)? == FileKind::Symlink {
            return Err(libc::EOPNOTSUPP);
        }
        Self::set_owner(&self.writable_meta(p)?, u, g)
    }
    fn set_owner(f: &Fd, u: Option<u32>, g: Option<u32>) -> Result<(), i32> {
        raw(unsafe { libc::fchown(f.0, u.unwrap_or(u32::MAX), g.unwrap_or(u32::MAX)) }).map(drop)
    }
    pub fn utimensat_path(
        &self,
        _: Option<i32>,
        p: Option<&[u8]>,
        ts: Option<[(i64, i64); 2]>,
        no: bool,
    ) -> Result<(), i32> {
        let p = p.ok_or(libc::EINVAL)?;
        if no && self.lstat_kind(p)? == FileKind::Symlink {
            return Err(libc::EOPNOTSUPP);
        }
        let f = self.writable_meta(p)?;
        let t = ts.map(|v| v.map(|(tv_sec, tv_nsec)| libc::timespec { tv_sec, tv_nsec }));
        raw(unsafe {
            libc::syscall(
                libc::SYS_utimensat,
                f.0,
                core::ptr::null::<libc::c_char>(),
                t.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
                0,
            ) as i32
        })
        .map(drop)
    }
    pub fn xattr_get(&self, p: &[u8], n: &[u8], follow: bool) -> Result<Vec<u8>, i32> {
        if !follow && self.lstat_kind(p)? == FileKind::Symlink {
            return Err(libc::EOPNOTSUPP);
        }
        let f = self.data(p, false, false)?;
        let n = c(n)?;
        super::attributes::attr_bytes(|v, l| unsafe { libc::fgetxattr(f.0, n.as_ptr(), v, l) })
    }
    pub fn xattr_list(&self, p: &[u8], follow: bool) -> Result<Vec<Vec<u8>>, i32> {
        if !follow && self.lstat_kind(p)? == FileKind::Symlink {
            return Err(libc::EOPNOTSUPP);
        }
        let f = self.data(p, false, false)?;
        let b =
            super::attributes::attr_bytes(|v, l| unsafe { libc::flistxattr(f.0, v.cast(), l) })?;
        Ok(b.split(|&b| b == 0)
            .filter(|n| !n.is_empty())
            .map(<[u8]>::to_vec)
            .collect())
    }
    pub fn xattr_set(
        &self,
        p: &[u8],
        n: &[u8],
        v: &[u8],
        flags: i32,
        follow: bool,
    ) -> Result<(), i32> {
        if !follow && self.lstat_kind(p)? == FileKind::Symlink {
            return Err(libc::EOPNOTSUPP);
        }
        let f = self.writable_meta(p)?;
        raw(unsafe { libc::fsetxattr(f.0, c(n)?.as_ptr(), v.as_ptr().cast(), v.len(), flags) })
            .map(drop)
    }
    pub fn xattr_remove(&self, p: &[u8], n: &[u8], follow: bool) -> Result<(), i32> {
        if !follow && self.lstat_kind(p)? == FileKind::Symlink {
            return Err(libc::EOPNOTSUPP);
        }
        let f = self.writable_meta(p)?;
        raw(unsafe { libc::fremovexattr(f.0, c(n)?.as_ptr()) }).map(drop)
    }
    pub fn sync_parent(&self, p: &[u8]) -> Result<(), i32> {
        let (base, rel) = self.slot(p, true)?;
        let dir = at2(base.0, parts(&rel).0, libc::O_RDONLY | libc::O_DIRECTORY)?;
        self.fsync_fd(dir.0, false)
    }
    /// Directory entry identity, including names that do not exist yet.
    pub fn output_key(&self, p: &[u8]) -> Result<(u64, u64, CString), i32> {
        let (parent, name) = self.entry(p, true)?;
        let st = self.fstat_fd(parent.0)?;
        Ok((st.st_dev, st.st_ino, name))
    }
    /// Register one destination and its staging sibling before prepare seals the job.
    /// Both slots must use the same open directory, even if its name is replaced.
    pub fn stage_pair(&mut self, dst: &[u8], tmp: &[u8], parents: bool) -> Result<(), i32> {
        if self.sealed || !matches!(self.job, Job::Copy | Job::Install | Job::Move) {
            return Err(libc::EPERM);
        }
        let output = Slot::new(dst, parents)?;
        let path = clean(tmp);
        let (parent, leaf) = parts(&path);
        if leaf.is_empty() || leaf == b".." || leaf == b"." || path == output.path {
            return Err(libc::EINVAL);
        }
        // A directory-only operand ending in /. already covers its children.
        if parent == output.path {
            self.outputs.push(output);
            return Ok(());
        }
        if parent != parts(&output.path).0 {
            return Err(libc::EXDEV);
        }
        let rel = under(&path, &output.base).ok_or(libc::EXDEV)?;
        if !within(rel) {
            return Err(libc::EXDEV);
        }
        let dir = Fd(raw(unsafe { libc::fcntl(output.dir.0, libc::F_DUPFD_CLOEXEC, 3) })?);
        let sibling = Slot { rel: rel.to_vec(), path, base: output.base.clone(), dir };
        self.outputs.push(output);
        self.outputs.push(sibling);
        Ok(())
    }
}
fn take(fd: Fd) -> i32 {
    let raw = fd.0;
    mem::forget(fd);
    raw
}
