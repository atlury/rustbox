//! Bind each requested directory entry to its parent before applying Landlock.
use super::{ByteMap, Sys};
use crate::{Fd, errno, sandbox};
use alloc::{ffi::CString, string::String, vec::Vec};

pub(crate) const DIRECTORY: i32 = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
pub(crate) const EXCLUSIVE: i32 = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EntryOp {
    MakeDir,
    Fifo,
    BlockNode,
    CharNode,
    RemoveDir,
    TempFile,
    TempDir,
    TempName,
}
pub(crate) struct Entries {
    dirs: ByteMap<Fd>,
    known_dirs: Vec<Vec<u8>>,
    names: Vec<Vec<u8>>,
    template: Option<Vec<u8>>,
    op: EntryOp,
}
fn trim(p: &[u8]) -> &[u8] {
    let len = p
        .iter()
        .rposition(|&b| b != b'/')
        .map_or(usize::from(!p.is_empty()), |i| i + 1);
    &p[..len]
}
fn parent(p: &[u8]) -> (&[u8], &[u8]) {
    match p.iter().rposition(|&b| b == b'/') {
        Some(i) => (trim(&p[..=i]), &p[i + 1..]),
        None => (b".", p),
    }
}
pub(super) fn pin(p: &[u8]) -> Result<Fd, i32> {
    let path = CString::new(p).map_err(|_| libc::EINVAL)?;
    let fd = unsafe { libc::open(path.as_ptr(), DIRECTORY) };
    if fd < 0 { Err(errno()) } else { Ok(Fd(fd)) }
}
fn cv(n: i32) -> Result<(), i32> {
    if n == 0 { Ok(()) } else { Err(errno()) }
}
impl Entries {
    fn has_known_dir(&self, p: &[u8]) -> bool {
        self.known_dirs
            .binary_search_by(|s| s.as_slice().cmp(p))
            .is_ok()
    }
    fn has_name(&self, p: &[u8]) -> bool {
        self.names
            .binary_search_by(|s| s.as_slice().cmp(p))
            .is_ok()
    }
    fn at(&self, p: &[u8]) -> Result<(i32, CString), i32> {
        let p = trim(p);
        let (dir, leaf) = parent(p);
        if !self.has_name(p) && self.template.as_deref() != Some(dir) {
            return Err(libc::EPERM);
        }
        if leaf.is_empty() {
            return Err(if p == b"/" { libc::EBUSY } else { libc::ENOENT });
        }
        Ok((
            self.dirs.get(dir).ok_or(libc::ENOENT)?.0,
            CString::new(leaf).map_err(|_| libc::EINVAL)?,
        ))
    }
}
impl Sys {
    pub fn entry_inputs(
        &mut self,
        paths: &[&[u8]],
        parents: bool,
        op: EntryOp,
    ) -> Result<(), String> {
        let temp = matches!(op, EntryOp::TempFile | EntryOp::TempDir | EntryOp::TempName);
        let mut entries = Entries {
            dirs: ByteMap::new(),
            known_dirs: Vec::new(),
            names: Vec::new(),
            template: None,
            op,
        };
        for &p in paths {
            let mut name = trim(p);
            loop {
                let (dir, _) = parent(name);
                // Existing parents of mkdir -p require only a metadata observation.
                if !temp && op == EntryOp::MakeDir && parents && pin(name).is_ok() {
                    entries.known_dirs.push(name.to_vec());
                } else {
                    if entries.dirs.get(dir).is_none()
                        && let Ok(fd) = pin(dir)
                    {
                        entries.dirs.insert(dir.to_vec(), fd);
                    }
                    entries.names.push(name.to_vec());
                }
                if temp {
                    entries.template = Some(dir.to_vec());
                }
                if !parents || !name.contains(&b'/') || dir == name {
                    break;
                }
                name = dir;
            }
        }
        entries.known_dirs.sort_unstable();
        entries.known_dirs.dedup();
        entries.names.sort_unstable();
        entries.names.dedup();
        sandbox::for_entries(op, &entries.dirs.values().collect::<Vec<_>>())?;
        self.entries = Some(entries);
        Ok(())
    }
    pub fn get_umask(&self) -> u32 {
        let old = unsafe { libc::umask(0) };
        unsafe { libc::umask(old) };
        old
    }
    pub fn make_fifo(&self, name: &[u8], mode: u32, exact: bool) -> Result<(), i32> {
        self.make_node(name, mode, exact, EntryOp::Fifo, 0)
    }
    pub fn make_node(&self, name: &[u8], mode: u32, exact: bool, kind: EntryOp, dev: u64) -> Result<(), i32> {
        let ty = match kind {
            EntryOp::Fifo => libc::S_IFIFO,
            EntryOp::BlockNode => libc::S_IFBLK,
            EntryOp::CharNode => libc::S_IFCHR,
            _ => return Err(libc::EINVAL),
        };
        let entries = self.entries.as_ref().filter(|e| e.op == kind).ok_or(libc::EPERM)?;
        if dev > u32::MAX.into() { return Err(libc::EINVAL); }
        // mknodat with a trailing slash must not create the trimmed name.
        if name.ends_with(b"/") {
            return Err(libc::ENOENT);
        }
        let (dir, leaf) = entries.at(name)?;
        let mask = exact.then(|| unsafe { libc::umask(0) });
        let result =
            cv(unsafe { libc::mknodat(dir, leaf.as_ptr(), ty | (mode & 0o777), dev) });
        if let Some(old) = mask {
            unsafe { libc::umask(old) };
        }
        result
    }
    pub fn make_directory(&mut self, name: &[u8], mode: u32, exact: bool) -> Result<(), i32> {
        let entries = self.entries.as_mut().ok_or(libc::EPERM)?;
        if !matches!(entries.op, EntryOp::MakeDir | EntryOp::TempDir) {
            return Err(libc::EPERM);
        }
        let p = trim(name);
        if entries.has_known_dir(p) {
            return Err(libc::EEXIST);
        }
        let (dir, leaf) = entries.at(p)?;
        let mask = if exact {
            Some(unsafe { libc::umask(0) })
        } else {
            None
        };
        let made = cv(unsafe { libc::mkdirat(dir, leaf.as_ptr(), mode) });
        if let Some(old) = mask {
            unsafe { libc::umask(old) };
        }
        if entries.names.iter().any(|other| parent(other).0 == p) {
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat,
                    dir,
                    leaf.as_ptr(),
                    DIRECTORY | libc::O_NOFOLLOW,
                ) as i32
            };
            if fd >= 0 {
                entries.dirs.insert(p.to_vec(), Fd(fd));
            }
        }
        made
    }
    pub fn entry_is_directory(&self, name: &[u8]) -> bool {
        let Some(e) = &self.entries else { return false };
        let p = trim(name);
        if e.has_known_dir(p) {
            return true;
        }
        let Ok((dir, leaf)) = e.at(p) else {
            return false;
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat,
                dir,
                leaf.as_ptr(),
                DIRECTORY | libc::O_NOFOLLOW,
            ) as i32
        };
        if fd < 0 {
            return false;
        }
        drop(Fd(fd));
        true
    }
    pub fn remove_directory(&self, name: &[u8]) -> Result<(), i32> {
        let e = self.entries.as_ref().ok_or(libc::EPERM)?;
        if !matches!(e.op, EntryOp::RemoveDir | EntryOp::TempDir) {
            return Err(libc::EPERM);
        }
        let (dir, leaf) = e.at(name)?;
        cv(unsafe { libc::unlinkat(dir, leaf.as_ptr(), libc::AT_REMOVEDIR) })
    }
    pub fn create_temporary(&self, name: &[u8]) -> Result<(), i32> {
        let e = self.entries.as_ref().ok_or(libc::EPERM)?;
        if e.op != EntryOp::TempFile {
            return Err(libc::EPERM);
        }
        let (dir, leaf) = e.at(name)?;
        Self::temporary_at(dir, &leaf)
    }
    pub fn create_private_file(&self, path: &[u8]) -> Result<(), i32> {
        Self::temporary_at(libc::AT_FDCWD, &CString::new(path).map_err(|_| libc::EINVAL)?)
    }
    fn temporary_at(dir: i32, leaf: &core::ffi::CStr) -> Result<(), i32> {
        let fd = unsafe {
            libc::syscall(libc::SYS_openat, dir, leaf.as_ptr(), EXCLUSIVE, 0o600u32) as i32
        };
        if fd < 0 {
            return Err(errno());
        }
        cv(unsafe { libc::close(fd) })
    }
    pub fn unused_temporary(&self, name: &[u8]) -> Result<bool, i32> {
        let e = self.entries.as_ref().ok_or(libc::EPERM)?;
        let (dir, leaf) = e.at(name)?;
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat,
                dir,
                leaf.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) as i32
        };
        if fd < 0 {
            return if errno() == libc::ENOENT {
                Ok(true)
            } else {
                Err(errno())
            };
        }
        drop(Fd(fd));
        Ok(false)
    }
    pub fn random_bytes(&self, mut buf: &mut [u8]) -> Result<(), i32> {
        while !buf.is_empty() {
            let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(errno());
            }
            if n == 0 {
                return Err(libc::EIO);
            }
            buf = &mut buf[n as usize..];
        }
        Ok(())
    }
}
impl Sys {
    pub fn unlink_temporary(&self, name: &[u8]) -> Result<(), i32> {
        let e = self.entries.as_ref().ok_or(libc::EPERM)?;
        if e.op != EntryOp::TempFile {
            return Err(libc::EPERM);
        }
        let (dir, leaf) = e.at(name)?;
        cv(unsafe { libc::unlinkat(dir, leaf.as_ptr(), 0) })
    }
    pub fn entry_is_symlink(&self, name: &[u8]) -> bool {
        let Some(e) = &self.entries else { return false };
        let Ok((dir, leaf)) = e.at(name) else {
            return false;
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat,
                dir,
                leaf.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) as i32
        };
        if fd < 0 {
            return false;
        }
        let fd = Fd(fd);
        crate::stat(fd.0).is_ok_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFLNK)
    }
    pub fn nonempty_entry_dir(&self, name: &[u8]) -> Result<bool, i32> {
        let e = self.entries.as_ref().ok_or(libc::EPERM)?;
        let (dir, leaf) = e.at(name)?;
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat,
                dir,
                leaf.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) as i32
        };
        if fd < 0 {
            return Err(errno());
        }
        let fd = Fd(fd);
        let mut buf = [0u8; 4096];
        loop {
            let n =
                unsafe { libc::syscall(libc::SYS_getdents64, fd.0, buf.as_mut_ptr(), buf.len()) };
            if n == 0 {
                return Ok(false);
            }
            if n < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(errno());
            }
            let mut records = &buf[..n as usize];
            while !records.is_empty() {
                let (_, name) = crate::metadata::dirent(&mut records).map_err(|_| libc::EIO)?;
                if name != b"." && name != b".." {
                    return Ok(true);
                }
            }
        }
    }
}
