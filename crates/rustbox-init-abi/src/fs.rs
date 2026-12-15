//! Linux paths, directory iteration and the file operations used by PID 1.
pub use crate::io::File;
use crate::{
    cvt,
    io::{Error, ErrorKind, Result},
    time::SystemTime,
};
use alloc::{borrow::Cow, ffi::CString, string::String, vec::Vec};
use core::{ffi::CStr, fmt, ops::Deref};
use libc as c;

pub(crate) fn cpath(p: impl AsRef<[u8]>) -> Result<CString> {
    CString::new(p.as_ref()).map_err(|_| ErrorKind::InvalidInput.into())
}

pub(crate) fn with_cpath<T>(p: impl AsRef<[u8]>, f: impl FnOnce(&CStr) -> Result<T>) -> Result<T> {
    let bytes = p.as_ref();
    if bytes.contains(&0) {
        return Err(ErrorKind::InvalidInput.into());
    }
    if bytes.len() < 256 {
        let mut buf = [0u8; 256];
        buf[..bytes.len()].copy_from_slice(bytes);
        // SAFETY: `bytes` has no interior NULs and `buf[bytes.len()] == 0`.
        let cs = unsafe { CStr::from_bytes_with_nul_unchecked(&buf[..=bytes.len()]) };
        return f(cs);
    }
    let owned = cpath(bytes)?;
    f(&owned)
}

#[repr(transparent)]
#[derive(PartialEq, Eq, Debug)]
pub struct Path([u8]);
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Debug)]
pub struct PathBuf(Vec<u8>);
impl AsRef<[u8]> for Path {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl AsRef<[u8]> for PathBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Deref for PathBuf {
    type Target = Path;
    fn deref(&self) -> &Path {
        Path::new(&self.0)
    }
}
impl From<&str> for PathBuf {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}
impl PartialEq<str> for Path {
    fn eq(&self, other: &str) -> bool {
        &self.0 == other.as_bytes()
    }
}
impl PathBuf {
    pub fn clear(&mut self) {
        self.0.clear()
    }
    pub fn as_path(&self) -> &Path {
        self
    }
}
impl Path {
    pub fn new<T: AsRef<[u8]> + ?Sized>(p: &T) -> &Self {
        // Path is a transparent byte slice, including non-UTF-8 names.
        unsafe { &*(p.as_ref() as *const [u8] as *const Self) }
    }
    pub fn to_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }
    pub fn display(&self) -> impl fmt::Display + '_ {
        self.to_string_lossy()
    }
    pub fn to_path_buf(&self) -> PathBuf {
        PathBuf(self.0.to_vec())
    }
    pub fn is_absolute(&self) -> bool {
        self.0.starts_with(b"/")
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn exists(&self) -> bool {
        metadata(self).is_ok()
    }
    pub fn is_symlink(&self) -> bool {
        symlink_metadata(self).is_ok_and(|m| m.is_symlink())
    }
    pub fn is_dir(&self) -> bool {
        metadata(self).is_ok_and(|m| m.is_dir())
    }
    pub fn is_file(&self) -> bool {
        metadata(self).is_ok_and(|m| m.is_file())
    }
    pub fn join(&self, tail: impl AsRef<[u8]>) -> PathBuf {
        let tail = tail.as_ref();
        if tail.starts_with(b"/") || self.0.is_empty() {
            return PathBuf(tail.to_vec());
        }
        let mut bytes = self.0.to_vec();
        if !bytes.ends_with(b"/") {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(tail);
        PathBuf(bytes)
    }
    pub fn parent(&self) -> Option<&Self> {
        let end = self.0.iter().rposition(|&x| x != b'/')? + 1;
        let i = self.0[..end].iter().rposition(|&x| x == b'/').map_or(0, |n| n.max(1));
        Some(Self::new(&self.0[..i]))
    }
    pub fn file_name(&self) -> Option<&Self> {
        self.0.rsplit(|&x| x == b'/').find(|x| !x.is_empty()).map(Self::new)
    }
    pub fn extension(&self) -> Option<&Self> {
        let name = &self.file_name()?.0;
        let i = name.iter().rposition(|&x| x == b'.')?;
        (i > 0).then(|| Self::new(&name[i + 1..]))
    }
    pub fn with_extension(&self, ext: String) -> PathBuf {
        let mut bytes = self.0.to_vec();
        if let Some(old) = self.extension() {
            bytes.truncate(bytes.len() - 1 - old.0.len());
        }
        bytes.push(b'.');
        bytes.extend_from_slice(ext.as_bytes());
        PathBuf(bytes)
    }
}

pub struct Permissions(u32);
impl Permissions {
    pub fn from_mode(mode: u32) -> Self {
        Self(mode)
    }
    pub fn mode(&self) -> u32 {
        self.0
    }
}
pub struct Metadata(c::stat);
impl Metadata {
    pub fn file_type(&self) -> &Self {
        self
    }
    pub fn is_dir(&self) -> bool {
        self.mode() & c::S_IFMT == c::S_IFDIR
    }
    pub fn is_file(&self) -> bool {
        self.mode() & c::S_IFMT == c::S_IFREG
    }
    pub fn is_symlink(&self) -> bool {
        self.mode() & c::S_IFMT == c::S_IFLNK
    }
    pub fn permissions(&self) -> Permissions {
        Permissions(self.mode())
    }
    pub fn mode(&self) -> u32 {
        self.0.st_mode
    }
    pub fn uid(&self) -> u32 {
        self.0.st_uid
    }
    pub fn gid(&self) -> u32 {
        self.0.st_gid
    }
    pub fn dev(&self) -> u64 {
        self.0.st_dev
    }
    pub fn ino(&self) -> u64 {
        self.0.st_ino
    }
    pub fn nlink(&self) -> u64 {
        self.0.st_nlink as u64
    }
    pub fn len(&self) -> u64 {
        self.0.st_size as u64
    }
    pub fn modified(&self) -> Result<SystemTime> {
        Ok(SystemTime::from_parts(self.0.st_mtime, self.0.st_mtime_nsec))
    }
}
fn stat(get: impl FnOnce(*mut c::stat) -> i32) -> Result<Metadata> {
    let mut s = core::mem::MaybeUninit::uninit();
    cvt(get(s.as_mut_ptr()))?;
    Ok(Metadata(unsafe { s.assume_init() }))
}
pub fn metadata(path: impl AsRef<[u8]>) -> Result<Metadata> {
    with_cpath(path, |p| stat(|s| unsafe { c::stat(p.as_ptr(), s) }))
}
pub fn symlink_metadata(path: impl AsRef<[u8]>) -> Result<Metadata> {
    with_cpath(path, |p| stat(|s| unsafe { c::lstat(p.as_ptr(), s) }))
}
pub fn set_permissions(path: impl AsRef<[u8]>, m: Permissions) -> Result<()> {
    with_cpath(path, |p| cvt(unsafe { c::chmod(p.as_ptr(), m.0) }).map(|_| ()))
}
pub fn fchown(f: &File, u: Option<u32>, g: Option<u32>) -> Result<()> {
    cvt(unsafe { c::fchown(f.0, u.unwrap_or(u32::MAX), g.unwrap_or(u32::MAX)) })?;
    Ok(())
}
impl File {
    pub fn open(p: impl AsRef<[u8]>) -> Result<Self> {
        OpenOptions::new().read(true).open(p)
    }
    pub fn metadata(&self) -> Result<Metadata> {
        stat(|s| unsafe { c::fstat(self.0, s) })
    }
    pub fn set_len(&self, n: u64) -> Result<()> {
        cvt(unsafe { c::ftruncate(self.0, n as _) })?;
        Ok(())
    }
    pub fn set_permissions(&self, m: Permissions) -> Result<()> {
        cvt(unsafe { c::fchmod(self.0, m.0) })?;
        Ok(())
    }
    pub fn sync_all(&self) -> Result<()> {
        cvt(unsafe { c::fsync(self.0) })?;
        Ok(())
    }
}

pub struct OpenOptions {
    read: bool,
    write: bool,
    flags: i32,
    mode: u32,
}
impl OpenOptions {
    pub fn new() -> Self {
        Self { read: false, write: false, flags: 0, mode: 0o666 }
    }
    pub fn mode(&mut self, m: u32) -> &mut Self {
        self.mode = m;
        self
    }
    pub fn read(&mut self, v: bool) -> &mut Self {
        self.read = v;
        self
    }
    pub fn write(&mut self, v: bool) -> &mut Self {
        self.write = v;
        self
    }
    pub fn custom_flags(&mut self, v: i32) -> &mut Self {
        self.flags |= v & !c::O_ACCMODE;
        self
    }
    fn flag(&mut self, mask: i32, on: bool) -> &mut Self {
        if on {
            self.flags |= mask
        } else {
            self.flags &= !mask
        }
        self
    }
    pub fn create(&mut self, v: bool) -> &mut Self {
        self.flag(c::O_CREAT, v)
    }
    pub fn create_new(&mut self, v: bool) -> &mut Self {
        self.flag(c::O_CREAT | c::O_EXCL, v)
    }
    pub fn append(&mut self, v: bool) -> &mut Self {
        self.flag(c::O_APPEND, v)
    }
    pub fn truncate(&mut self, v: bool) -> &mut Self {
        self.flag(c::O_TRUNC, v)
    }
    pub fn open(&self, p: impl AsRef<[u8]>) -> Result<File> {
        let access = match (self.read, self.write || self.flags & c::O_APPEND != 0) {
            (true, true) => c::O_RDWR,
            (true, false) => c::O_RDONLY,
            (false, true) => c::O_WRONLY,
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        with_cpath(p, |cp| {
            cvt(unsafe { c::open(cp.as_ptr(), c::O_CLOEXEC | self.flags | access, self.mode) })
                .map(File)
        })
    }
}
pub fn read(p: impl AsRef<[u8]>) -> Result<Vec<u8>> {
    File::open(p)?.read_bytes(usize::MAX)
}
pub fn read_to_string(p: impl AsRef<[u8]>) -> Result<String> {
    File::open(p)?.read_text(usize::MAX)
}
pub fn write(p: impl AsRef<[u8]>, data: impl AsRef<[u8]>) -> Result<()> {
    OpenOptions::new().write(true).create(true).truncate(true).open(p)?.write_all(data.as_ref())
}
pub fn copy(src: impl AsRef<[u8]>, dst: impl AsRef<[u8]>) -> Result<()> {
    let input = File::open(src)?;
    let src = input.metadata()?;
    let mode = src.mode() & 0o7777;
    let output = OpenOptions::new().write(true).create(true).mode(mode).open(dst)?;
    let dst = output.metadata()?;
    if (src.dev(), src.ino()) == (dst.dev(), dst.ino()) {
        return Err(Error::from_raw_os_error(c::EINVAL));
    }
    output.set_len(0)?;
    let mut done = false;
    if src.is_file() && dst.is_file() && src.len() > 0 {
        let mut copied = 0u64;
        loop {
            let rc = unsafe {
                c::syscall(
                    c::SYS_copy_file_range,
                    input.0,
                    core::ptr::null_mut::<c::off_t>(),
                    output.0,
                    core::ptr::null_mut::<c::off_t>(),
                    1usize << 30,
                    0u32,
                )
            };
            if rc > 0 {
                copied += rc as u64;
            } else if rc == 0 {
                if copied > 0 {
                    done = true;
                }
                break;
            } else {
                let err = crate::get_errno();
                if err == c::EINTR {
                    continue;
                }
                if matches!(
                    err,
                    c::EXDEV | c::EINVAL | c::EOPNOTSUPP | c::ENOSYS | c::EPERM | c::EBADF
                ) {
                    break;
                }
                return Err(Error::from_raw_os_error(err));
            }
        }
    }
    if !done {
        let mut buf = [0; 16384];
        loop {
            match input.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => output.write_all(&buf[..n])?,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    output.set_permissions(Permissions(mode))
}
#[cfg(test)]
#[test]
fn copy_checks_open_files_before_truncation() {
    let dir = std::format!("/tmp/init-copy-{}", std::process::id());
    std::fs::create_dir(&dir).unwrap();
    let src = std::format!("{dir}/log");
    let dst = std::format!("{src}.1");
    write(&src, b"data").unwrap();
    std::fs::hard_link(&src, &dst).unwrap();
    assert_eq!(copy(&src, &dst).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(read(&src).unwrap(), b"data");
    remove_file(&dst).unwrap();
    write(&dst, b"old contents").unwrap();
    copy(&src, &dst).unwrap();
    assert_eq!(read(&dst).unwrap(), b"data");
    remove_dir_all(&dir).unwrap();
}
pub fn rename(a: impl AsRef<[u8]>, b: impl AsRef<[u8]>) -> Result<()> {
    with_cpath(a, |ca| {
        with_cpath(b, |cb| cvt(unsafe { c::rename(ca.as_ptr(), cb.as_ptr()) }).map(|_| ()))
    })
}
pub fn symlink(a: impl AsRef<[u8]>, b: impl AsRef<[u8]>) -> Result<()> {
    with_cpath(a, |ca| {
        with_cpath(b, |cb| cvt(unsafe { c::symlink(ca.as_ptr(), cb.as_ptr()) }).map(|_| ()))
    })
}
pub fn symlink_pinned(target: impl AsRef<[u8]>, linkpath: impl AsRef<[u8]>, replace: bool) -> Result<()> {
    let p = Path::new(linkpath.as_ref());
    let parent = p.parent().unwrap_or_else(|| Path::new(b"."));
    let parent_bytes = if parent.0.is_empty() { &b"."[..] } else { &parent.0 };
    let name = p.file_name().ok_or_else(|| Error::from_raw_os_error(c::EINVAL))?;
    let dir = with_cpath(parent_bytes, |cp| {
        cvt(unsafe { c::open(cp.as_ptr(), c::O_RDONLY | c::O_DIRECTORY | c::O_CLOEXEC) }).map(File)
    })?;
    with_cpath(target, |ctarget| {
        with_cpath(name, |cname| {
            if replace {
                let _ = unsafe { c::unlinkat(dir.0, cname.as_ptr(), 0) };
            }
            match cvt(unsafe { c::symlinkat(ctarget.as_ptr(), dir.0, cname.as_ptr()) }) {
                Ok(_) => Ok(()),
                Err(e) if !replace && e.kind() == ErrorKind::AlreadyExists => Ok(()),
                Err(e) => Err(e),
            }
        })
    })
}
pub fn read_link(p: impl AsRef<[u8]>) -> Result<PathBuf> {
    let mut buf = [0u8; 4096];
    let n = with_cpath(p, |cp| {
        Ok(unsafe { c::readlink(cp.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) })
    })?;
    if n < 0 {
        return Err(Error::last_os_error());
    }
    if n as usize == buf.len() {
        return Err(Error::from_raw_os_error(c::ENAMETOOLONG));
    }
    Ok(PathBuf(buf[..n as usize].to_vec()))
}
pub fn canonicalize(p: impl AsRef<[u8]>) -> Result<PathBuf> {
    let mut buf = [0; c::PATH_MAX as usize];
    let ok = with_cpath(p, |cp| {
        Ok(!unsafe { c::realpath(cp.as_ptr(), buf.as_mut_ptr()) }.is_null())
    })?;
    if !ok {
        return Err(Error::last_os_error());
    }
    Ok(PathBuf(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_bytes().to_vec()))
}
pub fn create_dir_all(p: impl AsRef<[u8]>) -> Result<()> {
    fn inner(mut path: &[u8]) -> Result<()> {
        while path.len() > 1 && path.ends_with(b"/") {
            path = &path[..path.len() - 1];
        }
        if path.is_empty() || path == b"/" {
            return Ok(());
        }
        match with_cpath(path, |cp| cvt(unsafe { c::mkdir(cp.as_ptr(), 0o777) })) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists && Path::new(path).is_dir() => {
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Some(parent) = Path::new(path).parent() {
                    if !parent.is_empty() && parent != "/" {
                        inner(parent.as_ref())?;
                        return match with_cpath(path, |cp| {
                            cvt(unsafe { c::mkdir(cp.as_ptr(), 0o777) })
                        }) {
                            Ok(_) => Ok(()),
                            Err(e2)
                                if e2.kind() == ErrorKind::AlreadyExists
                                    && Path::new(path).is_dir() =>
                            {
                                Ok(())
                            }
                            Err(e2) => Err(e2),
                        };
                    }
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    inner(p.as_ref())
}
pub fn remove_file(p: impl AsRef<[u8]>) -> Result<()> {
    with_cpath(p, |cp| cvt(unsafe { c::unlink(cp.as_ptr()) }).map(|_| ()))
}
pub fn remove_dir(p: impl AsRef<[u8]>) -> Result<()> {
    with_cpath(p, |cp| cvt(unsafe { c::rmdir(cp.as_ptr()) }).map(|_| ()))
}
pub struct Entry {
    dir: alloc::rc::Rc<PathBuf>,
    name: PathBuf,
    d_type: u8,
}
impl Entry {
    pub fn path(&self) -> PathBuf {
        self.dir.join(&self.name)
    }
    pub fn file_name(&self) -> PathBuf {
        self.name.clone()
    }
    pub fn metadata(&self) -> Result<Metadata> {
        symlink_metadata(self.path())
    }
    pub fn is_dir_hint(&self) -> Option<bool> {
        match self.d_type {
            c::DT_DIR => Some(true),
            c::DT_UNKNOWN => None,
            _ => Some(false),
        }
    }
}
pub struct Entries {
    dir: alloc::rc::Rc<PathBuf>,
    stream: *mut c::DIR,
    done: bool,
}
impl Drop for Entries {
    fn drop(&mut self) {
        unsafe {
            c::closedir(self.stream);
        }
    }
}
pub fn read_dir(p: impl AsRef<[u8]>) -> Result<Entries> {
    let stream = with_cpath(&p, |cp| Ok(unsafe { c::opendir(cp.as_ptr()) }))?;
    if stream.is_null() {
        return Err(Error::last_os_error());
    }
    Ok(Entries { dir: alloc::rc::Rc::new(Path::new(&p).to_path_buf()), stream, done: false })
}
impl Iterator for Entries {
    type Item = Result<Entry>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            crate::set_errno(0);
            let item = unsafe { c::readdir(self.stream) };
            if item.is_null() {
                self.done = true;
                return (crate::get_errno() != 0).then(|| Err(Error::last_os_error()));
            }
            let d_type = unsafe { (*item).d_type };
            let name = unsafe { CStr::from_ptr((*item).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                return Some(Ok(Entry {
                    dir: self.dir.clone(),
                    name: PathBuf(name.to_vec()),
                    d_type,
                }));
            }
        }
    }
}

// Descend through open directories. Never traverse a replacement symlink.
pub fn remove_dir_all(p: impl AsRef<[u8]>) -> Result<()> {
    struct DirGuard(*mut c::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                c::closedir(self.0);
            }
        }
    }
    fn remove(parent: i32, name: &CStr) -> Result<()> {
        let fd = cvt(unsafe {
            c::openat(parent, name.as_ptr(), c::O_RDONLY | c::O_DIRECTORY | c::O_NOFOLLOW | c::O_CLOEXEC)
        })?;
        let stream = unsafe { c::fdopendir(fd) };
        if stream.is_null() {
            let e = Error::last_os_error();
            drop(File(fd));
            return Err(e);
        }
        let guard = DirGuard(stream);
        loop {
            crate::set_errno(0);
            let item = unsafe { c::readdir(guard.0) };
            if item.is_null() {
                let err = crate::get_errno();
                if err != 0 {
                    return Err(Error::from_raw_os_error(err));
                }
                break;
            }
            let child_name = unsafe { CStr::from_ptr((*item).d_name.as_ptr()) };
            let bytes = child_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let d_type = unsafe { (*item).d_type };
            if d_type == c::DT_DIR {
                remove(fd, child_name)?;
            } else if let Err(e) = cvt(unsafe { c::unlinkat(fd, child_name.as_ptr(), 0) }) {
                if e.raw_os_error() != Some(c::EISDIR) {
                    return Err(e);
                }
                remove(fd, child_name)?;
            }
        }
        drop(guard);
        cvt(unsafe { c::unlinkat(parent, name.as_ptr(), c::AT_REMOVEDIR) })?;
        Ok(())
    }
    if symlink_metadata(&p)?.is_symlink() {
        return remove_file(p);
    }
    with_cpath(p, |cp| remove(c::AT_FDCWD, cp))
}
