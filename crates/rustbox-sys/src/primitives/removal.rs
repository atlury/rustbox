//! Pin explicit parents and descend only through verified directory handles.
use super::{ByteMap, Sys};
use crate::{Fd, errno, sandbox};
use alloc::{ffi::CString, rc::Rc, string::String, vec::Vec};

pub const AT_FDCWD: i32 = libc::AT_FDCWD;
pub(crate) const DIR: i32 = libc::O_DIRECTORY | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
pub(crate) const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;

pub(crate) struct Removal(ByteMap<Result<(Rc<Fd>, CString), i32>>);
pub(super) fn part(p: &[u8]) -> Result<(Fd, CString), i32> {
    part_with(p, |parent| crate::pin_directory(parent).map_err(|_| errno()))
}

fn part_with<'a, D: core::borrow::Borrow<Fd>>(
    p: &'a [u8],
    pin: impl FnOnce(&'a [u8]) -> Result<D, i32>,
) -> Result<(D, CString), i32> {
    let end = p.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    if end == 0 && !p.is_empty() {
        return Ok((
            pin(b"/")?,
            CString::from(c"."),
        ));
    }
    let stripped = &p[..end];
    let (parent, leaf) = stripped
        .iter()
        .rposition(|&c| c == b'/')
        .map_or((b".".as_slice(), stripped), |i| {
            (&stripped[..=i], &stripped[i + 1..])
        });
    let dir = pin(parent)?;
    let leaf = CString::new(leaf).map_err(|_| libc::EINVAL)?;
    if end != p.len() {
        let s = crate::stat(open(dir.borrow().0, &leaf, PIN)?.0).map_err(|_| errno())?;
        if s.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(libc::ENOTDIR);
        }
    }
    Ok((dir, leaf))
}
fn open(fd: i32, leaf: &core::ffi::CStr, flags: i32) -> Result<Fd, i32> {
    let raw = unsafe { libc::syscall(libc::SYS_openat, fd, leaf.as_ptr(), flags) as i32 };
    if raw < 0 { Err(errno()) } else { Ok(Fd(raw)) }
}
impl Sys {
    pub fn remove_inputs(&mut self, paths: &[&[u8]], enumerate: bool) -> Result<(), String> {
        let mut entries = ByteMap::new();
        let mut trees = Vec::new();
        // A large expansion such as rm *.os needs one pin per parent spelling.
        let mut dirs = ByteMap::new();
        for &p in paths {
            let entry = part_with(p, |parent| {
                dirs.or_insert_with(parent, || {
                    crate::pin_directory(parent).map(Rc::new).map_err(|_| errno())
                })
                .clone()
            });
            if enumerate
                && let Ok((dir, leaf)) = &entry
                && let Ok(fd) = open(dir.0, leaf, PIN | libc::O_DIRECTORY)
            {
                trees.push(fd);
            }
            entries.insert(p.to_vec(), entry);
        }
        let parents = dirs.values().filter_map(|d| d.as_ref().ok().map(Rc::as_ref)).collect::<Vec<_>>();
        sandbox::for_removal(&parents, &trees)?;
        self.removal = Some(Removal(entries));
        Ok(())
    }
    fn rm_at(&self, fd: i32, name: &[u8]) -> Result<(i32, CString), i32> {
        if fd == AT_FDCWD {
            let (p, n) = self
                .removal
                .as_ref()
                .and_then(|r| r.0.get(name))
                .ok_or(libc::EPERM)?
                .as_ref()
                .map_err(|e| *e)?;
            Ok((p.0, n.clone()))
        } else if fd >= 3 && !name.contains(&b'/') && name != b"." && name != b".." {
            Ok((fd, CString::new(name).map_err(|_| libc::EINVAL)?))
        } else {
            Err(libc::EPERM)
        }
    }
    pub fn rm_stat(&self, fd: i32, name: &[u8]) -> Result<libc::stat, i32> {
        let (d, n) = self.rm_at(fd, name)?;
        // The cached leaf has no trailing slash. Its type may have changed
        // since preparation, so enforce the original operand on this open.
        let st = crate::stat(open(d, &n, PIN)?.0).map_err(|_| errno())?;
        if matches!(name, [.., b'/']) && st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(libc::ENOTDIR);
        }
        Ok(st)
    }
    pub fn rm_parent_stat(&self, fd: i32, name: &[u8]) -> Result<libc::stat, i32> {
        let (d, _) = self.rm_at(fd, name)?;
        crate::stat(d).map_err(|_| errno())
    }
    pub fn rm_open_dir(&self, fd: i32, name: &[u8]) -> Result<i32, i32> {
        let (d, n) = self.rm_at(fd, name)?;
        let fd = open(d, &n, DIR)?;
        let raw = fd.0;
        core::mem::forget(fd);
        Ok(raw)
    }
    pub fn rm_access(&self, fd: i32, name: &[u8]) -> Result<(), i32> {
        let (d, n) = self.rm_at(fd, name)?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_faccessat2,
                d,
                n.as_ptr(),
                libc::W_OK,
                libc::AT_EACCESS | libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc < 0 { Err(errno()) } else { Ok(()) }
    }
    pub fn rm_unlink(&self, fd: i32, name: &[u8], dir: bool) -> Result<(), i32> {
        let (d, n) = self.rm_at(fd, name)?;
        // A file-only request (including unlink) must never consume a
        // directory operand. Directory requests use the kernel's type check.
        if !dir && matches!(name, [.., b'/']) {
            return Err(libc::ENOTDIR);
        }
        let rc = unsafe { libc::unlinkat(d, n.as_ptr(), if dir { libc::AT_REMOVEDIR } else { 0 }) };
        if rc < 0 { Err(errno()) } else { Ok(()) }
    }
    pub fn rm_entries(&self, fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        super::attributes::dir_entries(fd)
    }
}
