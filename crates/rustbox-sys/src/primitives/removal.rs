//! Pin explicit parents and descend only through verified directory handles.
use super::Sys;
use crate::{Fd, errno, sandbox};
use alloc::{collections::BTreeMap, ffi::CString, string::String, vec::Vec};

pub const AT_FDCWD: i32 = libc::AT_FDCWD;
pub(crate) const DIR: i32 = libc::O_DIRECTORY | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
pub(crate) const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;

pub(crate) struct Removal(BTreeMap<Vec<u8>, Result<(Fd, CString), i32>>);
pub(super) fn part(p: &[u8]) -> Result<(Fd, CString), i32> {
    let end = p.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    if end == 0 && !p.is_empty() {
        return Ok((
            crate::pin_directory(b"/").map_err(|_| errno())?,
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
    let dir = crate::pin_directory(parent).map_err(|_| errno())?;
    let leaf = CString::new(leaf).map_err(|_| libc::EINVAL)?;
    if end != p.len() {
        let s = crate::stat(open(dir.0, &leaf, PIN)?.0).map_err(|_| errno())?;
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
        let mut entries = BTreeMap::new();
        let mut trees = Vec::new();
        for &p in paths {
            let entry = part(p);
            if enumerate
                && let Ok((dir, leaf)) = &entry
                && let Ok(fd) = open(dir.0, leaf, PIN | libc::O_DIRECTORY)
            {
                trees.push(fd);
            }
            entries.insert(p.to_vec(), entry);
        }
        let parents = entries
            .values()
            .filter_map(|e| e.as_ref().ok().map(|v| &v.0))
            .collect::<Vec<_>>();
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
        crate::stat(open(d, &n, PIN)?.0).map_err(|_| errno())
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
        let rc = unsafe { libc::unlinkat(d, n.as_ptr(), if dir { libc::AT_REMOVEDIR } else { 0 }) };
        if rc < 0 { Err(errno()) } else { Ok(()) }
    }
    pub fn rm_entries(&self, fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        super::attributes::dir_entries(fd)
    }
}
