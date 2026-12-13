//! Open regular targets once and retain their parent only for requested name removal.
use super::{
    Sys,
    removal::{PIN, part},
};
use crate::{Fd, errno, sandbox, stat};
use alloc::{ffi::CString, string::String, vec::Vec};
use core::mem::MaybeUninit;

pub struct Wipe {
    _pin: Option<Fd>,
    file: Option<Fd>,
    parent: Option<Fd>,
    leaf: CString,
    id: (u64, u64),
}
impl Wipe {
    pub fn prepare(
        names: &[&[u8]],
        force: bool,
        remove: bool,
        dirsync: bool,
    ) -> Result<Vec<Result<Self, i32>>, String> {
        let targets: Vec<_> = names
            .iter()
            .map(|&name| Self::pin(name, force, remove, dirsync))
            .collect();
        let dirs = targets
            .iter()
            .filter_map(|t| t.as_ref().ok()?.parent.as_ref())
            .collect::<Vec<_>>();
        let files = targets
            .iter()
            .filter_map(|t| t.as_ref().ok().map(Self::fd))
            .collect::<Vec<_>>();
        sandbox::for_wipe(&dirs, &files, remove)?;
        Ok(targets)
    }
    fn pin(name: &[u8], force: bool, remove: bool, dirsync: bool) -> Result<Self, i32> {
        if name == b"-" {
            let s = stat(1).map_err(|_| errno())?;
            let f = unsafe { libc::fcntl(1, libc::F_GETFL) };
            if s.st_mode & libc::S_IFMT != libc::S_IFREG || f < 0 || f & libc::O_APPEND != 0 {
                return Err(libc::EINVAL);
            }
            return Ok(Self {
                _pin: None,
                file: None,
                parent: None,
                leaf: CString::from(c"-"),
                id: (s.st_dev, s.st_ino),
            });
        }
        let (dir, leaf) = part(name)?;
        let pin = unsafe { libc::openat(dir.0, leaf.as_ptr(), PIN) };
        if pin < 0 {
            return Err(errno());
        }
        let pin = Fd(pin);
        let s = stat(pin.0).map_err(|_| errno())?;
        if s.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(libc::EINVAL);
        }
        let path = CString::new(alloc::format!("/proc/self/fd/{}", pin.0)).unwrap();
        let open = || unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        let mut raw = open();
        if raw < 0 && force && errno() == libc::EACCES {
            if unsafe { libc::chmod(path.as_ptr(), 0o200) } < 0 {
                return Err(errno());
            }
            raw = open();
        }
        if raw < 0 {
            return Err(errno());
        }
        let file = Fd(raw);
        let parent = if remove && dirsync {
            let fd = unsafe {
                libc::openat(
                    dir.0,
                    c".".as_ptr(),
                    libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(errno());
            }
            Some(Fd(fd))
        } else {
            remove.then_some(dir)
        };
        Ok(Self {
            _pin: remove.then_some(pin),
            file: Some(file),
            parent,
            leaf,
            id: (s.st_dev, s.st_ino),
        })
    }
    pub fn fd(&self) -> i32 {
        self.file.as_ref().map_or(1, |f| f.0)
    }
    pub fn finish_data(&mut self) -> Result<(), i32> {
        if let Some(fd) = self.file.take() {
            let f = core::mem::ManuallyDrop::new(fd);
            if unsafe { libc::close(f.0) } < 0 {
                return Err(errno());
            }
        }
        Ok(())
    }
    fn checked_parent(&self) -> Result<i32, i32> {
        let dir = self.parent.as_ref().ok_or(libc::EINVAL)?.0;
        let mut s = MaybeUninit::uninit();
        if unsafe {
            libc::fstatat(
                dir,
                self.leaf.as_ptr(),
                s.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            return Err(errno());
        }
        let s = unsafe { s.assume_init() };
        if (s.st_dev, s.st_ino) != self.id {
            return Err(libc::ESTALE);
        }
        Ok(dir)
    }
    pub fn rename(&mut self, leaf: &[u8]) -> Result<(), i32> {
        if leaf.is_empty() || leaf.contains(&b'/') || leaf == b"." || leaf == b".." {
            return Err(libc::EINVAL);
        }
        let leaf = CString::new(leaf).map_err(|_| libc::EINVAL)?;
        let dir = self.checked_parent()?;
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir,
                self.leaf.as_ptr(),
                dir,
                leaf.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } < 0
        {
            return Err(errno());
        }
        self.leaf = leaf;
        Ok(())
    }
    pub fn unlink(&self) -> Result<(), i32> {
        let dir = self.checked_parent()?;
        if unsafe { libc::unlinkat(dir, self.leaf.as_ptr(), 0) } < 0 {
            Err(errno())
        } else {
            Ok(())
        }
    }
    pub fn sync_parent(&self, sys: &Sys) -> Result<(), i32> {
        sys.fsync_fd(self.parent.as_ref().ok_or(libc::EINVAL)?.0, false)
    }
}
