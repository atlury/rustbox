//! Metadata-only Linux access for stat, readlink and realpath.
use super::{Fd, errno, sandbox};
use alloc::{ffi::CString, string::String, vec, vec::Vec};

pub struct Paths(pub(crate) ());
pub struct Inode(pub(crate) Fd);
impl Paths {
    pub(super) fn snapshot(path: &[u8]) -> Result<libc::stat, i32> {
        Self(()).pin(path, true)?.metadata()
    }
    pub(super) fn predicate() -> Result<Self, String> {
        sandbox::for_predicate()?;
        Ok(Self(()))
    }
    pub fn confine() -> Result<Self, String> {
        sandbox::for_paths()?;
        Ok(Self(()))
    }
    pub fn cwd(&self) -> Result<Vec<u8>, i32> {
        let mut buf = vec![0; 256];
        loop {
            // SYS_getcwd includes its trailing NUL in the return count.
            let n = unsafe { libc::syscall(libc::SYS_getcwd, buf.as_mut_ptr(), buf.len()) };
            if n > 0 {
                buf.truncate(n as usize - 1);
                return Ok(buf);
            }
            let e = errno();
            if e != libc::ERANGE {
                return Err(e);
            }
            buf.resize(buf.len().checked_mul(2).ok_or(libc::ENAMETOOLONG)?, 0);
        }
    }
    pub fn pin(&self, name: &[u8], follow: bool) -> Result<Inode, i32> {
        let name = CString::new(name).map_err(|_| libc::EINVAL)?;
        let flags = libc::O_PATH | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW };
        // O_PATH does not open a device, connect to a FIFO, or read file contents.
        let fd = unsafe {
            libc::syscall(libc::SYS_openat, libc::AT_FDCWD, name.as_ptr(), flags, 0) as i32
        };
        if fd < 0 {
            Err(errno())
        } else {
            Ok(Inode(Fd(fd)))
        }
    }
}
impl Inode {
    pub(super) fn check_access(&self, mode: i32) -> Result<(), i32> {
        self.check_access_at(mode,c"".as_ptr())
    }
    pub(super) fn check_access_at(&self,mode:i32,empty:*const libc::c_char)->Result<(),i32>{
        if unsafe {
            libc::syscall(
                libc::SYS_faccessat2,
                self.0.0,
                empty,
                mode,
                libc::AT_EMPTY_PATH | libc::AT_EACCESS,
            )
        } == 0
        {
            Ok(())
        } else {
            Err(errno())
        }
    }
    pub fn metadata(&self) -> Result<libc::stat, i32> {
        let mut st = core::mem::MaybeUninit::uninit();
        // fstat initializes st on success while the pinned descriptor is live.
        if unsafe { libc::fstat(self.0.0, st.as_mut_ptr()) } != 0 {
            return Err(errno());
        }
        Ok(unsafe { st.assume_init() })
    }
    pub fn extended(&self, sync: Cache) -> Result<Status, i32> {
        self.extended_at(sync, c"".as_ptr())
    }
    pub(crate) fn extended_at(
        &self,
        sync: Cache,
        empty: *const libc::c_char,
    ) -> Result<Status, i32> {
        let mut st = core::mem::MaybeUninit::uninit();
        let flags = libc::AT_EMPTY_PATH
            | match sync {
                Cache::Default => 0,
                Cache::Always => 0x4000,
                Cache::Never => 0x2000,
            };
        // The Linux statx ABI initializes the returned structure. stx_mask
        // tells the caller which optional fields were supplied by the filesystem.
        if unsafe {
            libc::syscall(
                libc::SYS_statx,
                self.0.0,
                empty,
                flags,
                0xfff_u32 | libc::STATX_MNT_ID,
                st.as_mut_ptr(),
            )
        } != 0
        {
            return Err(errno());
        }
        Ok(unsafe { st.assume_init() })
    }
    pub fn filesystem(&self) -> Result<libc::statfs, i32> {
        let mut st = core::mem::MaybeUninit::uninit();
        if unsafe { libc::fstatfs(self.0.0, st.as_mut_ptr()) } != 0 {
            return Err(errno());
        }
        Ok(unsafe { st.assume_init() })
    }
    pub fn target(&self) -> Result<Vec<u8>, i32> {
        self.target_at(c"".as_ptr())
    }
    pub(crate) fn target_at(&self, empty: *const libc::c_char) -> Result<Vec<u8>, i32> {
        let mut buf = vec![0; 128];
        loop {
            // An empty name reads this pinned symlink, even if its name is replaced.
            let n =
                unsafe { libc::readlinkat(self.0.0, empty, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                return Err(errno());
            }
            if (n as usize) < buf.len() {
                buf.truncate(n as usize);
                return Ok(buf);
            }
            buf.resize(buf.len().checked_mul(2).ok_or(libc::ENAMETOOLONG)?, 0);
        }
    }
}

pub type Status = libc::statx;
pub type Filesystem = libc::statfs;
pub type Timestamp = libc::statx_timestamp;
#[derive(Clone, Copy)]
pub enum Cache {
    Default,
    Always,
    Never,
}
pub fn device(major: u32, minor: u32) -> u64 {
    libc::makedev(major, minor)
}
pub fn filesystem_id(st: &Filesystem) -> u64 {
    // Linux fsid_t consists of two initialized 32-bit integers on both targets.
    let words: [u32; 2] = unsafe { core::mem::transmute(st.f_fsid) };
    (u64::from(words[0]) << 32) | u64::from(words[1])
}
