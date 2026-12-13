//! Flush only the descriptors pinned for this invocation.
use super::Access;
use crate::{Fd, errno, path, sandbox};
use alloc::{format, string::String, vec::Vec};
pub enum Flush {
    All,
    File,
    Data,
    Filesystem,
}
pub fn flush(mode: Flush, names: &[&[u8]]) -> Result<Vec<Result<(), i32>>, String> {
    let mut files = Vec::with_capacity(names.len());
    for &name in names {
        let c = path(name)?;
        files.push((|| {
            let flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
            let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if raw < 0 {
                return Err(errno());
            }
            let pin = Fd(raw);
            let st = crate::stat(pin.0).map_err(|_| errno())?;
            if !matches!(st.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFDIR) {
                return Err(libc::EINVAL);
            }
            let proc =
                path(format!("/proc/self/fd/{}", pin.0).as_bytes()).map_err(|_| libc::EINVAL)?;
            let mut fd = unsafe { libc::open(proc.as_ptr(), flags | libc::O_RDONLY) };
            if fd < 0 {
                let first = errno();
                fd = unsafe { libc::open(proc.as_ptr(), flags | libc::O_WRONLY) };
                if fd < 0 {
                    return Err(first);
                }
            }
            Ok(Fd(fd))
        })());
    }
    let (access, nr) = match mode {
        Flush::All => (Access::SyncAll, libc::SYS_sync),
        Flush::File => (Access::SyncFile, libc::SYS_fsync),
        Flush::Data => (Access::SyncData, libc::SYS_fdatasync),
        Flush::Filesystem => (Access::SyncFs, libc::SYS_syncfs),
    };
    sandbox::for_process(access)?;
    if matches!(mode, Flush::All) {
        if unsafe { libc::syscall(nr) } < 0 {
            return Err(crate::failure("sync"));
        }
    }
    Ok(files
        .into_iter()
        .map(|f| {
            let fd = f?;
            let rc = unsafe { libc::syscall(nr, fd.0) };
            let result = if rc < 0 { Err(errno()) } else { Ok(()) };
            let raw = fd.0;
            core::mem::forget(fd);
            let close = unsafe { libc::close(raw) };
            result.and_then(|()| if close < 0 { Err(errno()) } else { Ok(()) })
        })
        .collect())
}
