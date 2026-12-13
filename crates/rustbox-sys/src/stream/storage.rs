//! Linux storage bindings over pinned targets.
use super::*;

fn swap_target(name: &[u8]) -> Result<(Fd, bool), String> {
    let name = path(name)?;
    let raw = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(failure("pin swap target"));
    }
    let pin = Fd(raw);
    let st = stat(pin.0)?;
    match st.st_mode & libc::S_IFMT {
        libc::S_IFBLK => Ok((pin, true)),
        libc::S_IFREG if st.st_nlink == 1 => Ok((pin, false)),
        _ => Err("expected a block device or unshared regular file".into()),
    }
}

pub fn swap(name: &[u8], enable: bool, priority: Option<u16>) -> Result<(), String> {
    use crate::primitives::Access;
    let (pin, _) = swap_target(name)?;
    let name = path(alloc::format!("/proc/self/fd/{}", pin.0).as_bytes())?;
    sandbox::for_process(if enable {
        Access::SwapOn
    } else {
        Access::SwapOff
    })?;
    let flags = priority.map_or(0, |n| 0x8000 | i32::from(n));
    let rc = if enable {
        unsafe { libc::syscall(libc::SYS_swapon, name.as_ptr(), flags) }
    } else {
        unsafe { libc::syscall(libc::SYS_swapoff, name.as_ptr()) }
    };
    if rc != 0 {
        return Err(failure("change swap state"));
    }
    Ok(())
}

pub struct SwapTarget(Disk);
impl SwapTarget {
    pub fn open(name: &[u8]) -> Result<Self, String> {
        let (pin, block) = swap_target(name)?;
        let name = path(alloc::format!("/proc/self/fd/{}", pin.0).as_bytes())?;
        let raw =
            unsafe { libc::open(name.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC | libc::O_EXCL) };
        if raw < 0 {
            return Err(failure("open swap target"));
        }
        let fd = Fd(raw);
        if unsafe { libc::flock(fd.0, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(failure("lock swap target"));
        }
        let disk = Disk::measure(Reader(Some(fd)), block)?;
        sandbox::for_swap_header(raw)?;
        Ok(Self(disk))
    }
    pub fn size(&self) -> u64 {
        self.0.size()
    }
    pub fn read_at(&self, offset: u64, data: &mut [u8]) -> Result<usize, String> {
        self.0.read_at(offset, data)
    }
    pub fn header(self, bytes: &[u8]) -> Result<(), String> {
        let fd = self.0.0.descriptor();
        if bytes.len() > 65536 || bytes.len() as u64 > self.size() {
            return Err("invalid header size".into());
        }
        let n = unsafe { libc::pwrite(fd, bytes.as_ptr().cast(), bytes.len(), 0) };
        if n < 0 {
            return Err(failure("write swap header"));
        }
        if n as usize != bytes.len() {
            return Err("short swap header write".into());
        }
        if unsafe { libc::fsync(fd) } != 0 {
            return Err(failure("sync swap header"));
        }
        Ok(())
    }
}
