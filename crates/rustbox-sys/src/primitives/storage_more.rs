//! Pinned targets and operation-specific Linux storage calls.
use crate::{Fd, errno, failure, path, proc_fd_cstr, sandbox, stat};
use alloc::{format, string::String, vec::Vec};

fn pin(name: &[u8], follow: bool) -> Result<Fd, String> {
    let flags = libc::O_CLOEXEC | libc::O_PATH | if follow { 0 } else { libc::O_NOFOLLOW };
    let fd = unsafe { libc::open(path(name)?.as_ptr(), flags) };
    if fd < 0 {
        return Err(failure("pin storage target"));
    }
    Ok(Fd(fd))
}

pub fn block_name(name: &[u8]) -> Result<Vec<u8>, String> {
    let pin = pin(name, true)?;
    if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFBLK {
        return Err("expected block device".into());
    }
    crate::fd_path(&crate::pin_directory(b"/proc/self/fd")?, &pin)
}

fn block(name: &[u8], write: bool) -> Result<Fd, String> {
    let pin = pin(name, !write)?;
    if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFBLK {
        return Err("expected a block device".into());
    }
    let flags = libc::O_CLOEXEC
        | if write {
            libc::O_RDWR | libc::O_EXCL
        } else {
            libc::O_RDONLY
        };
    let fd = unsafe { libc::open(proc_fd_cstr(pin.0).as_ptr(), flags) };
    if fd < 0 {
        return Err(failure("open block device"));
    }
    Ok(Fd(fd))
}

// The selected BLK*GET calls return at most one native u64 on both little-endian targets.
fn get(fd: &Fd, req: u32) -> Result<u64, String> {
    let mut val = 0u64;
    if unsafe { libc::ioctl(fd.0, req as _, &raw mut val) } < 0 {
        return Err(failure("query block device"));
    }
    Ok(val)
}
pub fn block_value(name: &[u8], op: &[u8]) -> Result<u64, String> {
    let req = match op {
        b"--getsize64" | b"--getsz" => 0x80081272,
        b"--getsize" => 0x1260,
        b"--getss" => 0x1268,
        b"--getpbsz" => 0x127b,
        b"--getbsz" => 0x80081270,
        b"--getro" => 0x125e,
        b"--getiomin" => 0x1278,
        b"--getioopt" => 0x1279,
        b"--getra" => 0x1263,
        b"--getmaxsect" => 0x1267,
        b"--getdiscardzeroes" => 0x127c,
        b"--getdiskseq" => 0x80081280,
        _ => return Err("unknown block query".into()),
    };
    let fd = block(name, false)?;
    sandbox::for_volume(fd.0, req)?;
    let value = get(&fd, req)?;
    Ok(if op == b"--getsz" { value / 512 } else { value })
}
pub fn discard(name: &[u8], offset: u64, len: Option<u64>, zero: bool) -> Result<u64, String> {
    let fd = block(name, true)?;
    let size = get(&fd, 0x80081272)?;
    let unit = get(&fd, 0x1268)?;
    let remaining = size.checked_sub(offset).ok_or("past end of device")?;
    let n = len.unwrap_or(remaining);
    if unit == 0 || n == 0 || n > remaining || offset % unit != 0 || n % unit != 0 {
        return Err("invalid discard range".into());
    }
    let range = [offset, n];
    let req = if zero { 0x127f } else { 0x1277 };
    sandbox::for_volume(fd.0, req)?;
    if unsafe { libc::ioctl(fd.0, req as _, range.as_ptr()) } < 0 {
        return Err(failure("discard"));
    }
    Ok(n)
}

pub fn allocate(name: &[u8], offset: u64, len: u64, mode: u8) -> Result<(), String> {
    if !matches!(mode, 0 | 1 | 3 | 16 | 17)
        || len == 0
        || offset.checked_add(len).is_none_or(|n| n > i64::MAX as u64)
    {
        return Err("invalid allocation range".into());
    }
    let flags = libc::O_WRONLY | libc::O_CLOEXEC;
    let mut raw = -1;
    if mode & 2 == 0 {
        raw = unsafe {
            libc::open(
                path(name)?.as_ptr(),
                flags | libc::O_CREAT | libc::O_EXCL,
                0o666u32,
            )
        };
        if raw < 0 && errno() != libc::EEXIST {
            return Err(failure("create file"));
        }
    }
    if raw < 0 {
        let pin = pin(name, false)?;
        let st = stat(pin.0)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink != 1 {
            return Err("expected unshared regular file".into());
        }
        raw = unsafe { libc::open(proc_fd_cstr(pin.0).as_ptr(), flags) };
        if raw < 0 {
            return Err(failure("open file"));
        }
    }
    let fd = Fd(raw);
    sandbox::for_allocate(fd.0, mode)?;
    if unsafe { libc::fallocate(fd.0, mode.into(), offset as i64, len as i64) } != 0 {
        return Err(failure("fallocate"));
    }
    Ok(())
}

pub fn zram_write(index: u32, size: Option<u64>) -> Result<(), String> {
    let (attr, value) = match size {
        Some(n) if n > 0 => ("disksize", n),
        None => ("reset", 1),
        _ => return Err("invalid zram size".into()),
    };
    let name = format!("/sys/block/zram{index}/{attr}");
    let raw = unsafe {
        libc::open(
            path(name.as_bytes())?.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return Err(failure("open zram attribute"));
    }
    let fd = Fd(raw);
    if filesystem(&fd)? != 0x62656572 {
        return Err("expected sysfs".into());
    }
    sandbox::for_metadata(&[], false, Some(fd.0))?;
    crate::write_fd(fd.0, format!("{value}\n").as_bytes())
}

/// Restrict node management to trusted device directories and live sysfs.
pub struct Devices {
    sys: Fd,
    dev: Fd,
}
fn filesystem(fd: &Fd) -> Result<u64, String> {
    let mut fs = core::mem::MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::fstatfs(fd.0, fs.as_mut_ptr()) } != 0 {
        return Err(failure("inspect filesystem"));
    }
    Ok(unsafe { fs.assume_init() }.f_type as u64)
}
fn trusted(dir: &Fd) -> Result<(), String> {
    let st = stat(dir.0)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR || st.st_uid != 0 || st.st_mode & 0o022 != 0 {
        return Err("expected root-owned device directory".into());
    }
    Ok(())
}
impl Devices {
    pub fn open() -> Result<Self, String> {
        let sys = pin(b"/sys", false)?;
        let dev = pin(b"/dev", false)?;
        trusted(&sys)?;
        trusted(&dev)?;
        if filesystem(&sys)? != 0x62656572 || !matches!(filesystem(&dev)?, 0x01021994 | 0x858458f6)
        {
            return Err("expected sysfs and a memory-backed /dev".into());
        }
        let raw = unsafe {
            libc::openat(
                dev.0,
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(failure("open device directory"));
        }
        let dev = Fd(raw);
        if unsafe { libc::flock(dev.0, libc::LOCK_EX) } != 0 {
            return Err(failure("lock device directory"));
        }
        Ok(Self { sys, dev })
    }
    pub fn ids(&self, block: bool) -> Result<Vec<Vec<u8>>, String> {
        let name = if block { c"dev/block" } else { c"dev/char" };
        let raw = unsafe {
            libc::openat(
                self.sys.0,
                name.as_ptr(),
                libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if raw < 0 {
            return Err(failure("open device index"));
        }
        let dir = Fd(raw);
        let entries =
            super::attributes::dir_entries(dir.0).map_err(|_| "cannot enumerate devices")?;
        Ok(entries.into_iter().map(|(name, _)| name).collect())
    }
    pub fn event(&self, block: bool, major: u32, minor: u32) -> Result<Option<Vec<u8>>, String> {
        let kind = if block { "block" } else { "char" };
        let name = format!("dev/{kind}/{major}:{minor}/uevent");
        crate::stream::rooted_reader(&self.sys, name.as_bytes())?
            .map(|r| super::read_limited(r, 65536).map_err(|_| "read device event".into()))
            .transpose()
    }

    /// Do not follow any component symlinks or replace existing files.
    pub fn apply(&self, name: &[u8], block: bool, rdev: u64, remove: bool) -> Result<(), String> {
        let mut current = None;
        let root = stat(self.dev.0)?.st_dev;
        let kind = if block { libc::S_IFBLK } else { libc::S_IFCHR };
        let mut components = name.split(|&c| c == b'/').peekable();
        if name.len() >= 4096
            || components
                .clone()
                .any(|v| matches!(v, b"" | b"." | b"..") || v.iter().any(u8::is_ascii_control))
        {
            return Err("invalid device path".into());
        }
        while let Some(item) = components.next() {
            let parent = current.as_ref().unwrap_or(&self.dev).0;
            let c = path(item)?;
            let final_name = components.peek().is_none();
            let mut raw = unsafe {
                libc::openat(
                    parent,
                    c.as_ptr(),
                    libc::O_CLOEXEC | libc::O_PATH | libc::O_NOFOLLOW,
                )
            };
            if raw < 0 && errno() == libc::ENOENT {
                if remove {
                    return Ok(());
                }
                if final_name {
                    if unsafe { libc::mknodat(parent, c.as_ptr(), kind | 0o600, rdev) } == 0 {
                        return Ok(());
                    }
                    if errno() != libc::EEXIST {
                        return Err(failure("create device"));
                    }
                } else if unsafe { libc::mkdirat(parent, c.as_ptr(), 0o755) } != 0
                    && errno() != libc::EEXIST
                {
                    return Err(failure("create device directory"));
                }
                raw = unsafe {
                    libc::openat(
                        parent,
                        c.as_ptr(),
                        libc::O_CLOEXEC | libc::O_PATH | libc::O_NOFOLLOW,
                    )
                };
            }
            if raw < 0 {
                return Err(failure("inspect device path"));
            }
            let fd = Fd(raw);
            let st = stat(fd.0)?;
            if st.st_dev != root {
                return Err("device path crosses a mount".into());
            }
            if final_name {
                if st.st_mode & libc::S_IFMT != kind || st.st_rdev != rdev {
                    return Err("conflicting device entry".into());
                }
                if remove
                    && unsafe { libc::unlinkat(parent, c.as_ptr(), 0) } != 0
                    && errno() != libc::ENOENT
                {
                    return Err(failure("remove device"));
                }
                return Ok(());
            }
            trusted(&fd)?;
            current = Some(fd);
        }
        Err("missing device name".into())
    }
}
