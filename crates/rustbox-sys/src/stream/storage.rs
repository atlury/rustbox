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

/// Linux fs.h. Both target ABIs use the same ioctl numbers and u64 layout.
pub enum VolumeOp {
    Freeze,
    Thaw,
    Trim([u64; 3]),
}
pub fn volume(name: &[u8], op: VolumeOp) -> Result<u64, String> {
    use crate::paths::{Cache, Paths};
    let pin = Paths(())
        .pin(name, false)
        .map_err(|_| failure("open mount"))?;
    let st = pin
        .extended(Cache::Default)
        .map_err(|_| failure("inspect mount"))?;
    if st.stx_attributes & st.stx_attributes_mask & 0x2000 == 0
        || u32::from(st.stx_mode) & libc::S_IFMT != libc::S_IFDIR
    {
        return Err("expected a mounted directory".into());
    }
    let reader = reopen(&pin.0)?;
    let fd = reader.descriptor();
    let (request, mut range) = match op {
        VolumeOp::Freeze => (0xc0045877, [0; 3]),
        VolumeOp::Thaw => (0xc0045878, [0; 3]),
        VolumeOp::Trim(r) => (0xc0185879, r),
    };
    sandbox::for_volume(fd, request)?;
    // The trim command consumes three u64s. Freeze and thaw ignore arg3.
    if unsafe { libc::ioctl(fd, request as _, range.as_mut_ptr()) } < 0 {
        return Err(failure("filesystem operation"));
    }
    Ok(range[1])
}

pub fn loop_free() -> Result<u32, String> {
    let raw = unsafe {
        libc::open(
            c"/dev/loop-control".as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if raw < 0 {
        return Err(failure("open loop control"));
    }
    let fd = Fd(raw);
    let n = unsafe { libc::ioctl(fd.0, 0x4c82, 0) };
    if n < 0 {
        return Err(failure("select free loop"));
    }
    Ok(n as u32)
}

// linux/loop.h loop_config. The unneeded info64 fields are zeroed.
#[repr(C)]
#[derive(Default)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    identity: [u64; 3],
    offset: u64,
    limit: u64,
    obsolete: [u32; 3],
    flags: u32,
    names_key_init: [u64; 22],
    reserved: [u64; 8],
}
const _: () = assert!(core::mem::size_of::<LoopConfig>() == 304);

pub fn loop_device(
    number: u32,
    backing: Option<&[u8]>,
    readonly: bool,
    scan: bool,
    offset: u64,
    limit: u64,
) -> Result<(), String> {
    let device = path(alloc::format!("/dev/loop{number}").as_bytes())?;
    let mode = if backing.is_some() && !readonly {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    let raw = unsafe {
        libc::open(
            device.as_ptr(),
            mode | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return Err(failure("open loop device"));
    }
    let fd = Fd(raw);
    let st = stat(fd.0)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFBLK || libc::major(st.st_rdev) != 7 {
        return Err("expected loop device".into());
    }
    if let Some(name) = backing {
        let pin = crate::paths::Paths(())
            .pin(name, false)
            .map_err(|_| failure("pin image"))?;
        let st = stat(pin.0.0)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG
            || offset >= st.st_size as u64
            || limit > st.st_size as u64 - offset
        {
            return Err("invalid loop image or range".into());
        }
        let file = path(alloc::format!("/proc/self/fd/{}", pin.0.0).as_bytes())?;
        let mode = if readonly {
            libc::O_RDONLY
        } else {
            libc::O_RDWR
        };
        let image = unsafe { libc::open(file.as_ptr(), mode | libc::O_CLOEXEC) };
        if image < 0 {
            return Err(failure("open loop image"));
        }
        let image = Fd(image);
        let config = LoopConfig {
            fd: image.0 as u32,
            offset,
            limit,
            flags: u32::from(readonly) | 8 * u32::from(scan),
            ..Default::default()
        };
        sandbox::for_volume(fd.0, 0x4c0a)?;
        // LOOP_CONFIGURE atomically associates the file and its extent.
        if unsafe { libc::ioctl(fd.0, 0x4c0a, &raw const config) } < 0 {
            return Err(failure("configure loop"));
        }
    } else {
        sandbox::for_volume(fd.0, 0x4c01)?;
        if unsafe { libc::ioctl(fd.0, 0x4c01, 0) } < 0 {
            return Err(failure("detach loop"));
        }
    }
    Ok(())
}
