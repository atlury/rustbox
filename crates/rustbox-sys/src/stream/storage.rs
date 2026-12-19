//! Linux storage bindings over pinned targets.
use super::*;

fn disk_target(name: &[u8]) -> Result<(Fd, bool), String> {
    let name = path(name)?;
    let raw = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(failure("pin disk target"));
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
    let (pin, _) = disk_target(name)?;
    let name = crate::proc_fd_cstr(pin.0);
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

pub struct LockedDisk(Disk);
impl LockedDisk {
    pub fn swap(name: &[u8]) -> Result<Self, String> {
        Self::open(name, false)
    }
    pub fn image(name: &[u8]) -> Result<Self, String> {
        Self::open(name, true)
    }
    pub fn disk(&self) -> &Disk {
        &self.0
    }
    fn open(name: &[u8], image: bool) -> Result<Self, String> {
        let (pin, block) = disk_target(name)?;
        if block && image {
            return Err("writes require a regular image".into());
        }
        let name = crate::proc_fd_cstr(pin.0);
        let raw =
            unsafe { libc::open(name.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC | libc::O_EXCL) };
        if raw < 0 {
            return Err(failure("open disk target"));
        }
        let fd = Fd(raw);
        if unsafe { libc::flock(fd.0, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(failure("lock disk target"));
        }
        let disk = Disk::measure(Reader(Some(fd)), block)?;
        sandbox::for_disk_write(raw)?;
        Ok(Self(disk))
    }
    pub fn size(&self) -> u64 {
        self.0.size()
    }
    pub fn read_at(&self, offset: u64, data: &mut [u8]) -> Result<usize, String> {
        self.0.read_at(offset, data)
    }
    pub fn next_data(&self, offset: u64) -> Option<u64> {
        let off = i64::try_from(offset).ok()?;
        let rc = unsafe { libc::lseek(self.0.0.descriptor(), off, 3) };
        if rc >= 0 {
            Some(rc as u64)
        } else if errno() == 6 {
            Some(self.size())
        } else {
            None
        }
    }
    pub fn header(self, bytes: &[u8]) -> Result<(), String> {
        self.replace(0, None, bytes)
    }
    pub fn erase(self, offset: u64, expected: &[u8]) -> Result<(), String> {
        if expected.len() > 64 {
            return Err("invalid signature length".into());
        }
        self.replace(offset, Some(expected), &[0; 64][..expected.len()])
    }
    pub fn dos_id(self, before: &[u8; 512], id: u32) -> Result<(), String> {
        self.replace(440, Some(&before[440..444]), &id.to_le_bytes())
    }
    pub fn dos_active(self, before: &[u8; 512], mask: u8) -> Result<(), String> {
        let mut entries = [0; 64];
        entries.copy_from_slice(&before[446..510]);
        for (i, entry) in entries.chunks_exact_mut(16).enumerate() {
            if entry[4] != 0 {
                entry[0] = ((mask >> i) & 1) << 7;
            }
        }
        self.replace(446, Some(&before[446..510]), &entries)
    }
    pub fn primary_type(self, index: usize, old: u8, new: u8) -> Result<(), String> {
        if !(1..=4).contains(&index) {
            return Err("invalid primary number".into());
        }
        self.replace(450 + 16 * (index - 1) as u64, Some(&[old]), &[new])
    }
    /// Only an all-zero regular image can receive a new GPT. Publish the
    /// mirror first and make the protective MBR visible last.
    pub fn initialize_gpt(
        &self,
        mbr: &[u8; 512],
        primary: &[u8; 512],
        entries: &[u8; 16384],
        mirror: &[u8; 512],
    ) -> Result<(), String> {
        if self.size() < 68 * 512
            || self.size() % 512 != 0
            || stat(self.0.0.descriptor())?.st_mode & libc::S_IFMT != libc::S_IFREG
        {
            return Err("expected a regular GPT image".into());
        }
        self.replace(self.size() - 33 * 512, None, entries)?;
        self.replace(self.size() - 512, None, mirror)?;
        self.replace(1024, None, entries)?;
        self.replace(512, None, primary)?;
        self.replace(0, None, mbr)
    }
    fn replace(&self, offset: u64, old: Option<&[u8]>, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > 65536 {
            return Err("invalid disk update".into());
        }
        let mut check = alloc::vec![0; bytes.len()];
        if self.read_at(offset, &mut check)? != bytes.len()
            || old.map_or_else(|| check.iter().any(|&b| b != 0), |before| check != before)
        {
            return Err("disk contents changed".into());
        }
        self.update(offset, bytes)?;
        if self.read_at(offset, &mut check)? != bytes.len() || check != bytes {
            return Err("disk readback failed".into());
        }
        Ok(())
    }
    fn update(&self, offset: u64, bytes: &[u8]) -> Result<(), String> {
        let fd = self.0.0.descriptor();
        if bytes.len() as u64 > self.size().saturating_sub(offset) {
            return Err("invalid header size".into());
        }
        let n = unsafe { libc::pwrite(fd, bytes.as_ptr().cast(), bytes.len(), offset as i64) };
        if n < 0 {
            return Err(failure("write disk header"));
        }
        if n as usize != bytes.len() {
            return Err("short disk header write".into());
        }
        if unsafe { libc::fsync(fd) } != 0 {
            return Err(failure("sync disk header"));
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
    configure_loop(number,backing,readonly,scan,offset,limit,false).map(drop)
}

/// Hold the loop descriptor across mount(2). LO_FLAGS_AUTOCLEAR also releases
/// the association on a failed mount or after the last user unmounts.
pub struct MountedImage { _fd: Fd }
impl MountedImage {
    pub fn open(backing:&[u8])->Result<(Self,Vec<u8>),String>{
        let id=loop_free()?;
        let fd=configure_loop(id,Some(backing),true,false,0,0,true)?;
        Ok((Self{_fd:fd},alloc::format!("/dev/loop{id}").into_bytes()))
    }
}
fn configure_loop(number:u32,backing:Option<&[u8]>,readonly:bool,scan:bool,offset:u64,limit:u64,automatic:bool)->Result<Fd,String>{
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
        let file = crate::proc_fd_cstr(pin.0.0);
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
            flags: u32::from(readonly) | 8 * u32::from(scan) | 4 * u32::from(automatic),
            ..Default::default()
        };
        if !automatic { sandbox::for_volume(fd.0, 0x4c0a)?; }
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
    Ok(fd)
}

/// Stream a bounded offline image through the same private temporary and
/// atomic publication path as sort -o. A write lease excludes other open
/// descriptions, including loop backing files. Never settle for flock alone.
pub fn relabel_image(
    name: &[u8],
    changes: impl FnOnce(&Disk) -> Result<Vec<(u64, [u8; 1024])>, String>,
) -> Result<(), String> {
    let (pin, block) = disk_target(name)?;
    if block {
        return Err("expected an offline regular image".into());
    }
    let before = stat(pin.0)?;
    drop(pin);
    let mut lease = None;
    crate::rewrite::sorted(name, libc::LOCK_EX, |dir, out| {
        let parent = stat(dir.0)?;
        if parent.st_uid != unsafe { libc::geteuid() } || parent.st_mode & 0o022 != 0 {
            return Err("expected a private image directory".into());
        }
        let base = name.rsplit(|&c| c == b'/').next().ok_or("missing image")?;
        let source = tree_open(dir, base, libc::O_RDWR | libc::O_NONBLOCK)?;
        let fd = source.0;
        let st = stat(fd)?;
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino)
            || st.st_nlink != 1
            || st.st_size <= 0
            || st.st_size > 1 << 30
            || st.st_mode & 0o022 != 0
            || unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0
            || unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK as i32) } != 0
        {
            return Err("expected a private, unused image of at most 1 GiB".into());
        }
        let disk = lease.insert(Disk::measure(Reader(Some(source)), false)?);
        sandbox::for_relabel(dir, fd, out)?;
        let mut patches = changes(disk)?.into_iter().peekable();
        let mut buf = alloc::vec![0;65536];
        let mut at = 0;
        while at < disk.size() {
            let n = disk.read_at(at, &mut buf)?;
            if n == 0 {
                return Err("short image".into());
            }
            while let Some(&(off, _)) = patches.peek() {
                if off >= at + n as u64 {
                    break;
                }
                if off < at || off % 1024 != 0 || off + 1024 > at + n as u64 {
                    return Err("invalid superblock offset".into());
                }
                let i = (off - at) as usize;
                buf[i..i + 1024].copy_from_slice(&patches.next().unwrap().1);
            }
            crate::write_fd(out, &buf[..n])?;
            at += n as u64;
        }
        if unsafe { libc::fsync(out) } != 0 {
            return Err(failure("sync relabeled image"));
        }
        if patches.next().is_some() || stat(fd)?.st_nlink != 1
            || unsafe { libc::fcntl(fd, libc::F_GETLEASE) } != libc::F_WRLCK as i32
        {
            return Err("image changed".into());
        }
        Ok(())
    })
}
