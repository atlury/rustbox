//! Descriptor-based data transfer. Inspect an O_PATH pin before opening it for data.
use super::{Access, Sys, errno};
use crate::{Fd, sandbox};
use alloc::{ffi::CString, string::String, vec::Vec};
use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicU32, Ordering},
};
pub type FileStat = libc::stat;
pub const DD_O_APPEND: u32 = 1 << 0;
pub const DD_O_DIRECT: u32 = 1 << 1;
pub const DD_O_DIRECTORY: u32 = 1 << 2;
pub const DD_O_DSYNC: u32 = 1 << 3;
pub const DD_O_NOATIME: u32 = 1 << 4;
pub const DD_O_NOCTTY: u32 = 1 << 5;
pub const DD_O_NOFOLLOW: u32 = 1 << 6;
pub const DD_O_NONBLOCK: u32 = 1 << 7;
pub const DD_O_SYNC: u32 = 1 << 8;
pub const DD_O_CREAT: u32 = 1 << 9;
pub const DD_O_EXCL: u32 = 1 << 10;
pub const DD_O_TRUNC: u32 = 1 << 11;
pub struct AlignedBuf {
    raw: Vec<u8>,
    offset: usize,
    len: usize,
}

impl AlignedBuf {
    pub fn try_new(len: usize, align: usize) -> Option<Self> {
        let a = if align.is_power_of_two() && align > 0 {
            align
        } else {
            1
        };
        let cap = len.checked_add(a - 1)?;
        let mut raw = Vec::new();
        raw.try_reserve_exact(cap).ok()?;
        raw.resize(cap, 0);
        let addr = raw.as_ptr() as usize;
        let offset = (a - (addr & (a - 1))) & (a - 1);
        Some(Self { raw, offset, len })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.raw[self.offset..self.offset + self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.raw[self.offset..self.offset + self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}
static REPORTS: AtomicU32 = AtomicU32::new(0);
extern "C" fn report(_: i32) {
    REPORTS.fetch_add(1, Ordering::Relaxed);
}
fn cv(v: i32) -> Result<i32, i32> {
    if v < 0 { Err(errno()) } else { Ok(v) }
}
fn flags(bits: u32) -> i32 {
    [
        (DD_O_APPEND, libc::O_APPEND),
        (DD_O_DIRECT, libc::O_DIRECT),
        (DD_O_DIRECTORY, libc::O_DIRECTORY),
        (DD_O_DSYNC, libc::O_DSYNC),
        (DD_O_NOATIME, libc::O_NOATIME),
        (DD_O_NOCTTY, libc::O_NOCTTY),
        (DD_O_NONBLOCK, libc::O_NONBLOCK),
        (DD_O_SYNC, libc::O_SYNC),
    ]
    .iter()
    .filter(|(b, _)| bits & b != 0)
    .fold(0, |a, (_, v)| a | v)
}
use crate::stat_raw as inspect;
fn valid(st: &libc::stat, inherited: bool) -> bool {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG | libc::S_IFIFO | libc::S_IFSOCK => true,
        libc::S_IFCHR => {
            st.st_rdev == libc::makedev(1, 3)
                || st.st_rdev == libc::makedev(1, 5)
                || st.st_rdev == libc::makedev(1, 7)
                || (inherited && matches!(libc::major(st.st_rdev), 4 | 5 | 136..=143))
        }
        _ => false,
    }
}
fn data_fd(name: &[u8], bits: u32, access: i32, input: Option<(u64, u64)>) -> Result<i32, i32> {
    let c = CString::new(name).map_err(|_| libc::EINVAL)?;
    let output = access != libc::O_RDONLY;
    // A concurrently created output must pass the same type/identity checks.
    for _ in 0..4 {
        let pin = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH
                    | libc::O_CLOEXEC
                    | if output || bits & DD_O_NOFOLLOW != 0 {
                        libc::O_NOFOLLOW
                    } else {
                        0
                    },
            )
        };
        if pin < 0 {
            let e = errno();
            if e != libc::ENOENT || bits & DD_O_CREAT == 0 {
                return Err(e);
            }
            let fd = unsafe {
                libc::open(
                    c.as_ptr(),
                    access | flags(bits) | libc::O_CLOEXEC | libc::O_CREAT | libc::O_EXCL,
                    0o666,
                )
            };
            if fd < 0 && errno() == libc::EEXIST && bits & DD_O_EXCL == 0 {
                continue;
            }
            return cv(fd);
        }
        let pin = Fd(pin);
        if bits & DD_O_CREAT != 0 && bits & DD_O_EXCL != 0 {
            return Err(libc::EEXIST);
        }
        let st = inspect(pin.0)?;
        if !valid(&st, false) && !(!output && st.st_mode & libc::S_IFMT == libc::S_IFCHR && st.st_rdev == libc::makedev(1, 9)) {
            return Err(libc::EINVAL);
        }
        if output
            && st.st_mode & libc::S_IFMT == libc::S_IFREG
            && (st.st_nlink > 1 || input == Some((st.st_dev, st.st_ino)))
        {
            return Err(libc::EPERM);
        }
        let proc = crate::proc_fd_cstr(pin.0);
        return cv(unsafe {
            libc::open(
                proc.as_ptr(),
                access
                    | flags(bits)
                    | libc::O_CLOEXEC
                    | if bits & DD_O_TRUNC != 0 {
                        libc::O_TRUNC
                    } else {
                        0
                    },
            )
        });
    }
    Err(libc::EAGAIN)
}
impl Sys {
    pub fn seal_transfer(&self, profile: Access) -> Result<(), String> {
        sandbox::for_process(profile)
    }
    pub fn open_write_target(&self, name: &[u8], append: bool) -> Result<i32, i32> {
        // Duplicate standard streams without truncating or closing the caller's fd.
        if matches!(name, b"/dev/stderr" | b"/dev/stdout") {
            let fd = if name == b"/dev/stderr" { 2 } else { 1 };
            return cv(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) });
        }
        let st = inspect(0)?;
        data_fd(
            name,
            DD_O_CREAT | if append { DD_O_APPEND } else { DD_O_TRUNC },
            libc::O_WRONLY,
            Some((st.st_dev, st.st_ino)),
        )
    }
    pub fn open_dd_input_flags(&mut self, name: &[u8], bits: u32) -> Result<i32, i32> {
        let fd = data_fd(name, bits, libc::O_RDONLY, None)?;
        let st = inspect(fd)?;
        self.input_id = Some((st.st_dev, st.st_ino));
        Ok(fd)
    }
    pub fn open_dd_output_flags(
        &self,
        name: &[u8],
        bits: u32,
        readwrite: bool,
    ) -> Result<i32, i32> {
        let access = if readwrite {
            libc::O_RDWR
        } else {
            libc::O_WRONLY
        };
        data_fd(name, bits, access, self.input_id)
    }
    pub fn dd_set_fd_flags(&mut self, fd: i32, bits: u32) -> Result<(), i32> {
        let st = inspect(fd)?;
        // O_DIRECTORY is an open-time constraint. F_SETFL ignores it.
        if bits & DD_O_DIRECTORY != 0 && st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(libc::ENOTDIR);
        }
        if !valid(&st, true) {
            return Err(libc::EINVAL);
        }
        if fd == 0 {
            self.input_id = Some((st.st_dev, st.st_ino))
        }
        if fd == 1
            && st.st_mode & libc::S_IFMT == libc::S_IFREG
            && self.input_id == Some((st.st_dev, st.st_ino))
        {
            return Err(libc::EINVAL);
        }
        if bits == 0 {
            return Ok(());
        }
        let f = cv(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
        cv(unsafe { libc::fcntl(fd, libc::F_SETFL, f | flags(bits)) }).map(|_| ())
    }
    pub fn dd_clear_direct(&self, fd: i32) -> Result<(), i32> {
        let f = cv(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
        cv(unsafe { libc::fcntl(fd, libc::F_SETFL, f & !libc::O_DIRECT) }).map(|_| ())
    }
    pub fn page_size(&self) -> usize {
        (unsafe { libc::getauxval(libc::AT_PAGESZ) }) as usize
    }
    pub fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> {
        inspect(fd)
    }
    pub fn close_fd(&self, fd: i32) -> Result<(), i32> {
        cv(unsafe { libc::close(fd) }).map(|_| ())
    }
    pub fn write_fd_partial(&self, fd: i32, buf: &[u8]) -> Result<usize, i32> {
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        usize::try_from(n).map_err(|_| errno())
    }
    pub fn write_fd(&self, fd: i32, buf: &[u8]) -> Result<(), i32> {
        crate::write_all(fd, buf)
    }
    pub fn read_fd(&self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        usize::try_from(n).map_err(|_| errno())
    }
    pub fn read_stdin(&self, buf: &mut [u8]) -> Result<usize, i32> {
        self.read_fd(0, buf)
    }
    pub fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
        let mut ts = MaybeUninit::uninit();
        cv(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, ts.as_mut_ptr()) })?;
        let ts = unsafe { ts.assume_init() };
        Ok((ts.tv_sec, ts.tv_nsec))
    }
    pub fn fsync_fd(&self, fd: i32, data: bool) -> Result<(), i32> {
        cv(unsafe {
            if data {
                libc::fdatasync(fd)
            } else {
                libc::fsync(fd)
            }
        })
        .map(|_| ())
    }
    pub fn ftruncate_fd(&self, fd: i32, n: i64) -> Result<(), i32> {
        cv(unsafe { libc::ftruncate(fd, n) }).map(|_| ())
    }
    pub fn lseek_set(&self, fd: i32, n: i64) -> Result<i64, i32> {
        seek(fd, n, libc::SEEK_SET)
    }
    pub fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
        seek(fd, 0, libc::SEEK_CUR)
    }
    pub fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
        seek(fd, 0, libc::SEEK_END)
    }
    pub fn fadvise_fd(&self, fd: i32, pos: i64, n: i64, a: i32) -> Result<(), i32> {
        let e = unsafe { libc::posix_fadvise(fd, pos, n, a) };
        if e == 0 { Ok(()) } else { Err(e) }
    }
    pub fn dd_install_sigusr1(&self, enable: bool) {
        if enable {
            unsafe { libc::signal(libc::SIGUSR1, report as *const () as usize) };
        }
    }
    pub fn dd_take_sigusr1(&self) -> u32 {
        REPORTS.swap(0, Ordering::Relaxed)
    }
    pub fn ignore_signal(&self, sig: i32) {
        unsafe { libc::signal(sig, libc::SIG_IGN) };
    }
    pub fn net_poll_fds(&self, fds: &mut [(i32, i16, i16)], ms: i32) -> Result<usize, i32> {
        let mut stack = [libc::pollfd { fd: -1, events: 0, revents: 0 }; 8];
        let mut heap;
        let p: &mut [libc::pollfd] = if fds.len() <= stack.len() {
            for (dst, &(fd, events, _)) in stack[..fds.len()].iter_mut().zip(fds.iter()) {
                *dst = libc::pollfd { fd, events, revents: 0 };
            }
            &mut stack[..fds.len()]
        } else {
            heap = fds
                .iter()
                .map(|&(fd, events, _)| libc::pollfd { fd, events, revents: 0 })
                .collect::<Vec<_>>();
            &mut heap
        };
        let n = cv(unsafe { libc::poll(p.as_mut_ptr(), p.len() as _, ms) })?;
        for (f, p) in fds.iter_mut().zip(p.iter()) {
            f.2 = p.revents;
        }
        Ok(n as usize)
    }
}
fn seek(fd: i32, n: i64, whence: i32) -> Result<i64, i32> {
    let v = unsafe { libc::lseek(fd, n, whence) };
    if v < 0 { Err(errno()) } else { Ok(v) }
}
