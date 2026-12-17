//! A descriptor owns exactly one close. Errors preserve errno across cleanup.
use crate::{get_errno, read_raw};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;
use libc as c;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ErrorKind {
    InvalidInput,
    InvalidData,
    NotFound,
    AlreadyExists,
    Interrupted,
    WouldBlock,
    Other,
}
#[derive(Debug)]
pub struct Error(i32, Option<String>);
pub type Result<T> = core::result::Result<T, Error>;
impl Error {
    pub fn from_raw_os_error(n: i32) -> Self {
        Self(n, None)
    }
    pub fn last_os_error() -> Self {
        Self::from_raw_os_error(get_errno())
    }
    pub fn raw_os_error(&self) -> Option<i32> {
        (self.0 != 0).then_some(self.0)
    }
    pub fn other(msg: impl ToString) -> Self {
        Self(0, Some(msg.to_string()))
    }
    pub fn kind(&self) -> ErrorKind {
        match self.0 {
            c::ENOENT => ErrorKind::NotFound,
            c::EEXIST => ErrorKind::AlreadyExists,
            c::EAGAIN => ErrorKind::WouldBlock,
            c::EINTR => ErrorKind::Interrupted,
            c::EINVAL => ErrorKind::InvalidInput,
            c::EILSEQ => ErrorKind::InvalidData,
            _ => ErrorKind::Other,
        }
    }
}
impl From<ErrorKind> for Error {
    fn from(k: ErrorKind) -> Self {
        Self::from_raw_os_error(match k {
            ErrorKind::InvalidData => c::EILSEQ,
            ErrorKind::InvalidInput => c::EINVAL,
            ErrorKind::Interrupted => c::EINTR,
            ErrorKind::NotFound => c::ENOENT,
            ErrorKind::AlreadyExists => c::EEXIST,
            ErrorKind::WouldBlock => c::EAGAIN,
            ErrorKind::Other => c::EIO,
        })
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(s) = &self.1 {
            return f.write_str(s);
        }
        write!(f, "Linux error {}", self.0)
    }
}

#[derive(Debug)]
pub struct File(pub(crate) i32);
impl Drop for File {
    fn drop(&mut self) {
        let _ = crate::close_fd(self.0);
    }
}
impl File {
    pub fn as_raw_fd(&self) -> i32 {
        self.0
    }
    pub fn try_clone(&self) -> Result<Self> {
        crate::dup_cloexec_min(self.0, 3).map(Self)
    }
    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        read_raw(self.0, buf)
    }
    pub fn read_bytes(&self, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut st = core::mem::MaybeUninit::<c::stat>::uninit();
        if unsafe { c::fstat(self.0, st.as_mut_ptr()) } == 0 {
            let st = unsafe { st.assume_init() };
            if st.st_mode & c::S_IFMT == c::S_IFREG && st.st_size > 0 {
                if let Ok(sz) = usize::try_from(st.st_size) {
                    let _ = bytes.try_reserve_exact(sz.min(limit).saturating_add(1));
                }
            }
        }
        while bytes.len() < limit {
            let rem = limit - bytes.len();
            let spare = bytes.spare_capacity_mut();
            if spare.is_empty() {
                if bytes.try_reserve(rem.min(8192)).is_err() {
                    return Err(Error::from_raw_os_error(c::ENOMEM));
                }
                continue;
            }
            let want = spare.len().min(rem);
            let rc = unsafe { c::read(self.0, spare.as_mut_ptr().cast(), want) };
            if rc < 0 {
                let e = Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if rc == 0 {
                break;
            }
            let n = rc as usize;
            unsafe { bytes.set_len(bytes.len() + n) };
        }
        Ok(bytes)
    }
    pub fn read_text(&self, limit: usize) -> Result<String> {
        String::from_utf8(self.read_bytes(limit)?).map_err(|_| ErrorKind::InvalidData.into())
    }
    pub fn write(&self, bytes: &[u8]) -> Result<usize> {
        let n = unsafe { c::write(self.0, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 { Err(Error::last_os_error()) } else { Ok(n as usize) }
    }
    pub fn write_all(&self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            match self.write(bytes) {
                Ok(0) => return Err(Error::other("short write")),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
struct FdWriter {
    fd: i32,
    buf: [u8; 512],
    len: usize,
}
impl FdWriter {
    fn send(&self, bytes: &[u8]) {
        use core::sync::atomic::Ordering::Relaxed;
        if self.fd == 1 && STDOUT_FAILED.load(Relaxed) {
            return;
        }
        let file = core::mem::ManuallyDrop::new(File(self.fd));
        if file.write_all(bytes).is_err() && self.fd == 1 {
            STDOUT_FAILED.store(true, Relaxed);
        }
    }
    fn flush(&mut self) {
        if self.len > 0 {
            self.send(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}
impl fmt::Write for FdWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > self.buf.len() - self.len {
            self.flush();
            if s.len() >= self.buf.len() {
                self.send(s.as_bytes());
                return Ok(());
            }
        }
        let end = self.len + s.len();
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
// Preserve the first error until normal CLI return, even across separate prints.
// Exiting from a progress message could interrupt installation or cleanup.
pub(crate) static STDOUT_FAILED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub fn print(fd: i32, args: fmt::Arguments<'_>) {
    let mut w = FdWriter {
        fd,
        buf: [0; 512],
        len: 0,
    };
    let _ = fmt::Write::write_fmt(&mut w, args);
    w.flush();
}
pub fn read_line(input: &mut String) -> Result<()> {
    const MAX_LINE_BYTES: usize = 65_536;
    let mut buf = [0];
    let mut line = Vec::new();
    loop {
        match read_raw(0, &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                if line.len() >= MAX_LINE_BYTES {
                    return Err(ErrorKind::InvalidData.into());
                }
                line.push(buf[0]);
                if buf[0] == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    input.push_str(core::str::from_utf8(&line).map_err(|_| ErrorKind::InvalidData)?);
    Ok(())
}

/// Borrow standard error without closing it after a checked write.
pub static STDERR: File = File(2);
