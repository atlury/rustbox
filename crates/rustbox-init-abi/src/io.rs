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
        let mut buf = [0; 8192];
        while bytes.len() < limit {
            let want = buf.len().min(limit - bytes.len());
            match self.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => bytes.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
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
pub fn print(fd: i32, args: fmt::Arguments<'_>) {
    let file = core::mem::ManuallyDrop::new(File(fd));
    let _ = file.write_all(alloc::fmt::format(args).as_bytes());
}
pub fn read_line(input: &mut String) -> Result<()> {
    let mut buf = [0];
    let mut line = Vec::new();
    loop {
        match read_raw(0, &mut buf) {
            Ok(0) => break,
            Ok(_) => {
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
