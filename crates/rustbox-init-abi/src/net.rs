//! PID 1's local control channel, notify sockets and activation listeners.
use crate::{
    cvt,
    fs::cpath,
    io::{Error, ErrorKind, File, Result},
};
use core::{mem::size_of_val, ptr, time::Duration};
use libc as c;

pub struct UnixListener(pub File);
pub struct TcpListener(pub File);
pub struct UnixDatagram(pub File);
pub type UnixStream = File;
fn socket(family: i32, kind: i32) -> Result<File> {
    cvt(unsafe { c::socket(family, kind | c::SOCK_CLOEXEC, 0) }).map(File)
}
fn local(path: &str, kind: i32, listen: bool) -> Result<File> {
    let mut addr: c::sockaddr_un = unsafe { core::mem::zeroed() };
    addr.sun_family = c::AF_UNIX as _;
    let path = cpath(path)?;
    if path.as_bytes().len() >= addr.sun_path.len() {
        return Err(Error::from_raw_os_error(c::ENAMETOOLONG));
    }
    for (slot, &byte) in addr.sun_path.iter_mut().zip(path.as_bytes()) {
        *slot = byte as _;
    }
    let file = socket(c::AF_UNIX, kind)?;
    let action = if listen { c::bind } else { c::connect };
    cvt(unsafe { action(file.0, (&raw const addr).cast(), size_of_val(&addr) as _) })?;
    if listen && kind == c::SOCK_STREAM {
        cvt(unsafe { c::listen(file.0, 128) })?;
    }
    Ok(file)
}
impl UnixListener {
    pub fn bind(path: &str) -> Result<Self> {
        local(path, c::SOCK_STREAM, true).map(Self)
    }
    pub fn accept(&self) -> Result<File> {
        cvt(unsafe { c::accept4(self.0.0, ptr::null_mut(), ptr::null_mut(), c::SOCK_CLOEXEC) }).map(File)
    }
}
impl UnixDatagram {
    pub fn pair() -> Result<(Self, Self)> {
        let mut p = [0; 2];
        cvt(unsafe { c::socketpair(c::AF_UNIX, c::SOCK_DGRAM | c::SOCK_CLOEXEC, 0, p.as_mut_ptr()) })?;
        Ok((Self(File(p[0])), Self(File(p[1]))))
    }
    pub fn bind(path: &str) -> Result<Self> {
        local(path, c::SOCK_DGRAM, true).map(Self)
    }
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        self.0.read(buf)
    }
}
impl TcpListener {
    pub fn bind(addr: &str) -> Result<Self> {
        let (host, port) = addr.rsplit_once(':').ok_or(ErrorKind::InvalidInput)?;
        let host = cpath(host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host))?;
        port.parse::<u16>().map_err(|_| ErrorKind::InvalidInput)?;
        let port = cpath(port)?;
        let mut hints: c::addrinfo = unsafe { core::mem::zeroed() };
        hints.ai_socktype = c::SOCK_STREAM;
        hints.ai_flags = c::AI_NUMERICSERV;
        let mut list = ptr::null_mut();
        if unsafe { c::getaddrinfo(host.as_ptr(), port.as_ptr(), &hints, &mut list) } != 0 {
            return Err(Error::other("cannot resolve listener address"));
        }
        let mut p = list;
        let mut result = Err(Error::from_raw_os_error(c::EADDRNOTAVAIL));
        while !p.is_null() {
            let a = unsafe { &*p };
            result = socket(a.ai_family, c::SOCK_STREAM).and_then(|f| {
                let one = 1i32;
                cvt(unsafe {
                    c::setsockopt(f.0, c::SOL_SOCKET, c::SO_REUSEADDR, (&raw const one).cast(), 4)
                })?;
                cvt(unsafe { c::bind(f.0, a.ai_addr, a.ai_addrlen) })?;
                cvt(unsafe { c::listen(f.0, 128) })?;
                Ok(Self(f))
            });
            if result.is_ok() {
                break;
            }
            p = a.ai_next;
        }
        unsafe { c::freeaddrinfo(list) }
        result
    }
}
impl File {
    pub fn connect(path: &str) -> Result<Self> {
        local(path, c::SOCK_STREAM, false)
    }
    pub fn nonblocking(&self) -> Result<()> {
        let flags = cvt(unsafe { c::fcntl(self.0, c::F_GETFL) })?;
        cvt(unsafe { c::fcntl(self.0, c::F_SETFL, flags | c::O_NONBLOCK) })?;
        Ok(())
    }
    pub fn timeouts(&self, read: Duration, write: Duration) -> Result<()> {
        for (kind, d) in [(c::SO_RCVTIMEO, read), (c::SO_SNDTIMEO, write)] {
            let t = c::timeval { tv_sec: d.as_secs() as _, tv_usec: d.subsec_micros() as _ };
            cvt(unsafe {
                c::setsockopt(self.0, c::SOL_SOCKET, kind, (&raw const t).cast(), size_of_val(&t) as _)
            })?;
        }
        Ok(())
    }
    pub fn shutdown_write(&self) -> Result<()> {
        cvt(unsafe { c::shutdown(self.0, c::SHUT_WR) })?;
        Ok(())
    }
}
