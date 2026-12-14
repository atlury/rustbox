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
    pub fn connect(path: &str) -> Result<Self> {
        local(path,c::SOCK_DGRAM,false).map(Self)
    }
    pub fn send(&self, data:&[u8])->Result<()> {
        if self.0.write(data)?==data.len() {Ok(())}else{Err(Error::other("short datagram"))}
    }
    pub fn log_listener(path:&str)->Result<Self>{
        // Refuse active sockets and preserve any non-socket occupying the name.
        match Self::bind(path) {
            Err(e) if e.raw_os_error()==Some(c::EADDRINUSE) &&
                matches!(Self::connect(path), Err(e) if e.raw_os_error()==Some(c::ECONNREFUSED)) &&
                crate::fs::symlink_metadata(path)?.mode() & c::S_IFMT == c::S_IFSOCK => {
                crate::fs::remove_file(path)?;
                Self::bind(path)
            }
            other=>other,
        }
    }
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
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};
        let parsed = match addr.parse::<SocketAddr>() {
            Ok(sa) => sa,
            Err(_) => {
                let (host, port) = addr.rsplit_once(':').ok_or(ErrorKind::InvalidInput)?;
                if host != "localhost" {
                    return Err(Error::other("cannot resolve listener address"));
                }
                let port = port.parse::<u16>().map_err(|_| ErrorKind::InvalidInput)?;
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
            }
        };
        let one = 1i32;
        match parsed {
            SocketAddr::V4(v4) => {
                let f = socket(c::AF_INET, c::SOCK_STREAM)?;
                let mut raw: c::sockaddr_in = unsafe { core::mem::zeroed() };
                raw.sin_family = c::AF_INET as _;
                raw.sin_port = v4.port().to_be();
                raw.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                cvt(unsafe {
                    c::setsockopt(f.0, c::SOL_SOCKET, c::SO_REUSEADDR, (&raw const one).cast(), 4)
                })?;
                cvt(unsafe { c::bind(f.0, (&raw const raw).cast(), size_of_val(&raw) as _) })?;
                cvt(unsafe { c::listen(f.0, 128) })?;
                Ok(Self(f))
            }
            SocketAddr::V6(v6) => {
                let f = socket(c::AF_INET6, c::SOCK_STREAM)?;
                let mut raw: c::sockaddr_in6 = unsafe { core::mem::zeroed() };
                raw.sin6_family = c::AF_INET6 as _;
                raw.sin6_port = v6.port().to_be();
                raw.sin6_flowinfo = v6.flowinfo();
                raw.sin6_addr.s6_addr = v6.ip().octets();
                raw.sin6_scope_id = v6.scope_id();
                cvt(unsafe {
                    c::setsockopt(f.0, c::SOL_SOCKET, c::SO_REUSEADDR, (&raw const one).cast(), 4)
                })?;
                cvt(unsafe { c::bind(f.0, (&raw const raw).cast(), size_of_val(&raw) as _) })?;
                cvt(unsafe { c::listen(f.0, 128) })?;
                Ok(Self(f))
            }
        }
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

/// One DHCPv4 client socket, bound to a named interface and the client port.
pub struct Dhcp(File);
impl Dhcp {
    pub fn bind(interface:&str)->Result<Self>{
        let dev=cpath(interface)?;
        let file=socket(c::AF_INET,c::SOCK_DGRAM)?;
        let mut addr:c::sockaddr_in=unsafe{core::mem::zeroed()};
        addr.sin_family=c::AF_INET as _;
        addr.sin_port=68u16.to_be();
        let yes=1i32;
        unsafe{
            cvt(c::setsockopt(file.0,c::SOL_SOCKET,c::SO_BINDTODEVICE,dev.as_ptr().cast(),dev.as_bytes_with_nul().len() as _))?;
            cvt(c::setsockopt(file.0,c::SOL_SOCKET,c::SO_BROADCAST,(&raw const yes).cast(),4))?;
            cvt(c::bind(file.0,(&raw const addr).cast(),size_of_val(&addr) as _))?;
        }
        file.nonblocking()?;
        Ok(Self(file))
    }
    pub fn broadcast(&self,data:&[u8])->Result<()>{
        let mut addr:c::sockaddr_in=unsafe{core::mem::zeroed()};
        addr.sin_family=c::AF_INET as _;
        addr.sin_port=67u16.to_be();
        addr.sin_addr.s_addr=u32::MAX;
        let n=unsafe{c::sendto(self.0.0,data.as_ptr().cast(),data.len(),0,(&raw const addr).cast(),size_of_val(&addr) as _)};
        if n==data.len() as isize{Ok(())}else{Err(Error::last_os_error())}
    }
    pub fn receive(&self,buf:&mut[u8],timeout:i32)->Result<usize>{
        let mut fds=[c::pollfd{fd:self.0.0,events:c::POLLIN,revents:0}];
        if crate::poll_fds(&mut fds,timeout)?==0 {return Ok(0)}
        let mut peer:c::sockaddr_in=unsafe{core::mem::zeroed()};
        let mut len=size_of_val(&peer) as c::socklen_t;
        let n=unsafe{c::recvfrom(self.0.0,buf.as_mut_ptr().cast(),buf.len(),c::MSG_TRUNC,(&raw mut peer).cast(),&mut len)};
        if n<0{return Err(Error::last_os_error())}
        if n as usize>buf.len() || peer.sin_port!=67u16.to_be(){return Ok(0)}
        Ok(n as usize)
    }
}
