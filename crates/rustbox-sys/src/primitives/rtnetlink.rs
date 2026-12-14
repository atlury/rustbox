//! Connected route and netfilter sockets, used only in the current network namespace.
use crate::{Fd, errno, failure, sandbox};
use alloc::string::String;

pub struct RouteSocket(Fd);
impl RouteSocket {
    pub fn open() -> Result<Self, String> {
        Self::connect(libc::NETLINK_ROUTE)
    }
    pub fn netfilter() -> Result<Self, String> {
        Self::connect(libc::NETLINK_NETFILTER)
    }
    fn connect(protocol: i32) -> Result<Self, String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if fd < 0 {
            return Err(failure("route socket"));
        }
        let socket = Self(Fd(fd));
        let mut kernel: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as _;
        let timeout = libc::timeval {
            tv_sec: 3,
            tv_usec: 0,
        };
        if unsafe { libc::connect(fd, (&raw const kernel).cast(), size_of_val(&kernel) as _) } < 0
            || unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const timeout).cast(),
                    size_of_val(&timeout) as _,
                )
            } < 0
        {
            return Err(failure("connect netlink"));
        }
        sandbox::for_resolver([fd, -1, -1, -1, -1, -1])?;
        Ok(socket)
    }
    pub fn send(&self, request: &[u8]) -> Result<(), String> {
        let n = unsafe {
            libc::send(
                self.0.0,
                request.as_ptr().cast(),
                request.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            return Err(failure("netlink request"));
        }
        if n as usize != request.len() {
            return Err("short netlink request".into());
        }
        Ok(())
    }
    pub fn read(&self, buffer: &mut [u8]) -> Result<usize, String> {
        loop {
            let n = unsafe { libc::read(self.0.0, buffer.as_mut_ptr().cast(), buffer.len()) };
            if n < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(failure("netlink reply"));
            }
            if n == 0 || n as usize == buffer.len() {
                return Err("incomplete netlink response".into());
            }
            return Ok(n as usize);
        }
    }
}
