//! Connected DNS peers. After preparation the process can only send on
//! these descriptors to their original peer, at port 53.
use crate::{Fd, errno, sandbox};
use alloc::{string::String, vec, vec::Vec};
use core::net::IpAddr;

pub struct DnsPeer {
    udp: Option<Fd>,
    tcp: Option<Fd>,
}

fn connect(addr: IpAddr, port: u16, kind: i32, seconds: i64) -> Result<Fd, i32> {
    let family = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let s = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
    if s < 0 {
        return Err(errno());
    }
    let fd = Fd(s);
    let limit = libc::timeval {
        tv_sec: seconds,
        tv_usec: 0,
    };
    for opt in [libc::SO_SNDTIMEO, libc::SO_RCVTIMEO] {
        if unsafe {
            libc::setsockopt(
                s,
                libc::SOL_SOCKET,
                opt,
                (&raw const limit).cast(),
                size_of_val(&limit) as _,
            )
        } < 0
        {
            return Err(errno());
        }
    }
    let rc = match addr {
        IpAddr::V4(a) => {
            let mut sa: libc::sockaddr_in = unsafe { core::mem::zeroed() };
            sa.sin_family = family as _;
            sa.sin_port = port.to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
            unsafe { libc::connect(s, (&raw const sa).cast(), size_of_val(&sa) as _) }
        }
        IpAddr::V6(a) => {
            let mut sa: libc::sockaddr_in6 = unsafe { core::mem::zeroed() };
            sa.sin6_family = family as _;
            sa.sin6_port = port.to_be();
            sa.sin6_addr.s6_addr = a.octets();
            unsafe { libc::connect(s, (&raw const sa).cast(), size_of_val(&sa) as _) }
        }
    };
    if rc < 0 { Err(errno()) } else { Ok(fd) }
}
impl DnsPeer {
    pub fn prepare(servers: &[IpAddr]) -> Result<Vec<Self>, String> {
        let mut peers = Vec::new();
        let mut fds = [-1; 6];
        for (i, &a) in servers.iter().take(3).enumerate() {
            let udp = connect(a, 53, libc::SOCK_DGRAM, 1).ok();
            let tcp = connect(a, 53, libc::SOCK_STREAM, 1).ok();
            if let Some(f) = &udp {
                fds[2 * i] = f.0;
            }
            if let Some(f) = &tcp {
                fds[2 * i + 1] = f.0;
            }
            peers.push(Self { udp, tcp });
        }
        sandbox::for_resolver(fds)?;
        Ok(peers)
    }
    pub fn query(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 12 {
            return None;
        }
        if let Some(fd) = &self.udp {
            let mut answer = vec![0u8; 4096];
            if send(fd, packet) == Some(packet.len()) {
                let n = unsafe { libc::read(fd.0, answer.as_mut_ptr().cast(), answer.len()) };
                if n >= 12
                    && answer[..2] == packet[..2]
                    && answer[2] & 2 == 0
                    && n < answer.len() as isize
                {
                    answer.truncate(n as usize);
                    return Some(answer);
                }
            }
        }
        self.query_tcp(packet)
    }
    pub fn query_tcp(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        // A partial stream exchange cannot safely be reused for another query.
        let fd = self.tcp.take()?;
        let mut frame = Vec::with_capacity(packet.len() + 2);
        frame.extend_from_slice(&u16::try_from(packet.len()).ok()?.to_be_bytes());
        frame.extend_from_slice(packet);
        let mut bytes = frame.as_slice();
        while !bytes.is_empty() {
            let n = send(&fd, bytes)?;
            if n == 0 {
                return None;
            }
            bytes = &bytes[n..];
        }
        let mut length = [0; 2];
        let start = monotonic()?;
        let read = |mut dest: &mut [u8]| -> Option<()> {
            while !dest.is_empty() && monotonic()?.saturating_sub(start) < 3 {
                let n = unsafe { libc::read(fd.0, dest.as_mut_ptr().cast(), dest.len()) };
                if n <= 0 {
                    return None;
                }
                dest = &mut dest[n as usize..];
            }
            dest.is_empty().then_some(())
        };
        read(&mut length)?;
        let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
        read(&mut answer)?;
        self.tcp = Some(fd);
        Some(answer)
    }
}
fn send(fd: &Fd, bytes: &[u8]) -> Option<usize> {
    usize::try_from(unsafe {
        libc::send(fd.0, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL)
    })
    .ok()
}
fn monotonic() -> Option<i64> {
    let mut t = core::mem::MaybeUninit::uninit();
    (unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, t.as_mut_ptr()) } == 0)
        .then(|| unsafe { t.assume_init() }.tv_sec)
}

/// One connected stream, prepared before response handling. Named outputs use
/// the same pinned temporary and successful-completion rename as sort.
pub struct WebStream(Fd);
impl WebStream {
    pub fn download(
        addresses: &[IpAddr],
        port: u16,
        output: Option<&[u8]>,
        transfer: impl FnOnce(Self, i32) -> Result<(), String>,
    ) -> Result<(), String> {
        let socket = addresses
            .iter()
            .take(8)
            .find_map(|&a| connect(a, port, libc::SOCK_STREAM, 10).ok())
            .ok_or("cannot connect to HTTP server")?;
        if let Some(name) = output {
            crate::rewrite::sorted(name, |dir, fd| {
                sandbox::for_download(dir, fd, socket.0)?;
                transfer(Self(socket), fd)
            })
        } else {
            sandbox::for_resolver([socket.0, -1, -1, -1, -1, -1])?;
            transfer(Self(socket), 1)
        }
    }
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        loop {
            let n = unsafe { libc::read(self.0.0, buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            if errno() != libc::EINTR {
                return Err(errno());
            }
        }
    }
    pub fn write_all(&mut self, mut data: &[u8]) -> Result<(), i32> {
        while !data.is_empty() {
            match send(&self.0, data) {
                Some(0) => return Err(libc::EIO),
                Some(n) => data = &data[n..],
                None if errno() == libc::EINTR => continue,
                None => return Err(errno()),
            }
        }
        Ok(())
    }
}
