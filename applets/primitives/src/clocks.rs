use alloc::{format, string::String};
use core::{
    cell::{Cell, RefCell},
    future::Future,
    net::SocketAddr,
    task::{Context, Poll, Waker},
};
use rustbox_sys::{
    primitives::{WebStream, clocks::*},
    write_fd,
};
use sntpc::{Error, NtpTimestampGenerator, NtpUdpSocket, Result as NtpResult};

struct Udp(SocketAddr, RefCell<WebStream>);
impl NtpUdpSocket for Udp {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> NtpResult<usize> {
        if self.0 != addr {
            return Err(Error::Network);
        }
        self.1
            .borrow_mut()
            .write_all(buf)
            .map_err(|_| Error::Network)?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> NtpResult<(usize, SocketAddr)> {
        let mut packet = [0u8; 49];
        let n = self
            .1
            .borrow_mut()
            .read(&mut packet)
            .map_err(|_| Error::Network)?;
        if n != 48 || n > buf.len() {
            return Err(Error::Network);
        }
        buf[..n].copy_from_slice(&packet[..n]);
        Ok((n, self.0))
    }
}
#[derive(Clone, Copy)]
struct Clock<'a>(u64, u32, &'a Cell<bool>);
impl NtpTimestampGenerator for Clock<'_> {
    fn init(&mut self) {
        if let Ok((seconds, nanos)) = realtime()
            && seconds >= 0
        {
            self.0 = seconds as u64;
            self.1 = (nanos / 1000) as u32;
        } else {
            self.2.set(true)
        }
    }
    fn timestamp_sec(&self) -> u64 {
        self.0
    }
    fn timestamp_subsec_micros(&self) -> u32 {
        self.1
    }
}
pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    if name == b"hwclock" {
        let p = super::options(
            args,
            &[
                (b'r', b"show"),
                (b's', b"hctosys"),
                (b'w', b"systohc"),
                (b'u', b"utc"),
            ],
            false,
            b"",
        )?;
        if p.info(b"hwclock [-u] [-r|-s|-w]\n")? {
            return Ok(());
        }
        if !p.operands.is_empty() || p.flags.iter().filter(|&&b| b != b'u').count() > 1 {
            return Err("invalid clock operation".into());
        }
        let t = rtc(p.flags.contains(&b'w'))?;
        if p.flags.contains(&b's') {
            return set_time(t, 0);
        }
        if p.flags.contains(&b'w') {
            return Ok(());
        }
        let [y, m, d, h, i, s] = utc(t)?;
        return write_fd(
            1,
            format!("{y:04}-{m:02}-{d:02} {h:02}:{i:02}:{s:02} +0000\n").as_bytes(),
        );
    }
    let p = super::options(args, &[(b'S', b"step"), (b'p', b"port")], false, b"p")?;
    if p.info(b"ntpdig [-S] [-p PORT] ADDRESS\n")? {
        return Ok(());
    }
    let [address] = p.operands.as_slice() else {
        return Err("expected one numeric peer".into());
    };
    let port = if let Some((_, v)) = p.values.last() {
        core::str::from_utf8(v)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|n| *n != 0)
            .ok_or("invalid port")?
    } else {
        123
    };
    let ip = core::str::from_utf8(address)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or("expected numeric address")?;
    let step = p.flags.contains(&b'S');
    let udp = Udp(
        SocketAddr::new(ip, port),
        RefCell::new(WebStream::ntp(ip, port, step)?),
    );
    let failed = Cell::new(false);
    // The connected adapter does blocking I/O with a socket timeout. No executor required.
    let mut query = alloc::boxed::Box::pin(sntpc::get_time(
        udp.0,
        &udp,
        sntpc::NtpContext::new(Clock(0, 0, &failed))
    ));
    let Poll::Ready(Ok(t)) = query.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        return Err("no valid SNTP reply".into());
    };
    if failed.get() || !(1..=15).contains(&t.stratum()) || t.leap_indicator() == 3 {
        return Err("unsynchronized clock".into());
    }
    let off = t.offset();
    if step {
        let (sec, ns) = realtime()?;
        let ns = ns + off.rem_euclid(1_000_000) * 1000;
        set_time(
            sec + off.div_euclid(1_000_000) + ns / 1_000_000_000,
            ns % 1_000_000_000,
        )?;
    }
    write_fd(
        1,
        format!(
            "{ip} stratum {} offset {off} us delay {} us\n",
            t.stratum(),
            t.roundtrip()
        )
        .as_bytes(),
    )
}
