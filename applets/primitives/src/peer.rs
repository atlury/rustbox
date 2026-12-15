//! Single-peer ICMP datagrams and connected TCP streams.
use alloc::{format, string::String};
use core::net::IpAddr;
use rustbox_sys::{
    primitives::{Access, Sys, WebStream},
    write_fd,
};

fn number(s: &[u8]) -> Result<u16, String> {
    core::str::from_utf8(s)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .ok_or("expected a positive 16-bit number".into())
}

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let ping = name == b"ping";
    let opts = super::options(
        args,
        if ping {
            &[
                (b'c', b"count"),
                (b'W', b"timeout"),
                (b'q', b"quiet"),
                (b'n', b"numeric"),
            ]
        } else {
            &[(b'w', b"timeout"), (b'n', b"numeric"), (b'N', b"")]
        },
        false,
        b"cWw",
    )?;
    if opts.flags.contains(&b'?') {
        return write_fd(
            1,
            b"ping [-nq] [-c COUNT] [-W SECONDS] ADDRESS\nnc [-nN] [-w SECONDS] ADDRESS PORT\n",
        );
    }
    if opts.flags.contains(&254) {
        return write_fd(1, b"Rustbox network tools\n");
    }
    if opts.operands.len() != if ping { 1 } else { 2 } {
        return Err("expected one numeric peer".into());
    }
    let addr = match opts.operands[0] {
        b"localhost" => IpAddr::from([127, 0, 0, 1]),
        a => core::str::from_utf8(a)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or("expected a numeric IP address")?,
    };
    let mut timeout = if ping { 2 } else { 30 };
    let mut count = None;
    for (k, v) in opts.values {
        if k == b'c' {
            count = Some(number(v)?)
        } else {
            timeout = number(v)?
        }
    }
    let sys = Sys::confine(Access::Env)?;
    if ping {
        return echo(&sys, addr, count, timeout, opts.flags.contains(&b'q'));
    }
    let mut conn = WebStream::tcp(addr, number(opts.operands[1])?, timeout)?;
    let (mut input, mut output) = (true, true);
    let mut buf = [0; 16384];
    while input || output {
        let (read, send) = conn.ready(&sys, output, input, i32::from(timeout) * 1000)?;
        if !read && !send {
            return Err("nc: idle timeout".into());
        }
        if read {
            let n = conn.read(&mut buf).map_err(|_| "nc: receive failed")?;
            if n == 0 {
                output = false;
            } else {
                write_fd(1, &buf[..n])?;
            }
        }
        if send {
            let n = rustbox_sys::stream::Reader::stdin().read(&mut buf)?;
            if n == 0 {
                conn.end_input()?;
                input = false
            } else {
                conn.write_all(&buf[..n]).map_err(|_| "nc: send failed")?
            }
        }
    }
    Ok(())
}

fn echo(
    sys: &Sys,
    addr: IpAddr,
    count: Option<u16>,
    timeout: u16,
    quiet: bool,
) -> Result<(), String> {
    let mut packet = [0; 64];
    packet[0] = if addr.is_ipv4() { 8 } else { 128 };
    sys.random_bytes(&mut packet[8..])
        .map_err(|_| "ping: no random bytes")?;
    let mut conn = WebStream::echo(addr, timeout)?;
    let micros = || {
        sys.clock_boottime_timespec()
            .map(|(s, n)| s * 1000000 + n / 1000)
            .map_err(|_| "clock failure")
    };
    let (mut sent, mut received) = (0u64, 0u64);
    write_fd(1, format!("PING {addr} 56 data bytes\n").as_bytes())?;
    while count.is_none_or(|n| sent < u64::from(n)) {
        sent += 1;
        packet[6..8].copy_from_slice(&(sent as u16).to_be_bytes());
        let start = micros()?;
        conn.write_all(&packet)
            .map_err(|e| format!("ping: send errno {e}"))?;
        let mut buf = [0; 128];
        loop {
            let remaining = i64::from(timeout) * 1000000 - (micros()? - start);
            if remaining <= 0
                || !conn
                    .ready(sys, true, false, ((remaining + 999) / 1000) as i32)?
                    .0
            {
                break;
            }
            let n = conn
                .read(&mut buf)
                .map_err(|e| format!("ping: receive errno {e}"))?;
            if n != 64
                || buf[0] != if addr.is_ipv4() { 0 } else { 129 }
                || buf[1] != 0
                || buf[6..64] != packet[6..]
            {
                continue;
            }
            received += 1;
            if !quiet {
                write_fd(
                    1,
                    format!(
                        "64 bytes from {addr}: icmp_seq={sent} time={} us\n",
                        micros()? - start
                    )
                    .as_bytes(),
                )?;
            }
            break;
        }
        if count.is_none_or(|n| sent < u64::from(n)) {
            loop {
                let left = 1_000_000 - (micros()? - start);
                if left <= 0 {
                    break;
                }
                if conn.ready(sys, true, false, ((left + 999) / 1000) as i32)?.0 {
                    let _ = conn.read(&mut buf);
                }
            }
        }
    }
    write_fd(
        1,
        format!(
            "{sent} packets transmitted, {received} received, {}% packet loss\n",
            (sent - received) * 100 / sent
        )
        .as_bytes(),
    )?;
    if received == 0 {
        return Err("ping: no replies".into());
    }
    Ok(())
}
