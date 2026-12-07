// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `nc` / `netcat` TCP, UDP, and Unix domain socket utility.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::dns::{
    DnsAnswer, IpAddr, QTYPE_A, QTYPE_AAAA, decode_dns_response_checked, encode_dns_query,
    lookup_etc_hosts, parse_ipv4, parse_ipv6, parse_resolv_conf,
};
use rustbox_sys::{SockAddrIn4, SockAddrIn6, Sys};

use crate::common::{emit_stderr, write_stdout_checked};

const AF_UNIX: i32 = 1;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SHUT_WR: i32 = 1;
const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

const NC_HELP: &[u8] = b"Usage: nc [OPTIONS] [host] [port[s]]\n\
Arbitrary TCP, UDP, and Unix-domain connections and listens.\n\
\n\
  -l, --listen          Bind and listen for incoming connections\n\
  -k, --keep-open       Accept multiple connections in listen mode\n\
  -p, --source-port PORT  Specify source/listen port\n\
  -s, --source ADDR     Specify source/bind address\n\
  -u, --udp             Use UDP instead of TCP\n\
  -U, --unixsock        Use Unix domain sockets\n\
  -4                    Use IPv4 addresses only\n\
  -6                    Use IPv6 addresses only\n\
  -n                    Do not perform DNS lookups\n\
  -z                    Zero-I/O mode (scanning)\n\
  -w, --wait SECS       Connect/idle timeout in seconds\n\
  -N                    Shutdown network socket after EOF on stdin\n\
  -q SECS               Quit SECS seconds after EOF on stdin (0 = immediate)\n\
  -v, --verbose         Verbose output\n\
  -h, --help            Display this help and exit\n\
      --version         Output version information and exit\n";

const NC_VERSION: &[u8] = b"nc (rustbox) 1.0\n";

#[derive(Clone, Copy)]
enum ResolvedAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

fn parse_port_u16(b: &[u8]) -> Option<u16> {
    core::str::from_utf8(b).ok()?.parse::<u16>().ok()
}

fn parse_port_range(b: &[u8]) -> Option<(u16, u16)> {
    if let Some(dash) = b.iter().position(|&c| c == b'-') {
        let lo = parse_port_u16(&b[..dash])?;
        let hi = parse_port_u16(&b[dash + 1..])?;
        if lo <= hi { Some((lo, hi)) } else { None }
    } else {
        let p = parse_port_u16(b)?;
        Some((p, p))
    }
}

fn resolve_host(
    sys: &mut dyn Sys,
    host: &[u8],
    force_v4: bool,
    force_v6: bool,
    numeric_only: bool,
) -> Option<ResolvedAddr> {
    if !force_v6 {
        if let Some(ip4) = parse_ipv4(host) {
            return Some(ResolvedAddr::V4(ip4));
        }
    }
    if !force_v4 {
        if let Some(ip6) = parse_ipv6(host) {
            return Some(ResolvedAddr::V6(ip6));
        }
    }
    if host.eq_ignore_ascii_case(b"localhost") {
        if force_v6 {
            return Some(ResolvedAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        }
        return Some(ResolvedAddr::V4([127, 0, 0, 1]));
    }
    if numeric_only {
        return None;
    }

    if let Ok(hosts) = sys.read_file(b"/etc/hosts") {
        for addr in lookup_etc_hosts(&hosts, host) {
            match addr {
                IpAddr::V4(v4) if !force_v6 => return Some(ResolvedAddr::V4(v4)),
                IpAddr::V6(v6) if !force_v4 => return Some(ResolvedAddr::V6(v6)),
                _ => {}
            }
        }
    }

    let resolv_bytes = sys.read_file(b"/etc/resolv.conf").unwrap_or_default();
    let rc = parse_resolv_conf(&resolv_bytes);
    let qtypes: &[u16] = if force_v4 {
        &[QTYPE_A]
    } else if force_v6 {
        &[QTYPE_AAAA]
    } else {
        &[QTYPE_A, QTYPE_AAAA]
    };

    for ns in &rc.nameservers {
        let IpAddr::V4(ns4) = *ns else { continue };
        for &qt in qtypes {
            let mut rnd = [0u8; 2];
            if sys.getrandom(&mut rnd).is_err() {
                continue;
            }
            let txid = u16::from_be_bytes(rnd);
            let Ok(pkt) = encode_dns_query(txid, host, qt) else {
                continue;
            };
            let Ok(sock) = sys.net_socket(AF_INET, SOCK_DGRAM, 0) else {
                continue;
            };
            let _ = sys.net_set_timeout_ms(sock, 2000, 2000);
            let sent = sys.net_sendto_v4(sock, &pkt, 0, SockAddrIn4 { ip: ns4, port: 53 });
            if sent.is_ok() {
                let mut rbuf = [0u8; 1024];
                for _ in 0..4 {
                    match sys.net_recvfrom(sock, &mut rbuf, 0, 2000) {
                        Ok((n, peer_ip, peer_port)) => {
                            if peer_port != 53 || peer_ip.as_slice() != ns4.as_slice() {
                                continue;
                            }
                            if let Ok(answers) = decode_dns_response_checked(&rbuf[..n], txid, host, qt) {
                                for ans in answers {
                                    match ans {
                                        DnsAnswer::A(ip4) if !force_v6 => {
                                            let _ = sys.close_fd(sock);
                                            return Some(ResolvedAddr::V4(ip4));
                                        }
                                        DnsAnswer::Aaaa(ip6) if !force_v4 => {
                                            let _ = sys.close_fd(sock);
                                            return Some(ResolvedAddr::V6(ip6));
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            let _ = sys.close_fd(sock);
        }
    }
    None
}

fn relay_stream(
    sys: &mut dyn Sys,
    program_name: &[u8],
    sock: i32,
    timeout_ms: i32,
    shutdown_on_eof: bool,
    quit_after_eof: Option<u32>,
) -> i32 {
    let mut stdin_open = true;
    let mut sock_open = true;
    let mut buf = [0u8; 8192];

    while sock_open {
        let mut fds = if stdin_open {
            vec![(0i32, POLLIN, 0i16), (sock, POLLIN, 0i16)]
        } else {
            vec![(sock, POLLIN, 0i16)]
        };
        let ready = match sys.net_poll_fds(&mut fds, timeout_ms) {
            Ok(n) => n,
            Err(11) | Err(4) => continue,
            Err(_) => break,
        };
        if ready == 0 && timeout_ms >= 0 {
            break;
        }

        if stdin_open && (fds[0].2 & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
            if (fds[0].2 & POLLNVAL) != 0 {
                stdin_open = false;
            } else {
                match sys.read_stdin(&mut buf) {
                    Ok(0) => {
                        stdin_open = false;
                        if shutdown_on_eof {
                            let _ = sys.net_shutdown(sock, SHUT_WR);
                        }
                        if let Some(secs) = quit_after_eof {
                            if secs == 0 {
                                break;
                            }
                            let _ = sys.nanosleep(secs as u64, 0);
                            break;
                        }
                    }
                    Ok(n) => {
                        let mut off = 0usize;
                        while off < n {
                            match sys.write_fd_partial(sock, &buf[off..n]) {
                                Ok(0) => {
                                    sock_open = false;
                                    break;
                                }
                                Ok(w) => off += w,
                                Err(_) => {
                                    sock_open = false;
                                    break;
                                }
                            }
                        }
                    }
                    Err(11) | Err(4) => {}
                    Err(_) => {
                        stdin_open = false;
                    }
                }
            }
        }

        let s_idx = if stdin_open { 1 } else { 0 };
        if sock_open && (fds[s_idx].2 & (POLLIN | POLLHUP | POLLERR)) != 0 {
            match sys.read_fd(sock, &mut buf) {
                Ok(0) => {
                    sock_open = false;
                }
                Ok(n) => {
                    if let Err(rc) = write_stdout_checked(sys, program_name, &buf[..n], 1) {
                        return rc;
                    }
                }
                Err(11) | Err(4) => {}
                Err(_) => {
                    sock_open = false;
                }
            }
        }
    }
    0
}

pub fn run_nc(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut listen = false;
    let mut keep_open = false;
    let mut udp = false;
    let mut unix_sock = false;
    let mut force_v4 = false;
    let mut force_v6 = false;
    let mut numeric_only = false;
    let mut zero_io = false;
    let mut shutdown_eof = false;
    let mut verbose = false;
    let mut wait_secs: Option<u32> = None;
    let mut quit_secs: Option<u32> = None;
    let mut source_port: Option<u16> = None;
    let mut source_addr: Option<&[u8]> = None;
    let mut positionals: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            positionals.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            let mut take_val = |idx: &mut usize| -> Result<&[u8], i32> {
                if let Some(v) = val {
                    Ok(v)
                } else if *idx + 1 < args.len() {
                    *idx += 1;
                    Ok(args[*idx])
                } else {
                    emit_stderr(sys, &format_error(program_name, None, b"option requires an argument"));
                    Err(2)
                }
            };
            match name {
                b"--help" => return write_stdout_checked(sys, program_name, NC_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, NC_VERSION, 1).err().unwrap_or(0),
                b"--listen" => listen = true,
                b"--keep-open" => keep_open = true,
                b"--udp" => udp = true,
                b"--unixsock" => unix_sock = true,
                b"--verbose" => verbose = true,
                b"--source-port" => {
                    let Ok(v) = take_val(&mut i) else { return 2 };
                    let Some(p) = parse_port_u16(v) else {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid port"));
                        return 2;
                    };
                    source_port = Some(p);
                }
                b"--source" => {
                    let Ok(v) = take_val(&mut i) else { return 2 };
                    source_addr = Some(v);
                }
                b"--wait" => {
                    let Ok(v) = take_val(&mut i) else { return 2 };
                    let Some(s) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok()) else {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid timeout"));
                        return 2;
                    };
                    wait_secs = Some(s);
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 2;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'h' => return write_stdout_checked(sys, program_name, NC_HELP, 1).err().unwrap_or(0),
                b'l' => listen = true,
                b'k' => keep_open = true,
                b'u' => udp = true,
                b'U' => unix_sock = true,
                b'4' => force_v4 = true,
                b'6' => force_v6 = true,
                b'n' => numeric_only = true,
                b'z' => zero_io = true,
                b'N' => shutdown_eof = true,
                b'v' => verbose = true,
                b'p' | b's' | b'w' | b'q' => {
                    let opt = a[j];
                    let v = if j + 1 < a.len() {
                        let rest = &a[j + 1..];
                        j = a.len();
                        rest
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i]
                    } else {
                        emit_stderr(sys, &format_error(program_name, None, b"option requires an argument"));
                        return 2;
                    };
                    match opt {
                        b'p' => {
                            let Some(p) = parse_port_u16(v) else {
                                emit_stderr(sys, &format_error(program_name, None, b"invalid port"));
                                return 2;
                            };
                            source_port = Some(p);
                        }
                        b's' => source_addr = Some(v),
                        b'w' => {
                            let Some(s) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok()) else {
                                emit_stderr(sys, &format_error(program_name, None, b"invalid timeout"));
                                return 2;
                            };
                            wait_secs = Some(s);
                        }
                        b'q' => {
                            let Some(s) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok()) else {
                                emit_stderr(sys, &format_error(program_name, None, b"invalid quit delay"));
                                return 2;
                            };
                            quit_secs = Some(s);
                        }
                        _ => {}
                    }
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 2;
                }
            }
            j += 1;
        }
        i += 1;
    }

    let timeout_ms = wait_secs.map(|s| s.saturating_mul(1000)).unwrap_or(0);
    let poll_ms = wait_secs.map(|s| (s.min(3600) as i32) * 1000).unwrap_or(-1);

    if unix_sock {
        let Some(&path) = positionals.first() else {
            emit_stderr(sys, &format_error(program_name, None, b"missing socket path"));
            return 2;
        };
        if listen {
            let lsock = match sys.net_socket(AF_UNIX, SOCK_STREAM, 0) {
                Ok(fd) => fd,
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), path));
                    return 1;
                }
            };
            if let Err(e) = sys.net_bind_unix(lsock, path) {
                let _ = sys.close_fd(lsock);
                emit_stderr(sys, &format_error(program_name, Some(e), path));
                return 1;
            }
            if let Err(e) = sys.net_listen(lsock, 8) {
                let _ = sys.close_fd(lsock);
                emit_stderr(sys, &format_error(program_name, Some(e), path));
                return 1;
            }
            loop {
                match sys.net_accept(lsock, timeout_ms) {
                    Ok((conn, _, _)) => {
                        let _ = relay_stream(sys, program_name, conn, poll_ms, shutdown_eof, quit_secs);
                        let _ = sys.close_fd(conn);
                        if !keep_open {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = sys.close_fd(lsock);
                        return 1;
                    }
                }
            }
            let _ = sys.close_fd(lsock);
            return 0;
        }
        let csock = match sys.unix_socket_connect(path, 2) {
            Ok(fd) => fd,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), path));
                return 1;
            }
        };
        if zero_io {
            let _ = sys.close_fd(csock);
            return 0;
        }
        let rc = relay_stream(sys, program_name, csock, poll_ms, shutdown_eof, quit_secs);
        let _ = sys.close_fd(csock);
        return rc;
    }

    if listen {
        let (bind_ip_raw, bind_port) = match positionals.len() {
            0 => (source_addr, source_port.unwrap_or(0)),
            1 => {
                if let Some(p) = parse_port_u16(positionals[0]) {
                    (source_addr, source_port.unwrap_or(p))
                } else {
                    (Some(positionals[0]), source_port.unwrap_or(0))
                }
            }
            _ => {
                let Some(p) = parse_port_u16(positionals[1]) else {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid port"));
                    return 2;
                };
                (Some(positionals[0]), p)
            }
        };

        let bind_addr = if let Some(h) = bind_ip_raw {
            match resolve_host(sys, h, force_v4, force_v6, numeric_only) {
                Some(a) => a,
                None => {
                    emit_stderr(sys, &format_error(program_name, None, h));
                    return 1;
                }
            }
        } else if force_v6 {
            ResolvedAddr::V6([0; 16])
        } else {
            ResolvedAddr::V4([0, 0, 0, 0])
        };

        let domain = match bind_addr {
            ResolvedAddr::V4(_) => AF_INET,
            ResolvedAddr::V6(_) => AF_INET6,
        };
        let sock_type = if udp { SOCK_DGRAM } else { SOCK_STREAM };
        let lsock = match sys.net_socket(domain, sock_type, 0) {
            Ok(fd) => fd,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), b"socket"));
                return 1;
            }
        };
        let _ = sys.net_set_reuseaddr(lsock, true);
        let bound_port = match bind_addr {
            ResolvedAddr::V4(ip) => sys.net_bind_v4(lsock, SockAddrIn4 { ip, port: bind_port }),
            ResolvedAddr::V6(ip) => {
                sys.net_bind_v6(lsock, SockAddrIn6 { ip, port: bind_port, flowinfo: 0, scope_id: 0 })
            }
        };
        let bound_port = match bound_port {
            Ok(p) => p,
            Err(e) => {
                let _ = sys.close_fd(lsock);
                emit_stderr(sys, &format_error(program_name, Some(e), b"bind"));
                return 1;
            }
        };
        if verbose {
            let msg = format!("Listening on port {bound_port}\n");
            emit_stderr(sys, msg.as_bytes());
        }

        if udp {
            let mut rbuf = [0u8; 8192];
            loop {
                match sys.net_recvfrom(lsock, &mut rbuf, 0, timeout_ms) {
                    Ok((n, _, _)) => {
                        if let Err(rc) = write_stdout_checked(sys, program_name, &rbuf[..n], 1) {
                            let _ = sys.close_fd(lsock);
                            return rc;
                        }
                        if !keep_open {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = sys.close_fd(lsock);
            return 0;
        }

        if let Err(e) = sys.net_listen(lsock, 8) {
            let _ = sys.close_fd(lsock);
            emit_stderr(sys, &format_error(program_name, Some(e), b"listen"));
            return 1;
        }
        loop {
            match sys.net_accept(lsock, timeout_ms) {
                Ok((conn, peer_ip, peer_port)) => {
                    if verbose {
                        let msg = format!("Connection received from {}:{peer_port}\n", String::from_utf8_lossy(&peer_ip));
                        emit_stderr(sys, msg.as_bytes());
                    }
                    let _ = relay_stream(sys, program_name, conn, poll_ms, shutdown_eof, quit_secs);
                    let _ = sys.close_fd(conn);
                    if !keep_open {
                        break;
                    }
                }
                Err(_) => {
                    let _ = sys.close_fd(lsock);
                    return 1;
                }
            }
        }
        let _ = sys.close_fd(lsock);
        return 0;
    }

    // Client connect / scan mode
    if positionals.len() < 2 {
        emit_stderr(sys, &format_error(program_name, None, b"missing hostname or port"));
        return 2;
    }
    let host = positionals[0];
    let Some((port_lo, port_hi)) = parse_port_range(positionals[1]) else {
        emit_stderr(sys, &format_error(program_name, None, b"invalid port"));
        return 2;
    };
    let Some(addr) = resolve_host(sys, host, force_v4, force_v6, numeric_only) else {
        emit_stderr(sys, &format_error(program_name, None, b"could not resolve hostname"));
        return 1;
    };

    if zero_io {
        let mut any_ok = false;
        let mut all_ok = true;
        let domain = match addr {
            ResolvedAddr::V4(_) => AF_INET,
            ResolvedAddr::V6(_) => AF_INET6,
        };
        let eff_to = if timeout_ms == 0 { 2000 } else { timeout_ms };
        for port in port_lo..=port_hi {
            let Ok(sock) = sys.net_socket(domain, if udp { SOCK_DGRAM } else { SOCK_STREAM }, 0) else {
                all_ok = false;
                continue;
            };
            let res = match addr {
                ResolvedAddr::V4(ip) => sys.net_connect_v4(sock, SockAddrIn4 { ip, port }, eff_to),
                ResolvedAddr::V6(ip) => sys.net_connect_v6(
                    sock,
                    SockAddrIn6 { ip, port, flowinfo: 0, scope_id: 0 },
                    eff_to,
                ),
            };
            let _ = sys.close_fd(sock);
            if res.is_ok() {
                any_ok = true;
                if verbose {
                    let msg = format!("Connection to {} {port} succeeded!\n", String::from_utf8_lossy(host));
                    emit_stderr(sys, msg.as_bytes());
                }
            } else {
                all_ok = false;
            }
        }
        let _ = all_ok;
        return if any_ok { 0 } else { 1 };
    }

    let domain = match addr {
        ResolvedAddr::V4(_) => AF_INET,
        ResolvedAddr::V6(_) => AF_INET6,
    };
    let sock_type = if udp { SOCK_DGRAM } else { SOCK_STREAM };
    let sock = match sys.net_socket(domain, sock_type, 0) {
        Ok(fd) => fd,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), b"socket"));
            return 1;
        }
    };
    if let Some(sp) = source_port {
        match addr {
            ResolvedAddr::V4(_) => {
                let _ = sys.net_bind_v4(sock, SockAddrIn4 { ip: [0; 4], port: sp });
            }
            ResolvedAddr::V6(_) => {
                let _ = sys.net_bind_v6(sock, SockAddrIn6 { ip: [0; 16], port: sp, flowinfo: 0, scope_id: 0 });
            }
        }
    }

    if udp {
        let mut stdin_buf = [0u8; 8192];
        loop {
            match sys.read_stdin(&mut stdin_buf) {
                Ok(0) => break,
                Ok(n) => {
                    let send_res = match addr {
                        ResolvedAddr::V4(ip) => {
                            sys.net_sendto_v4(sock, &stdin_buf[..n], 0, SockAddrIn4 { ip, port: port_lo })
                        }
                        ResolvedAddr::V6(ip) => sys.net_sendto_v6(
                            sock,
                            &stdin_buf[..n],
                            0,
                            SockAddrIn6 { ip, port: port_lo, flowinfo: 0, scope_id: 0 },
                        ),
                    };
                    if let Err(e) = send_res {
                        let _ = sys.close_fd(sock);
                        emit_stderr(sys, &format_error(program_name, Some(e), host));
                        return 1;
                    }
                }
                Err(4) | Err(11) => continue,
                Err(_) => break,
            }
        }
        let _ = sys.close_fd(sock);
        return 0;
    }

    let eff_to = if timeout_ms == 0 { 5000 } else { timeout_ms };
    let conn_res = match addr {
        ResolvedAddr::V4(ip) => sys.net_connect_v4(sock, SockAddrIn4 { ip, port: port_lo }, eff_to),
        ResolvedAddr::V6(ip) => sys.net_connect_v6(
            sock,
            SockAddrIn6 { ip, port: port_lo, flowinfo: 0, scope_id: 0 },
            eff_to,
        ),
    };
    if let Err(e) = conn_res {
        let _ = sys.close_fd(sock);
        emit_stderr(sys, &format_error(program_name, Some(e), host));
        return 1;
    }
    if verbose {
        let msg = format!("Connection to {} {port_lo} succeeded!\n", String::from_utf8_lossy(host));
        emit_stderr(sys, msg.as_bytes());
    }
    let rc = relay_stream(sys, program_name, sock, poll_ms, shutdown_eof, quit_secs);
    let _ = sys.close_fd(sock);
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn nc_help_version_and_arg_validation() {
        let mut sys = MockSys::default();
        assert_eq!(run_nc(b"nc", &[b"--help"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("Usage: nc"));

        sys.stdout.clear();
        assert_eq!(run_nc(b"netcat", &[b"--version"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("nc (rustbox)"));

        assert_eq!(run_nc(b"nc", &[b"onlyhost"], &mut sys), 2);
        assert_eq!(parse_port_range(b"8000-8005"), Some((8000, 8005)));
        assert_eq!(parse_port_range(b"80-70"), None);
    }
}
