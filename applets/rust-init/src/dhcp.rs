//! DHCPv4 initial acquisition. No server-supplied command strings.
use crate::prelude::*;
use core::net::Ipv4Addr as Ip;
use linux::{net::Dhcp, process::Command, time::Instant};
use rustbox_sys::primitives::{Access, Sys};
const IP: &str = "/sbin/ip";
type Result<T> = core::result::Result<T, String>;

#[derive(Default)]
struct Reply {
    kind: u8,
    address: u32,
    server: u32,
    mask: u32,
    router: u32,
    dns: Vec<String>,
    seconds: u32,
}

fn reply(packet: &[u8], xid: &[u8], mac: &[u8]) -> Option<Reply> {
    if packet.get(..3)? != [2, 1, 6]
        || packet.get(4..8)? != xid
        || packet.get(28..34)? != mac
        || packet.get(236..240)? != [99, 130, 83, 99]
    {
        return None;
    }
    let word = |v: &[u8]| Some(u32::from_be_bytes(v.try_into().ok()?));
    let mut r = Reply {
        address: word(&packet[16..20])?,
        ..Default::default()
    };
    let mut rest = &packet[240..];
    let mut seen = [false; 256];
    loop {
        let (&code, tail) = rest.split_first()?;
        rest = tail;
        if code == 0 {
            continue;
        }
        if code == 255 {
            break;
        }
        let (&len, tail) = rest.split_first()?;
        let (v, tail) = tail.split_at_checked(len as usize)?;
        rest = tail;
        if !matches!(code, 1 | 3 | 6 | 51 | 53 | 54) {
            continue;
        }
        if core::mem::replace(&mut seen[code as usize], true) {
            return None;
        }
        match code {
            1 => r.mask = word(v)?,
            3 if v.len() % 4 == 0 => r.router = word(v.get(..4)?)?,
            6 if v.len() % 4 == 0 => {
                for addr in v.chunks_exact(4).take(3) {
                    r.dns.push(Ip::from(word(addr)?).to_string())
                }
            }
            51 => r.seconds = word(v)?,
            53 if len == 1 => r.kind = v[0],
            54 => r.server = word(v)?,
            _ => return None,
        }
    }
    (r.server != 0).then_some(r)
}

fn acquire(interface: &str) -> Result<Reply> {
    let hw = linux::fs::read_to_string(format!("/sys/class/net/{interface}/address"))
        .map_err(|e| e.to_string())?;
    let mac = hw
        .trim()
        .split(':')
        .map(|s| u8::from_str_radix(s, 16))
        .collect::<core::result::Result<Vec<_>, _>>()
        .map_err(|_| "invalid interface address")?;
    if mac.len() != 6 || mac == [0; 6] {
        return Err("expected Ethernet interface".into());
    }
    let mut xid = [0u8; 4];
    Sys::confine(Access::Env)?
        .random_bytes(&mut xid)
        .map_err(|_| "getrandom failed")?;
    let socket = Dhcp::bind(interface).map_err(|e| e.to_string())?;
    let mut packet = vec![0; 240];
    packet[..3].copy_from_slice(&[1, 1, 6]);
    packet[4..8].copy_from_slice(&xid);
    packet[10] = 128; // broadcast the reply while this interface has no address
    packet[28..34].copy_from_slice(&mac);
    packet[236..].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend([53, 1, 1, 55, 4, 1, 3, 6, 51]);
    let mut offer = Reply::default();
    for kind in [2, 5] {
        let mut request = packet.clone();
        if kind == 5 {
            request[242] = 3;
            request.extend([50, 4]);
            request.extend(offer.address.to_be_bytes());
            request.extend([54, 4]);
            request.extend(offer.server.to_be_bytes());
        }
        request.push(255);
        request.resize(300, 0);
        'retry: for timeout in [2000u128, 4000, 8000] {
            socket.broadcast(&request).map_err(|e| e.to_string())?;
            let start = Instant::now();
            let mut buf = [0; 1500];
            loop {
                let ms = timeout.saturating_sub(start.elapsed().as_millis());
                if ms == 0 {
                    break;
                }
                let n = socket
                    .receive(&mut buf, ms as i32)
                    .map_err(|e| e.to_string())?;
                let Some(r) = reply(&buf[..n], &xid, &mac) else {
                    continue;
                };
                if kind == 5 && r.server != offer.server {
                    continue;
                }
                if kind == 5 && r.kind == 6 {
                    return Err("lease rejected".into());
                }
                if r.kind != kind || matches!(r.address >> 24, 0 | 127 | 224..=255) {
                    continue;
                }
                if kind == 2 {
                    offer = r;
                    break 'retry;
                }
                if r.address != offer.address
                    || r.seconds == 0
                    || r.mask == 0
                    || r.mask.leading_ones() != r.mask.count_ones()
                {
                    continue;
                }
                return Ok(r);
            }
        }
        if offer.kind == 0 {
            break;
        }
    }
    Err("no valid lease".into())
}
fn ip(args: &[&str]) -> Result<()> {
    if !Command::new(IP)
        .args(args)
        .status()
        .map_err(|e| e.to_string())?
        .success()
    {
        return Err("ip failed".into());
    }
    Ok(())
}
pub fn run(args: &[String]) -> Result<()> {
    rustbox_sys::init_for(rustbox_sys::Startup::Dhcp)?;
    let (mut interface, mut hook, mut quit) = ("eth0", None, false);
    let mut opts = args.iter();
    while let Some(arg) = opts.next() {
        match arg.as_str() {
            "-q" | "-nq" | "-qn" => quit = true,
            "-n" => (),
            "-i" => interface = opts.next().ok_or("missing interface")?,
            "-s" => {
                hook = Some(
                    opts.next()
                        .filter(|s| s.starts_with('/'))
                        .ok_or("expected absolute hook path")?,
                )
            }
            "--help" => return rustbox_sys::write_fd(1, b"udhcpc -q [-n] [-i IFACE] [-s HOOK]\n"),
            _ => return Err("unsupported DHCP option".into()),
        }
    }
    if !quit
        || interface.len() > 15
        || interface.is_empty()
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        || matches!(interface, "." | "..")
    {
        return Err("expected -q and one Ethernet interface".into());
    }
    ip(&["link", "set", interface, "up"])?;
    let lease = acquire(interface)?;
    let address = Ip::from(lease.address);
    let router = Ip::from(lease.router).to_string();
    let prefix = format!("{address}/{}", lease.mask.leading_ones());
    if let Some(path) = hook {
        let mut hook = Command::new(path);
        hook.arg("bound")
            .env("interface", interface)
            .env("ip", &address.to_string())
            .env("subnet", &Ip::from(lease.mask).to_string())
            .env("lease", &lease.seconds.to_string())
            .env("dns", &lease.dns.join(" "));
        if lease.router != 0 {
            hook.env("router", &router);
        }
        if !hook.status().map_err(|e| e.to_string())?.success() {
            return Err("lease hook failed".into());
        }
    } else {
        ip(&[
            "addr",
            "add",
            &prefix,
            "dev",
            interface,
            "valid_lft",
            &lease.seconds.to_string(),
        ])?;
        if lease.router != 0
            && let Err(e) = ip(&["route", "add", "default", "via", &router, "dev", interface])
        {
            ip(&["addr", "del", &prefix, "dev", interface])?;
            return Err(e);
        }
    }
    println!("{interface} {prefix} lease {} seconds", lease.seconds);
    Ok(())
}
