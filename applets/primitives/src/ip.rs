// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux route netlink. Both supported ABIs are little endian.
use super::write_fd;
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{fmt::Write, net::IpAddr};
use rustbox_core::byte_io::{read_u16_le as u16le, read_u32_le as u32le};
use rustbox_sys::primitives::RouteSocket;

const LINK: u16 = 16;
const ADDR: u16 = 20;
const ROUTE: u16 = 24;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const DUMP: u16 = 0x300;
const CREATE_EXCLUSIVE: u16 = 0x600;

fn attr(buf: &mut Vec<u8>, key: u16, value: &[u8]) {
    buf.extend(((value.len() + 4) as u16).to_le_bytes());
    buf.extend(key.to_le_bytes());
    buf.extend(value);
    buf.resize(buf.len().next_multiple_of(4), 0);
}
fn field(mut data: &[u8], key: u16) -> Result<Option<&[u8]>, String> {
    while !data.is_empty() {
        if data.len() < 4 {
            return Err("short route attribute".into());
        }
        let len = u16le(data, 0) as usize;
        if len < 4 || len.next_multiple_of(4) > data.len() {
            return Err("invalid route attribute".into());
        }
        if u16le(data, 2) == key {
            return Ok(Some(&data[4..len]));
        }
        data = &data[len.next_multiple_of(4)..]
    }
    Ok(None)
}
struct Bus {
    socket: RouteSocket,
    seq: u32,
    buf: Vec<u8>,
}
impl Bus {
    fn route() -> Result<Self, String> {
        Ok(Self {
            socket: RouteSocket::open()?,
            seq: 0,
            buf: vec![0; 65536],
        })
    }
    fn request(
        &mut self,
        kind: u16,
        flags: u16,
        body: &[u8],
        mut row: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        self.seq += 1;
        let mut msg = Vec::new();
        let mut frame = |op: u16, bits: u16, data: &[u8]| {
            msg.extend(((16 + data.len()) as u32).to_le_bytes());
            msg.extend(op.to_le_bytes());
            msg.extend((bits | REQUEST).to_le_bytes());
            msg.extend(self.seq.to_le_bytes());
            msg.extend([0; 4]);
            msg.extend(data);
        };
        let batch = kind >> 8 == 10 && flags != DUMP;
        if batch {
            frame(16, 0, &[0, 0, 0, 10]);
        }
        frame(kind, flags, body);
        if batch {
            frame(17, 0, &[0, 0, 0, 10]);
        }
        self.socket.send(&msg)?;
        loop {
            let n = self.socket.read(&mut self.buf)?;
            let mut data = &self.buf[..n];
            while !data.is_empty() {
                if data.len() < 16 {
                    return Err("short netlink header".into());
                }
                let len = u32le(data, 0) as usize;
                if len < 16
                    || len.next_multiple_of(4) > data.len()
                    || u32le(data, 8) != self.seq
                    || u16le(data, 6) & 16 != 0
                {
                    return Err("invalid or interrupted netlink reply".into());
                }
                let payload = &data[16..len];
                let op = u16le(data, 4);
                match op {
                    2 | 3 if payload.len() >= 4 => {
                        let code = u32le(payload, 0) as i32;
                        if code != 0 {
                            return Err(format!("netlink: Linux errno {}", code.unsigned_abs()));
                        }
                        if (op == 3) != (flags == DUMP) {
                            return Err("unexpected netlink acknowledgement".into());
                        }
                        return Ok(());
                    }
                    _ if flags == DUMP
                        && kind == op.saturating_add(if kind >> 8 == 10 { 1 } else { 2 }) =>
                    {
                        row(payload)?
                    }
                    _ => return Err("unexpected netlink response".into()),
                }
                data = &data[len.next_multiple_of(4)..]
            }
        }
    }
}
fn bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}
fn address(raw: &[u8]) -> Result<IpAddr, String> {
    if let Ok(ip) = <[u8; 4]>::try_from(raw) {
        return Ok(IpAddr::from(ip));
    }
    <[u8; 16]>::try_from(raw)
        .map(IpAddr::from)
        .map_err(|_| "invalid address size".into())
}
fn text(raw: &[u8]) -> Result<&str, String> {
    core::str::from_utf8(raw).map_err(|_| "invalid UTF-8".into())
}
fn parse(raw: &[u8]) -> Result<IpAddr, String> {
    text(raw)?
        .parse()
        .map_err(|_| "expected an IP address".into())
}
fn family(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 2 } else { 10 }
}

mod links;
pub use links::links;

type Interface = (u32, String, u32, u32);
fn interfaces(bus: &mut Bus) -> Result<Vec<Interface>, String> {
    let mut links = Vec::new();
    bus.request(LINK + 2, DUMP, &[0; 16], |data| {
        let attrs = data.get(16..).ok_or("short link")?;
        let name = field(attrs, 3)?
            .and_then(|b| b.strip_suffix(&[0]))
            .ok_or("missing interface name")?;
        let name = text(name)?;
        if name.chars().any(char::is_control) {
            return Err("invalid interface name".into());
        }
        let mtu = field(attrs, 4)?
            .filter(|v| v.len() == 4)
            .ok_or("missing MTU")?;
        links.push((
            u32le(data, 4),
            name.to_string(),
            u32le(data, 8),
            u32le(mtu, 0),
        ));
        Ok(())
    })?;
    Ok(links)
}

pub fn run(mut args: &[&[u8]]) -> Result<(), String> {
    if matches!(args, [b"--help"] | []) {
        return write_fd(1,b"ip [-4|-6] {link|addr|route} [show [dev NAME]]\nip link set [dev] NAME up|down\nip addr add|del IP/PREFIX dev NAME\nip route add|del PREFIX [via GATEWAY] dev NAME\n");
    }
    let mut af = 0;
    if let [opt @ (b"-4" | b"-6"), rest @ ..] = args {
        af = if *opt == b"-4" { 2 } else { 10 };
        args = rest;
    }
    let (object, rest) = args.split_first().ok_or("missing object")?;
    let kind = match *object {
        b"link" => LINK,
        b"addr" | b"address" => ADDR,
        b"route" => ROUTE,
        _ => return Err("unsupported ip object".into()),
    };
    let mut bus = Bus::route()?;
    let links = interfaces(&mut bus)?;
    let index = |dev: &[u8]| {
        links
            .iter()
            .find(|l| l.1.as_bytes() == dev)
            .map(|l| l.0)
            .ok_or("unknown device")
    };
    if let [b"set", tail @ ..] = rest
        && kind == LINK
    {
        let [dev, state] = tail.strip_prefix(&[b"dev".as_slice()]).unwrap_or(tail) else {
            return Err("expected device and state".into());
        };
        let up = match *state {
            b"up" => 1u32,
            b"down" => 0,
            _ => return Err("expected up or down".into()),
        };
        let mut msg = vec![0; 4];
        msg.extend(index(dev)?.to_le_bytes());
        msg.extend(up.to_le_bytes());
        msg.extend(1u32.to_le_bytes());
        return bus.request(LINK, ACK, &msg, |_| Ok(()));
    }
    if let [op @ (b"add" | b"del"), prefix, tail @ ..] = rest
        && kind != LINK
    {
        let (tail, lifetime) = match tail {
            [rest @ .., b"valid_lft", n] if kind == ADDR && *op == b"add" => {
                let seconds = text(n)?
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n != 0)
                    .ok_or("invalid lifetime")?;
                (rest, Some(seconds))
            }
            _ => (tail, None),
        };
        let (via, dev) = match tail {
            [b"dev", dev] => (None, *dev),
            [b"via", gw, b"dev", dev] if kind == ROUTE => (Some(parse(gw)?), *dev),
            _ => return Err("expected dev NAME".into()),
        };
        let (ip, bits) = if kind == ROUTE && *prefix == b"default" {
            (
                if af == 10 || via.is_some_and(|ip| ip.is_ipv6()) {
                    IpAddr::from([0; 16])
                } else {
                    IpAddr::from([0; 4])
                },
                0,
            )
        } else {
            let (ip, bits) = text(prefix)?
                .split_once('/')
                .ok_or("expected prefix length")?;
            (
                parse(ip.as_bytes())?,
                bits.parse::<u8>().map_err(|_| "invalid prefix")?,
            )
        };
        let f = family(ip);
        let value = bytes(ip);
        if af != 0 && af != f
            || via.is_some_and(|gw| family(gw) != f)
            || usize::from(bits) > 8 * value.len()
        {
            return Err("invalid address family or prefix".into());
        }
        let id = index(dev)?.to_le_bytes();
        let mut msg = vec![f, bits, 0, 0];
        if kind == ADDR {
            msg.extend(id);
            attr(&mut msg, 2, &value);
            attr(&mut msg, 1, &value);
            if let Some(lifetime) = lifetime {
                let mut info = [0u8; 16];
                info[..4].copy_from_slice(&lifetime.to_ne_bytes());
                info[4..8].copy_from_slice(&lifetime.to_ne_bytes());
                attr(&mut msg, 6, &info);
            }
        } else {
            if (usize::from(bits)..8 * value.len()).any(|i| value[i / 8] & (128 >> (i % 8)) != 0) {
                return Err("route prefix has host bits".into());
            }
            msg.extend([254, 4, if via.is_some() { 0 } else { 253 }, 1, 0, 0, 0, 0]);
            if bits != 0 {
                attr(&mut msg, 1, &value)
            }
            if let Some(gw) = via {
                attr(&mut msg, 5, &bytes(gw))
            }
            attr(&mut msg, 4, &id);
        }
        let (op, flags) = if *op == b"add" {
            (kind, CREATE_EXCLUSIVE | ACK)
        } else {
            (kind + 1, ACK)
        };
        return bus.request(op, flags, &msg, |_| Ok(()));
    }
    let only = match rest.strip_prefix(&[b"show".as_slice()]).unwrap_or(rest) {
        [] => None,
        [b"dev", dev] | [dev] => Some(index(dev)?),
        _ => return Err("expected show [dev NAME]".into()),
    };
    let mut out = String::new();
    if kind == LINK {
        for (id, name, flags, mtu) in &links {
            if only.is_none_or(|n| n == *id) {
                let _ = writeln!(
                    out,
                    "{id}: {name}: mtu {mtu} state {}",
                    if flags & 1 != 0 { "UP" } else { "DOWN" }
                );
            }
        }
    } else {
        let mut msg = vec![0; if kind == ADDR { 8 } else { 12 }];
        msg[0] = af;
        bus.request(kind + 2, DUMP, &msg, |data| {
            let attrs = data.get(msg.len()..).ok_or("short route record")?;
            if !matches!(data[0], 2 | 10) || af != 0 && af != data[0] {
                return Ok(());
            }
            let id = if kind == ADDR {
                u32le(data, 4)
            } else {
                if data[4] != 254 || data[7] != 1 {
                    return Ok(());
                }
                let Some(v) = field(attrs, 4)?.filter(|v| v.len() == 4) else {
                    return Err("missing route device".into());
                };
                u32le(v, 0)
            };
            if only.is_some_and(|n| n != id) {
                return Ok(());
            }
            let name = &links
                .iter()
                .find(|l| l.0 == id)
                .ok_or("device disappeared")?
                .1;
            let n = data[1];
            if kind == ADDR {
                let a = address(
                    field(attrs, 2)?
                        .or(field(attrs, 1)?)
                        .ok_or("missing address")?,
                )?;
                let _ = writeln!(
                    out,
                    "{id}: {name} {} {a}/{n}",
                    if a.is_ipv4() { "inet" } else { "inet6" }
                );
            } else {
                if n == 0 {
                    out.push_str("default")
                } else {
                    let a = address(field(attrs, 1)?.ok_or("missing route prefix")?)?;
                    let _ = write!(out, "{a}/{n}");
                }
                if let Some(v) = field(attrs, 5)? {
                    let _ = write!(out, " via {}", address(v)?);
                }
                let _ = writeln!(out, " dev {name}");
            }
            Ok(())
        })?;
    }
    write_fd(1, out.as_bytes())
}

// procfs renders addresses as native-endian 32-bit words and ports as hex.
fn endpoint(s: &str) -> Result<String, String> {
    let (addr, port) = s.split_once(':').ok_or("missing port")?;
    if !matches!(addr.len(), 8 | 32) || !addr.is_ascii() {
        return Err("bad socket address".into());
    }
    let mut bytes = [0; 16];
    for i in (0..addr.len()).step_by(8) {
        let word = u32::from_str_radix(&addr[i..i + 8], 16).map_err(|_| "bad address word")?;
        bytes[i / 2..i / 2 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let ip = address(&bytes[..addr.len() / 2])?;
    let port = u16::from_str_radix(port, 16).map_err(|_| "bad socket port")?;
    Ok(core::net::SocketAddr::new(ip, port).to_string())
}

pub fn sockets(args: &[&[u8]]) -> Result<(), String> {
    let p = super::options(
        args,
        &[
            (b'l', b"listening"),
            (b'a', b"all"),
            (b'n', b"numeric"),
            (b'H', b"no-header"),
            (b't', b"tcp"),
            (b'u', b"udp"),
            (b'4', b"ipv4"),
            (b'6', b"ipv6"),
        ],
        false,
        b"",
    )?;
    if p.info(b"ss [-l|-a] [-Hntu46]\nNumeric TCP and UDP endpoints in this network namespace.\n")?
    {
        return Ok(());
    }
    let has = |k| p.flags.contains(&k);
    if !p.operands.is_empty() || has(b'a') && has(b'l') {
        return Err("unsupported ss selection".into());
    }
    let tables = [
        b"/proc/net/tcp".as_slice(),
        b"/proc/net/udp",
        b"/proc/net/tcp6",
        b"/proc/net/udp6",
    ];
    let mut selected = Vec::new();
    for (i, path) in tables.iter().enumerate() {
        if has(b't') != has(b'u') && has(b'u') != (i % 2 == 1)
            || has(b'4') != has(b'6') && has(b'6') != (i >= 2)
        {
            continue;
        }
        selected.push(*path)
    }
    let inputs = super::stream::confine(&selected)?;
    if !has(b'H') {
        write_fd(1, b"Netid State Local Peer\n")?
    }
    for (path, input) in selected.iter().zip(inputs) {
        let data = rustbox_sys::primitives::read_limited(input.open()?, 16 << 20)
            .map_err(|_| "cannot read socket table")?;
        let udp = path.ends_with(b"udp") || path.ends_with(b"udp6");
        for line in text(&data)?.lines().skip(1) {
            let mut fields = line.split_ascii_whitespace().skip(1);
            let (Some(local), Some(peer), Some(state)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err("short socket row".into());
            };
            let listening = if udp { state == "07" } else { state == "0A" };
            if !has(b'a') && listening != has(b'l') {
                continue;
            }
            let state = match state {
                "01" => "ESTAB",
                "02" => "SYN-SENT",
                "03" | "0C" => "SYN-RECV",
                "04" => "FIN-WAIT-1",
                "05" => "FIN-WAIT-2",
                "06" => "TIME-WAIT",
                "07" if udp => "UNCONN",
                "07" => "CLOSE",
                "08" => "CLOSE-WAIT",
                "09" => "LAST-ACK",
                "0A" => "LISTEN",
                "0B" => "CLOSING",
                _ => return Err("unknown socket state".into()),
            };
            write_fd(
                1,
                format!(
                    "{} {state} {} {}\n",
                    if udp { "udp" } else { "tcp" },
                    endpoint(local)?,
                    endpoint(peer)?
                )
                .as_bytes(),
            )?;
        }
    }
    Ok(())
}

mod nft;

// nf_tables dumps use nfgenmsg in place of rtgenmsg. The response message
// immediately precedes the GET operation in the Linux UAPI.
pub fn nft(args: &[&[u8]]) -> Result<(), String> {
    const FAMILIES: &[(u8, &str)] = &[
        (1, "inet"),
        (2, "ip"),
        (3, "arp"),
        (5, "netdev"),
        (7, "bridge"),
        (10, "ip6"),
    ];
    let family = |f: &[u8]| {
        FAMILIES
            .iter()
            .find(|(_, s)| s.as_bytes() == f)
            .map(|e| e.0)
            .ok_or("unknown family")
    };
    let bus = || -> Result<Bus, String> {
        Ok(Bus {
            socket: RouteSocket::netfilter()?,
            seq: 0,
            buf: vec![0; 65536],
        })
    };
    let valid = |s: &[u8]| {
        (1..=255).contains(&s.len())
            && s.iter()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c))
    };
    let (kind, af) = match args {
        [b"list", k, rest @ ..] if rest.len() <= 1 => (
            *k,
            rest.first().map(|f| family(f)).transpose()?.unwrap_or(0),
        ),
        [
            action @ (b"add" | b"create" | b"delete"),
            b"table",
            f,
            table,
        ] if valid(table) => {
            let mut data = vec![family(f)?, 0, 0, 0];
            attr(&mut data, 1, &[*table, b"\0"].concat());
            let (op, flags) = match *action {
                b"delete" => (2, 0),
                b"create" => (0, CREATE_EXCLUSIVE),
                _ => (0, 0x400),
            };
            return bus()?.request(0xa00 | op, ACK | flags, &data, |_| Ok(()));
        }
        [_, b"chain" | b"rule", f, table, chain, ..]
            if valid(table) && valid(chain) && matches!(*f, b"inet" | b"ip" | b"ip6") =>
        {
            return nft::named(&mut bus()?, family(f)?, args);
        }
        [b"--help"] => return write_fd(
            1,
            b"nft list {tables|chains|sets} [FAMILY]\nnft {add|create|delete} table FAMILY NAME\nnft {list|add|create|delete} chain FAMILY TABLE CHAIN [\"{ type filter hook input priority 0; policy accept; }\"]\nnft add rule FAMILY TABLE CHAIN {accept|drop}\n",
        ),
        _ => return Err("expected nft list or named table operation".into()),
    };
    let (op, label, name) = match kind {
        b"tables" => (1, "table", None),
        b"chains" => (4, "chain", Some(3)),
        b"sets" => (10, "set", Some(2)),
        _ => return Err("unsupported nftables object".into()),
    };
    bus()?.request(0xa00 | op, DUMP, &[af, 0, 0, 0], |row| {
        let (&family, data) = (
            row.first().ok_or("missing family")?,
            row.get(4..).ok_or("short nfgenmsg")?,
        );
        let family = FAMILIES
            .iter()
            .find(|(n, _)| *n == family)
            .ok_or("unknown family")?
            .1;
        let ident = |tag| {
            let bytes = field(data, tag)?
                .and_then(|s| s.strip_suffix(&[0]))
                .ok_or("invalid nft name")?;
            if !valid(bytes) {
                return Err(String::from("unsupported nft identifier"));
            }
            text(bytes)
        };
        let mut line = format!("{label} {family} {}", ident(1)?);
        if let Some(n) = name {
            line.push(' ');
            line.push_str(ident(n)?);
        }
        line.push('\n');
        write_fd(1, line.as_bytes())
    })
}
