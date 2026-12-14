// SPDX-License-Identifier: GPL-3.0-or-later
//! Local bridge ports, queue disciplines and Ethernet carrier reports.
use super::{Bus, DUMP, LINK, field, interfaces, text, u16le, u32le, write_fd};
use alloc::{format, string::String};
use core::fmt::Write;

pub fn links(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    if matches!(args, [b"--help"] | [b"-h"]) {
        return write_fd(
            1,
            b"bridge link [show] [dev NAME]\ntc qdisc [show] [dev NAME]\nethtool NAME\n",
        );
    }
    let (bridge, rest) = match (name, args) {
        (b"ethtool", [dev]) => return settings(dev),
        (b"bridge", [b"link", tail @ ..]) => (true, tail),
        (b"tc", [b"qdisc", tail @ ..]) => (false, tail),
        _ => return Err("expected bridge link, tc qdisc or ethtool NAME".into()),
    };
    let filter = match rest.strip_prefix(&[b"show".as_slice()]).unwrap_or(rest) {
        [] => None,
        [b"dev", name] => Some(text(name)?),
        _ => return Err("expected [show] [dev NAME]".into()),
    };
    let mut bus = Bus::route()?;
    let links = interfaces(&mut bus)?;
    if filter.is_some_and(|n| !links.iter().any(|item| item.1 == n)) {
        return Err("unknown interface".into());
    }
    let by_id = |id| {
        links
            .iter()
            .find(|e| e.0 == id)
            .ok_or("interface disappeared")
    };
    // RTM_GETLINK(AF_BRIDGE) uses ifinfomsg, RTM_GETQDISC uses tcmsg.
    let mut msg = [0; 20];
    let (kind, len) = if bridge {
        msg[0] = 7;
        (LINK + 2, 16)
    } else {
        (38, 20)
    };
    bus.request(kind, DUMP, &msg[..len], |row| {
        let attrs = row.get(len..).ok_or("short link report")?;
        let id = u32le(row, 4);
        let (_, name, _, mtu) = by_id(id)?;
        if filter.is_some_and(|s| s != name) {
            return Ok(());
        }
        let mut line = if bridge {
            let Some(master) = field(attrs, 10)?.filter(|v| v.len() == 4) else {
                return Ok(());
            };
            let (_, parent, ..) = by_id(u32le(master, 0))?;
            let mut line = format!("{id}: {name}: mtu {mtu} master {parent}");
            if let Some(port) = field(attrs, 12)?.or(field(attrs, 0x800c)?) {
                if let Some([n]) = field(port, 1)? {
                    let state = [
                        "disabled",
                        "listening",
                        "learning",
                        "forwarding",
                        "blocking",
                    ]
                    .get(*n as usize)
                    .ok_or("bad bridge state")?;
                    let _ = write!(line, " state {state}");
                }
                if let Some(p) = field(port, 2)?.filter(|v| v.len() == 2) {
                    let _ = write!(line, " priority {}", u16le(p, 0));
                }
                if let Some(c) = field(port, 3)?.filter(|v| v.len() == 4) {
                    let _ = write!(line, " cost {}", u32le(c, 0));
                }
            }
            line
        } else {
            let kind = text(
                field(attrs, 1)?
                    .and_then(|s| s.strip_suffix(&[0]))
                    .ok_or("missing qdisc kind")?,
            )?;
            if kind.chars().any(char::is_control) {
                return Err("bad qdisc kind".into());
            }
            let handle = |v: u32| {
                if v & 0xffff == 0 {
                    format!("{:x}:", v >> 16)
                } else {
                    format!("{:x}:{:x}", v >> 16, v & 0xffff)
                }
            };
            let mut line = format!("qdisc {kind} {} dev {name}", handle(u32le(row, 8)));
            match u32le(row, 12) {
                u32::MAX => line.push_str(" root"),
                0 => {}
                parent => {
                    let _ = write!(line, " parent {}", handle(parent));
                }
            }
            line
        };
        line.push('\n');
        write_fd(1, line.as_bytes())
    })
}

fn settings(dev: &[u8]) -> Result<(), String> {
    let dev = text(dev)?;
    if !(1..16).contains(&dev.len())
        || matches!(dev, "." | "..")
        || dev.starts_with('-')
        || dev
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | ':'))
    {
        return Err("expected interface name".into());
    }
    let names = ["carrier", "speed", "duplex", "operstate"]
        .map(|key| format!("/sys/class/net/{dev}/{key}"));
    let pins = rustbox_sys::stream::confine(&names.each_ref().map(|s| s.as_bytes()))?;
    let read = |i: usize| rustbox_sys::primitives::read_limited(pins[i].open().ok()?, 64).ok();
    // The kernel refuses carrier reads on administratively down devices.
    let up = match read(0).as_deref().map(<[u8]>::trim_ascii) {
        Some(b"1") => "yes",
        Some(b"0") => "no",
        _ if read(3).is_some_and(|v| v.trim_ascii() == b"down") => "no",
        _ => return Err("cannot determine interface carrier".into()),
    };
    let mut out = format!("Settings for {dev}:\n");
    if let Some(raw) = read(1)
        && let Ok(speed) = text(raw.trim_ascii())?.parse::<u32>()
        && speed != u32::MAX
    {
        let _ = writeln!(out, "\tSpeed: {speed}Mb/s");
    }
    match read(2).as_deref().map(<[u8]>::trim_ascii) {
        Some(b"full") => out.push_str("\tDuplex: Full\n"),
        Some(b"half") => out.push_str("\tDuplex: Half\n"),
        _ => {}
    }
    let _ = writeln!(out, "\tLink detected: {up}");
    write_fd(1, out.as_bytes())
}
