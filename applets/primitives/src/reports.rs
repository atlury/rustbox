// SPDX-License-Identifier: GPL-3.0-or-later
//! PCI and USB inventory and non-consuming kernel log snapshots.
use super::{options, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use rustbox_sys::primitives::read_limited;

// pci.ids and usb.ids share vendor/product syntax. Index only vendor and
// class headers. The usually much larger set of product rows stays borrowed.
struct Names<'a>(alloc::collections::BTreeMap<u32, (&'a str, &'a str)>);
fn pair(line: &str, width: usize) -> Option<(u32, &str)> {
    let (id, name) = line.split_at_checked(width)?;
    let id = u32::from_str_radix(id, 16).ok()?;
    let name = name.strip_prefix(' ')?.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return None;
    }
    Some((id, name))
}
impl<'a> Names<'a> {
    fn parse(db: &'a str) -> Self {
        let mut groups = alloc::collections::BTreeMap::new();
        let mut rest = db;
        while !rest.is_empty() {
            let (line, tail) = rest.split_once('\n').unwrap_or((rest, ""));
            rest = tail;
            let id = if let Some(c) = line.strip_prefix("C ") {
                pair(c, 2).map(|(id, v)| (65536 + id, v))
            } else {
                pair(line, 4)
            };
            if let Some((id, name)) = id {
                groups.insert(id, (name, tail));
            }
        }
        Self(groups)
    }
    fn lookup(&self, key: u32, sub: u32) -> Option<(&str, Option<&str>)> {
        let &(name, rows) = self.0.get(&key)?;
        let width = if key >= 65536 { 2 } else { 4 };
        let detail = rows
            .lines()
            .take_while(|r| r.starts_with(['\t', '#']) || r.is_empty())
            .filter_map(|r| pair(r.strip_prefix('\t')?, width))
            .find_map(|(id, v)| (id == sub).then_some(v));
        Some((name, detail))
    }
    fn product(&self, v: u32, d: u32) -> Option<String> {
        let (vendor, part) = self.lookup(v, d)?;
        Some(match part {
            Some(name) => format!("{vendor} {name}"),
            None => format!("{vendor} Device {d:04x}"),
        })
    }
}

fn bus(
    usb: bool,
    explicit: Option<&[u8]>,
    numeric: bool,
) -> Result<(stream::SearchRoots, Vec<Vec<u8>>, String), String> {
    let defaults: &[&[u8]] = if usb {
        &[
            b"/usr/share/hwdata/usb.ids",
            b"/usr/share/misc/usb.ids",
            b"/usr/share/usb.ids",
        ]
    } else {
        &[
            b"/usr/share/hwdata/pci.ids",
            b"/usr/share/misc/pci.ids",
            b"/usr/share/pci.ids",
        ]
    };
    let files = if numeric {
        &[][..]
    } else if let Some(ref path) = explicit {
        core::slice::from_ref(path)
    } else {
        defaults
    };
    let (inputs, _, tree) = stream::search_inputs(files, &[b"/sys"], true)?;
    let mut db = String::new();
    for input in inputs {
        let reader = match input.open() {
            Err(_) if explicit.is_none() => continue,
            other => other?,
        };
        db = String::from_utf8(
            read_limited(reader, 8 << 20).map_err(|_| "cannot read hardware IDs")?,
        )
        .map_err(|_| "invalid hardware IDs encoding")?;
        break;
    }
    let mut addresses = tree.bus_addresses(usb)?;
    addresses.sort_unstable();
    Ok((tree, addresses, db))
}

fn attr(
    tree: &stream::SearchRoots,
    usb: bool,
    slot: &str,
    key: &str,
    base: u32,
) -> Result<u32, String> {
    let data = read_limited(tree.bus_attribute(usb, slot, key)?, 64)
        .map_err(|_| "cannot read device attribute")?;
    let s = core::str::from_utf8(data.trim_ascii()).map_err(|_| "invalid device attribute")?;
    u32::from_str_radix(s.trim_start_matches("0x"), base)
        .map_err(|_| "invalid device number".into())
}

pub fn usb(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[(b'd', b""), (b's', b""), (b'i', b"ids")],
        false,
        b"dsi",
    )?;
    if p.info(b"lsusb [-d VENDOR:PRODUCT] [-s [BUS:]DEVICE] [-i FILE]\n")? {
        return Ok(());
    }
    if !p.operands.is_empty() {
        return Err("unexpected USB operand".into());
    }
    let value = |k| p.values.iter().rev().find(|v| v.0 == k).map(|v| v.1);
    let parse = |k, base| {
        let Some(v) = value(k) else {
            return Ok((None, None));
        };
        let s = core::str::from_utf8(v).map_err(|_| "invalid USB selector")?;
        let (a, b) = s
            .split_once(':')
            .unwrap_or(if k == b's' { ("", s) } else { (s, "") });
        let n = |x: &str| {
            if x.is_empty() {
                Ok(None)
            } else {
                u32::from_str_radix(x, base)
                    .map(Some)
                    .map_err(|_| "invalid USB number")
            }
        };
        Ok::<_, &str>((n(a)?, n(b)?))
    };
    let (v, d) = parse(b'd', 16)?;
    let (b, n) = parse(b's', 10)?;
    let (tree, addresses, db) = bus(true, value(b'i'), false)?;
    let names = Names::parse(&db);
    let mut rows = Vec::new();
    for address in addresses {
        if address.contains(&b':') {
            continue;
        }
        let slot = core::str::from_utf8(&address).map_err(|_| "bad USB address")?;
        let val = |k, r| attr(&tree, true, slot, k, r);
        let (bus, dev, vendor, product) = (
            val("busnum", 10)?,
            val("devnum", 10)?,
            val("idVendor", 16)?,
            val("idProduct", 16)?,
        );
        if [(b, bus), (n, dev), (v, vendor), (d, product)]
            .iter()
            .any(|(want, id)| want.is_some_and(|x| x != *id))
        {
            continue;
        }
        let mut line = format!("Bus {bus:03} Device {dev:03}: ID {vendor:04x}:{product:04x}");
        if let Some(name) = names.product(vendor, product) {
            line.push(' ');
            line.push_str(&name)
        }
        line.push('\n');
        rows.push((bus, dev, line))
    }
    if rows.is_empty() && (value(b'd').is_some() || value(b's').is_some()) {
        stream::exit(1)
    }
    rows.sort_unstable();
    for (_, _, line) in rows {
        write_fd(1, line.as_bytes())?
    }
    Ok(())
}

pub fn pci(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'n', b""),
            (b'D', b""),
            (b's', b""),
            (b'd', b""),
            (b'i', b""),
        ],
        false,
        b"sdi",
    )?;
    if p.info(b"lspci [-D] [-n|-nn] [-i FILE] [-s SLOT] [-d VENDOR:DEVICE]\n")? {
        return Ok(());
    }
    let mode = p.flags.iter().filter(|&&c| c == b'n').count();
    if !p.operands.is_empty() || mode > 2 {
        return Err("expected numeric PCI selection".into());
    }
    let value = |k| {
        p.values
            .iter()
            .rev()
            .find(|x| x.0 == k)
            .map(|x| core::str::from_utf8(x.1).map_err(|_| "invalid PCI selector"))
            .transpose()
    };
    let slot = value(b's')?;
    let id = value(b'd')?
        .map(|s| s.split_once(':').ok_or("expected vendor:device"))
        .transpose()?;
    if id.is_some_and(|(v, d)| {
        [v, d]
            .iter()
            .any(|s| !s.is_empty() && *s != "*" && u16::from_str_radix(s, 16).is_err())
    }) || slot.is_some_and(|s| {
        s.is_empty()
            || s.bytes()
                .any(|b| !b.is_ascii_hexdigit() && b != b'.' && b != b':')
    }) {
        return Err("invalid PCI selector".into());
    }
    let path = p.values.iter().rev().find(|v| v.0 == b'i').map(|v| v.1);
    let (tree, addresses, db) = bus(false, path, mode == 1)?;
    let names = Names::parse(&db);
    let domain = p.flags.contains(&b'D') || addresses.iter().any(|v| !v.starts_with(b"0000:"));
    for address in addresses {
        let full = core::str::from_utf8(&address).map_err(|_| "invalid PCI slot")?;
        let (_, short) = full.split_once(':').ok_or("missing domain")?;
        if slot.is_some_and(|s| {
            ![full, short, short.split('.').next().unwrap_or("")]
                .iter()
                .any(|a| a.eq_ignore_ascii_case(s))
        }) {
            continue;
        }
        let attr = |name| attr(&tree, false, full, name, 16);
        let (vendor, device) = (attr("vendor")?, attr("device")?);
        let matches = |s: &str, v| s.is_empty() || s == "*" || u32::from_str_radix(s, 16) == Ok(v);
        if id.is_some_and(|(v, d)| !matches(v, vendor) || !matches(d, device)) {
            continue;
        }
        let class = attr("class")? >> 8;
        let rev = attr("revision")?;
        let name = if domain { full } else { short };
        let suffix = if rev == 0 {
            String::new()
        } else {
            format!(" (rev {rev:02x})")
        };
        let class_name = names
            .lookup(65536 + (class >> 8), class & 255)
            .map(|(main, sub)| sub.unwrap_or(main));
        let numeric = format!("{vendor:04x}:{device:04x}");
        let shown = |label: Option<&str>, id: &str| match label {
            Some(s) if mode == 2 => format!("{s} [{id}]"),
            Some(s) => String::from(s),
            None => String::from(id),
        };
        let class = shown(class_name, &format!("{class:04x}"));
        let device = shown(names.product(vendor, device).as_deref(), &numeric);
        write_fd(1, format!("{name} {class}: {device}{suffix}\n").as_bytes())?;
    }
    Ok(())
}

fn levels(spec: &[u8]) -> Result<u8, String> {
    let names = [
        b"emerg".as_slice(),
        b"alert",
        b"crit",
        b"err",
        b"warn",
        b"notice",
        b"info",
        b"debug",
    ];
    let mut mask = 0;
    for token in spec.split(|&c| c == b',') {
        let (token, more) = match token.strip_suffix(b"+") {
            Some(t) => (t, true),
            _ => (token, false),
        };
        let n = match token {
            [n @ b'0'..=b'7'] => usize::from(n - b'0'),
            _ => names
                .iter()
                .position(|s| s.eq_ignore_ascii_case(token))
                .ok_or("invalid log level")?,
        };
        mask |= if more { u8::MAX >> (7 - n) } else { 1 << n };
    }
    Ok(mask)
}

pub fn dmesg(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'F', b"file"),
            (b't', b"notime"),
            (b'k', b"kernel"),
            (b'u', b"userspace"),
            (b'l', b"level"),
            (b'r', b"raw"),
        ],
        false,
        b"Fl",
    )?;
    if p.info(b"dmesg [-t|-r] [-k|-u] [-l LEVELS] [-F SYSLOG-FILE]\n")? {
        return Ok(());
    }
    let has = |k| p.flags.contains(&k);
    if !p.operands.is_empty() || has(b'k') && has(b'u') || has(b't') && has(b'r') {
        return Err("invalid log selection".into());
    }
    let value = |k| p.values.iter().rev().find(|x| x.0 == k).map(|x| x.1);
    let mask = value(b'l').map(levels).transpose()?.unwrap_or(255);
    let bytes = if let Some(file) = value(b'F') {
        read_limited(stream::confine(&[file])?[0].open()?, 16 << 20)
            .map_err(|_| "cannot read syslog input")?
    } else {
        stream::kernel_log()?
    };
    let mut out = Vec::new();
    for line in bytes.split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
        let mut body = line;
        if let Some(rest) = line.strip_prefix(b"<")
            && let Some(i) = rest.iter().position(|&c| c == b'>')
            && let Some(pri) = core::str::from_utf8(&rest[..i])
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
        {
            if mask & (1 << (pri & 7)) == 0 || has(b'k') && pri >= 8 || has(b'u') && pri < 8 {
                continue;
            }
            if !has(b'r') {
                body = &rest[i + 1..]
            }
        }
        if has(b't')
            && body.starts_with(b"[")
            && let Some(end) = body.iter().position(|&c| c == b']')
            && body[1..end]
                .iter()
                .all(|c| c.is_ascii_digit() || b". ".contains(c))
        {
            body = &body[end + 1..];
            body = body.strip_prefix(b" ").unwrap_or(body);
        }
        for &c in body {
            if c.is_ascii_control() && c != b'\t' {
                out.extend(format!("\\x{c:02x}").as_bytes())
            } else {
                out.push(c)
            }
        }
        out.push(b'\n');
        if out.len() >= 65536 {
            write_fd(1, &out)?;
            out.clear();
        }
    }
    write_fd(1, &out)
}
