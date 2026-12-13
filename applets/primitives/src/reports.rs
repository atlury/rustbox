// SPDX-License-Identifier: GPL-3.0-or-later
//! Numeric PCI inventory and non-consuming kernel log snapshots.
use super::{options, stream, system::KernelTree, write_fd};
use alloc::{format, string::String, vec::Vec};
use rustbox_sys::primitives::read_limited;

pub fn pci(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[(b'n', b""), (b'D', b""), (b's', b""), (b'd', b"")],
        false,
        b"sd",
    )?;
    if p.info(b"lspci [-Dn] [-s SLOT] [-d VENDOR:DEVICE] (numeric)\n")? {
        return Ok(());
    }
    if !p.operands.is_empty() || p.flags.iter().filter(|&&c| c == b'n').count() > 1 {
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
    let tree = KernelTree::open(b"/sys")?;
    let mut addresses = tree.0.pci_addresses()?;
    addresses.sort_unstable();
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
        let attr = |name| -> Result<u32, String> {
            let data = read_limited(tree.0.pci_attribute(full, name)?, 64)
                .map_err(|_| "cannot read PCI attribute")?;
            let s = core::str::from_utf8(data.trim_ascii()).map_err(|_| "invalid PCI attribute")?;
            u32::from_str_radix(s.trim_start_matches("0x"), 16)
                .map_err(|_| "invalid PCI number".into())
        };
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
        write_fd(
            1,
            format!("{name} {class:04x}: {vendor:04x}:{device:04x}{suffix}\n").as_bytes(),
        )?;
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
