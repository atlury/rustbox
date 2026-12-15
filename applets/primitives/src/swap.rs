// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit swap areas. Refuse to format an area containing data.
use super::{options, stream, write_fd};
use alloc::{format, string::String, vec};
use rustbox_sys::primitives::{Access, Sys, read_limited};

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    if name == b"mkswap" {
        return make(args);
    }
    let on = name == b"swapon";
    let p = options(
        args,
        if on {
            &[(b'p', b"priority"), (b's', b"summary")]
        } else {
            &[]
        },
        false,
        b"p",
    )?;
    if p.info(if on {
        b"swapon [-p PRIORITY] AREA | swapon -s\n"
    } else {
        b"swapoff AREA\n"
    })? {
        return Ok(());
    }
    if on && (p.flags.contains(&b's') || args.is_empty()) {
        if !p.values.is_empty() || !p.operands.is_empty() {
            return Err("unexpected summary operands".into());
        }
        let input = stream::confine(&[b"/proc/swaps"])?;
        return write_fd(
            1,
            &read_limited(input[0].open()?, 1 << 20).map_err(|_| "cannot read swap table")?,
        );
    }
    let [area] = p.operands.as_slice() else {
        return Err("expected one swap area".into());
    };
    let priority = match p.values.last() {
        None => None,
        Some((_, v)) => Some(
            core::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .filter(|&n| n <= 32767)
                .ok_or("invalid swap priority")?,
        ),
    };
    stream::swap(area, on, priority)
}

fn make(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[(b'L', b"label"), (b'p', b"pagesize"), (b'q', b"quiet")],
        false,
        b"Lp",
    )?;
    if p.info(b"mkswap [-q] [-L LABEL] [-p PAGESIZE] BLANK-AREA\n")? {
        return Ok(());
    }
    let [area] = p.operands.as_slice() else {
        return Err("expected one blank swap area".into());
    };
    let sys = Sys::confine(Access::Env)?;
    let mut page = sys.page_size();
    let mut label = &b""[..];
    for (k, v) in p.values {
        if k == b'L' {
            label = v
        } else {
            page = core::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or("invalid page size")?
        }
    }
    if !(4096..=65536).contains(&page)
        || !page.is_power_of_two()
        || label.len() > 15
        || label.iter().any(u8::is_ascii_control)
    {
        return Err("invalid page size or label".into());
    }
    let mut uuid = [0u8; 16];
    sys.random_bytes(&mut uuid)
        .map_err(|_| "cannot generate swap UUID")?;
    uuid[6] = (uuid[6] & 15) | 64;
    uuid[8] = (uuid[8] & 63) | 128;
    let disk = stream::LockedDisk::swap(area)?;
    let pages = disk.size() / page as u64;
    if !(10..=u32::MAX as u64).contains(&pages) {
        return Err("unsupported swap extent".into());
    }
    let mut buf = blank(&disk)?;
    buf[1024..1028].copy_from_slice(&1u32.to_le_bytes());
    buf[1028..1032].copy_from_slice(&((pages - 1) as u32).to_le_bytes());
    buf[1036..1052].copy_from_slice(&uuid);
    buf[1052..1052 + label.len()].copy_from_slice(label);
    buf[page - 10..page].copy_from_slice(b"SWAPSPACE2");
    disk.header(&buf[..page])?;
    if !p.flags.contains(&b'q') {
        write_fd(
            1,
            format!(
                "Setting up swapspace version 1, size = {} bytes\n",
                (pages - 1) * page as u64
            )
            .as_bytes(),
        )?;
    }
    Ok(())
}

/// One shared pass over the entire target before writing a new header.
pub(super) fn blank(disk: &stream::LockedDisk) -> Result<alloc::vec::Vec<u8>, String> {
    let mut buf = vec![0; 65536];
    let mut at = 0;
    while at < disk.size() {
        if let Some(next) = disk.next_data(at)
            && next > at
        {
            at = next.min(disk.size());
            continue;
        }
        let n = disk.read_at(at, &mut buf)?;
        if n == 0 || buf[..n].iter().any(|&b| b != 0) {
            return Err("expected an all-zero target".into());
        }
        at += n as u64;
    }
    Ok(buf)
}
