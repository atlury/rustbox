// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only efivarfs inventory. Linux prepends LE32 attributes to each value.
// https://docs.kernel.org/filesystems/efivarfs.html
// EFI_LOAD_OPTION layout, UEFI 2.7 §3.1.3.
use super::system::KernelTree;
use super::*;
use alloc::vec::Vec;
use core::fmt::Write;

const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
fn split(file: &str) -> Option<(&str, &str)> {
    let (name, guid) = file.split_at_checked(file.len().checked_sub(36)?)?;
    let name = name.strip_suffix('-')?;
    if name.is_empty()
        || name.chars().any(char::is_control)
        || !guid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    Some((guid, name))
}
fn word(data: &[u8]) -> u16 {
    u16::from_le_bytes([data[0], data[1]])
}
fn boot(name: &str, value: &[u8], verbose: bool) -> Result<(), String> {
    let mut s = format!("{name}: ");
    match name {
        "BootOrder" if value.len() % 2 == 0 => {
            for (idx, n) in value.chunks_exact(2).enumerate() {
                if idx != 0 {
                    s.push(',')
                };
                let _ = write!(s, "{:04X}", word(n));
            }
        }
        "BootNext" | "BootCurrent" if value.len() == 2 => {
            let _ = write!(s, "{:04X}", word(value));
        }
        "Timeout" if value.len() == 2 => {
            let _ = write!(s, "{} seconds", word(value));
        }
        _ if name.len() == 8
            && name.starts_with("Boot")
            && name.as_bytes()[4..].iter().all(u8::is_ascii_hexdigit) =>
        {
            let mut rest = value.get(6..).ok_or("short load option")?;
            let mut units = Vec::new();
            loop {
                let (ch, next) = rest.split_at_checked(2).ok_or("unterminated load option")?;
                rest = next;
                if word(ch) == 0 {
                    break;
                }
                units.push(word(ch))
            }
            let label =
                String::from_utf16(&units).map_err(|_| "invalid load option description")?;
            if label.chars().any(char::is_control) {
                return Err("control character in description".into());
            }
            let mut path = rest
                .get(..word(&value[4..]) as usize)
                .ok_or("short device path")?;
            let flag = if value[0] & 1 != 0 { '*' } else { ' ' };
            s = format!("{name}{flag} {label}");
            while !path.is_empty() {
                let head = path.get(..4).ok_or("short device path node")?;
                let size = word(&head[2..]) as usize;
                if !(4..=path.len()).contains(&size) {
                    return Err("invalid device path node".into());
                }
                if verbose {
                    let _ = write!(s, " /{:02x}.{:02x}({size})", head[0], head[1]);
                }
                path = &path[size..];
            }
        }
        _ => return Err("invalid boot variable".into()),
    }
    s.push('\n');
    write_fd(1, s.as_bytes())
}

pub(super) fn run(manager: bool, args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (128, b"efivarfs"),
            (b'l', b"list"),
            (b'p', b"print"),
            (b'n', b"name"),
            (b'v', b"verbose"),
        ],
        false,
        &[128, b'n'],
    )?;
    if p.info(if manager {
        b"efibootmgr [-v] [--efivarfs DIRECTORY]\n"
    } else {
        b"efivar [-l | -p -n GUID-NAME] [--efivarfs DIRECTORY]\n"
    })? {
        return Ok(());
    }
    let has = |k| p.flags.contains(&k);
    let val = |key| p.values.iter().rev().find(|v| v.0 == key).map(|v| v.1);
    let requested = val(b'n');
    if !p.operands.is_empty()
        || (manager && (has(b'l') || has(b'p') || requested.is_some()))
        || (!manager && (has(b'v') || has(b'p') != requested.is_some() || has(b'l') && has(b'p')))
    {
        return Err("unsupported EFI operation".into());
    }
    let tree = KernelTree::open(val(128).unwrap_or(b"/sys/firmware/efi/efivars"))?;
    let mut files = tree.0.children(0, b".")?;
    files.sort_unstable();
    let mut count = 0;
    for (file, directory) in files {
        if directory {
            continue;
        }
        let Some((guid, name)) = core::str::from_utf8(&file).ok().and_then(split) else {
            continue;
        };
        if manager {
            if !guid.eq_ignore_ascii_case(GLOBAL)
                || !(matches!(name, "BootOrder" | "BootNext" | "BootCurrent" | "Timeout")
                    || name.len() == 8
                        && name.starts_with("Boot")
                        && name.as_bytes()[4..].iter().all(u8::is_ascii_hexdigit))
            {
                continue;
            }
        } else {
            let id = format!("{guid}-{name}");
            if let Some(req) = requested {
                if req != id.as_bytes() {
                    continue;
                }
            } else {
                write_fd(1, id.as_bytes())?;
                write_fd(1, b"\n")?;
                continue;
            }
        }
        let data =
            rustbox_sys::primitives::read_limited(tree.0.regular(0, &file)?.open()?, 1 << 20)
                .map_err(|_| "cannot read EFI variable")?;
        let (attr, value) = data.split_at_checked(4).ok_or("short EFI variable")?;
        if manager {
            boot(name, value, has(b'v'))?
        } else {
            let flags = u32::from_le_bytes(attr.try_into().unwrap());
            write_fd(
                1,
                format!("GUID: {guid}\nName: {name}\nAttributes: 0x{flags:08x}\n").as_bytes(),
            )?;
            for (i, chunk) in value.chunks(16).enumerate() {
                let mut line = format!("{:08x}", i * 16);
                for b in chunk {
                    let _ = write!(line, " {b:02x}");
                }
                line.push('\n');
                write_fd(1, line.as_bytes())?
            }
        }
        count += 1;
    }
    if count == 0 && (manager || requested.is_some()) {
        return Err("no matching EFI variables".into());
    }
    Ok(())
}
