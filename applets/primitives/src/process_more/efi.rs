// SPDX-License-Identifier: GPL-3.0-or-later
//! EFI inventory and validated boot selection. Linux prepends LE32 attributes to each value.
// https://docs.kernel.org/filesystems/efivarfs.html
// EFI_LOAD_OPTION layout, UEFI 2.7 §3.1.3.
use super::system::KernelTree;
use super::*;
use alloc::vec::Vec;
use core::fmt::Write;

use rustbox_sys::rewrite::efi::{self, GLOBAL};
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
            s = format!("{name}{}", load_option(value, verbose, false)?);
        }
        _ => return Err("invalid boot variable".into()),
    }
    s.push('\n');
    write_fd(1, s.as_bytes())
}

fn load_option(value: &[u8], verbose: bool, selecting: bool) -> Result<String, String> {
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
    let label = String::from_utf16(&units).map_err(|_| "invalid load option description")?;
    if label.chars().any(char::is_control) {
        return Err("control character in description".into());
    }
    let mut path = rest
        .get(..word(&value[4..]) as usize)
        .ok_or("short device path")?;
    if selecting && (value[0] & 1 == 0 || value[1] & 0x1f != 0 || path.len() < 8) {
        return Err("expected an active boot option with a device path".into());
    }
    let flag = if value[0] & 1 != 0 { '*' } else { ' ' };
    let mut s = format!("{flag} {label}");
    let mut has_node = false;
    while !path.is_empty() {
        let head = path.get(..4).ok_or("short device path node")?;
        let size = word(&head[2..]) as usize;
        if !(4..=path.len()).contains(&size) {
            return Err("invalid device path node".into());
        }
        if selecting {
            let last = size == path.len();
            if (head[0] == 0x7f
                && (!has_node || size != 4 || head[1] != if last { 0xff } else { 1 }))
                || last && head[0] != 0x7f
            {
                return Err("invalid boot device path terminator".into());
            }
        }
        has_node = head[0] != 0x7f;
        if verbose {
            let _ = write!(s, " /{:02x}.{:02x}({size})", head[0], head[1]);
        }
        path = &path[size..];
    }

    Ok(s)
}

pub(super) fn run(manager: bool, args: &[&[u8]]) -> Result<(), String> {
    let specs: &[crate::OptionSpec] = if manager {
        &[
            (128, b"efivarfs"),
            (b'v', b"verbose"),
            (b'n', b"bootnext"),
            (b'N', b"delete-bootnext"),
            (b'o', b"bootorder"),
            (b'O', b"delete-bootorder"),
        ]
    } else {
        &[
            (128, b"efivarfs"),
            (b'l', b"list"),
            (b'p', b"print"),
            (b'n', b"name"),
        ]
    };
    let p = options(args, specs, false, &[128, b'n', b'o'])?;
    if p.info(if manager {
        b"efibootmgr [-v] [-n HEX|-N|-o HEX,HEX,...|-O] [--efivarfs DIRECTORY]\nCustom write roots must be private tmpfs or ramfs directories.\n"
    } else {
        b"efivar [-l | -p -n GUID-NAME] [--efivarfs DIRECTORY]\n"
    })? {
        return Ok(());
    }
    let has = |k| p.flags.contains(&k);
    let val = |key| p.values.iter().rev().find(|v| v.0 == key).map(|v| v.1);
    let requested = val(b'n');
    if !p.operands.is_empty()
        || p.flags.iter().filter(|&&k| k == 128).count() > 1
        || (!manager && (has(b'p') != requested.is_some() || has(b'l') && has(b'p')))
    {
        return Err("unsupported EFI operation".into());
    }
    if manager {
        let mut edits = p.flags.iter().copied().filter(|k| b"nNoO".contains(k));
        if let Some(op) = edits.next() {
            if edits.next().is_some()
                || args.iter().filter_map(|a| a.strip_prefix(b"--")).any(|a| {
                    let key = a.split(|&c| c == b'=').next().unwrap_or_default();
                    !specs.iter().any(|(_, name)| *name == key)
                })
            {
                return Err("expected one explicit boot selection operation".into());
            }
            let ids = val(op)
                .map(|v| {
                    if v.len() > 256 * 5 {
                        return Err("boot selection too long");
                    }
                    v.split(|&c| c == b',')
                        .map(|n| {
                            if !(1..=4).contains(&n.len()) || !n.iter().all(u8::is_ascii_hexdigit) {
                                return Err("expected 1-4 hexadecimal digits");
                            }
                            u16::from_str_radix(
                                core::str::from_utf8(n).map_err(|_| "invalid boot entry")?,
                                16,
                            )
                            .map_err(|_| "invalid boot entry")
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?;
            return efi::select(
                val(128),
                matches!(op, b'o' | b'O'),
                ids.as_deref(),
                |entry| load_option(entry, false, true).map(|_| ()),
            );
        }
    }
    let tree = KernelTree::open(val(128).unwrap_or(efi::DEFAULT))?;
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
