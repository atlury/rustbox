// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only firmware, device and subsystem reports.
use super::*;
use alloc::vec::Vec;
use core::fmt::Write;
use rustbox_core::base_encoding::append_hex_lower;
use rustbox_sys::primitives::read_limited;

pub(super) fn run(sys: &Sys, name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    match name {
        b"dmidecode" => dmi(args),
        b"rfkill" | b"wdctl" => class(name == b"wdctl", args),
        b"capsh" => capsh(sys, args),
        b"mcookie" => {
            let p = options(args, &[], false, b"")?;
            if p.info(b"mcookie\n")? {
                return Ok(());
            }
            if !p.operands.is_empty() {
                return Err("unexpected mcookie argument".into());
            }
            let mut bytes = [0; 16];
            sys.random_bytes(&mut bytes)
                .map_err(|_| "kernel random source unavailable")?;
            stream::confine(&[])?;
            hex(&bytes)
        }
        b"keyctl" => {
            let p = options(args, &[], false, b"")?;
            if p.info(b"keyctl capabilities | quota\n")? {
                return Ok(());
            }
            match p.operands.as_slice() {
                [b"capabilities"] => {
                    let data = linux::keyring_features()?;
                    stream::confine(&[])?;
                    hex(&data)
                }
                [b"quota"] => {
                    let own = format!("{}:", sys.getuid());
                    let data = system::text(stream::confine(&[b"/proc/key-users"])?[0].open()?)?;
                    let row = data
                        .lines()
                        .map(str::trim_start)
                        .find(|row| row.starts_with(&own))
                        .ok_or("no key quota for caller")?;
                    write_fd(1, row.as_bytes())?;
                    write_fd(1, b"\n")
                }
                _ => Err("expected capabilities or quota".into()),
            }
        }
        _ => Err("unknown admin command".into()),
    }
}
fn hex(data: &[u8]) -> Result<(), String> {
    let mut out = Vec::new();
    append_hex_lower(&mut out, data);
    out.push(b'\n');
    write_fd(1, &out)
}
fn capsh(sys: &Sys, args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[(128, b"print"), (129, b"drop"), (130, b"decode")],
        false,
        &[129, 130],
    )?;
    if p.info(b"capsh --print | --decode=HEX | --drop=all [--print | -- -c COMMAND]\n")? {
        return Ok(());
    }
    let val = |k| p.values.iter().find(|v| v.0 == k).map(|v| v.1);
    if let Some(m) = val(130) {
        if p.flags.len() != 1 || !p.operands.is_empty() {
            return Err("expected one mask".into());
        }
        stream::confine(&[])?;
        let m =
            core::str::from_utf8(m.strip_prefix(b"0x").unwrap_or(m)).map_err(|_| "invalid mask")?;
        let bits = u64::from_str_radix(m, 16).map_err(|_| "invalid mask")?;
        let mut s = format!("0x{bits:016x}=");
        let mut sep = "";
        for bit in 0..64 {
            if bits & (1u64 << bit) != 0 {
                s.push_str(sep);
                if let Some(name) = privs::CAP_NAMES.get(bit) {
                    s.push_str("cap_");
                    s.push_str(name)
                } else {
                    let _ = write!(s, "{bit}");
                }
                sep = ",";
            }
        }
        s.push('\n');
        return write_fd(1, s.as_bytes());
    }
    let drop = val(129);
    if drop.is_some_and(|m| m != b"all") || p.values.len() > 1 {
        return Err("only --drop=all supported".into());
    }
    if let [b"-c", cmd] = p.operands.as_slice()
        && p.flags == [129]
    {
        linux::drop_all(sys)?;
        return execute(sys, &[b"/bin/sh", b"-c", cmd]);
    }
    if !p.operands.is_empty() || p.flags.is_empty() {
        return Err("expected --print or --drop=all".into());
    }
    if drop.is_some() {
        linux::drop_all(sys)?
    }
    privs::drop_privs(sys, &[b"--dump"])
}

fn class(wd: bool, args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[(128, b"sysfs"), (b'n', b"noheadings"), (b'r', b"raw")],
        false,
        &[128],
    )?;
    if p.info(if wd {
        b"wdctl [--sysfs ROOT] [DEVICE...] (read only)\n"
    } else {
        b"rfkill [--sysfs ROOT] [-nr] [list [ID|TYPE]]\n"
    })? {
        return Ok(());
    }
    let raw = p.flags.contains(&b'r');
    let bare = p.flags.contains(&b'n');
    let prefix = if wd { "watchdog" } else { "rfkill" };
    let filters = match p.operands.as_slice() {
        [b"list", f @ ..] if !wd && f.len() <= 1 => f,
        [] => &[],
        f if wd && !raw && !bare => f,
        _ => return Err("only device status is supported".into()),
    };
    if wd && (raw || bare) {
        return Err("unexpected watchdog format".into());
    }
    let root = p.values.last().map_or(b"/sys".as_slice(), |v| v.1);
    let (tree, entries) = linux::Class::open(root, wd)?;
    let mut ids = Vec::new();
    for entry in entries {
        if let Some(id) = entry.strip_prefix(prefix.as_bytes()) {
            let n = core::str::from_utf8(id)
                .ok()
                .and_then(|n| n.parse::<u32>().ok())
                .ok_or("invalid device class ID")?;
            ids.push(n)
        }
    }
    ids.sort_unstable();
    let mut matched = alloc::vec![false;filters.len()];
    if !wd && !bare && (raw || p.operands.is_empty()) {
        write_fd(1, b"ID TYPE DEVICE SOFT HARD\n")?
    }
    if wd && ids.is_empty() {
        return Err("no watchdog devices".into());
    }
    for id in ids {
        let dev = format!("{prefix}{id}");
        let attr = |key: &str| -> Result<Option<String>, String> {
            let file = format!("class/{prefix}/{dev}/{key}");
            let Some(input) = tree.attribute(file.as_bytes())? else {
                return Ok(None);
            };
            let s = system::text(input)?;
            let s = s.trim();
            if s.chars().any(char::is_control) {
                return Err("invalid class attribute".into());
            }
            Ok(Some(s.into()))
        };
        let required = |key| attr(key)?.ok_or_else(|| format!("missing {dev}/{key}"));
        let kind = if wd { String::new() } else { required("type")? };
        let mut show = filters.is_empty();
        for (i, &f) in filters.iter().enumerate() {
            let yes = if wd {
                f.strip_prefix(b"/dev/").unwrap_or(f) == dev.as_bytes()
            } else {
                f == kind.as_bytes() || f == format!("{id}").as_bytes() || f == b"all"
            };
            if yes {
                matched[i] = true;
                show = true
            }
        }
        if !show {
            continue;
        }
        let mut out = String::new();
        if wd {
            let _ = writeln!(
                out,
                "Device: /dev/{dev}\nIdentity: {}\nState: {}\nTimeout: {} seconds",
                required("identity")?,
                required("state")?,
                required("timeout")?
            );
            for (key, title) in [
                ("timeleft", "Time left"),
                ("nowayout", "Nowayout"),
                ("status", "Status"),
                ("bootstatus", "Boot status"),
                ("pretimeout", "Pretimeout"),
                ("options", "Options"),
                ("fw_version", "Firmware version"),
            ] {
                if let Some(v) = attr(key)? {
                    let _ = writeln!(out, "{title}: {v}");
                }
            }
        } else {
            let name = required("name")?;
            let list = !p.operands.is_empty() && !raw && !bare;
            let flag = |key| match required(key)?.as_str() {
                "0" => Ok(if list { "no" } else { "unblocked" }),
                "1" => Ok(if list { "yes" } else { "blocked" }),
                _ => Err(String::from("invalid rfkill state")),
            };
            let (soft, hard) = (flag("soft")?, flag("hard")?);
            out = if list {
                format!("{id}: {name}: {kind}\n\tSoft blocked: {soft}\n\tHard blocked: {hard}\n")
            } else {
                format!("{id} {kind} {name} {soft} {hard}\n")
            };
        }
        write_fd(1, out.as_bytes())?
    }
    if matched.contains(&false) {
        return Err("device unavailable".into());
    }
    Ok(())
}

// DMTF DSP0134. The kernel exports unpacked SMBIOS records followed by
// a double-NUL-terminated list of strings. Offsets include the 4-byte header.
const FIELDS: &[(u8, usize, &str)] = &[
    (0, 4, "bios-vendor"),
    (0, 5, "bios-version"),
    (0, 8, "bios-release-date"),
    (1, 4, "system-manufacturer"),
    (1, 5, "system-product-name"),
    (1, 6, "system-version"),
    (1, 7, "system-serial-number"),
    (1, 25, "system-sku-number"),
    (1, 26, "system-family"),
    (2, 4, "baseboard-manufacturer"),
    (2, 5, "baseboard-product-name"),
    (2, 6, "baseboard-version"),
    (2, 7, "baseboard-serial-number"),
    (2, 8, "baseboard-asset-tag"),
    (3, 4, "chassis-manufacturer"),
    (3, 6, "chassis-version"),
    (3, 7, "chassis-serial-number"),
    (3, 8, "chassis-asset-tag"),
    (4, 4, "processor-socket-designation"),
    (4, 7, "processor-manufacturer"),
    (4, 16, "processor-version"),
    (17, 16, "memory-locator"),
    (17, 17, "memory-bank"),
    (17, 23, "memory-manufacturer"),
    (17, 24, "memory-serial-number"),
    (17, 26, "memory-part-number"),
];
fn dmi(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[(b't', b"type"), (b's', b"string"), (128, b"table")],
        false,
        &[b't', b's', 128],
    )?;
    if p.info(b"dmidecode [-t TYPE | -s KEYWORD] [--table RAW_DMI]\n")? {
        return Ok(());
    }
    let val = |key| p.values.iter().rev().find(|v| v.0 == key).map(|v| v.1);
    let field = val(b's');
    let typ = val(b't');
    if !p.operands.is_empty() || field.is_some() && typ.is_some() {
        return Err("expected one DMI selector".into());
    }
    let filter = if let Some(t) = typ {
        Some(match t {
            b"bios" => 0,
            b"system" => 1,
            b"baseboard" => 2,
            b"chassis" => 3,
            b"processor" => 4,
            b"memory" => 17,
            _ => core::str::from_utf8(t)
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
                .ok_or("invalid DMI type")?,
        })
    } else if let Some(f) = field {
        Some(
            FIELDS
                .iter()
                .find(|entry| entry.2.as_bytes() == f)
                .ok_or("unsupported DMI string")?
                .0,
        )
    } else {
        None
    };
    let table = val(128).unwrap_or(b"/sys/firmware/dmi/tables/DMI");
    let data = read_limited(stream::confine(&[table])?[0].open()?, 16 << 20)
        .map_err(|_| "cannot read DMI table")?;
    let mut rest = data.as_slice();
    let mut found = false;
    while !rest.is_empty() {
        let &[kind, size, lo, hi, ..] = rest else {
            return Err("short DMI header".into());
        };
        if size < 4 {
            return Err("invalid DMI length".into());
        }
        let (record, trailer) = rest
            .split_at_checked(size as usize)
            .ok_or("truncated DMI record")?;
        let end = trailer
            .windows(2)
            .position(|v| v == [0, 0])
            .ok_or("unterminated DMI strings")?;
        let strings = &trailer[..end];
        rest = &trailer[end + 2..];
        if filter.is_none_or(|v| v == kind) {
            let mut out = String::new();
            if field.is_none() {
                let handle = u16::from_le_bytes([lo, hi]);
                let _ = writeln!(out, "Handle 0x{handle:04X}, DMI type {kind}, {size} bytes");
            }
            for &(k, offset, key) in FIELDS {
                if kind != k || field.is_some_and(|f| f != key.as_bytes()) {
                    continue;
                }
                let Some(&index) = record.get(offset) else {
                    continue;
                };
                let text = if index == 0 {
                    b"Not Specified".as_slice()
                } else {
                    strings
                        .split(|&c| c == 0)
                        .nth(usize::from(index - 1))
                        .filter(|s| !s.is_empty())
                        .ok_or("invalid DMI string index")?
                };
                if field.is_none() {
                    let _ = write!(out, "\t{key}: ");
                }
                let value = String::from_utf8_lossy(text);
                out.extend(value.chars().map(|c| if c.is_control() { '?' } else { c }));
                out.push('\n');
            }
            if !out.is_empty() {
                write_fd(1, out.as_bytes())?;
                found = true
            }
        }
        if kind == 127 {
            break;
        }
    }
    if !found {
        return Err("no matching DMI values".into());
    }
    Ok(())
}
