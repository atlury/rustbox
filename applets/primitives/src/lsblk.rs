// SPDX-License-Identifier: GPL-3.0-or-later
//! Flat block inventory. Resolve sysfs attributes from the kernel device number.
use super::{mounts::append_field, options, ports::df::read_mounts, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use rustbox_sys::primitives::read_limited;

pub(super) fn human(bytes: u64) -> String {
    let exp = bytes.checked_ilog2().unwrap_or(0) / 10;
    let unit = 1u128 << (exp * 10);
    let tenths = (u128::from(bytes) * 10 + unit / 2) / unit;
    let suffix = b"BKMGTPE"[exp as usize] as char;
    if tenths % 10 == 0 {
        format!("{}{suffix}", tenths / 10)
    } else {
        format!("{}.{:01}{suffix}", tenths / 10, tenths % 10)
    }
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'n', b"noheadings"),
            (b'b', b"bytes"),
            (b'r', b"raw"),
            (b'l', b"list"),
            (b'd', b"nodeps"),
            (b'p', b"paths"),
            (b'o', b"output"),
        ],
        false,
        b"o",
    )?;
    if p.info(b"lsblk [-nblrpd] [-o COLUMNS] [DEVICE...]\n")? {
        return Ok(());
    }
    let has = |key| p.flags.contains(&key);
    if has(b'l') && has(b'r') {
        return Err("conflicting list and raw modes".into());
    }
    let cols = p.values.last().map_or(
        b"NAME,MAJ:MIN,RM,SIZE,RO,TYPE,MOUNTPOINTS".as_slice(),
        |v| v.1,
    );
    let cols = core::str::from_utf8(cols).map_err(|_| "invalid column list")?;
    let (inputs, root) = stream::confine_with_root(
        &[b"/proc/partitions", b"/proc/self/mountinfo"],
        Some(b"/sys"),
    )?;
    let root = root.ok_or("no sysfs")?;
    let read = |i: usize| {
        read_limited(inputs[i].open()?, 16 << 20)
            .map_err(|_| String::from("cannot read device list"))
    };
    let parts = read(0)?;
    let mounts = read_mounts(&read(1)?);
    let mut devs = Vec::new();
    for row in core::str::from_utf8(&parts)
        .map_err(|_| "invalid device list")?
        .lines()
        .skip(1)
    {
        if row.trim().is_empty() {
            continue;
        }
        let mut fields = row.split_ascii_whitespace();
        let mut next = || fields.next().ok_or("short partition row");
        let mut number = || next()?.parse::<u32>().map_err(|_| "bad device number");
        let dev = (number()?, number()?);
        next()?;
        let name = next()?;
        if dev.0 != 1 {
            devs.push((dev, name));
        }
    }
    let index: alloc::collections::BTreeMap<_, _> =
        devs.iter().map(|&(id, name)| (name, id)).collect();
    let mut rows = Vec::new();
    let mut wanted = alloc::vec![false;p.operands.len()];
    let mut out = Vec::new();
    if !has(b'n') {
        out.extend(cols.replace(',', " ").as_bytes());
        out.push(b'\n');
    }
    for (dev, name) in devs {
        let key = format!("{}:{}", dev.0, dev.1);
        let attr = |field: &str| -> Result<String, String> {
            let f = root.open(format!("dev/block/{key}/{field}").as_bytes())?;
            let data = read_limited(f, 65536).map_err(|_| "sysfs attribute read failed")?;
            Ok(String::from_utf8_lossy(data.trim_ascii()).into_owned())
        };
        let info = attr("uevent")?;
        let meta = |s: &str, tag: &str| {
            s.lines()
                .find_map(|l| l.strip_prefix(tag))
                .map(String::from)
        };
        if meta(&info, "DEVNAME=").as_deref() != Some(name) {
            return Err("device changed during listing".into());
        }
        let partition = meta(&info, "DEVTYPE=").as_deref() == Some("partition");
        let parent = if partition {
            meta(&attr("../uevent")?, "DEVNAME=").ok_or("no parent device")?
        } else {
            String::new()
        };
        let selected = |s: &str, arg: &[u8]| {
            !s.is_empty() && arg.strip_prefix(b"/dev/").unwrap_or(arg) == s.as_bytes()
        };
        let mut show = p.operands.is_empty() && !(partition && has(b'd'));
        for (i, &arg) in p.operands.iter().enumerate() {
            if selected(name, arg) {
                wanted[i] = true;
                show = true;
            }
            if !has(b'd') && selected(&parent, arg) {
                show = true;
            }
        }
        if !show {
            continue;
        }
        let path = |v: &str| {
            if v.is_empty() || !has(b'p') {
                String::from(v)
            } else {
                format!("/dev/{v}")
            }
        };
        let base = |key: &str| {
            if partition {
                attr(&format!("../{key}"))
            } else {
                attr(key)
            }
        };
        let mut row = Vec::new();
        for (i, col) in cols.split(',').enumerate() {
            if i > 0 {
                row.push(b' ');
            }
            let value = match col {
                "NAME" | "KNAME" => path(name),
                "PKNAME" => path(&parent),
                "PATH" => format!("/dev/{name}"),
                "MAJ:MIN" => key.clone(),
                "TYPE" => String::from(if partition {
                    "part"
                } else if dev.0 == 7 {
                    "loop"
                } else if dev.0 == 11 {
                    "rom"
                } else if name.starts_with("dm-") {
                    "dm"
                } else if dev.0 == 9 {
                    "md"
                } else {
                    "disk"
                }),
                "RO" => attr("ro")?,
                "RM" => base("removable")?,
                "ROTA" => base("queue/rotational")?,
                "LOG-SEC" => base("queue/logical_block_size")?,
                "PHY-SEC" => base("queue/physical_block_size")?,
                "SIZE" => {
                    let bytes = attr("size")?
                        .parse::<u64>()
                        .ok()
                        .and_then(|n| n.checked_mul(512))
                        .ok_or("invalid block count")?;
                    if has(b'b') {
                        format!("{bytes}")
                    } else {
                        human(bytes)
                    }
                }
                "MOUNTPOINT" | "MOUNTPOINTS" => {
                    let mut sep = false;
                    for m in mounts.iter().rev().filter(|m| m.dev_maj_min == Some(dev)) {
                        if sep {
                            append_field(&mut row, b"\n", true);
                        }
                        append_field(&mut row, &m.target, has(b'r'));
                        if col == "MOUNTPOINT" {
                            break;
                        }
                        sep = true;
                    }
                    continue;
                }
                _ => return Err("unsupported lsblk column".into()),
            };
            append_field(&mut row, value.as_bytes(), has(b'r'));
        }
        let disk = if partition && !has(b'l') {
            *index.get(parent.as_str()).ok_or("unknown parent disk")?
        } else {
            dev
        };
        rows.push(((disk, partition, dev), row));
    }
    rows.sort_unstable_by_key(|r| r.0);
    for (_, row) in rows {
        out.extend(row);
        out.push(b'\n');
    }
    if wanted.contains(&false) {
        return Err("device absent from /proc/partitions".into());
    }
    write_fd(1, &out)
}
