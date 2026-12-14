// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit block device operations, private file allocation and disk reports.
mod mdev;
use super::{blkid, lsblk, options, partitions, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use rustbox_core::{
    byte_io::{read_u16_le as u16le, read_u32_le as u32le},
    size::parse_unsigned_with_suffix,
};
use rustbox_sys::primitives::{Access, Sys, read_limited, storage_more as linux};

pub(super) fn size(v: &[u8]) -> Result<u64, String> {
    parse_unsigned_with_suffix(v, b"kKMGTPE", true)
        .ok()
        .and_then(|n| n.try_into().ok())
        .ok_or("invalid size".into())
}
fn number(v: &[u8]) -> Result<u32, String> {
    core::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n| format!("{n}").as_bytes() == v)
        .ok_or("expected a device number".into())
}
fn disk(name: &[u8]) -> Result<stream::Disk, String> {
    stream::disks(&[name])?.pop().ok_or("missing disk")?
}
pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    const BLOCK_HELP: &[u8] = b"blockdev --get{size64,sz,size,ss,pbsz,bsz,ro,iomin,ioopt,ra,maxsect,discardzeroes,diskseq} DEVICE\n";
    match name {
        b"lsusb" => super::reports::usb(args),
        b"mdev" => mdev::run(args),
        b"findfs" => findfs(args),
        b"partx" => partx(args),
        b"e2label" | b"dumpe2fs" => ext(name, args),
        b"blockdev" => match args {
            [b"--help"] => write_fd(1, BLOCK_HELP),
            [op, dev] => write_fd(1, format!("{}\n", linux::block_value(dev, op)?).as_bytes()),
            _ => Err("expected one block query and device".into()),
        },
        b"zramctl" => zram(args),
        b"fallocate" | b"blkdiscard" => range(name, args),
        _ => Err("unknown storage operation".into()),
    }
}

fn range(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let discard = name == b"blkdiscard";
    let spec: &[super::OptionSpec] = if discard {
        &[
            (b'o', b"offset"),
            (b'l', b"length"),
            (b'z', b"zeroout"),
            (b'v', b"verbose"),
        ]
    } else {
        &[
            (b'o', b"offset"),
            (b'l', b"length"),
            (b'z', b"zero-range"),
            (b'k', b"keep-size"),
            (b'p', b"punch-hole"),
        ]
    };
    let p = options(args, spec, false, b"ol")?;
    if p.info(if discard {
        b"blkdiscard [-zv] [-o OFFSET] [-l LENGTH] DEVICE\n"
    } else {
        b"fallocate [-k] [-z|-p] [-o OFFSET] -l LENGTH FILE\n"
    })? {
        return Ok(());
    }
    let [path] = p.operands.as_slice() else {
        return Err("expected one target".into());
    };
    let get = |k| {
        p.values
            .iter()
            .rev()
            .find(|v| v.0 == k)
            .map(|v| size(v.1))
            .transpose()
    };
    let offset = get(b'o')?.unwrap_or(0);
    let length = get(b'l')?;
    let has = |k| p.flags.contains(&k);
    if discard {
        let n = linux::discard(path, offset, length, has(b'z'))?;
        if has(b'v') {
            write_fd(1, path)?;
            write_fd(
                1,
                format!(
                    ": {n} bytes {} at offset {offset}\n",
                    if has(b'z') { "zeroed" } else { "discarded" }
                )
                .as_bytes(),
            )?
        }
        return Ok(());
    }
    if has(b'p') && has(b'z') {
        return Err("conflicting allocation modes".into());
    }
    let mode = if has(b'p') {
        3
    } else {
        u8::from(has(b'k')) | if has(b'z') { 16 } else { 0 }
    };
    linux::allocate(path, offset, length.ok_or("length required")?, mode)
}

fn findfs(args: &[&[u8]]) -> Result<(), String> {
    if matches!(args, [b"--help"]) {
        return write_fd(1, b"findfs {LABEL|UUID|PARTLABEL|PARTUUID}=VALUE\n");
    }
    let [key] = args else {
        return Err("expected a single identifier".into());
    };
    let path = rustbox_init_core::fstab::source_path(key)?;
    if path == *key {
        return Err("unsupported identifier".into());
    }
    if let Ok(name) = linux::block_name(&path) {
        write_fd(1, &name)?;
        return write_fd(1, b"\n");
    }
    // Without a device manager, scan the kernel's block list for filesystem IDs.
    if !key.starts_with(b"LABEL=") && !key.starts_with(b"UUID=") {
        return Err("partition link not found".into());
    }
    let raw = Sys::confine(Access::Env)?
        .env_file(b"/proc/partitions")
        .map_err(|_| "cannot read partition list")?;
    let names: Vec<_> = raw
        .split(|&c| c == 10)
        .filter_map(|line| {
            let mut fields = line
                .split(u8::is_ascii_whitespace)
                .filter(|v| !v.is_empty());
            if !fields.next()?.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let leaf = fields.nth(2)?;
            if leaf.contains(&b'/') {
                return None;
            }
            linux::block_name(&[b"/dev/".as_slice(), leaf].concat()).ok()
        })
        .collect();
    if names.is_empty() {
        return Err("no block devices".into());
    }
    let mut argv = alloc::vec![b"-l".as_slice(), b"-o", b"device", b"-t", *key, b"--"];
    argv.extend(names.iter().map(Vec::as_slice));
    blkid::run(&argv)
}

fn zram(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'f', b"find"),
            (b'r', b"reset"),
            (b's', b"size"),
            (b'b', b"bytes"),
            (b'n', b"noheadings"),
        ],
        false,
        b"s",
    )?;
    if p.info(b"zramctl [-bn] [DEVICE] | -r DEVICE | -s SIZE DEVICE | -f\n")? {
        return Ok(());
    }
    let id = match p.operands.as_slice() {
        [] => None,
        [name] => Some(number(
            name.strip_prefix(b"/dev/zram")
                .ok_or("expected /dev/zramN")?,
        )?),
        _ => return Err("unexpected operands".into()),
    };
    let has = |k| p.flags.contains(&k);
    if has(b'r') || has(b's') {
        if p.flags.len() != 1 {
            return Err("conflicting zram options".into());
        }
        return linux::zram_write(
            id.ok_or("device required")?,
            p.values.first().map(|v| size(v.1)).transpose()?,
        );
    }
    if has(b'f') && (id.is_some() || p.flags.len() != 1) {
        return Err("unexpected device or options".into());
    }
    let (_, _, roots) = stream::search_inputs(&[], &[b"/sys/devices/virtual/block"], true)?;
    let mut ids: Vec<_> = roots
        .directories(0)?
        .iter()
        .filter_map(|s| number(s.strip_prefix(b"zram")?).ok())
        .collect();
    ids.sort_unstable();
    if id.is_some_and(|n| !ids.contains(&n)) {
        return Err("no such zram device".into());
    }
    let mut out = String::new();
    for n in ids {
        if id.is_some_and(|v| v != n) {
            continue;
        }
        let file = roots.regular(0, format!("zram{n}/disksize").as_bytes())?;
        let data = read_limited(file.open()?, 128).map_err(|_| "cannot read zram size")?;
        let bytes = size(data.trim_ascii())?;
        if has(b'f') {
            if bytes == 0 {
                return write_fd(1, format!("/dev/zram{n}\n").as_bytes());
            }
            continue;
        }
        if bytes == 0 && id.is_none() {
            continue;
        }
        if out.is_empty() && !has(b'n') {
            out.push_str("NAME DISKSIZE\n")
        }
        let _ = writeln!(
            out,
            "/dev/zram{n} {}",
            if has(b'b') {
                format!("{bytes}")
            } else {
                lsblk::human(bytes)
            }
        );
    }
    if has(b'f') {
        return Err("no free zram device".into());
    }
    write_fd(1, out.as_bytes())
}

fn partx(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b's', b"show"),
            (b'r', b"raw"),
            (b'b', b"bytes"),
            (b'g', b"noheadings"),
            (b'o', b"output"),
            (b'n', b"nr"),
        ],
        false,
        b"on",
    )?;
    if p.info(
        b"partx [--show|--raw] [-bg] [-n NUMBER] [-o NR,START,END,SECTORS,SIZE,TYPE,SCHEME] DISK\n",
    )? {
        return Ok(());
    }
    if p.flags.contains(&b'r') && p.flags.contains(&b's') {
        return Err("conflicting partx output modes".into());
    }
    let [path] = p.operands.as_slice() else {
        return Err("expected one disk".into());
    };
    let value = |k| p.values.iter().rev().find(|v| v.0 == k).map(|v| v.1);
    let nr = value(b'n').map(number).transpose()?;
    let cols = core::str::from_utf8(value(b'o').unwrap_or(b"NR,START,END,SECTORS,SIZE"))
        .map_err(|_| "bad columns")?
        .to_ascii_uppercase();
    let t = partitions::read(&disk(path)?)?.ok_or("no partition table")?;
    let mut out = String::new();
    if !p.flags.contains(&b'g') {
        let _ = writeln!(out, "{}", cols.replace(',', " "));
    }
    let mut found = false;
    for part in t.parts {
        if nr.is_some_and(|n| part.n != n as usize) {
            continue;
        }
        found = true;
        for (i, col) in cols.split(',').enumerate() {
            if i > 0 {
                out.push(' ')
            }
            let n = match col {
                "NR" => part.n as u64,
                "START" => part.start,
                "END" => part.start + part.size - 1,
                "SECTORS" => part.size,
                "SIZE" if p.flags.contains(&b'b') => part.size * 512,
                "SIZE" => {
                    out.push_str(&lsblk::human(part.size * 512));
                    continue;
                }
                "TYPE" => {
                    if t.label == "dos" {
                        out.push_str("0x")
                    }
                    out.push_str(&part.kind.to_ascii_lowercase());
                    continue;
                }
                "SCHEME" => {
                    out.push_str(t.label);
                    continue;
                }
                _ => return Err("unsupported partx column".into()),
            };
            let _ = write!(out, "{n}");
        }
        out.push('\n')
    }
    if nr.is_some() && !found {
        return Err("no such partition".into());
    }
    write_fd(1, out.as_bytes())
}

fn ext(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let label = name == b"e2label";
    if matches!(args, [b"--help"]) {
        return write_fd(1, b"e2label IMAGE [LABEL] | dumpe2fs -h IMAGE\n");
    }
    let path = match args {
        [path, value] if label => {
            if value.len() > 16 || value.iter().any(u8::is_ascii_control) {
                return Err("expected up to 16 label bytes without controls".into());
            }
            return stream::relabel_image(path, |disk| ext_copies(disk, value));
        }
        [path] if label => path,
        [b"-h", path] if !label => path,
        _ => return Err("expected e2label IMAGE [LABEL] or dumpe2fs -h IMAGE".into()),
    };
    let disk = disk(path)?;
    let s = blkid::signatures(&disk, true)?;
    let [sb] = s.as_slice() else {
        return Err("expected one filesystem".into());
    };
    if !matches!(sb.fs_type, b"ext2" | b"ext3" | b"ext4") {
        return Err("expected ext2/3/4".into());
    }
    let mut data = [0; 1024];
    if disk.read_at(1024, &mut data)? != 1024 || !(1024..=65536).contains(&sb.block_size) {
        return Err("invalid ext superblock".into());
    }
    let count = |lo, hi| {
        u64::from(u32le(&data, lo))
            | if u32le(&data, 96) & 128 != 0 {
                u64::from(u32le(&data, hi)) << 32
            } else {
                0
            }
    };
    let blocks = count(4, 0x150);
    if blocks == 0 || blocks > disk.size() / sb.block_size {
        return Err("inconsistent ext geometry".into());
    }
    if label {
        write_fd(1, &sb.label)?;
        return write_fd(1, b"\n");
    }
    let mut out = String::new();
    for (k, v) in [
        ("Filesystem volume name", &sb.label),
        ("Filesystem UUID", &sb.uuid),
    ] {
        let _ = writeln!(
            out,
            "{k}: {}",
            if v.is_empty() {
                "<none>".into()
            } else {
                String::from_utf8_lossy(v)
            }
        );
    }
    for (k, v) in [
        ("Inode count", u64::from(u32le(&data, 0))),
        ("Block count", blocks),
        ("Reserved block count", count(8, 0x154)),
        ("Free blocks", count(12, 0x158)),
        ("Free inodes", u64::from(u32le(&data, 16))),
        ("First block", u64::from(u32le(&data, 20))),
        ("Block size", sb.block_size),
        ("Blocks per group", u64::from(u32le(&data, 32))),
        ("Inodes per group", u64::from(u32le(&data, 40))),
        ("Mount count", u64::from(u16le(&data, 52))),
    ] {
        let _ = writeln!(out, "{k}: {v}");
    }
    write_fd(1, out.as_bytes())
}

// Ext superblock copies live at group starts except for the primary at 1024.
// Only accept synchronized copies, standard block groups and known features.
fn ext_copies(disk: &stream::Disk, label: &[u8]) -> Result<Vec<(u64, [u8; 1024])>, String> {
    use rustbox_core::crc::crc32c_raw;
    let found = blkid::signatures(disk, true)?;
    let [sb] = found.as_slice() else {
        return Err("expected one filesystem".into());
    };
    let mut main = [0; 1024];
    if !matches!(sb.fs_type, b"ext2" | b"ext3" | b"ext4") || disk.read_at(1024, &mut main)? != 1024
    {
        return Err("expected an ext image".into());
    }
    let compat = u32le(&main, 92);
    let incompat = u32le(&main, 96);
    let ro = u32le(&main, 100);
    let checksum = ro & 0x400 != 0;
    let log = u32le(&main, 24);
    let blocks = u64::from(u32le(&main, 4));
    let first = u64::from(u32le(&main, 20));
    let group = u64::from(u32le(&main, 32));
    if log > 2
        || u32le(&main, 28) != log
        || first != u64::from(log == 0)
        || group != sb.block_size * 8
        || u64::from(u32le(&main, 36)) != group
        || blocks <= first
        || blocks * sb.block_size != disk.size()
        || u32le(&main, 0x150) != 0
        || u16le(&main, 58) != 1
        || u16le(&main, 90) != 0
        || u32le(&main, 76) != 1
        // ORPHAN_FILE is compatible. ORPHAN_PRESENT still fails the ro mask.
        || compat & !0x103c != 0
        || incompat & !0x22c2 != 0
        || ro & !0x46b != 0
        || checksum && main[373] != 1
        || main[104..120].iter().all(|&b| b == 0)
    {
        return Err("unsupported or unclean ext image".into());
    }
    let groups = (blocks - first).div_ceil(group);
    let mut copies = Vec::new();
    for g in 0..groups {
        if ro & 1 != 0
            && g > 1
            && ![3, 5, 7].into_iter().any(|p| {
                let mut n = g;
                while n % p == 0 {
                    n /= p;
                }
                n == 1
            })
        {
            continue;
        }
        let offset = if g == 0 {
            1024
        } else {
            (first + g * group) * sb.block_size
        };
        let mut data = [0; 1024];
        if disk.read_at(offset, &mut data)? != 1024
            || data[..58] != main[..58]
            || u16le(&data, 58) > 1
            || data[60..90] != main[60..90]
            || u64::from(u16le(&data, 90)) != g
            || data[92..1020] != main[92..1020]
            || checksum && crc32c_raw(u32::MAX, &data[..1020]) != u32le(&data, 1020)
        {
            return Err("inconsistent ext superblock copies".into());
        }
        data[120..136].fill(0);
        data[120..120 + label.len()].copy_from_slice(label);
        if checksum {
            let crc = crc32c_raw(u32::MAX, &data[..1020]);
            data[1020..].copy_from_slice(&crc.to_le_bytes());
        }
        copies.push((offset, data));
    }
    Ok(copies)
}
