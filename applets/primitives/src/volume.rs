// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{format, string::String};
use rustbox_core::size::parse_unsigned_with_suffix;
use stream::VolumeOp;

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let (spec,usage):(&[super::OptionSpec],&[u8])=match name{
        b"fsfreeze"=>(&[(b'f',b"freeze"),(b'u',b"unfreeze")],b"fsfreeze -f|-u MOUNTPOINT\n"),
        b"fstrim"=>(&[(b'v',b"verbose"),(b'o',b"offset"),(b'l',b"length"),(b'm',b"minimum")],b"fstrim [-v] [-o OFFSET] [-l LENGTH] [-m MINIMUM] MOUNTPOINT\n"),
        _=>(&[(b'f',b"find"),(b'd',b"detach"),(b'r',b"read-only"),(b'P',b"partscan"),(b'o',b"offset"),(128,b"sizelimit"),(129,b"show")],b"losetup -f [--show FILE] | -d LOOP | [-rP] [-o OFFSET] [--sizelimit SIZE] LOOP FILE\n"),
    };
    let p = options(args, spec, false, &[b'o', b'l', b'm', 128])?;
    if p.info(usage)? {
        return Ok(());
    }
    let has = |k| p.flags.contains(&k);
    let size = |k, default| -> Result<u64, String> {
        let Some((_, v)) = p.values.iter().rev().find(|(key, _)| *key == k) else {
            return Ok(default);
        };
        parse_unsigned_with_suffix(v, b"kKMGTPE", true)
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| "invalid size".into())
    };
    let offset = size(b'o', 0)?;
    if name == b"losetup" {
        let number = |path: &[u8]| {
            path.strip_prefix(b"/dev/loop")
                .and_then(|s| core::str::from_utf8(s).ok())
                .and_then(|s| s.parse::<u32>().ok().filter(|n| format!("{n}")==s))
                .ok_or("expected /dev/loopN")
        };
        let (id, file) = match p.operands.as_slice() {
            [] if has(b'f') && p.flags.len() == 1 => {
                return write_fd(1, format!("/dev/loop{}\n", stream::loop_free()?).as_bytes());
            }
            [dev] if has(b'd') && p.flags.len() == 1 => (number(dev)?, None),
            [file] if has(b'f') && !has(b'd') => (stream::loop_free()?, Some(*file)),
            [dev, file] if !has(b'f') && !has(b'd') => (number(dev)?, Some(*file)),
            _ => return Err("invalid loop operation".into()),
        };
        stream::loop_device(id, file, has(b'r'), has(b'P'), offset, size(128, 0)?)?;
        if has(129) {
            write_fd(1, format!("/dev/loop{id}\n").as_bytes())?
        }
        return Ok(());
    }
    let [mount] = p.operands.as_slice() else {
        return Err("expected one mountpoint".into());
    };
    let action = if name == b"fstrim" {
        let length = size(b'l', u64::MAX)?;
        if length == 0 {
            return Err("zero trim length".into());
        }
        VolumeOp::Trim([offset, length, size(b'm', 0)?])
    } else {
        match p.flags.as_slice() {
            [b'f'] => VolumeOp::Freeze,
            [b'u'] => VolumeOp::Thaw,
            _ => return Err("select freeze or unfreeze".into()),
        }
    };
    let n = stream::volume(mount, action)?;
    if has(b'v') {
        write_fd(1, mount)?;
        write_fd(1, format!(": {n} bytes trimmed\n").as_bytes())?
    }
    Ok(())
}
