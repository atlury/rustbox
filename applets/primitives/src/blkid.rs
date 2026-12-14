// SPDX-License-Identifier: GPL-3.0-or-later
//! Probe named images and block devices directly, without a persistent cache.
use super::{options, stream, write_fd};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use rustbox_core::blkid_superblocks::ProbedSuperblock;
use rustbox_core::blkid_superblocks::{blkid_safe_print, probe_all_superblocks};

type Tags = Vec<(&'static [u8], Vec<u8>, bool)>;
pub(super) fn signatures(input: &stream::Disk, safe: bool) -> Result<Vec<ProbedSuperblock>, String> {
    let mut error = None;
    let all = (false, Vec::new());
    let found = probe_all_superblocks(
        input.size(),
        &[],
        0,
        safe,
        &all,
        &all,
        |_, _| false,
        |offset, out| match input.read_at(offset, out) {
            Ok(n) => n,
            Err(e) => {
                error = Some(e);
                0
            }
        },
    );
    if let Some(e) = error {
        return Err(e);
    }
    Ok(found)
}
fn identify(input: &stream::Disk) -> Result<Option<Tags>, String> {
    let found = signatures(input, true)?;
    if found.len() > 1 && !found[0].tolerant {
        write_fd(2, b"blkid: ambiguous signatures\n")?;
        stream::exit(8);
    }
    if let Some(sb) = found.into_iter().next() {
        return Ok(Some(sb.tags));
    }
    let Some(t) = super::partitions::read(input)? else {
        return Ok(None);
    };
    let mut tags = Vec::new();
    if t.id != "00000000" {
        tags.push((
            b"PTUUID".as_slice(),
            t.id.to_ascii_lowercase().into_bytes(),
            true,
        ));
    }
    tags.push((b"PTTYPE".as_slice(), t.label.as_bytes().to_vec(), true));
    Ok(Some(tags))
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'p', b"probe"),
            (b'o', b"output"),
            (b's', b"match-tag"),
            (b't', b"match-token"),
            (b'l', b"list-one"),
            (b'd', b"no-encoding"),
        ],
        false,
        b"ost",
    )?;
    if p.info(
        b"blkid [-pdl] [-o full|value|device|export] [-s TAG] [-t TAG=VALUE] IMAGE|DEVICE...\n",
    )? {
        return Ok(());
    }
    if p.operands.is_empty() {
        return Err("blkid: specify an image or device".into());
    }
    let values = |key| p.values.iter().filter(move |(k, _)| *k == key).map(|v| v.1);
    let format = values(b'o').next_back().unwrap_or(b"full");
    if !matches!(format, b"full" | b"value" | b"device" | b"export") {
        return Err("unsupported output format".into());
    }
    let has = |flag| p.flags.contains(&flag);
    let token = values(b't')
        .next_back()
        .map(|s| {
            let i = s
                .iter()
                .position(|&b| b == b'=')
                .ok_or("expected TAG=VALUE")?;
            Ok::<_, &str>((&s[..i], &s[i + 1..]))
        })
        .transpose()?;
    if has(b'p') && (token.is_some() || has(b'l')) {
        return Err("use token selection in normal mode".into());
    }
    let mut matched = false;
    let mut printed = false;
    for (path, input) in p.operands.iter().zip(stream::disks(&p.operands)?) {
        let Ok(input) = input else {
            continue;
        };
        let Some(sb) = identify(&input)? else {
            continue;
        };
        let tags = sb.iter().filter(|(_, _, cache)| has(b'p') || *cache);
        if let Some((key, want)) = token
            && !tags.clone().any(|(k, v, _)| *k == key && v == want)
        {
            continue;
        }
        matched = true;
        let mut selected = tags
            .filter(|(k, _, _)| !has(b's') || values(b's').any(|s| s == *k))
            .peekable();
        if format == b"device" {
            write_fd(1, path)?;
            write_fd(1, b"\n")?;
        } else if selected.peek().is_some() {
            let mut out = Vec::new();
            if format == b"full" {
                out.extend_from_slice(path);
                out.push(b':');
            }
            if format == b"export" {
                if printed {
                    out.push(b'\n');
                }
                out.extend_from_slice(b"DEVNAME=");
                out.extend_from_slice(path);
            }
            for (k, v, _) in selected {
                match format {
                    b"full" => {
                        out.push(b' ');
                        out.extend_from_slice(k);
                        out.extend_from_slice(b"=\"");
                        out.extend(blkid_safe_print(v, has(b'd'), b"\"\\"));
                        out.push(b'"');
                    }
                    b"export" => {
                        out.push(b'\n');
                        out.extend_from_slice(k);
                        out.push(b'=');
                        out.extend(blkid_safe_print(v, has(b'd'), b" \\\"'\x60<>"));
                    }
                    _ => {
                        if !out.is_empty() {
                            out.push(b'\n');
                        }
                        out.extend_from_slice(v);
                    }
                }
            }
            out.push(b'\n');
            write_fd(1, &out)?;
            printed = true;
        } else if format == b"full" {
            write_fd(1, b"\n")?;
        }
        if has(b'l') {
            break;
        }
    }
    if !matched {
        stream::exit(2)
    }
    Ok(())
}

pub fn wipe(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'a', b"all"),
            (b'i', b"noheadings"),
            (b'n', b"no-act"),
            (b'o', b"offset"),
            (b'O', b"output"),
            (b'q', b"quiet"),
            (b't', b"types"),
        ],
        false,
        b"oOt",
    )?;
    if p.info(b"wipefs [-i] [-O COLUMNS] [-t TYPES] [-nq] [-a|-o OFFSET] IMAGE\nErases one recognized ext or swap signature on an unpartitioned regular image.\n")? {return Ok(())}
    let [name] = p.operands.as_slice() else {
        return Err("expected one image".into());
    };
    let value = |k| p.values.iter().rev().find(|v| v.0 == k).map(|v| v.1);
    let has = |k| p.flags.contains(&k);
    let erase = has(b'a') || has(b'o');
    if p.flags.iter().filter(|&&k| k == b'o').count() > 1
        || has(b'a') && has(b'o')
        || erase && (has(b'O') || has(b'i'))
    {
        return Err("conflicting wipefs options".into());
    }
    let offset = value(b'o')
        .map(|v| {
            let s = core::str::from_utf8(v).map_err(|_| "invalid offset")?;
            match s.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => s.parse(),
            }
            .map_err(|_| "invalid offset")
        })
        .transpose()?;
    let cols = value(b'O').unwrap_or(b"DEVICE,OFFSET,TYPE,UUID,LABEL");
    let write = erase && !has(b'n');
    let locked = write.then(|| stream::LockedDisk::image(name)).transpose()?;
    let ro;
    let disk = if let Some(target) = &locked {
        target.disk()
    } else {
        ro = stream::disks(&[*name])?.pop().ok_or("missing image")??;
        &ro
    };
    let found = signatures(disk, false)?;
    if super::partitions::read(disk)?.is_some() {
        return Err("partition table present".into());
    }
    if erase && found.len() > 1 {
        return Err("multiple signatures present".into());
    }
    let mut heading = !has(b'i');
    for sb in found {
        if offset.is_some_and(|n| n != sb.magic_offset)
            || value(b't').is_some_and(|v| !v.split(|&b| b == b',').any(|t| t == sb.fs_type))
        {
            continue;
        }
        if erase {
            if !matches!(sb.fs_type, b"ext2" | b"ext3" | b"ext4" | b"swap") {
                return Err("unsupported signature for erasure".into());
            }
            // A damaged ext superblock can still share the image with a swap header.
            if sb.fs_type == b"swap" {
                let mut magic = [0; 2];
                if disk.read_at(0x438, &mut magic)? != 2 || magic == [0x53, 0xef] {
                    return Err("cannot rule out an ext filesystem".into());
                }
            }
            if let Some(target) = locked {
                target.erase(sb.magic_offset, &sb.magic_bytes)?;
            }
            if !has(b'q') {
                let mut message = name.to_vec();
                message.extend(
                    format!(
                        ": {} bytes {} at offset 0x{:08x} ({}):",
                        sb.magic_bytes.len(),
                        if write {
                            "were erased"
                        } else {
                            "would be erased"
                        },
                        sb.magic_offset,
                        String::from_utf8_lossy(sb.fs_type)
                    )
                    .as_bytes(),
                );
                for c in sb.magic_bytes {
                    message.extend(format!(" {c:02x}").as_bytes())
                }
                message.push(b'\n');
                write_fd(1, &message)?;
            }
            return Ok(());
        }
        let mut line = Vec::new();
        for key in cols.split(|&b| b == b',') {
            if !line.is_empty() {
                line.push(b' ')
            }
            match key {
                b"DEVICE" => line.extend(name.rsplit(|&c| c == b'/').next().unwrap_or_default()),
                b"OFFSET" => line.extend(format!("0x{:x}", sb.magic_offset).as_bytes()),
                b"LENGTH" => line.extend(sb.magic_bytes.len().to_string().as_bytes()),
                b"TYPE" => line.extend(sb.fs_type),
                b"USAGE" => line.extend(sb.usage),
                b"UUID" => line.extend(&sb.uuid),
                b"LABEL" => line.extend(&sb.label),
                _ => return Err("unknown wipefs column".into()),
            }
        }
        if heading {
            write_fd(
                1,
                &cols
                    .iter()
                    .map(|&c| if c == b',' { b' ' } else { c })
                    .collect::<Vec<_>>(),
            )?;
            write_fd(1, b"\n")?;
            heading = false;
        }
        for b in &mut line {
            if b.is_ascii_control() {
                *b = b'?'
            }
        }
        line.push(b'\n');
        write_fd(1, &line)?;
    }
    if offset.is_some() {
        return Err("signature offset not found".into());
    }
    Ok(())
}
