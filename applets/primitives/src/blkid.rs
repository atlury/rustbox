// SPDX-License-Identifier: GPL-3.0-or-later
//! Probe named images and block devices directly, without a persistent cache.
use super::{options, stream, write_fd};
use alloc::{string::String, vec::Vec};
use rustbox_core::blkid_superblocks::{blkid_safe_print, probe_all_superblocks};

type Tags = Vec<(&'static [u8], Vec<u8>, bool)>;
fn identify(input: &stream::Disk) -> Result<Option<Tags>, String> {
    let mut error = None;
    let all = (false, Vec::new());
    let found = probe_all_superblocks(
        input.size(),
        &[],
        0,
        true,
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
