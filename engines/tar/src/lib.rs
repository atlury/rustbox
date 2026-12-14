// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{collections::BTreeMap, format, vec::Vec};
use rustbox_primitive_core::archive::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Gnu,
    Pax,
    Ustar,
}

const META_LIMIT: u64 = 1 << 20;
const TRAIL_LIMIT: u64 = 16 << 20;

fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

fn parse_octal(field: &[u8]) -> Result<u64> {
    let mut s = cstr(field);
    while let Some((&b' ', rest)) = s.split_first() {
        s = rest;
    }
    while let Some((&(b' ' | 0), rest)) = s.split_last() {
        s = rest;
    }
    if s.is_empty() {
        return Ok(0);
    }
    let mut acc = 0u64;
    for &b in s {
        if !matches!(b, b'0'..=b'7') {
            return Err("tar: invalid octal field".into());
        }
        acc = acc
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or("tar: numeric field overflow")?;
    }
    Ok(acc)
}

fn parse_u64(field: &[u8]) -> Result<u64> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        if field[0] & 0x40 != 0 {
            return Err("tar: negative unsigned base-256 field".into());
        }
        let mut v = (field[0] & 0x3f) as u128;
        for &b in &field[1..] {
            v = (v << 8) | (b as u128);
        }
        return u64::try_from(v).map_err(|_| "tar: base-256 overflow".into());
    }
    parse_octal(field)
}

fn parse_i64(field: &[u8]) -> Result<i64> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        let neg = field[0] & 0x40 != 0;
        let mut v = if neg {
            ((field[0] | 0x80) as i8) as i128
        } else {
            (field[0] & 0x3f) as i128
        };
        for &b in &field[1..] {
            v = (v << 8) | (b as i128);
        }
        return i64::try_from(v).map_err(|_| "tar: signed base-256 overflow".into());
    }
    i64::try_from(parse_octal(field)?).map_err(|_| "tar: signed octal overflow".into())
}

fn verify_checksum(hdr: &[u8; 512]) -> bool {
    let Ok(want) = parse_octal(&hdr[148..156]) else {
        return false;
    };
    let mut u = 8 * 32u32;
    let mut s = 8 * 32i32;
    for (i, &b) in hdr.iter().enumerate() {
        if !(148..156).contains(&i) {
            u += b as u32;
            s += (b as i8) as i32;
        }
    }
    want == u as u64 || (s >= 0 && want == s as u64)
}

fn read_meta(input: &mut Source, size: u64) -> Result<Vec<u8>> {
    if size > META_LIMIT {
        return Err("tar: metadata exceeds 1 MiB".into());
    }
    let len = size as usize;
    let mut out = Vec::with_capacity(len.min(65536));
    let mut rem = len;
    let mut chunk = [0u8; 4096];
    while rem > 0 {
        let step = rem.min(chunk.len());
        exact(input, &mut chunk[..step])?;
        out.extend_from_slice(&chunk[..step]);
        rem -= step;
    }
    let p = pad(size, 512);
    if p > 0 {
        exact(input, &mut chunk[..p])?;
    }
    Ok(out)
}

fn parse_dec_u64(b: &[u8]) -> Result<u64> {
    if b.is_empty() || !b.iter().all(|c| c.is_ascii_digit()) {
        return Err("tar: invalid decimal number".into());
    }
    let mut v = 0u64;
    for &c in b {
        v = v
            .checked_mul(10)
            .and_then(|x| x.checked_add((c - b'0') as u64))
            .ok_or("tar: decimal overflow")?;
    }
    Ok(v)
}

fn parse_pax_mtime(b: &[u8]) -> Result<i64> {
    let (neg, rest) = match b.split_first() {
        Some((&b'-', r)) => (true, r),
        _ => (false, b),
    };
    let (sec_part, frac_part) = match rest.iter().position(|&c| c == b'.') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &b""[..]),
    };
    if sec_part.is_empty()
        || !sec_part.iter().all(|c| c.is_ascii_digit())
        || (!rest.is_empty() && sec_part.is_empty())
        || !frac_part.iter().all(|c| c.is_ascii_digit())
    {
        return Err("tar: invalid PAX mtime".into());
    }
    let u = parse_dec_u64(sec_part)?;
    if neg {
        let base = if u == 0 {
            0i64
        } else if u == (i64::MIN as u64) {
            i64::MIN
        } else {
            -i64::try_from(u).map_err(|_| "tar: PAX mtime overflow")?
        };
        if frac_part.iter().any(|&c| c != b'0') {
            base.checked_sub(1).ok_or("tar: PAX mtime overflow".into())
        } else {
            Ok(base)
        }
    } else {
        i64::try_from(u).map_err(|_| "tar: PAX mtime overflow".into())
    }
}

fn parse_pax(
    mut data: &[u8],
    is_global: bool,
    target: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    sparse_00: &mut Vec<(u64, u64)>,
) -> Result {
    let mut pending_off: Option<u64> = None;
    while !data.is_empty() {
        let sp = data
            .iter()
            .position(|&c| c == b' ')
            .ok_or("tar: malformed PAX record")?;
        if sp == 0 || data[0] == b'0' {
            return Err("tar: invalid PAX length".into());
        }
        let rec_len = usize::try_from(parse_dec_u64(&data[..sp])?)
            .map_err(|_| "tar: PAX record length overflow")?;
        if rec_len <= sp + 2 || rec_len > data.len() || data[rec_len - 1] != b'\n' {
            return Err("tar: invalid PAX record framing".into());
        }
        let body = &data[sp + 1..rec_len - 1];
        let eq = body
            .iter()
            .position(|&c| c == b'=')
            .ok_or("tar: missing '=' in PAX record")?;
        if eq == 0 {
            return Err("tar: empty PAX keyword".into());
        }
        let (key, val) = (&body[..eq], &body[eq + 1..]);
        if is_global {
            if key == b"size" || key.starts_with(b"GNU.sparse.") {
                return Err("tar: unsupported global PAX keyword".into());
            }
            if matches!(key, b"path" | b"linkpath" | b"uname" | b"gname") && val.contains(&0) {
                return Err("tar: NUL in global PAX text".into());
            }
            if key != b"comment" {
                if val.is_empty() {
                    target.remove(key);
                } else {
                    target.insert(key.to_vec(), val.to_vec());
                }
            }
        } else if key == b"GNU.sparse.offset" {
            if pending_off.replace(parse_dec_u64(val)?).is_some() {
                return Err("tar: unpaired GNU.sparse.offset".into());
            }
        } else if key == b"GNU.sparse.numbytes" {
            let off = pending_off.take().ok_or("tar: unpaired GNU.sparse.numbytes")?;
            sparse_00.push((off, parse_dec_u64(val)?));
        } else if val.is_empty() {
            target.remove(key);
        } else {
            target.insert(key.to_vec(), val.to_vec());
        }
        data = &data[rec_len..];
    }
    if pending_off.is_some() {
        return Err("tar: trailing GNU.sparse.offset".into());
    }
    Ok(())
}

fn validate_sparse(regions: &[(u64, u64)], real_size: u64, stored: u64) -> Result {
    let mut prev_end = 0u64;
    let mut sum = 0u64;
    for &(off, len) in regions {
        if off < prev_end {
            return Err("tar: unsorted sparse region".into());
        }
        let end = off.checked_add(len).ok_or("tar: sparse region overflow")?;
        if end > real_size {
            return Err("tar: sparse region exceeds real size".into());
        }
        prev_end = end;
        sum = sum.checked_add(len).ok_or("tar: sparse stored size overflow")?;
    }
    if sum != stored {
        return Err("tar: sparse stored size mismatch".into());
    }
    Ok(())
}

fn read_sparse_10(input: &mut Source, stored: &mut u64) -> Result<Vec<(u64, u64)>> {
    let mut line = Vec::new();
    let mut used = 0u64;
    let mut next_line = |inp: &mut Source| -> Result<u64> {
        line.clear();
        loop {
            if used >= *stored || used >= META_LIMIT {
                return Err("tar: sparse 1.0 map overrun".into());
            }
            let mut b = [0u8; 1];
            exact(inp, &mut b)?;
            used += 1;
            if b[0] == b'\n' {
                return parse_dec_u64(&line);
            }
            line.push(b[0]);
        }
    };
    let count = usize::try_from(next_line(input)?).map_err(|_| "tar: sparse map too large")?;
    if count > (1 << 16) {
        return Err("tar: sparse map too large".into());
    }
    let mut regions = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let off = next_line(input)?;
        let len = next_line(input)?;
        regions.push((off, len));
    }
    let p = pad(used, 512) as u64;
    if used + p > *stored {
        return Err("tar: sparse 1.0 padding exceeds stored size".into());
    }
    if p > 0 {
        copy(input, &mut |_| Ok(()), Some(p))?;
    }
    *stored -= used + p;
    Ok(regions)
}

pub fn read(input: &mut Source, visit: &mut Visitor) -> Result {
    let mut first = true;
    let mut gnu_name: Option<Vec<u8>> = None;
    let mut gnu_link: Option<Vec<u8>> = None;
    let mut pax_local: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut pax_global: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut pax_sparse_00: Vec<(u64, u64)> = Vec::new();

    loop {
        let mut hdr = [0u8; 512];
        if !fill(input, &mut hdr)? {
            if first {
                return Err("empty tar input".into());
            }
            if gnu_name.is_some()
                || gnu_link.is_some()
                || !pax_local.is_empty()
                || !pax_sparse_00.is_empty()
            {
                return Err("tar: dangling metadata at EOF".into());
            }
            return Ok(());
        }
        first = false;

        if hdr == [0u8; 512] {
            if gnu_name.is_some()
                || gnu_link.is_some()
                || !pax_local.is_empty()
                || !pax_sparse_00.is_empty()
            {
                return Err("tar: dangling metadata before end block".into());
            }
            let mut drained = 0u64;
            while fill(input, &mut hdr)? {
                if hdr != [0u8; 512] {
                    return Err("tar: trailing data after end block".into());
                }
                drained += 512;
                if drained > TRAIL_LIMIT {
                    return Err("tar: excessive trailing zero blocks".into());
                }
            }
            return Ok(());
        }

        if !verify_checksum(&hdr) {
            return Err("tar: invalid header checksum".into());
        }

        let raw_size = parse_u64(&hdr[124..136])?;
        let flag = hdr[156];

        if matches!(flag, b'L' | b'K') {
            let slot = if flag == b'L' { &mut gnu_name } else { &mut gnu_link };
            if slot.is_some() || raw_size == 0 {
                return Err("tar: invalid GNU long header".into());
            }
            let mut data = read_meta(input, raw_size)?;
            if data.last() == Some(&0) {
                data.pop();
            }
            if data.contains(&0) || (flag == b'L' && data.is_empty()) {
                return Err("tar: invalid NUL in GNU long name".into());
            }
            *slot = Some(data);
            continue;
        }

        if matches!(flag, b'x' | b'X' | b'g') {
            let is_global = flag == b'g';
            if is_global
                && (gnu_name.is_some()
                    || gnu_link.is_some()
                    || !pax_local.is_empty()
                    || !pax_sparse_00.is_empty())
            {
                return Err("tar: global PAX header after pending metadata".into());
            }
            let data = read_meta(input, raw_size)?;
            let map = if is_global { &mut pax_global } else { &mut pax_local };
            parse_pax(&data, is_global, map, &mut pax_sparse_00)?;
            continue;
        }

        let local = core::mem::take(&mut pax_local);
        let sparse_00 = core::mem::take(&mut pax_sparse_00);
        let get_pax = |k: &[u8]| -> Option<&[u8]> {
            local.get(k).or_else(|| pax_global.get(k)).map(Vec::as_slice)
        };

        let mode = (parse_u64(&hdr[100..108])? as u32) & 0o7777;
        let uid = match get_pax(b"uid") {
            Some(v) => u32::try_from(parse_dec_u64(v)?).map_err(|_| "tar: uid overflow")?,
            None => u32::try_from(parse_u64(&hdr[108..116])?).map_err(|_| "tar: uid overflow")?,
        };
        let gid = match get_pax(b"gid") {
            Some(v) => u32::try_from(parse_dec_u64(v)?).map_err(|_| "tar: gid overflow")?,
            None => u32::try_from(parse_u64(&hdr[116..124])?).map_err(|_| "tar: gid overflow")?,
        };
        let mtime = match get_pax(b"mtime") {
            Some(v) => parse_pax_mtime(v)?,
            None => parse_i64(&hdr[136..148])?,
        };
        let mut stored_size = match get_pax(b"size") {
            Some(v) => parse_dec_u64(v)?,
            None => raw_size,
        };

        let is_ustar = &hdr[257..263] == b"ustar\0";
        let is_any_ustar = &hdr[257..262] == b"ustar";

        let path = if let Some(p) = gnu_name.take() {
            p
        } else if let Some(p) = get_pax(b"GNU.sparse.name").or_else(|| get_pax(b"path")) {
            p.to_vec()
        } else {
            let name = cstr(&hdr[0..100]);
            let prefix = if is_ustar { cstr(&hdr[345..500]) } else { b"" };
            if prefix.is_empty() {
                name.to_vec()
            } else {
                let mut full = Vec::with_capacity(prefix.len() + 1 + name.len());
                full.extend_from_slice(prefix);
                full.push(b'/');
                full.extend_from_slice(name);
                full
            }
        };
        if path.is_empty() || path.contains(&0) {
            return Err("tar: invalid member path".into());
        }

        let link = if let Some(l) = gnu_link.take() {
            l
        } else if let Some(l) = get_pax(b"linkpath") {
            l.to_vec()
        } else {
            cstr(&hdr[157..257]).to_vec()
        };
        if link.contains(&0) {
            return Err("tar: invalid link target".into());
        }

        let kind = match flag {
            0 | b'0' if !is_any_ustar && path.ends_with(b"/") && stored_size == 0 => {
                Kind::Directory
            }
            0 | b'0' | b'7' | b'S' => Kind::File,
            b'1' => Kind::HardLink,
            b'2' => Kind::Symlink,
            b'3' => Kind::Char,
            b'4' => Kind::Block,
            b'5' => Kind::Directory,
            b'6' => Kind::Fifo,
            _ => return Err("unsupported tar member".into()),
        };

        let rdev = if matches!(kind, Kind::Char | Kind::Block) {
            (
                parse_u64(&hdr[329..337])? as u32,
                parse_u64(&hdr[337..345])? as u32,
            )
        } else {
            (0, 0)
        };

        if kind != Kind::File && stored_size != 0 {
            return Err("tar: unexpected payload on non-file member".into());
        }

        let total_padding = pad(stored_size, 512) as u64;
        let mut sparse_info: Option<(Vec<(u64, u64)>, u64)> = None;

        if flag == b'S' {
            let mut regions = Vec::new();
            for chunk in hdr[386..482].chunks_exact(24) {
                if chunk.iter().any(|&b| b != 0) {
                    regions.push((parse_u64(&chunk[..12])?, parse_u64(&chunk[12..])?));
                }
            }
            let mut is_ext = hdr[482] != 0;
            let real_size = parse_u64(&hdr[483..495])?;
            let mut ext_bytes = 0u64;
            while is_ext {
                ext_bytes += 512;
                if ext_bytes > META_LIMIT {
                    return Err("tar: GNU sparse map exceeds 1 MiB".into());
                }
                let mut ext = [0u8; 512];
                exact(input, &mut ext)?;
                for chunk in ext[..504].chunks_exact(24) {
                    if chunk.iter().any(|&b| b != 0) {
                        regions.push((parse_u64(&chunk[..12])?, parse_u64(&chunk[12..])?));
                    }
                }
                is_ext = ext[504] != 0;
            }
            validate_sparse(&regions, real_size, stored_size)?;
            sparse_info = Some((regions, real_size));
        } else if get_pax(b"GNU.sparse.major") == Some(b"1")
            && get_pax(b"GNU.sparse.minor") == Some(b"0")
        {
            let real_size = parse_dec_u64(
                get_pax(b"GNU.sparse.realsize").ok_or("tar: missing GNU.sparse.realsize")?,
            )?;
            let regions = read_sparse_10(input, &mut stored_size)?;
            validate_sparse(&regions, real_size, stored_size)?;
            sparse_info = Some((regions, real_size));
        } else if let Some(map_bytes) = get_pax(b"GNU.sparse.map") {
            let real_size = parse_dec_u64(
                get_pax(b"GNU.sparse.realsize")
                    .or_else(|| get_pax(b"GNU.sparse.size"))
                    .ok_or("tar: missing GNU.sparse.realsize")?,
            )?;
            let mut regions = Vec::new();
            if !map_bytes.is_empty() {
                let mut parts = map_bytes.split(|&c| c == b',');
                while let Some(off_s) = parts.next() {
                    let len_s = parts.next().ok_or("tar: odd GNU.sparse.map entries")?;
                    regions.push((parse_dec_u64(off_s)?, parse_dec_u64(len_s)?));
                }
            }
            validate_sparse(&regions, real_size, stored_size)?;
            sparse_info = Some((regions, real_size));
        } else if !sparse_00.is_empty() || get_pax(b"GNU.sparse.size").is_some() {
            let real_size = parse_dec_u64(
                get_pax(b"GNU.sparse.size").ok_or("tar: missing GNU.sparse.size")?,
            )?;
            validate_sparse(&sparse_00, real_size, stored_size)?;
            sparse_info = Some((sparse_00, real_size));
        }

        let logical_size = sparse_info.as_ref().map_or(stored_size, |&(_, r)| r);
        let entry = Entry {
            path,
            link,
            kind,
            mode,
            uid,
            gid,
            mtime,
            size: logical_size,
            device: (0, 0),
            ino: 0,
            links: 1,
            rdev,
        };

        let mut stored_left = stored_size;
        if let Some((regions, real_size)) = sparse_info {
            let mut idx = 0usize;
            let mut pos = 0u64;
            visit(entry, &mut |b| {
                if b.is_empty() || pos >= real_size {
                    return Ok(0);
                }
                while idx < regions.len() && regions[idx].0 + regions[idx].1 <= pos {
                    idx += 1;
                }
                if let Some(&(off, len)) = regions.get(idx) {
                    if pos < off {
                        let k = (off - pos).min(b.len() as u64) as usize;
                        b[..k].fill(0);
                        pos += k as u64;
                        return Ok(k);
                    }
                    let k = (off + len - pos).min(b.len() as u64) as usize;
                    let n = input(&mut b[..k])?;
                    if n == 0 {
                        return Err("truncated tar member".into());
                    }
                    pos += n as u64;
                    stored_left -= n as u64;
                    Ok(n)
                } else {
                    let k = (real_size - pos).min(b.len() as u64) as usize;
                    b[..k].fill(0);
                    pos += k as u64;
                    Ok(k)
                }
            })?;
        } else {
            visit(entry, &mut |b| {
                if b.is_empty() || stored_left == 0 {
                    return Ok(0);
                }
                let k = stored_left.min(b.len() as u64) as usize;
                let n = input(&mut b[..k])?;
                if n == 0 {
                    return Err("truncated tar member".into());
                }
                stored_left -= n as u64;
                Ok(n)
            })?;
        }

        let skip = stored_left + total_padding;
        if skip > 0 {
            copy(input, &mut |_| Ok(()), Some(skip))?;
        }
    }
}

fn ustar_split(path: &[u8]) -> Option<(&[u8], &[u8])> {
    if path.len() <= 100 {
        return Some((b"", path));
    }
    if path.len() > 256 {
        return None;
    }
    for i in (1..=155.min(path.len() - 1)).rev() {
        if path[i] == b'/' && path.len() - i - 1 <= 100 && path.len() - i - 1 >= 1 {
            return Some((&path[..i], &path[i + 1..]));
        }
    }
    None
}

fn push_pax_record(out: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    let body_len = 1 + key.len() + 1 + val.len() + 1;
    let mut digits = 1usize;
    let mut cap = 10usize;
    while digits + body_len >= cap {
        digits += 1;
        cap *= 10;
    }
    let total = digits + body_len;
    out.extend_from_slice(format!("{total} ").as_bytes());
    out.extend_from_slice(key);
    out.push(b'=');
    out.extend_from_slice(val);
    out.push(b'\n');
}

fn write_octal(dst: &mut [u8], v: u64) -> bool {
    let n = dst.len();
    let max = (1u64 << (3 * (n - 1))) - 1;
    if v > max {
        return false;
    }
    let mut x = v;
    dst[n - 1] = 0;
    for c in dst[..n - 1].iter_mut().rev() {
        *c = b'0' + (x & 7) as u8;
        x >>= 3;
    }
    true
}

fn stamp_checksum(b: &mut [u8; 512]) {
    b[148..156].fill(b' ');
    let sum: u32 = b.iter().map(|&x| x as u32).sum();
    b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

fn ustar_pax(fmt: Format, e: &Entry, out: &mut Sink) -> Result {
    let flag = match e.kind {
        Kind::File => b'0',
        Kind::HardLink => b'1',
        Kind::Symlink => b'2',
        Kind::Char => b'3',
        Kind::Block => b'4',
        Kind::Directory => b'5',
        Kind::Fifo => b'6',
    };
    let size = if e.kind == Kind::File { e.size } else { 0 };
    let mut pax = Vec::new();
    let mut b = [0u8; 512];

    if let Some((prefix, name)) = ustar_split(&e.path) {
        b[..name.len()].copy_from_slice(name);
        b[345..345 + prefix.len()].copy_from_slice(prefix);
    } else {
        push_pax_record(&mut pax, b"path", &e.path);
        let base = e.path.rsplit(|&c| c == b'/').find(|s| !s.is_empty()).unwrap_or(b"entry");
        let take = base.len().min(100);
        b[..take].copy_from_slice(&base[..take]);
    }

    if matches!(e.kind, Kind::Symlink | Kind::HardLink) {
        if e.link.len() <= 100 {
            b[157..157 + e.link.len()].copy_from_slice(&e.link);
        } else {
            push_pax_record(&mut pax, b"linkpath", &e.link);
        }
    }

    write_octal(&mut b[100..108], (e.mode & 0o7777) as u64);
    for (off, key, id) in [(108, &b"uid"[..], e.uid), (116, b"gid", e.gid)] {
        if !write_octal(&mut b[off..off + 8], id as u64) {
            push_pax_record(&mut pax, key, format!("{id}").as_bytes());
            write_octal(&mut b[off..off + 8], 0o777_7777);
        }
    }

    if !write_octal(&mut b[124..136], size) {
        push_pax_record(&mut pax, b"size", format!("{size}").as_bytes());
        number(&mut b[124..136], size as i128);
    }

    let mtime_u = u64::try_from(e.mtime).unwrap_or(0).min(0o7777_7777_777);
    if i64::try_from(mtime_u) != Ok(e.mtime) {
        push_pax_record(&mut pax, b"mtime", format!("{}", e.mtime).as_bytes());
    }
    write_octal(&mut b[136..148], mtime_u);

    if matches!(e.kind, Kind::Char | Kind::Block) {
        for (off, dev) in [(329, e.rdev.0), (337, e.rdev.1)] {
            if !write_octal(&mut b[off..off + 8], dev as u64) {
                return Err("tar: device number out of range".into());
            }
        }
    }

    if !pax.is_empty() {
        if fmt == Format::Ustar {
            return Err("member requires PAX extensions".into());
        }
        let mut xhdr = [0u8; 512];
        let xname = b"PaxHeader/entry";
        xhdr[..xname.len()].copy_from_slice(xname);
        write_octal(&mut xhdr[100..108], 0o644);
        write_octal(&mut xhdr[108..116], 0);
        write_octal(&mut xhdr[116..124], 0);
        if !write_octal(&mut xhdr[124..136], pax.len() as u64) {
            return Err("tar: PAX header too large".into());
        }
        write_octal(&mut xhdr[136..148], 0);
        xhdr[156] = b'x';
        xhdr[257..265].copy_from_slice(b"ustar\000");
        stamp_checksum(&mut xhdr);
        out(&xhdr)?;
        out(&pax)?;
        out(&[0; 512][..pad(pax.len() as u64, 512)])?;
    }

    b[156] = flag;
    b[257..265].copy_from_slice(b"ustar\000");
    stamp_checksum(&mut b);
    out(&b)
}

pub fn write(fmt: Format, e: &Entry, input: &mut Source, out: &mut Sink) -> Result {
    if e.path.is_empty() || e.path.contains(&0) || e.link.contains(&0) {
        return Err("invalid tar name".into());
    }
    if fmt == Format::Gnu {
        gnu(e, out)?;
    } else {
        ustar_pax(fmt, e, out)?;
    }
    if e.kind == Kind::File {
        copy(input, out, Some(e.size))?;
        out(&[0; 512][..pad(e.size, 512)])?;
    }
    Ok(())
}

pub fn finish(out: &mut Sink) -> Result {
    out(&[0; 1024])
}

// GNU long-link records and base-256 fields from the archived Rustbox writer.
// Header and payload are sent separately so file size never sets a buffer size.
fn number(dst: &mut [u8], v: i128) {
    let n = dst.len();
    if v < 0 || v >= 1i128 << (3 * (n - 1)) {
        dst.copy_from_slice(&v.to_be_bytes()[16 - n..]);
        dst[0] |= 0x80;
    } else {
        let mut x = v;
        for c in dst[..n - 1].iter_mut().rev() {
            *c = b'0' + (x & 7) as u8;
            x >>= 3;
        }
    }
}

fn gnu(e: &Entry, out: &mut Sink) -> Result {
    let header = |path: &[u8], link: &[u8], flag: u8, size: u64| {
        let mut b = [0; 512];
        for (i, s) in [(0, path), (157, link)] {
            let n = s.len().min(100);
            b[i..i + n].copy_from_slice(&s[..n]);
        }
        let ext = matches!(flag, b'K' | b'L');
        for (i, v) in [
            (100, e.mode & 0o7777),
            (108, e.uid),
            (116, e.gid),
            (329, e.rdev.0),
            (337, e.rdev.1),
        ] {
            number(&mut b[i..i + 8], if ext { 0 } else { v.into() });
        }
        number(&mut b[124..136], size.into());
        number(&mut b[136..148], if ext { 0 } else { e.mtime.into() });
        b[156] = flag;
        b[257..265].copy_from_slice(b"ustar  \0");
        stamp_checksum(&mut b);
        b
    };
    for (s, flag) in [(&e.link, b'K'), (&e.path, b'L')] {
        if s.len() > 100 {
            let n = s.len() as u64 + 1;
            out(&header(b"././@LongLink", b"", flag, n))?;
            out(s)?;
            out(&[0; 512][..1 + pad(n, 512)])?;
        }
    }
    let flag = match e.kind {
        Kind::File => b'0',
        Kind::HardLink => b'1',
        Kind::Symlink => b'2',
        Kind::Char => b'3',
        Kind::Block => b'4',
        Kind::Directory => b'5',
        Kind::Fifo => b'6',
    };
    out(&header(
        &e.path,
        &e.link,
        flag,
        if e.kind == Kind::File { e.size } else { 0 },
    ))
}
