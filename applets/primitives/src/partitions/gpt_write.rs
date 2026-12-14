//! UEFI 2.10 §5.3, 512-byte sectors and 128 entries on a verified blank image.
//! https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html
use super::*;
use rustbox_sys::primitives::{Access, Sys, read_limited};

fn uuid(s: Option<&str>, sys: &Sys) -> Result<[u8; 16], String> {
    let mut bytes = [0; 16];
    if let Some(s) = s {
        if s.len() != 36 || !s.is_ascii() {
            return Err("expected GUID".into());
        }
        let mut index = 0;
        for i in GUID_ORDER {
            if matches!(i, 5 | 7 | 8 | 10) {
                if s.as_bytes()[index] != b'-' {
                    return Err("missing GUID separator".into());
                }
                index += 1;
            }
            let pair = &s[index..index + 2];
            if !pair.as_bytes().iter().all(u8::is_ascii_hexdigit) {
                return Err("invalid GUID".into());
            }
            bytes[i] = u8::from_str_radix(pair, 16).map_err(|_| "invalid GUID")?;
            index += 2;
        }
        if bytes == [0; 16] {
            return Err("zero GUID".into());
        }
    } else {
        sys.random_bytes(&mut bytes)
            .map_err(|_| "cannot generate GUID")?;
        bytes[7] = (bytes[7] & 15) | 64;
        bytes[8] = (bytes[8] & 63) | 128;
    }
    Ok(bytes)
}

fn sectors(s: &str) -> Result<u64, String> {
    s.parse()
        .ok()
        .filter(|&n| n > 0)
        .ok_or("expected positive sector count".into())
}

fn bound(start: u64, len: u64) -> Result<u64, String> {
    len.checked_add(start).ok_or("end sector overflow".into())
}

// A noninteractive fdisk script starts with g, creates one or more Linux
// partitions with n, and must explicitly commit with a final w.
pub(super) fn fdisk(name: &[u8]) -> Result<(), String> {
    let sys = Sys::confine(Access::Env)?;
    if sys.is_tty(0) {
        return Err("expected fdisk commands on stdin".into());
    }
    let raw =
        read_limited(stream::Reader::stdin(), 8192).map_err(|_| "cannot read fdisk commands")?;
    let mut lines = core::str::from_utf8(&raw)
        .map_err(|_| "invalid command encoding")?
        .lines()
        .map(str::trim);
    if lines.next() != Some("g") {
        return Err("expected g to initialize GPT".into());
    }
    let mut entries = Vec::new();
    loop {
        match lines.next() {
            Some("w") if lines.next().is_none() => break,
            Some("n") if entries.len() < 128 => {}
            _ => return Err("expected n or final w".into()),
        }
        let mut next = || lines.next().ok_or("incomplete fdisk command");
        let n = next()?;
        if !n.is_empty() && sectors(n)? != entries.len() as u64 + 1 {
            return Err("expected next sequential partition".into());
        }
        let first = sectors(next()?)?;
        let end = next()?;
        let size = if let Some(v) = end.strip_prefix('+') {
            if v.ends_with(|c: char| c.is_ascii_alphabetic()) {
                crate::storage_more::size(v.as_bytes())?.div_ceil(512)
            } else {
                sectors(v)?
            }
        } else {
            sectors(end)?
                .checked_sub(first)
                .and_then(|n| n.checked_add(1))
                .ok_or("invalid last sector")?
        };
        entries.push(format!("start={first},size={size}"));
    }
    create(name, entries.iter().map(String::as_str), false, false, &sys)
}

pub(super) fn create<'a>(
    name: &[u8],
    lines: impl Iterator<Item = &'a str>,
    dry: bool,
    quiet: bool,
    sys: &Sys,
) -> Result<(), String> {
    let mut entries = alloc::boxed::Box::new([0u8; 16384]);
    let mut ids = alloc::collections::BTreeSet::new();
    let mut disk_id = None;
    let mut parts = Vec::new();
    for line in lines {
        if parts.is_empty() {
            if let Some(id) = line.strip_prefix("label-id: ") {
                if disk_id.is_some() {
                    return Err("duplicate disk ID".into());
                }
                disk_id = Some(id);
                continue;
            }
            if matches!(line, "unit: sectors" | "sector-size: 512") {
                continue;
            }
        }
        let n = parts.len();
        if n >= 128 {
            return Err("too many GPT partitions".into());
        }
        let mut v = [None; 5];
        for item in line.split(',') {
            let (key, value) = item.split_once('=').ok_or("expected key=value")?;
            let slot = match key.trim() {
                "start" => 0,
                "size" => 1,
                "type" => 2,
                "uuid" => 3,
                "name" => 4,
                _ => return Err("unsupported GPT field".into()),
            };
            if v[slot].replace(value.trim()).is_some() {
                return Err("duplicate GPT field".into());
            }
        }
        let start = sectors(v[0].ok_or("missing start")?)?;
        let size = sectors(v[1].ok_or("missing size")?)?;
        let kind = match v[2].unwrap_or("L") {
            "L" | "linux" => "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            "S" | "swap" => "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F",
            "U" | "uefi" => "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
            other => other,
        };
        let id = uuid(v[3], sys)?;
        if !ids.insert(id) {
            return Err("duplicate GPT partition UUID".into());
        }
        let e = &mut entries[n * 128..(n + 1) * 128];
        e[..16].copy_from_slice(&uuid(Some(kind), sys)?);
        e[16..32].copy_from_slice(&id);
        e[32..40].copy_from_slice(&start.to_le_bytes());
        e[40..48].copy_from_slice(&(bound(start, size)? - 1).to_le_bytes());
        if let Some(label) = v[4] {
            let label = label
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(label);
            if label.chars().any(char::is_control)
                || label.contains(['"', '\\'])
                || label.encode_utf16().count() > 36
            {
                return Err("invalid GPT name".into());
            }
            for (pair, c) in e[56..].chunks_exact_mut(2).zip(label.encode_utf16()) {
                pair.copy_from_slice(&c.to_le_bytes())
            }
        }
        parts.push(Part {
            n: n + 1,
            start,
            size,
            kind: String::new(),
            extra: String::new(),
            extended: false,
        });
    }
    if parts.is_empty() {
        return Err("missing partition".into());
    }
    let id = uuid(disk_id, sys)?;
    if ids.contains(&id) {
        return Err("disk and partition UUIDs must differ".into());
    }
    let target = stream::LockedDisk::image(name)?;
    let sectors = target.size() / 512;
    if target.size() % 512 != 0 || sectors < 68 || parts.iter().any(|p| p.start < 34) {
        return Err("invalid GPT geometry".into());
    }
    let end = sectors - 1;
    validate(&parts, end - 32)?;
    let first = if parts.iter().all(|p| p.start >= 2048) {
        2048u64
    } else {
        34u64
    };
    let crc = crc32_ieee(entries.as_slice());
    let header = |at: u64, other: u64, table: u64| {
        let mut h = [0; 512];
        h[..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x10000u32.to_le_bytes());
        h[12] = 92;
        for (off, lba) in [
            (24, at),
            (32, other),
            (40, first),
            (48, end - 33),
            (72, table),
        ] {
            h[off..off + 8].copy_from_slice(&lba.to_le_bytes());
        }
        h[56..72].copy_from_slice(&id);
        h[80] = 128;
        h[84] = 128;
        h[88..92].copy_from_slice(&crc.to_le_bytes());
        let checksum = crc32_ieee(&h[..92]);
        h[16..20].copy_from_slice(&checksum.to_le_bytes());
        h
    };
    let mut pmbr = MbrHeader::new([0; 4]);
    pmbr.entries[0] = MbrEntry {
        first_chs: [0, 2, 0],
        sys: 0xee,
        last_chs: if end >= 1024 * 255 * 63 {
            [255; 3]
        } else {
            chs_from_lba_255_63(end as u32)
        },
        starting_lba: 1,
        sectors: end.try_into().unwrap_or(u32::MAX),
        ..Default::default()
    };
    let mbr = pmbr.to_bytes().map_err(|_| "invalid protective MBR")?;
    super::super::swap::blank(&target)?;
    if !dry {
        target.initialize_gpt(
            &mbr,
            &header(1, end, 2),
            &entries,
            &header(end, 1, end - 32),
        )?;
        read(target.disk())?.ok_or("GPT readback failed")?;
    }
    if !quiet {
        write_fd(
            1,
            if dry {
                b"Valid GPT layout. Image unchanged.\n"
            } else {
                b"GPT partition table written.\n"
            },
        )?
    }
    Ok(())
}
