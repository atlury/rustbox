// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only partition inspection. Validate the entire table before rendering rows.
use super::{
    options,
    stream::{self, Disk},
    write_fd,
};
use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use mbrman::{MBRHeader, MBRPartitionEntry};
use rustbox_core::byte_io::{read_u32_le as u32le, read_u64_le as u64le};

struct Part {
    n: usize,
    start: u64,
    size: u64,
    kind: String,
    extra: String,
    extended: bool,
}
pub(super) struct Table {
    pub label: &'static str,
    pub id: String,
    usable: Option<(u64, u64)>,
    parts: Vec<Part>,
}
fn sector(d: &Disk, lba: u64) -> Result<[u8; 512], String> {
    let mut bytes = [0; 512];
    if d.read_at(lba.checked_mul(512).ok_or("LBA overflow")?, &mut bytes)? != 512 {
        return Err("short partition sector".into());
    }
    Ok(bytes)
}

fn dos(n: usize, p: &MBRPartitionEntry) -> Part {
    Part {
        n,
        start: p.starting_lba.into(),
        size: p.sectors.into(),
        kind: format!("{:x}", p.sys),
        extra: if p.is_active() {
            ", bootable".into()
        } else {
            String::new()
        },
        extended: p.is_extended(),
    }
}

fn guid(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(36);
    for i in [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15] {
        if matches!(i, 5 | 7 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{:02X}", bytes[i]);
    }
    out
}

fn gpt(d: &Disk) -> Result<Table, String> {
    static CRC: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);
    let end = d.size() / 512 - 1;
    let header = |at, other| -> Result<_, String> {
        let mut h = sector(d, at)?;
        let sum = u32le(&h, 16);
        h[16..20].fill(0);
        if &h[..8] != b"EFI PART"
            || u32le(&h, 8) != 0x10000
            || u32le(&h, 12) != 92
            || CRC.checksum(&h[..92]) != sum
            || u64le(&h, 24) != at
            || u64le(&h, 32) != other
        {
            return Err("invalid GPT header".into());
        }
        Ok(h)
    };
    let h = header(1, end)?;
    let b = header(end, 1)?;
    let (first, last) = (u64le(&h, 40), u64le(&h, 48));
    let (offset, backup) = (u64le(&h, 72), u64le(&b, 72));
    let count = u32le(&h, 80) as u64;
    let width = u32le(&h, 84) as u64;
    if h[56..72] == [0; 16]
        || h[40..72] != b[40..72]
        || h[80..92] != b[80..92]
        || !(1..=4096).contains(&count)
        || width != 128
        || first > last
        || offset < 2
        || offset > first
        || backup <= last
        || backup >= end
        || count.div_ceil(4) > first - offset
        || count.div_ceil(4) > end - backup
    {
        return Err("invalid or inconsistent GPT geometry".into());
    }
    let mut entries = vec![0; (count * width) as usize];
    let mut mirror = vec![0; entries.len()];
    if d.read_at(offset * 512, &mut entries)? != entries.len()
        || d.read_at(backup * 512, &mut mirror)? != mirror.len()
        || entries != mirror
        || CRC.checksum(&entries) != u32le(&h, 88)
    {
        return Err("invalid GPT entry arrays".into());
    }
    let mut parts = Vec::new();
    let mut ids = alloc::collections::BTreeSet::new();
    for (index, e) in entries.chunks_exact(128).enumerate() {
        if e[..16] == [0; 16] {
            continue;
        }
        let (start, stop) = (u64le(e, 32), u64le(e, 40));
        if start < first
            || stop > last
            || start > stop
            || e[16..32] == [0; 16]
            || !ids.insert(&e[16..32])
        {
            return Err("invalid GPT partition".into());
        }
        let mut extra = format!(", uuid={}", guid(&e[16..32]));
        let units: Vec<_> = e[56..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        let name = String::from_utf16(&units).map_err(|_| "invalid GPT name")?;
        if !name.is_empty() {
            if name.contains(['"', '\\']) || name.chars().any(char::is_control) {
                return Err("unsupported GPT name".into());
            }
            extra.push_str(&format!(", name=\"{name}\""));
        }
        let flags = u64le(e, 48);
        if flags != 0 {
            if flags & 0x0000_ffff_ffff_fff8 != 0 {
                return Err("reserved GPT attributes".into());
            }
            let mut attrs = Vec::new();
            for (i, word) in [
                "RequiredPartition",
                "NoBlockIOProtocol",
                "LegacyBIOSBootable",
            ]
            .iter()
            .enumerate()
            {
                if flags & (1 << i) != 0 {
                    attrs.push(String::from(*word));
                }
            }
            let mut high = Vec::new();
            for i in 48..64 {
                if flags & (1 << i) != 0 {
                    high.push(format!("{i}"));
                }
            }
            if !high.is_empty() {
                attrs.push(format!("GUID:{}", high.join(",")));
            }
            extra.push_str(&format!(", attrs=\"{}\"", attrs.join(" ")));
        }
        parts.push(Part {
            n: index + 1,
            start,
            size: stop - start + 1,
            kind: guid(e),
            extra,
            extended: false,
        });
    }
    Ok(Table {
        label: "gpt",
        id: guid(&h[56..72]),
        usable: Some((first, last)),
        parts,
    })
}

pub(super) fn read(d: &Disk) -> Result<Option<Table>, String> {
    if d.size() < 512 {
        return Ok(None);
    }
    if d.logical_sector() != 512 {
        return Err("requires 512-byte logical sectors".into());
    }
    let s = sector(d, 0)?;
    if s[510..] != [0x55, 0xaa] {
        return Ok(None);
    }
    let Ok(h) = MBRHeader::from_bytes(&s) else {
        return Ok(None);
    };
    let sectors = d.size() / 512;
    let table = if h.iter().any(|(_, p)| p.sys == 0xee) {
        if h.iter().filter(|(_, p)| p.is_used()).count() != 1 {
            return Err("hybrid GPT is unsupported".into());
        }
        gpt(d)?
    } else {
        let mut parts: Vec<_> = h
            .iter()
            .filter(|(_, p)| p.is_used())
            .map(|(n, p)| dos(n, p))
            .collect();
        if parts.is_empty() && s[440..444] == [0; 4] {
            return Ok(None);
        }
        let extended = parts
            .iter()
            .find(|p| p.extended)
            .map(|p| p.start..p.start + p.size);
        let mut walk = h.ebr_walk();
        let mut n = 5;
        while let Some(lba) = walk.next_lba().map_err(|_| "invalid EBR link")? {
            if n > 4096 {
                return Err("too many logical partitions".into());
            }
            let at = u64::from(lba);
            if !extended.as_ref().is_some_and(|r| r.contains(&at)) {
                return Err("EBR outside container".into());
            }
            let record = sector(d, at)?;
            if record[510..] != [0x55, 0xaa] {
                return Err("missing EBR signature".into());
            }
            let Some(logical) = walk.feed(&record).map_err(|_| "invalid EBR")? else {
                break;
            };
            if u64::from(logical.partition.starting_lba) <= at || logical.partition.is_extended() {
                return Err("invalid logical partition".into());
            }
            parts.push(dos(n, &logical.partition));
            n += 1;
        }
        Table {
            label: "dos",
            id: format!("{:08x}", u32le(&s, 440)),
            usable: None,
            parts,
        }
    };
    let mut ranges = Vec::new();
    let mut container = None;
    for p in &table.parts {
        if p.start == 0 || p.size == 0 || p.start >= sectors || p.size > sectors - p.start {
            return Err("partition outside disk".into());
        }
        let interval = (p.start, p.start + p.size);
        if p.extended {
            if p.n > 4 || container.replace(interval).is_some() {
                return Err("invalid extended partition".into());
            }
        } else {
            ranges.push(interval);
        }
    }
    if let Some((lo, hi)) = container {
        for p in table.parts.iter().filter(|p| !p.extended) {
            let end = p.start + p.size;
            let invalid = if p.n > 4 {
                p.start <= lo || end > hi
            } else {
                p.start < hi && end > lo
            };
            if invalid {
                return Err("invalid extended partition bounds".into());
            }
        }
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err("overlapping partitions".into());
    }
    Ok(Some(table))
}

pub fn run(cmd: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'l', b"list"),
            (b'd', b"dump"),
            (b's', b"show-size"),
            (b'o', b"output"),
        ],
        false,
        b"o",
    )?;
    let script = cmd == b"sfdisk";
    if p.info(if script {
        b"sfdisk (-d|-l) IMAGE\n"
    } else {
        b"fdisk (-l [-o COLUMNS]|-s) IMAGE\n"
    })? {
        return Ok(());
    }
    let [name] = p.operands.as_slice() else {
        return Err("expected one image or disk".into());
    };
    let path = core::str::from_utf8(name).map_err(|_| "expected UTF-8 path")?;
    if path.chars().any(char::is_control) {
        return Err("invalid device name".into());
    }
    let modes: Vec<_> = p.flags.iter().copied().filter(|&v| v != b'o').collect();
    let dump = script && modes == b"d";
    let size = !script && modes == b"s";
    if modes != b"l" && (!(dump || size) || !p.values.is_empty()) {
        return Err("only read-only queries are supported".into());
    }
    let d = stream::disks(&p.operands)?.pop().ok_or("missing disk")??;
    if size {
        return write_fd(1, format!("{}\n", d.size() / 1024).as_bytes());
    }
    let t = read(&d)?.ok_or("unrecognized partition table")?;
    let label = t.label;
    let prefix = if label == "dos" { "0x" } else { "" };
    let id = t.id;
    let mut out = String::new();
    let cols = p
        .values
        .last()
        .map_or(b"Device,Start,End,Sectors,Type".as_slice(), |v| v.1);
    let cols = core::str::from_utf8(cols).map_err(|_| "invalid columns")?;
    if dump {
        out.push_str(&format!(
            "label: {label}\nlabel-id: {prefix}{id}\ndevice: {path}\nunit: sectors\n"
        ));
        if let Some((first, last)) = t.usable {
            out.push_str(&format!("first-lba: {first}\nlast-lba: {last}\n"));
        }
        out.push_str("sector-size: 512\n\n");
    } else {
        out.push_str(&format!("Disk {path}: {} bytes, {} sectors\nDisklabel type: {label}\nDisk identifier: {prefix}{id}\n\n{}\n",d.size(),d.size()/512,cols.replace(','," ")));
    }
    let sep = if path.ends_with(|c: char| c.is_ascii_digit()) {
        "p"
    } else {
        ""
    };
    for part in t.parts {
        let Part {
            n,
            start,
            size,
            kind,
            extra,
            ..
        } = part;
        let node = format!("{path}{sep}{n}");
        if dump {
            out.push_str(&format!(
                "{node} : start={start:12}, size={size:12}, type={kind}{extra}\n"
            ));
        } else {
            for (i, col) in cols.split(',').enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                match col {
                    "Device" => out.push_str(&node),
                    "Start" => out.push_str(&format!("{start}")),
                    "End" => out.push_str(&format!("{}", start + size - 1)),
                    "Sectors" => out.push_str(&format!("{size}")),
                    "Id" if label == "dos" => out.push_str(&kind),
                    "Type-UUID" if label == "gpt" => out.push_str(&kind),
                    "Type" => out.push_str(match kind.as_str() {
                        "83" => "Linux",
                        "82" => "Linux swap / Solaris",
                        "5" => "Extended",
                        "f" => "W95 Ext'd (LBA)",
                        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
                        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
                        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System",
                        _ => &kind,
                    }),
                    _ => return Err("unsupported output column".into()),
                }
            }
            out.push('\n');
        }
    }
    write_fd(1, out.as_bytes())
}
