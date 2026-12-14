// SPDX-License-Identifier: GPL-3.0-or-later
//! Validate the entire table before rendering rows or initializing an empty image.
use super::{
    options,
    stream::{self, Disk},
    write_fd,
};
use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
mod gpt_write;
use rustbox_core::byte_io::{read_u32_le as u32le, read_u64_le as u64le};
use rustbox_core::crc::crc32_ieee;

#[derive(Clone, Copy, Default)]
struct MbrEntry {
    boot: u8,
    first_chs: [u8; 3],
    sys: u8,
    last_chs: [u8; 3],
    starting_lba: u32,
    sectors: u32,
}

impl MbrEntry {
    fn from_bytes(b: &[u8]) -> Result<Self, ()> {
        if b[0] != 0x00 && b[0] != 0x80 {
            return Err(());
        }
        Ok(Self {
            boot: b[0],
            first_chs: [b[1], b[2], b[3]],
            sys: b[4],
            last_chs: [b[5], b[6], b[7]],
            starting_lba: u32le(b, 8),
            sectors: u32le(b, 12),
        })
    }
    fn to_bytes(self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.boot;
        b[1..4].copy_from_slice(&self.first_chs);
        b[4] = self.sys;
        b[5..8].copy_from_slice(&self.last_chs);
        b[8..12].copy_from_slice(&self.starting_lba.to_le_bytes());
        b[12..16].copy_from_slice(&self.sectors.to_le_bytes());
        b
    }
    fn is_used(&self) -> bool {
        self.sys > 0
    }
    fn is_active(&self) -> bool {
        self.boot == 0x80
    }
    fn is_extended(&self) -> bool {
        matches!(self.sys, 0x05 | 0x0f | 0x85 | 0xc5 | 0xd5)
    }
}

struct MbrHeader {
    disk_signature: [u8; 4],
    entries: [MbrEntry; 4],
}

impl MbrHeader {
    fn new(disk_signature: [u8; 4]) -> Self {
        Self {
            disk_signature,
            entries: [MbrEntry::default(); 4],
        }
    }
    fn from_bytes(s: &[u8; 512]) -> Result<Self, ()> {
        if s[510..] != [0x55, 0xaa] {
            return Err(());
        }
        let mut entries = [MbrEntry::default(); 4];
        for (i, slot) in entries.iter_mut().enumerate() {
            *slot = MbrEntry::from_bytes(&s[446 + i * 16..462 + i * 16])?;
        }
        let mut disk_signature = [0u8; 4];
        disk_signature.copy_from_slice(&s[440..444]);
        Ok(Self {
            disk_signature,
            entries,
        })
    }
    fn to_bytes(&self) -> Result<[u8; 512], ()> {
        let mut out = [0u8; 512];
        out[440..444].copy_from_slice(&self.disk_signature);
        for (i, e) in self.entries.iter().enumerate() {
            if e.boot != 0x00 && e.boot != 0x80 {
                return Err(());
            }
            out[446 + i * 16..462 + i * 16].copy_from_slice(&e.to_bytes());
        }
        out[510..].copy_from_slice(&[0x55, 0xaa]);
        Ok(out)
    }
    fn iter(&self) -> impl Iterator<Item = (usize, &MbrEntry)> {
        self.entries.iter().enumerate().map(|(i, e)| (i + 1, e))
    }
    fn get_mut(&mut self, n: usize) -> Option<&mut MbrEntry> {
        n.checked_sub(1).and_then(|i| self.entries.get_mut(i))
    }
    fn ebr_walk(&self) -> EbrWalk {
        EbrWalk {
            ext_start: self
                .entries
                .iter()
                .find(|e| e.is_extended())
                .map(|e| e.starting_lba),
            rel_lba: 0,
        }
    }
}

struct EbrWalk {
    ext_start: Option<u32>,
    rel_lba: u32,
}

impl EbrWalk {
    fn next_lba(&self) -> Result<Option<u32>, ()> {
        match self.ext_start {
            Some(base) => base.checked_add(self.rel_lba).ok_or(()).map(Some),
            None => Ok(None),
        }
    }
    fn feed(&mut self, sector: &[u8; 512]) -> Result<Option<MbrEntry>, ()> {
        let base = self.ext_start.take().ok_or(())?;
        let abs_lba = base.checked_add(self.rel_lba).ok_or(())?;
        if sector[510..] != [0x55, 0xaa] {
            return if self.rel_lba == 0 { Ok(None) } else { Err(()) };
        }
        let mut part = MbrEntry::from_bytes(&sector[446..462])?;
        let next = MbrEntry::from_bytes(&sector[462..478])?;
        part.starting_lba = part.starting_lba.checked_add(abs_lba).ok_or(())?;
        if next.starting_lba > 0 && self.rel_lba >= next.starting_lba {
            return Err(());
        }
        self.rel_lba = next.starting_lba;
        if self.rel_lba != 0 {
            self.ext_start = Some(base);
        }
        Ok(Some(part))
    }
}

fn chs_from_lba_255_63(lba: u32) -> [u8; 3] {
    const HEADS: u32 = 255;
    const SECTORS: u32 = 63;
    let cyl = lba / (HEADS * SECTORS);
    if cyl > 1023 {
        return [254, 255, 255];
    }
    let rem = lba % (HEADS * SECTORS);
    let head = (rem / SECTORS) as u8;
    let sect = (rem % SECTORS + 1) as u8;
    [
        head,
        (((cyl >> 8) as u8 & 0x03) << 6) | (sect & 0x3f),
        cyl as u8,
    ]
}

pub(super) struct Part {
    pub(super) n: usize,
    pub(super) start: u64,
    pub(super) size: u64,
    pub(super) kind: String,
    extra: String,
    extended: bool,
}
pub(super) struct Table {
    pub label: &'static str,
    pub id: String,
    usable: Option<(u64, u64)>,
    pub(super) parts: Vec<Part>,
}
fn sector(d: &Disk, lba: u64) -> Result<[u8; 512], String> {
    let mut bytes = [0; 512];
    if d.read_at(lba.checked_mul(512).ok_or("LBA overflow")?, &mut bytes)? != 512 {
        return Err("short partition sector".into());
    }
    Ok(bytes)
}

fn dos(n: usize, p: &MbrEntry) -> Part {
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

const GUID_ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
fn guid(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(36);
    for i in GUID_ORDER {
        if matches!(i, 5 | 7 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{:02X}", bytes[i]);
    }
    out
}

fn gpt(d: &Disk) -> Result<Table, String> {
    let end = d.size() / 512 - 1;
    let header = |at, other| -> Result<_, String> {
        let mut h = sector(d, at)?;
        let sum = u32le(&h, 16);
        h[16..20].fill(0);
        if &h[..8] != b"EFI PART"
            || u32le(&h, 8) != 0x10000
            || u32le(&h, 12) != 92
            || crc32_ieee(&h[..92]) != sum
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
        || crc32_ieee(&entries) != u32le(&h, 88)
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
    let Ok(h) = MbrHeader::from_bytes(&s) else {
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
        let (mut n, mut records) = (5, 0);
        while let Some(lba) = walk.next_lba().map_err(|_| "invalid EBR link")? {
            records += 1;
            if records > 4092 {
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
            if !logical.is_used() {
                continue;
            }
            if u64::from(logical.starting_lba) <= at || logical.is_extended() {
                return Err("invalid logical partition".into());
            }
            parts.push(dos(n, &logical));
            n += 1;
        }
        Table {
            label: "dos",
            id: format!("{:08x}", u32le(&s, 440)),
            usable: None,
            parts,
        }
    };
    validate(&table.parts, sectors)?;
    Ok(Some(table))
}

fn validate(parts: &[Part], sectors: u64) -> Result<(), String> {
    let mut ranges = Vec::new();
    let mut container = None;
    for p in parts {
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
        for p in parts.iter().filter(|p| !p.extended) {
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
    Ok(())
}

pub fn run(cmd: &[u8], args: &[&[u8]]) -> Result<(), String> {
    if cmd == b"sfdisk" {
        match args {
            [b"--part-type", rest @ ..] => return part_type(rest),
            [b"--disk-id", name, tail @ ..] => return edit(name, tail, true),
            [b"--activate" | b"-A", name, tail @ ..] => return edit(name, tail, false),
            _ => {}
        }
    }
    let p = options(
        args,
        &[
            (b'n', b"no-act"),
            (b'q', b"quiet"),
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
        b"sfdisk (-d|-l) IMAGE | sfdisk [-nq] BLANK-IMAGE < DOS-OR-GPT-SCRIPT\nsfdisk --part-type IMAGE NUMBER [TYPE]\nsfdisk --disk-id IMAGE [0xXXXXXXXX] | --activate IMAGE [NUMBER...|-]\n"
    } else {
        b"fdisk (-l [-o COLUMNS]|-s) IMAGE\nfdisk BLANK-IMAGE < GPT-COMMANDS (g, n, w)\n"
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
    if !script && p.flags.is_empty() {
        return gpt_write::fdisk(name);
    }
    if script && modes.iter().all(|c| matches!(c, b'n' | b'q')) && p.values.is_empty() {
        return create(name, modes.contains(&b'n'), modes.contains(&b'q'));
    }
    let dump = script && modes == b"d";
    let size = !script && modes == b"s";
    if modes != b"l" && (!(dump || size) || !p.values.is_empty()) {
        return Err("invalid partition options".into());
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

// Require explicit start and size in sectors. No implicit placement or resizing.
fn create(name: &[u8], dry: bool, quiet: bool) -> Result<(), String> {
    use rustbox_sys::primitives::{Access, Sys, read_limited};
    let sys = Sys::confine(Access::Env)?;
    if sys.is_tty(0) {
        return Err("expected a partition script on stdin".into());
    }
    let source =
        read_limited(stream::Reader::stdin(), 8192).map_err(|_| "cannot read partition script")?;
    let mut lines = core::str::from_utf8(&source)
        .map_err(|_| "invalid partition script")?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'));
    match lines.next() {
        Some("label: gpt") => return gpt_write::create(name, lines, dry, quiet, &sys),
        Some("label: dos") => (),
        _ => return Err("expected label: dos or label: gpt".into()),
    }
    let mut h = MbrHeader::new([0; 4]);
    let mut parts = Vec::new();
    let mut id = None;
    let chs = chs_from_lba_255_63;
    for line in lines {
        if parts.is_empty() {
            if let Some(hex) = line.strip_prefix("label-id: 0x") {
                if id.is_some() || hex.len() != 8 {
                    return Err("invalid label ID".into());
                }
                id = Some(u32::from_str_radix(hex, 16).map_err(|_| "invalid label ID")?);
                continue;
            }
            if matches!(line, "unit: sectors" | "sector-size: 512") {
                continue;
            }
        }
        let n = parts.len() + 1;
        let p = h.get_mut(n).ok_or("at most four primaries")?;
        let mut flags = 0u8;
        for item in line.split(',').map(str::trim) {
            let (key, value) = item.split_once('=').unwrap_or((item, ""));
            let value = value.trim();
            let flag = match key.trim() {
                "start" => {
                    p.starting_lba = value.parse().map_err(|_| "invalid start")?;
                    1
                }
                "size" => {
                    p.sectors = value.parse().map_err(|_| "invalid size")?;
                    2
                }
                "type" => {
                    p.sys = u8::from_str_radix(value, 16).map_err(|_| "invalid type")?;
                    4
                }
                "bootable" if item == "bootable" => {
                    p.boot = 0x80;
                    8
                }
                _ => return Err("unsupported partition field".into()),
            };
            if flags & flag != 0 {
                return Err("repeated partition field".into());
            }
            flags |= flag;
        }
        if flags & 7 != 7 || !supported(p.sys) {
            return Err("expected start, size and a supported primary type".into());
        }
        let end = p
            .starting_lba
            .checked_add(p.sectors.checked_sub(1).ok_or("empty partition")?)
            .ok_or("partition overflow")?;
        p.first_chs = chs(p.starting_lba);
        p.last_chs = chs(end);
        parts.push(dos(n, p));
    }
    if parts.is_empty() {
        return Err("missing partition".into());
    }
    if let Some(id) = id {
        h.disk_signature = id.to_le_bytes()
    } else {
        sys.random_bytes(&mut h.disk_signature)
            .map_err(|_| "cannot generate disk ID")?;
    }
    let bytes = h.to_bytes().map_err(|_| "invalid DOS label")?;
    let target = stream::LockedDisk::image(name)?;
    if target.size() % 512 != 0 || target.size() / 512 > 1u64 << 32 {
        return Err("unsupported image size".into());
    }
    validate(&parts, target.size() / 512)?;
    super::swap::blank(&target)?;
    if !dry {
        target.header(&bytes)?;
    }
    if !quiet {
        write_fd(
            1,
            if dry {
                b"Valid DOS layout. Image unchanged.\n"
            } else {
                b"DOS partition table written.\n"
            },
        )?;
    }
    Ok(())
}

fn supported(sys: u8) -> bool {
    matches!(sys, 0x82 | 0x83 | 0xef | 0xc | 0xb)
}

fn primary(d: &Disk) -> Result<Table, String> {
    let t = read(d)?.ok_or("no partition table")?;
    if t.label != "dos" || t.parts.iter().any(|p| p.extended) {
        return Err("expected a primary DOS table".into());
    }
    Ok(t)
}

fn edit(name: &[u8], args: &[&[u8]], id: bool) -> Result<(), String> {
    if args.is_empty() {
        let disk = stream::disks(&[name])?.pop().ok_or("missing image")??;
        let t = primary(&disk)?;
        if id {
            return write_fd(1, format!("0x{}\n", t.id).as_bytes());
        }
        for p in t.parts.iter().filter(|p| !p.extra.is_empty()) {
            write_fd(1, name)?;
            if name.last().is_some_and(u8::is_ascii_digit) {
                write_fd(1, b"p")?;
            }
            write_fd(1, format!("{}\n", p.n).as_bytes())?;
        }
        return Ok(());
    }
    let target = stream::LockedDisk::image(name)?;
    let before = sector(target.disk(), 0)?;
    let t = primary(target.disk())?;
    if target.size() % 512 != 0
        || t.parts.is_empty()
        || t.parts
            .iter()
            .any(|p| !supported(before[450 + (p.n - 1) * 16]))
    {
        return Err("unsupported primary table".into());
    }
    if id {
        let [hex] = args else {
            return Err("expected one disk ID".into());
        };
        let new = core::str::from_utf8(hex)
            .ok()
            .and_then(|s| s.strip_prefix("0x"))
            .filter(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or("expected 0xXXXXXXXX")?;
        return target.dos_id(&before, new);
    }
    let mut mask = 0u8;
    if !matches!(args, [b"-"]) {
        for arg in args {
            let [n @ b'1'..=b'4'] = *arg else {
                return Err("expected a primary number".into());
            };
            if !t.parts.iter().any(|p| p.n == usize::from(n - b'0')) {
                return Err("unused primary".into());
            }
            mask |= 1 << (n - b'1');
        }
    }
    target.dos_active(&before, mask)
}

fn part_type(args: &[&[u8]]) -> Result<(), String> {
    let [name, [n @ b'1'..=b'4'], tail @ ..] = args else {
        return Err("expected image and primary number".into());
    };
    let index = usize::from(n - b'0');
    let get = |d: &Disk| -> Result<u8, String> {
        let t = primary(d)?;
        let p = t
            .parts
            .iter()
            .find(|p| p.n == index)
            .ok_or("unused primary")?;
        u8::from_str_radix(&p.kind, 16).map_err(|_| "invalid type".into())
    };
    match tail {
        [] => {
            let disk = stream::disks(&[*name])?.pop().ok_or("missing image")??;
            write_fd(1, format!("{:2x}\n", get(&disk)?).as_bytes())
        }
        [kind] => {
            let new = core::str::from_utf8(kind)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .filter(|&n| supported(n))
                .ok_or("unsupported primary type")?;
            let target = stream::LockedDisk::image(name)?;
            let old = get(target.disk())?;
            if !supported(old) {
                return Err("unsupported primary type".into());
            }
            target.primary_type(index, old, new)
        }
        _ => Err("unexpected type arguments".into()),
    }
}
