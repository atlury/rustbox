// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-copy slice ZIP/Zip64 reader, streaming payloads, and ZIP32 writer.
use super::*;
use rustbox_primitive_core::{
    crc::Crc32Ieee,
    posixtm::days_from_civil,
    utmp::unix_to_ymd_hms_utc,
};

pub(super) fn run<'a>(cmd: &[u8], args: &[&'a [u8]], mut opt: Opt<'a>) -> Result {
    if matches!(args, [b"--version"]) { return version(cmd); }
    if matches!(args, [b"--help"]) {
        return write_fd(1, b"zip [-r0] ARCHIVE FILE...\nunzip [-ltpo] [-d DIR] ARCHIVE [MEMBER...]\nzipinfo -1 ARCHIVE\n");
    }
    let create_zip = cmd == b"zip";
    opt.op = if create_zip { b'c' } else { b'x' };
    opt.recursive = false;
    opt.keep = true;
    let mut options = true;
    let mut archive = None;
    let mut it = args.iter().copied();
    while let Some(arg) = it.next() {
        if options && arg == b"--" {
            options = false;
            continue;
        }
        if options && arg == b"-d" && cmd == b"unzip" {
            opt.root = it.next().ok_or("missing directory")?;
        } else if options && arg.len() > 1 && arg[0] == b'-' {
            for c in &arg[1..] {
                match (cmd, c) {
                    (_, b'q') => (),
                    (b"zip", b'r') => opt.recursive = true,
                    (b"zip", b'0') => opt.compression = Some(F::Plain),
                    (b"zipinfo", b'1') => opt.op = b't',
                    (b"unzip", b'Z') if arg == b"-Z1" => (),
                    (b"unzip", b'1') if arg == b"-Z1" => opt.op = b't',
                    (b"unzip", b'l') => { opt.op = b't'; opt.verbose = true; }
                    (b"unzip", b't') => opt.op = b'v',
                    (b"unzip", b'p') => opt.stdout = true,
                    (b"unzip", b'o') => opt.keep = false,
                    _ => return Err(label(arg, "unsupported ZIP option")),
                }
            }
        } else if archive.is_none() {
            archive = Some(arg)
        } else {
            opt.names.push(arg)
        }
    }
    let name = archive.ok_or("missing archive name")?;
    if create_zip {
        if opt.names.is_empty() {
            return Err("missing input files".into());
        }
        if name != b"-"
            && !name
                .rsplit(|&c| c == b'/')
                .next()
                .unwrap_or_default()
                .contains(&b'.')
        {
            let suffix = [name, b".zip"].concat();
            return create(&Opt {
                file: &suffix,
                ..opt
            });
        }
        opt.file = name;
        create(&opt)
    } else {
        if cmd == b"zipinfo" && opt.op != b't' {
            return Err("expected zipinfo -1".into());
        }
        if opt.op != b'x' && opt.stdout {
            return Err("conflicting ZIP operations".into());
        }
        opt.file = name;
        unpack(&opt)
    }
}

const LIMIT: usize = 128 << 20;
const TOO_LARGE: &str = "ZIP exceeds 128 MiB or 65534 entries";

#[inline]
fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

fn days_in_month(y: i64, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

fn dos_to_unix(dos_time: u16, dos_date: u16) -> i64 {
    let y = 1980 + ((dos_date >> 9) & 0x7f) as i64;
    let m = (((dos_date >> 5) & 0x0f) as u8).clamp(1, 12);
    let d = ((dos_date & 0x1f) as u8).clamp(1, days_in_month(y, m));
    let hh = (((dos_time >> 11) & 0x1f) as u8).min(23) as i64;
    let mm = (((dos_time >> 5) & 0x3f) as u8).min(59) as i64;
    let ss = (((dos_time & 0x1f) as u8) * 2).min(59) as i64;
    days_from_civil(y, m as i64, d as i64) * 86_400 + hh * 3600 + mm * 60 + ss
}

fn extract_mtime(extra: &[u8], dos_time: u16, dos_date: u16) -> i64 {
    let mut best: Option<i64> = None;
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let id = u16_le(extra, p);
        let len = u16_le(extra, p + 2) as usize;
        p += 4;
        if p + len > extra.len() {
            break;
        }
        let d = &extra[p..p + len];
        p += len;
        match id {
            0x5455 if d.len() >= 5 && (d[0] & 1) != 0 => {
                best = Some(i32::from_le_bytes([d[1], d[2], d[3], d[4]]) as i64);
            }
            0x5855 if d.len() >= 8 => {
                best = Some(u32_le(d, 4) as i64);
            }
            0x000a if d.len() >= 32 && u16_le(d, 4) == 1 && u16_le(d, 6) >= 24 => {
                let ticks = u64_le(d, 8);
                if ticks >= 116_444_736_000_000_000 {
                    best = Some(((ticks - 116_444_736_000_000_000) / 10_000_000) as i64);
                }
            }
            _ => {}
        }
    }
    best.unwrap_or_else(|| dos_to_unix(dos_time, dos_date))
}

fn parse_zip64_extra(
    extra: &[u8],
    mut uncomp: u64,
    mut comp: u64,
    mut lh_off: Option<u64>,
) -> Result<(bool, u64, u64, u64)> {
    let need_u = uncomp == u32::MAX as u64;
    let need_c = comp == u32::MAX as u64;
    let need_o = lh_off == Some(u32::MAX as u64);
    let mut found = false;
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let id = u16_le(extra, p);
        let len = u16_le(extra, p + 2) as usize;
        p += 4;
        if p + len > extra.len() {
            return Err("ZIP: truncated extra field".into());
        }
        let d = &extra[p..p + len];
        p += len;
        if id == 0x0001 {
            found = true;
            let mut q = 0usize;
            if need_u {
                if q + 8 > d.len() {
                    return Err("ZIP: short Zip64 uncompressed size".into());
                }
                uncomp = u64_le(d, q);
                q += 8;
            }
            if need_c {
                if q + 8 > d.len() {
                    return Err("ZIP: short Zip64 compressed size".into());
                }
                comp = u64_le(d, q);
                q += 8;
            }
            if need_o {
                if q + 8 > d.len() {
                    return Err("ZIP: short Zip64 header offset".into());
                }
                lh_off = Some(u64_le(d, q));
            }
            break;
        }
    }
    if (need_u || need_c || need_o) && !found {
        return Err("ZIP: missing Zip64 extra field".into());
    }
    Ok((found, uncomp, comp, lh_off.unwrap_or(0)))
}

fn entry_mode(version_made_by: u16, ext_attrs: u32, is_dir: bool) -> u32 {
    let mut mode = match (version_made_by >> 8) as u8 {
        3 | 19 => {
            let m = ext_attrs >> 16;
            let mut out = m & 0o7777;
            out |= match m & libc::S_IFMT {
                libc::S_IFBLK | libc::S_IFCHR | libc::S_IFDIR
                | libc::S_IFIFO | libc::S_IFLNK | libc::S_IFSOCK => m & libc::S_IFMT,
                _ => libc::S_IFREG,
            };
            out
        }
        0 | 10 | 11 | 14 => {
            if ext_attrs & 0x10 != 0 {
                libc::S_IFDIR | 0o777
            } else if ext_attrs & 0x01 != 0 {
                libc::S_IFREG | 0o444
            } else {
                libc::S_IFREG | 0o666
            }
        }
        _ => 0o644,
    };
    if is_dir {
        mode = (mode & !libc::S_IFMT) | libc::S_IFDIR;
    }
    mode
}

fn locate_cd(bytes: &[u8]) -> Result<(u64, usize, usize)> {
    if bytes.len() < 22 {
        return Err("ZIP: truncated archive".into());
    }
    let min_i = bytes.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    for i in (min_i..=bytes.len() - 22).rev() {
        if &bytes[i..i + 4] == b"PK\x05\x06"
            && u16_le(bytes, i + 20) as usize == bytes.len() - (i + 22)
        {
            eocd = Some(i);
            break;
        }
    }
    let i = eocd.ok_or("ZIP: missing End of Central Directory")?;
    let disk_no = u16_le(bytes, i + 4);
    let cd_disk = u16_le(bytes, i + 6);
    let disk_ent = u16_le(bytes, i + 8);
    let tot_ent = u16_le(bytes, i + 10);
    let cd_sz32 = u32_le(bytes, i + 12);
    let cd_of32 = u32_le(bytes, i + 16);

    if i >= 20 && &bytes[i - 20..i - 16] == b"PK\x06\x07" {
        if u32_le(bytes, i - 16) != 0 || u32_le(bytes, i - 4) > 1 {
            return Err("ZIP: multi-disk Zip64 unsupported".into());
        }
        let z64 = usize::try_from(u64_le(bytes, i - 12)).map_err(|_| "ZIP: bad Zip64 offset")?;
        if z64 + 56 > i - 20 || &bytes[z64..z64 + 4] != b"PK\x06\x06" {
            return Err("ZIP: invalid Zip64 EOCD".into());
        }
        let rec_sz = u64_le(bytes, z64 + 4);
        if rec_sz < 44 || z64.checked_add(12 + rec_sz as usize).is_none_or(|e| e > i - 20) {
            return Err("ZIP: truncated Zip64 EOCD".into());
        }
        if u32_le(bytes, z64 + 16) != 0 || u32_le(bytes, z64 + 20) != 0 {
            return Err("ZIP: multi-disk Zip64 unsupported".into());
        }
        let d64 = u64_le(bytes, z64 + 24);
        let t64 = u64_le(bytes, z64 + 32);
        let sz64 = usize::try_from(u64_le(bytes, z64 + 40)).map_err(|_| "ZIP: CD overflow")?;
        let of64 = usize::try_from(u64_le(bytes, z64 + 48)).map_err(|_| "ZIP: CD overflow")?;
        if d64 != t64 || of64.checked_add(sz64).is_none_or(|e| e > z64) {
            return Err("ZIP: inconsistent Zip64 directory bounds".into());
        }
        return Ok((t64, of64, sz64));
    }

    if disk_no != 0
        || cd_disk != 0
        || disk_ent != tot_ent
        || tot_ent == u16::MAX
        || cd_sz32 == u32::MAX
        || cd_of32 == u32::MAX
    {
        return Err("ZIP: multi-disk or missing Zip64 locator".into());
    }
    let cd_of = cd_of32 as usize;
    let cd_sz = cd_sz32 as usize;
    if cd_of.checked_add(cd_sz).is_none_or(|e| e > i) {
        return Err("ZIP: central directory out of bounds".into());
    }
    Ok((tot_ent as u64, cd_of, cd_sz))
}

#[derive(Default)]
pub(super) struct Writer {
    offset: usize,
    expanded: u64,
    central: Vec<u8>,
    names: BTreeSet<Vec<u8>>,
    deflate: codec::DeflatePool,
}

impl Writer {
    pub(super) fn push(
        &mut self,
        e: Entry,
        read: &mut Source,
        out: &mut Sink,
        compression: Option<F>,
    ) -> Result {
        let dir = e.kind == Kind::Directory;
        if !dir && e.kind != Kind::File {
            return Err(label(&e.path, "expected file or directory"));
        }
        let mut path = member(&e.path, 0)?;
        if dir && path.is_empty() {
            return Ok(());
        }
        if path.is_empty() || path.contains(&b'\\') || !self.names.insert(path.clone()) {
            return Err(label(&e.path, "invalid or duplicate ZIP name"));
        }
        if dir {
            path.push(b'/')
        }
        if self.names.len() >= 65535 || path.len() > 65535 || e.size >= u32::MAX as u64 {
            return Err(TOO_LARGE.into());
        }
        self.expanded = self
            .expanded
            .checked_add(e.size)
            .filter(|&n| n <= 4 << 30)
            .ok_or("ZIP expanded size exceeds 4 GiB")?;
        let fmt = if e.size == 0 {
            F::Plain
        } else {
            compression.unwrap_or(F::Deflate)
        };
        let flags = if e.size > 0 { 8 } else { 0 }
            | if !path.is_ascii() && core::str::from_utf8(&path).is_ok() {
                2048
            } else {
                0
            };
        let (yr, mo, dy, hh, mm, ss) =
            unix_to_ymd_hms_utc(e.mtime.clamp(315532800, 4354819199));
        let common = [
            20u16,
            flags,
            if fmt == F::Plain { 0 } else { 8 },
            (hh as u16) * 2048 + (mm as u16) * 32 + (ss as u16) / 2,
            ((yr - 1980) as u16) * 512 + (mo as u16) * 32 + (dy as u16),
        ];
        let mut h = Vec::from(*b"PK\x03\x04");
        for n in common {
            h.extend(n.to_le_bytes())
        }
        h.extend([0; 12]);
        h.extend((path.len() as u16).to_le_bytes());
        h.extend([0; 2]);
        let start = self.offset;
        let mut write = |data: &[u8]| {
            self.offset += data.len();
            if self.offset > LIMIT {
                return Err(TOO_LARGE.into());
            }
            out(data)
        };
        write(&h)?;
        write(&path)?;
        let mut crc = Crc32Ieee::new();
        let mut size = 0u32;
        if fmt == F::Deflate {
            self.deflate.encode(
                &mut |data| {
                    size += data.len() as u32;
                    write(data)
                },
                &mut |sink| {
                    copy(
                        read,
                        &mut |b| {
                            crc.update(b);
                            sink(b)
                        },
                        Some(e.size),
                    )
                },
            )?;
        } else {
            codec::encode(
                fmt,
                &Default::default(),
                &mut |data| {
                    size += data.len() as u32;
                    write(data)
                },
                &mut |sink| {
                    copy(
                        read,
                        &mut |b| {
                            crc.update(b);
                            sink(b)
                        },
                        Some(e.size),
                    )
                },
            )?;
        }
        let info = [crc.finalize(), size, e.size as u32]
            .map(u32::to_le_bytes)
            .concat();
        if e.size > 0 {
            write(b"PK\x07\x08")?;
            write(&info)?
        }
        let c = &mut self.central;
        c.extend(b"PK\x01\x02\x14\x03");
        c.extend(&h[4..14]);
        c.extend(info);
        c.extend(&h[26..]);
        c.extend([0; 6]);
        let mode = if dir { libc::S_IFDIR } else { libc::S_IFREG } | (e.mode & 0o777);
        c.extend(((mode << 16) | if dir { 16 } else { 0 }).to_le_bytes());
        c.extend((start as u32).to_le_bytes());
        c.extend(path);
        if self.offset + c.len() + 22 > LIMIT {
            return Err(TOO_LARGE.into());
        }
        Ok(())
    }
    pub(super) fn finish(self, out: &mut Sink) -> Result {
        let count = self.names.len() as u16;
        if count == 0 {
            return Err("empty input list".into());
        }
        out(&self.central)?;
        out(b"PK\x05\x06\0\0\0\0")?;
        out(&count.to_le_bytes())?;
        out(&count.to_le_bytes())?;
        out(&(self.central.len() as u32).to_le_bytes())?;
        out(&(self.offset as u32).to_le_bytes())?;
        out(&[0; 2])
    }
}

pub(super) fn read(
    source: &mut Source,
    opt: &Opt,
    found: &mut [bool],
    visit: &mut Visitor,
) -> Result {
    let mut bytes = Vec::new();
    copy(
        source,
        &mut |b| {
            if bytes.len() + b.len() > LIMIT {
                return Err(TOO_LARGE.into());
            }
            bytes.extend_from_slice(b);
            Ok(())
        },
        None,
    )?;

    let (expected_entries, cd_off, cd_sz) = locate_cd(&bytes)?;
    let cd = &bytes[cd_off..cd_off + cd_sz];
    let mut pos = 0usize;
    let mut names = BTreeSet::new();
    let mut total = 0u64;
    let mut deflate = codec::DeflatePool::default();

    while pos < cd.len() {
        if pos + 46 > cd.len() || &cd[pos..pos + 4] != b"PK\x01\x02" {
            return Err("ZIP: malformed central directory entry".into());
        }
        let h = &cd[pos..];
        let v_made = u16_le(h, 4);
        let flags = u16_le(h, 8);
        let method = u16_le(h, 10);
        let dos_time = u16_le(h, 12);
        let dos_date = u16_le(h, 14);
        let crc = u32_le(h, 16);
        let comp32 = u32_le(h, 20) as u64;
        let uncomp32 = u32_le(h, 24) as u64;
        let nlen = u16_le(h, 28) as usize;
        let elen = u16_le(h, 30) as usize;
        let clen = u16_le(h, 32) as usize;
        let disk_start = u16_le(h, 34);
        let ext_attrs = u32_le(h, 38);
        let lh_off32 = u32_le(h, 42) as u64;

        let rec_end = pos
            .checked_add(46 + nlen + elen + clen)
            .filter(|&e| e <= cd.len())
            .ok_or("ZIP: truncated central directory entry")?;
        if disk_start != 0 {
            return Err("ZIP: multi-disk entry unsupported".into());
        }
        let path = &h[46..46 + nlen];
        let extra = &h[46 + nlen..46 + nlen + elen];
        pos = rec_end;

        let (cd_z64, size, comp_size, lh_off64) =
            parse_zip64_extra(extra, uncomp32, comp32, Some(lh_off32))?;
        let lh_off = usize::try_from(lh_off64).map_err(|_| "ZIP: invalid local header offset")?;
        let comp_usize = usize::try_from(comp_size).map_err(|_| "ZIP: invalid compressed size")?;

        let clean = member(path, 0)?;
        if clean.is_empty() || path.contains(&b'\\') || !names.insert(clean) {
            return Err(label(path, "invalid or duplicate ZIP name"));
        }
        if names.len() >= 65535 {
            return Err(TOO_LARGE.into());
        }
        let dir = path.last() == Some(&b'/');
        let mode = entry_mode(v_made, ext_attrs, dir);
        if !matches!(mode & libc::S_IFMT, 0 | libc::S_IFREG | libc::S_IFDIR)
            || flags & !0x80e != 0
        {
            return Err(label(path, "unsupported ZIP member"));
        }
        let fmt = match method {
            0 => F::Plain,
            8 => F::Deflate,
            _ => return Err("unsupported ZIP codec".into()),
        };

        if lh_off.checked_add(30).is_none_or(|e| e > cd_off)
            || &bytes[lh_off..lh_off + 4] != b"PK\x03\x04"
        {
            return Err(label(path, "missing local ZIP header"));
        }
        let lh = &bytes[lh_off..];
        let l_flags = u16_le(lh, 6);
        let l_method = u16_le(lh, 8);
        let l_crc = u32_le(lh, 14);
        let l_comp32 = u32_le(lh, 18) as u64;
        let l_uncomp32 = u32_le(lh, 22) as u64;
        let l_nlen = u16_le(lh, 26) as usize;
        let l_elen = u16_le(lh, 28) as usize;

        let data_start = lh_off
            .checked_add(30 + l_nlen + l_elen)
            .ok_or("ZIP: local header overflow")?;
        let data_end = data_start
            .checked_add(comp_usize)
            .filter(|&e| e <= cd_off)
            .ok_or_else(|| label(path, "inconsistent ZIP headers"))?;

        let l_name = &bytes[lh_off + 30..lh_off + 30 + l_nlen];
        let l_extra = &bytes[lh_off + 30 + l_nlen..data_start];
        if l_name != path || l_method != method || l_flags != flags || (dir && size != 0) {
            return Err(label(path, "inconsistent ZIP headers"));
        }

        let (lh_z64, l_uncomp, l_comp, _) = if flags & 8 != 0 && l_comp32 == 0 && l_uncomp32 == 0 {
            let has_0001 = {
                let mut p = 0;
                let mut hit = false;
                while p + 4 <= l_extra.len() {
                    let id = u16_le(l_extra, p);
                    let ln = u16_le(l_extra, p + 2) as usize;
                    if id == 0x0001 {
                        hit = true;
                        break;
                    }
                    p += 4 + ln;
                }
                hit
            };
            (has_0001, 0, 0, 0)
        } else {
            parse_zip64_extra(l_extra, l_uncomp32, l_comp32, None)?
        };

        if flags & 8 != 0 {
            let tail = &bytes[data_end..cd_off];
            let dd = tail.strip_prefix(b"PK\x07\x08").unwrap_or(tail);
            let (d_crc, d_comp, d_uncomp) = if cd_z64 || lh_z64 {
                if dd.len() < 20 {
                    return Err(label(path, "truncated Zip64 descriptor"));
                }
                (u32_le(dd, 0), u64_le(dd, 4), u64_le(dd, 12))
            } else {
                if dd.len() < 12 {
                    return Err(label(path, "truncated ZIP descriptor"));
                }
                (u32_le(dd, 0), u32_le(dd, 4) as u64, u32_le(dd, 8) as u64)
            };
            if d_crc != crc || d_comp != comp_size || d_uncomp != size {
                return Err(label(path, "inconsistent ZIP descriptor"));
            }
        } else if l_crc != crc || l_comp != comp_size || l_uncomp != size {
            return Err(label(path, "inconsistent ZIP length or checksum"));
        }

        if !opt.selected(path, found) {
            continue;
        }
        total = total
            .checked_add(size)
            .filter(|&n| n <= 4 << 30)
            .ok_or("ZIP expanded size exceeds 4 GiB")?;

        let mtime = extract_mtime(extra, dos_time, dos_date);
        let e = Entry {
            path: path.to_vec(),
            link: vec![],
            size,
            kind: if dir { Kind::Directory } else { Kind::File },
            mode: mode & 0o777,
            mtime,
            uid: 0,
            gid: 0,
            device: (0, 0),
            ino: 0,
            links: 1,
            rdev: (0, 0),
        };
        if opt.op == b't' {
            visit(e, &mut |_| Ok(0))?;
            continue;
        }
        let mut data = &bytes[data_start..data_end];
        let mut file = Some(e);
        let mut consume = |src: &mut Source| -> Result {
            let mut hasher = Crc32Ieee::new();
            let mut len = 0u64;
            let mut checked = |buf: &mut [u8]| {
                let n = src(buf)?;
                len += n as u64;
                hasher.update(&buf[..n]);
                if len > size || (n == 0 && len < size) {
                    return Err("invalid ZIP length".into());
                }
                if len == size {
                    if src(&mut [0; 1])? != 0 {
                        return Err("excess ZIP data".into());
                    }
                    if hasher.finalize() != crc {
                        return Err("ZIP: CRC-32 mismatch".into());
                    }
                }
                Ok(n)
            };
            if size == 0 {
                checked(&mut [0; 1])?;
            }
            if opt.op == b'v' {
                copy(&mut checked, &mut |_| Ok(()), Some(size))
            } else {
                visit(file.take().ok_or("ZIP member repeated")?, &mut checked)
            }
        };
        if fmt == F::Deflate {
            deflate.decode_slice(data, &mut consume)?;
        } else {
            let mut plain_src = |buf: &mut [u8]| {
                let n = buf.len().min(data.len());
                buf[..n].copy_from_slice(&data[..n]);
                data = &data[n..];
                Ok(n)
            };
            consume(&mut plain_src)?;
        }
    }

    if names.len() as u64 != expected_entries {
        return Err("ZIP entry count mismatch".into());
    }
    Ok(())
}
