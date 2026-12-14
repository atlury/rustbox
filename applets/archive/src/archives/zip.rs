// SPDX-License-Identifier: GPL-3.0-or-later
//! ZIP with a bounded rawzip index, streaming payloads and a ZIP32 writer.
use super::*;
use rawzip::{Crc32, ZipArchive, ZipVerification, time::UtcDateTime};

pub(super) fn run<'a>(cmd: &[u8], args: &[&'a [u8]], mut opt: Opt<'a>) -> Result {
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
        let date = UtcDateTime::from_unix(e.mtime.clamp(315532800, 4354819199));
        let common = [
            20u16,
            flags,
            if fmt == F::Plain { 0 } else { 8 },
            date.hour() as u16 * 2048 + date.minute() as u16 * 32 + date.second() as u16 / 2,
            (date.year() - 1980) * 512 + date.month() as u16 * 32 + date.day() as u16,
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
        let mut crc = Crc32::new();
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
        let info = [crc.checksum(), size, e.size as u32]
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

fn invalid(e: rawzip::Error) -> String {
    format!("ZIP: {e}")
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
    let zip = ZipArchive::from_slice(&bytes).map_err(invalid)?;
    let mut entries = zip.entries();
    let mut names = BTreeSet::new();
    let mut total = 0u64;
    let mut deflate = codec::DeflatePool::default();
    while let Some(h) = entries.next_entry().map_err(invalid)? {
        let path = h.file_path().as_bytes();
        let clean = member(path, 0)?;
        if clean.is_empty() || path.contains(&b'\\') || !names.insert(clean) {
            return Err(label(path, "invalid or duplicate ZIP name"));
        }
        if names.len() >= 65535 {
            return Err(TOO_LARGE.into());
        }
        let dir = h.is_dir();
        let mode = h.mode();
        if !matches!(
            mode.value() & libc::S_IFMT,
            0 | libc::S_IFREG | libc::S_IFDIR
        ) || h.flags().bits() & !0x80e != 0
        {
            return Err(label(path, "unsupported ZIP member"));
        }
        let entry = zip.get_entry(h.wayfinder()).map_err(invalid)?;
        let local = entry.local_header();
        let size = h.uncompressed_size_hint();
        let fmt = match h.compression_method().as_u16() {
            0 => F::Plain,
            8 => F::Deflate,
            _ => return Err("unsupported ZIP codec".into()),
        };
        if local.file_path().as_bytes() != path
            || local.compression_method() != h.compression_method()
            || local.flags().bits() != h.flags().bits()
            || dir && size != 0
            || entry.compressed_data_range().1 > zip.directory_offset()
        {
            return Err(label(path, "inconsistent ZIP headers"));
        }
        if let Some(d) = entry.data_descriptor().map_err(invalid)? {
            if d.crc32() != h.crc32()
                || d.compressed_size() != h.compressed_size_hint()
                || d.uncompressed_size() != size
            {
                return Err(label(path, "inconsistent ZIP descriptor"));
            }
        } else if local.crc32() != h.crc32()
            || local.compressed_size_hint() != h.compressed_size_hint()
            || local.uncompressed_size_hint() != size
        {
            return Err(label(path, "inconsistent ZIP length or checksum"));
        }
        if !opt.selected(path, found) {
            continue;
        }
        total = total
            .checked_add(size)
            .filter(|&n| n <= 4 << 30)
            .ok_or("ZIP expanded size exceeds 4 GiB")?;
        let t = h.last_modified();
        let time = UtcDateTime::from_components(
            t.year(),
            t.month(),
            t.day(),
            t.hour(),
            t.minute(),
            t.second(),
            0,
        )
        .ok_or("invalid ZIP timestamp")?;
        let e = Entry {
            path: path.to_vec(),
            link: vec![],
            size,
            kind: if dir { Kind::Directory } else { Kind::File },
            mode: mode.permissions(),
            mtime: time.to_unix(),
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
        let mut data = entry.data();
        // Validate EOF and checksum before the caller can publish the final chunk.
        let mut file = Some(e);
        let mut consume = |src: &mut Source| -> Result {
            let mut crc = Crc32::new();
            let mut len = 0;
            let mut checked = |buf: &mut [u8]| {
                let n = src(buf)?;
                len += n as u64;
                crc.update(&buf[..n]);
                if len > size || (n == 0 && len < size) {
                    return Err("invalid ZIP length".into());
                }
                if len == size {
                    if src(&mut [0; 1])? != 0 {
                        return Err("excess ZIP data".into());
                    }
                    entry
                        .claim_verifier()
                        .valid(ZipVerification {
                            crc: crc.checksum(),
                            uncompressed_size: len,
                        })
                        .map_err(invalid)?;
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
    if names.len() as u64 != zip.entries_hint() {
        return Err("ZIP entry count mismatch".into());
    }
    Ok(())
}
