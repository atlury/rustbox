// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::format;
use ferrotape::{Chunk, Decoder, EntryKind as T, Header, Step, Timestamp};
use rustbox_primitive_core::archive::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Gnu,
    Pax,
    Ustar,
}

pub fn read(input: &mut Source, visit: &mut Visitor) -> Result {
    let mut d = Decoder::new().with_level(ferrotape::Level::Compatible);
    let mut finishing = false;
    loop {
        match d.step().map_err(|e| format!("tar: {e}"))? {
            Step::Read(b) => {
                let n = input(b)?;
                d.filled(n)
            }
            Step::Skip(n) => {
                copy(input, &mut |_| Ok(()), Some(n))?;
                d.skipped(n)
            }
            Step::End if !finishing => {
                if d.offset() == 0 {
                    return Err("empty tar input".into());
                }
                d.finish(16 << 20);
                finishing = true;
            }
            Step::End => return Ok(()),
            Step::Entry(e) => {
                let kind = match e.kind() {
                    T::File => Kind::File,
                    T::HardLink => Kind::HardLink,
                    T::Symlink => Kind::Symlink,
                    T::Directory => Kind::Directory,
                    T::Fifo => Kind::Fifo,
                    T::CharDevice => Kind::Char,
                    T::BlockDevice => Kind::Block,
                    _ => return Err("unsupported tar member".into()),
                };
                let entry = Entry {
                    path: e.path().to_vec(),
                    link: e.link_target().to_vec(),
                    kind,
                    mode: e.mode(),
                    uid: e.uid(),
                    gid: e.gid(),
                    mtime: e.mtime().secs(),
                    size: e.size(),
                    device: (0, 0),
                    ino: 0,
                    links: 1,
                    rdev: e.device().unwrap_or_default(),
                };
                visit(entry, &mut |b| {
                    let n = match d.data().map_err(|e| format!("tar: {e}"))? {
                        Chunk::End => return Ok(0),
                        Chunk::Read(n) => {
                            let k = n.min(b.len() as u64) as usize;
                            input(&mut b[..k])?
                        }
                        Chunk::Zeros(n) => {
                            let k = n.min(b.len() as u64) as usize;
                            b[..k].fill(0);
                            k
                        }
                    };
                    if n == 0 {
                        return Err("truncated tar member".into());
                    }
                    d.data_read(n as u64);
                    Ok(n)
                })?;
            }
        }
    }
}

pub fn write(fmt: Format, e: &Entry, input: &mut Source, out: &mut Sink) -> Result {
    if e.path.is_empty() || e.path.contains(&0) || e.link.contains(&0) {
        return Err("invalid tar name".into());
    }
    let (major, minor) = e.rdev;
    if fmt == Format::Gnu {
        gnu(e, out)?;
    } else {
        let p = e.path.as_slice();
        let mut h = match e.kind {
            Kind::File => Header::file(p, e.size),
            Kind::Directory => Header::directory(p),
            Kind::Symlink => Header::symlink(p, e.link.as_slice()),
            Kind::HardLink => Header::hard_link(p, e.link.as_slice()),
            Kind::Fifo => Header::fifo(p),
            Kind::Char => Header::char_device(p, major, minor),
            Kind::Block => Header::block_device(p, major, minor),
        };
        let bytes = h
            .set_mode(e.mode & 0o7777)
            .set_owner(e.uid, e.gid)
            .set_mtime(Timestamp::from_secs(e.mtime))
            .encode()
            .map_err(|e| format!("tar: {e}"))?;
        if fmt == Format::Ustar && bytes.len() != 512 {
            return Err("member requires PAX extensions".into());
        }
        out(&bytes)?;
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
        for (i, v) in [(100, e.mode & 0o7777), (108, e.uid), (116, e.gid), (329, e.rdev.0), (337, e.rdev.1)] {
            number(&mut b[i..i + 8], if ext { 0 } else { v.into() });
        }
        number(&mut b[124..136], size.into());
        number(&mut b[136..148], if ext { 0 } else { e.mtime.into() });
        b[156] = flag;
        b[257..265].copy_from_slice(b"ustar  \0");
        b[148..156].fill(b' ');
        let sum: u32 = b.iter().map(|&x| x as u32).sum();
        b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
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
    out(&header(&e.path, &e.link, flag, if e.kind == Kind::File { e.size } else { 0 }))
}
