// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{vec, vec::Vec};
use rustbox_primitive_core::archive::*;

fn field(n: u64) -> Result<u32> {
    n.try_into().map_err(|_| "newc field exceeds 32 bits".into())
}
fn hex(b: &[u8]) -> Result<u32> {
    let s = core::str::from_utf8(b).map_err(|_| "invalid newc header")?;
    if !b.iter().all(u8::is_ascii_hexdigit) {
        return Err("invalid newc number".into());
    }
    u32::from_str_radix(s, 16).map_err(|_| "invalid newc number".into())
}

pub fn read(input: &mut Source, visit: &mut Visitor) -> Result {
    read_segments(input, &mut |_, e, data| visit(e, data))
}

// Keep synthetic inode numbers local to the archive that assigned them.
pub fn read_segments(input: &mut Source, visit: &mut dyn FnMut(u64, Entry, &mut Source) -> Result) -> Result {
    if read_prefix(input, visit)?.is_some() {
        return Err("expected newc or crc archive".into());
    }
    Ok(())
}

// Stop only at a complete trailer. Return the first four bytes of a non-newc
// suffix so the initramfs reader can choose a codec without seeking on stdin.
pub fn read_prefix(input: &mut Source, visit: &mut dyn FnMut(u64, Entry, &mut Source) -> Result) -> Result<Option<(u64,[u8;4])>> {
    let mut segment = 0u64;
    let mut boundary = false;
    loop {
        let mut h = [0; 110];
        if boundary {
            loop {
                if !fill(input, &mut h[..4])? {
                    return Ok(None);
                }
                if h[..4] != [0; 4] {
                    break;
                }
            }
            if &h[..4] != b"0707" {
                return Ok(Some((segment,[h[0],h[1],h[2],h[3]])));
            }
            exact(input, &mut h[4..])?;
            boundary = false;
        } else {
            exact(input, &mut h)?;
        }
        let crc = match &h[..6] {
            b"070701" => false,
            b"070702" => true,
            _ => return Err("expected newc or crc archive".into()),
        };
        let mut values = [0; 13];
        for (x, b) in values.iter_mut().zip(h[6..].as_chunks::<8>().0) {
            *x = hex(b)?
        }
        let [
            ino,
            mode,
            uid,
            gid,
            links,
            mtime,
            size,
            major,
            minor,
            rmaj,
            rmin,
            n,
            check,
        ] = values;
        if !(2..=65536).contains(&n) {
            return Err("invalid newc name length".into());
        }
        let mut path = vec![0; n as usize];
        exact(input, &mut path)?;
        if path.pop() != Some(0) || path.contains(&0) {
            return Err("invalid newc name".into());
        }
        exact(input, &mut [0; 3][..pad(110 + n as u64, 4)])?;
        if path == b"TRAILER!!!" {
            if size != 0 {
                return Err("invalid newc trailer".into());
            }
            segment = segment.checked_add(1).ok_or("too many newc segments")?;
            boundary = true;
            continue;
        }
        let kind = match mode & 0o170000 {
            0o100000 => Kind::File,
            0o040000 => Kind::Directory,
            0o120000 => Kind::Symlink,
            0o010000 => Kind::Fifo,
            0o020000 => Kind::Char,
            0o060000 => Kind::Block,
            _ => return Err("unsupported newc member".into()),
        };
        let mut link = Vec::new();
        let mut left = size as u64;
        let mut sum = 0u32;
        let mut data = |b: &mut [u8]| {
            if left == 0 {
                return Ok(0);
            }
            let len = left.min(b.len() as u64) as usize;
            let got = input(&mut b[..len])?;
            if got == 0 {
                return Err("truncated newc member".into());
            }
            left -= got as u64;
            if crc && kind == Kind::File {
                sum = b[..got].iter().fold(sum, |v, &x| v.wrapping_add(x as u32));
                if left == 0 && sum != check {
                    return Err("cpio checksum mismatch".into());
                }
            }
            Ok(got)
        };
        if kind == Kind::Symlink {
            if size == 0 || size > 65536 {
                return Err("invalid link length".into());
            }
            link.resize(size as usize, 0);
            exact(&mut data, &mut link)?;
        } else if kind != Kind::File && size != 0 {
            return Err("invalid newc payload".into());
        }
        if crc && size == 0 && check != 0 {
            return Err("cpio checksum mismatch".into());
        }
        visit(
            segment,
            Entry {
                path,
                link,
                kind,
                mode: mode & 0o7777,
                uid,
                gid,
                links,
                mtime: mtime.into(),
                size: size.into(),
                device: (major, minor),
                rdev: (rmaj, rmin),
                ino: ino.into(),
            },
            &mut data,
        )?;
        copy(&mut data, &mut |_| Ok(()), None)?;
        exact(input, &mut [0; 3][..pad(size.into(), 4)])?;
    }
}

// A newc filename and a symbolic link's payload are opaque Unix bytes.
pub fn write(e: &Entry, input: &mut Source, out: &mut Sink) -> Result {
    if e.path.is_empty() || e.path.len() >= 65536 || e.path.contains(&0) || e.path == b"TRAILER!!!" {
        return Err("invalid newc path".into());
    }
    let bits = match e.kind {
        Kind::File => 0o100000,
        Kind::Directory => 0o040000,
        Kind::Symlink => 0o120000,
        Kind::Fifo => 0o010000,
        Kind::Char => 0o020000,
        Kind::Block => 0o060000,
        Kind::HardLink => return Err("use newc inode links".into()),
    };
    let size = match e.kind {
        Kind::File => field(e.size)?,
        Kind::Symlink => field(e.link.len() as u64)?,
        _ => 0,
    };
    let fields = [
        field(e.ino)?,
        bits | (e.mode & 0o7777),
        e.uid,
        e.gid,
        e.links,
        field(e.mtime as u64)?,
        size,
        e.device.0,
        e.device.1,
        e.rdev.0,
        e.rdev.1,
        (e.path.len() + 1) as u32,
        0,
    ];
    let mut h = [0; 110];
    h[..6].copy_from_slice(b"070701");
    for (field, mut n) in h[6..].as_chunks_mut::<8>().0.iter_mut().zip(fields) {
        for byte in field.iter_mut().rev() {
            *byte = b"0123456789ABCDEF"[(n & 15) as usize];
            n >>= 4;
        }
    }
    out(&h)?;
    out(&e.path)?;
    out(&[0; 4][..1 + pad(111 + e.path.len() as u64, 4)])?;
    if e.kind == Kind::Symlink {
        out(&e.link)?
    } else {
        copy(input, out, Some(size.into()))?
    }
    out(&[0; 3][..pad(size.into(), 4)])
}
pub fn finish(out: &mut Sink) -> Result {
    let mut trailer = [b'0'; 124];
    trailer[..6].copy_from_slice(b"070701");
    trailer[45] = b'1';
    trailer[101] = b'B';
    trailer[110..120].copy_from_slice(b"TRAILER!!!");
    trailer[120..].fill(0);
    out(&trailer)
}
