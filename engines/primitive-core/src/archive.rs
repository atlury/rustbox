// SPDX-License-Identifier: GPL-3.0-or-later
//! Byte-oriented stream contracts shared by the archive and codec drivers.
use alloc::{string::String, vec::Vec};
pub type Result<T = ()> = core::result::Result<T, String>;
pub type Source<'a> = dyn FnMut(&mut [u8]) -> Result<usize> + 'a;
pub type Sink<'a> = dyn FnMut(&[u8]) -> Result + 'a;
pub fn fill(read: &mut Source, mut buf: &mut [u8]) -> Result<bool> {
    let mut first = true;
    while !buf.is_empty() {
        let n = read(buf)?;
        if n == 0 {
            return if first { Ok(false) } else { Err("unexpected end of input".into()) };
        }
        buf = buf.get_mut(n..).ok_or("invalid read length")?;
        first = false;
    }
    Ok(true)
}
pub fn exact(read: &mut Source, buf: &mut [u8]) -> Result {
    fill(read, buf)?.then_some(()).ok_or_else(|| "unexpected end of input".into())
}
pub fn copy(read: &mut Source, write: &mut Sink, mut count: Option<u64>) -> Result {
    let mut buf = [0; 16384];
    loop {
        let max = count.unwrap_or(u64::MAX).min(buf.len() as u64) as usize;
        if max == 0 {
            return Ok(());
        }
        let n = read(&mut buf[..max])?;
        if n == 0 {
            return if count.is_none() { Ok(()) } else { Err("truncated member".into()) };
        }
        if n > max {
            return Err("invalid read length".into());
        }
        write(&buf[..n])?;
        if let Some(k) = &mut count {
            *k -= n as u64
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Symlink,
    HardLink,
    Fifo,
    Char,
    Block,
}
#[derive(Debug, Clone)]
pub struct Entry {
    pub path: Vec<u8>,
    pub link: Vec<u8>,
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub size: u64,
    pub device: (u32, u32),
    pub ino: u64,
    pub links: u32,
    pub rdev: (u32, u32),
}
pub type Visitor<'a> = dyn FnMut(Entry, &mut Source) -> Result + 'a;
pub fn pad(size: u64, align: u64) -> usize {
    ((align - size % align) % align) as usize
}
