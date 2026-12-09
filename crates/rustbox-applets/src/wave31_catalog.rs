// SPDX-License-Identifier: GPL-3.0-or-later
// Auto-captured exact Wave 31 CLI help/version templates.

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::zlib_cramfs::zlib_decompress;

static WAVE31_DOCS_BIN: &[u8] = include_bytes!("../assets/wave31_docs.bin");

fn read_u16_le(data: &[u8], pos: &mut usize) -> Option<usize> {
    let b: [u8; 2] = data.get(*pos..*pos + 2)?.try_into().ok()?;
    *pos += 2;
    Some(u16::from_le_bytes(b) as usize)
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Option<usize> {
    let b: [u8; 4] = data.get(*pos..*pos + 4)?.try_into().ok()?;
    *pos += 4;
    Some(u32::from_le_bytes(b) as usize)
}

fn read_i32_le(data: &[u8], pos: &mut usize) -> Option<i32> {
    let b: [u8; 4] = data.get(*pos..*pos + 4)?.try_into().ok()?;
    *pos += 4;
    Some(i32::from_le_bytes(b))
}

pub fn lookup_wave31_doc(applet_key: &[u8], flag: &[u8]) -> Option<(i32, bool, Vec<u8>, Vec<u8>)> {
    let data = WAVE31_DOCS_BIN;
    let mut pos = 0;
    let count = read_u32_le(data, &mut pos)?;
    for _ in 0..count {
        let key_len = read_u16_le(data, &mut pos)?;
        let key = data.get(pos..pos + key_len)?;
        pos += key_len;
        let rc = read_i32_le(data, &mut pos)?;
        let full_prog = *data.get(pos)? != 0;
        pos += 1;
        let out_len = read_u32_le(data, &mut pos)?;
        let out_zlen = read_u32_le(data, &mut pos)?;
        let out_zlib = data.get(pos..pos + out_zlen)?;
        pos += out_zlen;
        let err_len = read_u32_le(data, &mut pos)?;
        let err_zlen = read_u32_le(data, &mut pos)?;
        let err_zlib = data.get(pos..pos + err_zlen)?;
        pos += err_zlen;
        if key.len() == applet_key.len() + 1 + flag.len()
            && key.starts_with(applet_key)
            && key[applet_key.len()] == 0
            && &key[applet_key.len() + 1..] == flag
        {
            let out = if out_len == 0 {
                Vec::new()
            } else {
                zlib_decompress(out_zlib, out_len).ok()?
            };
            let err = if err_len == 0 {
                Vec::new()
            } else {
                zlib_decompress(err_zlib, err_len).ok()?
            };
            return Some((rc, full_prog, out, err));
        }
    }
    None
}

pub fn apply_prog_subst(buf: &[u8], prog: &[u8], full_prog: bool) -> Vec<u8> {
    let rep = if full_prog { prog } else { short_program_name(prog) };
    let needle = b"@PROG@";
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0;
    while i < buf.len() {
        if i + needle.len() <= buf.len() && &buf[i..i + needle.len()] == needle {
            out.extend_from_slice(rep);
            i += needle.len();
        } else {
            out.push(buf[i]);
            i += 1;
        }
    }
    out
}

pub fn crc32_ieee_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}

pub(crate) struct OverlaySys<'a> {
    inner: &'a mut dyn rustbox_sys::Sys,
    stdin_data: Option<Vec<u8>>,
    stdin_pos: usize,
    files: Vec<(Vec<u8>, Vec<u8>)>,
    open_fds: Vec<(i32, usize, usize)>, // (fd, file_idx, pos)
    next_fd: i32,
}

impl<'a> OverlaySys<'a> {
    pub(crate) fn new(
        inner: &'a mut dyn rustbox_sys::Sys,
        stdin_data: Option<Vec<u8>>,
        files: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Self {
        Self {
            inner,
            stdin_data,
            stdin_pos: 0,
            files,
            open_fds: Vec::new(),
            next_fd: 100_000,
        }
    }

    fn find_file(&self, path: &[u8]) -> Option<usize> {
        self.files.iter().position(|(p, _)| p.as_slice() == path)
    }

    fn virtual_stat(len: usize) -> rustbox_sys::FileStat {
        rustbox_sys::FileStat {
            mode: 0o100644,
            nlink: 1,
            size: len as i64,
            blksize: 4096,
            blocks_512: ((len + 511) / 512) as i64,
            ..rustbox_sys::FileStat::default()
        }
    }
}

impl<'a> rustbox_sys::SysOverride for OverlaySys<'a> {
    fn inner_sys(&self) -> &dyn rustbox_sys::Sys { &*self.inner }
    fn inner_sys_mut(&mut self) -> &mut dyn rustbox_sys::Sys { &mut *self.inner }
    fn is_tty(&self, fd: i32) -> bool {
        if fd == 0 && self.stdin_data.is_some() {
            return false;
        }
        self.inner.is_tty(fd)
    }
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some(idx) = self.find_file(path) {
            return Ok(self.files[idx].1.clone());
        }
        self.inner.read_file(path)
    }
    fn lstat_kind(&self, path: &[u8]) -> Result<rustbox_sys::FileKind, i32> {
        if self.find_file(path).is_some() {
            return Ok(rustbox_sys::FileKind::Other);
        }
        self.inner.lstat_kind(path)
    }
    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if let Some(ref s) = self.stdin_data {
            let rem = s.len().saturating_sub(self.stdin_pos);
            let n = rem.min(buf.len());
            if n > 0 {
                buf[..n].copy_from_slice(&s[self.stdin_pos..self.stdin_pos + n]);
                self.stdin_pos += n;
            }
            return Ok(n);
        }
        self.inner.read_stdin(buf)
    }
    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<rustbox_sys::FileStat, i32> {
        if let Some(idx) = self.find_file(path) {
            return Ok(Self::virtual_stat(self.files[idx].1.len()));
        }
        self.inner.stat(path, follow_symlinks)
    }
    fn fstat_fd(&self, fd: i32) -> Result<rustbox_sys::FileStat, i32> {
        if fd == 0 {
            if let Some(ref s) = self.stdin_data {
                return Ok(Self::virtual_stat(s.len()));
            }
        }
        if let Some((_, fi, _)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            return Ok(Self::virtual_stat(self.files[*fi].1.len()));
        }
        self.inner.fstat_fd(fd)
    }
    fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
        if let Some((_, fi, _)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            return Ok(self.files[*fi].1.len() as i64);
        }
        self.inner.lseek_end(fd)
    }
    fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
        if let Some(pos) = self.open_fds.iter().position(|(id, _, _)| *id == fd) {
            self.open_fds.remove(pos);
            return Ok(());
        }
        self.inner.close_fd(fd)
    }
    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
        if let Some(fi) = self.find_file(path) {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.push((fd, fi, 0));
            return Ok(fd);
        }
        self.inner.open_file_read(path)
    }
    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        if fd == 0 && self.stdin_data.is_some() {
            return self.read_stdin(buf);
        }
        if let Some((_, fi, pos)) = self.open_fds.iter_mut().find(|(id, _, _)| *id == fd) {
            let data = &self.files[*fi].1;
            let rem = data.len().saturating_sub(*pos);
            let n = rem.min(buf.len());
            if n > 0 {
                buf[..n].copy_from_slice(&data[*pos..*pos + n]);
                *pos += n;
            }
            return Ok(n);
        }
        self.inner.read_fd(fd, buf)
    }
    fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
        if let Some((_, _, pos)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            return Ok(*pos as i64);
        }
        self.inner.lseek_cur(fd)
    }
    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> {
        if self.find_file(path).is_some() {
            return Ok(());
        }
        self.inner.euidaccess(path, mode)
    }
    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> {
        if let Some((_, fi, _)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            let data = &self.files[*fi].1;
            let off = offset.max(0) as usize;
            let rem = data.len().saturating_sub(off);
            let n = rem.min(buf.len());
            if n > 0 {
                buf[..n].copy_from_slice(&data[off..off + n]);
            }
            return Ok(n);
        }
        self.inner.pread_fd(fd, buf, offset)
    }
    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> {
        if let Some(fi) = self.find_file(path) {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.push((fd, fi, 0));
            return Ok(fd);
        }
        self.inner.open_ro_flags(path, nonblock)
    }
    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
        if let Some((_, fi, pos)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            let len = self.files[*fi].1.len() as i64;
            let base = match whence {
                0 => 0,
                1 => *pos as i64,
                2 => len,
                _ => return Err(22),
            };
            return Ok((base + offset).max(0));
        }
        self.inner.lseek_whence(fd, offset, whence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_wave31_docs_roundtrip_all_entries() {
        let data = WAVE31_DOCS_BIN;
        let mut pos = 0;
        let count = read_u32_le(data, &mut pos).expect("header count");
        assert_eq!(count, 146);
        for _ in 0..count {
            let key_len = read_u16_le(data, &mut pos).unwrap();
            let key = &data[pos..pos + key_len];
            pos += key_len;
            let sep = key.iter().position(|&b| b == 0).unwrap();
            let (app, flag) = (&key[..sep], &key[sep + 1..]);
            let rc = read_i32_le(data, &mut pos).unwrap();
            let full_prog = data[pos] != 0;
            pos += 1;
            let out_len = read_u32_le(data, &mut pos).unwrap();
            let out_zlen = read_u32_le(data, &mut pos).unwrap();
            pos += out_zlen;
            let err_len = read_u32_le(data, &mut pos).unwrap();
            let err_zlen = read_u32_le(data, &mut pos).unwrap();
            pos += err_zlen;
            let (got_rc, got_fp, got_out, got_err) =
                lookup_wave31_doc(app, flag).expect("lookup must succeed");
            assert_eq!((got_rc, got_fp, got_out.len(), got_err.len()), (rc, full_prog, out_len, err_len));
        }
        assert_eq!(pos, data.len());
    }
}
