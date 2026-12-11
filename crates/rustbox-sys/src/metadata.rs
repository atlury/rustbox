//! Read-only package metadata. Keep directory descriptors live through every lookup.
use super::{Fd, errno, failure, path, sandbox, stream::rooted_reader};
use alloc::{string::String, vec::Vec};
use core::ffi::CStr;

pub fn setting(name: &CStr) -> Result<Option<String>, String> {
    if !name.to_bytes().starts_with(b"PKG_CONFIG_") {
        return Err("expected a pkg-config setting".into());
    }
    // The standalone process reads its inherited environment and never mutates it.
    let value = unsafe { libc::getenv(name.as_ptr()) };
    if value.is_null() {
        return Ok(None);
    }
    let text = unsafe { CStr::from_ptr(value) }
        .to_str()
        .map_err(|_| "non-UTF-8 package setting")?;
    Ok(Some(text.into()))
}

pub struct SearchDirs {
    pins: Vec<Fd>,
    indices: Vec<usize>,
}

impl SearchDirs {
    pub fn pin(names: &[String], enumerate: bool) -> Result<Self, String> {
        if names.len() > 64 {
            return Err("too many package search directories".into());
        }
        let mut pins = Vec::new();
        let mut indices = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let name = path(name.as_bytes())?;
            let dir_flags = libc::O_DIRECTORY | libc::O_CLOEXEC;
            let mut fd = unsafe {
                libc::open(
                    name.as_ptr(),
                    dir_flags
                        | if enumerate {
                            libc::O_RDONLY
                        } else {
                            libc::O_PATH
                        },
                )
            };
            if enumerate && fd < 0 && errno() == libc::EACCES {
                // Search-only directories still permit lookup of named metadata.
                fd = unsafe { libc::open(name.as_ptr(), dir_flags | libc::O_PATH) };
            }
            if fd < 0 {
                if matches!(errno(), libc::ENOENT | libc::ENOTDIR) {
                    continue;
                }
                return Err(failure("pin package directory"));
            }
            pins.push(Fd(fd));
            indices.push(index);
        }
        sandbox::for_metadata(&pins, enumerate)?;
        Ok(Self { pins, indices })
    }

    /// Consume each directory stream once. The descriptor used for scanning
    /// stays pinned for subsequent openat2 lookups.
    pub fn entries(&mut self) -> Result<Vec<(usize, String)>, String> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        let mut remaining = 16usize << 20;
        for (&index, dir) in self.indices.iter().zip(&self.pins) {
            loop {
                let n = unsafe {
                    libc::syscall(libc::SYS_getdents64, dir.0, buf.as_mut_ptr(), buf.len())
                };
                if n < 0 {
                    match errno() {
                        libc::EINTR => continue,
                        libc::EBADF => break, // O_PATH fallback
                        _ => return Err(failure("enumerate package directory")),
                    }
                }
                if n == 0 {
                    break;
                }
                remaining = remaining
                    .checked_sub(n as usize)
                    .ok_or("package directory scan exceeds 16 MiB")?;
                let mut records = &buf[..n as usize];
                while !records.is_empty() {
                    // linux_dirent64 has d_reclen at 16 and d_name at 19 on both ABIs.
                    let length = records.get(16..18).ok_or("short directory record")?;
                    let len = u16::from_ne_bytes([length[0], length[1]]) as usize;
                    let name = records
                        .get(19..len)
                        .and_then(|s| s.iter().position(|b| *b == 0).map(|end| &s[..end]))
                        .ok_or("invalid directory record")?;
                    if name.ends_with(b".pc")
                        && let Ok(name) = core::str::from_utf8(name)
                    {
                        if out.len() >= 1024 {
                            return Err("more than 1024 package entries".into());
                        }
                        out.push((index, name.into()));
                    }
                    records = &records[len..];
                }
            }
        }
        Ok(out)
    }

    pub fn read(
        &self,
        dir: usize,
        file: &str,
        budget: &mut usize,
    ) -> Result<Option<Vec<u8>>, String> {
        if !file.ends_with(".pc") || file.contains('/') {
            return Err("expected a package metadata file name".into());
        }
        let Ok(index) = self.indices.binary_search(&dir) else {
            return Ok(None);
        };
        let Some(reader) = rooted_reader(&self.pins[index], file.as_bytes())? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            let n = reader.read(&mut chunk)?;
            if n == 0 {
                return Ok(Some(bytes));
            }
            *budget = budget.checked_sub(n).ok_or_else(|| {
                *budget = 0;
                "package graph byte limit exceeded"
            })?;
            if bytes.len() + n > 1024 * 1024 {
                return Err("metadata file exceeds 1 MiB".into());
            }
            bytes.extend_from_slice(&chunk[..n]);
        }
    }
}
