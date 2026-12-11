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
    pub fn pin(names: &[String]) -> Result<Self, String> {
        if names.len() > 64 {
            return Err("too many package search directories".into());
        }
        let mut pins = Vec::new();
        let mut indices = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let fd = unsafe {
                libc::open(
                    path(name.as_bytes())?.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                if matches!(errno(), libc::ENOENT | libc::ENOTDIR) {
                    continue;
                }
                return Err(failure("pin package directory"));
            }
            pins.push(Fd(fd));
            indices.push(index);
        }
        sandbox::for_metadata(&pins)?;
        Ok(Self { pins, indices })
    }

    pub fn read(&self, dir: usize, file: &str) -> Result<Option<Vec<u8>>, String> {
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
            if bytes.len() + n > 1024 * 1024 {
                return Err("metadata file exceeds 1 MiB".into());
            }
            bytes.extend_from_slice(&chunk[..n]);
        }
    }
}
