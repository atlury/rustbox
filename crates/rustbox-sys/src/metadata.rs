//! Pinned package metadata reads and an optional named audit-log descriptor.
use super::{Fd, errno, failure, path, sandbox, stream::rooted_reader};
use alloc::{string::String, vec::Vec};
use core::ffi::CStr;

pub fn setting(name: &CStr) -> Result<Option<String>, String> {
    if !name.to_bytes().starts_with(b"PKG_CONFIG_")
        && !matches!(
            name.to_bytes(),
            b"LIBRARY_PATH" | b"CPATH" | b"C_INCLUDE_PATH" | b"CPLUS_INCLUDE_PATH" | b"DESTDIR"
        )
    {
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

// Open only a leaf under the directory explicitly selected by the caller.
fn parent(name: &str) -> Result<(Fd, &str), String> {
    let (dir, leaf) = name.rsplit_once('/').unwrap_or((".", name));
    if leaf.is_empty() || leaf == "." || name.split('/').any(|c| c == "..") {
        return Err("invalid package auxiliary file path".into());
    }
    Ok((
        super::pin_directory(if dir.is_empty() { b"/" } else { dir.as_bytes() })?,
        leaf,
    ))
}

pub fn personality(name: &str) -> Result<String, String> {
    let (dir, leaf) = parent(name)?;
    let reader = rooted_reader(&dir, leaf.as_bytes())?.ok_or("personality file not found")?;
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if bytes.len() + n > 1 << 20 {
            return Err("personality exceeds 1 MiB".into());
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(bytes).map_err(|_| "non-UTF-8 personality".into())
}

pub struct AuditLog {
    fd: Fd,
    remaining: usize,
}
impl AuditLog {
    pub fn open(name: &str) -> Result<Self, String> {
        let (dir, leaf) = parent(name)?;
        let leaf = path(leaf.as_bytes())?;
        let flags = libc::O_CLOEXEC | libc::O_NOFOLLOW;
        let pin = unsafe { libc::openat(dir.0, leaf.as_ptr(), flags | libc::O_PATH) };
        let raw = if pin >= 0 {
            let pin = Fd(pin);
            let st = super::stat(pin.0)?;
            if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink != 1 {
                return Err("expected a singly linked regular audit log".into());
            }
            let verified = path(alloc::format!("/proc/self/fd/{}", pin.0).as_bytes())?;
            unsafe { libc::open(verified.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) }
        } else if errno() == libc::ENOENT {
            unsafe {
                libc::openat(
                    dir.0,
                    leaf.as_ptr(),
                    flags | libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                    0o600 as libc::mode_t,
                )
            }
        } else {
            return Err(failure("pin audit log"));
        };
        if raw < 0 {
            return Err(failure("open audit log"));
        }
        let fd = Fd(raw);
        if unsafe { libc::flock(fd.0, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(failure("lock audit log"));
        }
        if unsafe { libc::ftruncate(fd.0, 0) } != 0 {
            return Err(failure("reset audit log"));
        }
        Ok(Self {
            fd,
            remaining: 16 << 20,
        })
    }
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or("audit log exceeds 16 MiB")?;
        super::write_fd(self.fd.0, bytes)
    }
}

pub(super) fn dirent<'a>(records: &mut &'a [u8]) -> Result<(u8, &'a [u8]), String> {
    // linux_dirent64 has d_reclen at 16 and d_name at 19 on both ABIs.
    let length = records.get(16..18).ok_or("short directory record")?;
    let len = u16::from_ne_bytes([length[0], length[1]]) as usize;
    let name = records
        .get(19..len)
        .and_then(|s| s.iter().position(|b| *b == 0).map(|end| &s[..end]))
        .ok_or("invalid directory record")?;
    let ty = records[18];
    *records = &records[len..];
    Ok((ty, name))
}

pub struct SearchDirs {
    pins: Vec<Fd>,
    indices: Vec<usize>,
}

impl SearchDirs {
    pub fn pin(names: &[String], enumerate: bool, log: Option<&AuditLog>) -> Result<Self, String> {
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
        sandbox::for_metadata(&pins, enumerate, log.map(|l| l.fd.0))?;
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
                    let (_, name) = dirent(&mut records)?;
                    if name.ends_with(b".pc")
                        && let Ok(name) = core::str::from_utf8(name)
                    {
                        if out.len() >= 1024 {
                            return Err("more than 1024 package entries".into());
                        }
                        out.push((index, name.into()));
                    }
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
