//! A split invocation pins its input and the one directory containing its output prefix.
use crate::{Fd, errno, failure, path, pin_directory, sandbox, stat, stream, write_all};
use alloc::{format, string::String, vec::Vec};

pub struct Piece(Fd);
pub struct Pieces {
    directory: Fd,
    proc_fds: Fd,
    input_id: (u64, u64),
    prefix: Vec<u8>,
    leaf_offset: usize,
}
pub(crate) const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
pub(crate) const CREATE: i32 = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
pub(crate) const REOPEN: i32 = libc::O_WRONLY | libc::O_CLOEXEC;

impl Pieces {
    pub fn contexts(
        name: &[u8],
        prefix: &[u8],
        cleanup: bool,
    ) -> Result<(stream::Reader, Self), String> {
        let (input, pieces) = Self::prepare(name, Some(prefix), cleanup)?;
        Ok((input, pieces.ok_or("missing csplit prefix")?))
    }
    pub fn inputs(
        name: &[u8],
        prefix: Option<&[u8]>,
    ) -> Result<(stream::Reader, Option<Self>), String> {
        Self::prepare(name, prefix, false)
    }
    fn prepare(
        name: &[u8],
        prefix: Option<&[u8]>,
        cleanup: bool,
    ) -> Result<(stream::Reader, Option<Self>), String> {
        let Some(prefix) = prefix else {
            return Ok((stream::confine(&[name])?[0].open()?, None));
        };
        let reader = stream::Operand::explicit(name).open()?;
        let st = stat(reader.descriptor())?;
        let offset = prefix.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        let dir = if offset == 0 { b"." } else { &prefix[..offset] };
        let directory = pin_directory(dir)?;
        let proc_fds = pin_directory(b"/proc/self/fd")?;
        sandbox::for_split(&directory, proc_fds.0, cleanup)?;
        Ok((
            reader,
            Some(Self {
                directory,
                proc_fds,
                input_id: (st.st_dev, st.st_ino),
                prefix: prefix.to_vec(),
                leaf_offset: offset,
            }),
        ))
    }

    fn leaf(&self, name: &[u8]) -> Result<alloc::ffi::CString, String> {
        let suffix = name
            .strip_prefix(self.prefix.as_slice())
            .ok_or("invalid split prefix")?;
        if suffix.is_empty() || suffix.contains(&b'/') {
            return Err("invalid split suffix".into());
        }
        path(&name[self.leaf_offset..])
    }
    pub fn remove(&self, name: &[u8], id: (u64, u64)) -> Result<(), String> {
        let leaf = self.leaf(name)?;
        let fd = unsafe { libc::syscall(libc::SYS_openat, self.directory.0, leaf.as_ptr(), PIN) as i32 };
        if fd < 0 {
            return if errno() == libc::ENOENT {
                Ok(())
            } else {
                Err(failure("pin csplit cleanup target"))
            };
        }
        let fd = Fd(fd);
        let s = stat(fd.0)?;
        if (s.st_dev, s.st_ino) != id {
            return Err("csplit output replaced before cleanup".into());
        }
        if unsafe { libc::unlinkat(self.directory.0, leaf.as_ptr(), 0) } < 0 {
            return Err(failure("remove csplit output"));
        }
        Ok(())
    }
    pub fn open(&self, name: &[u8]) -> Result<Piece, String> {
        self.create(name, true)
    }

    /// Archive members are untrusted names. Never reopen a preexisting leaf.
    pub fn create_new(&self, name: &[u8]) -> Result<Piece, String> {
        self.create(name, false)
    }

    fn create(&self, name: &[u8], replace: bool) -> Result<Piece, String> {
        let leaf = self.leaf(name)?;
        let new = unsafe {
            libc::syscall(
                libc::SYS_openat,
                self.directory.0,
                leaf.as_ptr(),
                CREATE,
                0o666 as libc::c_uint,
            ) as i32
        };
        let fd = if new >= 0 {
            Fd(new)
        } else {
            if !replace {
                return Err(failure("create new output"));
            }
            if errno() != libc::EEXIST {
                return Err(failure("create split output"));
            }
            let raw = unsafe {
                libc::syscall(libc::SYS_openat, self.directory.0, leaf.as_ptr(), PIN) as i32
            };
            if raw < 0 {
                return Err(failure("pin split output"));
            }
            let pin = Fd(raw);
            let st = stat(pin.0)?;
            if st.st_mode & libc::S_IFMT != libc::S_IFREG
                || st.st_nlink != 1
                || (st.st_dev, st.st_ino) == self.input_id
            {
                return Err(
                    "split output is special, multiply linked, or aliases the input".into(),
                );
            }
            let number = path(format!("{}", pin.0).as_bytes())?;
            let raw = unsafe {
                libc::syscall(libc::SYS_openat, self.proc_fds.0, number.as_ptr(), REOPEN) as i32
            };
            if raw < 0 {
                return Err(failure("open pinned split output"));
            }
            let output = Fd(raw);
            if unsafe { libc::ftruncate(output.0, 0) } != 0 {
                return Err(failure("truncate split output"));
            }
            output
        };
        Ok(Piece(fd))
    }
}
impl Piece {
    pub fn identity(&self) -> Result<(u64, u64), String> {
        let s = stat(self.0.0)?;
        Ok((s.st_dev, s.st_ino))
    }
    pub fn write(&self, data: &[u8]) -> Result<(), String> {
        write_all(self.0.0, data).map_err(|e| format!("write split output: Linux errno {e}"))
    }
    pub fn finish(self) -> Result<(), String> {
        let raw = self.0.0;
        core::mem::forget(self);
        if unsafe { libc::close(raw) } != 0 {
            return Err(failure("close split output"));
        }
        Ok(())
    }
}
