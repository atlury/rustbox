//! Read-only input operands for sed. Pin permissions without connecting to FIFOs.
//! Each actual open happens on demand under Landlock and seccomp.
use super::{Fd, errno, failure, path, sandbox, stat};
use alloc::{ffi::CString, string::String, vec::Vec};

pub struct Operand(Result<Option<CString>, String>);
pub struct Reader(Option<Fd>);

pub fn confine(names: &[&[u8]]) -> Result<Vec<Operand>, String> {
    let mut pins = Vec::new();
    let operands = names
        .iter()
        .map(|&name| {
            Operand((|| {
                if name == b"-" {
                    return Ok(None);
                }
                let name = path(name)?;
                let raw = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
                if raw < 0 {
                    return Err(failure("pin input"));
                }
                let fd = Fd(raw);
                if !matches!(
                    stat(fd.0)?.st_mode & libc::S_IFMT,
                    libc::S_IFREG | libc::S_IFIFO
                ) {
                    return Err("expected a regular file or FIFO".into());
                }
                pins.push(fd);
                Ok(Some(name))
            })())
        })
        .collect();
    sandbox::for_streams(&pins)?;
    Ok(operands)
}
impl Operand {
    pub fn open(&self) -> Result<Reader, String> {
        let Some(path) = self.0.as_ref().map_err(Clone::clone)? else {
            return Ok(Reader(None));
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            Err(failure("open input"))
        } else {
            Ok(Reader(Some(Fd(fd as i32))))
        }
    }
}
impl Reader {
    pub fn read(&self, bytes: &mut [u8]) -> Result<usize, String> {
        loop {
            let n = unsafe {
                libc::read(
                    self.0.as_ref().map_or(0, |fd| fd.0),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            if errno() != libc::EINTR {
                return Err(failure("read"));
            }
        }
    }
    pub fn rewind_stdin(&self, unread: usize) {
        if self.0.is_none() && unread != 0 {
            // Pipes have no offset. Seekable stdin is shared with the parent.
            unsafe {
                libc::lseek(0, -(unread as i64), libc::SEEK_CUR);
            }
        }
    }
}
pub fn exit(status: i32) -> ! {
    unsafe { libc::_exit(status) }
}
