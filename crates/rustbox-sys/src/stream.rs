//! Read-only input operands for sed and grep. Pin permissions without connecting to FIFOs.
//! Each actual open happens on demand under Landlock and seccomp.
use super::{Fd, errno, failure, path, sandbox, stat};
use alloc::{ffi::CString, string::String, vec::Vec};

pub struct Operand(Result<Option<CString>, String>);
pub struct Reader(Option<Fd>);

pub struct BuildRoot(Fd);

pub fn confine(names: &[&[u8]]) -> Result<Vec<Operand>, String> {
    confine_with_root(names, None).map(|(operands, _)| operands)
}

pub fn confine_with_root(
    names: &[&[u8]],
    root: Option<&[u8]>,
) -> Result<(Vec<Operand>, Option<BuildRoot>), String> {
    let root = root.map(super::pin_directory).transpose()?;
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
                let st = stat(fd.0)?;
                match st.st_mode & libc::S_IFMT {
                    libc::S_IFREG => {}
                    libc::S_IFCHR if st.st_rdev == libc::makedev(1, 3) => {}
                    libc::S_IFIFO => {
                        // Landlock path rules cannot name an anonymous pipe. Only
                        // the inherited stdin pipe already has read authority.
                        if fd.0 != 0
                            && stat(0).is_ok_and(|stdin| {
                                (stdin.st_dev, stdin.st_ino) == (st.st_dev, st.st_ino)
                            })
                        {
                            let mut fs = core::mem::MaybeUninit::uninit();
                            if unsafe { libc::fstatfs(fd.0, fs.as_mut_ptr()) } != 0 {
                                return Err(failure("inspect input filesystem"));
                            }
                            const PIPEFS_MAGIC: libc::c_long = 0x50495045;
                            if unsafe { fs.assume_init() }.f_type as libc::c_long == PIPEFS_MAGIC {
                                return Ok(None);
                            }
                        }
                    }
                    _ => return Err("expected a regular file, FIFO or null device".into()),
                }
                pins.push(fd);
                Ok(Some(name))
            })())
        })
        .collect();
    sandbox::for_streams(&pins, root.as_ref())?;
    Ok((operands, root.map(BuildRoot)))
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

impl BuildRoot {
    pub fn open(&self, name: &[u8]) -> Result<Reader, String> {
        rooted_reader(&self.0, name)?.ok_or_else(|| "pin build input: Linux errno 2".into())
    }
}

pub(super) fn rooted_reader(dir: &Fd, name: &[u8]) -> Result<Option<Reader>, String> {
    // Pin without opening a device or FIFO. Resolve the entire lookup under
    // the selected root even when a directory is concurrently renamed.
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.0,
            path(name)?.as_ptr(),
            &how,
            core::mem::size_of_val(&how),
        )
    };
    if raw < 0 {
        if errno() == libc::ENOENT {
            return Ok(None);
        }
        return Err(failure("pin build input"));
    }
    let pin = Fd(raw as i32);
    if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err("expected a regular build input".into());
    }
    // Reopen the verified inode while its descriptor is still owned.
    Operand(Ok(Some(path(
        alloc::format!("/proc/self/fd/{}", pin.0).as_bytes(),
    )?)))
    .open()
    .map(Some)
}
