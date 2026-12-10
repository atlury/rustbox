//! Linux descriptors shared by the two generators. Paths retain their Unix bytes.
#![no_std]
extern crate alloc;
mod sandbox;
use alloc::{ffi::CString, format, string::String, vec::Vec};
use core::mem::MaybeUninit;
use libc::{c_int, close, fstat, open, read, write};

fn errno() -> c_int {
    unsafe { *libc::__errno_location() }
}
fn failure(op: &str) -> String {
    format!("{op}: Linux errno {}", errno())
}
fn path(s: &[u8]) -> Result<CString, String> {
    CString::new(s).map_err(|_| "NUL in file name".into())
}

pub fn init() -> Result<(), String> {
    // Reject a secure exec or differing real, effective, or saved credentials.
    let (mut r, mut e, mut s) = (0, 0, 0);
    if unsafe { libc::getauxval(libc::AT_SECURE) } != 0
        || unsafe { libc::getresuid(&mut r, &mut e, &mut s) } != 0
        || r != e
        || e != s
        || unsafe { libc::getresgid(&mut r, &mut e, &mut s) } != 0
        || r != e
        || e != s
    {
        return Err("refusing elevated invocation".into());
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(failure("no_new_privs"));
    }
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } != 0 {
        return Err(failure("close_range"));
    }
    sandbox::drop_caps()?;
    // Bound grammar expansion and table construction, including dependencies.
    for (resource, bound) in [
        (libc::RLIMIT_AS, 512 * 1024 * 1024),
        (libc::RLIMIT_CPU, 120),
    ] {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut limit) } != 0 {
            return Err(failure("getrlimit"));
        }
        limit.rlim_cur = limit.rlim_cur.min(bound);
        limit.rlim_max = limit.rlim_max.min(bound);
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(failure("setrlimit"));
        }
    }
    for fd in 0..3 {
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            let n = unsafe {
                open(
                    c"/dev/null".as_ptr(),
                    if fd == 0 {
                        libc::O_RDONLY
                    } else {
                        libc::O_WRONLY
                    },
                )
            };
            if n != fd {
                return Err(failure("initialize standard descriptors"));
            }
        }
    }
    Ok(())
}
struct Fd(c_int);
impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { close(self.0) };
    }
}
fn stat(fd: c_int) -> Result<libc::stat, String> {
    let mut st = MaybeUninit::uninit();
    if unsafe { fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(failure("fstat"));
    }
    Ok(unsafe { st.assume_init() })
}
pub fn write_fd(fd: c_int, mut bytes: &[u8]) -> Result<(), String> {
    while !bytes.is_empty() {
        let n = unsafe { write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            return Err(failure("write"));
        }
        bytes = &bytes[n as usize..];
    }
    Ok(())
}
pub struct Source {
    pub bytes: Vec<u8>,
    _input: Option<Fd>,
    dirs: Vec<Fd>,
    names: Vec<CString>,
    id: (u64, u64),
}
pub fn source(name: &[u8], outputs: &[&[u8]]) -> Result<Source, String> {
    read_source(name, outputs, 64 * 1024 * 1024, "grammar exceeds 64 MiB")
}

pub fn elf_input(name: &[u8]) -> Result<Vec<u8>, String> {
    Ok(read_source(name, &[], 256 * 1024 * 1024, "ELF exceeds 256 MiB")?.bytes)
}

fn read_source(
    name: &[u8],
    outputs: &[&[u8]],
    limit: usize,
    too_large: &str,
) -> Result<Source, String> {
    let owned = if name == b"-" {
        None
    } else {
        let n = unsafe { open(path(name)?.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if n < 0 {
            return Err(failure("open input"));
        }
        Some(Fd(n))
    };
    let mut dirs = Vec::new();
    let mut names = Vec::new();
    for &output in outputs {
        let (parent, base) = match output.iter().rposition(|&b| b == b'/') {
            Some(i) => (&output[..=i], &output[i + 1..]),
            None => (b".".as_slice(), output),
        };
        if base.is_empty() || base == b"." || base == b".." {
            return Err("invalid output filename".into());
        }
        names.push(path(base)?);
        let dir = unsafe {
            open(
                path(parent)?.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir < 0 {
            return Err(failure("pin output directory"));
        }
        dirs.push(Fd(dir));
    }
    let fd = owned.as_ref().map_or(0, |f| f.0);
    let st = stat(fd)?;
    sandbox::confine(&dirs)?;
    let mut data = Vec::new();
    if owned.is_some() && st.st_mode & libc::S_IFMT == libc::S_IFREG {
        let size = usize::try_from(st.st_size).map_err(|_| too_large)?;
        if size > limit {
            return Err(too_large.into());
        }
        data.try_reserve_exact(size)
            .map_err(|_| "input exceeds memory budget")?;
    }
    let mut buf = [0u8; 16384];
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n < 0 {
            return Err(failure("read input"));
        }
        if n == 0 {
            break;
        }
        if data.len() + n as usize > limit {
            return Err(too_large.into());
        }
        data.try_reserve(n as usize)
            .map_err(|_| "input exceeds memory budget")?;
        data.extend_from_slice(&buf[..n as usize]);
    }
    Ok(Source {
        bytes: data,
        _input: owned,
        dirs,
        names,
        id: (st.st_dev as u64, st.st_ino as u64),
    })
}
const OUTPUT_FLAGS: i32 = libc::O_WRONLY
    | libc::O_CREAT
    | libc::O_NOFOLLOW
    | libc::O_NONBLOCK
    | libc::O_NOCTTY
    | libc::O_CLOEXEC;

/// Input and directory descriptors stay pinned until the last write.
pub fn outputs(src: Source, files: &[&[u8]]) -> Result<(), String> {
    if files.len() != src.names.len() {
        return Err("output count mismatch".into());
    }
    let mut descriptors = Vec::new();

    for (name, dir) in src.names.iter().zip(&src.dirs) {
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat,
                dir.0,
                name.as_ptr(),
                OUTPUT_FLAGS,
                0o666 as libc::mode_t,
            ) as i32
        };
        if fd < 0 {
            return Err(failure("open output"));
        }
        let fd = Fd(fd);
        let st = stat(fd.0)?;
        let (dev, ino, mode) = (st.st_dev as u64, st.st_ino as u64, st.st_mode as u32);
        if mode & libc::S_IFMT != libc::S_IFREG || (dev, ino) == src.id {
            return Err("output must be a distinct regular file".into());
        }
        let data = files[descriptors.len()];
        descriptors.push(((dev, ino), fd, data))
    }
    // Every generator acquires its whole set in the same device/inode order.
    descriptors.sort_unstable_by_key(|d| d.0);
    if descriptors.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("outputs refer to the same file".into());
    }
    for (_, fd, _) in &descriptors {
        loop {
            if unsafe { libc::flock(fd.0, libc::LOCK_EX) } == 0 {
                break;
            }
            if errno() != libc::EINTR {
                return Err(failure("flock"));
            }
        }
    }
    for (_, fd, data) in &descriptors {
        if unsafe { libc::ftruncate(fd.0, 0) } < 0 {
            return Err(failure("truncate output"));
        }
        write_fd(fd.0, data)?;
    }
    for (_, fd, _) in descriptors {
        let n = fd.0;
        core::mem::forget(fd);
        if unsafe { close(n) } != 0 {
            return Err(failure("close output"));
        }
    }
    Ok(())
}
