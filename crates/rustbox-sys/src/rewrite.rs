//! Atomic publication of an ELF or archive transform in its pinned output directory.
use super::*;
use alloc::ffi::CString;

pub struct MemberReader<'a>(&'a Fd);
impl MemberReader<'_> {
    pub fn read(&self, name: &[u8]) -> Result<Vec<u8>, String> {
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat,
                self.0.0,
                path(name)?.as_ptr(),
                INPUT_FLAGS,
                0,
            ) as i32
        };
        if fd < 0 {
            return Err(failure("open thin member"));
        }
        let fd = Fd(fd);
        regular_bytes(&fd)
    }
}

fn regular_bytes(fd: &Fd) -> Result<Vec<u8>, String> {
    let st = stat(fd.0)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err("expected a regular file".into());
    }
    read_bytes(fd.0, 4 << 30, "input exceeds 4 GiB", &st)
}

struct Temporary<'a> {
    dir: &'a Fd,
    name: CString,
    published: bool,
}
impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        unsafe {
            libc::unlinkat(self.dir.0, self.name.as_ptr(), 0);
        }
    }
}

pub fn file(
    input: &[u8],
    output: &[u8],
    thin_members: bool,
    transform: impl FnOnce(&[u8], &MemberReader<'_>) -> Result<(Vec<u8>, bool), String>,
) -> Result<(), String> {
    let (parent, base) = match output.iter().rposition(|&b| b == b'/') {
        Some(i) => (&output[..=i], &output[i + 1..]),
        None => (&b"."[..], output),
    };
    if base.is_empty() || matches!(base, b"." | b"..") {
        return Err("invalid output name".into());
    }
    let base = path(base)?;
    let dir_fd = unsafe {
        open(
            path(parent)?.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(failure("pin output directory"));
    }
    let dir = Fd(dir_fd);
    // Serialize cooperating replacements before opening the source inode.
    lock_directory(&dir)?;
    let fd = unsafe { open(path(input)?.as_ptr(), INPUT_FLAGS) };
    if fd < 0 {
        return Err(failure("open input"));
    }
    let source = Fd(fd);
    let out = unsafe {
        libc::openat(
            dir.0,
            base.as_ptr(),
            libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    let existing = if out >= 0 {
        Some(Fd(out))
    } else if errno() == libc::ENOENT {
        None
    } else {
        return Err(failure("open existing output"));
    };
    let existing_mode = if let Some(fd) = &existing {
        let st = stat(fd.0)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG
            || st.st_nlink != 1
            || st.st_mode & 0o7000 != 0
        {
            return Err("cannot atomically replace this output inode".into());
        }
        let attrs = unsafe { libc::flistxattr(fd.0, core::ptr::null_mut(), 0) };
        if attrs < 0 && errno() != libc::EOPNOTSUPP {
            return Err(failure("list output extended attributes"));
        }
        if attrs > 0 {
            return Err("cannot preserve output extended attributes".into());
        }
        Some(st.st_mode & 0o777)
    } else {
        None
    };
    // Each transform runs in a single-threaded CLI process, before confinement.
    let mask = unsafe { libc::umask(0o777) };
    unsafe {
        libc::umask(mask);
    }
    let mut random = 0u64;
    if unsafe { libc::getrandom((&raw mut random).cast(), size_of::<u64>(), 0) } != 8 {
        return Err(failure("temporary filename"));
    }
    let name = path(format!(".rustbox-{random:016x}").as_bytes())?;
    let tmp = unsafe {
        libc::openat(
            dir.0,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if tmp < 0 {
        return Err(failure("create temporary output"));
    }
    let tmp = Fd(tmp);
    let mut temporary = Temporary {
        dir: &dir,
        name,
        published: false,
    };
    if let Some(fd) = existing {
        let st = stat(fd.0)?;
        let ts = stat(tmp.0)?;
        if (ts.st_uid, ts.st_gid) != (st.st_uid, st.st_gid)
            && unsafe { libc::fchown(tmp.0, st.st_uid, st.st_gid) } != 0
        {
            return Err(failure("preserve output ownership"));
        }
    }
    // Apply access bits only after writing. A private temp may contain sensitive input.
    sandbox::for_rewrite(&dir, thin_members.then_some(&dir), tmp.0)?;
    let (bytes, executable) = transform(&regular_bytes(&source)?, &MemberReader(&dir))?;
    write_fd(tmp.0, &bytes)?;
    let mode = existing_mode.unwrap_or((if executable { 0o777 } else { 0o666 }) & !mask);
    if unsafe { libc::fchmod(tmp.0, mode) } != 0 {
        return Err(failure("set output mode"));
    }
    let fd = tmp.0;
    core::mem::forget(tmp);
    if unsafe { close(fd) } != 0 {
        return Err(failure("close temporary output"));
    }
    if unsafe {
        libc::syscall(
            libc::SYS_renameat,
            dir.0,
            temporary.name.as_ptr(),
            dir.0,
            base.as_ptr(),
        )
    } != 0
    {
        return Err(failure("publish output"));
    }
    temporary.published = true;
    Ok(())
}

/// Each file gets its own irreversible Landlock/seccomp scope. The parent performs no file I/O.
pub fn each(
    files: &[&[u8]],
    operation: impl Fn(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    if let [file] = files {
        return operation(file);
    }
    let mut failed = false;
    for file in files {
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(failure("fork"));
        }
        if pid == 0 {
            let status = match operation(file) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = write_fd(2, e.as_bytes());
                    let _ = write_fd(2, b"\n");
                    1
                }
            };
            unsafe { libc::_exit(status) }
        }
        let mut status = 0;
        while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
            if errno() != libc::EINTR {
                return Err(failure("wait for file transform"));
            }
        }
        failed |= status != 0;
    }
    if failed {
        Err("one or more files failed".into())
    } else {
        Ok(())
    }
}
