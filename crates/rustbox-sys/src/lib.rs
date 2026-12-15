//! Linux descriptors shared by the two generators. Paths retain their Unix bytes.
#![no_std]
extern crate alloc;
pub mod bootroot;
pub mod metadata;
pub mod paths;
pub mod primitives;
pub mod rewrite;
mod sandbox;
pub mod stream;
pub mod workers;
use alloc::{ffi::CString, format, string::String, vec::Vec};
use core::mem::MaybeUninit;
use libc::{c_int, close, fstat, open, read, write};

pub const VERSION: &[u8] = concat!("Rustbox ", env!("CARGO_PKG_VERSION"), "\n").as_bytes();

fn errno() -> c_int {
    unsafe { *libc::__errno_location() }
}
fn failure(op: &str) -> String {
    format!("{op}: Linux errno {}", errno())
}
fn path(s: &[u8]) -> Result<CString, String> {
    CString::new(s).map_err(|_| "NUL in file name".into())
}

#[derive(Clone, Copy)]
pub enum Startup {
    Ordinary,
    InheritCpu,
    Execute,
    Ownership,
    Signal,
    DeviceNode,
    Module,
    ChangeRoot,
    BootRoot,
    SwitchUser,
    Hostname,
    Mount,
    Niceness,
    Priority,
    KernelLog,
    Network,
    FileCaps,
    Dhcp,
    Clock,
}

pub fn init() -> Result<(), String> {
    init_for(Startup::Ordinary)
}

pub fn init_for(operation: Startup) -> Result<(), String> {
    init_args(operation, &[])
}
pub fn init_args(operation: Startup, args: &[&[u8]]) -> Result<(), String> {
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
    // Command wrappers pass caller-owned descriptors (including Make's jobserver)
    // through exec. Keep the descriptor boundary for a change of root.
    if !matches!(operation, Startup::Execute | Startup::Niceness) {
        close_extra_fds(if matches!(operation, Startup::Ordinary | Startup::InheritCpu) { args } else { &[] })?;
    }
    sandbox::limit_caps(operation)?;
    if !matches!(operation, Startup::Execute | Startup::Niceness | Startup::ChangeRoot | Startup::BootRoot | Startup::SwitchUser) {
        limit_resources(operation)?;
    }
    init_stdio(operation)
}
fn close_extra_fds(args: &[&[u8]]) -> Result<(), String> {
    // Preserve only explicitly named inherited pipe inputs for Bash <(...).
    let mut pipes = args.iter().filter_map(|name| {
        let digits = name.strip_prefix(b"/dev/fd/")?;
        let fd = core::str::from_utf8(digits).ok()?.parse::<i32>().ok()?;
        (fd >= 3 && stat_raw(fd).ok()?.st_mode & libc::S_IFMT == libc::S_IFIFO).then_some(fd as u32)
    }).collect::<Vec<_>>();
    pipes.sort_unstable();
    pipes.dedup();
    let mut first = 3;
    for last in pipes.into_iter().chain(core::iter::once(u32::MAX)) {
        if first < last && unsafe { libc::syscall(libc::SYS_close_range, first, last - 1, 0u32) } != 0 {
            return Err(failure("close_range"));
        }
        first = last.saturating_add(1);
    }
    Ok(())
}
fn limit_resources(operation: Startup) -> Result<(), String> {
    for (resource, bound) in [
        (libc::RLIMIT_AS, 8 * 1024 * 1024 * 1024),
        (libc::RLIMIT_CPU, 120),
    ] {
        // Large archive streams and GCC's AWK generators can exceed 120s.
        // Preserve the caller's soft and hard CPU budgets for those jobs.
        if resource == libc::RLIMIT_CPU && matches!(operation, Startup::InheritCpu) {
            continue;
        }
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
    Ok(())
}
fn init_stdio(operation: Startup) -> Result<(), String> {
    for fd in 0..3 {
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            let n = unsafe {
                open(
                    c"/dev/null".as_ptr(),
                    // Reserve a closed stdout without silently accepting writes.
                    if fd == 1 && matches!(operation, Startup::Execute) {
                        libc::O_PATH | libc::O_CLOEXEC
                    } else if fd == 0 {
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
    stat_raw(fd).map_err(|e| format!("fstat: Linux errno {e}"))
}
fn stat_raw(fd: c_int) -> Result<libc::stat, i32> {
    // Start with defined storage across the uninstrumented libc boundary.
    let mut st = MaybeUninit::zeroed();
    if unsafe { fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(errno());
    }
    Ok(unsafe { st.assume_init() })
}
pub fn write_fd(fd: c_int, bytes: &[u8]) -> Result<(), String> {
    write_all(fd, bytes).map_err(|e| format!("write: Linux errno {e}"))
}
fn write_all(fd: c_int, mut bytes: &[u8]) -> Result<(), i32> {
    while !bytes.is_empty() {
        let n = unsafe { write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            return Err(if n == 0 { libc::EIO } else { errno() });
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
    Ok(read_source(name, &[], 4 * 1024 * 1024 * 1024, "ELF exceeds 4 GiB")?.bytes)
}

fn read_source(
    name: &[u8],
    outputs: &[&[u8]],
    limit: usize,
    too_large: &str,
) -> Result<Source, String> {
    let owned = input_fd(name)?;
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
    sandbox::confine(&dirs, None, None)?;
    let data = read_bytes(fd, limit, too_large, &st)?;
    Ok(Source {
        bytes: data,
        _input: owned,
        dirs,
        names,
        id: (st.st_dev as u64, st.st_ino as u64),
    })
}

fn input_fd(name: &[u8]) -> Result<Option<Fd>, String> {
    if name == b"-" {
        return Ok(None);
    }
    let n = unsafe { open(path(name)?.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if n < 0 {
        Err(failure("open input"))
    } else {
        Ok(Some(Fd(n)))
    }
}

pub fn each_elf(
    paths: &[&[u8]],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let files = paths
        .iter()
        .map(|p| input_fd(p))
        .collect::<Result<Vec<_>, _>>()?;
    sandbox::confine(&[], None, None)?;
    for (name, owned) in paths.iter().zip(files) {
        let fd = owned.as_ref().map_or(0, |f| f.0);
        visit(
            name,
            &read_bytes(fd, 4 << 30, "ELF exceeds 4 GiB", &stat(fd)?)?,
        )?;
    }
    Ok(())
}

fn pin_directory(name: &[u8]) -> Result<Fd, String> {
    let fd = unsafe {
        open(
            path(name)?.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(failure("pin archive directory"))
    } else {
        Ok(Fd(fd))
    }
}

pub fn rooted_input(name: &[u8], root: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let root = pin_directory(root)?;
    sandbox::confine(&[], None, Some(&root))?;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path(name)?.as_ptr(),
            INPUT_FLAGS,
            0,
        ) as i32
    };
    if fd < 0 {
        return Err(failure("open rooted archive"));
    }
    let fd = Fd(fd);
    read_bytes(fd.0, limit, "archive exceeds input limit", &stat(fd.0)?)
}

fn read_bytes(fd: i32, limit: usize, too_large: &str, st: &libc::stat) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    let is_reg = st.st_mode & libc::S_IFMT == libc::S_IFREG;
    if is_reg {
        let size = usize::try_from(st.st_size).map_err(|_| too_large)?;
        if size > limit {
            return Err(too_large.into());
        }
        data.try_reserve_exact(size.saturating_add(1))
            .map_err(|_| "input exceeds memory budget")?;
    }
    loop {
        let rem = limit - data.len();
        let spare = data.spare_capacity_mut();
        if spare.is_empty() {
            let chunk = if rem == 0 { 1 } else { rem.min(16384) };
            if rem == 0 {
                let mut probe = 0u8;
                let n = unsafe { read(fd, (&raw mut probe).cast(), 1) };
                if n < 0 && errno() == libc::EINTR {
                    continue;
                }
                if n < 0 {
                    return Err(failure("read input"));
                }
                if n == 0 {
                    break;
                }
                return Err(too_large.into());
            }
            data.try_reserve(chunk)
                .map_err(|_| "input exceeds memory budget")?;
            continue;
        }
        let cap = spare.len().min(rem.saturating_add(1));
        let n = unsafe { read(fd, spare.as_mut_ptr().cast(), cap) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n < 0 {
            return Err(failure("read input"));
        }
        if n == 0 {
            break;
        }
        let new_len = data.len() + n as usize;
        if new_len > limit {
            return Err(too_large.into());
        }
        // SAFETY: `read` initialized `n` bytes starting at `spare.as_mut_ptr()`.
        unsafe { data.set_len(new_len) };
    }
    Ok(data)
}
const OUTPUT_FLAGS: i32 = libc::O_WRONLY
    | libc::O_CREAT
    | libc::O_NOFOLLOW
    | libc::O_NONBLOCK
    | libc::O_NOCTTY
    | libc::O_CLOEXEC;
const INPUT_FLAGS: i32 = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
const ARCHIVE_FLAGS: i32 =
    libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
const ARCHIVE_CREATE_FLAGS: i32 = ARCHIVE_FLAGS | libc::O_CREAT | libc::O_EXCL;

pub struct ArchiveFile {
    pub bytes: Vec<u8>,
    pub size: u64,
}

pub struct ArchiveSession {
    dir: Fd,
    proc_fds: Fd,
    parent: Vec<u8>,
    build_root: Option<Vec<u8>>,
    output: Fd,
    existed: bool,
}

/// Pin the archive directory before allowing any input path lookup.
pub fn archive_session(output: &[u8], build_root: Option<&[u8]>) -> Result<ArchiveSession, String> {
    let (parent, base) = match output.iter().rposition(|&b| b == b'/') {
        Some(i) => (&output[..=i], &output[i + 1..]),
        None => (b".".as_slice(), output),
    };
    if base.is_empty()
        || base == b"."
        || base == b".."
        || parent.split(|&b| b == b'/').any(|part| part == b"..")
    {
        return Err("invalid archive filename".into());
    }
    let fd = unsafe {
        open(
            path(parent)?.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(failure("pin archive directory"));
    }
    let dir = Fd(fd);
    lock_directory(&dir)?;
    let name = path(base)?;
    let proc_fd = unsafe {
        open(
            c"/proc/self/fd".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if proc_fd < 0 {
        return Err(failure("pin process fd directory"));
    }
    let proc_fds = Fd(proc_fd);
    let root = build_root.map(pin_directory).transpose()?;
    sandbox::confine(core::slice::from_ref(&dir), Some(&proc_fds), root.as_ref())?;
    let mut parent = fd_path(&proc_fds, &dir)?;
    if !parent.ends_with(b"/") {
        parent.push(b'/');
    }
    let build_root = root
        .as_ref()
        .map(|fd| fd_path(&proc_fds, fd))
        .transpose()?
        .map(|mut p| {
            if !p.ends_with(b"/") {
                p.push(b'/');
            }
            p
        });
    if build_root.as_ref().is_some_and(|p| !parent.starts_with(p)) {
        return Err("archive output is outside the build root".into());
    }
    let (output, existed) = loop {
        let existing = unsafe {
            libc::syscall(libc::SYS_openat, dir.0, name.as_ptr(), ARCHIVE_FLAGS, 0) as i32
        };
        if existing >= 0 {
            break (existing, true);
        }
        if errno() != libc::ENOENT {
            return Err(failure("open archive output"));
        }
        let created = unsafe {
            libc::syscall(
                libc::SYS_openat,
                dir.0,
                name.as_ptr(),
                ARCHIVE_CREATE_FLAGS,
                0o666 as libc::mode_t,
            ) as i32
        };
        if created >= 0 {
            break (created, false);
        }
        if errno() != libc::EEXIST {
            return Err(failure("create archive output"));
        }
    };
    let output = Fd(output);
    if stat(output.0)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err("archive output must be a regular file".into());
    }
    loop {
        if unsafe { libc::flock(output.0, libc::LOCK_EX) } == 0 {
            break;
        }
        if errno() != libc::EINTR {
            return Err(failure("lock archive output"));
        }
    }
    Ok(ArchiveSession {
        dir,
        proc_fds,
        parent,
        build_root,
        output,
        existed,
    })
}

pub(crate) struct StackCStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackCStr<N> {
    #[inline]
    pub(crate) fn as_ptr(&self) -> *const libc::c_char {
        self.buf.as_ptr().cast()
    }
    #[inline]
    pub(crate) fn as_bytes_no_nul(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

pub(crate) fn fd_num_cstr(fd: i32) -> StackCStr<16> {
    let mut buf = [0u8; 16];
    let mut pos = 0usize;
    let mut val = if fd < 0 {
        buf[0] = b'-';
        pos = 1;
        fd.unsigned_abs()
    } else {
        fd as u32
    };
    let mut digits = [0u8; 10];
    let mut dpos = 10usize;
    if val == 0 {
        dpos -= 1;
        digits[dpos] = b'0';
    } else {
        while val != 0 {
            dpos -= 1;
            digits[dpos] = b'0' + (val % 10) as u8;
            val /= 10;
        }
    }
    let dlen = 10 - dpos;
    buf[pos..pos + dlen].copy_from_slice(&digits[dpos..]);
    pos += dlen;
    buf[pos] = 0;
    StackCStr { buf, len: pos }
}

pub(crate) fn proc_fd_cstr(fd: i32) -> StackCStr<32> {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    let mut buf = [0u8; 32];
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let num = fd_num_cstr(fd);
    let nb = num.as_bytes_no_nul();
    let end = PREFIX.len() + nb.len();
    buf[PREFIX.len()..end].copy_from_slice(nb);
    buf[end] = 0;
    StackCStr { buf, len: end }
}

fn fd_path(proc_fds: &Fd, file: &Fd) -> Result<Vec<u8>, String> {
    let name = fd_num_cstr(file.0);
    let mut buf = alloc::vec![0; libc::PATH_MAX as usize];
    // readlinkat writes at most buf.len() initialized bytes, without a terminator.
    let len = unsafe {
        libc::readlinkat(
            proc_fds.0,
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if len < 0 {
        return Err(failure("resolve archive file descriptor"));
    }
    if len as usize == buf.len() {
        return Err("archive member path too long".into());
    }
    buf.truncate(len as usize);
    Ok(buf)
}

impl ArchiveSession {
    pub fn read_operand(&self, name: &[u8], limit: usize) -> Result<ArchiveFile, String> {
        let fd = self.open_input(name, libc::AT_FDCWD)?;
        self.read_open(fd.0, limit)
    }
    pub fn read(&self, name: &[u8], limit: usize) -> Result<(Vec<u8>, ArchiveFile), String> {
        let (fd, stored) = self.thin_input(name, libc::AT_FDCWD)?;
        Ok((stored, self.read_open(fd.0, limit)?))
    }

    pub fn operand_name(&self, name: &[u8]) -> Result<Vec<u8>, String> {
        self.thin_input(name, libc::AT_FDCWD)
            .map(|(_, stored)| stored)
    }

    fn thin_input(&self, name: &[u8], at: i32) -> Result<(Fd, Vec<u8>), String> {
        if self.build_root.is_none() && name.split(|&b| b == b'/').any(|p| p == b"..") {
            return Err("ar: parent paths are forbidden in thin archives".into());
        }
        let fd = self.open_input(name, at)?;
        let resolved = fd_path(&self.proc_fds, &fd)?;
        let stored = self.member_name(&resolved, name.starts_with(b"/"))?;
        Ok((fd, stored))
    }

    fn member_name(&self, resolved: &[u8], absolute: bool) -> Result<Vec<u8>, String> {
        if let Some(name) = resolved.strip_prefix(self.parent.as_slice()) {
            return Ok(if absolute { resolved } else { name }.to_vec());
        }
        let root = self
            .build_root
            .as_ref()
            .ok_or("ar: member is outside the archive directory")?;
        let mut target = resolved
            .strip_prefix(root.as_slice())
            .ok_or("ar: member is outside the build root")?;
        if absolute {
            return Ok(resolved.to_vec());
        }
        let mut result = Vec::new();
        for part in self.parent[root.len()..]
            .split(|&b| b == b'/')
            .filter(|p| !p.is_empty())
        {
            if result.is_empty()
                && target.starts_with(part)
                && target.get(part.len()) == Some(&b'/')
            {
                target = &target[part.len() + 1..];
            } else {
                result.extend_from_slice(b"../");
            }
        }
        result.extend_from_slice(target);
        Ok(result)
    }

    pub fn nested_name(&self, archive: &[u8], member: &[u8]) -> Result<Vec<u8>, String> {
        let mut path = Vec::new();
        if !member.starts_with(b"/") {
            let end = archive
                .iter()
                .rposition(|&b| b == b'/')
                .map_or(0, |i| i + 1);
            path.extend_from_slice(&archive[..end]);
        }
        path.extend_from_slice(member);
        self.thin_input(&path, self.dir.0).map(|(_, stored)| stored)
    }

    pub fn existing(&self, limit: usize) -> Result<Option<ArchiveFile>, String> {
        if !self.existed {
            return Ok(None);
        }
        if unsafe { libc::lseek(self.output.0, 0, libc::SEEK_SET) } < 0 {
            return Err(failure("seek archive input"));
        }
        self.read_open(self.output.0, limit).map(Some)
    }

    pub fn read_member(&self, name: &[u8], limit: usize) -> Result<ArchiveFile, String> {
        let (fd, _) = self.thin_input(name, self.dir.0)?;
        self.read_open(fd.0, limit)
    }

    fn open_input(&self, name: &[u8], at: i32) -> Result<Fd, String> {
        let fd = unsafe {
            libc::syscall(libc::SYS_openat, at, path(name)?.as_ptr(), INPUT_FLAGS, 0) as i32
        };
        if fd < 0 {
            return Err(failure("open archive input"));
        }
        Ok(Fd(fd))
    }

    fn read_open(&self, fd: i32, limit: usize) -> Result<ArchiveFile, String> {
        let st = stat(fd)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err("archive input must be a regular file".into());
        }
        let bytes = read_bytes(fd, limit, "archive input exceeds size limit", &st)?;
        Ok(ArchiveFile {
            bytes,
            size: st.st_size as u64,
        })
    }

    pub fn write(self, chunks: Vec<Vec<u8>>) -> Result<(), String> {
        if unsafe { libc::ftruncate(self.output.0, 0) } != 0 {
            return Err(failure("truncate archive output"));
        }
        if unsafe { libc::lseek(self.output.0, 0, libc::SEEK_SET) } < 0 {
            return Err(failure("seek archive output"));
        }
        let mut idx = 0usize;
        let mut off = 0usize;
        let mut iov = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; 256];
        while idx < chunks.len() {
            while idx < chunks.len() && off >= chunks[idx].len() {
                idx += 1;
                off = 0;
            }
            if idx >= chunks.len() {
                break;
            }
            let mut count = 0usize;
            let mut cur = idx;
            let mut cur_off = off;
            while cur < chunks.len() && count < iov.len() {
                let slice = &chunks[cur][cur_off..];
                cur += 1;
                cur_off = 0;
                if !slice.is_empty() {
                    iov[count] = libc::iovec {
                        iov_base: slice.as_ptr().cast_mut().cast(),
                        iov_len: slice.len(),
                    };
                    count += 1;
                }
            }
            if count == 0 {
                break;
            }
            let n = unsafe { libc::writev(self.output.0, iov.as_ptr(), count as libc::c_int) };
            if n < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(failure("write archive output"));
            }
            if n == 0 {
                return Err("short write to archive output".into());
            }
            let mut rem = n as usize;
            while rem > 0 && idx < chunks.len() {
                let avail = chunks[idx].len() - off;
                if rem >= avail {
                    rem -= avail;
                    idx += 1;
                    off = 0;
                } else {
                    off += rem;
                    rem = 0;
                }
            }
        }
        let fd = self.output.0;
        core::mem::forget(self.output);
        if unsafe { close(fd) } != 0 {
            return Err(failure("close archive output"));
        }
        Ok(())
    }
}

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

fn lock_directory(dir: &Fd) -> Result<(), String> {
    loop {
        if unsafe { libc::flock(dir.0, libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        if errno() != libc::EINTR {
            return Err(failure("lock output directory"));
        }
    }
}

pub fn unix_time() -> Result<u64, String> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } != 0 {
        return Err(failure("clock_gettime"));
    }
    u64::try_from(ts.tv_sec).map_err(|_| "negative archive timestamp".into())
}

/// Clear this particular buffer before releasing it.
pub fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        unsafe { core::ptr::write_volatile(byte, 0) }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Pure numeric functions and caller-owned PRNG state from the Linux musl runtime.
pub mod math {
    // SAFETY: the functions accept all binary64 inputs. rand_r only updates
    // the supplied unsigned int, with no retained pointer or shared state.
    unsafe extern "C" {
        pub safe fn atan2(y: f64, x: f64) -> f64;
        pub safe fn cos(x: f64) -> f64;
        pub safe fn sin(x: f64) -> f64;
        pub safe fn exp(x: f64) -> f64;
        pub safe fn log(x: f64) -> f64;
        pub safe fn sqrt(x: f64) -> f64;
        pub safe fn rand_r(state: &mut u32) -> i32;
    }
}
