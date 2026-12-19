//! Atomic publication of an ELF or archive transform in its pinned output directory.
use super::*;
mod patch;
mod editor;
pub mod efi;
pub use editor::{Editor, generate};
pub use patch::{Change, patch_files};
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

fn output_name(output: &[u8]) -> Result<(&[u8], CString), String> {
    let (parent, base) = match output.iter().rposition(|&b| b == b'/') {
        Some(i) => (&output[..=i], &output[i + 1..]),
        None => (&b"."[..], output),
    };
    if base.is_empty() || matches!(base, b"." | b"..") {
        return Err("invalid output name".into());
    }
    Ok((parent, path(base)?))
}

fn locked_dir(at: i32, name: &core::ffi::CStr, lock: i32) -> Result<Fd, String> {
    let dir_fd = unsafe {
        libc::openat(
            at,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(failure("pin output directory"));
    }
    let dir = Fd(dir_fd);
    lock_directory(&dir, lock)?;
    Ok(dir)
}

fn replaceable_raw(fd: i32) -> Result<libc::stat, String> {
    let st = stat(fd)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink != 1 || st.st_mode & 0o7000 != 0 {
        return Err("cannot atomically replace this output inode".into());
    }
    let attrs = unsafe { libc::flistxattr(fd, core::ptr::null_mut(), 0) };
    if attrs < 0 && errno() != libc::EOPNOTSUPP {
        return Err(failure("list output extended attributes"));
    }
    if attrs > 0 {
        return Err("cannot preserve output extended attributes".into());
    }
    Ok(st)
}

fn new_output(dir: &Fd) -> Result<(Fd, Temporary<'_>), String> {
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
    let temporary = Temporary {
        dir,
        name,
        published: false,
    };
    Ok((tmp, temporary))
}

fn close_output(tmp: Fd) -> Result<(), String> {
    let fd = tmp.0;
    core::mem::forget(tmp);
    if unsafe { close(fd) } != 0 {
        return Err(failure("close temporary output"));
    }
    Ok(())
}

fn prepare_output<'a>(dir: &'a Fd, base: &CString) -> Result<(Fd, Temporary<'a>, Option<u32>, u32), String> {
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
        let st = replaceable_raw(fd.0)?;
        Some(st.st_mode & 0o777)
    } else {
        None
    };
    // Each transform runs in a single-threaded CLI process, before confinement.
    let mask = unsafe { libc::umask(0o777) };
    unsafe {
        libc::umask(mask);
    }
    let (tmp, temporary) = new_output(dir)?;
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
    Ok((tmp, temporary, existing_mode, mask))
}

pub(super) fn sorted(output: &[u8], lock: i32, write: impl FnOnce(&Fd, i32) -> Result<(), String>) -> Result<(), String> {
    let (parent, base) = output_name(output)?;
    let dir = locked_dir(libc::AT_FDCWD, &path(parent)?, lock)?;
    let (tmp, mut temporary, existing, mask) = prepare_output(&dir, &base)?;
    write(&dir, tmp.0)?;
    if unsafe { libc::fchmod(tmp.0, existing.unwrap_or(0o666 & !mask)) } != 0 {
        return Err(failure("set sort output mode"));
    }
    close_output(tmp)?;
    temporary.publish(&base)
}

pub fn file(
    input: &[u8],
    output: &[u8],
    thin_members: bool,
    transform: impl FnOnce(&[u8], &MemberReader<'_>) -> Result<(Vec<u8>, bool), String>,
) -> Result<(), String> {
    transform_file(output, thin_members, || {
        let fd = unsafe { open(path(input)?.as_ptr(), INPUT_FLAGS) };
        if fd < 0 { return Err(failure("open input")); }
        Ok(Fd(fd))
    }, transform)
}

/// A patch header may only select a regular file beneath the working directory.
pub fn patch_output(
    input: &[u8], output: Option<&[u8]>,
    apply: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    let pin = stream::tree_lookup(&pin_directory(b".")?, input, libc::O_PATH)?
        .ok_or("missing patch input")?;
    if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err("expected regular patch target".into());
    }
    let source = stream::reopen(&pin)?.0.ok_or("missing patch input")?;
    if let Some(out) = output.filter(|p| *p != b"-") {
        return transform_file(out, false, || Ok(source), |base, _| apply(base).map(|v| (v, false)));
    }
    sandbox::for_streams(&[&pin], None)?;
    let data = apply(&regular_bytes(&source)?)?;
    if output.is_some() { write_fd(1, &data)?; }
    Ok(())
}

fn transform_file(
    output: &[u8], thin_members: bool, open_source: impl FnOnce() -> Result<Fd, String>,
    transform: impl FnOnce(&[u8], &MemberReader<'_>) -> Result<(Vec<u8>, bool), String>,
) -> Result<(), String> {
    let (parent, base) = output_name(output)?;
    let dir = locked_dir(libc::AT_FDCWD, &path(parent)?, libc::LOCK_EX)?;
    let source = open_source()?;
    let (tmp, mut temporary, existing_mode, mask) = prepare_output(&dir, &base)?;
    sandbox::for_rewrite(&dir, thin_members.then_some(&dir), tmp.0)?;
    let (bytes, executable) = transform(&regular_bytes(&source)?, &MemberReader(&dir))?;
    write_fd(tmp.0, &bytes)?;
    let mode = existing_mode.unwrap_or((if executable { 0o777 } else { 0o666 }) & !mask);
    if unsafe { libc::fchmod(tmp.0, mode) } != 0 {
        return Err(failure("set output mode"));
    }
    close_output(tmp)?;
    temporary.publish(&base)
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
        let status = child(|| operation(file))?;
        failed |= status != 0;
    }
    if failed {
        Err("one or more files failed".into())
    } else {
        Ok(())
    }
}

pub(super) fn report_limit() -> Result<usize, String> {
    let mut limit = MaybeUninit::uninit();
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return Err(failure("read descriptor limit"));
    }
    // Leave space for stdio, inherited pipe operands and the confinement setup.
    Ok((unsafe { limit.assume_init() }.rlim_cur as usize / 2).clamp(1, 512))
}

/// Independent reports can run in ordered, separately confined batches.
/// Stateful consumers such as size totals must keep using each_elf directly.
pub fn elf_reports(
    paths: &[&[u8]],
    report: impl Fn(&[u8], &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let count = report_limit()?;
    if paths.len() <= count {
        return each_elf(paths, report);
    }
    for group in paths.chunks(count) {
        if child(|| each_elf(group, &report))? != 0 {
            return Err("ELF report failed".into());
        }
    }
    Ok(())
}

pub(crate) fn child(work: impl FnOnce() -> Result<(), String>) -> Result<i32, String> {
    worker(1, work)
}

fn worker(error_status: i32, work: impl FnOnce() -> Result<(), String>) -> Result<i32, String> {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(failure("start file worker"));
    }
    if pid == 0 {
        if let Err(e) = work() {
            let _ = write_fd(2, format!("{e}\n").as_bytes());
            stream::exit(error_status);
        }
        stream::exit(0);
    }
    let mut status = 0;
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        if errno() != libc::EINTR {
            return Err(failure("wait for file worker"));
        }
    }
    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else {
        Ok(4)
    }
}

pub fn check_edit_script(check: impl FnOnce() -> Result<(), String>) -> Result<i32, String> {
    child(|| {
        sandbox::for_streams(&[], None)?;
        check()
    })
}

/// The parent owns publication. The interpreter child can read stdin, write
/// the private output descriptor and report completion, even for an explicit q.
pub enum Edited {
    Continue,
    Quit(u8),
    Failed(i32),
    Unreadable(String),
}

pub struct EditTargets {
    dirs: Vec<Fd>,
    entries: Vec<Result<(usize, CString), String>>,
}

impl EditTargets {
    pub fn pin(names: &[&[u8]]) -> Result<Self, String> {
        let mut indices: Vec<(&[u8], usize)> = Vec::new();
        let mut dirs = Vec::new();
        let entries = names
            .iter()
            .map(|name| {
                let (parent, leaf) = output_name(name)?;
                let i = match indices.binary_search_by_key(&parent, |&(p, _)| p) {
                    Ok(pos) => indices[pos].1,
                    Err(pos) => {
                        let i = dirs.len();
                        dirs.push(super::pin_directory(parent)?);
                        indices.insert(pos, (parent, i));
                        i
                    }
                };
                Ok((i, leaf))
            })
            .collect();
        sandbox::edit_directories(&dirs)?;
        Ok(Self { dirs, entries })
    }

    pub fn edit(
        &self,
        index: usize,
        backup: Option<&[u8]>,
        execute: impl FnOnce(stream::Operand, i32) -> Result<Option<i32>, String>,
    ) -> Result<Edited, String> {
        let opened = (|| -> Result<_, String> {
            let (i, base) = self
                .entries
                .get(index)
                .ok_or("missing edit operand")?
                .as_ref()
                .map_err(Clone::clone)?;
            let dir = locked_dir(self.dirs[*i].0, c".", libc::LOCK_EX)?;
            let pin = unsafe {
                libc::openat(
                    dir.0,
                    base.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if pin < 0 {
                return Err(failure("pin edit source"));
            }
            let pin = Fd(pin);
            if stat(pin.0)?.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err("expected a regular edit source".into());
            }
            Ok((dir, base, stream::reopen(&pin)?))
        })();
        let (dir, base, source) = match opened {
            Ok(v) => v,
            Err(e) => return Ok(Edited::Unreadable(e)),
        };
        let fd = source.descriptor();
        let source_stat = replaceable_raw(fd)?;
        let backup = backup
            .map(|leaf| {
                if leaf.is_empty() || leaf.contains(&b'/') || matches!(leaf, b"." | b"..") {
                    return Err("invalid backup leaf".into());
                }
                path(leaf)
            })
            .transpose()?;
        let (tmp, mut entry) = new_output(&dir)?;
        let tmp_stat = stat(tmp.0)?;
        if (tmp_stat.st_uid, tmp_stat.st_gid) != (source_stat.st_uid, source_stat.st_gid)
            && unsafe { libc::fchown(tmp.0, source_stat.st_uid, source_stat.st_gid) } != 0
        {
            return Err(failure("preserve edit ownership"));
        }
        let (rx,tx)=pipe().map_err(|_|failure("edit result pipe"))?;
        let code = child(|| {
            if unsafe { libc::dup2(fd, 0) } < 0 || unsafe { libc::dup2(tx.0, 1) } < 0 {
                return Err(failure("connect editor"));
            }
            sandbox::for_metadata(&[], false, Some(tmp.0))?;
            let quit = execute(stream::Operand::stdin(), tmp.0)?;
            write_fd(1, &[u8::from(quit.is_some()), quit.unwrap_or(0) as u8])
        })?;
        drop(tx);
        let mut bytes = [0; 2];
        if code != 0 {
            return Ok(Edited::Failed(code));
        }
        loop {
            let n = unsafe { libc::read(rx.0, bytes.as_mut_ptr().cast(), 2) };
            if n == 2 {
                break;
            }
            if n >= 0 || errno() != libc::EINTR {
                return Err("incomplete editor result".into());
            }
        }
        if unsafe { libc::fchmod(tmp.0, source_stat.st_mode & 0o777) } != 0 {
            return Err(failure("preserve edit mode"));
        }
        close_output(tmp)?;
        let original =
            |st: &libc::stat| (st.st_dev, st.st_ino) == (source_stat.st_dev, source_stat.st_ino);
        let inspect = |leaf: &CString| -> Result<libc::stat, String> {
            let mut st = MaybeUninit::uninit();
            if unsafe {
                libc::fstatat(
                    dir.0,
                    leaf.as_ptr(),
                    st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(failure("inspect edit target"));
            }
            Ok(unsafe { st.assume_init() })
        };
        if !original(&inspect(base)?) {
            return Err("edit source changed".into());
        }
        if let Some(backup) = backup.filter(|b| b != base) {
            // Link the original before publishing the edited file. The primary
            // pathname remains present even if a backup step or final rename fails.
            let spare_name = path([entry.name.as_bytes(), b".bak"].concat().as_slice())?;
            if spare_name == backup || entry.name == backup {
                return Err("temporary backup name collision".into());
            }
            if unsafe { libc::linkat(dir.0, base.as_ptr(), dir.0, spare_name.as_ptr(), 0) } != 0 {
                return Err(failure("stage original as backup"));
            }
            let mut spare = Temporary {
                dir: &dir,
                name: spare_name,
                published: false,
            };
            if !original(&inspect(&spare.name)?) {
                return Err("backup source changed".into());
            }
            spare.publish(&backup)?;
        }
        entry.publish(base)?;
        Ok(if bytes[0] == 0 {
            Edited::Continue
        } else {
            Edited::Quit(bytes[1])
        })
    }
}

impl Temporary<'_> {
    fn publish(&mut self, name: &CString) -> Result<(), String> {
        if unsafe {
            libc::syscall(
                libc::SYS_renameat,
                self.dir.0,
                self.name.as_ptr(),
                self.dir.0,
                name.as_ptr(),
            )
        } != 0
        {
            return Err(failure("publish output"));
        }
        self.published = true;
        Ok(())
    }
}

pub(crate) fn pipe() -> Result<(Fd,Fd),i32> {
    let mut fds=[0;2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(crate::errno());
    }
    Ok((Fd(fds[0]),Fd(fds[1])))
}

/// Publish a private index only after the complete walk and encoding succeed.
/// A failed update must leave any previous database usable.
pub fn private_index(output:&[u8],magic:&[u8],bytes:&[u8])->Result<(),String>{
    let (parent,base)=output_name(output)?;
    let dir=locked_dir(libc::AT_FDCWD,&path(parent)?,libc::LOCK_EX)?;
    match crate::paths::Paths(()).pin(output,false){
        Ok(old)=>{
            let st=replaceable_raw_index(&old)?;
            if st.st_size!=0 {
                let reader=stream::reopen(&old.0)?;
                let mut header=alloc::vec![0;magic.len()];
                if reader.read(&mut header)?!=magic.len() || header!=magic{return Err("existing file is not a locate index".into());}
            }
        }
        Err(libc::ENOENT)=>(),
        Err(_)=>return Err(failure("inspect locate index")),
    }
    let (tmp,mut entry)=new_output(&dir)?;
    sandbox::for_rewrite(&dir,None,tmp.0)?;
    write_fd(tmp.0,bytes)?;
    close_output(tmp)?;
    entry.publish(&base)
}
fn replaceable_raw_index(old:&crate::paths::Inode)->Result<libc::stat,String>{
    let st=old.metadata().map_err(|_|failure("stat index"))?;
    if st.st_mode & libc::S_IFMT!=libc::S_IFREG || st.st_nlink!=1{return Err("expected unshared regular index".into());}
    replaceable_raw(stream::reopen(&old.0)?.descriptor())
}

/// SSH material is bounded, regular, never reached via a final symlink.
pub fn key_input(name: &[u8], private: bool) -> Result<Vec<u8>, String> {
    let fd = unsafe {
        open(
            path(name)?.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(failure("open key file"));
    }
    let fd = Fd(fd);
    let st = stat(fd.0)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG
        || (private
            && (st.st_mode & 0o077 != 0
                || st.st_nlink != 1
                || st.st_uid != unsafe { libc::geteuid() }))
    {
        return Err("expected regular key file with private identity permissions".into());
    }
    read_bytes(
        fd.0,
        if private { 16384 } else { 1 << 20 },
        "key file too large",
        &st,
    )
}

/// Both files are fully staged before either becomes visible. Never overwrite
/// either name, even if a competing writer ignores the directory lock.
pub fn key_pair(
    output: &[u8],
    host: bool,
    generate: impl FnOnce() -> Result<(Vec<u8>, Vec<u8>), String>,
) -> Result<(), String> {
    let (parent, base) = output_name(output)?;
    let dir = locked_dir(libc::AT_FDCWD, &path(parent)?, libc::LOCK_EX)?;
    let public = path(&[base.as_bytes(), b".pub"].concat())?;
    for name in [&base, &public] {
        let fd = unsafe {
            libc::openat(
                dir.0,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            let pin = Fd(fd);
            let meta = stat(pin.0)?;
            if host
                && name == &base
                && meta.st_mode & libc::S_IFMT == libc::S_IFREG
                && meta.st_size > 0
                && meta.st_mode & 0o077 == 0
                && meta.st_uid == 0
                && meta.st_nlink == 1
            {
                return Ok(());
            }
            return Err("key output already exists".into());
        }
        if errno() != libc::ENOENT {
            return Err(failure("inspect key path"));
        }
    }
    let (mut secret, visible) = generate()?;
    let stage = |bytes: &[u8], mode: libc::mode_t| {
        let (fd, temp) = new_output(&dir)?;
        write_fd(fd.0, bytes)?;
        if unsafe { libc::fchmod(fd.0, mode) } != 0 || unsafe { libc::fsync(fd.0) } != 0 {
            return Err(failure("sync key"));
        }
        close_output(fd)?;
        Ok(temp)
    };
    let key = stage(&secret, 0o600);
    wipe_bytes(&mut secret);
    let files = [(key?, base), (stage(&visible, 0o644)?, public)];
    for (mut tmp, name) in files {
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.0,
                tmp.name.as_ptr(),
                dir.0,
                name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(failure("publish key"));
        }
        tmp.published = true;
    }
    if unsafe { libc::fsync(dir.0) } != 0 {
        return Err(failure("sync key directory"));
    }
    Ok(())
}
