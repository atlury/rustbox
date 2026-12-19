//! Repeated saves to one pinned editor operand. Lock only during each save.
use super::*;
type Stamp = (u64, u64, i64, i64);
fn stamp(st: libc::stat) -> Stamp {
    (st.st_dev, st.st_ino, st.st_ctime, st.st_ctime_nsec)
}
pub struct Editor {
    dir: Fd,
    name: CString,
    stamp: Option<Stamp>,
}
impl Editor {
    pub fn open(pathname: &[u8]) -> Result<(Self, Vec<u8>), String> {
        let (parent, name) = output_name(pathname)?;
        let dir = pin_directory(parent)?;
        sandbox::edit_directories(core::slice::from_ref(&dir))?;
        Self::read(dir, name)
    }
    fn read(dir: Fd, name: CString) -> Result<(Self, Vec<u8>), String> {
        let before = patch::identity(&dir, &name)?;
        let data = if let Some(st) = before {
            if st.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err("expected regular file".into());
            }
            let fd = unsafe {
                libc::openat(
                    dir.0,
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(failure("open editor input"));
            }
            let fd = Fd(fd);
            if stamp(stat(fd.0)?) != stamp(st) {
                return Err("file changed".into());
            }
            read_bytes(fd.0, 16 << 20, "editor input exceeds 16 MiB", &st)?
        } else {
            Vec::new()
        };
        Ok((
            Self {
                dir,
                name,
                stamp: before.map(stamp),
            },
            data,
        ))
    }
    pub fn save(&mut self, data: &[u8]) -> Result<(), String> {
        let dir = locked_dir(self.dir.0, c".", libc::LOCK_EX)?;
        let check = || -> Result<(), String> {
            if patch::identity(&dir, &self.name)?.map(stamp) != self.stamp {
                return Err("file changed since opening".into());
            }
            Ok(())
        };
        check()?;
        let (tmp, mut entry, mode, mask) = prepare_output(&dir, &self.name)?;
        write_fd(tmp.0, data)?;
        if unsafe { libc::fchmod(tmp.0, mode.unwrap_or(0o666 & !mask)) } != 0 {
            return Err(failure("editor output mode"));
        }
        let staged = stat(tmp.0)?;
        close_output(tmp)?;
        check()?;
        if self.stamp.is_none() {
            if unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    dir.0,
                    entry.name.as_ptr(),
                    dir.0,
                    self.name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } != 0
            {
                return Err(failure("create editor output"));
            }
            entry.published = true;
        } else {
            entry.publish(&self.name)?
        }
        let saved = patch::identity(&dir, &self.name)?.ok_or("saved file missing")?;
        if saved.st_ino != staged.st_ino || saved.st_dev != staged.st_dev {
            return Err("saved file replaced".into());
        }
        self.stamp = Some(stamp(saved));
        Ok(())
    }
}

/// The generator can send bytes only, in operand order. No paths cross
/// the worker boundary. A failed generator never publishes any output.
pub fn generate(
    inputs: &[&[u8]],
    root: Option<&[u8]>,
    names: &[&[u8]],
    run: impl FnOnce(
        Vec<stream::Operand>,
        Option<stream::BuildRoot>,
    ) -> Result<(i32, Vec<Option<Vec<u8>>>), String>,
) -> Result<i32, String> {
    if names.is_empty() {
        let (files, root) = stream::confine_with_root(inputs, root)?;
        return Ok(run(files, root)?.0);
    }
    if names.len() > 64 {
        return Err("too many generator outputs".into());
    }
    let mut dirs = Vec::new();
    let mut entries = Vec::new();
    let mut unique = Vec::with_capacity(names.len());
    for path in names {
        let (parent, name) = output_name(path)?;
        let dir = pin_directory(parent)?;
        let st = stat(dir.0)?;
        let key = (st.st_dev, st.st_ino, name.clone());
        if unique.contains(&key) {
            return Err("duplicate generator output".into());
        }
        unique.push(key);
        let initial = patch::identity(&dir, &name)?.map(stamp);
        dirs.push(dir);
        entries.push((name, initial));
    }
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"generator".as_ptr(),
            libc::MFD_CLOEXEC,
        )
    } as i32;
    if raw < 0 {
        return Err(failure("generator result storage"));
    }
    let result = Fd(raw);
    const LIMIT: usize = 16 << 20;
    let status = worker(2, || {
        let (files, root) = stream::generator_inputs(inputs, root, Some(raw))?;
        let (status, out) = run(files, root)?;
        if status != 0 {
            stream::exit(status)
        }
        if out.len() != names.len() {
            return Err("missing generator result".into());
        }
        for data in out {
            let len = data.as_ref().map_or(u32::MAX, |v| v.len() as u32);
            write_fd(raw, &len.to_le_bytes())?;
            if let Some(bytes) = data {
                write_fd(raw, &bytes)?
            }
        }
        Ok(())
    })?;
    if status != 0 {
        return Ok(status);
    }
    if unsafe { libc::lseek(raw, 0, libc::SEEK_SET) } < 0 {
        return Err(failure("rewind generator results"));
    }
    let data = read_bytes(
        raw,
        LIMIT + 4 * names.len(),
        "generated files exceed 16 MiB",
        &stat(raw)?,
    )?;
    drop(result);
    sandbox::edit_directories(&dirs)?;
    let mut bytes = data.as_slice();
    let mut changes = Vec::new();
    for (dir, (name, initial)) in dirs.into_iter().zip(entries) {
        let (n, rest) = bytes
            .split_first_chunk::<4>()
            .ok_or("missing generator record")?;
        bytes = rest;
        let len = u32::from_le_bytes(*n);
        if len == u32::MAX {
            continue;
        }
        let (new, rest) = bytes
            .split_at_checked(len as usize)
            .ok_or("incomplete generator record")?;
        bytes = rest;
        let (file, old) = Editor::read(dir, name)?;
        if file.stamp != initial {
            return Err("output changed during generation".into());
        }
        if initial.is_none() || old != new {
            changes.push((file, new))
        }
    }
    if !bytes.is_empty() {
        return Err("excess generator results".into());
    }
    for (mut file, data) in changes {
        file.save(data)?
    }
    Ok(0)
}
