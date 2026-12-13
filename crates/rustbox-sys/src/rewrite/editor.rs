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
        let dir = locked_dir(self.dir.0, c".")?;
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
