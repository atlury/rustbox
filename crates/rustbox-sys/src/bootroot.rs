//! Single-threaded PID 1 handoff within a trusted boot image and namespace.
use crate::{
    failure, path,
    paths::{Cache, Paths},
};
use alloc::{format, string::String, vec::Vec};
use core::ffi::CStr;

fn mounted(dir: &CStr) -> Result<bool, String> {
    const ROOT: u64 = 0x2000;
    let st = Paths(())
        .pin(dir.to_bytes(), false)
        .and_then(|p| p.extended(Cache::Default))
        .map_err(|e| format!("mountpoint: errno {e}"))?;
    if st.stx_mode as u32 & libc::S_IFMT != libc::S_IFDIR || st.stx_attributes_mask & ROOT == 0 {
        return Err("expected directory with mount status".into());
    }
    Ok(st.stx_attributes & ROOT != 0)
}
fn relocate(source: &CStr, dest: &CStr) -> Result<(), String> {
    if unsafe {
        libc::mount(
            source.as_ptr(),
            dest.as_ptr(),
            core::ptr::null(),
            libc::MS_MOVE,
            core::ptr::null(),
        )
    } != 0
    {
        return Err(failure("move boot mount"));
    }
    Ok(())
}

/// Switch in the calling process. Keep the old initramfs in memory.
pub fn enter(root: &[u8], init: Option<&[u8]>, overlay: bool) -> Result<(), String> {
    if unsafe { libc::getpid() } != 1 {
        return Err("switch_root requires PID 1".into());
    }
    let root = path(root)?;
    if !mounted(&root)? || unsafe { libc::chdir(root.as_ptr()) } != 0 {
        return Err("new root must be a mounted directory".into());
    }
    let result = (|| {
        let current = Paths::snapshot(b".").map_err(|_| failure("new root"))?;
        let old = Paths::snapshot(b"/").map_err(|_| failure("old root"))?;
        if (current.st_dev, current.st_ino) == (old.st_dev, old.st_ino) {
            return Err("unchanged root".into());
        }
        if let Some(init) = init {
            let name = init
                .strip_prefix(b"/")
                .filter(|v| {
                    !v.is_empty()
                        && !v
                            .split(|c| *c == 47)
                            .any(|d| matches!(d, b"." | b".." | b""))
                })
                .ok_or("expected absolute init path")?;
            let how = [(libc::O_PATH | libc::O_CLOEXEC) as u64, 0, 0x12]; // IN_ROOT | NO_MAGICLINKS
            let f = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    libc::AT_FDCWD,
                    path(name)?.as_ptr(),
                    how.as_ptr(),
                    24usize,
                )
            } as i32;
            if f < 0 {
                return Err(failure("open init"));
            }
            let pin = crate::paths::Inode(crate::Fd(f));
            if pin
                .metadata()
                .map_err(|_| failure("init metadata"))?
                .st_mode
                & libc::S_IFMT
                != libc::S_IFREG
                || pin.check_access(libc::X_OK).is_err()
            {
                return Err("init must be executable".into());
            }
        }
        let mut moves = Vec::new();
        for from in [
            c"/dev",
            c"/sys",
            c"/run",
            c"/tmp",
            c"/base",
            c"/overlay",
            c"/proc",
        ] {
            if !overlay && matches!(from.to_bytes(), b"/tmp" | b"/base" | b"/overlay") {
                continue;
            }
            if unsafe { libc::access(from.as_ptr(), libc::F_OK) } != 0 {
                if crate::errno() == libc::ENOENT {
                    continue;
                }
                return Err(failure("boot mount"));
            }
            if !mounted(from)? {
                continue;
            }
            let to = CStr::from_bytes_with_nul(&from.to_bytes_with_nul()[1..]).unwrap();
            if unsafe { libc::mkdir(to.as_ptr(), 0o755) } != 0 && crate::errno() != libc::EEXIST {
                return Err(failure("boot directory"));
            }
            if mounted(to)? {
                return Err("target already mounted".into());
            }
            moves.push((from, to))
        }
        moves.push((c".", c"/"));
        for (i, &(src, dst)) in moves.iter().enumerate() {
            if let Err(e) = relocate(src, dst) {
                for &(a, b) in moves[..i].iter().rev() {
                    relocate(b, a)?
                }
                return Err(e);
            }
        }
        if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
            return Err(failure("enter new root"));
        }
        Ok(())
    })();
    if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
        return Err(failure("enter /"));
    }
    result
}
