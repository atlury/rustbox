// SPDX-License-Identifier: GPL-3.0-or-later
//! Two typed boot selections. No arbitrary variable names or variable writes.
use super::*;

pub const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
pub const DEFAULT: &[u8] = b"/sys/firmware/efi/efivars";
const ATTRS: [u8; 4] = 7u32.to_le_bytes(); // NV | BOOTSERVICE_ACCESS | RUNTIME_ACCESS

fn directory(fixture: Option<&[u8]>) -> Result<Fd, String> {
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path(fixture.unwrap_or(DEFAULT))?.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(failure("open boot variable directory"));
    }
    let dir = Fd(fd as i32);
    let st = stat(dir.0)?;
    if st.st_uid != unsafe { libc::geteuid() } || st.st_mode & 0o022 != 0 {
        return Err("expected private boot variable directory".into());
    }
    let mut fs = MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::fstatfs(dir.0, fs.as_mut_ptr()) } != 0 {
        return Err(failure("inspect boot variable directory"));
    }
    // An explicit test root must never redirect writes to actual firmware.
    match (fixture.is_some(), unsafe { fs.assume_init() }.f_type as u64) {
        (true, 0x01021994 | 0x858458f6) | (false, 0xde5e81e4) => {}
        _ => return Err("expected efivarfs or private in-memory fixture".into()),
    }
    lock_directory(&dir, libc::LOCK_EX)?;
    Ok(dir)
}

fn read_var(dir: &Fd, leaf: &[u8]) -> Result<Option<(Fd, Vec<u8>)>, String> {
    let Some(pin) = stream::tree_lookup(dir, leaf, libc::O_PATH)? else {
        return Ok(None);
    };
    let st = stat(pin.0)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG
        || st.st_nlink != 1
        || st.st_mode & 0o022 != 0
        || st.st_uid != unsafe { libc::geteuid() }
    {
        return Err("expected private regular EFI variable".into());
    }
    let fd = stream::reopen(&pin)?.0.ok_or("missing EFI descriptor")?;
    let data = read_bytes(fd.0, 1 << 20, "EFI variable too large", &st)?;
    if !data.starts_with(&ATTRS) {
        return Err("invalid boot variable attributes".into());
    }
    Ok(Some((pin, data)))
}

/// Validate the exact selected entries under the directory lock before any mutation.
pub fn select(
    fixture: Option<&[u8]>,
    order: bool,
    ids: Option<&[u16]>,
    validate: impl Fn(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let dir = directory(fixture)?;
    let base = if order { "BootOrder" } else { "BootNext" };
    let name = path(format!("{base}-{GLOBAL}").as_bytes())?;
    let old = read_var(&dir, name.as_bytes())?;
    if let Some((_, bytes)) = &old
        && (bytes.len() < 6 || bytes.len() % 2 != 0 || !order && bytes.len() != 6)
    {
        return Err("invalid existing boot selection".into());
    }
    let Some(ids) = ids else {
        if old.is_none() {
            return Err("no such boot selection".into());
        }
        sandbox::for_removal(&[&dir], &[])?;
        if unsafe { libc::unlinkat(dir.0, name.as_ptr(), 0) } != 0 {
            return Err(failure("clear boot selection"));
        }
        return Ok(());
    };
    if ids.is_empty() || ids.len() > 256 || !order && ids.len() != 1 {
        return Err("invalid boot selection length".into());
    }
    let mut bytes = ATTRS.to_vec();
    for (i, id) in ids.iter().enumerate() {
        if ids[..i].contains(id) {
            return Err("duplicate boot entry".into());
        }
        let (_, entry) = read_var(&dir, format!("Boot{id:04X}-{GLOBAL}").as_bytes())?
            .ok_or("boot entry does not exist")?;
        validate(&entry[4..])?;
        bytes.extend(id.to_le_bytes());
    }
    if old.as_ref().is_some_and(|(_, v)| *v == bytes) {
        return Ok(());
    }
    if fixture.is_some() {
        // Ordinary fixtures support same-directory rename, efivarfs does not.
        let (tmp, mut pending) = new_output(&dir)?;
        sandbox::for_rewrite(&dir, None, tmp.0)?;
        write_record(tmp, &bytes)?;
        return pending.publish(&name);
    }
    let flags = libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let raw = if let Some((pin, _)) = old {
        unsafe {
            libc::open(
                proc_fd_cstr(pin.0).as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            )
        }
    } else {
        unsafe {
            libc::openat(
                dir.0,
                name.as_ptr(),
                flags | libc::O_CREAT | libc::O_EXCL,
                0o600u32,
            )
        }
    };
    if raw < 0 {
        return Err(failure("open boot selection"));
    }
    let fd = Fd(raw);
    sandbox::for_metadata(&[], false, Some(fd.0))?;
    write_record(fd, &bytes)
}

fn write_record(fd: Fd, bytes: &[u8]) -> Result<(), String> {
    // efivarfs treats each write as a complete variable. Never retry a short suffix.
    let n = unsafe { libc::write(fd.0, bytes.as_ptr().cast(), bytes.len()) };
    if n < 0 {
        return Err(failure("write boot selection"));
    }
    if n as usize != bytes.len() {
        return Err("short boot selection write".into());
    }
    close_output(fd)
}
