use super::*;

/// Capture the selected link text under ordinary caller credentials. The
/// kernel checks access to each target process. Never follow a descriptor.
pub fn descriptor_names(
    pids: &[u32],
    selected: &[u32],
) -> Result<Vec<(u32, u32, Vec<u8>)>, String> {
    let mut rows = Vec::new();
    let mut budget = 16usize << 20;
    for &pid in pids {
        let path = path(alloc::format!("/proc/{pid}/fd").as_bytes())?;
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            if matches!(errno(), libc::ENOENT | libc::ESRCH) {
                continue;
            }
            return Err(failure("open descriptor directory"));
        }
        let dir = Fd(fd);
        let entries = crate::primitives::attributes::dir_entries(fd)
            .map_err(|e| alloc::format!("enumerate descriptors: Linux errno {e}"))?;
        for (leaf, _) in entries {
            let Some(n) = core::str::from_utf8(&leaf)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            if !selected.is_empty() && selected.binary_search(&n).is_err() {
                continue;
            }
            let name = super::path(&leaf)?;
            let raw = unsafe {
                libc::openat(
                    dir.0,
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                if matches!(errno(), libc::ENOENT | libc::ESRCH) {
                    continue;
                }
                return Err(failure("pin descriptor name"));
            }
            let value = match crate::paths::Inode(Fd(raw)).target() {
                Ok(v) => v,
                Err(libc::ENOENT | libc::ESRCH) => continue,
                Err(e) => return Err(alloc::format!("read descriptor link: Linux errno {e}")),
            };
            budget = budget
                .checked_sub(value.len() + 32)
                .ok_or("descriptor snapshot exceeds 16 MiB")?;
            rows.push((pid, n, value));
        }
    }
    sandbox::for_streams(&[], None)?;
    rows.sort_unstable_by_key(|r| (r.0, r.1));
    Ok(rows)
}
