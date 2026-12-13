//! Unified patches with header-selected names under the working directory.
use super::*;
use alloc::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq)]
pub enum Change {
    Create,
    Replace,
    Delete,
}

pub(super) fn identity(dir: &Fd, base: &CString) -> Result<Option<libc::stat>, String> {
    let mut st = MaybeUninit::uninit();
    if unsafe {
        libc::fstatat(
            dir.0,
            base.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        Ok(Some(unsafe { st.assume_init() }))
    } else if errno() == libc::ENOENT {
        Ok(None)
    } else {
        Err(failure("inspect file target"))
    }
}

/// Validate the whole batch and stage all outputs before changing any target.
/// Publication is atomic per name. Directory locks order cooperating writers.
pub fn patch_files(
    files: &[(&[u8], Change)],
    dry: bool,
    apply: impl Fn(usize, &[u8]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    let root = pin_directory(b".")?;
    let mut parents = BTreeMap::new();
    let mut order = BTreeMap::new();
    let mut dirs = Vec::new();
    let mut entries = Vec::new();
    let mut names = BTreeSet::new();
    for &(name, change) in files {
        if name
            .split(|&b| b == b'/')
            .any(|p| matches!(p, b"" | b"." | b".."))
        {
            return Err("expected a relative patch target".into());
        }
        let (parent, leaf) = output_name(name)?;
        let index = match parents.get(parent) {
            Some(i) => *i,
            None => {
                let dir = stream::tree_open(&root, parent, libc::O_RDONLY | libc::O_DIRECTORY)?;
                let st = stat(dir.0)?;
                let id = (st.st_dev, st.st_ino);
                let index = *order.entry(id).or_insert_with(|| {
                    dirs.push(dir);
                    dirs.len() - 1
                });
                parents.insert(parent, index);
                index
            }
        };
        if !names.insert((index, leaf.clone())) {
            return Err("duplicate patch target".into());
        }
        entries.push((index, leaf, change));
    }
    sandbox::edit_directories(&dirs)?;
    for &i in order.values() {
        lock_directory(&dirs[i])?;
    }
    let mut pending = Vec::new();
    for (n, (i, leaf, change)) in entries.iter().enumerate() {
        let dir = &dirs[*i];
        let before = identity(dir, leaf)?;
        let input = match (before, change) {
            (None, Change::Create) => Vec::new(),
            (Some(_), Change::Create) => return Err("new patch target exists".into()),
            (None, _) => return Err("missing patch target".into()),
            (Some(st), _) if st.st_mode & libc::S_IFMT == libc::S_IFREG => {
                let pin = stream::tree_open(dir, leaf.as_bytes(), libc::O_PATH)?;
                let reader = stream::reopen(&pin)?;
                let opened = replaceable_raw(reader.descriptor())?;
                if (st.st_dev, st.st_ino) != (opened.st_dev, opened.st_ino) {
                    return Err("patch target changed".into());
                }
                primitives::read_limited(reader, 16 << 20)
                    .map_err(|_| "cannot read patch target within 16 MiB")?
            }
            _ => return Err("expected regular patch target".into()),
        };
        let bytes = apply(n, &input)?;
        if *change == Change::Delete && !bytes.is_empty() {
            return Err("deletion leaves unmatched data".into());
        }
        if dry {
            continue;
        }
        let output = if *change == Change::Delete {
            None
        } else {
            let (tmp, entry, mode, mask) = prepare_output(dir, leaf)?;
            write_fd(tmp.0, &bytes)?;
            if unsafe { libc::fchmod(tmp.0, mode.unwrap_or(0o666 & !mask)) } != 0 {
                return Err(failure("set patch mode"));
            }
            close_output(tmp)?;
            Some(entry)
        };
        pending.push((dir, leaf, before, output));
    }
    let stamp = |s: libc::stat| (s.st_dev, s.st_ino, s.st_ctime, s.st_ctime_nsec);
    for (dir, leaf, before, output) in &mut pending {
        if identity(dir, leaf)?.map(stamp) != before.map(stamp) {
            return Err("patch target changed".into());
        }
        match output {
            Some(entry) if before.is_none() => {
                if unsafe { libc::linkat(dir.0, entry.name.as_ptr(), dir.0, leaf.as_ptr(), 0) } != 0
                {
                    return Err(failure("publish new patch file"));
                }
            }
            Some(entry) => entry.publish(leaf)?,
            None => {
                if unsafe { libc::unlinkat(dir.0, leaf.as_ptr(), 0) } != 0 {
                    return Err(failure("delete patch target"));
                }
            }
        }
    }
    Ok(())
}
