//! Unified patches with header-selected names under the working directory.
use super::*;

#[inline]
fn set_insert<T: Ord>(v: &mut Vec<T>, item: T) -> bool {
    match v.binary_search(&item) {
        Ok(_) => false,
        Err(i) => {
            v.insert(i, item);
            true
        }
    }
}

#[inline]
fn map_get<'a, K: Ord, V>(v: &'a [(K, V)], key: &K) -> Option<&'a V> {
    v.binary_search_by(|(k, _)| k.cmp(key)).ok().map(|i| &v[i].1)
}

#[inline]
fn map_insert<K: Ord, V>(v: &mut Vec<(K, V)>, key: K, val: V) {
    match v.binary_search_by(|(k, _)| k.cmp(&key)) {
        Ok(i) => v[i].1 = val,
        Err(i) => v.insert(i, (key, val)),
    }
}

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

// Newly made directories follow their parents in fds. Remove only our own
// still-empty entries on ordinary failure. Published files survive a later error.
#[derive(Default)]
struct Parents {
    fds: Vec<Fd>,
    created: Vec<(usize, CString, (u64, u64))>,
}
impl Drop for Parents {
    fn drop(&mut self) {
        while let Some((parent, name, id)) = self.created.pop() {
            let dir = &self.fds[parent];
            if let Ok(Some(st)) = identity(dir, &name)
                && id == (st.st_dev, st.st_ino)
            {
                unsafe {
                    libc::unlinkat(dir.0, name.as_ptr(), libc::AT_REMOVEDIR);
                }
            }
        }
    }
}

// Parent keys have no trailing slash. The root is always ".".
fn split(name: &[u8]) -> Result<(&[u8], CString), String> {
    let (parent, leaf) = output_name(name)?;
    Ok((parent.strip_suffix(b"/").unwrap_or(parent), leaf))
}

/// Validate the whole batch and stage all outputs before changing any file.
/// Publication is atomic per name. Directory locks order cooperating writers.
pub fn patch_files(
    files: &[(Vec<u8>, Change, Option<bool>)],
    dry: bool,
    apply: impl Fn(usize, &[u8]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    let root = pin_directory(b".")?;
    let mut parents: Vec<(&[u8], usize)> = Vec::new();
    let mut order: Vec<((u64, u64), usize)> = Vec::new();
    let mut dirs = Parents::default();
    let mut entries = Vec::new();
    let mut names: Vec<&[u8]> = Vec::new();
    let mut missing: Vec<&[u8]> = Vec::new();
    let mut create_under: Vec<usize> = Vec::new();
    let flags = libc::O_RDONLY | libc::O_DIRECTORY;
    for (name, change, executable) in files {
        if name
            .split(|&b| b == b'/')
            .any(|p| matches!(p, b"" | b"." | b".."))
            || !set_insert(&mut names, name.as_slice())
        {
            return Err("expected distinct relative patch targets".into());
        }
        let (parent, leaf) = split(name)?;
        let mut at = parent;
        while map_get(&parents, &at).is_none() && missing.binary_search(&at).is_err() {
            if let Some(dir) = stream::tree_lookup(&root, at, flags)? {
                let st = stat(dir.0)?;
                let id = (st.st_dev, st.st_ino);
                let index = match order.binary_search_by_key(&id, |&(k, _)| k) {
                    Ok(pos) => order[pos].1,
                    Err(pos) => {
                        dirs.fds.push(dir);
                        let idx = dirs.fds.len() - 1;
                        order.insert(pos, (id, idx));
                        idx
                    }
                };
                map_insert(&mut parents, at, index);
                break;
            }
            if at == b"." {
                return Err("patch root missing".into());
            }
            set_insert(&mut missing, at);
            at = split(at)?.0;
        }
        if missing.binary_search(&parent).is_ok() {
            if *change != Change::Create {
                return Err("missing patch target".into());
            }
            if let Some(&i) = map_get(&parents, &at) {
                set_insert(&mut create_under, i);
            }
        }
        entries.push((parent, leaf, *change, *executable));
    }
    if missing.iter().any(|m| names.binary_search(m).is_ok()) {
        return Err("file is also a patch directory".into());
    }
    sandbox::edit_tree(&dirs.fds, |i| !dry && create_under.binary_search(&i).is_ok())?;
    for &(_, i) in &order {
        lock_directory(&dirs.fds[i], libc::LOCK_EX)?;
    }
    // Lexical order puts each missing parent before its children.
    if !dry {
        for name in missing {
            let (parent, leaf) = split(name)?;
            let i = *map_get(&parents, &parent).ok_or("missing patch ancestor")?;
            let dir = &dirs.fds[i];
            if unsafe { libc::mkdirat(dir.0, leaf.as_ptr(), 0o777 as libc::mode_t) } != 0 {
                return Err(failure("create patch directory"));
            }
            let made = identity(dir, &leaf)?.ok_or("patch directory disappeared")?;
            let child = stream::tree_open(dir, leaf.as_bytes(), flags);
            dirs.created.push((i, leaf, (made.st_dev, made.st_ino)));
            let child = child?;
            let opened = stat(child.0)?;
            if (opened.st_dev, opened.st_ino) != (made.st_dev, made.st_ino) {
                return Err("patch directory changed".into());
            }
            // New inodes are outside the existing lock order. Never wait on them.
            if unsafe { libc::flock(child.0, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(failure("lock new patch directory"));
            }
            map_insert(&mut parents, name, dirs.fds.len());
            dirs.fds.push(child);
        }
    }
    let mut pending = Vec::new();
    for (n, (parent, leaf, change, executable)) in entries.iter().enumerate() {
        let Some(&i) = map_get(&parents, parent) else {
            if !dry {
                return Err("missing patch parent".into());
            }
            apply(n, &[])?;
            continue;
        };
        let dir = &dirs.fds[i];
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
            let bits = match executable {
                Some(true) => 0o755,
                Some(false) => 0o644,
                None => mode.unwrap_or(0o666 & !mask),
            };
            if unsafe { libc::fchmod(tmp.0, bits) } != 0 {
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
    dirs.created.clear();
    Ok(())
}
