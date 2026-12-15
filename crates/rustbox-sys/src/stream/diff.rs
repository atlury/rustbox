//! Read a directory under its pinned root. A discovered link can prove
//! identity with the other directory, but never supplies data or a listing.
use super::{SearchRoots, TREE_SCOPE, relative_fd, stat, tree_open};
use alloc::{ffi::CString, string::String, vec::Vec};

#[derive(Clone, Copy, PartialEq)]
pub enum DiffKind {
    File,
    Dir,
    Link,
}

impl SearchRoots {
    pub fn same_diff_dir(&self, rel: &[u8], link: usize) -> Result<bool, String> {
        let [left, right] = self.0.as_slice() else {
            return Err("expected two directories".into());
        };
        let (a, b) = if rel.is_empty() {
            (stat(left.0)?, stat(right.0)?)
        } else {
            let [dir, alias] = if link == 0 {
                [right, left]
            } else {
                [left, right]
            };
            let pin = tree_open(dir, rel, libc::O_PATH | libc::O_DIRECTORY)?;
            // Absolute aliases may cross a mount. Only compare identity through this pin.
            let target = relative_fd(
                alias,
                &super::path(rel)?,
                libc::O_PATH | libc::O_DIRECTORY,
                libc::RESOLVE_NO_MAGICLINKS,
            )
            .map_err(|_| "unsupported tree entry")?;
            (stat(pin.0)?, stat(target.0)?)
        };
        Ok((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
    }

    pub fn diff_children(&self, root: usize, rel: &[u8]) -> Result<Vec<(Vec<u8>, DiffKind)>, i32> {
        let dir = self.0.get(root).ok_or(libc::EINVAL)?;
        let name =
            CString::new(if rel.is_empty() { b"." } else { rel }).map_err(|_| libc::EINVAL)?;
        let listing = relative_fd(dir, &name, libc::O_DIRECTORY | libc::O_RDONLY, TREE_SCOPE)?;
        crate::primitives::attributes::dir_entries(listing.0)?
            .into_iter()
            .map(|(name, kind)| {
                let kind = match kind {
                    libc::DT_REG => DiffKind::File,
                    libc::DT_DIR => DiffKind::Dir,
                    libc::DT_LNK => DiffKind::Link,
                    libc::DT_UNKNOWN => {
                        let mut path = rel.to_vec();
                        if !path.is_empty() {
                            path.push(b'/');
                        }
                        path.extend_from_slice(&name);
                        let fd = tree_open(dir, &path, libc::O_PATH | libc::O_NOFOLLOW)
                            .map_err(|_| libc::EIO)?;
                        match crate::stat_raw(fd.0)?.st_mode & libc::S_IFMT {
                            libc::S_IFREG => DiffKind::File,
                            libc::S_IFDIR => DiffKind::Dir,
                            libc::S_IFLNK => DiffKind::Link,
                            _ => return Err(libc::EOPNOTSUPP),
                        }
                    }
                    _ => return Err(libc::EOPNOTSUPP),
                };
                Ok((name, kind))
            })
            .collect()
    }
}
