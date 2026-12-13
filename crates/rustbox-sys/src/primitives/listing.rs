//! Directory and metadata reads rooted at the listing operands.
use super::{Sys, attributes, files::at2};
use crate::{
    Fd, errno,
    paths::{Cache, Inode, Paths, Status},
    sandbox,
};
use alloc::{string::String, vec::Vec};

struct Root {
    name: Vec<u8>,
    link: Result<Inode, i32>,
    followed: Option<Result<Inode, i32>>,
    parent: Option<Result<Status, i32>>,
}
impl Root {
    fn inode(&self, follow: bool) -> Result<&Inode, i32> {
        if follow {
            self.followed.as_ref().unwrap_or(&self.link)
        } else {
            &self.link
        }
        .as_ref()
        .map_err(|e| *e)
    }
}
pub struct Listing {
    roots: Vec<Root>,
    // Held open during listing; only this numbered proc entry can supply xattrs.
    attr_slot: Option<Fd>,
}
fn trimmed(p: &[u8]) -> &[u8] {
    let end = p
        .iter()
        .rposition(|&b| b != b'/')
        .map_or(usize::from(!p.is_empty()), |i| i + 1);
    &p[..end]
}
impl Listing {
    pub fn prepare(
        names: &[&[u8]],
        enumerate: bool,
        dot_parent: bool,
        follow_cli: bool,
    ) -> Result<Self, String> {
        Self::prepare_for(names, enumerate, dot_parent, follow_cli, true, Some(false))
    }
    pub fn usage(names: &[&[u8]], follow: bool) -> Result<Self, String> {
        Self::prepare_for(names, true, false, follow, false, Some(false))
    }
    fn prepare_for(
        names: &[&[u8]],
        enumerate: bool,
        dot_parent: bool,
        follow_cli: bool,
        attrs: bool,
        seal: Option<bool>,
    ) -> Result<Self, String> {
        let slot = attrs
            .then(|| crate::pin_directory(b"/proc/self/fd"))
            .transpose()?;
        // find evaluates -xdev after visiting the mount point itself.
        attributes::lookup_page(slot.as_ref().map(|f| f.0), false, seal != Some(false))?;
        let mut roots = Vec::new();
        for &n in names {
            let link = attributes::pin_operand(n, false);
            let symlink = link.as_ref().is_ok_and(|l| {
                l.metadata()
                    .is_ok_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFLNK)
            });
            let followed = symlink.then(|| attributes::pin_operand(n, true));
            let mut root = Root {
                name: n.to_vec(),
                link,
                followed,
                parent: None,
            };
            if enumerate
                && dot_parent
                && let Ok(dir) = root.inode(follow_cli)
                && dir
                    .metadata()
                    .is_ok_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFDIR)
            {
                let fd = unsafe {
                    libc::openat(
                        dir.0.0,
                        c"..".as_ptr(),
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                root.parent = Some(if fd < 0 {
                    Err(errno())
                } else {
                    Inode(Fd(fd)).extended(Cache::Default)
                });
            }
            roots.push(root);
        }
        let dirs = roots
            .iter()
            .filter(|_| enumerate)
            .filter_map(|r| r.inode(follow_cli).ok())
            .filter(|i| {
                i.metadata()
                    .is_ok_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFDIR)
            })
            .map(|i| &i.0)
            .collect::<Vec<_>>();
        if let Some(search) = seal {
            sandbox::for_listing(&dirs, slot.as_ref().map(|f| f.0), search)?;
        }
        Ok(Self {
            roots,
            attr_slot: slot,
        })
    }
    fn lookup<'p>(&self, path: &'p [u8]) -> Result<(&Root, Option<&'p [u8]>), i32> {
        if let Some(root) = self.roots.iter().find(|r| r.name == path) {
            return Ok((root, None));
        }
        self.roots
            .iter()
            .filter_map(|r| {
                let base = trimmed(&r.name);
                let rel = if base == b"/" {
                    path.strip_prefix(b"/")?
                } else {
                    path.strip_prefix(base)?.strip_prefix(b"/")?
                };
                Some((r, Some(rel)))
            })
            .max_by_key(|(r, _)| r.name.len())
            .ok_or(libc::EACCES)
    }
    pub(super) fn with_inode<T>(
        &self,
        p: &[u8],
        follow: bool,
        f: impl FnOnce(&Inode) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let (root, rel) = self.lookup(p)?;
        if let Some(rel) = rel {
            let dir = root.inode(true)?;
            let child = Inode(at2(
                dir.0.0,
                rel,
                libc::O_PATH | if follow { 0 } else { libc::O_NOFOLLOW },
            )?);
            f(&child)
        } else {
            f(root.inode(follow)?)
        }
    }
    pub fn stat(&self, p: &[u8], follow: bool) -> Result<Status, i32> {
        let (root, rel) = self.lookup(p)?;
        if rel == Some(b"..") {
            return *root.parent.as_ref().ok_or(libc::EACCES)?;
        }
        self.with_inode(p, follow, |i| {
            i.extended_at(Cache::Default, attributes::empty_path())
        })
    }
    pub fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> {
        self.with_inode(p, false, |i| i.target_at(attributes::empty_path()))
    }
    pub fn read_dir(&self, p: &[u8], include_dots: bool) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        let (root, rel) = self.lookup(p)?;
        let fd = at2(
            root.inode(true)?.0.0,
            rel.unwrap_or(b"."),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        attributes::directory_records(fd.0, include_dots)
    }
    fn select_attr(&self, p: &[u8], follow: bool) -> Result<(), i32> {
        self.with_inode(p, follow, |i| {
            if unsafe {
                libc::dup3(
                    i.0.0,
                    self.attr_slot.as_ref().ok_or(libc::EPERM)?.0,
                    libc::O_CLOEXEC,
                )
            } < 0
            {
                Err(errno())
            } else {
                Ok(())
            }
        })
    }
    pub fn xattr_names(&mut self, p: &[u8], follow: bool) -> Result<Vec<Vec<u8>>, i32> {
        self.select_attr(p, follow)?;
        let data = attributes::attr_bytes(|ptr, len| unsafe {
            libc::listxattr(attributes::attr_path(), ptr.cast(), len)
        });
        Ok(data?
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(<[u8]>::to_vec)
            .collect())
    }
    pub fn has_capability(&mut self, p: &[u8], follow: bool) -> bool {
        self.select_attr(p, follow).is_ok()
            && unsafe {
                libc::getxattr(
                    attributes::attr_path(),
                    c"security.capability".as_ptr(),
                    core::ptr::null_mut(),
                    0,
                )
            } >= 4
    }
}
impl Sys {
    pub fn terminal_columns(&self) -> Option<u16> {
        let mut w = core::mem::MaybeUninit::<libc::winsize>::uninit();
        (unsafe { libc::ioctl(1, libc::TIOCGWINSZ, w.as_mut_ptr()) } == 0)
            .then(|| unsafe { w.assume_init() }.ws_col)
    }
    pub fn cwd(&self) -> Result<Vec<u8>, i32> {
        Paths(()).cwd()
    }
}

impl Sys {
    pub fn start_search(&mut self, roots: &[Vec<u8>], follow: bool, actions: bool) -> Result<(), String> {
        let names = roots.iter().map(Vec::as_slice).collect::<Vec<_>>();
        self.search = Some(alloc::boxed::Box::new(Listing::prepare_for(
            &names,
            true,
            false,
            follow,
            false,
            (!actions).then_some(true),
        )?));
        Ok(())
    }
    pub fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some(list) = &self.search {
            return list.readlink(p);
        }
        self.paths.as_ref().ok_or(libc::EPERM)?.pin(p, false)?.target()
    }
    pub fn birth(&self, p: &[u8], follow: bool) -> Option<(i64, i64)> {
        let st = match &self.search {
            Some(list) => list.stat(p, follow).ok()?,
            None => self
                .paths
                .as_ref()?
                .pin(p, follow)
                .ok()?
                .extended(Cache::Default)
                .ok()?,
        };
        (st.stx_mask & libc::STATX_BTIME != 0).then_some((st.stx_btime.tv_sec, st.stx_btime.tv_nsec as i64))
    }
    pub fn search_entries(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        self.search.as_ref().ok_or(libc::EPERM)?.read_dir(p, false)
    }
    pub fn search_remove(&self, p: &[u8], expected: &libc::stat) -> Result<(), i32> {
        let (root, rel) = self.search.as_ref().ok_or(libc::EPERM)?.lookup(p)?;
        let (fd, name) = if let Some(rel) = rel {
            let (parent, leaf) = rel
                .iter()
                .rposition(|&c| c == b'/')
                .map_or((b".".as_slice(), rel), |n| (&rel[..n], &rel[n + 1..]));
            (
                at2(root.inode(true)?.0.0, parent, libc::O_PATH | libc::O_DIRECTORY)?,
                alloc::ffi::CString::new(leaf).map_err(|_| libc::EINVAL)?,
            )
        } else {
            super::removal::part(p)?
        };
        let st = self.rm_stat(fd.0, name.to_bytes())?;
        if (st.st_dev, st.st_ino) != (expected.st_dev, expected.st_ino) {
            return Err(libc::ESTALE);
        }
        self.rm_unlink(fd.0, name.to_bytes(), st.st_mode & libc::S_IFMT == libc::S_IFDIR)
    }
}
