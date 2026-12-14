//! Inode handles for metadata operations. Descendant symlinks resolve beneath the pinned root.
use super::Sys;
use crate::{Fd, errno, metadata::dirent, sandbox, stat, stream};
use alloc::{collections::BTreeMap, ffi::CString, string::String, vec::Vec};
use core::mem::size_of;

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum AttrOp {
    Mode,
    Owner,
    Read,
    Xattr,
    Acl,
    Touch(bool),
}
struct Handle {
    pin: Fd,
    data: Option<Fd>,
}
struct Target {
    link: Result<Handle, i32>,
    followed: Option<Result<Handle, i32>>,
    children: Result<Vec<(Vec<u8>, u8)>, i32>,
}
#[derive(Default)]
pub(crate) struct Attributes(BTreeMap<Vec<u8>, Target>);

fn opened(raw: i32) -> Result<Fd, i32> {
    if raw < 0 { Err(errno()) } else { Ok(Fd(raw)) }
}
fn cstr(p: &[u8]) -> Result<CString, i32> {
    CString::new(p).map_err(|_| libc::EINVAL)
}
pub(super) fn pin_operand(p: &[u8], follow: bool) -> Result<crate::paths::Inode, i32> {
    pin_at(libc::AT_FDCWD, p, follow).map(crate::paths::Inode)
}
fn pin_at(base: i32, p: &[u8], follow: bool) -> Result<Fd, i32> {
    let p = cstr(p)?;
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW }) as u64;
    how.resolve = if base == libc::AT_FDCWD {
        libc::RESOLVE_NO_MAGICLINKS
    } else {
        libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV
    };
    opened(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            base,
            p.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        ) as i32
    })
}
fn handle(base: i32, p: &[u8], follow: bool, op: AttrOp) -> Result<Handle, i32> {
    let pin = pin_at(base, p, follow)?;
    let typ = stat(pin.0).map_err(|_| errno())?.st_mode & libc::S_IFMT;
    let data = if matches!(op, AttrOp::Read | AttrOp::Xattr | AttrOp::Acl | AttrOp::Mode)
        && matches!(typ, libc::S_IFDIR | libc::S_IFREG)
    {
        let proc = crate::proc_fd_cstr(pin.0);
        opened(unsafe {
            libc::open(
                proc.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        })
        .ok()
    } else {
        None
    };
    Ok(Handle { pin, data })
}
fn list(pin: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
    let fd = opened(unsafe {
        libc::openat(
            pin,
            c".".as_ptr(),
            libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
        )
    })?;
    dir_entries(fd.0)
}
pub(crate) fn dir_entries(fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
    directory_records(fd, false)
}
pub(super) fn directory_records(fd: i32, include_dots: bool) -> Result<Vec<(Vec<u8>, u8)>, i32> {
    let mut result = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
        if n == 0 {
            return Ok(result);
        }
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(errno());
        }
        let mut records = &buf[..n as usize];
        while !records.is_empty() {
            let (ty, name) = dirent(&mut records).map_err(|_| libc::EIO)?;
            if include_dots || (name != b"." && name != b"..") {
                result.push((name.to_vec(), ty))
            }
        }
    }
}
fn child(parent: &[u8], leaf: &[u8]) -> Vec<u8> {
    let mut p = parent.to_vec();
    if !p.is_empty() && !p.ends_with(b"/") {
        p.push(b'/')
    }
    p.extend_from_slice(leaf);
    p
}
impl Target {
    fn handle(&self, follow: bool) -> Result<&Handle, i32> {
        let h = if follow {
            self.followed.as_ref().unwrap_or(&self.link)
        } else {
            &self.link
        };
        h.as_ref().map_err(|e| *e)
    }
}
impl Attributes {
    fn collect(
        &mut self,
        root: i32,
        rel: &[u8],
        name: &[u8],
        op: AttrOp,
        recurse: bool,
        follow: bool,
        follow_children: bool,
        ancestors: &mut Vec<(u64, u64)>,
    ) -> Result<(), String> {
        let lookup = if root == libc::AT_FDCWD { name } else { rel };
        let link = handle(root, lookup, false, op);
        let symlink = link
            .as_ref()
            .is_ok_and(|h| stat(h.pin.0).is_ok_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFLNK));
        let followed = (follow && symlink).then(|| handle(root, lookup, true, op));
        let mut target = Target {
            link,
            followed,
            children: Err(libc::ENOTDIR),
        };
        if recurse && let Ok(h) = target.handle(follow) {
            let fd = h.pin.0;
            let st = stat(fd)?;
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                let id = (st.st_dev, st.st_ino);
                if ancestors.len() >= 128 || ancestors.contains(&id) {
                    target.children = Err(libc::ELOOP)
                } else {
                    ancestors.push(id);
                    let children = list(fd);
                    if let Ok(children) = &children {
                        for (leaf, _) in children {
                            let base = if root == libc::AT_FDCWD { fd } else { root };
                            self.collect(
                                base,
                                &child(rel, leaf),
                                &child(name, leaf),
                                op,
                                true,
                                follow_children,
                                follow_children,
                                ancestors,
                            )?;
                        }
                    }
                    ancestors.pop();
                    target.children = children;
                }
            }
        }
        self.0.insert(name.to_vec(), target);
        Ok(())
    }
}
// Reserve one low, read-only anonymous page. Its first byte is the only
// pathname accepted by the metadata seccomp profile. No file or existing
// mapping is replaced. Both supported Linux ABIs have at most 64 KiB pages.
static EMPTY_ADDR: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
pub(crate) fn empty_path() -> *const libc::c_char {
    EMPTY_ADDR.load(core::sync::atomic::Ordering::Acquire) as *const _
}
pub(crate) const LOOKUPS: [i32; 4] = [
    libc::O_PATH,
    libc::O_PATH | libc::O_NOFOLLOW,
    libc::O_PATH | libc::O_DIRECTORY,
    libc::O_RDONLY | libc::O_DIRECTORY,
];
pub(crate) fn lookup_arg(index: usize) -> *const libc::open_how {
    (empty_path() as usize + 8 + index * size_of::<libc::open_how>()) as *const _
}
pub(super) fn pin_empty() -> Result<(), String> {
    pin_metadata_page(None)
}
pub(crate) fn attr_path() -> *const libc::c_char {
    (empty_path() as usize + 128) as *const _
}
pub(super) fn pin_metadata_page(slot: Option<i32>) -> Result<(), String> {
    pin_page(slot, false)
}
pub(super) fn pin_page(slot: Option<i32>, extraction: bool) -> Result<(), String> {
    lookup_page(slot, extraction, false)
}
pub(super) fn lookup_page(slot: Option<i32>, extraction: bool, search: bool) -> Result<(), String> {
    if !empty_path().is_null() {
        return if slot.is_some() || extraction {
            Err("listing metadata page already initialized".into())
        } else {
            Ok(())
        };
    }
    for addr in (0x10000usize..=0x1000000).step_by(0x10000) {
        let p = unsafe {
            libc::mmap(
                addr as *mut _,
                256,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            if matches!(errno(), libc::EEXIST | libc::EPERM) {
                continue;
            }
            return Err(crate::failure("reserve metadata pathname"));
        }
        if p as usize != addr {
            unsafe { libc::munmap(p, 1) };
            return Err("fixed non-replacing mapping unavailable".into());
        }
        for (i, flags) in LOOKUPS.iter().enumerate() {
            let mut how: libc::open_how = unsafe { core::mem::zeroed() };
            how.flags = (flags | libc::O_CLOEXEC) as u64;
            how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS;
            if !search { how.resolve |= libc::RESOLVE_NO_XDEV; }
            if extraction {
                how.resolve |= libc::RESOLVE_NO_SYMLINKS;
            }
            unsafe {
                (p.byte_add(8).cast::<libc::open_how>()).add(i).write(how);
            }
        }
        if let Some(fd) = slot {
            let name = crate::proc_fd_cstr(fd);
            let nb = name.as_bytes_no_nul();
            // The zeroed page supplies the terminator. open_how templates end before byte 128.
            unsafe {
                core::ptr::copy_nonoverlapping(nb.as_ptr(), p.cast::<u8>().add(128), nb.len())
            };
        }
        if unsafe { libc::mprotect(p, 256, libc::PROT_READ) } < 0 {
            return Err(crate::failure("protect metadata arguments"));
        }
        EMPTY_ADDR.store(addr, core::sync::atomic::Ordering::Release);
        return Ok(());
    }
    Err("cannot reserve a low metadata pathname page".into())
}
impl Sys {
    pub fn wall_time() -> Result<(i64, i64), i32> {
        super::clock(false)
    }
    pub fn timezone_bytes(path: &[u8]) -> Result<Vec<u8>, i32> {
        if path == b"/etc/localtime" {
            return Self::named_read(path);
        }
        let rel = path
            .strip_prefix(b"/usr/share/zoneinfo/")
            .ok_or(libc::EACCES)?;
        let root = crate::pin_directory(b"/usr/share/zoneinfo").map_err(|_| libc::ENOENT)?;
        super::read_contents(
            stream::rooted_reader(&root, rel)
                .map_err(|_| libc::EACCES)?
                .ok_or(libc::ENOENT)?,
        )
    }
    pub fn touch_inputs(
        &mut self,
        paths: &[&[u8]],
        create: bool,
        follow: bool,
    ) -> Result<(), String> {
        let mut attrs = Attributes::default();
        let op = AttrOp::Touch(paths.contains(&b"-".as_slice()));
        for &p in paths {
            if p == b"-" {
                continue;
            }
            attrs.collect(
                libc::AT_FDCWD,
                b"",
                p,
                op,
                false,
                follow,
                false,
                &mut Vec::new(),
            )?;
            if create && matches!(&attrs.0[p].link, Err(libc::ENOENT)) {
                let split = p.iter().rposition(|&b| b == b'/');
                let (dir, leaf) = split.map_or((b".".as_slice(), p), |i| (&p[..=i], &p[i + 1..]));
                if !leaf.is_empty()
                    && let Ok(d) = crate::pin_directory(dir)
                {
                    self.touch_new.insert(
                        p.to_vec(),
                        (d, cstr(leaf).map_err(|_| "invalid file name")?),
                    );
                }
            }
        }
        pin_empty()?;
        let parents = self.touch_new.values().map(|(d, _)| d).collect::<Vec<_>>();
        sandbox::for_touch(op, &parents)?;
        self.attrs = Some(attrs);
        Ok(())
    }
    pub fn touch_time(
        &mut self,
        name: &[u8],
        follow: bool,
        times: Option<[(i64, i64); 2]>,
    ) -> Result<(), i32> {
        let fd = if name == b"-" {
            1
        } else if self.target(name)?.link.is_err()
            && let Some((dir, leaf)) = self.touch_new.get(name)
        {
            let raw = unsafe {
                libc::syscall(
                    libc::SYS_openat,
                    dir.0,
                    leaf.as_ptr(),
                    super::entries::EXCLUSIVE,
                    0o666u32,
                ) as i32
            };
            let pin = opened(raw)?;
            let fd = pin.0;
            self.attrs
                .as_mut()
                .ok_or(libc::EPERM)?
                .0
                .get_mut(name)
                .ok_or(libc::EACCES)?
                .link = Ok(Handle { pin, data: None });
            fd
        } else {
            self.target(name)?.handle(follow)?.pin.0
        };
        let ts = times.map(|pair| pair.map(|(tv_sec, tv_nsec)| libc::timespec { tv_sec, tv_nsec }));
        let ptr = ts.as_ref().map_or(core::ptr::null(), |pair| pair.as_ptr());
        let rc = unsafe {
            libc::syscall(
                libc::SYS_utimensat,
                fd,
                empty_path(),
                ptr,
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc < 0 { Err(errno()) } else { Ok(()) }
    }
    pub fn attr_inputs(
        &mut self,
        paths: &[&[u8]],
        op: AttrOp,
        recursive: bool,
        follow: bool,
        follow_children: bool,
        protect: Option<(u64, u64)>,
    ) -> Result<(), String> {
        let mut attrs = Attributes::default();
        let mut ancestors = protect.into_iter().collect::<Vec<_>>();
        for p in paths {
            attrs.collect(
                libc::AT_FDCWD,
                b"",
                p,
                op,
                recursive,
                follow,
                follow_children,
                &mut ancestors,
            )?;
        }
        pin_empty()?;
        sandbox::for_attributes(op)?;
        self.attrs = Some(attrs);
        Ok(())
    }
    fn target(&self, path: &[u8]) -> Result<&Target, i32> {
        self.attrs
            .as_ref()
            .and_then(|a| a.0.get(path))
            .ok_or(libc::EACCES)
    }
    pub fn attr_stat(&self, path: &[u8], follow: bool) -> Result<libc::stat, i32> {
        let h = self.target(path)?.handle(follow)?;
        stat(h.pin.0).map_err(|_| errno())
    }
    pub fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        self.target(path)?.children.clone()
    }
    pub fn named_read(path: &[u8]) -> Result<Vec<u8>, i32> {
        let r = stream::Operand::explicit(path)
            .open()
            .map_err(|_| libc::EACCES)?;
        super::read_contents(r)
    }
    pub fn reference_stat(path: &[u8], follow: bool) -> Result<libc::stat, i32> {
        let h = handle(libc::AT_FDCWD, path, follow, AttrOp::Mode)?;
        stat(h.pin.0).map_err(|_| errno())
    }
    pub fn change_mode(&self, path: &[u8], mode: u32, follow: bool) -> Result<(), i32> {
        let handle = self.target(path)?.handle(follow)?;
        let fd = handle.pin.0;
        // fchmodat2 has Linux syscall number 452 on both supported targets.
        let n = unsafe {
            libc::syscall(
                452,
                fd,
                empty_path(),
                mode,
                libc::AT_EMPTY_PATH | if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW },
            )
        };
        if n == 0 { return Ok(()); }
        let error = errno();
        if error == libc::ENOSYS && let Some(data) = &handle.data {
            if unsafe { libc::fchmod(data.0, mode) } == 0 { return Ok(()); }
            return Err(errno());
        }
        Err(error)
    }
    pub fn chown_path(
        &self,
        path: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        follow: bool,
    ) -> Result<(), i32> {
        let fd = self.target(path)?.handle(follow)?.pin.0;
        let n = unsafe {
            libc::fchownat(
                fd,
                empty_path(),
                uid.unwrap_or(u32::MAX),
                gid.unwrap_or(u32::MAX),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if n == 0 { Ok(()) } else { Err(errno()) }
    }
    fn attr_fd(&self, p: &[u8], follow: bool) -> Result<i32, i32> {
        let h = self.target(p)?.handle(follow)?;
        h.data.as_ref().map(|d| d.0).ok_or(libc::EACCES)
    }
    pub fn xattr_get(&self, p: &[u8], name: &[u8], follow: bool) -> Result<Vec<u8>, i32> {
        let fd = self.attr_fd(p, follow)?;
        let n = cstr(name)?;
        attr_bytes(|ptr, len| unsafe { libc::fgetxattr(fd, n.as_ptr(), ptr, len) })
    }
    pub fn xattr_list(&self, p: &[u8], follow: bool) -> Result<Vec<Vec<u8>>, i32> {
        let fd = self.attr_fd(p, follow)?;
        let bytes = attr_bytes(|ptr, len| unsafe { libc::flistxattr(fd, ptr.cast(), len) })?;
        Ok(bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(<[u8]>::to_vec)
            .collect())
    }
    pub fn xattr_set(
        &self,
        p: &[u8],
        name: &[u8],
        value: &[u8],
        flags: i32,
        follow: bool,
    ) -> Result<(), i32> {
        let fd = self.attr_fd(p, follow)?;
        let n = cstr(name)?;
        let rc =
            unsafe { libc::fsetxattr(fd, n.as_ptr(), value.as_ptr().cast(), value.len(), flags) };
        if rc == 0 { Ok(()) } else { Err(errno()) }
    }
    pub fn xattr_remove(&self, p: &[u8], name: &[u8], follow: bool) -> Result<(), i32> {
        let fd = self.attr_fd(p, follow)?;
        let n = cstr(name)?;
        if unsafe { libc::fremovexattr(fd, n.as_ptr()) } == 0 {
            Ok(())
        } else {
            Err(errno())
        }
    }
}
pub(super) fn attr_bytes(
    get: impl Fn(*mut core::ffi::c_void, usize) -> isize,
) -> Result<Vec<u8>, i32> {
    let mut stack = [0u8; 256];
    let n = get(stack.as_mut_ptr().cast(), stack.len());
    if n >= 0 {
        return Ok(stack[..n as usize].to_vec());
    }
    let err = errno();
    if err != libc::ERANGE {
        return Err(err);
    }
    let mut buf = alloc::vec![0u8; 65536];
    let n = get(buf.as_mut_ptr().cast(), buf.len());
    if n < 0 {
        return Err(errno());
    }
    buf.truncate(n as usize);
    Ok(buf)
}
