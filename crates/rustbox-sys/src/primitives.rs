//! Linux interfaces for the ported core commands.
pub mod process_more;
pub mod storage_more;
mod timeout;
pub mod scheduler;
mod locking;
pub use locking::{Lock, LockMode, LockOutcome};
pub use timeout::TimeoutOutcome;
pub mod clocks;
mod resolver;
mod rtnetlink;
pub use rtnetlink::RouteSocket;
pub use resolver::{DnsPeer, WebStream};
mod environment;
mod password;
pub use environment::{LoginDevices, LoginHome, NewRoot, Redirect, redirect};
mod flush;
pub use flush::{Flush, flush};
mod files;
pub use files::{Files, Job};
pub(crate) mod removal;
pub use removal::AT_FDCWD;
pub(crate) mod attributes;
pub use attributes::AttrOp;
pub(crate) mod entries;
pub use entries::EntryOp;
mod listing;
pub(super) mod split;
pub use listing::Listing;
mod terminal;
pub use terminal::{Terminal,TermiosState};
mod shred;
pub use shred::Wipe;
mod resize;
pub use resize::{Entropy,Resize};
mod transfer;
use super::{errno, paths::Paths, sandbox, stream};
use alloc::{ffi::CString, string::String, vec::Vec};
use core::{ffi::CStr, mem::MaybeUninit};
pub use split::{Piece, Pieces};
pub use transfer::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Output,
    Uname,
    SetHostname,
    Mount,
    Unmount,
    UnmountReadOnly,
    SwapOn,
    SwapOff,
    TerminalName,
    Signal,
    SyncAll,
    SyncFile,
    SyncData,
    SyncFs,
    Processors,
    Sleep,
    Predicate,
    Metadata,
    Identity,
    Search,
    Date,
    Env,
    Tee,
    Dd,
    NamedInputs,
}
pub(crate) struct ByteMap<V>(Vec<(Vec<u8>, V)>);
impl<V> Default for ByteMap<V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}
impl<V> ByteMap<V> {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }
    pub(crate) fn insert(&mut self, key: Vec<u8>, val: V) {
        match self.0.binary_search_by(|(k, _)| k.as_slice().cmp(&key)) {
            Ok(i) => self.0[i].1 = val,
            Err(i) => self.0.insert(i, (key, val)),
        }
    }
    pub(crate) fn or_insert_with(&mut self, key: &[u8], f: impl FnOnce() -> V) -> &mut V {
        match self.0.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
            Ok(i) => &mut self.0[i].1,
            Err(i) => {
                self.0.insert(i, (key.to_vec(), f()));
                &mut self.0[i].1
            }
        }
    }
    pub(crate) fn get(&self, key: &[u8]) -> Option<&V> {
        self.0
            .binary_search_by(|(k, _)| k.as_slice().cmp(key))
            .ok()
            .map(|i| &self.0[i].1)
    }
    pub(crate) fn get_mut(&mut self, key: &[u8]) -> Option<&mut V> {
        self.0
            .binary_search_by(|(k, _)| k.as_slice().cmp(key))
            .ok()
            .map(|i| &mut self.0[i].1)
    }
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.0.iter().map(|(_, v)| v)
    }
}
impl<V> core::ops::Index<&[u8]> for ByteMap<V> {
    type Output = V;
    fn index(&self, key: &[u8]) -> &V {
        self.get(key).expect("missing ByteMap key")
    }
}

pub struct Sys {
    touch_new: ByteMap<(crate::Fd, CString)>,
    removal: Option<removal::Removal>,
    attrs: Option<attributes::Attributes>,
    entries: Option<entries::Entries>,
    input_id: Option<(u64, u64)>,
    clock: Option<[(i64, i64); 2]>,
    paths: Option<Paths>,
    search: Option<alloc::boxed::Box<Listing>>,
    files: Vec<(Vec<u8>, stream::Operand)>,
    zones: Option<stream::BuildRoot>,
    reference: Option<(Vec<u8>, Result<libc::stat, i32>)>,
    groups: Vec<u32>,
    real_uid: u32,
    real_gid: u32,
    uid: u32,
    gid: u32,
    tty: [bool; 3],
    stdin_tty_name: Result<Vec<u8>, i32>,
    cpus: [usize; 2],
}
pub struct UtsName {
    pub sysname: Vec<u8>,
    pub nodename: Vec<u8>,
    pub release: Vec<u8>,
    pub version: Vec<u8>,
    pub machine: Vec<u8>,
}
#[derive(PartialEq, Eq)]
pub enum FileKind {
    Dir,
    Symlink,
    Other,
}
impl Sys {
    #[inline]
    pub fn confine(access: Access) -> Result<Self, String> {
        let mut s = Self {
            removal: None,
            attrs: None,
            touch_new: Default::default(),
            entries: None,
            input_id: None,
            clock: None,
            paths: None,
            search: None,
            files: Vec::new(),
            zones: None,
            reference: None,
            groups: Vec::new(),
            real_uid: unsafe { libc::getuid() },
            real_gid: unsafe { libc::getgid() },
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            tty: [false; 3],
            stdin_tty_name: Err(libc::ENOTTY),
            cpus: [1; 2],
        };
        if access == Access::Search {
            s.paths = Some(Paths(()));
            let stamp = |r| clock(r).map_err(|_|super::failure("read clock"));
            s.clock = Some([stamp(false)?, stamp(true)?]);
        } else if access == Access::Identity {
            s.real_uid = unsafe { libc::getuid() };
            s.real_gid = unsafe { libc::getgid() };
            s.uid = unsafe { libc::geteuid() };
            s.gid = unsafe { libc::getegid() };
            let n = unsafe { libc::getgroups(0, core::ptr::null_mut()) };
            if n < 0 {
                return Err(super::failure("getgroups"));
            }
            s.groups.resize(n as usize, 0);
            if n > 0 && unsafe { libc::getgroups(n, s.groups.as_mut_ptr()) } < 0 {
                return Err(super::failure("getgroups"));
            }
            s.pin_inputs(&[b"/etc/passwd", b"/etc/group"], None)?;
        } else if matches!(
            access,
            Access::Date | Access::Env | Access::Tee | Access::Dd | Access::NamedInputs
        ) {
            s.tty = core::array::from_fn(|i| unsafe { libc::isatty(i as i32) == 1 });
            // The date parser pins its optional -f and -r operands after parsing.
        } else if access == Access::TerminalName {
            match Terminal::probe_stdin() {
                Ok(true) => {
                    s.tty[0] = true;
                    s.stdin_tty_name = Self::input_terminal();
                }
                Ok(false) => {}
                Err(e) => s.stdin_tty_name = Err(e),
            }
            stream::confine(&[])?;
        } else if access == Access::Metadata {
            s.paths = Some(Paths::confine()?);
        } else if access == Access::Predicate {
            s.uid = unsafe { libc::geteuid() };
            s.gid = unsafe { libc::getegid() };
            s.tty = core::array::from_fn(|i| unsafe { libc::isatty(i as i32) == 1 });
            s.paths = Some(Paths::predicate()?);
        } else {
            if access == Access::Processors {
                // The installed CPU set is independent of the calling thread's affinity.
                s.cpus = [processors::quota_count(), processors::installed()];
            }
            if matches!(access, Access::Sleep | Access::Uname | Access::SetHostname | Access::Signal | Access::Mount | Access::Unmount | Access::UnmountReadOnly | Access::SwapOn | Access::SwapOff) {
                sandbox::for_process(access)?;
            } else {
                stream::confine(&[])?;
            }
        }
        Ok(s)
    }
    fn pin_inputs(&mut self, names: &[&[u8]], root: Option<&[u8]>) -> Result<(), String> {
        let (files, zones) = stream::confine_with_root(names, root)?;
        self.files = names
            .iter()
            .zip(files)
            .map(|(k, v)| (k.to_vec(), v))
            .collect();
        self.zones = zones;
        Ok(())
    }
    pub fn checksum_inputs(&mut self, files: &[&[u8]], check: bool) -> Result<(), String> {
        self.pin_inputs(files, if check { Some(b".") } else { None })
    }
    /// Preserve operand order and continue after a bad file, including across workers.
    pub fn checksum_reports(
        &mut self,
        files: &[&[u8]],
        check: bool,
        report: impl Fn(&mut Self, &[&[u8]]) -> i32,
    ) -> Result<i32, String> {
        let count = super::rewrite::report_limit()?;
        if files.len() <= count {
            self.checksum_inputs(files, check)?;
            return Ok(report(self, files));
        }
        let mut failed = false;
        for group in files.chunks(count) {
            let code = super::rewrite::child(|| {
                self.checksum_inputs(group, check)?;
                stream::exit(report(self, group))
            })?;
            failed |= code != 0;
        }
        Ok(i32::from(failed))
    }
    pub fn checksum_member(&self, name: &[u8]) -> Result<stream::Reader, i32> {
        let root = self.zones.as_ref().ok_or(libc::EACCES)?;
        stream::rooted_reader(&root.0, name)
            .map_err(|_| libc::EACCES)?
            .ok_or(libc::ENOENT)
    }
    pub fn date_inputs(
        &mut self,
        batch: Option<&[u8]>,
        reference: Option<&[u8]>,
    ) -> Result<(), String> {
        let timestamp = |res| clock(res).map_err(|e| alloc::format!("read clock: Linux errno {e}"));
        self.clock = Some([timestamp(false)?, timestamp(true)?]);
        self.reference = reference.map(|p| (p.to_vec(), Paths::snapshot(p)));
        let mut names: Vec<&[u8]> =
            alloc::vec![b"/etc/localtime", b"/usr/lib/locale/locale-archive"];
        names.extend(batch);
        let zones = b"/usr/share/zoneinfo";
        let root = super::pin_directory(zones).ok().map(|_| zones.as_slice());
        self.pin_inputs(&names, root)
    }
    pub fn reader(&self, name: &[u8]) -> Result<stream::Reader, i32> {
        self.input(name, false)
    }
    pub fn config_reader(&self, name: &[u8]) -> Result<stream::Reader, i32> {
        self.input(name, true)
    }
    fn input(&self, name: &[u8], config: bool) -> Result<stream::Reader, i32> {
        if let Some((_, f)) = self.files.iter().find(|(n, _)| n == name) {
            return if config { f.open_regular() } else { f.open().map_err(|_| libc::EIO) };
        }
        let rel = name
            .strip_prefix(b"/usr/share/zoneinfo/")
            .ok_or(libc::EACCES)?;
        self.zones
            .as_ref()
            .ok_or(libc::ENOENT)?
            .open(rel)
            .map_err(|_| libc::ENOENT)
    }
    pub fn read_file(&self, name: &[u8]) -> Result<Vec<u8>, i32> {
        read_contents(self.reader(name)?)
    }
    // init requires matching real, effective and saved IDs.
    pub fn getuid(&self) -> u32 {
        self.real_uid
    }
    pub fn getgid(&self) -> u32 {
        self.real_gid
    }
    pub fn getgroups(&self) -> Result<Vec<u32>, i32> {
        Ok(self.groups.clone())
    }
    pub fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
        self.clock.map(|v| v[0]).ok_or(libc::EPERM)
    }
    pub fn clock_getres_id(&self, _: i32) -> Result<(i64, i64), i32> {
        self.clock.map(|v| v[1]).ok_or(libc::EPERM)
    }
    pub fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
        let name = CString::new(name).ok()?;
        let value = unsafe { libc::getenv(name.as_ptr()) };
        (!value.is_null()).then(|| unsafe { CStr::from_ptr(value) }.to_bytes().to_vec())
    }
    pub fn write_stdout(&self, b: &[u8]) -> Result<(), i32> {
        super::write_all(1, b)
    }
    pub fn write_stderr(&self, b: &[u8]) -> Result<(), i32> {
        super::write_all(2, b)
    }
    pub fn getcwd(&self) -> Result<Vec<u8>, i32> {
        self.paths.as_ref().ok_or(libc::EPERM)?.cwd()
    }
    pub fn zone_file(path: &[u8]) -> Result<Vec<u8>, i32> {
        let name = path.strip_prefix(b"/usr/share/zoneinfo/").ok_or(libc::EACCES)?;
        let dir = super::pin_directory(b"/usr/share/zoneinfo").map_err(|_| libc::ENOENT)?;
        let reader = stream::rooted_reader(&dir, name).map_err(|_| libc::EACCES)?.ok_or(libc::ENOENT)?;
        read_contents(reader)
    }
    pub fn move_mount(&self, source:&[u8], target:&[u8]) -> Result<(),String> {
        self.mount(source, target, b"", libc::MS_MOVE, b"")
    }
    pub fn pivot_root(&self, new:&[u8], old:&[u8]) -> Result<(),String> {
        let (new,old)=(crate::path(new)?,crate::path(old)?);
        if unsafe {libc::syscall(libc::SYS_pivot_root,new.as_ptr(),old.as_ptr())}!=0 {
            return Err(crate::failure("pivot_root"));
        }
        Ok(())
    }
    pub fn mount(&self, source: &[u8], target: &[u8], kind: &[u8], flags: u64, data: &[u8]) -> Result<(), String> {
        let (s, t, k, d) = (crate::path(source)?, crate::path(target)?, crate::path(kind)?, crate::path(data)?);
        let options = if data.is_empty() { core::ptr::null() } else { d.as_ptr().cast() };
        if unsafe { libc::mount(s.as_ptr(), t.as_ptr(), k.as_ptr(), flags, options) } != 0 {
            return Err(crate::failure("mount"));
        }
        Ok(())
    }
    /// Returns true if a busy mount was made read-only instead.
    pub fn unmount(&self, target: &[u8], lazy: bool, readonly: bool) -> Result<bool, String> {
        let target = crate::path(target)?;
        let flags = if lazy { libc::MNT_DETACH } else { 0 };
        if unsafe { libc::umount2(target.as_ptr(), flags) } == 0 {
            return Ok(false);
        }
        if !readonly || errno() != libc::EBUSY {
            return Err(crate::failure("umount"));
        }
        // Change only this mount's read-only bit, retaining all other attributes.
        let attr = libc::mount_attr {
            attr_set: libc::MOUNT_ATTR_RDONLY, attr_clr: 0, propagation: 0, userns_fd: 0,
        };
        if unsafe {
            libc::syscall(libc::SYS_mount_setattr, libc::AT_FDCWD, target.as_ptr(),
                0u32, &attr, core::mem::size_of_val(&attr))
        } != 0 {
            return Err(crate::failure("remount read-only"));
        }
        Ok(true)
    }
    pub fn disk_usage_inputs(sync: bool) -> Result<(Vec<u8>, Paths), String> {
        let reader = stream::named_reader(b"/proc/self/mountinfo")?;
        let table = read_contents(reader).map_err(|e| alloc::format!("df: mountinfo: Linux errno {e}"))?;
        if sync && unsafe { libc::syscall(libc::SYS_sync) } < 0 {
            return Err(crate::failure("df: sync"));
        }
        Ok((table, Paths::confine()?))
    }
    pub fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> {
        Ok(self
            .paths
            .as_ref()
            .ok_or(libc::EPERM)?
            .pin(path, true)?
            .filesystem()?
            .f_namelen as usize)
    }
    pub fn stat(&self, path: &[u8], follow: bool) -> Result<libc::stat, i32> {
        if let Some(list)=&self.search {
            return list.with_inode(path,follow,|i|i.metadata());
        }
        if let Some((name, stat)) = &self.reference
            && name == path
            && follow
        {
            return *stat;
        }
        self.paths
            .as_ref()
            .ok_or(libc::EPERM)?
            .pin(path, follow)?
            .metadata()
    }
    pub fn euidaccess(&self, path: &[u8], mode: i32) -> Result<(), i32> {
        if let Some(list)=&self.search {
            return list.with_inode(path,true,|i|i.check_access_at(mode,attributes::empty_path()));
        }
        self.paths
            .as_ref()
            .ok_or(libc::EPERM)?
            .pin(path, true)?
            .check_access(mode)
    }
    pub fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> {
        Ok(
            match self.stat(path,false)?.st_mode & libc::S_IFMT {libc::S_IFLNK=>FileKind::Symlink,libc::S_IFDIR=>FileKind::Dir,_=>FileKind::Other
            },
        )
    }
    pub fn session_exists(pid: i32) -> Result<bool, String> {
        if pid <= 0 {
            return Ok(false);
        }
        if unsafe { libc::kill(pid, 0) } == 0 {
            return Ok(true);
        }
        match errno() {
            libc::ESRCH => Ok(false),
            libc::EPERM => Ok(true),
            e => Err(alloc::format!("session probe: Linux errno {e}")),
        }
    }
    pub fn input_terminal() -> Result<Vec<u8>, i32> {
                let mut buf = [0u8; libc::PATH_MAX as usize];
                let rc = unsafe { libc::ttyname_r(0, buf.as_mut_ptr().cast(), buf.len()) };
                if rc == 0 {
                    CStr::from_bytes_until_nul(&buf)
                        .map(|name| name.to_bytes().to_vec())
                        .map_err(|_| libc::EIO)
                } else {
                    Err(rc)
                }
    }
    pub fn stdin_tty_name(&self) -> Result<&[u8], i32> {
        self.stdin_tty_name.as_deref().map_err(|e| *e)
    }
    pub fn kill_signal(&self, pid: i32, signal: i32) -> Result<(), i32> {
        if unsafe { libc::kill(pid, signal) } < 0 {
            Err(errno())
        } else {
            Ok(())
        }
    }
    pub fn is_tty(&self, fd: i32) -> bool {
        self.tty.get(fd as usize).copied().unwrap_or(false)
    }
    pub fn geteuid(&self) -> u32 {
        self.uid
    }
    pub fn getegid(&self) -> u32 {
        self.gid
    }
    pub fn nproc(&self, all: bool) -> usize {
        self.cpus[usize::from(all)]
    }
    pub fn uname(&self) -> Result<UtsName, i32> {
        let mut st = MaybeUninit::uninit();
        if unsafe { libc::uname(st.as_mut_ptr()) } < 0 {
            return Err(errno());
        }
        let st = unsafe { st.assume_init() };
        let bytes = |b: &[libc::c_char]| {
            b.iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as u8)
                .collect()
        };
        Ok(UtsName {
            sysname: bytes(&st.sysname),
            nodename: bytes(&st.nodename),
            release: bytes(&st.release),
            version: bytes(&st.version),
            machine: bytes(&st.machine),
        })
    }
    pub fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> {
        let mut req = libc::timespec {
            tv_sec: secs.min(i64::MAX as u64) as i64,
            tv_nsec: if secs > i64::MAX as u64 { 999_999_999 } else { nsecs.into() },
        };
        loop {
            let mut left = MaybeUninit::<libc::timespec>::uninit();
            if unsafe { libc::syscall(libc::SYS_nanosleep, &req, left.as_mut_ptr()) } == 0 {
                return Ok(());
            }
            let e = errno();
            if e != libc::EINTR {
                return Err(e);
            }
            req = unsafe { left.assume_init() };
        }
    }
}

fn clock(resolution: bool) -> Result<(i64, i64), i32> {
    let mut ts = MaybeUninit::uninit();
    let rc = if resolution {
        unsafe { libc::clock_getres(libc::CLOCK_REALTIME, ts.as_mut_ptr()) }
    } else {
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, ts.as_mut_ptr()) }
    };
    if rc != 0 {
        return Err(errno());
    }
    let ts = unsafe { ts.assume_init() };
    Ok((ts.tv_sec, ts.tv_nsec))
}
pub fn read_contents(reader: stream::Reader) -> Result<Vec<u8>, i32> {
    read_limited(reader, 128 << 20)
}

pub fn read_limited(reader: stream::Reader, limit: usize) -> Result<Vec<u8>, i32> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|_| libc::EIO)?;
        if n == 0 {
            return Ok(data);
        }
        if n > limit - data.len() {
            return Err(libc::EFBIG);
        }
        data.extend_from_slice(&buf[..n]);
    }
}

/// Query Linux libc before sealing the process for output. A negative result
/// with unchanged errno denotes an indeterminate limit.
pub fn configuration(args: &[&[u8]]) -> Result<String, String> {
    use alloc::string::ToString;
    let (key, pin) = match args {
        [b"PATH"] => {
            let mut buf = [0u8; 256];
            // SAFETY: confstr writes at most buf.len() bytes, including NUL.
            let n = unsafe { libc::confstr(libc::_CS_PATH, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 || n > buf.len() {
                return Err("getconf: cannot read standard path".into());
            }
            return Ok(String::from_utf8_lossy(&buf[..n - 1]).into_owned());
        }
        [b"LONG_BIT"] => return Ok(libc::c_long::BITS.to_string()),
        // musl's sysconf can return a count even when the underlying
        // observation failed. Check the kernel result before using it.
        [b"_NPROCESSORS_ONLN" | b"_NPROCESSORS_CONF"] => {
            let mut count = 0u32;
            for word in scheduler::affinity(0)? {
                count += word.count_ones();
            }
            return Ok(count.to_string());
        }
        [name @ (b"_PHYS_PAGES" | b"_AVPHYS_PAGES")] => {
            // SAFETY: sysinfo consists of integer fields and reserved bytes.
            let mut info: libc::sysinfo = unsafe { core::mem::zeroed() };
            if unsafe { libc::sysinfo(&mut info) } != 0 {
                return Err(super::failure("getconf"));
            }
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if page <= 0 {
                return Err("getconf: cannot read page size".into());
            }
            let units = if *name == b"_PHYS_PAGES" { info.totalram } else { info.freeram };
            let bytes = u128::from(units) * u128::from(info.mem_unit);
            return Ok((bytes / page as u128).to_string());
        }
        [name] => (match *name {
            b"PAGE_SIZE" | b"PAGESIZE" => libc::_SC_PAGESIZE,
            b"_POSIX_VERSION" => libc::_SC_VERSION,
            b"ARG_MAX" => libc::_SC_ARG_MAX,
            b"NGROUPS_MAX" => libc::_SC_NGROUPS_MAX,
            b"OPEN_MAX" => libc::_SC_OPEN_MAX,
            b"CHILD_MAX" => libc::_SC_CHILD_MAX,
            b"STREAM_MAX" => libc::_SC_STREAM_MAX,
            b"TZNAME_MAX" => libc::_SC_TZNAME_MAX,
            b"LOGIN_NAME_MAX" => libc::_SC_LOGIN_NAME_MAX,
            b"CLK_TCK" => libc::_SC_CLK_TCK,
            _ => return Err("getconf: expected a system variable".into()),
        }, None),
        [name, file] => (match *name {
            b"NAME_MAX" => libc::_PC_NAME_MAX,
            b"PATH_MAX" => libc::_PC_PATH_MAX,
            b"LINK_MAX" => libc::_PC_LINK_MAX,
            b"PIPE_BUF" => libc::_PC_PIPE_BUF,
            _ => return Err("getconf: expected a path variable".into()),
        }, Some(match stream::pin_file(file) {
            Ok(fd) => fd,
            Err(e) => return Err(alloc::format!("getconf: Linux errno {e}")),
        })),
        _ => return Err("getconf: expected VARIABLE [PATH]".into()),
    };
    // Resolve once, even for constant limits. Keep the descriptor alive
    // through the errno check so close cannot change the observed result.
    // SAFETY: errno is thread-local and the descriptor is owned here.
    let n = unsafe {
        *libc::__errno_location() = 0;
        if let Some(fd) = &pin {
            libc::fpathconf(fd.0, key)
        } else {
            libc::sysconf(key)
        }
    };
    if n >= 0 { Ok(n.to_string()) }
    else if errno() == 0 { Ok("undefined".into()) }
    else { Err(super::failure("getconf")) }
}

mod processors;

impl Sys {
    /// Name lookup on a known terminal may fail independently of the probe.
    pub fn stdin_probe_error(&self) -> Option<i32> {
        match self.stdin_tty_name {
            Err(error) if !self.tty[0] && error != libc::ENOTTY => Some(error),
            _ => None,
        }
    }
}
