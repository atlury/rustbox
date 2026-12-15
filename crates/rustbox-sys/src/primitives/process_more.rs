//! Session creation and accounting for the current single-threaded launcher.
use super::{Sys, errno};
use crate::failure;
use alloc::string::String;
use core::mem::MaybeUninit;

pub fn session(sys: &Sys, force: bool, wait: bool, terminal: bool) -> Result<(), String> {
    if force || unsafe { libc::getpgrp() } == sys.getpid() {
        sys.env_change_signals(&[(libc::SIGCHLD, 1)], &[], &[])
            .map_err(|_| "SIGCHLD unavailable")?;
        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(failure("fork"));
        }
        if child > 0 {
            if !wait {
                crate::stream::exit(0)
            }
            let mut status = 0;
            while unsafe { libc::waitpid(child, &mut status, 0) } < 0 {
                if errno() != libc::EINTR {
                    return Err(failure("waitpid"));
                }
            }
            crate::stream::exit(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            })
        }
    }
    if unsafe { libc::setsid() } < 0 {
        return Err(failure("setsid"));
    }
    if terminal && unsafe { libc::ioctl(0, libc::TIOCSCTTY, 0) } < 0 {
        return Err(failure("acquire terminal"));
    }
    Ok(())
}

pub fn usage() -> Result<[u64; 3], String> {
    let mut ru = MaybeUninit::zeroed();
    if unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, ru.as_mut_ptr()) } < 0 {
        return Err(failure("getrusage"));
    }
    let ru = unsafe { ru.assume_init() };
    let us = |t: libc::timeval| (t.tv_sec as u64) * 1_000_000 + (t.tv_usec as u64);
    let wall = super::timeout::clock().map_err(|_| "monotonic clock unavailable")?;
    Ok([wall.as_micros() as u64, us(ru.ru_utime), us(ru.ru_stime)])
}

pub fn ticks() -> Result<u64, String> {
    let n = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if n > 0 {
        Ok(n as u64)
    } else {
        Err("clock tick rate unavailable".into())
    }
}

use super::attributes::{dir_entries, pin_operand};
use crate::{Fd, path, paths::Inode};
use alloc::{format, vec::Vec};

fn directory(at: i32, name: &[u8]) -> Result<Fd, String> {
    let fd = unsafe {
        libc::openat(
            at,
            path(name)?.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(failure("open proc directory"))
    } else {
        Ok(Fd(fd))
    }
}
fn numbered(dir: &Fd) -> Result<Vec<u32>, String> {
    let mut names = Vec::new();
    for (entry, _) in dir_entries(dir.0).map_err(|_| "cannot list proc directory")? {
        if let Some(id) = core::str::from_utf8(&entry)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        {
            names.push(id);
        }
    }
    names.sort_unstable();
    Ok(names)
}

// Pin each task directory before inspecting its links so PID recycling cannot
// retarget later lookups. fstatat obtains metadata without opening a process's
// files. The kernel checks access to each link under the caller's credentials.
fn inspect(mut task: impl FnMut(u32, &Fd)) -> Result<(), String> {
    let root = Inode(directory(libc::AT_FDCWD, b"/proc")?);
    let fs = root.filesystem().map_err(|_| "cannot verify procfs")?;
    if fs.f_type as u64 != libc::PROC_SUPER_MAGIC as u64 {
        return Err("expected procfs".into());
    }
    for pid in numbered(&root.0)? {
        if let Ok(dir) = directory(root.0.0, format!("{pid}").as_bytes()) {
            task(pid, &dir)
        }
    }
    crate::sandbox::for_streams(&[], None)
}
fn metadata(dir: &Fd, path_bytes: &[u8]) -> Option<(u64, u64)> {
    let name = path(path_bytes).ok()?;
    let mut st = MaybeUninit::zeroed();
    if unsafe { libc::fstatat(dir.0, name.as_ptr(), st.as_mut_ptr(), 0) } < 0 {
        return None;
    }
    let st = unsafe { st.assume_init() };
    Some((st.st_dev, st.st_ino))
}

pub const TYPES: [&str; 8] = ["mnt", "uts", "ipc", "user", "pid", "net", "cgroup", "time"];
pub fn namespaces(
    kind: Option<usize>,
    filter: Option<u32>,
) -> Result<Vec<((u64, usize), (u32, u32, bool))>, String> {
    let mut table: Vec<((u64, usize), (u32, u32, bool))> = Vec::new();
    let paths = TYPES.map(|kind| format!("ns/{kind}"));
    inspect(|pid, dir| {
        for (i, name) in paths.iter().enumerate() {
            if kind.is_some_and(|k| k != i) {
                continue;
            }
            if let Some((_, inode)) = metadata(dir, name.as_bytes()) {
                let key = (inode, i);
                let idx = match table.binary_search_by_key(&key, |&(k, _)| k) {
                    Ok(idx) => idx,
                    Err(idx) => {
                        table.insert(idx, (key, (0, pid, false)));
                        idx
                    }
                };
                table[idx].1.0 += 1;
                table[idx].1.2 |= filter.is_none_or(|id| id == pid);
            }
        }
    })?;
    Ok(table)
}
pub fn holders(paths: &[&[u8]]) -> Result<Vec<Vec<u32>>, String> {
    let mut targets = Vec::new();
    for name in paths {
        let pin = pin_operand(name, true).map_err(|e| format!("pin operand: Linux errno {e}"))?;
        let st = pin.metadata().map_err(|_| "cannot stat operand")?;
        targets.push((pin, (st.st_dev, st.st_ino), Vec::new()));
    }
    let me = unsafe { libc::getpid() } as u32;
    inspect(|pid, dir| {
        if pid == me {
            return;
        }
        let mut consider = |dir: &Fd, name: &[u8]| {
            if let Some(key) = metadata(dir, name) {
                for (_, target, found) in &mut targets {
                    if *target == key && found.last() != Some(&pid) {
                        found.push(pid)
                    }
                }
            }
        };
        for name in [b"cwd".as_slice(), b"root", b"exe"] {
            consider(dir, name)
        }
        if let Ok(fds) = directory(dir.0, b"fd")
            && let Ok(numbers) = numbered(&fds)
        {
            for fd in numbers {
                consider(&fds, format!("{fd}").as_bytes())
            }
        }
    })?;
    Ok(targets.into_iter().map(|(_, _, found)| found).collect())
}

/// Classes contain links to devices elsewhere under sysfs. Confine every
/// attribute lookup under one pinned root and never open character devices.
pub struct Class(Fd);
impl Class {
    pub fn open(root: &[u8], watchdog: bool) -> Result<(Self, Vec<Vec<u8>>), String> {
        let root = crate::pin_directory(root)?;
        crate::sandbox::for_trees(&[], core::slice::from_ref(&root))?;
        let dir = crate::stream::tree_open(
            &root,
            if watchdog {
                b"class/watchdog"
            } else {
                b"class/rfkill"
            },
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let names = dir_entries(dir.0)
            .map_err(|_| "cannot list device class")?
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        Ok((Self(root), names))
    }
    pub fn attribute(&self, name: &[u8]) -> Result<Option<crate::stream::Reader>, String> {
        crate::stream::rooted_reader(&self.0, name)
    }
}

/// linux/keyctl.h. Only report subsystem features, with no key ID argument.
pub fn keyring_features() -> Result<Vec<u8>, String> {
    const KEYCTL_CAPABILITIES: libc::c_long = 31;
    let mut bytes = alloc::vec![0u8;32];
    let n = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_CAPABILITIES,
            bytes.as_mut_ptr(),
            bytes.len(),
            0,
            0,
        )
    };
    if n < 0 {
        return Err(failure("keyring capabilities"));
    }
    if n == 0 || n as usize > bytes.len() {
        return Err("invalid keyring feature vector".into());
    }
    bytes.truncate(n as usize);
    Ok(bytes)
}

/// PR_CAPBSET_READ returns EINVAL at the first unsupported bit. A partial
/// drop is fatal. No child is started unless all four sets have been cleared.
pub fn drop_all(sys: &Sys) -> Result<(), String> {
    for bit in 0..=64u64 {
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, bit, 0, 0, 0) };
        if present < 0 {
            if bit > 0 && errno() == libc::EINVAL {
                return sys.drop_exec_caps();
            }
            return Err(failure("read capability bounds"));
        }
        if present != 0 && unsafe { libc::prctl(libc::PR_CAPBSET_DROP, bit, 0, 0, 0) } < 0 {
            return Err(failure("drop capability bound"));
        }
    }
    Err("unexpected capability mask width".into())
}

/// Optional daemon transport. Execute only the administrator's installed
/// provider. No PATH search, script fallback, or inherited transport hooks.
pub fn rsync_daemon(args: &[&[u8]]) -> Result<(), String> {
    use crate::paths::Paths;
    let path = b"/usr/libexec/rsync";
    let provider = Paths(())
        .pin(path, false)
        .map_err(|_| "missing /usr/libexec/rsync provider")?;
    let st = provider
        .metadata()
        .map_err(|_| "cannot stat rsync provider")?;
    let me = Paths(())
        .pin(b"/proc/self/exe", true)
        .and_then(|s| s.metadata())
        .map_err(|_| "cannot stat current executable")?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG
        || st.st_uid != 0
        || st.st_mode & 0o022 != 0
        || (me.st_dev, me.st_ino) == (st.st_dev, st.st_ino)
    {
        return Err("expected root-owned external /usr/libexec/rsync".into());
    }
    let strings = args
        .iter()
        .map(|arg| crate::path(arg))
        .collect::<Result<Vec<_>, _>>()?;
    let argv = strings
        .iter()
        .map(|s| s.as_ptr())
        .chain(core::iter::once(core::ptr::null()))
        .collect::<Vec<_>>();
    let env = [c"LANG=C".as_ptr(), core::ptr::null()];
    // The pinned O_PATH descriptor has CLOEXEC. The kernel executes the
    // selected binary directly, replacing this process and preserving status.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            provider.0.0,
            c"".as_ptr(),
            argv.as_ptr(),
            env.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    };
    Err(failure("exec /usr/libexec/rsync"))
}

#[derive(Clone, Copy)]
#[repr(i32)]
pub enum Priority {
    Process = libc::PRIO_PROCESS as i32,
    Group = libc::PRIO_PGRP as i32,
    User = libc::PRIO_USER as i32,
}
impl Priority {
    pub fn get(self, id: u32) -> Result<i32, i32> {
        // Linux returns 20 - nice. A successful -1 niceness is unambiguous.
        let n = unsafe { libc::syscall(libc::SYS_getpriority, self as i32, id) };
        if n < 0 {
            Err(errno())
        } else {
            Ok(20 - n as i32)
        }
    }
    pub fn set(self, id: u32, nice: i32) -> Result<(), i32> {
        if unsafe { libc::setpriority(self as _, id, nice) } < 0 {
            Err(errno())
        } else {
            Ok(())
        }
    }
}

/// Enumerate and execute only regular, non-symlink entries in the selected
/// directory. Keep the chosen inode stable across earlier scripts' renames.
pub struct Parts(Fd);
pub struct Program(Inode);
impl Parts {
    pub fn open(path: &[u8]) -> Result<(Self, Vec<Vec<u8>>), String> {
        let fd = directory(libc::AT_FDCWD, path)?;
        let entries = dir_entries(fd.0).map_err(|_| "cannot list scripts")?;
        Ok((Self(fd), entries.into_iter().map(|e| e.0).collect()))
    }
    pub fn program(&self, name: &[u8], list: bool) -> Result<Option<Program>, String> {
        let file = Inode(crate::stream::tree_open(
            &self.0,
            name,
            libc::O_PATH | libc::O_NOFOLLOW,
        )?);
        if file.metadata().map_err(|_| "cannot stat program")?.st_mode & libc::S_IFMT
            != libc::S_IFREG
        {
            return Ok(None);
        }
        if !list && let Err(e) = file.check_access(libc::X_OK) {
            if e == libc::EACCES {
                return Ok(None);
            }
            return Err(format!("check program: Linux errno {e}"));
        }
        Ok(Some(Program(file)))
    }
}
impl Program {
    pub fn run(&self, sys: &Sys, argv: &[&[u8]], mask: u32) -> Result<i32, i32> {
        sys.run_as(super::timeout::Launch::Part(self, mask), argv)
    }
    // Child only. A #! interpreter reopens this path after exec. No shell
    // fallback for executable files whose format the kernel rejected.
    pub(super) fn exec(&self, argv: &[&[u8]], mask: u32) -> Result<i32, i32> {
        let fd = self.0.0.0;
        let path = crate::proc_fd_cstr(fd);
        let strings = argv
            .iter()
            .map(|arg| crate::path(arg))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| libc::EINVAL)?;
        let argv = strings
            .iter()
            .map(|s| s.as_ptr())
            .chain(core::iter::once(core::ptr::null()))
            .collect::<Vec<_>>();
        unsafe {
            libc::umask(mask);
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(errno());
            }
            libc::execv(path.as_ptr(), argv.as_ptr());
        }
        Err(errno())
    }
}

pub fn seal_priority() -> Result<(), String> {
    crate::sandbox::for_priority()
}
