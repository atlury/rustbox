use std::ffi::{CString, c_void};
use std::io;
use std::os::raw::{c_char, c_int, c_long, c_short, c_uint, c_ulong};
use std::os::unix::io::RawFd;

pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;
pub const POLLIN: c_short = 0x0001;
pub const POLLERR: c_short = 0x0008;
pub const POLLHUP: c_short = 0x0010;
pub const POLLNVAL: c_short = 0x0020;
pub const WNOHANG: c_int = 1;

const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const F_DUPFD_CLOEXEC: c_int = 1030;
const FD_CLOEXEC: c_int = 1;
const SIG_SETMASK: c_int = 2;
const SOL_SOCKET: c_int = 1;
const SO_PEERCRED: c_int = 17;

pub const MS_RDONLY: c_ulong = 1;
pub const MS_NOSUID: c_ulong = 2;
pub const MS_NODEV: c_ulong = 4;
pub const MS_NOEXEC: c_ulong = 8;
pub const MS_REMOUNT: c_ulong = 32;

pub const O_RDONLY: c_int = 0;
pub const O_RDWR: c_int = 2;
pub const O_NOCTTY: c_int = 0x100;
pub const O_NONBLOCK: c_int = 0x800;
pub const O_NOFOLLOW: c_int = 0x20000;
pub const O_CLOEXEC: c_int = 0x80000;

pub const TIOCSCTTY: u32 = 0x540E;

pub const SIGHUP: c_int = 1;
pub const SIGINT: c_int = 2;
pub const SIGQUIT: c_int = 3;
pub const SIGKILL: c_int = 9;
pub const SIGUSR1: c_int = 10;
pub const SIGUSR2: c_int = 12;
pub const SIGPIPE: c_int = 13;
pub const SIGTERM: c_int = 15;
pub const SIGCHLD: c_int = 17;
pub const SIGCONT: c_int = 18;
pub const SIGTSTP: c_int = 20;
pub const SIGTTIN: c_int = 21;
pub const SIGTTOU: c_int = 22;

pub const SIG_DFL: usize = 0;

const LINUX_REBOOT_CMD_RESTART: c_int = 0x0123_4567;
const LINUX_REBOOT_CMD_HALT: c_int = 0xcdef_0123_u32 as c_int;
const LINUX_REBOOT_CMD_CAD_OFF: c_int = 0x0000_0000;
const LINUX_REBOOT_CMD_POWER_OFF: c_int = 0x4321_fedc;

#[cfg(target_env = "musl")]
type IoctlRequest = c_int;
#[cfg(not(target_env = "musl"))]
type IoctlRequest = c_ulong;

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: c_short,
    pub revents: c_short,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: c_int,
    pub uid: c_uint,
    pub gid: c_uint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootMode {
    Restart,
    PowerOff,
    Halt,
}

unsafe extern "C" {
    fn __errno_location() -> *mut c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn setgroups(size: usize, list: *const c_uint) -> c_int;
    fn setgid(gid: c_uint) -> c_int;
    fn setuid(uid: c_uint) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn sync();
    // libc's reboot(3) wrapper supplies the Linux magic arguments. Declaring
    // the four-argument raw syscall ABI here would call the same symbol with
    // the wrong C ABI and make shutdown fail despite compiling successfully.
    fn reboot(cmd: c_int) -> c_int;
    fn sethostname(name: *const c_char, len: usize) -> c_int;
    fn chown(path: *const c_char, owner: c_uint, group: c_uint) -> c_int;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut c_uint,
    ) -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    fn setsid() -> c_int;
    fn getpid() -> c_int;
    fn tcsetpgrp(fd: c_int, pgrp: c_int) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn sigprocmask(how: c_int, set: *const u64, oldset: *mut u64) -> c_int;
    fn pause() -> c_int;
    fn fork() -> c_int;
    fn _exit(status: c_int) -> !;
    fn umask(mask: c_uint) -> c_uint;
}

#[inline]
fn cvt(rc: c_int) -> io::Result<c_int> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Async-signal-safe errno read (for preserving errno inside signal handlers).
#[inline]
pub fn get_errno() -> c_int {
    unsafe { *__errno_location() }
}

/// Async-signal-safe errno restore (for preserving errno inside signal handlers).
#[inline]
pub fn set_errno(val: c_int) {
    unsafe {
        *__errno_location() = val;
    }
}

pub fn kill_process(pid: i32, sig: i32) -> io::Result<()> {
    unsafe { cvt(kill(pid, sig)).map(|_| ()) }
}

pub fn process_exists(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    kill_process(pid, 0).is_ok()
}

pub fn wait_for_pid(pid: i32, status: &mut i32, options: i32) -> io::Result<i32> {
    unsafe { cvt(waitpid(pid, status as *mut i32, options)).map(|v| v as i32) }
}

pub fn drop_privileges(uid: u32, gid: u32) -> io::Result<()> {
    unsafe {
        cvt(setgroups(0, std::ptr::null()))?;
        cvt(setgid(gid))?;
        cvt(setuid(uid))?;
    }
    Ok(())
}

pub fn flock_exclusive_nonblock(fd: RawFd) -> io::Result<()> {
    unsafe { cvt(flock(fd, LOCK_EX | LOCK_NB)).map(|_| ()) }
}

pub fn sync_filesystems() {
    unsafe { sync() }
}

pub fn disable_ctrl_alt_del() -> io::Result<()> {
    unsafe { cvt(reboot(LINUX_REBOOT_CMD_CAD_OFF)).map(|_| ()) }
}

pub fn reboot_system(mode: RebootMode) -> io::Result<()> {
    let cmd = match mode {
        RebootMode::Restart => LINUX_REBOOT_CMD_RESTART,
        RebootMode::PowerOff => LINUX_REBOOT_CMD_POWER_OFF,
        RebootMode::Halt => LINUX_REBOOT_CMD_HALT,
    };
    unsafe { cvt(reboot(cmd)).map(|_| ()) }
}

pub fn set_hostname(name: &str) -> io::Result<()> {
    unsafe { cvt(sethostname(name.as_ptr() as *const c_char, name.len())).map(|_| ()) }
}

pub fn chown_path(path: &CString, owner: u32, group: u32) -> io::Result<()> {
    unsafe { cvt(chown(path.as_ptr(), owner, group)).map(|_| ()) }
}

pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<i32> {
    unsafe { cvt(poll(fds.as_mut_ptr(), fds.len(), timeout_ms)).map(|v| v as i32) }
}

/// Query kernel-verified Unix domain socket peer credentials (`SO_PEERCRED`).
pub fn peer_credentials(fd: RawFd) -> io::Result<PeerCred> {
    let mut cred = PeerCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let expected = std::mem::size_of::<PeerCred>() as c_uint;
    let mut len = expected;
    unsafe {
        cvt(getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            &mut cred as *mut PeerCred as *mut c_void,
            &mut len,
        ))?;
    }
    if len != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected SO_PEERCRED length",
        ));
    }
    Ok(cred)
}

pub fn dup2_to(oldfd: RawFd, newfd: RawFd) -> io::Result<()> {
    unsafe { cvt(dup2(oldfd, newfd)).map(|_| ()) }
}

pub fn dup3_cloexec(oldfd: RawFd, newfd: RawFd) -> io::Result<()> {
    if oldfd == newfd {
        return Ok(());
    }
    unsafe { cvt(dup3(oldfd, newfd, O_CLOEXEC)).map(|_| ()) }
}

pub fn dup_cloexec_min(oldfd: RawFd, min_fd: RawFd) -> io::Result<RawFd> {
    unsafe { cvt(fcntl(oldfd, F_DUPFD_CLOEXEC, min_fd)) }
}

pub fn fd_is_open(fd: RawFd) -> bool {
    unsafe { fcntl(fd, F_GETFD) != -1 }
}

pub fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    unsafe {
        let flags = cvt(fcntl(fd, F_GETFD))?;
        cvt(fcntl(fd, F_SETFD, flags & !FD_CLOEXEC)).map(|_| ())
    }
}

/// Duplicate `oldfd` onto `newfd` and guarantee `FD_CLOEXEC` is cleared on `newfd`
/// even when `oldfd == newfd` (where POSIX `dup2` is a no-op).
pub fn dup2_inheritable(oldfd: RawFd, newfd: RawFd) -> io::Result<()> {
    if oldfd == newfd {
        clear_cloexec(newfd)
    } else {
        dup2_to(oldfd, newfd)
    }
}

pub fn close_fd(fd: RawFd) -> io::Result<()> {
    unsafe { cvt(close(fd)).map(|_| ()) }
}

pub fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    flags: c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let c_src = CString::new(source).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let c_tgt = CString::new(target).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let c_fst = CString::new(fstype).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let c_data = match data {
        Some(d) if !d.is_empty() => {
            Some(CString::new(d).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?)
        }
        _ => None,
    };
    let data_ptr = c_data
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr() as *const c_void);
    unsafe { cvt(mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fst.as_ptr(), flags, data_ptr)).map(|_| ()) }
}

pub fn remount_root_ro() -> io::Result<()> {
    let c_empty = CString::new("").unwrap();
    let c_root = CString::new("/").unwrap();
    unsafe {
        cvt(mount(
            c_root.as_ptr(),
            c_root.as_ptr(),
            c_empty.as_ptr(),
            MS_REMOUNT | MS_RDONLY,
            std::ptr::null(),
        ))
        .map(|_| ())
    }
}

pub fn pipe2_flags(flags: c_int) -> io::Result<(RawFd, RawFd)> {
    let mut fds = [-1 as c_int; 2];
    unsafe { cvt(pipe2(fds.as_mut_ptr(), flags))? };
    Ok((fds[0], fds[1]))
}

pub fn open_raw(path: &CString, flags: c_int) -> io::Result<RawFd> {
    unsafe { cvt(open(path.as_ptr(), flags)) }
}

pub fn read_raw(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let rc = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

pub fn write_raw_nonblock(fd: RawFd, buf: &[u8]) {
    unsafe {
        let _ = write(fd, buf.as_ptr() as *const c_void, buf.len());
    }
}

/// Pass `arg` as `c_ulong` so variadic `ioctl(2)` receives a cleanly zero-extended
/// machine-word argument on 64-bit targets (`x86_64`, `aarch64`, `riscv64`).
pub fn ioctl_ulong(fd: RawFd, req: u32, arg: c_ulong) -> io::Result<c_int> {
    unsafe { cvt(ioctl(fd, req as IoctlRequest, arg)) }
}

pub fn ioctl_ptr_mut(fd: RawFd, req: u32, arg: *mut c_int) -> io::Result<c_int> {
    unsafe { cvt(ioctl(fd, req as IoctlRequest, arg)) }
}

pub fn create_session() -> io::Result<c_int> {
    unsafe { cvt(setsid()) }
}

/// Start a new session and attach `tty_path` as the controlling terminal on fds 0, 1, 2.
/// Safe to invoke inside `CommandExt::pre_exec` (zero heap allocations; `tty_path` is pre-built).
///
/// Opens with `O_NONBLOCK | O_NOFOLLOW` so missing serial carrier-detect never hangs PID 1
/// and symlinks are refused, verifies `isatty(fd) == 1` BEFORE wiring stdio (preventing
/// root-privileged opens of non-TTY device nodes like `/dev/sda` or `/dev/shm/*`), then
/// clears `O_NONBLOCK` for normal interactive terminal reads.
pub fn attach_controlling_tty(tty_path: &CString) -> io::Result<()> {
    let _ = create_session();
    let fd = open_raw(tty_path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW)?;
    if unsafe { isatty(fd) } != 1 {
        let _ = close_fd(fd);
        return Err(io::Error::from_raw_os_error(25 /* ENOTTY */));
    }
    unsafe {
        let fl = fcntl(fd, F_GETFL);
        if fl >= 0 {
            let _ = fcntl(fd, F_SETFL, fl & !O_NONBLOCK);
        }
    }
    let _ = ioctl_ulong(fd, TIOCSCTTY, 1);
    dup2_inheritable(fd, 0)?;
    dup2_inheritable(fd, 1)?;
    dup2_inheritable(fd, 2)?;
    if fd > 2 {
        let _ = close_fd(fd);
    }
    unsafe {
        let _ = tcsetpgrp(0, getpid());
    }
    Ok(())
}

/// Redirect stdin to `/dev/null` in a child process (zero heap allocations).
pub fn redirect_stdin_devnull(devnull: &CString) {
    if let Ok(fd) = open_raw(devnull, O_RDONLY) {
        let _ = dup2_inheritable(fd, 0);
        if fd != 0 {
            let _ = close_fd(fd);
        }
    }
}

pub fn install_signal_handler(sig: c_int, handler: extern "C" fn(c_int)) -> io::Result<()> {
    let prev = unsafe { signal(sig, handler as usize) };
    if prev == usize::MAX {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Clear any inherited blocked-signal mask (`sigprocmask(SIG_SETMASK, empty)`).
pub fn unblock_all_signals() {
    let empty_mask = [0u64; 16]; // 128-byte Linux sigset_t (glibc & musl)
    unsafe {
        let _ = sigprocmask(SIG_SETMASK, empty_mask.as_ptr(), std::ptr::null_mut());
    }
}

/// Reset PID 1's custom signal handlers and signal mask back to defaults before exec.
/// Safe in `pre_exec` (async-signal-safe, zero allocations).
pub fn reset_child_signals() {
    for sig in [
        SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2, SIGPIPE, SIGTERM, SIGCHLD, SIGTSTP, SIGTTIN,
        SIGTTOU,
    ] {
        unsafe {
            let _ = signal(sig, SIG_DFL);
        }
    }
    unblock_all_signals();
}

pub fn set_umask(mask: u32) {
    unsafe {
        let _ = umask(mask);
    }
}

/// Ensure standard file descriptors 0, 1, 2 are open without clobbering any
/// already-open descriptor, so later pipes/sockets never occupy 0, 1, or 2.
pub fn ensure_stdio_fds() {
    let Ok(devnull) = CString::new("/dev/null") else {
        return;
    };
    loop {
        let Ok(fd) = open_raw(&devnull, O_RDWR | O_NOCTTY) else {
            break;
        };
        if fd > 2 {
            let _ = close_fd(fd);
            break;
        }
    }
}

/// Fork a helper to send SIGKILL to all processes (`kill(-1, SIGKILL)`).
/// Returns the helper PID so shutdown can wait for / reap it before umount.
pub fn fork_sigkill_all() -> Option<i32> {
    let pid = unsafe { fork() };
    if pid == 0 {
        unsafe {
            let _ = kill(-1, SIGKILL);
            _exit(0);
        }
    } else if pid > 0 {
        Some(pid)
    } else {
        let _ = kill_process(-1, SIGKILL);
        None
    }
}

/// Never returns — used as final PID 1 safety net if reboot(2) returns.
pub fn park_forever() -> ! {
    loop {
        unsafe {
            let _ = pause();
        }
    }
}

/// Linux RESTART2 is a raw four-argument syscall; libc reboot(3) cannot pass
/// the Raspberry Pi firmware command. Native 64-bit targets only.
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub fn reboot_tryboot() -> io::Result<()> {
    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }
    #[cfg(target_arch = "aarch64")]
    let number: c_long = 142;
    #[cfg(target_arch = "x86_64")]
    let number: c_long = 169;
    let rc = unsafe {
        syscall(
            number,
            0xfee1_dead_u32 as c_long,
            672_274_793_u32 as c_long,
            0xa1b2_c3d4_u32 as c_long,
            b"0 tryboot\0".as_ptr() as c_long,
        )
    };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[cfg(not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub fn reboot_tryboot() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Pi tryboot requires Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        O_CLOEXEC, O_NOCTTY, O_RDWR, attach_controlling_tty, close_fd, ioctl_ptr_mut, open_raw,
    };
    use std::ffi::CString;
    use std::os::raw::c_int;
    use std::os::unix::process::CommandExt;

    #[test]
    fn attach_controlling_tty_rejects_non_tty_devices() {
        let devnull = CString::new("/dev/null").unwrap();
        let err = attach_controlling_tty(&devnull).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(25 /* ENOTTY */));
    }

    #[test]
    fn attach_controlling_tty_acquires_real_pty_session_and_fg_pgrp() {
        let ptmx = CString::new("/dev/ptmx").unwrap();
        let Ok(master) = open_raw(&ptmx, O_RDWR | O_NOCTTY | O_CLOEXEC) else {
            return; // Environment lacks /dev/ptmx
        };
        let mut unlock: c_int = 0;
        let mut pty_num: c_int = -1;
        // TIOCSPTLCK = 0x40045431, TIOCGPTN = 0x80045430 on Linux x86_64/aarch64/riscv64
        if ioctl_ptr_mut(master, 0x4004_5431, &mut unlock).is_err()
            || ioctl_ptr_mut(master, 0x8004_5430, &mut pty_num).is_err()
            || pty_num < 0
        {
            let _ = close_fd(master);
            return;
        }
        let slave_path = format!("/dev/pts/{pty_num}");
        if !std::path::Path::new(&slave_path).exists() {
            let _ = close_fd(master);
            return;
        }
        let slave_cstr = CString::new(slave_path.as_str()).unwrap();
        let out_file = std::env::temp_dir().join(format!(
            "rust-init-pty-test-{}.txt",
            std::process::id()
        ));

        use std::os::unix::fs::MetadataExt;
        let device = std::fs::metadata(&slave_path).unwrap().rdev();
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", r#"test -t 0 && test -t 1 && test -t 2 &&
            read -r stat < /proc/$$/stat && printf '%s\n' "$stat" > "$1""#, "tty-probe"])
            .arg(&out_file);
        unsafe {
            cmd.pre_exec(move || {
                super::reset_child_signals();
                attach_controlling_tty(&slave_cstr)
            });
        }
        let status = cmd.status().unwrap();
        let _ = close_fd(master);

        assert!(status.success(), "child failed controlling TTY check");
        let report = std::fs::read_to_string(&out_file).unwrap_or_default();
        let _ = std::fs::remove_file(&out_file);
        // Read the shell's own PID, group, session, tty_nr and foreground group.
        let pid = report.split_whitespace().next().unwrap();
        let (_, rest) = report.rsplit_once(") ").unwrap();
        let cols: Vec<&str> = rest.split_whitespace().collect();
        assert_eq!(pid, cols[2], "child must be PGID leader");
        assert_eq!(pid, cols[3], "child must be SID leader");
        assert_eq!(device, cols[4].parse::<u64>().unwrap(), "wrong controlling PTY");
        assert_eq!(pid, cols[5], "child must be the foreground process group");
    }
}
