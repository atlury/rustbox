//! Linux runtime for the standalone PID 1. Commands pass data, never pre-exec callbacks.
#![cfg(target_os = "linux")]
#![no_std]
extern crate alloc;

#[link(name = "c")]
unsafe extern "C" {}

pub mod fs;
pub mod io;
#[path = "../../../platform/musl.rs"]
mod musl;
pub mod net;
pub mod process;
pub mod sync;
pub mod time;

use alloc::{ffi::CString, string::String, vec::Vec};
use core::ffi::CStr;
use libc::*;
pub use libc::{
    MS_NODEV, MS_NOEXEC, MS_NOSUID, O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, POLLERR, POLLHUP, POLLIN,
    POLLNVAL, SIGCHLD, SIGCONT, SIGHUP, SIGINT, SIGKILL, SIGPIPE, SIGQUIT, SIGTERM, SIGUSR1,
    SIGUSR2, WNOHANG, pollfd as PollFd, ucred as PeerCred,
};
use process::Command;
pub type RawFd = i32;

pub fn env_var(key: &str) -> io::Result<String> {
    let p = fs::with_cpath(key, |k| Ok(unsafe { libc::getenv(k.as_ptr()) }))?;
    if p.is_null() {
        return Err(io::ErrorKind::NotFound.into());
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map(String::from)
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

/// # Safety
/// The static musl CRT provides argc live, NUL-terminated argv strings.
pub unsafe fn start(argc: i32, argv: *const *const c_char, run: fn(Vec<String>)) -> i32 {
    unsafe {
        libc::signal(SIGPIPE, SIG_IGN);
    }
    let mut args = Vec::new();
    if process::id() != 1 {
        if argc < 1 || argv.is_null() || !stdio::reserve_stdio() {
            // Reject invalid arguments or failed descriptor setup before dispatch.
            return 2;
        }
        for &ptr in unsafe { core::slice::from_raw_parts(argv, argc as usize) } {
            let Ok(s) = unsafe { CStr::from_ptr(ptr) }.to_str() else {
                return 2;
            };
            args.push(String::from(s));
        }
    }
    run(args);
    io::STDOUT_FAILED.load(core::sync::atomic::Ordering::Relaxed) as i32
}

#[macro_export]
macro_rules! init_entry {
    ($run:path) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn main(argc: i32, argv: *const *const core::ffi::c_char) -> i32 {
            unsafe { $crate::start(argc, argv, $run) }
        }
        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
            $crate::write_raw_nonblock(2, b"rust-init: fatal error\n");
            if $crate::process::id() == 1 {
                $crate::park_forever()
            }
            $crate::process::exit(101)
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootMode {
    Restart,
    PowerOff,
    Halt,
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
    unsafe { cvt(waitpid(pid, status, options)) }
}

fn drop_privileges(uid: u32, gid: u32) -> io::Result<()> {
    unsafe {
        cvt(setgroups(0, core::ptr::null()))?;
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
    unsafe { cvt(poll(fds.as_mut_ptr(), fds.len() as _, timeout_ms)) }
}

/// Query kernel-verified Unix domain socket peer credentials (`SO_PEERCRED`).
pub fn peer_credentials(fd: RawFd) -> io::Result<PeerCred> {
    let mut cred = PeerCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let expected = core::mem::size_of::<PeerCred>() as c_uint;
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
        return Err(io::Error::other("unexpected SO_PEERCRED length"));
    }
    Ok(cred)
}

fn dup2_to(oldfd: RawFd, newfd: RawFd) -> io::Result<()> {
    unsafe { cvt(dup2(oldfd, newfd)).map(|_| ()) }
}

fn dup_cloexec_min(oldfd: RawFd, min_fd: RawFd) -> io::Result<RawFd> {
    unsafe { cvt(fcntl(oldfd, F_DUPFD_CLOEXEC, min_fd)) }
}

fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    unsafe {
        let flags = cvt(fcntl(fd, F_GETFD))?;
        cvt(fcntl(fd, F_SETFD, flags & !FD_CLOEXEC)).map(|_| ())
    }
}

/// Duplicate `oldfd` onto `newfd` and guarantee `FD_CLOEXEC` is cleared on `newfd`
/// even when `oldfd == newfd` (where POSIX `dup2` is a no-op).
fn dup2_inheritable(oldfd: RawFd, newfd: RawFd) -> io::Result<()> {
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
    fs::with_cpath(source, |c_src| {
        fs::with_cpath(target, |c_tgt| {
            fs::with_cpath(fstype, |c_fst| match data {
                Some(d) if !d.is_empty() => fs::with_cpath(d, |c_d| unsafe {
                    cvt(mount(
                        c_src.as_ptr(),
                        c_tgt.as_ptr(),
                        c_fst.as_ptr(),
                        flags,
                        c_d.as_ptr().cast(),
                    ))
                    .map(|_| ())
                }),
                _ => unsafe {
                    cvt(mount(
                        c_src.as_ptr(),
                        c_tgt.as_ptr(),
                        c_fst.as_ptr(),
                        flags,
                        core::ptr::null(),
                    ))
                    .map(|_| ())
                },
            })
        })
    })
}

pub fn remount_root_ro() -> io::Result<()> {
    unsafe {
        cvt(mount(
            c"/".as_ptr(),
            c"/".as_ptr(),
            c"".as_ptr(),
            MS_REMOUNT | MS_RDONLY,
            core::ptr::null(),
        ))
        .map(|_| ())
    }
}

pub fn pipe2_flags(flags: c_int) -> io::Result<(RawFd, RawFd)> {
    let mut fds = [-1 as c_int; 2];
    unsafe { cvt(pipe2(fds.as_mut_ptr(), flags))? };
    Ok((fds[0], fds[1]))
}

pub fn inotify_open_nonblock_cloexec() -> io::Result<RawFd> {
    unsafe { cvt(inotify_init1(IN_NONBLOCK | IN_CLOEXEC)) }
}

pub fn inotify_watch_dir_triggers(fd: RawFd, path: &str) -> io::Result<c_int> {
    fs::with_cpath(path, |c_path| unsafe {
        cvt(inotify_add_watch(
            fd,
            c_path.as_ptr(),
            IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE | IN_MOVED_FROM,
        ))
    })
}

fn open_raw(path: &CStr, flags: c_int) -> io::Result<RawFd> {
    unsafe { cvt(open(path.as_ptr(), flags, 0 as mode_t)) }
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

/// Both watchdog operations take an in/out pointer to a single Linux int.
pub fn watchdog_timeout(fd: RawFd, mut seconds: c_int) -> c_int {
    const SET: u32 = 0xc004_5706;
    const GET: u32 = 0x8004_5707;
    unsafe {
        if ioctl(fd, SET as _, &mut seconds as *mut c_int) < 0 {
            seconds = 0;
            if ioctl(fd, GET as _, &mut seconds as *mut c_int) < 0 {
                return 0;
            }
        }
    }
    seconds
}

pub fn real_uid() -> u32 {
    unsafe { getuid() }
}

pub fn random_fill(mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let rc = unsafe { getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        buf = &mut buf[rc as usize..];
    }
    Ok(())
}

pub fn local_clock_hms() -> Option<(u64, u64, u64)> {
    let mut local = core::mem::MaybeUninit::<tm>::uninit();
    // localtime_r initializes the result on success and borrows no caller data.
    unsafe {
        let now = time(core::ptr::null_mut());
        if now == -1 || localtime_r(&now, local.as_mut_ptr()).is_null() {
            return None;
        }
        let t = local.assume_init();
        Some((t.tm_hour as u64, t.tm_min as u64, (t.tm_sec as u64).min(59)))
    }
}

pub fn local_clock_hm() -> Option<(u64, u64)> {
    local_clock_hms().map(|(h, m, _)| (h, m))
}

fn create_session() -> io::Result<c_int> {
    unsafe { cvt(setsid()) }
}

/// Start a new session and attach `tty_path` as the controlling terminal on fds 0, 1, 2.
/// Safe to invoke inside `ChildSetup::prepare` (zero heap allocations; `tty_path` is pre-built).
///
/// Opens with `O_NONBLOCK | O_NOFOLLOW` so missing serial carrier-detect never hangs PID 1
/// and symlinks are refused, verifies `isatty(fd) == 1` BEFORE wiring stdio (preventing
/// root-privileged opens of non-TTY device nodes like `/dev/sda` or `/dev/shm/*`), then
/// clears `O_NONBLOCK` for normal interactive terminal reads.
fn attach_controlling_tty(tty_path: &CString) -> io::Result<()> {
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
    unsafe {
        ioctl(fd, TIOCSCTTY, 1 as c_ulong);
    }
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
    let mut empty_mask = core::mem::MaybeUninit::<sigset_t>::uninit();
    unsafe {
        if sigemptyset(empty_mask.as_mut_ptr()) == 0 {
            sigprocmask(SIG_SETMASK, empty_mask.as_ptr(), core::ptr::null_mut());
        }
    }
}

/// Reset PID 1's custom signal handlers and signal mask back to defaults before exec.
/// Safe in `pre_exec` (async-signal-safe, zero allocations).
fn reset_child_signals() {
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
    while let Ok(fd) = open_raw(c"/dev/null", O_RDWR | O_NOCTTY) {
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

/// libc reboot(3) has no argument for the Raspberry Pi firmware command.
pub fn reboot_tryboot() -> io::Result<()> {
    let rc = unsafe {
        syscall(
            SYS_reboot,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_RESTART2,
            c"0 tryboot".as_ptr(),
        )
    };
    cvt(rc as c_int).map(|_| ())
}

/// All allocations and command parsing happen before fork.
#[derive(Default)]
pub struct ChildSetup {
    pub tty: Option<CString>,
    pub input: Option<RawFd>,
    pub output: Option<RawFd>,
    pub socket: Option<RawFd>,
    pub notify: Option<(RawFd, RawFd)>,
    pub credentials: Option<(u32, u32)>,
}

impl ChildSetup {
    pub fn apply(self, cmd: &mut Command) {
        cmd.setup = Some(self);
    }

    fn prepare(&self) -> io::Result<()> {
        reset_child_signals();
        if let Some(tty) = &self.tty {
            attach_controlling_tty(tty)?;
        } else {
            create_session()?;
            if let Some(fd) = self.input {
                dup2_inheritable(fd, 0)?;
            }
            if let Some(fd) = self.output {
                dup2_inheritable(fd, 1)?;
                dup2_inheritable(fd, 2)?;
            }
        }
        let mut socket = self.socket;
        let mut notify = self.notify;
        // Move sources out of the way before either destination is replaced.
        if let (Some(listener), Some((writer, target))) = (socket, notify) {
            if listener == target {
                socket = Some(dup_cloexec_min(listener, 3)?);
            }
            if writer == 3 {
                notify = Some((dup_cloexec_min(writer, 3)?, target));
            }
        }
        if let Some(listener) = socket {
            dup2_inheritable(listener, 3)?;
            if listener != 3 {
                close_fd(listener)?;
            }
        }
        if let Some((writer, target)) = notify {
            dup2_inheritable(writer, target)?;
        }
        if let Some((uid, gid)) = self.credentials {
            drop_privileges(uid, gid)?;
        }
        Ok(())
    }
}

/// A foreground getty hands the initialized terminal directly to login.
pub fn login_terminal(tty:&str,rate:u32)->io::Result<()>{
    let speed=match rate {
        9600=>B9600,19200=>B19200,38400=>B38400,57600=>B57600,115200=>B115200,
        _=>return Err(io::Error::other("unsupported baud rate"))
    };
    if tty!="-" {attach_controlling_tty(&fs::cpath(tty)?)?;}
    let mut t:termios=unsafe{core::mem::zeroed()};
    unsafe{
        cvt(tcgetattr(0,&mut t))?;
        t.c_iflag=ICRNL|IXON;
        t.c_oflag=OPOST|ONLCR;
        t.c_lflag=ISIG|ICANON|ECHO|ECHOE|ECHOK|IEXTEN;
        t.c_cflag=CREAD|CS8|HUPCL|CLOCAL;
        cvt(cfsetspeed(&mut t,speed))?;
        cvt(tcsetattr(0,TCSAFLUSH,&t))?;
    }
    Ok(())
}
pub fn exec_login(program:&str, name:&str)->io::Result<()> {
    let bin=fs::cpath(program)?;
    let user=fs::cpath(name)?;
    let args=[c"login".as_ptr(),user.as_ptr(),core::ptr::null()];
    unsafe{execv(bin.as_ptr(),args.as_ptr());}
    Err(io::Error::last_os_error())
}

#[cfg(test)]
#[macro_use]
extern crate std;

#[cfg(test)]
mod tests {
    use super::{
        ChildSetup, O_CLOEXEC, O_NOCTTY, O_RDWR, attach_controlling_tty, close_fd, open_raw,
    };
    use alloc::vec::Vec;
    use std::ffi::CString;
    use std::os::raw::c_int;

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
        if unsafe { libc::ioctl(master, libc::TIOCSPTLCK, &mut unlock as *mut c_int) } < 0
            || unsafe { libc::ioctl(master, libc::TIOCGPTN, &mut pty_num as *mut c_int) } < 0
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
        let out_file =
            std::env::temp_dir().join(format!("rust-init-pty-test-{}.txt", std::process::id()));

        use std::os::unix::fs::MetadataExt;
        let device = std::fs::metadata(&slave_path).unwrap().rdev();
        let mut cmd = crate::process::Command::new("/bin/sh");
        cmd.args([
            "-c",
            r#"test -t 0 && test -t 1 && test -t 2 &&
            read -r stat < /proc/$$/stat && printf '%s\n' "$stat" > "$1""#,
            "tty-probe",
        ])
        .arg(out_file.as_os_str().as_encoded_bytes());
        ChildSetup {
            tty: Some(slave_cstr),
            ..Default::default()
        }
        .apply(&mut cmd);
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
        assert_eq!(
            device,
            cols[4].parse::<u64>().unwrap(),
            "wrong controlling PTY"
        );
        assert_eq!(pid, cols[5], "child must be the foreground process group");
    }
}

#[path = "../../../platform/stdio.rs"]
mod stdio;
