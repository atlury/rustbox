//! File-description locks. Only a newly opened file is owned by this process.
use super::{errno, timeout::clock};
use crate::Fd;
use alloc::ffi::CString;
use core::time::Duration;

#[derive(Clone, Copy, PartialEq)]
pub enum LockMode {
    Shared,
    Exclusive,
    Unlock,
}

pub enum LockOutcome {
    Busy,
    Acquired(Option<Duration>),
}

pub struct Lock {
    fd: i32,
    _owner: Option<Fd>,
}

impl Lock {
    pub fn inherited(fd: i32) -> Self {
        Self { fd, _owner: None }
    }

    pub fn open(path: &[u8], writable: bool, close: bool) -> Result<Self, i32> {
        let name = CString::new(path).map_err(|_| libc::EINVAL)?;
        let mut flags = if writable {
            libc::O_RDWR
        } else {
            libc::O_RDONLY
        };
        if close {
            flags |= libc::O_CLOEXEC;
        }
        // Never open a FIFO for data while waiting to start a timed lock.
        // Exclusive creation cannot connect to an existing special file.
        let create = flags | libc::O_CREAT | libc::O_EXCL;
        let mut fd = unsafe { libc::open(name.as_ptr(), create, 0o666u32) };
        if fd < 0 {
            let e = errno();
            if !matches!(e, libc::EEXIST | libc::EISDIR | libc::EROFS) {
                return Err(e);
            }
            let pin = crate::stream::pin_file(path)?;
            let kind = crate::stat_raw(pin.0)?.st_mode & libc::S_IFMT;
            if !matches!(kind, libc::S_IFREG | libc::S_IFDIR) {
                return Err(libc::EINVAL);
            }
            let proc = crate::proc_fd_cstr(pin.0);
            fd = unsafe { libc::open(proc.as_ptr(), flags | libc::O_NONBLOCK) };
            if fd < 0 {
                return Err(errno());
            }
        }
        Ok(Self {
            fd,
            _owner: Some(Fd(fd)),
        })
    }

    fn attempt(&self, mode: LockMode, range: Option<(i64, i64)>, block: bool) -> Result<(), i32> {
        let (op, kind) = match mode {
            LockMode::Shared => (libc::LOCK_SH, libc::F_RDLCK),
            LockMode::Exclusive => (libc::LOCK_EX, libc::F_WRLCK),
            LockMode::Unlock => (libc::LOCK_UN, libc::F_UNLCK),
        };
        let rc = if let Some((start, len)) = range {
            let cmd = if block {
                libc::F_OFD_SETLKW
            } else {
                libc::F_OFD_SETLK
            };
            let lock = libc::flock {
                l_type: kind as _,
                l_whence: libc::SEEK_SET as _,
                l_start: start,
                l_len: len,
                l_pid: 0,
            };
            unsafe { libc::fcntl(self.fd, cmd, &lock) }
        } else {
            unsafe { libc::flock(self.fd, if block { op } else { op | libc::LOCK_NB }) }
        };
        if rc == 0 { Ok(()) } else { Err(errno()) }
    }

    /// Only a positive timeout requires a clock. Optional timing must never
    /// turn a successful lock or unlock into an error.
    pub fn acquire(
        &self,
        mode: LockMode,
        range: Option<(i64, i64)>,
        timeout: Option<Duration>,
        verbose: bool,
    ) -> Result<LockOutcome, i32> {
        let wait = match timeout {
            Some(limit) if !limit.is_zero() => Some((clock()?, limit)),
            _ => None,
        };
        let start = match wait {
            Some((begin, _)) => Some(begin),
            None if verbose => clock().ok(),
            None => None,
        };
        let mut delay = Duration::from_millis(1);
        loop {
            match self.attempt(mode, range, timeout.is_none()) {
                Ok(()) => {
                    let elapsed = if verbose
                        && let Some(begin) = start
                        && let Ok(end) = clock()
                    {
                        Some(end.saturating_sub(begin))
                    } else {
                        None
                    };
                    return Ok(LockOutcome::Acquired(elapsed));
                }
                Err(libc::EINTR) => (),
                Err(e) if e == libc::EAGAIN || range.is_some() && e == libc::EACCES => {
                    if timeout.is_none() {
                        return Err(e);
                    }
                    let Some((begin, limit)) = wait else {
                        return Ok(LockOutcome::Busy);
                    };
                    let remaining = limit.saturating_sub(clock()?.saturating_sub(begin));
                    if remaining.is_zero() {
                        return Ok(LockOutcome::Busy);
                    }
                    let ts = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: delay.min(remaining).subsec_nanos() as _,
                    };
                    if unsafe { libc::nanosleep(&ts, core::ptr::null_mut()) } != 0
                        && errno() != libc::EINTR
                    {
                        return Err(errno());
                    }
                    delay = (delay * 2).min(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
            if let Some((begin, limit)) = wait
                && clock()?.saturating_sub(begin) >= limit
            {
                return Ok(LockOutcome::Busy);
            }
        }
    }
}
