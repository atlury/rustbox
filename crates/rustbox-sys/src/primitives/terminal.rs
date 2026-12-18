//! Linux TCGETS/TCSETS share this layout on x86_64 and AArch64. Linux copies
//! 19 control bytes. Zero the remaining libc control slots used by stty -g.
use crate::{Fd, errno, sandbox};
use alloc::string::String;
#[repr(C)]
#[derive(Default, Clone, PartialEq, Eq)]
pub struct TermiosState {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 32],
}
pub struct Terminal(Option<Fd>);
impl Terminal {
    pub fn open(name: Option<&[u8]>, change: bool) -> Result<Self, i32> {
        let fd = if let Some(name) = name {
            let pin = super::attributes::pin_operand(name, true)?;
            if pin.metadata()?.st_mode & libc::S_IFMT != libc::S_IFCHR {
                return Err(libc::ENOTTY);
            }
            let name = crate::proc_fd_cstr(pin.0.0);
            let fd = unsafe {
                libc::open(
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(errno());
            }
            Some(Fd(fd))
        } else {
            None
        };
        let tty = Self(fd);
        sandbox::for_terminal(tty.fd(), change).map_err(|_| libc::EPERM)?;
        Ok(tty)
    }
    fn fd(&self) -> i32 {
        self.0.as_ref().map_or(0, |f| f.0)
    }
    pub fn state(&self) -> Result<TermiosState, i32> {
        let mut st = self.raw_state()?;
        if st.c_cflag & (0x100f << 16) == 0 {
            st.c_cflag |= (st.c_cflag & 0x100f) << 16;
        }
        Ok(st)
    }
    fn raw_state(&self) -> Result<TermiosState, i32> {
        let mut st = TermiosState::default();
        if unsafe { libc::ioctl(self.fd(), libc::TCGETS, &raw mut st) } < 0 {
            Err(errno())
        } else {
            Ok(st)
        }
    }
    pub fn set(&self, drain: bool, state: &TermiosState) -> Result<(), i32> {
        if unsafe {
            libc::ioctl(
                self.fd(),
                if drain { libc::TCSETSW } else { libc::TCSETS },
                state,
            )
        } < 0
        {
            return Err(errno());
        }
        let got = self.state()?;
        let mut expected = state.c_cflag;
        if expected & (0x100f << 16) == 0 {
            expected |= (expected & 0x100f) << 16;
        }
        if got.c_iflag != state.c_iflag
            || got.c_oflag != state.c_oflag
            || got.c_lflag != state.c_lflag
            || got.c_cflag != expected
            || got.c_cc[..19] != state.c_cc[..19]
            || got.c_line != state.c_line
        {
            return Err(libc::EINVAL);
        }
        Ok(())
    }
    fn window(&self) -> Result<libc::winsize, i32> {
        let mut w = unsafe { core::mem::zeroed::<libc::winsize>() };
        if unsafe { libc::ioctl(self.fd(), libc::TIOCGWINSZ, &raw mut w) } < 0 {
            Err(errno())
        } else {
            Ok(w)
        }
    }
    pub fn size(&self) -> Result<(u16, u16), i32> {
        self.window().map(|w| (w.ws_row, w.ws_col))
    }
    pub fn resize(&self, row: Option<u16>, col: Option<u16>) -> Result<(), i32> {
        let mut w = self.window()?;
        if let Some(v) = row {
            w.ws_row = v;
        }
        if let Some(v) = col {
            w.ws_col = v;
        }
        if unsafe { libc::ioctl(self.fd(), libc::TIOCSWINSZ, &raw mut w) } < 0 {
            Err(errno())
        } else {
            Ok(())
        }
    }
}

use core::sync::atomic::{AtomicBool, Ordering};
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop_pager(_: i32) {
    STOP.store(true, Ordering::Relaxed)
}

impl Terminal {
    /// Keep the control terminal independent from piped document input.
    pub fn pager(inputs: &[crate::stream::Operand]) -> Result<Self, String> {
        let fd = unsafe {
            libc::open(
                c"/dev/tty".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOCTTY,
            )
        };
        if fd < 0 {
            return Err(crate::failure("open controlling terminal"));
        }
        let tty = Self(Some(Fd(fd)));
        Self::watch_signals()?;
        let pins = inputs
            .iter()
            .filter_map(crate::stream::Operand::pin)
            .collect::<alloc::vec::Vec<_>>();
        sandbox::for_pager(&pins, fd)?;
        Ok(tty)
    }
    /// Editor::open already restricts the save directory. Use the caller's
    /// stdin without installing the pager's independent read-only ruleset.
    pub fn editor() -> Result<Self, String> {
        Self::watch_signals()?;
        Ok(Self(None))
    }
    fn watch_signals() -> Result<(), String> {
        let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
        action.sa_sigaction = stop_pager as *const () as usize;
        for sig in [
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGTSTP,
        ] {
            if unsafe { libc::sigaction(sig, &action, core::ptr::null_mut()) } < 0 {
                return Err(crate::failure("terminal signals"));
            }
        }
        Ok(())
    }
    /// Canonical input on stdin, echo disabled for both password prompts.
    pub(super) fn hidden_input(read: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let tty = Self(None);
        let saved = tty.raw_state().map_err(|_| "expected a terminal")?;
        if saved.c_lflag & libc::ICANON == 0 {
            return Err("expected line input".into());
        }
        Self::watch_signals()?;
        let mut hidden = saved.clone();
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
        let result = tty
            .set(false, &hidden)
            .map_err(|_| String::from("cannot disable echo"))
            .and_then(|_| read());
        if unsafe { libc::ioctl(0, libc::TCSETSF, &saved) } < 0 {
            return Err(crate::failure("restore terminal"));
        }
        if Self::stopped() {
            return Err("cancelled".into());
        }
        result
    }
    pub fn stopped() -> bool {
        STOP.load(Ordering::Relaxed)
    }
    /// Change only the control terminal, for the duration of one read.
    pub fn key(&self) -> Result<u8, String> {
        let saved = self.raw_state().map_err(|_| "cannot read terminal state")?;
        let mut keys = saved.clone();
        keys.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ECHONL);
        keys.c_cc[libc::VMIN] = 0;
        keys.c_cc[libc::VTIME] = 5;
        let result = self.set(false, &keys).and_then(|_| {
            let mut key = 0u8;
            while !Self::stopped() {
                let n = unsafe { libc::read(self.fd(), (&raw mut key).cast(), 1) };
                if n == 1 {
                    return Ok(key);
                }
                if n < 0 && errno() != libc::EINTR {
                    return Err(errno());
                }
            }
            Ok(b'q')
        });
        self.set(false, &saved)
            .map_err(|_| "cannot restore terminal")?;
        result.map_err(|_| "cannot read pager command".into())
    }
}

impl Terminal {
    /// Run a user-selected local shell with a new controlling terminal.
    /// The PTY slave starts with echo disabled, including for piped stdin.
    pub fn script(command: Option<&[u8]>, output: &[u8], quiet: bool) -> Result<i32, String> {
        use core::ptr::{null, null_mut};
        let sys = super::Sys::confine(super::Access::Env)?;
        let cmd = command.map(crate::path).transpose()?;
        let mut args = [c"sh".as_ptr(), null(), null(), null()];
        if let Some(s) = &cmd {
            args[1] = c"-c".as_ptr();
            args[2] = s.as_ptr();
        }
        let tty = Self(None);
        let saved = if sys.is_tty(0) {
            Some(tty.raw_state().map_err(|_| "terminal state unavailable")?)
        } else {
            None
        };
        let window = tty.window().ok();
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: the kernel returns two owned descriptors. No name buffer
        // is requested. The optional terminal dimensions live across the call.
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                null_mut(),
                null(),
                window.as_ref().map_or(null(), core::ptr::from_ref),
            )
        } < 0
        {
            return Err(crate::failure("openpty"));
        }
        let master = Self(Some(Fd(master)));
        let slave = Self(Some(Fd(slave)));
        let mut state = slave.raw_state().map_err(|_| "PTY state unavailable")?;
        state.c_lflag &= !(libc::ECHO | libc::ECHONL);
        slave
            .set(false, &state)
            .map_err(|_| "cannot disable PTY echo")?;
        if unsafe { libc::fcntl(master.fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(crate::failure("nonblocking PTY"));
        }
        let name = crate::path(output)?;
        let fd = unsafe {
            libc::open(
                name.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600u32,
            )
        };
        if fd < 0 {
            return Err(crate::failure("create transcript"));
        }
        let log = Fd(fd);
        sys.env_change_signals(&[(libc::SIGCHLD, 1)], &[], &[])
            .map_err(|_| "cannot enable child status")?;
        // Single-threaded applet. The child uses only prebuilt arguments and
        // libc, never runs destructors and cannot retain the transcript fd.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(crate::failure("fork"));
        }
        if pid == 0 {
            unsafe {
                libc::close(master.fd());
                libc::close(log.0);
                if libc::login_tty(slave.fd()) == 0 {
                    libc::execv(c"/bin/sh".as_ptr(), args.as_ptr());
                }
                libc::_exit(127)
            }
        }
        drop(slave);
        let mut status = None;
        let result = (|| {
            Self::watch_signals()?;
            sys.env_change_signals(&[(libc::SIGPIPE, 2)], &[], &[])
                .map_err(|_| "cannot handle SIGPIPE")?;
            if !quiet {
                crate::write_fd(2, b"Script started\n")?
            }
            if let Some(mut raw) = saved.clone() {
                raw.c_iflag &=
                    !(libc::IXON | libc::ICRNL | libc::INLCR | libc::IGNCR | libc::ISTRIP);
                raw.c_oflag &= !libc::OPOST;
                raw.c_lflag &=
                    !(libc::ISIG | libc::ICANON | libc::ECHO | libc::ECHONL | libc::IEXTEN);
                raw.c_cc[libc::VMIN] = 1;
                raw.c_cc[libc::VTIME] = 0;
                tty.set(false, &raw)
                    .map_err(|_| "cannot prepare terminal")?;
            }
            master.pump(pid, &mut status, &log, &tty, window)
        })();
        let restore = saved.map(|s| tty.set(false, &s)).transpose();
        drop(master);
        if result.is_err() && status.is_none() {
            // A failed relay cannot service this child. It is still ours and
            // cannot be reused until waitpid acknowledges it.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let code = match status {
            Some(code) => code,
            None => wait_shell(pid, 0)?.ok_or("no child status")?,
        };
        restore.map_err(|_| "cannot restore terminal")?;
        result?;
        if unsafe { libc::fsync(log.0) } < 0 {
            return Err(crate::failure("flush transcript"));
        }
        if !quiet {
            crate::write_fd(2, b"Script done\n")?
        }
        Ok(code)
    }

    fn pump(
        &self,
        pid: i32,
        status: &mut Option<i32>,
        log: &Fd,
        tty: &Self,
        mut window: Option<libc::winsize>,
    ) -> Result<(), String> {
        let mut input = [0; 4096];
        let mut output = [0; 8192];
        let mut pending = 0..0;
        let mut eof = false;
        while !Self::stopped() {
            if let Some(w) = window.as_mut() {
                let current = tty.window().map_err(|_| "terminal closed")?;
                if (w.ws_row, w.ws_col) != (current.ws_row, current.ws_col) {
                    if unsafe { libc::ioctl(self.fd(), libc::TIOCSWINSZ, &current) } < 0 {
                        return Err(crate::failure("resize PTY"));
                    }
                    *w = current;
                }
            }
            if status.is_none() {
                *status = wait_shell(pid, libc::WNOHANG)?;
            }
            let mut fds = [
                libc::pollfd {
                    fd: self.fd(),
                    events: libc::POLLIN | if pending.is_empty() { 0 } else { libc::POLLOUT },
                    revents: 0,
                },
                libc::pollfd {
                    fd: if !eof && pending.is_empty() && status.is_none() {
                        0
                    } else {
                        -1
                    },
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let n =
                unsafe { libc::poll(fds.as_mut_ptr(), 2, if status.is_some() { 0 } else { 250 }) };
            if n < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(crate::failure("poll PTY"));
            }
            if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let n = unsafe { libc::read(self.fd(), output.as_mut_ptr().cast(), output.len()) };
                if n == 0 || n < 0 && errno() == libc::EIO {
                    return Ok(());
                }
                if n < 0 {
                    if matches!(errno(), libc::EAGAIN | libc::EINTR) {
                        continue;
                    }
                    return Err(crate::failure("read PTY"));
                }
                crate::write_fd(log.0, &output[..n as usize])?;
                crate::write_fd(1, &output[..n as usize])?;
            } else if status.is_some() {
                return Ok(());
            }
            if fds[1].revents != 0 {
                let n = unsafe { libc::read(0, input.as_mut_ptr().cast(), input.len()) };
                if n < 0 {
                    if matches!(errno(), libc::EAGAIN | libc::EINTR) {
                        continue;
                    }
                    return Err(crate::failure("read stdin"));
                }
                if n == 0 {
                    eof = true;
                    if let Ok(state) = self.raw_state()
                        && state.c_lflag & libc::ICANON != 0
                    {
                        input[..2].fill(state.c_cc[libc::VEOF]);
                        pending = 0..2;
                    }
                } else {
                    pending = 0..n as usize
                }
            }
            if fds[0].revents & libc::POLLOUT != 0 {
                let bytes = &input[pending.clone()];
                let n = unsafe { libc::write(self.fd(), bytes.as_ptr().cast(), bytes.len()) };
                if n < 0 {
                    if matches!(errno(), libc::EAGAIN | libc::EINTR) {
                        continue;
                    }
                    return Err(crate::failure("write PTY"));
                }
                pending.start += n as usize;
            }
        }
        Err("script interrupted".into())
    }
}

fn wait_shell(pid: i32, options: i32) -> Result<Option<i32>, String> {
    let mut status = 0;
    loop {
        let result = unsafe { libc::waitpid(pid, &mut status, options) };
        if result == 0 {
            return Ok(None);
        }
        if result == pid {
            return Ok(Some(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            }));
        }
        if errno() != libc::EINTR {
            return Err(crate::failure("waitpid"));
        }
    }
}

impl Terminal {
    /// Preserve errors that isatty can collapse into a negative answer.
    pub fn probe_stdin() -> Result<bool, i32> {
        match Self(None).window() {
            Ok(_) => Ok(true),
            Err(libc::ENOTTY) => Ok(false),
            Err(e) => Err(e),
        }
    }
}
