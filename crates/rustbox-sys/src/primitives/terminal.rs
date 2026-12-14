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
