//! Linux TCGETS/TCSETS share this layout on x86_64 and AArch64. Linux copies
//! 19 control bytes. Zero the remaining libc control slots used by stty -g.
use crate::{Fd, errno, sandbox};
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
            let name =
                alloc::ffi::CString::new(alloc::format!("/proc/self/fd/{}", pin.0.0)).unwrap();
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
        let mut st = TermiosState::default();
        if unsafe { libc::ioctl(self.fd(), libc::TCGETS, &raw mut st) } < 0 {
            Err(errno())
        } else {
            if st.c_cflag & (0x100f << 16) == 0 {
                st.c_cflag |= (st.c_cflag & 0x100f) << 16;
            }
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
