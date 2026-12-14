//! Single-threaded local password changes. No passwords in argv or diagnostics.
use super::{Sys, Terminal};
use alloc::string::String;
use core::ffi::CStr;

unsafe extern "C" {
    fn crypt(key: *const libc::c_char, salt: *const libc::c_char) -> *mut libc::c_char;
}

struct Secret([u8; 258]);
impl Drop for Secret {
    fn drop(&mut self) {
        crate::wipe_bytes(&mut self.0)
    }
}

impl Secret {
    fn prompt(&mut self, prompt: &[u8]) -> Result<(), String> {
        crate::write_fd(2, prompt)?;
        let mut fd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        while !Terminal::stopped() {
            // Bound the interval between checking for a cancellation and sleeping.
            match unsafe { libc::poll(&mut fd, 1, 250) } {
                0 => continue,
                1 if fd.revents == libc::POLLIN => (),
                _ => break,
            }
            let n = unsafe { libc::read(0, self.0.as_mut_ptr().cast(), self.0.len()) };
            crate::write_fd(2, b"\n")?;
            if !(2..=257).contains(&n) || self.0[n as usize - 1] != 10 {
                return Err("expected a password of 1 to 256 bytes".into());
            }
            return self.finish(n as usize);
        }
        Err("cancelled".into())
    }

    fn pipe(&mut self) -> Result<(), String> {
        if crate::stat(0)?.st_mode & libc::S_IFMT != libc::S_IFIFO {
            return Err("--stdin requires a pipe".into());
        }
        let mut n = 0;
        loop {
            let count = crate::stream::Reader::stdin().read(&mut self.0[n..])?;
            if count == 0 {
                break;
            }
            n += count;
            if n == self.0.len() {
                return Err("password too long".into());
            }
        }
        self.finish(n)
    }
    fn finish(&mut self, mut n: usize) -> Result<(), String> {
        if n > 0 && self.0[n - 1] == b'\n' {
            n -= 1;
            self.0[n] = 0;
        }
        if !(1..=256).contains(&n) || self.0[..n].iter().any(|b| matches!(b, 0 | 10 | 13)) {
            return Err("expected one nonempty password line".into());
        }
        Ok(())
    }
}
impl Sys {
    pub fn new_password(&self, pipe: bool) -> Result<String, String> {
        let mut key = Secret([0; 258]);
        if pipe {
            key.pipe()?;
        } else {
            Terminal::hidden_input(|| {
                key.prompt(b"New password: ")?;
                let mut confirm = Secret([0; 258]);
                confirm.prompt(b"Retype password: ")?;
                if key.0 != confirm.0 {
                    return Err("passwords differ".into());
                }
                Ok(())
            })?;
        }
        let mut salt = *b"$6$rounds=100000$................$\0";
        self.random_bytes(&mut salt[17..33])
            .map_err(|_| "no randomness")?;
        for c in &mut salt[17..33] {
            *c = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                [(*c & 63) as usize];
        }
        // musl owns the NUL-terminated result until the next crypt call.
        let result = unsafe { crypt(key.0.as_ptr().cast(), salt.as_ptr().cast()) };
        if !result.is_null() {
            let bytes = unsafe { CStr::from_ptr(result) }.to_bytes();
            if bytes.starts_with(&salt[..34]) && bytes.len() == 34 + 86 {
                return String::from_utf8(bytes.to_vec())
                    .map_err(|_| "invalid password encoding".into());
            }
        }
        Err("SHA512-crypt unavailable".into())
    }
}
