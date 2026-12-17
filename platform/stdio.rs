//! Reserve missing CLI descriptors before any applet can open a file.

// Called during single-threaded startup. Linux assigns the lowest free fd.
pub(super) fn reserve_stdio() -> bool {
    for fd in 0..3 {
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
            continue;
        }
        if crate::get_errno() != libc::EBADF {
            return false;
        }
        // Writes to a closed stdout must fail. Release its slot on exec.
        let flags = match fd {
            0 => libc::O_RDONLY,
            1 => libc::O_PATH | libc::O_CLOEXEC,
            _ => libc::O_WRONLY,
        };
        if unsafe { libc::open(c"/dev/null".as_ptr(), flags) } != fd {
            return false;
        }
    }
    true
}
