//! Test-only signal disposition. Leave the actual sleep syscall and retry loop intact.
#![no_std]

use libc::{c_char, c_int};

unsafe extern "C" {
    fn __real_main(argc: c_int, argv: *const *const c_char) -> c_int;
}

extern "C" fn acknowledge(_: c_int) {
    // The parent drains the pipe after each signal. Preserve the interrupted errno.
    unsafe {
        let saved = *libc::__errno_location();
        libc::write(1, b"I".as_ptr().cast(), 1);
        *libc::__errno_location() = saved;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __wrap_main(argc: c_int, argv: *const *const c_char) -> c_int {
    unsafe {
        if libc::signal(libc::SIGUSR1, acknowledge as *const () as libc::sighandler_t) == libc::SIG_ERR {
            return 99;
        }
        __real_main(argc, argv)
    }
}
