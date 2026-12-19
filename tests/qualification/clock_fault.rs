//! Test-only link wrapper for the Linux musl targets. No applet reads this variable.
#![no_std]

use libc::{CLOCK_BOOTTIME, CLOCK_REALTIME, clockid_t, timespec};

unsafe extern "C" {
    fn __real_clock_gettime(id: clockid_t, ts: *mut timespec) -> i32;
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __wrap_clock_gettime(id: clockid_t, ts: *mut timespec) -> i32 {
    // gettime receives writable storage from libc's callers. The fixture
    // supplies a single, immutable selector before starting each process.
    let selector = unsafe { libc::getenv(c"TEST_CLOCK".as_ptr()) };
    if selector.is_null() || !matches!(id, CLOCK_REALTIME | CLOCK_BOOTTIME) {
        return unsafe { __real_clock_gettime(id, ts) };
    }
    let mode = unsafe { *selector } as u8;
    let tv_sec = match (id, mode) {
        (CLOCK_REALTIME, b'w') | (CLOCK_BOOTTIME, b'b') => {
            unsafe { *libc::__errno_location() = libc::EIO };
            return -1;
        }
        (CLOCK_REALTIME, _) => 946684799,
        (CLOCK_BOOTTIME, b'0') => 0,
        (CLOCK_BOOTTIME, b'1') => 86399,
        (CLOCK_BOOTTIME, b'2') => 86400,
        (CLOCK_BOOTTIME, b'3') => i64::MAX,
        // A named archive must never consult the live boot clock.
        _ => unsafe { libc::_exit(99) },
    };
    unsafe {
        ts.write(timespec {
            tv_sec,
            tv_nsec: 999999999,
        })
    };
    0
}
