//! Test-only link wrapper for the Linux musl targets. No applet reads this variable.
#![no_std]

use core::sync::atomic::{AtomicUsize, Ordering};
use libc::{CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, clockid_t, timespec};

unsafe extern "C" {
    fn __real_clock_gettime(id: clockid_t, ts: *mut timespec) -> i32;
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __wrap_clock_gettime(id: clockid_t, ts: *mut timespec) -> i32 {
    // gettime receives writable storage from libc's callers. The fixture
    // supplies a single, immutable selector before starting each process.
    let selector = unsafe { libc::getenv(c"TEST_CLOCK".as_ptr()) };
    if selector.is_null() {
        return unsafe { __real_clock_gettime(id, ts) };
    }
    let mode = unsafe { *selector } as u8;
    if matches!(mode, b'm' | b'n' | b't' | b'!') {
        if id != CLOCK_MONOTONIC {
            return unsafe { __real_clock_gettime(id, ts) };
        }
        static SAMPLES: AtomicUsize = AtomicUsize::new(0);
        let sample = SAMPLES.fetch_add(1, Ordering::Relaxed);
        match (mode, sample) {
            (b'!', _) => unsafe { libc::_exit(99) },
            (b'm', 0) | (b'n', 1) => {
                unsafe { *libc::__errno_location() = libc::EIO };
                return -1;
            }
            _ => (),
        }
        let (tv_sec, tv_nsec) = if sample == 0 {
            (10, 900000000)
        } else {
            (11, 23456999)
        };
        unsafe { ts.write(timespec { tv_sec, tv_nsec }) };
        return 0;
    }
    if id == CLOCK_REALTIME {
        // First and last representable UUID timestamps, with adjacent failures.
        let edge = match mode {
            b'A' => Some((-12_219_292_801, 999_999_900)),
            b'B' => Some((-12_219_292_800, 0)),
            b'C' => Some((103_072_857_660, 684_697_500)),
            b'D' => Some((103_072_857_660, 684_697_600)),
            b'E' => Some((-1, 999_000_000)),
            b'F' => Some((0, 0)),
            b'G' => Some((281_474_976_710, 655_000_000)),
            b'H' => Some((281_474_976_710, 656_000_000)),
            _ => None,
        };
        if let Some((tv_sec, tv_nsec)) = edge {
            unsafe { ts.write(timespec { tv_sec, tv_nsec }) };
            return 0;
        }
    }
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
        (CLOCK_BOOTTIME, _) => unsafe { libc::_exit(99) },
        _ => return unsafe { __real_clock_gettime(id, ts) },
    };
    unsafe {
        ts.write(timespec {
            tv_sec,
            tv_nsec: 999999999,
        })
    };
    0
}
