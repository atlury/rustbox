//! Process entry through the target's static musl CRT and allocator.
#![no_std]
extern crate alloc;
use alloc::vec::Vec;
use core::ffi::{CStr,c_char,c_int};
#[path = "../../../platform/musl.rs"]
mod musl;

/// Bind one standalone command to the target CRT.
#[macro_export]
macro_rules! standalone {
    ($command:path, $message:literal) => {
        $crate::standalone!(argv |args| $command(&args[1..]), $message);
    };
    (argv $dispatch:expr, $message:literal) => {
        $crate::standalone!(argv $dispatch, |_| rustbox_sys::Startup::Ordinary, $message);
    };
    (argv $dispatch:expr, $policy:expr, $message:literal) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn main(
            argc: libc::c_int,
            argv: *const *const libc::c_char,
        ) -> libc::c_int {
            // The static musl CRT provides argc live argument strings.
            unsafe { $crate::enter_with_policy(argc, argv, $dispatch, $policy) }
        }

        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
            let _ = rustbox_sys::write_fd(2, $message);
            unsafe { libc::_exit(101) }
        }
    };
}

/// # Safety
/// argv must contain argc live, NUL-terminated strings supplied by the CRT.
pub unsafe fn enter(
    argc: c_int,
    argv: *const *const c_char,
    run: fn(&[&[u8]]) -> Result<(), alloc::string::String>,
) -> c_int {
    unsafe { enter_with_policy(argc, argv, run, |_| rustbox_sys::Startup::Ordinary) }
}

/// # Safety
/// The caller must supply the same valid CRT argument vector required by `enter`.
pub unsafe fn enter_with_policy(
    argc: c_int,
    argv: *const *const c_char,
    run: fn(&[&[u8]]) -> Result<(), alloc::string::String>,
    policy: fn(&[&[u8]]) -> rustbox_sys::Startup,
) -> c_int {
    if argc < 1 || argv.is_null() {
        return 2;
    }
    let args: Vec<_> = unsafe { core::slice::from_raw_parts(argv, argc as usize) }
        .iter()
        .map(|&p| unsafe { CStr::from_ptr(p) }.to_bytes())
        .collect();
    if let Err(error) = rustbox_sys::init_args(policy(&args), &args[1..]).and_then(|()| run(&args)) {
        let _ = rustbox_sys::write_fd(2, error.as_bytes());
        let _ = rustbox_sys::write_fd(2, b"\n");
        return 1;
    }
    0
}
