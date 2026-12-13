//! Process entry through the target's static musl CRT and allocator.
#![no_std]
extern crate alloc;
use alloc::vec::Vec;
use core::{
    alloc::{GlobalAlloc, Layout},
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};

struct Musl;
// SAFETY: all allocations use the same thread-safe POSIX allocator.
unsafe impl GlobalAlloc for Musl {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= core::mem::align_of::<libc::max_align_t>() {
            return unsafe { libc::malloc(layout.size()) }.cast();
        }
        let mut p: *mut c_void = ptr::null_mut();
        // POSIX alignment is a power of two and a multiple of pointer size.
        let alignment = layout.align().max(size_of::<*mut c_void>());
        if unsafe { libc::posix_memalign(&mut p, alignment, layout.size()) } != 0 {
            return ptr::null_mut();
        }
        p.cast()
    }
    unsafe fn dealloc(&self, ptr: *mut u8, _: Layout) {
        // GlobalAlloc requires ptr to be a live allocation from this allocator.
        unsafe { libc::free(ptr.cast()) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= core::mem::align_of::<libc::max_align_t>() {
            // malloc-family allocations share one ABI and realloc preserves contents.
            return unsafe { libc::realloc(ptr.cast(), new_size) }.cast();
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return ptr::null_mut();
        };
        let replacement = unsafe { self.alloc(new_layout) };
        if !replacement.is_null() {
            unsafe { ptr::copy_nonoverlapping(ptr, replacement, layout.size().min(new_size)) };
            unsafe { self.dealloc(ptr, layout) };
        }
        replacement
    }
}
#[global_allocator]
static ALLOCATOR: Musl = Musl;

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

// The precompiled alloc library contains unwind paths. These freestanding
// executables terminate if an exception ever reaches a Rust stack frame.
#[cfg(all(target_os = "linux", panic = "abort"))]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality(
    _version: c_int,
    _actions: c_int,
    _exception_class: u64,
    _exception: *mut c_void,
    _context: *mut c_void,
) -> c_int {
    unsafe { libc::abort() }
}

#[cfg(all(target_os = "linux", panic = "abort"))]
#[unsafe(no_mangle)]
extern "C" fn _Unwind_Resume(_exception: *mut c_void) -> ! {
    unsafe { libc::abort() }
}
