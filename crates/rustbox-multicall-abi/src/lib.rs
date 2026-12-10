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
}
#[global_allocator]
static ALLOCATOR: Musl = Musl;

/// # Safety
/// argv must contain argc live, NUL-terminated strings supplied by the CRT.
pub unsafe fn enter(
    argc: c_int,
    argv: *const *const c_char,
    run: fn(&[&[u8]]) -> Result<(), alloc::string::String>,
) -> c_int {
    if argc < 1 || argv.is_null() {
        return 2;
    }
    let args: Vec<_> = unsafe { core::slice::from_raw_parts(argv, argc as usize) }
        .iter()
        .map(|&p| unsafe { CStr::from_ptr(p) }.to_bytes())
        .collect();
    if let Err(error) = rustbox_sys::init().and_then(|()| run(&args[1..])) {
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
