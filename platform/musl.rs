use core::{
    alloc::{GlobalAlloc, Layout},
    ffi::c_void,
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
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= core::mem::align_of::<libc::max_align_t>() {
            return unsafe { libc::calloc(1, layout.size()) }.cast();
        }
        let ptr = unsafe { self.alloc(layout) };
        if !ptr.is_null() {
            unsafe { ptr::write_bytes(ptr, 0, layout.size()) };
        }
        ptr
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

// The precompiled alloc library contains unwind paths. These freestanding
// executables terminate if an exception ever reaches a Rust stack frame.
#[cfg(all(target_os = "linux", panic = "abort"))]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality(
    _version: core::ffi::c_int,
    _actions: core::ffi::c_int,
    _exception_class: u64,
    _exception: *mut c_void,
    _context: *mut c_void,
) -> core::ffi::c_int {
    unsafe { libc::abort() }
}

#[cfg(all(target_os = "linux", panic = "abort"))]
#[unsafe(no_mangle)]
extern "C" fn _Unwind_Resume(_exception: *mut c_void) -> ! {
    unsafe { libc::abort() }
}
