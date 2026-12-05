// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

const SYS_MMAP: usize = 9;
const SYS_MUNMAP: usize = 11;
const SYS_EXIT_GROUP: usize = 231;

const PROT_READ_WRITE: usize = 3;
const MAP_PRIVATE_ANON: usize = 0x22;
const SLAB_SIZE: usize = 262144;
const SIZE_CLASSES: [usize; 9] = [16, 32, 64, 128, 256, 512, 1024, 2048, 4096];

#[repr(C)]
struct FreeNode {
    next: *mut FreeNode,
}

static ALLOC_LOCK: AtomicBool = AtomicBool::new(false);
static mut FREE_LISTS: [*mut FreeNode; 9] = [null_mut(); 9];
static BOOT_ENVP: AtomicPtr<*const u8> = AtomicPtr::new(null_mut());

#[inline]
unsafe fn raw_mmap(len: usize) -> *mut u8 {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            in("rax") SYS_MMAP,
            in("rdi") 0usize,
            in("rsi") len,
            in("rdx") PROT_READ_WRITE,
            in("r10") MAP_PRIVATE_ANON,
            in("r8") (-1isize) as usize,
            in("r9") 0usize,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    if ret < 0 && ret >= -4095 {
        null_mut()
    } else {
        ret as *mut u8
    }
}

#[inline]
unsafe fn raw_munmap(ptr: *mut u8, len: usize) {
    let _ret: isize;
    unsafe {
        asm!(
            "syscall",
            in("rax") SYS_MUNMAP,
            in("rdi") ptr as usize,
            in("rsi") len,
            lateout("rax") _ret,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
}

fn lock_alloc() {
    while ALLOC_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn unlock_alloc() {
    ALLOC_LOCK.store(false, Ordering::Release);
}

#[inline]
fn class_index(size: usize, align: usize) -> Option<usize> {
    let need = size.max(align).max(core::mem::size_of::<FreeNode>());
    SIZE_CLASSES.iter().position(|&c| c >= need)
}

#[inline]
fn round_up_page(n: usize) -> usize {
    (n.max(1) + 4095) & !4095
}

pub struct MmapAllocator;

unsafe impl GlobalAlloc for MmapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        if let Some(cls) = class_index(layout.size(), layout.align()) {
            let class_sz = SIZE_CLASSES[cls];
            lock_alloc();
            let head = unsafe { FREE_LISTS[cls] };
            if !head.is_null() {
                unsafe {
                    FREE_LISTS[cls] = (*head).next;
                }
                unlock_alloc();
                return head as *mut u8;
            }
            let slab = unsafe { raw_mmap(SLAB_SIZE) };
            if slab.is_null() {
                unlock_alloc();
                return null_mut();
            }
            let count = SLAB_SIZE / class_sz;
            let mut next_head: *mut FreeNode = null_mut();
            let mut idx = count;
            while idx > 1 {
                idx -= 1;
                let node = unsafe { slab.add(idx * class_sz) as *mut FreeNode };
                unsafe {
                    (*node).next = next_head;
                }
                next_head = node;
            }
            unsafe {
                FREE_LISTS[cls] = next_head;
            }
            unlock_alloc();
            return slab;
        }

        let align = layout.align().max(4096);
        if align <= 4096 {
            let total = round_up_page(layout.size());
            return unsafe { raw_mmap(total) };
        }
        // Store base pointer & mapped size immediately before aligned pointer for >4K alignments.
        let total = round_up_page(layout.size() + align + 16);
        let base = unsafe { raw_mmap(total) };
        if base.is_null() {
            return null_mut();
        }
        let min_addr = (base as usize) + 16;
        let aligned = (min_addr + align - 1) & !(align - 1);
        let hdr = (aligned - 16) as *mut usize;
        unsafe {
            *hdr = base as usize;
            *hdr.add(1) = total;
        }
        aligned as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        if let Some(cls) = class_index(layout.size(), layout.align()) {
            lock_alloc();
            let node = ptr as *mut FreeNode;
            unsafe {
                (*node).next = FREE_LISTS[cls];
                FREE_LISTS[cls] = node;
            }
            unlock_alloc();
            return;
        }
        if layout.align() <= 4096 {
            let total = round_up_page(layout.size());
            unsafe { raw_munmap(ptr, total) };
        } else {
            let hdr = ((ptr as usize) - 16) as *const usize;
            let base = unsafe { *hdr as *mut u8 };
            let total = unsafe { *hdr.add(1) };
            unsafe { raw_munmap(base, total) };
        }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: MmapAllocator = MmapAllocator;

/// # Safety
/// `envp` must point to a valid NUL-terminated array of NUL-terminated C strings.
pub unsafe fn init_boot_envp(envp: *const *const u8) {
    BOOT_ENVP.store(envp as *mut *const u8, Ordering::Release);
}

pub fn boot_envp_addr() -> u64 {
    BOOT_ENVP.load(Ordering::Acquire) as usize as u64
}

#[inline]
unsafe fn cstr_len(p: *const u8) -> usize {
    let mut n = 0usize;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

pub fn boot_raw_env_entries() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = BOOT_ENVP.load(Ordering::Acquire) as *const *const u8;
    if cur.is_null() {
        return out;
    }
    while !unsafe { *cur }.is_null() {
        let ptr = unsafe { *cur };
        let len = unsafe { cstr_len(ptr) };
        let entry = unsafe { core::slice::from_raw_parts(ptr, len) };
        out.push(entry.to_vec());
        cur = unsafe { cur.add(1) };
    }
    out
}

pub fn boot_env_vars() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in boot_raw_env_entries() {
        if let Some(eq) = entry.iter().position(|&b| b == b'=') {
            out.push((entry[..eq].to_vec(), entry[eq + 1..].to_vec()));
        }
    }
    out
}

pub fn boot_env_var(name: &[u8]) -> Option<Vec<u8>> {
    if name.contains(&0) || name.contains(&b'=') {
        return None;
    }
    let mut cur = BOOT_ENVP.load(Ordering::Acquire) as *const *const u8;
    if cur.is_null() {
        return None;
    }
    while !unsafe { *cur }.is_null() {
        let ptr = unsafe { *cur };
        let len = unsafe { cstr_len(ptr) };
        let entry = unsafe { core::slice::from_raw_parts(ptr, len) };
        if let Some(rest) = entry.strip_prefix(name) {
            if let Some(val) = rest.strip_prefix(b"=") {
                return Some(val.to_vec());
            }
        }
        cur = unsafe { cur.add(1) };
    }
    None
}

pub fn exit_group(code: i32) -> ! {
    loop {
        unsafe {
            asm!(
                "syscall",
                in("rax") SYS_EXIT_GROUP,
                in("rdi") code as isize as usize,
                options(noreturn, nostack),
            );
        }
    }
}

/// # Safety
/// `dst` and `src` must be valid for `n` bytes and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    if n != 0 {
        unsafe {
            asm!(
                "rep movsb",
                inout("rdi") dst => _,
                inout("rsi") src => _,
                inout("rcx") n => _,
                options(nostack),
            );
        }
    }
    dst
}

/// # Safety
/// `dst` and `src` must be valid for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    if n == 0 || core::ptr::eq(dst, src) {
        return dst;
    }
    let dst_u8 = dst.cast::<u8>();
    let src_u8 = src.cast::<u8>();
    let d = dst_u8 as usize;
    let s = src_u8 as usize;
    if d > s && d < s.wrapping_add(n) {
        unsafe {
            asm!(
                "std",
                "rep movsb",
                "cld",
                inout("rdi") dst_u8.add(n - 1) => _,
                inout("rsi") src_u8.add(n - 1) => _,
                inout("rcx") n => _,
                options(nostack),
            );
        }
    } else {
        unsafe {
            asm!(
                "rep movsb",
                inout("rdi") dst_u8 => _,
                inout("rsi") src_u8 => _,
                inout("rcx") n => _,
                options(nostack),
            );
        }
    }
    dst
}

/// # Safety
/// `dst` must be valid for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut c_void, c: c_int, n: usize) -> *mut c_void {
    if n != 0 {
        unsafe {
            asm!(
                "rep stosb",
                inout("rdi") dst => _,
                in("al") c as u8,
                inout("rcx") n => _,
                options(nostack),
            );
        }
    }
    dst
}

/// # Safety
/// `s1` and `s2` must be valid for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(s1: *const c_void, s2: *const c_void, n: usize) -> c_int {
    let p1 = s1.cast::<u8>();
    let p2 = s2.cast::<u8>();
    let mut i = 0usize;
    while i < n {
        let a = unsafe { core::ptr::read_volatile(p1.add(i)) };
        let b = unsafe { core::ptr::read_volatile(p2.add(i)) };
        if a != b {
            return (a as c_int) - (b as c_int);
        }
        i += 1;
    }
    0
}

/// # Safety
/// `s1` and `s2` must be valid for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(s1: *const c_void, s2: *const c_void, n: usize) -> c_int {
    unsafe { memcmp(s1, s2, n) }
}

/// # Safety
/// `s` must point to a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    let p = s.cast::<u8>();
    let mut n = 0usize;
    while unsafe { core::ptr::read_volatile(p.add(n)) } != 0 {
        n += 1;
    }
    n
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_Resume() -> ! {
    exit_group(101);
}
