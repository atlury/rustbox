// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

const SYS_CLOSE: usize = 3;
const SYS_MMAP: usize = 9;
const SYS_MUNMAP: usize = 11;
const SYS_DUP2: usize = 33;
const SYS_FCNTL: usize = 72;
const SYS_EXIT_GROUP: usize = 231;
const SYS_OPENAT: usize = 257;

const AT_FDCWD_USIZE: usize = (-100isize) as usize;
const F_GETFD: usize = 1;
const O_RDONLY: usize = 0;
const O_WRONLY: usize = 1;
const O_RDWR: usize = 2;

const PROT_READ_WRITE: usize = 3;
const MAP_PRIVATE_ANON: usize = 0x22;
const NUM_CLASSES: usize = 13;
const PAYLOAD_CLASSES: [usize; NUM_CLASSES] = [
    16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const SLAB_HDR_SIZE: usize = 64;
const SLOT_PREFIX_SIZE: usize = 16;

#[repr(C)]
struct FreeNode {
    next: *mut FreeNode,
}

#[repr(C, align(16))]
struct SlabHeader {
    prev: *mut SlabHeader,
    next: *mut SlabHeader,
    free_head: *mut FreeNode,
    used: usize,
    total: usize,
    slab_len: usize,
    cls: usize,
    in_partial: usize,
}

static ALLOC_LOCK: AtomicBool = AtomicBool::new(false);
static mut PARTIAL_SLABS: [*mut SlabHeader; NUM_CLASSES] = [null_mut(); NUM_CLASSES];
static mut EMPTY_SLABS: [*mut SlabHeader; NUM_CLASSES] = [null_mut(); NUM_CLASSES];
static BOOT_ENVP: AtomicPtr<*const u8> = AtomicPtr::new(null_mut());
static BOOT_AT_SECURE: AtomicBool = AtomicBool::new(false);
static BOOT_PAGE_SIZE: AtomicUsize = AtomicUsize::new(4096);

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
    if align > SLOT_PREFIX_SIZE {
        return None;
    }
    let need = size.max(core::mem::size_of::<FreeNode>());
    PAYLOAD_CLASSES.iter().position(|&c| c >= need)
}

#[inline]
fn slab_len_for_class(cls: usize) -> usize {
    if PAYLOAD_CLASSES[cls] >= 16384 {
        524_288
    } else {
        262_144
    }
}

#[inline]
fn round_up_page(n: usize) -> Option<usize> {
    n.max(1).checked_add(4095).map(|v| v & !4095)
}

#[inline]
unsafe fn partial_push(cls: usize, slab: *mut SlabHeader) {
    unsafe {
        let head = PARTIAL_SLABS[cls];
        (*slab).prev = null_mut();
        (*slab).next = head;
        if !head.is_null() {
            (*head).prev = slab;
        }
        PARTIAL_SLABS[cls] = slab;
        (*slab).in_partial = 1;
    }
}

#[inline]
unsafe fn partial_remove(cls: usize, slab: *mut SlabHeader) {
    unsafe {
        if (*slab).in_partial == 0 {
            return;
        }
        let prev = (*slab).prev;
        let next = (*slab).next;
        if !prev.is_null() {
            (*prev).next = next;
        } else {
            PARTIAL_SLABS[cls] = next;
        }
        if !next.is_null() {
            (*next).prev = prev;
        }
        (*slab).prev = null_mut();
        (*slab).next = null_mut();
        (*slab).in_partial = 0;
    }
}

pub struct MmapAllocator;

unsafe impl GlobalAlloc for MmapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        if let Some(cls) = class_index(layout.size(), layout.align()) {
            let stride = SLOT_PREFIX_SIZE + PAYLOAD_CLASSES[cls];
            lock_alloc();
            let mut slab = unsafe { PARTIAL_SLABS[cls] };
            if slab.is_null() {
                slab = unsafe { EMPTY_SLABS[cls] };
                if !slab.is_null() {
                    unsafe {
                        EMPTY_SLABS[cls] = null_mut();
                        partial_push(cls, slab);
                    }
                }
            }
            if slab.is_null() {
                let slab_len = slab_len_for_class(cls);
                let mem = unsafe { raw_mmap(slab_len) };
                if mem.is_null() {
                    unlock_alloc();
                    return null_mut();
                }
                let hdr = mem as *mut SlabHeader;
                let count = (slab_len - SLAB_HDR_SIZE) / stride;
                let mut free_head: *mut FreeNode = null_mut();
                let mut idx = count;
                while idx > 0 {
                    idx -= 1;
                    let slot = unsafe { mem.add(SLAB_HDR_SIZE + idx * stride) };
                    unsafe {
                        *(slot as *mut *mut SlabHeader) = hdr;
                        let user = slot.add(SLOT_PREFIX_SIZE) as *mut FreeNode;
                        (*user).next = free_head;
                        free_head = user;
                    }
                }
                unsafe {
                    (*hdr).prev = null_mut();
                    (*hdr).next = null_mut();
                    (*hdr).free_head = free_head;
                    (*hdr).used = 0;
                    (*hdr).total = count;
                    (*hdr).slab_len = slab_len;
                    (*hdr).cls = cls;
                    (*hdr).in_partial = 0;
                    partial_push(cls, hdr);
                }
                slab = hdr;
            }
            let node = unsafe { (*slab).free_head };
            unsafe {
                (*slab).free_head = (*node).next;
                (*slab).used += 1;
                if (*slab).free_head.is_null() {
                    partial_remove(cls, slab);
                }
            }
            unlock_alloc();
            return node as *mut u8;
        }

        let align = layout.align().max(4096);
        if align <= 4096 {
            let Some(total) = round_up_page(layout.size()) else {
                return null_mut();
            };
            return unsafe { raw_mmap(total) };
        }
        // Store base pointer & mapped size immediately before aligned pointer for >4K alignments.
        let Some(need) = layout
            .size()
            .checked_add(align)
            .and_then(|v| v.checked_add(16))
        else {
            return null_mut();
        };
        let Some(total) = round_up_page(need) else {
            return null_mut();
        };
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
            let slab = unsafe { *(ptr.sub(SLOT_PREFIX_SIZE) as *const *mut SlabHeader) };
            let mut unmap_ptr: *mut u8 = null_mut();
            let mut unmap_len: usize = 0;
            lock_alloc();
            unsafe {
                let was_full = (*slab).free_head.is_null();
                let node = ptr as *mut FreeNode;
                (*node).next = (*slab).free_head;
                (*slab).free_head = node;
                (*slab).used -= 1;
                if (*slab).used == 0 {
                    partial_remove(cls, slab);
                    if EMPTY_SLABS[cls].is_null() {
                        EMPTY_SLABS[cls] = slab;
                    } else {
                        unmap_ptr = slab as *mut u8;
                        unmap_len = (*slab).slab_len;
                    }
                } else if was_full {
                    partial_push(cls, slab);
                }
            }
            unlock_alloc();
            if !unmap_ptr.is_null() {
                unsafe { raw_munmap(unmap_ptr, unmap_len) };
            }
            return;
        }
        if layout.align() <= 4096 {
            if let Some(total) = round_up_page(layout.size()) {
                unsafe { raw_munmap(ptr, total) };
            }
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

pub fn init_boot_auxv(at_secure: bool, page_size: usize) {
    BOOT_AT_SECURE.store(at_secure, Ordering::Release);
    if page_size >= 4096 && page_size.is_power_of_two() {
        BOOT_PAGE_SIZE.store(page_size, Ordering::Release);
    }
}

pub fn boot_at_secure() -> bool {
    BOOT_AT_SECURE.load(Ordering::Acquire)
}

pub fn boot_page_size() -> usize {
    BOOT_PAGE_SIZE.load(Ordering::Acquire)
}

/// Ensure standard file descriptors 0, 1, and 2 are open before running any applet
/// (mitigating fd-confusion attacks when invoked with closed stdio).
///
/// # Safety
/// Must be called early in process startup before opening user files.
pub unsafe fn sanitize_stdio_fds() {
    for target_fd in 0usize..=2 {
        let rc: isize;
        unsafe {
            asm!(
                "syscall",
                in("rax") SYS_FCNTL,
                in("rdi") target_fd,
                in("rsi") F_GETFD,
                in("rdx") 0usize,
                lateout("rax") rc,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        if rc >= 0 || rc != -9 {
            continue;
        }
        let mode = if target_fd == 0 { O_RDONLY } else { O_WRONLY };
        let mut opened: isize;
        unsafe {
            asm!(
                "syscall",
                in("rax") SYS_OPENAT,
                in("rdi") AT_FDCWD_USIZE,
                in("rsi") b"/dev/null\0".as_ptr() as usize,
                in("rdx") O_RDWR,
                in("r10") 0usize,
                lateout("rax") opened,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        if opened < 0 {
            unsafe {
                asm!(
                    "syscall",
                    in("rax") SYS_OPENAT,
                    in("rdi") AT_FDCWD_USIZE,
                    in("rsi") b"/dev/null\0".as_ptr() as usize,
                    in("rdx") mode,
                    in("r10") 0usize,
                    lateout("rax") opened,
                    out("rcx") _,
                    out("r11") _,
                    options(nostack),
                );
            }
        }
        if opened < 0 {
            exit_group(127);
        }
        if (opened as usize) != target_fd {
            let dup_rc: isize;
            unsafe {
                asm!(
                    "syscall",
                    in("rax") SYS_DUP2,
                    in("rdi") opened as usize,
                    in("rsi") target_fd,
                    lateout("rax") dup_rc,
                    out("rcx") _,
                    out("r11") _,
                    options(nostack),
                );
            }
            let _close_rc: isize;
            unsafe {
                asm!(
                    "syscall",
                    in("rax") SYS_CLOSE,
                    in("rdi") opened as usize,
                    lateout("rax") _close_rc,
                    out("rcx") _,
                    out("r11") _,
                    options(nostack),
                );
            }
            if dup_rc < 0 {
                exit_group(127);
            }
        }
    }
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
