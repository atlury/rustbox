// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    ".global _start",
    "_start:",
    "    xor ebp, ebp",
    "    mov rdi, rsp",
    "    and rsp, -16",
    "    call rustbox_freestanding_entry",
);

#[inline]
unsafe fn cstr_len(p: *const u8) -> usize {
    let mut n = 0usize;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

/// # Safety
/// `sp` must be the initial Linux x86_64 stack pointer prepared by the kernel at `_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_freestanding_entry(sp: *const usize) -> ! {
    let argc = unsafe { *sp };
    let argv = unsafe { sp.add(1) as *const *const u8 };
    let envp = unsafe { argv.add(argc + 1) };
    // Walk past envp's terminating NULL to ELF auxv (a_type, a_val pairs).
    let mut aux = envp;
    while !unsafe { *aux }.is_null() {
        aux = unsafe { aux.add(1) };
    }
    let mut auxv = unsafe { aux.add(1) as *const usize };
    let mut at_secure = false;
    let mut page_size = 4096usize;
    loop {
        let a_type = unsafe { *auxv };
        if a_type == 0 {
            break;
        }
        let a_val = unsafe { *auxv.add(1) };
        match a_type {
            6 => {
                if a_val >= 4096 && a_val.is_power_of_two() {
                    page_size = a_val;
                }
            }
            23 => {
                at_secure = a_val != 0;
            }
            _ => {}
        }
        auxv = unsafe { auxv.add(2) };
    }
    unsafe {
        rustbox_sys::freestanding::init_boot_envp(envp);
        rustbox_sys::freestanding::init_boot_auxv(at_secure, page_size);
        rustbox_sys::freestanding::sanitize_stdio_fds();
    }

    let mut raw_args = Vec::with_capacity(argc);
    for i in 0..argc {
        let p = unsafe { *argv.add(i) };
        if p.is_null() {
            break;
        }
        let len = unsafe { cstr_len(p) };
        let bytes = unsafe { core::slice::from_raw_parts(p, len) };
        raw_args.push(bytes.to_vec());
    }

    let mut sys = rustbox_sys::OsSys::new();
    let code = rustbox::run_from_raw_args(&raw_args, &mut sys);
    rustbox_sys::freestanding::exit_group(code);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    rustbox_sys::freestanding::exit_group(101);
}
