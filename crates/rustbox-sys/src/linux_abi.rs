// SPDX-License-Identifier: GPL-3.0-or-later

use core::arch::asm;

use crate::UtsName;

#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(super) unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!("svc 0", in("x8") nr, inlateout("x0") a1 as isize => ret, options(nostack));
    }
    ret
}

pub(super) fn cvt(ret: isize) -> Result<usize, i32> {
    if ret < 0 && ret >= -4095 {
        Err((-ret) as i32)
    } else {
        Ok(ret as usize)
    }
}

pub(super) fn uname() -> Result<UtsName, i32> {
    #[cfg(target_arch = "x86_64")]
    const SYS_UNAME: usize = 63;
    #[cfg(target_arch = "aarch64")]
    const SYS_UNAME: usize = 160;

    let mut buf = [[0u8; 65]; 6];
    // Linux writes one struct new_utsname, including its sixth domainname field.
    cvt(unsafe { syscall1(SYS_UNAME, buf.as_mut_ptr() as usize) })?;
    let [fields @ .., _domain] = &buf;
    Ok(UtsName::from_fields(fields))
}
