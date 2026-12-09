// SPDX-License-Identifier: GPL-3.0-or-later

use core::arch::asm;

use crate::{
    DD_O_APPEND, DD_O_CREAT, DD_O_DIRECT, DD_O_DIRECTORY, DD_O_DSYNC, DD_O_EXCL, DD_O_NOATIME,
    DD_O_NOCTTY, DD_O_NOFOLLOW, DD_O_NONBLOCK, DD_O_SYNC, DD_O_TRUNC, UtsName,
};
use alloc::vec::Vec;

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

pub(super) const O_RDONLY: usize = 0;
pub(super) const O_WRONLY: usize = 1;
pub(super) const O_RDWR: usize = 2;
pub(super) const O_CREAT: usize = 0o100;
pub(super) const O_EXCL: usize = 0o200;
pub(super) const O_NOCTTY: usize = 0o400;
pub(super) const O_TRUNC: usize = 0o1000;
pub(super) const O_APPEND: usize = 0o2000;
pub(super) const O_NONBLOCK: usize = 0o4000;
pub(super) const O_DSYNC: usize = 0o10000;
#[cfg(target_arch = "aarch64")]
pub(super) const O_DIRECT: usize = 0o200000;
#[cfg(target_arch = "x86_64")]
pub(super) const O_DIRECT: usize = 0o40000;
#[cfg(target_arch = "aarch64")]
pub(super) const O_DIRECTORY: usize = 0o40000;
#[cfg(target_arch = "x86_64")]
pub(super) const O_DIRECTORY: usize = 0o200000;
#[cfg(target_arch = "aarch64")]
pub(super) const O_NOFOLLOW: usize = 0o100000;
#[cfg(target_arch = "x86_64")]
pub(super) const O_NOFOLLOW: usize = 0o400000;
pub(super) const O_NOATIME: usize = 0o1000000;
pub(super) const O_CLOEXEC: usize = 0o2000000;
pub(super) const O_SYNC: usize = 0o4010000;
#[cfg(target_arch = "x86_64")]
pub(super) const SYS_OPENAT: usize = 257;
#[cfg(target_arch = "aarch64")]
pub(super) const SYS_OPENAT: usize = 56;
#[cfg(target_arch = "x86_64")]
const SYS_FCNTL: usize = 72;
#[cfg(target_arch = "aarch64")]
const SYS_FCNTL: usize = 25;
#[cfg(target_arch = "x86_64")]
const SYS_CLOSE: usize = 3;
#[cfg(target_arch = "aarch64")]
const SYS_CLOSE: usize = 57;

#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(super) unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "svc 0", in("x8") nr, inlateout("x0") a1 as isize => ret,
            in("x1") a2, in("x2") a3, in("x3") a4, options(nostack)
        );
    }
    ret
}

pub(super) fn to_c_path(path: &[u8]) -> Result<Vec<u8>, i32> {
    if path.is_empty() || path.contains(&0) {
        return Err(2);
    }
    let mut c = Vec::with_capacity(path.len() + 1);
    c.extend_from_slice(path);
    c.push(0);
    Ok(c)
}

pub(super) fn dd_flags_to_linux(flags: u32) -> usize {
    let mut out = 0;
    for (requested, native) in [
        (DD_O_APPEND, O_APPEND),
        (DD_O_DIRECT, O_DIRECT),
        (DD_O_DIRECTORY, O_DIRECTORY),
        (DD_O_DSYNC, O_DSYNC),
        (DD_O_NOATIME, O_NOATIME),
        (DD_O_NOCTTY, O_NOCTTY),
        (DD_O_NOFOLLOW, O_NOFOLLOW),
        (DD_O_NONBLOCK, O_NONBLOCK),
        (DD_O_SYNC, O_SYNC),
        (DD_O_CREAT, O_CREAT),
        (DD_O_EXCL, O_EXCL),
        (DD_O_TRUNC, O_TRUNC),
    ] {
        if flags & requested != 0 {
            out |= native;
        }
    }
    out
}

#[inline]
pub(super) fn openat_path(
    dirfd: isize,
    path: &[u8],
    flags: usize,
    mode: usize,
) -> Result<i32, i32> {
    let c = to_c_path(path)?;
    cvt(unsafe { syscall4(SYS_OPENAT, dirfd as usize, c.as_ptr() as usize, flags, mode) })
        .map(|fd| fd as i32)
}

pub(super) fn openat_flags(
    dirfd: i32,
    path: &[u8],
    access: u8,
    dd_flags: u32,
    mode: u32,
    cloexec: bool,
    above_stdio: bool,
) -> Result<i32, i32> {
    let access = match access {
        1 => O_WRONLY,
        2 => O_RDWR,
        _ => O_RDONLY,
    };
    let flags = access | dd_flags_to_linux(dd_flags) | if cloexec { O_CLOEXEC } else { 0 };
    let mode = if dd_flags & DD_O_CREAT != 0 {
        (mode & 0o7777) as usize
    } else {
        0
    };
    let fd = loop {
        match openat_path(dirfd as isize, path, flags, mode) {
            Err(4) => continue,
            result => break result?,
        }
    };
    if above_stdio && fd < 3 {
        let dup_cmd = if cloexec { 1030 } else { 0 }; // F_DUPFD_CLOEXEC or F_DUPFD
        let moved = cvt(unsafe { syscall4(SYS_FCNTL, fd as usize, dup_cmd, 3, 0) });
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        return moved.map(|n| n as i32);
    }
    Ok(fd)
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!("svc 0", in("x8") nr, inlateout("x0") a1 as isize => ret,
             in("x1") a2, in("x2") a3, options(nostack));
    }
    ret
}

#[cfg(target_arch = "x86_64")]
pub(super) const SYS_GETDENTS64: usize = 217;
#[cfg(target_arch = "aarch64")]
const SYS_GETDENTS64: usize = 61;
#[cfg(target_arch = "x86_64")]
pub(super) const SYS_UNLINKAT: usize = 263;
#[cfg(target_arch = "aarch64")]
const SYS_UNLINKAT: usize = 35;
#[cfg(target_arch = "x86_64")]
pub(super) const SYS_FCHMODAT: usize = 268;
#[cfg(target_arch = "aarch64")]
const SYS_FCHMODAT: usize = 53;
pub(super) const AT_REMOVEDIR: usize = 0x200;

pub(super) fn read_dir_entries_from_raw_fd(
    fd: i32,
    keep_dots: bool,
) -> Result<Vec<(u64, Vec<u8>, u8)>, i32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let res = cvt(unsafe {
            syscall3(
                SYS_GETDENTS64,
                fd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        });
        let n = match res {
            Ok(0) => break,
            Ok(n) => n,
            Err(2) => break, // Linux reports ENOENT for an unlinked directory.
            Err(4) => continue,
            Err(e) => return Err(e),
        };
        let mut off = 0usize;
        while off < n {
            if n - off < 19 {
                return Err(5);
            }
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen < 20 || off + reclen > n {
                return Err(5);
            }
            let d_ino = u64::from_ne_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]);
            let d_type = buf[off + 18];
            let name_slice = &buf[off + 19..off + reclen];
            let name = crate::cstr_field(name_slice);
            if keep_dots || (name != b"." && name != b"..") {
                out.push((d_ino, name, d_type));
            }
            off += reclen;
        }
    }
    Ok(out)
}

pub(super) fn read_dir_from_raw_fd(fd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> {
    read_dir_entries_from_raw_fd(fd, false)
        .map(|ents| ents.into_iter().map(|(_, name, dt)| (name, dt)).collect())
}

pub(super) fn unlink_at(dirfd: i32, name: &[u8], remove_dir: bool) -> Result<(), i32> {
    let path = to_c_path(name)?;
    let arg = if remove_dir { AT_REMOVEDIR } else { 0 };
    cvt(unsafe { syscall3(SYS_UNLINKAT, dirfd as usize, path.as_ptr() as usize, arg) }).map(|_| ())
}

pub(super) fn fchmod_at(dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
    let path = to_c_path(name)?;
    let arg = (mode & 0o7777) as usize;
    cvt(unsafe { syscall3(SYS_FCHMODAT, dirfd as usize, path.as_ptr() as usize, arg) }).map(|_| ())
}

pub(super) fn effective_access_at(dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
    const SYS_FACCESSAT2: usize = 439;
    const AT_EACCESS: usize = 0x200;
    let path = to_c_path(name)?;
    cvt(unsafe {
        syscall4(
            SYS_FACCESSAT2,
            dirfd as usize,
            path.as_ptr() as usize,
            mode as usize,
            AT_EACCESS,
        )
    })
    .map(|_| ())
}

#[cfg(target_arch = "x86_64")]
pub(super) const SYS_READ: usize = 0;
#[cfg(target_arch = "aarch64")]
const SYS_READ: usize = 63;
#[cfg(target_arch = "x86_64")]
pub(super) const SYS_WRITE: usize = 1;
#[cfg(target_arch = "aarch64")]
const SYS_WRITE: usize = 64;
#[cfg(target_arch = "x86_64")]
pub(super) const SYS_PPOLL: usize = 271;
#[cfg(target_arch = "aarch64")]
const SYS_PPOLL: usize = 73;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct RawPollFd {
    pub(super) fd: i32,
    pub(super) events: i16,
    pub(super) revents: i16,
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn syscall5(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn syscall5(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!("svc 0", in("x8") nr, inlateout("x0") a1 as isize => ret,
            in("x1") a2, in("x2") a3, in("x3") a4, in("x4") a5, options(nostack));
    }
    ret
}

pub(super) fn read_from_fd(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    loop {
        match cvt(unsafe { syscall3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len()) })
        {
            Ok(n) => return Ok(n),
            Err(4) => continue,
            Err(e) => return Err(e),
        }
    }
}

pub(super) fn write_once(fd: i32, data: &[u8]) -> Result<usize, i32> {
    if data.is_empty() {
        return Ok(0);
    }
    cvt(unsafe { syscall3(SYS_WRITE, fd as usize, data.as_ptr() as usize, data.len()) })
}

pub(super) fn write_all_fd(fd: i32, data: &[u8]) -> Result<(), i32> {
    let mut off = 0;
    while off < data.len() {
        let slice = &data[off..];
        let res = write_once(fd, slice);
        match res {
            Ok(0) => return Err(5),
            Ok(n) => off += n,
            Err(4) => continue,
            Err(11) => {
                // Retry after POLLOUT when writing to a non-blocking fd returns EAGAIN.
                let mut pfd = RawPollFd {
                    fd,
                    events: 4, // POLLOUT
                    revents: 0,
                };
                loop {
                    match cvt(unsafe {
                        syscall5(
                            SYS_PPOLL,
                            core::ptr::from_mut(&mut pfd) as usize,
                            1,
                            0,
                            0,
                            8,
                        )
                    }) {
                        Ok(_) => break,
                        Err(4) => continue,
                        Err(pe) => return Err(pe),
                    }
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn native_open_flags_match_confinement_vectors() {
    // Independent Linux UAPI vectors, in the same bit order as the Lean model.
    #[cfg(target_arch = "aarch64")]
    let (direct, directory, nofollow) = (65536, 16384, 32768);
    #[cfg(target_arch = "x86_64")]
    let (direct, directory, nofollow) = (16384, 65536, 131072);
    let bits = [
        1024, direct, directory, 4096, 262144, 256, nofollow, 2048, 1052672, 64, 128, 512,
    ];
    for flags in 0..4096 {
        let expected = bits
            .iter()
            .enumerate()
            .filter(|(bit, _)| flags & (1 << bit) != 0)
            .fold(0, |mask, (_, bit)| mask | bit);
        assert_eq!(dd_flags_to_linux(flags), expected);
    }
}
