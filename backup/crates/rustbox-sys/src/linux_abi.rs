// SPDX-License-Identifier: GPL-3.0-or-later

use core::arch::asm;

use crate::{
    DD_O_APPEND, DD_O_CREAT, DD_O_DIRECT, DD_O_DIRECTORY, DD_O_DSYNC, DD_O_EXCL, DD_O_NOATIME,
    DD_O_NOCTTY, DD_O_NOFOLLOW, DD_O_NONBLOCK, DD_O_SYNC, DD_O_TRUNC, FileStat, UtsName,
};
use alloc::vec::Vec;

// Linux UAPI numbers that differ between the two supported 64-bit targets.
#[cfg(target_arch = "x86_64")]
mod native {
    pub(crate) const O_DIRECT: usize = 0o40000;
    pub(crate) const O_DIRECTORY: usize = 0o200000;
    pub(crate) const O_NOFOLLOW: usize = 0o400000;
    pub(crate) const SYS_GETRANDOM: usize = 318;
    pub(crate) const SYS_CLOSE: usize = 3;
    pub(crate) const SYS_FADVISE64: usize = 221;
    pub(crate) const SYS_FCHMODAT: usize = 268;
    pub(crate) const SYS_FCHOWN: usize = 93;
    pub(crate) const SYS_FCHOWNAT: usize = 260;
    pub(crate) const SYS_FCNTL: usize = 72;
    pub(crate) const SYS_FDATASYNC: usize = 75;
    pub(crate) const SYS_FSTAT: usize = 5;
    pub(crate) const SYS_FSYNC: usize = 74;
    pub(crate) const SYS_FTRUNCATE: usize = 77;
    pub(crate) const SYS_GETDENTS64: usize = 217;
    pub(crate) const SYS_LINKAT: usize = 265;
    pub(crate) const SYS_LSEEK: usize = 8;
    pub(crate) const SYS_MKDIRAT: usize = 258;
    pub(crate) const SYS_OPENAT: usize = 257;
    pub(crate) const SYS_PPOLL: usize = 271;
    pub(crate) const SYS_PRLIMIT64: usize = 302;
    pub(crate) const SYS_READ: usize = 0;
    pub(crate) const SYS_RENAMEAT2: usize = 316;
    pub(crate) const SYS_RT_SIGACTION: usize = 13;
    pub(crate) const SYS_SYMLINKAT: usize = 266;
    pub(crate) const SYS_UNLINKAT: usize = 263;
    pub(crate) const SYS_UTIMENSAT: usize = 280;
    pub(crate) const SYS_WRITE: usize = 1;
}

#[cfg(target_arch = "aarch64")]
mod native {
    pub(crate) const O_DIRECT: usize = 0o200000;
    pub(crate) const O_DIRECTORY: usize = 0o40000;
    pub(crate) const O_NOFOLLOW: usize = 0o100000;
    pub(crate) const SYS_GETRANDOM: usize = 278;
    pub(crate) const SYS_CLOSE: usize = 57;
    pub(crate) const SYS_FADVISE64: usize = 223;
    pub(crate) const SYS_FCHMODAT: usize = 53;
    pub(crate) const SYS_FCHOWN: usize = 55;
    pub(crate) const SYS_FCHOWNAT: usize = 54;
    pub(crate) const SYS_FCNTL: usize = 25;
    pub(crate) const SYS_FDATASYNC: usize = 83;
    pub(crate) const SYS_FSTAT: usize = 80;
    pub(crate) const SYS_FSYNC: usize = 82;
    pub(crate) const SYS_FTRUNCATE: usize = 46;
    pub(crate) const SYS_GETDENTS64: usize = 61;
    pub(crate) const SYS_LINKAT: usize = 37;
    pub(crate) const SYS_LSEEK: usize = 62;
    pub(crate) const SYS_MKDIRAT: usize = 34;
    pub(crate) const SYS_OPENAT: usize = 56;
    pub(crate) const SYS_PPOLL: usize = 73;
    pub(crate) const SYS_PRLIMIT64: usize = 261;
    pub(crate) const SYS_READ: usize = 63;
    pub(crate) const SYS_RENAMEAT2: usize = 276;
    pub(crate) const SYS_RT_SIGACTION: usize = 134;
    pub(crate) const SYS_SYMLINKAT: usize = 36;
    pub(crate) const SYS_UNLINKAT: usize = 35;
    pub(crate) const SYS_UTIMENSAT: usize = 88;
    pub(crate) const SYS_WRITE: usize = 64;
}

pub(super) use native::*;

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

fn fill_entropy(mut buf: &mut [u8], mut read: impl FnMut(&mut [u8]) -> Result<usize, i32>) -> Result<(), i32> {
    while !buf.is_empty() {
        match read(buf) {
            Ok(0) => return Err(5),
            Ok(n) => buf = buf.get_mut(n..).ok_or(5)?,
            Err(4) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(super) fn get_random_bytes(buf: &mut [u8]) -> Result<(), i32> {
    match fill_entropy(buf, |part| cvt(unsafe {
        syscall3(native::SYS_GETRANDOM, part.as_mut_ptr() as usize, part.len(), 0)
    })) {
        Err(1 | 13 | 38) => {}
        result => return result,
    }

    let fd = openat_flags(crate::AT_FDCWD, b"/dev/urandom", 0, DD_O_NONBLOCK | DD_O_NOCTTY, 0, true, true)?;
    let result = fstat_fd(fd).and_then(|stat| {
        // Verify the opened Linux urandom character device (major 1, minor 9).
        if stat.mode & 0o170000 != 0o020000 || stat.rdev != 0x109 {
            return Err(19);
        }
        fill_entropy(buf, |part| read_from_fd(fd, part))
    });
    result.and(cvt(unsafe { syscall1(SYS_CLOSE, fd as usize) }).map(|_| ()))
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

pub(super) const AT_SYMLINK_FOLLOW: usize = 0x400;
pub(super) const AT_SYMLINK_NOFOLLOW: usize = 0x100;

pub(super) fn renameat2(old_dir: i32, old: &[u8], new_dir: i32, new: &[u8], flags: usize) -> Result<(), i32> {
    let old = to_c_path(old)?;
    let new = to_c_path(new)?;
    cvt(unsafe {
        syscall5(SYS_RENAMEAT2, old_dir as usize, old.as_ptr() as usize,
                 new_dir as usize, new.as_ptr() as usize, flags)
    }).map(|_| ())
}

// Both Linux backends operate on kernel-owned directory descriptors.
macro_rules! linux_archive_fd_ops {
    () => {
        fn prlimit64_call(&mut self, pid: i32, resource: i32, new: Option<(u64, u64)>) -> Result<(u64, u64), i32> {
            use $crate::linux_abi as abi;
            let new = new.map(|(soft, hard)| [soft, hard]);
            let mut old = [0u64; 2];
            abi::cvt(unsafe {
                abi::syscall4(abi::SYS_PRLIMIT64, pid as usize, resource as usize,
                    new.as_ref().map_or(0, |limits| limits.as_ptr() as usize),
                    old.as_mut_ptr() as usize)
            })?;
            Ok((old[0], old[1]))
        }
        fn rename_noreplace_at(&mut self, old_dir: i32, old: &[u8], new_dir: i32, new: &[u8], noreplace: bool) -> Result<(), i32> {
            $crate::linux_abi::renameat2(old_dir, old, new_dir, new, usize::from(noreplace))
        }
        fn rename_noreplace(&mut self, old: &[u8], new: &[u8], noreplace: bool) -> Result<(), i32> {
            $crate::linux_abi::renameat2($crate::AT_FDCWD, old, $crate::AT_FDCWD, new, usize::from(noreplace))
        }
        fn rename_exchange(&mut self, old: &[u8], new: &[u8]) -> Result<(), i32> {
            const RENAME_EXCHANGE: usize = 2;
            $crate::linux_abi::renameat2($crate::AT_FDCWD, old, $crate::AT_FDCWD, new, RENAME_EXCHANGE)
        }
        fn mkdir_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> {
            use $crate::linux_abi as abi;
            let path = abi::to_c_path(name)?;
            abi::cvt(unsafe {
                abi::syscall3(
                    abi::SYS_MKDIRAT,
                    dirfd as usize,
                    path.as_ptr() as usize,
                    (mode & 0o7777) as usize,
                )
            })
            .map(|_| ())
        }
        fn symlink_at(&mut self, target: &[u8], dirfd: i32, linkname: &[u8]) -> Result<(), i32> {
            use $crate::linux_abi as abi;
            let target = abi::to_c_path(target)?;
            let name = abi::to_c_path(linkname)?;
            abi::cvt(unsafe {
                abi::syscall3(
                    abi::SYS_SYMLINKAT,
                    target.as_ptr() as usize,
                    dirfd as usize,
                    name.as_ptr() as usize,
                )
            })
            .map(|_| ())
        }
        fn link_at(
            &mut self,
            olddirfd: i32,
            oldname: &[u8],
            newdirfd: i32,
            newname: &[u8],
            follow: bool,
        ) -> Result<(), i32> {
            use $crate::linux_abi as abi;
            let source = abi::to_c_path(oldname)?;
            let dest = abi::to_c_path(newname)?;
            let flags = if follow { abi::AT_SYMLINK_FOLLOW } else { 0 };
            abi::cvt(unsafe {
                abi::syscall5(
                    abi::SYS_LINKAT,
                    olddirfd as usize,
                    source.as_ptr() as usize,
                    newdirfd as usize,
                    dest.as_ptr() as usize,
                    flags,
                )
            })
            .map(|_| ())
        }
        fn fchown_fd(&mut self, fd: i32, uid: Option<u32>, gid: Option<u32>) -> Result<(), i32> {
            use $crate::linux_abi as abi;
            abi::cvt(unsafe {
                abi::syscall3(
                    abi::SYS_FCHOWN,
                    fd as usize,
                    uid.unwrap_or(u32::MAX) as usize,
                    gid.unwrap_or(u32::MAX) as usize,
                )
            })
            .map(|_| ())
        }
        fn fchown_at(
            &mut self,
            dirfd: i32,
            name: &[u8],
            uid: Option<u32>,
            gid: Option<u32>,
            follow: bool,
        ) -> Result<(), i32> {
            use $crate::linux_abi as abi;
            let path = abi::to_c_path(name)?;
            let flags = if follow { 0 } else { abi::AT_SYMLINK_NOFOLLOW };
            abi::cvt(unsafe {
                abi::syscall5(
                    abi::SYS_FCHOWNAT,
                    dirfd as usize,
                    path.as_ptr() as usize,
                    uid.unwrap_or(u32::MAX) as usize,
                    gid.unwrap_or(u32::MAX) as usize,
                    flags,
                )
            })
            .map(|_| ())
        }
        fn chown_path(
            &mut self,
            path: &[u8],
            uid: Option<u32>,
            gid: Option<u32>,
            deref: bool,
        ) -> Result<(), i32> {
            self.fchown_at($crate::AT_FDCWD, path, uid, gid, deref)
        }
        fn utimensat_path(
            &mut self,
            fd: Option<i32>,
            path: Option<&[u8]>,
            times: Option<[(i64, i64); 2]>,
            no_deref: bool,
        ) -> Result<(), i32> {
            use $crate::linux_abi as abi;
            let dirfd = fd.unwrap_or($crate::AT_FDCWD);
            let name = path.map(abi::to_c_path).transpose()?;
            let name_ptr = name.as_ref().map_or(0, |b| b.as_ptr() as usize);
            // Both 64-bit ABIs use contiguous signed 64-bit seconds and nanoseconds.
            let times = times.map(|[(a, an), (m, mn)]| [a, an, m, mn]);
            let times_ptr = times.as_ref().map_or(0, |t| t.as_ptr() as usize);
            let flags = if path.is_some() && no_deref {
                abi::AT_SYMLINK_NOFOLLOW
            } else {
                0
            };
            abi::cvt(unsafe {
                abi::syscall4(
                    abi::SYS_UTIMENSAT,
                    dirfd as usize,
                    name_ptr,
                    times_ptr,
                    flags,
                )
            })
            .map(|_| ())
        }
        fn utimensat_at(
            &mut self,
            dirfd: i32,
            name: &[u8],
            times: Option<[(i64, i64); 2]>,
            no_deref: bool,
        ) -> Result<(), i32> {
            self.utimensat_path(Some(dirfd), Some(name), times, no_deref)
        }
    };
}
pub(super) use linux_archive_fd_ops;

pub(super) const F_GETFL: usize = 3;
pub(super) const F_SETFL: usize = 4;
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
pub(super) const O_NOATIME: usize = 0o1000000;
pub(super) const O_CLOEXEC: usize = 0o2000000;
pub(super) const O_SYNC: usize = 0o4010000;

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

pub(super) fn openat2_path(
    dirfd: i32, path: &[u8], flags: usize, mode: usize, resolve: u64,
) -> Result<i32, i32> {
    const SYS_OPENAT2: usize = 437;
    let name = to_c_path(path)?;
    // Linux struct open_how contains three consecutive native-endian u64 fields.
    let how = [flags as u64, mode as u64, resolve];
    cvt(unsafe {
        syscall4(SYS_OPENAT2, dirfd as usize, name.as_ptr() as usize,
            how.as_ptr() as usize, core::mem::size_of_val(&how))
    }).map(|fd| fd as i32)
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
pub(super) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!("svc 0", in("x8") nr, inlateout("x0") a1 as isize => ret,
             in("x1") a2, in("x2") a3, options(nostack));
    }
    ret
}

pub(super) const AT_REMOVEDIR: usize = 0x200;

pub(super) fn read_dir_entries_from_raw_fd(
    fd: i32,
    keep_dots: bool,
    unlinked_is_eof: bool,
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
            Err(2) if unlinked_is_eof => break, // Ordinary listings follow readdir semantics.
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

pub(super) fn read_dir_from_raw_fd(fd: i32, unlinked_is_eof: bool) -> Result<Vec<(Vec<u8>, u8)>, i32> {
    read_dir_entries_from_raw_fd(fd, false, unlinked_is_eof)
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

pub(super) fn decode_file_stat(st: &[u8; 144]) -> FileStat {
    let word = |i: usize| u32::from_ne_bytes(st[i..i + 4].try_into().unwrap());
    let long = |i: usize| u64::from_ne_bytes(st[i..i + 8].try_into().unwrap());
    #[cfg(target_arch = "x86_64")]
    let (nlink, mode, uid, gid, rdev, blksize) = (
        long(16),
        word(24),
        word(28),
        word(32),
        long(40),
        long(56) as i64,
    );
    #[cfg(target_arch = "aarch64")]
    let (nlink, mode, uid, gid, rdev, blksize) = (
        u64::from(word(20)),
        word(16),
        word(24),
        word(28),
        long(32),
        i64::from(word(56) as i32),
    );
    FileStat {
        dev: long(0),
        ino: long(8),
        nlink,
        mode,
        uid,
        gid,
        rdev,
        size: i64::from_ne_bytes(st[48..56].try_into().unwrap()),
        blksize,
        blocks_512: i64::from_ne_bytes(st[64..72].try_into().unwrap()),
        atime_sec: i64::from_ne_bytes(st[72..80].try_into().unwrap()),
        atime_nsec: i64::from_ne_bytes(st[80..88].try_into().unwrap()),
        mtime_sec: i64::from_ne_bytes(st[88..96].try_into().unwrap()),
        mtime_nsec: i64::from_ne_bytes(st[96..104].try_into().unwrap()),
        ctime_sec: i64::from_ne_bytes(st[104..112].try_into().unwrap()),
        ctime_nsec: i64::from_ne_bytes(st[112..120].try_into().unwrap()),
        btime_sec: None,
        btime_nsec: 0,
    }
}

pub(super) fn fstat_fd(fd: i32) -> Result<FileStat, i32> {
    // The x86_64 kernel writes 144 bytes and the AArch64 kernel writes 128.
    let mut stat = [0u8; 144];
    cvt(unsafe { syscall3(SYS_FSTAT, fd as usize, stat.as_mut_ptr() as usize, 0) })?;
    Ok(decode_file_stat(&stat))
}

pub(super) fn lseek(fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
    cvt(unsafe { syscall3(SYS_LSEEK, fd as usize, offset as usize, whence as usize) })
        .map(|n| n as i64)
}

pub(super) fn ftruncate(fd: i32, size: i64) -> Result<(), i32> {
    cvt(unsafe { syscall3(SYS_FTRUNCATE, fd as usize, size as usize, 0) }).map(|_| ())
}

pub(super) fn fsync(fd: i32, data_only: bool) -> Result<(), i32> {
    let nr = if data_only { SYS_FDATASYNC } else { SYS_FSYNC };
    cvt(unsafe { syscall1(nr, fd as usize) }).map(|_| ())
}

pub(super) fn fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> {
    cvt(unsafe {
        syscall4(
            SYS_FADVISE64,
            fd as usize,
            offset as usize,
            len as usize,
            advice as usize,
        )
    })
    .map(|_| ())
}

pub(super) fn dd_set_fd_flags(fd: i32, flags: u32) -> Result<(), i32> {
    let add = flags & !(DD_O_NOCTTY | DD_O_NOFOLLOW);
    if add == 0 {
        return Ok(());
    }
    let old_flags = cvt(unsafe { syscall3(SYS_FCNTL, fd as usize, F_GETFL, 0) })?;
    let mut new_flags = old_flags | dd_flags_to_linux(add);
    if new_flags == old_flags && (add & DD_O_DIRECTORY) == 0 {
        return Ok(());
    }
    if (add & DD_O_DIRECTORY) != 0 {
        let st = fstat_fd(fd)?;
        if (st.mode & 0o170000) != 0o040000 {
            return Err(20);
        }
        new_flags &= !O_DIRECTORY;
    }
    if new_flags != old_flags {
        cvt(unsafe { syscall3(SYS_FCNTL, fd as usize, F_SETFL, new_flags) })?;
    }
    Ok(())
}

pub(super) fn dd_clear_direct(fd: i32) -> Result<(), i32> {
    let flags = cvt(unsafe { syscall3(SYS_FCNTL, fd as usize, F_GETFL, 0) })?;
    cvt(unsafe { syscall3(SYS_FCNTL, fd as usize, F_SETFL, flags & !O_DIRECT) }).map(|_| ())
}

pub(super) fn set_signal_disposition(sig: usize, handler: usize) -> Result<(), i32> {
    // Kernel sigaction on these two ABIs is handler, flags, restorer, then an 8-byte mask.
    let action = [handler, 0, 0, 0];
    cvt(unsafe { syscall4(SYS_RT_SIGACTION, sig, action.as_ptr() as usize, 0, 8) }).map(|_| ())
}

// The hosted Rust runtime ignores SIGPIPE before main. Read the exec-time policy
// during libc startup, while the kernel still exposes the caller's disposition.
#[cfg(not(feature = "freestanding"))]
mod hosted_sigpipe {
    use super::{SYS_RT_SIGACTION, cvt, set_signal_disposition, syscall4};
    use core::sync::atomic::{AtomicI32, Ordering};

    const SIGPIPE: usize = 13;
    static DISPOSITION: AtomicI32 = AtomicI32::new(-5);

    extern "C" fn capture() {
        let mut action = [0usize; 4];
        let result = cvt(unsafe {
            syscall4(
                SYS_RT_SIGACTION,
                SIGPIPE,
                0,
                action.as_mut_ptr() as usize,
                8,
            )
        });
        let disposition = match result {
            Ok(_) if action[0] <= 1 => action[0] as i32,
            Ok(_) => -22,
            Err(errno) => -errno,
        };
        DISPOSITION.store(disposition, Ordering::Release);
    }

    #[used]
    #[unsafe(link_section = ".init_array")]
    static CAPTURE: extern "C" fn() = capture;

    pub(super) fn restore() -> Result<(), i32> {
        match DISPOSITION.load(Ordering::Acquire) {
            0 => set_signal_disposition(SIGPIPE, 0),
            1 => set_signal_disposition(SIGPIPE, 1),
            errno => Err(-errno),
        }
    }
}

#[cfg(not(feature = "freestanding"))]
pub(super) fn restore_hosted_sigpipe() -> Result<(), i32> {
    hosted_sigpipe::restore()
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
