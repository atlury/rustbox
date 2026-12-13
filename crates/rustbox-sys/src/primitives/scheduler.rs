//! Scheduler queries and process-launch settings. All setters address self.
use crate::failure;
use alloc::{string::String, vec, vec::Vec};

fn checked(n: libc::c_long) -> Result<usize, String> {
    if n < 0 {
        Err(failure("process policy"))
    } else {
        Ok(n as usize)
    }
}

pub fn affinity(pid: i32) -> Result<Vec<u64>, String> {
    let mut words = vec![0u64; 16];
    loop {
        let len = words.len() * 8;
        let n = unsafe { libc::syscall(libc::SYS_sched_getaffinity, pid, len, words.as_mut_ptr()) };
        if n < 0 && crate::errno() == libc::EINVAL && len < 131072 {
            words.resize(words.len() * 2, 0);
            continue;
        }
        words.truncate(checked(n)?.div_ceil(8));
        return Ok(words);
    }
}
pub fn set_affinity(words: &[u64]) -> Result<(), String> {
    checked(unsafe {
        libc::syscall(
            libc::SYS_sched_setaffinity,
            0,
            core::mem::size_of_val(words),
            words.as_ptr(),
        )
    })
    .map(drop)
}
pub fn ioprio(pid: i32) -> Result<usize, String> {
    checked(unsafe { libc::syscall(libc::SYS_ioprio_get, 1, pid) })
}
pub fn set_ioprio(value: u32) -> Result<(), String> {
    checked(unsafe { libc::syscall(libc::SYS_ioprio_set, 1, 0, value) }).map(drop)
}

pub fn policy(pid: i32) -> Result<(u32, u32, u64), String> {
    // sched_attr v0, with the kernel size field and 64-bit alignment.
    let mut attr = [0u64; 6];
    checked(unsafe {
        libc::syscall(
            libc::SYS_sched_getattr,
            pid,
            attr.as_mut_ptr(),
            core::mem::size_of_val(&attr),
            0,
        )
    })?;
    Ok(((attr[0] >> 32) as u32, (attr[2] >> 32) as u32, attr[3]))
}
pub fn set_policy(kind: i32, priority: i32) -> Result<(), String> {
    // sched_param is one int in the Linux syscall ABI.
    checked(unsafe { libc::syscall(libc::SYS_sched_setscheduler, 0, kind, &raw const priority) })
        .map(drop)
}

pub fn limit(pid: i32, id: u32) -> Result<[u64; 2], String> {
    let mut old = [0; 2];
    checked(unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            pid,
            id,
            core::ptr::null::<u64>(),
            old.as_mut_ptr(),
        )
    })?;
    Ok(old)
}
pub fn set_limit(id: u32, new: [u64; 2]) -> Result<(), String> {
    checked(unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            id,
            new.as_ptr(),
            core::ptr::null_mut::<u64>(),
        )
    })
    .map(drop)
}
