// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_std]
use core::ffi::{c_int, c_void};

#[repr(C)]
pub struct msghdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut c_void,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
pub struct cmsghdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

include!("../../compat/linux/cmsg_next.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_next(message: *mut msghdr, current: *mut cmsghdr) -> *mut cmsghdr {
    unsafe { __cmsg_nxthdr(message, current) }
}
