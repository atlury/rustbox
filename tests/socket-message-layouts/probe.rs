// SPDX-License-Identifier: 0BSD
#![allow(non_camel_case_types, dead_code)]
pub mod a;
pub mod b;
pub mod c;

use core::{mem, ptr};
use core::ffi::c_int;
extern "C" {
    fn sendmsg(fd: c_int, msg: *const a::msghdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut a::msghdr, flags: c_int) -> isize;
}

#[no_mangle]
pub unsafe extern "C" fn send_from_b(fd: c_int, msg: &b::msghdr) -> isize {
    unsafe { sendmsg(fd, msg, 0) }
}

#[no_mangle]
pub unsafe extern "C" fn receive_from_c(fd: c_int, msg: &mut c::msghdr) -> isize {
    unsafe { recvmsg(fd, msg, 0) }
}

#[no_mangle]
pub extern "C" fn layout_values(out: &mut [usize; 13]) {
    let msg = mem::MaybeUninit::<b::msghdr>::uninit();
    let vec = mem::MaybeUninit::<c::iovec>::uninit();
    let m = msg.as_ptr();
    let v = vec.as_ptr();
    unsafe {
        *out = [
            mem::size_of::<b::msghdr>(), mem::align_of::<b::msghdr>(),
            ptr::addr_of!((*m).msg_name) as usize - m as usize,
            ptr::addr_of!((*m).msg_namelen) as usize - m as usize,
            ptr::addr_of!((*m).msg_iov) as usize - m as usize,
            ptr::addr_of!((*m).msg_iovlen) as usize - m as usize,
            ptr::addr_of!((*m).msg_control) as usize - m as usize,
            ptr::addr_of!((*m).msg_controllen) as usize - m as usize,
            ptr::addr_of!((*m).msg_flags) as usize - m as usize,
            mem::size_of::<c::iovec>(), mem::align_of::<c::iovec>(),
            ptr::addr_of!((*v).iov_base) as usize - v as usize,
            ptr::addr_of!((*v).iov_len) as usize - v as usize,
        ];
    }
}
