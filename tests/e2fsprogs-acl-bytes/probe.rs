// SPDX-License-Identifier: LGPL-2.0-only
#![allow(non_camel_case_types)]
use core::ffi::c_void;
type size_t = usize;
type errcode_t = i64;
const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const EXT2_ET_NO_MEMORY: i64 = 2133571398;
extern "C" {
    fn ext2fs_get_mem(size: usize, slot: *mut c_void) -> errcode_t;
    fn ext2fs_free_mem(slot: *mut c_void) -> errcode_t;
}
include!("../../compat/e2fsprogs/acl_bytes.rs");
include!("../../compat/e2fsprogs/acl_to_disk_abi.rs");
include!("../../compat/e2fsprogs/acl_from_disk_abi.rs");

#[no_mangle]
pub unsafe extern "C" fn rust_encode(input: *const c_void, size: usize, dest: *mut c_void, used: *mut usize) -> i64 {
    convert_posix_acl_to_disk_buffer(input, size, dest, used)
}
#[no_mangle]
pub unsafe extern "C" fn rust_decode(input: *const c_void, size: usize, dest: *mut *mut c_void, used: *mut usize) -> i64 {
    convert_disk_buffer_to_posix_acl(input, size, dest, used)
}
