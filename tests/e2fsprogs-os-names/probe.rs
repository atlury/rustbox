// SPDX-License-Identifier: LGPL-2.0-only
#![no_std]
extern "C" {
    fn malloc(size: usize) -> *mut core::ffi::c_void;
    fn strcasecmp(left: *const core::ffi::c_char, right: *const core::ffi::c_char) -> core::ffi::c_int;
}
include!("../../compat/e2fsprogs/os_names.rs");
