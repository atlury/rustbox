// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(non_camel_case_types)]
type size_t = usize;
include!("../../compat/util-linux/ascii_casecmp.rs");
include!("../../compat/util-linux/c_strncasecmp_abi.rs");
include!("../../compat/util-linux/c_strcasecmp_abi.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_n(a: *const i8, b: *const i8, n: usize) -> i32 {
    unsafe { c_strncasecmp(a, b, n) }
}

#[no_mangle]
pub unsafe extern "C" fn rustbox_s(a: *const i8, b: *const i8) -> i32 {
    unsafe { c_strcasecmp(a, b) }
}
