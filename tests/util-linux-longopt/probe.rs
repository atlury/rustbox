// SPDX-License-Identifier: GPL-2.0-or-later
use ::core::ffi::{c_char, c_int};

#[repr(C)]
pub struct option {
    name: *const c_char,
    has_arg: c_int,
    flag: *mut c_int,
    val: c_int,
}

include!("long_option_name.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_option_name(table: *const option, count: usize, code: c_int) -> *const c_char {
    ul_get_longopt(::core::slice::from_raw_parts(table, count), code)
        .map_or(::core::ptr::null(), |entry| entry.name)
}
