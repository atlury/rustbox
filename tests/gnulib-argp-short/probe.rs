// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(non_camel_case_types)]
use core::ffi::{c_char, c_int};

#[repr(C)]
pub struct argp_option {
    name: *const c_char,
    key: c_int,
    arg: *const c_char,
    flags: c_int,
    doc: *const c_char,
    group: c_int,
}

const UCHAR_MAX: c_int = u8::MAX as c_int;
const OPTION_DOC: c_int = 8;
include!("../../compat/gnulib/argp_short.rs");

#[no_mangle]
pub unsafe extern "C" fn candidate(option: *const argp_option) -> c_int {
    _option_is_short(option)
}
