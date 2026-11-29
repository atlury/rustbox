// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_uint};

#[repr(C)]
pub struct _getopt_data {
    rpl_optind: c_int,
    rpl_opterr: c_int,
    rpl_optopt: c_int,
    rpl_optarg: *mut c_char,
    __initialized: c_int,
    __nextchar: *mut c_char,
    __ordering: c_uint,
    __first_nonopt: c_int,
    __last_nonopt: c_int,
}

include!("../../compat/gnulib/getopt_exchange.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_exchange(argv: *mut *mut c_char, state: *mut _getopt_data) {
    unsafe { exchange(argv, state) };
}
