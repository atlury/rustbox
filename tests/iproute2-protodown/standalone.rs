// SPDX-License-Identifier: GPL-2.0-or-later
#![allow(non_camel_case_types)]
use core::ffi::{c_char, c_ulong, CStr};
use std::sync::{Mutex, OnceLock};

type size_t = usize;
unsafe extern "C" {
    static numeric: i32;
    fn snprintf(buffer: *mut c_char, size: usize, format: *const c_char, ...) -> i32;
    fn strtoul(text: *const c_char, end: *mut *mut c_char, base: i32) -> c_ulong;
    #[link_name = "rustbox_protodown_directory"]
    fn rtnl_tab_initialize_dir(name: *const c_char, slots: *mut *mut c_char, last: i32);
}

include!("../../compat/iproute2/protodown_reasons.rs");
