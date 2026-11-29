// SPDX-License-Identifier: LGPL-3.0-or-later
#![allow(non_camel_case_types, non_upper_case_globals)]
use core::ffi::{c_int, c_uint, c_void};
type argp = c_void;
type FILE = c_void;
type option = c_void;
type __ord = c_uint;
type error_t = c_int;
const NULL_0: *mut c_void = core::ptr::null_mut();
include!("layout.rs");
include!("lookup.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_dimensions(out: *mut usize) {
    let g = core::mem::MaybeUninit::<group>::uninit();
    let p = core::mem::MaybeUninit::<parser>::uninit();
    let s = core::mem::MaybeUninit::<argp_state>::uninit();
    let dimensions = [
        core::mem::size_of::<group>(),
        core::ptr::addr_of!((*g.as_ptr()).argp) as usize - g.as_ptr() as usize,
        core::ptr::addr_of!((*g.as_ptr()).input) as usize - g.as_ptr() as usize,
        core::ptr::addr_of!((*p.as_ptr()).groups) as usize - p.as_ptr() as usize,
        core::ptr::addr_of!((*s.as_ptr()).pstate) as usize - s.as_ptr() as usize,
    ];
    core::ptr::copy_nonoverlapping(dimensions.as_ptr(), out, dimensions.len());
}
