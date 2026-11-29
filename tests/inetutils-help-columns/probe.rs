// SPDX-License-Identifier: LGPL-3.0-or-later
#![allow(non_camel_case_types)]
use core::ffi::{c_char, c_int};
type argp_state = core::ffi::c_void;
#[derive(Clone, Copy)]
#[repr(C)]
pub struct uparams {
    dup_args: c_int, dup_args_note: c_int, short_opt_col: c_int, long_opt_col: c_int,
    doc_opt_col: c_int, opt_doc_col: c_int, header_col: c_int, usage_indent: c_int,
    rmargin: c_int, valid: c_int,
}
#[repr(C)]
struct uparam_name { name: [c_char; 14], is_bool: bool, uparams_offs: u8 }
extern "C" {
    #[link_name = "rustbox_params"]
    static mut uparams: uparams;
    #[link_name = "upstream_table"]
    static uparam_names: [uparam_name; 9];
    #[link_name = "record_failure"]
    fn argp_failure(state: *const argp_state, status: c_int, err: c_int, msg: *const c_char, ...);
}
include!("../../compat/inetutils/help_columns.rs");
#[no_mangle]
pub unsafe extern "C" fn rustbox_validate(state: *const argp_state, params: &uparams) {
    unsafe { validate_uparams(state, params) }
}
