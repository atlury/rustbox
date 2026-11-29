// SPDX-License-Identifier: LGPL-3.0-or-later
#![allow(non_camel_case_types)]
use core::ffi::{c_char, c_int, c_void};
#[repr(C)]
struct argp_option {
    name: *const c_char, key: c_int, arg: *const c_char, flags: c_int, doc: *const c_char, group: c_int,
}
#[repr(C)]
struct argp {
    options: *const argp_option, parser: *const c_void, args_doc: *const c_char, doc: *const c_char,
    children: *const c_void, help_filter: *const c_void, argp_domain: *const c_char,
}
#[repr(C)]
struct hol_entry {
    opt: *const argp_option, num: u32, short_options: *mut c_char, group: c_int,
    cluster: *mut c_void, argp: *const argp, ord: u32,
}
#[repr(C)]
struct hol {
    entries: *mut hol_entry, num_entries: u32, short_options: *mut c_char, clusters: *mut c_void,
}
type argp_fmtstream_t = *mut c_void;
const OPTION_HIDDEN: i32 = 2;
const OPTION_ALIAS: i32 = 4;
const OPTION_NO_USAGE: i32 = 16;
extern "C" {
    fn strlen(s: *const c_char) -> usize;
    #[link_name="fixture_is_short"] fn _option_is_short(o: *const argp_option) -> c_int;
    #[link_name="fixture_printf"] fn argp_fmtstream_printf(stream: argp_fmtstream_t, format: *const c_char, ...) -> isize;
    #[link_name="fixture_short"] fn usage_argful_short_opt(opt: *const argp_option, real: *const argp_option, domain: *const c_char, stream: *mut c_void) -> c_int;
    #[link_name="fixture_long"] fn usage_long_opt(opt: *const argp_option, real: *const argp_option, domain: *const c_char, stream: *mut c_void) -> c_int;
}
include!("../../compat/inetutils/argp_usage.rs");
#[no_mangle]
unsafe extern "C" fn rustbox_first_short(e: *const hol_entry) -> c_char { unsafe { hol_entry_first_short(e) } }
#[no_mangle]
unsafe extern "C" fn rustbox_first_long(e: *const hol_entry) -> *const c_char { unsafe { hol_entry_first_long(e) } }
#[no_mangle]
unsafe extern "C" fn rustbox_usage(h: *mut hol, f: argp_fmtstream_t) { unsafe { hol_usage(h, f) } }
