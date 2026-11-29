// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(non_camel_case_types, unused_mut, unused_assignments, dead_code)]
#![feature(c_variadic)]
use core::ffi::{c_char, c_int, c_void};
type FILE = c_void;
type size_t = usize;
const LC_MESSAGES: c_int = 5;

extern "C" {
    static version_etc_copyright: [c_char; 0];
    fn dcgettext(domain: *const c_char, message: *const c_char, category: c_int) -> *mut c_char;
    fn fprintf(stream: *mut FILE, format: *const c_char, ...) -> c_int;
    fn fputs(value: *const c_char, stream: *mut FILE) -> c_int;
    fn fputs_unlocked(value: *const c_char, stream: *mut FILE) -> c_int;
}
