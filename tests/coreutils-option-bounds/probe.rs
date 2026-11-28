// SPDX-License-Identifier: GPL-3.0-or-later
use std::ffi::{c_char, c_ushort, CStr};
include!("../../compat/coreutils/option_bounds.rs");
extern "C" {
    fn __ctype_b_loc() -> *const *const c_ushort;
}
#[no_mangle]
pub unsafe extern "C" fn rust_bounds(text: *const c_char, output: &mut [usize; 4]) {
    let bytes = unsafe { CStr::from_ptr(text) }.to_bytes();
    // Compare with glibc's signed-char ctype lookup on the production target.
    let space = |b: u8| unsafe {
        *(*__ctype_b_loc()).offset(b as c_char as isize) & u16::from_be(1 << 5) != 0
    };
    let (first, option, anchor, desc) = rustbox_option_bounds(bytes, space);
    *output = [first, option, anchor, desc];
}
