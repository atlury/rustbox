// SPDX-License-Identifier: GPL-3.0-or-later
use core::ffi::{c_char, CStr};
include!("../../compat/coreutils/help_node.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_node(p: *const c_char) -> *const c_char {
    rustbox_help_node(unsafe { CStr::from_ptr(p) }.to_bytes()).map_or(p, |s| s.as_ptr().cast())
}
