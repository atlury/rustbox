// SPDX-License-Identifier: 0BSD
include!("../../compat/linux/ctype_case.rs");

#[no_mangle]
pub extern "C" fn rust_lower(value: i32) -> i32 {
    rustbox_ctype_case::lower(value)
}

#[no_mangle]
pub extern "C" fn rust_upper(value: i32) -> i32 {
    rustbox_ctype_case::upper(value)
}
