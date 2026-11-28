// SPDX-License-Identifier: GPL-2.0-or-later
include!("exclusive_options.rs");

#[no_mangle]
pub extern "C" fn checked_exclusive(
    option: i32,
    groups: &[[i32; 16]; 8],
    states: &mut [i32; 8],
    previous: &mut i32,
) -> i32 {
    match rustbox_exclusive_option(option, groups, states) {
        Some(value) => {
            *previous = value;
            1
        }
        None => 0,
    }
}
