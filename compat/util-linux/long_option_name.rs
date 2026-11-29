// SPDX-License-Identifier: GPL-2.0-or-later
#[inline]
fn ul_get_longopt(options: &[option], code: ::core::ffi::c_int) -> Option<&option> {
    options.iter().take_while(|entry| !entry.name.is_null())
        .find(|entry| entry.val == code)
}
