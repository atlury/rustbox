// SPDX-License-Identifier: LGPL-2.1-or-later
unsafe extern "C" fn c_strcasecmp(a: *const ::core::ffi::c_char, b: *const ::core::ffi::c_char) -> ::core::ffi::c_int {
    if a == b {
        return 0;
    }
    rustbox_ascii_casecmp(usize::MAX, |at| unsafe {
        (a.add(at).read() as u8, b.add(at).read() as u8)
    })
}
