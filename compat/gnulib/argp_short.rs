// SPDX-License-Identifier: LGPL-2.1-or-later
unsafe extern "C" fn _option_is_short(opt: *const argp_option) -> ::core::ffi::c_int {
    extern "C" {
        #[link_name = "isprint"]
        fn rustbox_argp_isprint(key: ::core::ffi::c_int) -> ::core::ffi::c_int;
    }
    if (*opt).flags & OPTION_DOC != 0 {
        return 0;
    }
    let key = (*opt).key;
    (key > 0 && key <= UCHAR_MAX && rustbox_argp_isprint(key) != 0) as ::core::ffi::c_int
}
