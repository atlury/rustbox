// SPDX-License-Identifier: 0BSD
pub(crate) mod rustbox_ctype_case {
    use core::ffi::c_int;

    extern "C" {
        #[link_name = "tolower"]
        fn libc_lower(byte: c_int) -> c_int;
        #[link_name = "toupper"]
        fn libc_upper(byte: c_int) -> c_int;
    }

    // GNU localedef mirrors the upper 127 byte entries at indices -128 through -2.
    // It reserves -1 for EOF. Keep all other out-of-range integers unchanged.
    #[inline]
    fn byte(value: c_int) -> Option<u8> {
        match value {
            -128..=-2 | 0..=255 => Some(value as u8),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn lower(value: c_int) -> c_int {
        match byte(value) {
            Some(b) => unsafe { libc_lower(c_int::from(b)) },
            None => value,
        }
    }

    #[inline]
    pub(crate) fn upper(value: c_int) -> c_int {
        match byte(value) {
            Some(b) => unsafe { libc_upper(c_int::from(b)) },
            None => value,
        }
    }
}
