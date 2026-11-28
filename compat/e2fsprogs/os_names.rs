// SPDX-License-Identifier: LGPL-2.0-only
// E2fsprogs lib/e2p/ostype.c. The returned name belongs to the C caller.
static E2P_OS_NAMES: [&[u8]; 5] = [b"Linux\0", b"Hurd\0", b"Masix\0", b"FreeBSD\0", b"Lites\0"];

#[no_mangle]
pub unsafe extern "C" fn e2p_os2string(os_type: ::core::ffi::c_int) -> *mut ::core::ffi::c_char {
    let name = E2P_OS_NAMES.get(os_type as usize).copied().unwrap_or(b"(unknown os)\0");
    let output = unsafe { malloc(name.len()) }.cast::<u8>();
    if !output.is_null() {
        // malloc supplied exactly name.len() writable bytes, including the terminator.
        unsafe { ::core::ptr::copy_nonoverlapping(name.as_ptr(), output, name.len()) };
    }
    output.cast()
}

#[no_mangle]
pub unsafe extern "C" fn e2p_string2os(input: *mut ::core::ffi::c_char) -> ::core::ffi::c_int {
    for (index, name) in E2P_OS_NAMES.iter().enumerate() {
        // Keep libc's active locale and the canonical NUL-terminated C input contract.
        if unsafe { strcasecmp(input, name.as_ptr().cast()) } == 0 {
            return index as ::core::ffi::c_int;
        }
    }
    -1
}
