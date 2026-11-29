// SPDX-License-Identifier: LGPL-2.1-or-later
#[no_mangle]
pub unsafe extern "C" fn last_component(name: *const ::core::ffi::c_char) -> *mut ::core::ffi::c_char {
    let path = ::std::ffi::CStr::from_ptr(name).to_bytes();
    let start = match path.iter().rposition(|&byte| byte != b'/') {
        Some(end) => path[..end].iter().rposition(|&byte| byte == b'/').map_or(0, |slash| slash + 1),
        None => path.len(),
    };
    name.wrapping_add(start).cast_mut()
}

#[no_mangle]
pub unsafe extern "C" fn base_len(name: *const ::core::ffi::c_char) -> size_t {
    let path = ::std::ffi::CStr::from_ptr(name).to_bytes();
    path.iter().rposition(|&byte| byte != b'/')
        .map_or(usize::from(!path.is_empty()), |end| end + 1) as size_t
}
