// SPDX-License-Identifier: LGPL-2.0-only
unsafe extern "C" fn convert_posix_acl_to_disk_buffer(
    value: *const core::ffi::c_void, size: size_t, out_buf: *mut core::ffi::c_void, size_out: *mut size_t,
) -> errcode_t {
    if value.is_null() || size > isize::MAX as usize { return EINVAL as errcode_t; }
    if size < 4 { return ENOMEM as errcode_t; }
    let input = unsafe { core::slice::from_raw_parts(value.cast(), size) };
    // ext2fs_xattr_set supplies a fresh allocation of exactly value_len bytes.
    let dest = unsafe { core::slice::from_raw_parts_mut(out_buf.cast(), size) };
    match acl_to_disk(input, dest) {
        Ok(n) => { unsafe { size_out.write(n); } 0 }
        Err(err) => err,
    }
}
