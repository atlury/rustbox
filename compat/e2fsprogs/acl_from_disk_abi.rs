// SPDX-License-Identifier: LGPL-2.0-only
unsafe extern "C" fn convert_disk_buffer_to_posix_acl(
    value: *const core::ffi::c_void, size: size_t, out_buf: *mut *mut core::ffi::c_void, size_out: *mut size_t,
) -> errcode_t {
    if value.is_null() || size < 4 || size > isize::MAX as usize { return EINVAL as errcode_t; }
    let input = unsafe { core::slice::from_raw_parts(value.cast(), size) };
    if input[..4] != 1u32.to_le_bytes() { return EINVAL as errcode_t; }
    let capacity = match size.checked_mul(2) {
        Some(capacity) if capacity <= isize::MAX as usize => capacity,
        _ => return EXT2_ET_NO_MEMORY,
    };
    let mut allocation = core::ptr::null_mut::<core::ffi::c_void>();
    let slot = core::ptr::addr_of_mut!(allocation).cast();
    let err = unsafe { ext2fs_get_mem(capacity as _, slot) };
    if err != 0 { return err; }
    let dest = unsafe { core::slice::from_raw_parts_mut(allocation.cast(), capacity) };
    match acl_from_disk(&input[4..], dest) {
        Ok(n) => { unsafe { out_buf.write(allocation); size_out.write(n); } 0 }
        Err(err) => { unsafe { ext2fs_free_mem(slot); } err }
    }
}
