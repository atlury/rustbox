// SPDX-License-Identifier: LGPL-2.0-only
unsafe extern "C" fn __get_dx_countlimit(
    fs: ext2_filsys,
    dirent: *mut ext2_dir_entry,
    cc: *mut *mut ext2_dx_countlimit,
    offset: *mut ::core::ffi::c_int,
    need_swab: ::core::ffi::c_int,
) -> errcode_t {
    let start = dirent.cast::<u8>();
    // Read just the initialized header fields; unused bytes in the block are opaque.
    let byte = |at| unsafe { start.add(at).read() };
    match dx_countlimit_offset(unsafe { (*fs).blocksize } as usize, need_swab != 0, byte) {
        Ok(at) => {
            if !offset.is_null() {
                unsafe { offset.write(at as ::core::ffi::c_int) };
            }
            if !cc.is_null() {
                unsafe { cc.write(start.add(at).cast()) };
            }
            0
        }
        Err(DxCountError::NotFound) => EXT2_ET_DB_NOT_FOUND,
        Err(DxCountError::NoSpace) => EXT2_ET_DIR_NO_SPACE_FOR_CSUM,
    }
}
