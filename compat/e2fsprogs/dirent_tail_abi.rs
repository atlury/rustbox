// SPDX-License-Identifier: LGPL-2.0-only
unsafe extern "C" fn __get_dirent_tail(
    fs: ext2_filsys,
    dirent: *mut ext2_dir_entry,
    tt: *mut *mut ext2_dir_entry_tail,
    need_swab: ::core::ffi::c_int,
) -> errcode_t {
    let start = dirent.cast::<u8>();
    // Canonical callers provide one directory block. The walker requests only
    // in-bounds header fields, which may be unaligned in a caller's byte buffer.
    let native_word = |offset| unsafe { start.add(offset).cast::<u16>().read_unaligned() };
    match dirent_tail_offset(unsafe { (*fs).blocksize } as usize, need_swab != 0, native_word) {
        Ok(offset) => {
            if !tt.is_null() {
                unsafe { tt.write(start.add(offset).cast()) };
            }
            0
        }
        Err(DirentTailError::Filesystem) => EXT2_FILSYS_CORRUPTED,
        Err(DirentTailError::Directory) => EXT2_ET_DIR_CORRUPTED,
        Err(DirentTailError::NoSpace) => EXT2_ET_DIR_NO_SPACE_FOR_CSUM,
    }
}
