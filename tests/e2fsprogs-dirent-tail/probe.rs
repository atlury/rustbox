// SPDX-License-Identifier: LGPL-2.0-only
#![allow(non_camel_case_types)]
type errcode_t = i64;
const EXT2_FILSYS_CORRUPTED: errcode_t = 1;
const EXT2_ET_DIR_CORRUPTED: errcode_t = 2;
const EXT2_ET_DIR_NO_SPACE_FOR_CSUM: errcode_t = 3;
type ext2_dir_entry = u8;
type ext2_dir_entry_tail = u8;
struct Filesystem {
    blocksize: u32,
}
type ext2_filsys = *mut Filesystem;
include!("../../compat/e2fsprogs/dirent_tail.rs");
include!("../../compat/e2fsprogs/dirent_tail_abi.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_dirent_tail_probe(
    blocksize: u32, block: *mut u8, tail: *mut *mut u8, swab: i32,
) -> i64 {
    let mut fs = Filesystem { blocksize };
    unsafe { __get_dirent_tail(&mut fs, block, tail, swab) }
}
