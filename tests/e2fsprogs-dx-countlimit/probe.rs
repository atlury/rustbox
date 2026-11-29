// SPDX-License-Identifier: LGPL-2.0-only
#![allow(non_camel_case_types)]
type errcode_t = i64;
const EXT2_ET_DB_NOT_FOUND: i64 = 1;
const EXT2_ET_DIR_NO_SPACE_FOR_CSUM: i64 = 2;
type ext2_dir_entry = u8;
type ext2_dx_countlimit = u8;
type ext2_filsys = *mut Filesystem;
struct Filesystem { blocksize: u32 }
include!("../../compat/e2fsprogs/dx_countlimit.rs");
include!("../../compat/e2fsprogs/dx_countlimit_abi.rs");

#[no_mangle]
pub unsafe extern "C" fn rustbox_dx_probe(
    size: u32, block: *mut u8, count: *mut *mut u8, offset: *mut i32, swab: i32,
) -> i64 {
    let mut fs = Filesystem { blocksize: size };
    unsafe { __get_dx_countlimit(&mut fs, block, count, offset, swab) }
}
