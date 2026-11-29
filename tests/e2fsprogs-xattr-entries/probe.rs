// SPDX-License-Identifier: LGPL-2.0-only
include!("../../compat/e2fsprogs/xattr_entries.rs");

#[no_mangle]
pub unsafe extern "C" fn rust_entries_end(data: *const u8, len: usize) -> isize {
    xattr_entries_end(len, |i| data.add(i).cast::<[u8; 4]>().read_unaligned())
        .map_or(-1, |offset| offset as isize)
}
