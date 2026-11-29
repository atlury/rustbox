// SPDX-License-Identifier: LGPL-2.0-only
// ext2_ext_attr_entry has a 16-byte header and a four-byte-aligned name.
fn xattr_entry_width(name_len: u8) -> usize {
    16 + ((usize::from(name_len) + 3) & !3)
}

fn xattr_entries_end(size: usize, mut header: impl FnMut(usize) -> [u8; 4]) -> Option<usize> {
    let mut offset = 0;
    while size - offset >= 16 {
        let first = header(offset);
        if first == [0; 4] {
            break;
        }
        let width = xattr_entry_width(first[0]);
        if width > size - offset {
            return None;
        }
        offset += width;
    }
    Some(offset)
}
