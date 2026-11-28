// SPDX-License-Identifier: LGPL-2.0-only
enum DirentTailError {
    Filesystem,
    Directory,
    NoSpace,
}

// Read only the record headers and tail fields that the canonical caller initializes.
// The checksum and the bytes between headers can remain untouched.
fn dirent_tail_offset(
    block_size: usize,
    disk_order: bool,
    mut native_word: impl FnMut(usize) -> u16,
) -> Result<usize, DirentTailError> {
    const TAIL_SIZE: usize = 12;
    if block_size < 1024 {
        return Err(DirentTailError::Filesystem);
    }
    let tail = block_size - TAIL_SIZE;
    let decode = |word| if disk_order { u16::from_le(word) } else { word };
    let mut offset = 0;
    while offset < tail {
        let record_size = usize::from(decode(native_word(offset + 4)));
        if record_size < 8 || record_size % 4 != 0 || record_size > block_size - offset {
            return Err(DirentTailError::Directory);
        }
        offset += record_size;
    }
    if offset != tail
        || native_word(tail) != 0
        || native_word(tail + 2) != 0
        || decode(native_word(tail + 4)) != TAIL_SIZE as u16
        || decode(native_word(tail + 6)) != 0xde00
    {
        return Err(DirentTailError::NoSpace);
    }
    Ok(tail)
}
