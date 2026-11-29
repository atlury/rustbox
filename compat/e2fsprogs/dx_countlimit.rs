// SPDX-License-Identifier: LGPL-2.0-only
enum DxCountError {
    NotFound,
    NoSpace,
}

fn dx_countlimit_offset(
    size: usize,
    disk_order: bool,
    byte: impl Fn(usize) -> u8,
) -> Result<usize, DxCountError> {
    let word = |at| {
        let bytes = [byte(at), byte(at + 1)];
        if disk_order { u16::from_le_bytes(bytes) } else { u16::from_ne_bytes(bytes) }
    };
    if size < 8 {
        return Err(DxCountError::NotFound);
    }
    let first = usize::from(word(4));
    let offset = if first == size && word(6) == 0 {
        8
    } else if first == 12 && size >= 36 && usize::from(word(16)) == size - 12 {
        if (24..28).any(|at| byte(at) != 0) || byte(29) != 8 {
            return Err(DxCountError::NotFound);
        }
        32
    } else {
        return Err(DxCountError::NotFound);
    };
    if size < offset + 4 {
        return Err(DxCountError::NotFound);
    }
    let maximum = (size - offset) / 8;
    let entries = |at| usize::from(u16::from_le_bytes([byte(at), byte(at + 1)]));
    if entries(offset) > maximum || entries(offset + 2) > maximum {
        return Err(DxCountError::NoSpace);
    }
    Ok(offset)
}
