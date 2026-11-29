// SPDX-License-Identifier: LGPL-2.0-only
// POSIX xattrs use eight-byte entries. On disk only named users and groups carry an ID.
fn acl_disk_entry_width(tag: [u8; 2]) -> Option<usize> {
    match u16::from_le_bytes(tag) {
        0x01 | 0x04 | 0x10 | 0x20 => Some(4),
        0x02 | 0x08 => Some(8),
        _ => None,
    }
}

fn acl_put(dst: &mut [core::mem::MaybeUninit<u8>], data: &[u8]) {
    for (slot, byte) in dst.iter_mut().zip(data) {
        slot.write(*byte);
    }
}

fn acl_to_disk(input: &[u8], out: &mut [core::mem::MaybeUninit<u8>]) -> Result<usize, errcode_t> {
    if input.len() < 4 {
        return Err(ENOMEM as errcode_t);
    }
    if input[..4] != 2u32.to_le_bytes() || out.len() < input.len() {
        return Err(EINVAL as errcode_t);
    }
    acl_put(&mut out[..4], &1u32.to_le_bytes());
    let entries = &input[4..];
    let count = (entries.len() / 8) as i32;
    if entries.len() % 8 != 0 || count <= 0 {
        return Err(EINVAL as errcode_t);
    }
    let mut used = 4;
    for entry in entries.chunks_exact(8).take(count as usize) {
        // The C routine writes tag and permissions before checking the tag.
        acl_put(&mut out[used..used + 4], &entry[..4]);
        let width = acl_disk_entry_width([entry[0], entry[1]]).ok_or(EINVAL as errcode_t)?;
        if width == 8 {
            acl_put(&mut out[used + 4..used + 8], &entry[4..8]);
        }
        used += width;
    }
    Ok(used)
}

fn acl_from_disk(mut entries: &[u8], out: &mut [core::mem::MaybeUninit<u8>]) -> Result<usize, errcode_t> {
    let mut chunks = out.get_mut(4..).ok_or(EINVAL as errcode_t)?.chunks_exact_mut(8);
    let mut used = 4;
    while !entries.is_empty() {
        let tag = entries.get(..2).ok_or(EINVAL as errcode_t)?;
        let width = acl_disk_entry_width([tag[0], tag[1]]).ok_or(EINVAL as errcode_t)?;
        let entry = entries.get(..width).ok_or(EINVAL as errcode_t)?;
        let dest = chunks.next().ok_or(EINVAL as errcode_t)?;
        acl_put(&mut dest[..width], entry);
        if width == 4 {
            acl_put(&mut dest[4..], &[0; 4]);
        }
        entries = &entries[width..];
        used += 8;
    }
    acl_put(&mut out[..4], &2u32.to_le_bytes());
    Ok(used)
}
