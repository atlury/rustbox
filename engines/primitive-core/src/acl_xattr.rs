// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

pub const POSIX_ACL_XATTR_VERSION: u32 = 2;
pub const ACL_USER_OBJ: u16 = 0x01;
pub const ACL_USER: u16 = 0x02;
pub const ACL_GROUP_OBJ: u16 = 0x04;
pub const ACL_GROUP: u16 = 0x08;
pub const ACL_MASK: u16 = 0x10;
pub const ACL_OTHER: u16 = 0x20;
pub const ACL_UNDEFINED_ID: u32 = 0xffff_ffff;

/// Pack a POSIX ACL version-2 entry `(tag, perm, id)` into its 64-bit little-endian representation.
pub fn acl_pack_entry(tag: u16, perm: u16, uid: u32) -> u64 {
    ((uid as u64) << 32) | (((perm as u64) & 7) << 16) | (tag as u64)
}

/// Unpack the 16-bit ACL entry tag from a packed 64-bit xattr entry.
pub fn acl_unpack_tag(w: u64) -> u16 {
    (w & 0xffff) as u16
}

/// Unpack the 3-bit RWX permission mask from a packed 64-bit xattr entry.
pub fn acl_unpack_perm(w: u64) -> u16 {
    ((w >> 16) & 7) as u16
}

/// Unpack the 32-bit UID/GID qualifier from a packed 64-bit xattr entry.
pub fn acl_unpack_id(w: u64) -> u32 {
    (w >> 32) as u32
}

/// Compute effective POSIX ACL permissions (`perm & mask & 7`).
pub fn acl_effective_perm(perm: u8, mask: u8) -> u8 {
    (perm & 7) & (mask & 7)
}

/// Merge an ACL entry permission into an accumulated `ACL_MASK`.
pub fn acl_merge_mask(acc: u8, perm: u8) -> u8 {
    (acc & 7) | (perm & 7)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosixAclEntry {
    pub tag: u16,
    pub perm: u8,
    pub id: u32,
}

impl PosixAclEntry {
    pub fn perm_string(perm: u8) -> [u8; 3] {
        [
            if (perm & 4) != 0 { b'r' } else { b'-' },
            if (perm & 2) != 0 { b'w' } else { b'-' },
            if (perm & 1) != 0 { b'x' } else { b'-' },
        ]
    }

    pub fn parse_perm(s: &[u8]) -> Option<u8> {
        if s.len() == 1 && (b'0'..=b'7').contains(&s[0]) {
            return Some(s[0] - b'0');
        }
        let mut p = 0u8;
        let mut seen = false;
        for &b in s {
            seen = true;
            match b {
                b'r' | b'R' => p |= 4,
                b'w' | b'W' => p |= 2,
                b'x' | b'X' => p |= 1,
                b'-' => {}
                _ => return None,
            }
        }
        if seen && s.len() <= 3 { Some(p) } else { None }
    }
}

pub fn acl_tag_order(tag: u16) -> u8 {
    match tag {
        ACL_USER_OBJ => 0,
        ACL_USER => 1,
        ACL_GROUP_OBJ => 2,
        ACL_GROUP => 3,
        ACL_MASK => 4,
        ACL_OTHER => 5,
        _ => 6,
    }
}

pub fn sort_acl_entries(entries: &mut Vec<PosixAclEntry>) {
    entries.sort_by(|a, b| (acl_tag_order(a.tag), a.id).cmp(&(acl_tag_order(b.tag), b.id)));
}

pub fn decode_posix_acl_xattr(data: &[u8]) -> Option<Vec<PosixAclEntry>> {
    if data.len() < 4 || (data.len() - 4) % 8 != 0 {
        return None;
    }
    let ver = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if ver != POSIX_ACL_XATTR_VERSION {
        return None;
    }
    let count = (data.len() - 4) / 8;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let off = 4 + i * 8;
        let word = u64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ]);
        entries.push(PosixAclEntry {
            tag: acl_unpack_tag(word),
            perm: acl_unpack_perm(word) as u8,
            id: acl_unpack_id(word),
        });
    }
    Some(entries)
}

pub fn encode_posix_acl_xattr(entries: &[PosixAclEntry]) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sort_acl_entries(&mut sorted);
    let mut out = Vec::with_capacity(4 + sorted.len() * 8);
    out.extend_from_slice(&POSIX_ACL_XATTR_VERSION.to_le_bytes());
    for e in sorted {
        let word = acl_pack_entry(e.tag, e.perm as u16, e.id);
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

pub fn minimal_acl_from_mode(mode: u32) -> Vec<PosixAclEntry> {
    alloc::vec![
        PosixAclEntry {
            tag: ACL_USER_OBJ,
            perm: ((mode >> 6) & 7) as u8,
            id: ACL_UNDEFINED_ID,
        },
        PosixAclEntry {
            tag: ACL_GROUP_OBJ,
            perm: ((mode >> 3) & 7) as u8,
            id: ACL_UNDEFINED_ID,
        },
        PosixAclEntry {
            tag: ACL_OTHER,
            perm: (mode & 7) as u8,
            id: ACL_UNDEFINED_ID,
        },
    ]
}

pub fn is_minimal_acl(entries: &[PosixAclEntry]) -> bool {
    !entries
        .iter()
        .any(|e| e.tag == ACL_USER || e.tag == ACL_GROUP || e.tag == ACL_MASK)
}

pub fn has_named_acl_entries(entries: &[PosixAclEntry]) -> bool {
    entries
        .iter()
        .any(|e| e.tag == ACL_USER || e.tag == ACL_GROUP)
}

pub fn compute_acl_mask(entries: &[PosixAclEntry]) -> u8 {
    let mut acc = 0u8;
    for e in entries {
        if e.tag == ACL_USER || e.tag == ACL_GROUP_OBJ || e.tag == ACL_GROUP {
            acc = acl_merge_mask(acc, e.perm);
        }
    }
    acc
}

pub fn mode_with_acl(orig_mode: u32, entries: &[PosixAclEntry]) -> u32 {
    let u = entries
        .iter()
        .find(|e| e.tag == ACL_USER_OBJ)
        .map_or((orig_mode >> 6) & 7, |e| (e.perm & 7) as u32);
    let g_or_m = entries
        .iter()
        .find(|e| e.tag == ACL_MASK)
        .or_else(|| entries.iter().find(|e| e.tag == ACL_GROUP_OBJ))
        .map_or((orig_mode >> 3) & 7, |e| (e.perm & 7) as u32);
    let o = entries
        .iter()
        .find(|e| e.tag == ACL_OTHER)
        .map_or(orig_mode & 7, |e| (e.perm & 7) as u32);
    (orig_mode & !0o777) | (u << 6) | (g_or_m << 3) | o
}

pub fn encode_hex_prefixed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len() * 2);
    out.extend_from_slice(b"0x");
    crate::base_encoding::append_hex_lower(&mut out, data);
    out
}

pub fn decode_hex_bytes(hex: &[u8]) -> Option<Vec<u8>> {
    crate::base_encoding::decode_hex(hex)
}

pub fn encode_base64_prefixed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len().div_ceil(3) * 4);
    out.extend_from_slice(b"0s");
    crate::base_encoding::append_base64_std(&mut out, data);
    out
}

pub fn decode_base64_bytes(s: &[u8]) -> Option<Vec<u8>> {
    crate::base_encoding::decode_base64_exact(s)
}

/// Quote extended attribute text matching `attr` / `getfattr` `quote()`.
pub fn quote_attr_text(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 2);
    out.push(b'"');
    for &b in data {
        match b {
            b'"' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            0x20..=0x7e => out.push(b),
            _ => {
                out.push(b'\\');
                out.push(b'0' + ((b >> 6) & 7));
                out.push(b'0' + ((b >> 3) & 7));
                out.push(b'0' + (b & 7));
            }
        }
    }
    out.push(b'"');
    out
}

/// Quote path names in `getfattr` / `getfacl` (`\t`, `\n`, `\r`, `\`, high bytes).
pub fn xquote_path(data: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        if b < 0x20 || b == 0x7f || b == b'\\' || b >= 0x80 || extra.contains(&b) {
            out.push(b'\\');
            out.push(b'0' + ((b >> 6) & 7));
            out.push(b'0' + ((b >> 3) & 7));
            out.push(b'0' + (b & 7));
        } else {
            out.push(b);
        }
    }
    out
}

/// Unquote `setfattr` quoted/escaped attribute strings.
pub fn unquote_attr_text(s: &[u8]) -> Vec<u8> {
    let inner = if s.len() >= 2 && s[0] == b'"' && s[s.len() - 1] == b'"' {
        &s[1..s.len() - 1]
    } else {
        s
    };
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        if inner[i] == b'\\' && i + 1 < inner.len() {
            if i + 3 < inner.len()
                && (b'0'..=b'3').contains(&inner[i + 1])
                && (b'0'..=b'7').contains(&inner[i + 2])
                && (b'0'..=b'7').contains(&inner[i + 3])
            {
                let v = ((inner[i + 1] - b'0') << 6)
                    | ((inner[i + 2] - b'0') << 3)
                    | (inner[i + 3] - b'0');
                out.push(v);
                i += 4;
                continue;
            }
            out.push(inner[i + 1]);
            i += 2;
        } else {
            out.push(inner[i]);
            i += 1;
        }
    }
    out
}

/// Decode `setfattr -v` / `--restore` attribute value encoding (`0x`, `0s`, `"..."`).
pub fn decode_setfattr_value(raw: &[u8]) -> Result<Vec<u8>, ()> {
    if raw.len() >= 2 && (raw[0] == b'0' && (raw[1] == b'x' || raw[1] == b'X')) {
        decode_hex_bytes(&raw[2..]).ok_or(())
    } else if raw.len() >= 2 && (raw[0] == b'0' && (raw[1] == b's' || raw[1] == b'S')) {
        decode_base64_bytes(&raw[2..]).ok_or(())
    } else {
        Ok(unquote_attr_text(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mode_acl_round_trip() {
        for mode in 0..=0o7777 {
            let acl = minimal_acl_from_mode(mode);
            assert_eq!(
                decode_posix_acl_xattr(&encode_posix_acl_xattr(&acl)).unwrap(),
                acl
            );
            assert_eq!(mode_with_acl(mode, &acl) & 0o7777, mode);
        }
    }
}
