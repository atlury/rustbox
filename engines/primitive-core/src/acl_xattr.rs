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

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_hex_prefixed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len() * 2);
    out.extend_from_slice(b"0x");
    for &b in data {
        out.push(HEX_LOWER[(b >> 4) as usize]);
        out.push(HEX_LOWER[(b & 0xf) as usize]);
    }
    out
}

pub fn decode_hex_bytes(hex: &[u8]) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.chunks_exact(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

pub fn encode_base64_prefixed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len().div_ceil(3) * 4);
    out.extend_from_slice(b"0s");
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_STD[((n >> 18) & 63) as usize]);
        out.push(B64_STD[((n >> 12) & 63) as usize]);
        out.push(if chunk.len() > 1 {
            B64_STD[((n >> 6) & 63) as usize]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            B64_STD[(n & 63) as usize]
        } else {
            b'='
        });
    }
    out
}

pub fn decode_base64_bytes(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    for chunk in s.chunks_exact(4) {
        let a = val(chunk[0])? as u32;
        let b = val(chunk[1])? as u32;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        if pad1 && !pad2 {
            return None;
        }
        let c = if pad1 { 0 } else { val(chunk[2])? as u32 };
        let d = if pad2 { 0 } else { val(chunk[3])? as u32 };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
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

pub const ACL_TEXT_SOME_EFFECTIVE: i32 = 0x01;
pub const ACL_TEXT_ALL_EFFECTIVE: i32 = 0x02;
pub const ACL_TEXT_SMART_INDENT: i32 = 0x04;
pub const ACL_TEXT_NUMERIC_IDS: i32 = 0x08;
pub const ACL_TEXT_ABBREVIATE: i32 = 0x10;

fn parse_dec_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u64;
        if acc > u32::MAX as u64 {
            return None;
        }
    }
    Some(acc as u32)
}

fn push_dec_u32(out: &mut Vec<u8>, mut val: u32) {
    let mut buf = [0u8; 10];
    let mut idx = buf.len();
    loop {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[idx..]);
}

fn lookup_passwd_or_group_name(table: &[u8], target_id: u32) -> Option<&[u8]> {
    for line in table.split(|&b| b == b'\n') {
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let mut fields = line.split(|&b| b == b':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let id_bytes = fields.next()?;
        if let Some(id) = parse_dec_u32(id_bytes) {
            if id == target_id && !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

fn resolve_passwd_or_group_id(table: &[u8], token: &[u8]) -> Option<u32> {
    let unquoted = unquote_attr_text(token);
    if let Some(id) = parse_dec_u32(&unquoted) {
        return Some(id);
    }
    for line in table.split(|&b| b == b'\n') {
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let mut fields = line.split(|&b| b == b':');
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(_pw) = fields.next() else {
            continue;
        };
        let Some(id_bytes) = fields.next() else {
            continue;
        };
        if name == unquoted.as_slice() {
            if let Some(id) = parse_dec_u32(id_bytes) {
                return Some(id);
            }
        }
    }
    None
}

fn skip_acl_ws_and_comments(text: &[u8], pos: &mut usize) {
    loop {
        while *pos < text.len() && matches!(text[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
        if *pos < text.len() && text[*pos] == b'#' {
            while *pos < text.len() && text[*pos] != b'\n' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
}

fn consume_acl_tag(text: &[u8], pos: &mut usize, full: &[u8]) -> bool {
    skip_acl_ws_and_comments(text, pos);
    if text[*pos..].starts_with(full) {
        *pos += full.len();
    } else if *pos < text.len() && text[*pos] == full[0] {
        *pos += 1;
    } else {
        return false;
    }
    skip_acl_ws_and_comments(text, pos);
    if *pos < text.len() && text[*pos] == b':' {
        *pos += 1;
    }
    true
}

fn consume_acl_qualifier<'a>(text: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    skip_acl_ws_and_comments(text, pos);
    if *pos < text.len() && text[*pos] == b':' {
        *pos += 1;
        return None;
    }
    let start = *pos;
    while *pos < text.len()
        && !matches!(
            text[*pos],
            b':' | b',' | b' ' | b'\t' | b'\n' | b'\r' | b'#'
        )
    {
        *pos += 1;
    }
    let token = &text[start..*pos];
    skip_acl_ws_and_comments(text, pos);
    if *pos < text.len() && text[*pos] == b':' {
        *pos += 1;
    }
    if token.is_empty() { None } else { Some(token) }
}

fn consume_acl_perms(text: &[u8], pos: &mut usize) -> Result<u8, ()> {
    let mut perm = 0u8;
    let mut chars = 0usize;
    while chars < 3 && *pos < text.len() {
        match text[*pos] {
            b'r' => {
                if (perm & 4) != 0 {
                    return Err(());
                }
                perm |= 4;
            }
            b'w' => {
                if (perm & 2) != 0 {
                    return Err(());
                }
                perm |= 2;
            }
            b'x' => {
                if (perm & 1) != 0 {
                    return Err(());
                }
                perm |= 1;
            }
            b'-' => {}
            _ => {
                if chars == 0 {
                    return Err(());
                }
                break;
            }
        }
        chars += 1;
        *pos += 1;
    }
    if chars == 0 {
        return Err(());
    }
    Ok(perm)
}

/// Parse textual POSIX ACL representations (`acl_from_text` short/long form).
pub fn parse_acl_from_text(
    text: &[u8],
    passwd: &[u8],
    group: &[u8],
) -> Result<Vec<PosixAclEntry>, ()> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    loop {
        skip_acl_ws_and_comments(text, &mut pos);
        if pos >= text.len() {
            break;
        }
        let (tag, id) = match text[pos] {
            b'u' => {
                if !consume_acl_tag(text, &mut pos, b"user") {
                    return Err(());
                }
                match consume_acl_qualifier(text, &mut pos) {
                    Some(tok) => {
                        let uid = resolve_passwd_or_group_id(passwd, tok).ok_or(())?;
                        (ACL_USER, uid)
                    }
                    None => (ACL_USER_OBJ, ACL_UNDEFINED_ID),
                }
            }
            b'g' => {
                if !consume_acl_tag(text, &mut pos, b"group") {
                    return Err(());
                }
                match consume_acl_qualifier(text, &mut pos) {
                    Some(tok) => {
                        let gid = resolve_passwd_or_group_id(group, tok).ok_or(())?;
                        (ACL_GROUP, gid)
                    }
                    None => (ACL_GROUP_OBJ, ACL_UNDEFINED_ID),
                }
            }
            b'm' => {
                if !consume_acl_tag(text, &mut pos, b"mask") {
                    return Err(());
                }
                skip_acl_ws_and_comments(text, &mut pos);
                if pos < text.len() && text[pos] == b':' {
                    pos += 1;
                }
                (ACL_MASK, ACL_UNDEFINED_ID)
            }
            b'o' => {
                if !consume_acl_tag(text, &mut pos, b"other") {
                    return Err(());
                }
                skip_acl_ws_and_comments(text, &mut pos);
                if pos < text.len() && text[pos] == b':' {
                    pos += 1;
                }
                (ACL_OTHER, ACL_UNDEFINED_ID)
            }
            _ => return Err(()),
        };
        let perm = consume_acl_perms(text, &mut pos)?;
        entries.push(PosixAclEntry { tag, perm, id });
        skip_acl_ws_and_comments(text, &mut pos);
        if pos < text.len() && text[pos] == b',' {
            pos += 1;
        }
    }
    Ok(entries)
}

/// Format POSIX ACL entries matching `libacl`'s `__acl_to_any_text`.
pub fn format_acl_any_text(
    entries: &[PosixAclEntry],
    prefix: Option<&[u8]>,
    separator: u8,
    suffix: Option<&[u8]>,
    options: i32,
    passwd: &[u8],
    group: &[u8],
) -> Vec<u8> {
    if entries.is_empty() {
        return Vec::new();
    }
    let show_eff = (options & (ACL_TEXT_SOME_EFFECTIVE | ACL_TEXT_ALL_EFFECTIVE)) != 0;
    let mask_perm = if show_eff {
        entries.iter().find(|e| e.tag == ACL_MASK).map(|e| e.perm)
    } else {
        None
    };
    let numeric = (options & ACL_TEXT_NUMERIC_IDS) != 0;
    let abbrev = (options & ACL_TEXT_ABBREVIATE) != 0;
    let smart_indent = (options & ACL_TEXT_SMART_INDENT) != 0;

    let mut out = Vec::with_capacity(entries.len() * 16 + 1);
    for (idx, e) in entries.iter().enumerate() {
        let line_start = out.len();
        if let Some(pref) = prefix {
            out.extend_from_slice(pref);
        }
        let mut entry_mask = mask_perm;
        match e.tag {
            ACL_USER_OBJ => {
                entry_mask = None;
                out.extend_from_slice(if abbrev { b"u::" } else { b"user::" });
            }
            ACL_USER => {
                out.extend_from_slice(if abbrev { b"u:" } else { b"user:" });
                if !numeric {
                    if let Some(name) = lookup_passwd_or_group_name(passwd, e.id) {
                        out.extend_from_slice(&xquote_path(name, b":, "));
                    } else {
                        push_dec_u32(&mut out, e.id);
                    }
                } else {
                    push_dec_u32(&mut out, e.id);
                }
                out.push(b':');
            }
            ACL_GROUP_OBJ => {
                out.extend_from_slice(if abbrev { b"g::" } else { b"group::" });
            }
            ACL_GROUP => {
                out.extend_from_slice(if abbrev { b"g:" } else { b"group:" });
                if !numeric {
                    if let Some(name) = lookup_passwd_or_group_name(group, e.id) {
                        out.extend_from_slice(&xquote_path(name, b":, "));
                    } else {
                        push_dec_u32(&mut out, e.id);
                    }
                } else {
                    push_dec_u32(&mut out, e.id);
                }
                out.push(b':');
            }
            ACL_MASK => {
                entry_mask = None;
                out.extend_from_slice(if abbrev { b"m::" } else { b"mask::" });
            }
            ACL_OTHER => {
                entry_mask = None;
                out.extend_from_slice(if abbrev { b"o::" } else { b"other::" });
            }
            _ => continue,
        }
        out.extend_from_slice(&PosixAclEntry::perm_string(e.perm));
        if let Some(m) = entry_mask {
            let eff = acl_effective_perm(e.perm, m);
            if (options & ACL_TEXT_ALL_EFFECTIVE) != 0
                || ((options & ACL_TEXT_SOME_EFFECTIVE) != 0 && eff != (e.perm & 7))
            {
                let tabs = if smart_indent {
                    let cols = (out.len() - line_start) / 8;
                    4usize.saturating_sub(cols.min(3))
                } else {
                    1
                };
                for _ in 0..tabs {
                    out.push(b'\t');
                }
                out.extend_from_slice(b"#effective:");
                out.extend_from_slice(&PosixAclEntry::perm_string(eff));
            }
        }
        if idx + 1 < entries.len() {
            out.push(separator);
        }
    }
    if !out.is_empty() {
        if let Some(suf) = suffix {
            out.extend_from_slice(suf);
        }
    }
    out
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
