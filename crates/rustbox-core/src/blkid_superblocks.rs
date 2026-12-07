// SPDX-License-Identifier: GPL-3.0-or-later

//! Full upstream-compatible superblock probing, label/UUID decoding, and
//! string encoding/escaping helpers shared by `blkid`, `wipefs`, and `e2fsprogs`.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::digest::{crc32_ieee_byte_step, md5, sha256};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UlEncoding {
    Utf16Be,
    Utf16Le,
    Latin1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbedSuperblock {
    pub usage: &'static [u8],
    pub fs_type: &'static [u8],
    pub magic_offset: u64,
    pub magic_bytes: Vec<u8>,
    pub label: Vec<u8>,
    pub uuid: Vec<u8>,
    pub version: Vec<u8>,
    pub sec_type: Vec<u8>,
    pub block_size: u64,
    pub tolerant: bool,
    /// `(name, value, cacheable)` in exact probe emission order.
    pub tags: Vec<(&'static [u8], Vec<u8>, bool)>,
}

#[inline]
fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline]
fn u64_be(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn c_str_prefix(raw: &[u8]) -> &[u8] {
    match raw.iter().position(|&b| b == 0) {
        Some(n) => &raw[..n],
        None => raw,
    }
}

fn rtrim_ascii_ws(raw: &[u8]) -> Vec<u8> {
    let mut end = raw.len();
    while end > 0 && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    raw[..end].to_vec()
}

fn trim_cstr_rtrim(raw: &[u8]) -> Vec<u8> {
    rtrim_ascii_ws(c_str_prefix(raw))
}

fn trim_cstr_both(raw: &[u8]) -> Vec<u8> {
    let s = c_str_prefix(raw);
    let mut start = 0;
    let mut end = s.len();
    while start < end && s[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && s[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    s[start..end].to_vec()
}

fn format_uuid_dce(u: &[u8]) -> Vec<u8> {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
    .into_bytes()
}

fn format_guid_ms_lower(u: &[u8]) -> Vec<u8> {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
    .into_bytes()
}

fn is_hidden(hidden: &[(u64, u64)], off: u64, len: u64) -> bool {
    let end = off.saturating_add(len);
    hidden
        .iter()
        .any(|&(ho, hl)| off < ho.saturating_add(hl) && end > ho)
}

fn read_buf<F>(read_at: &mut F, offset: u64, out: &mut [u8]) -> usize
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    out.fill(0);
    read_at(offset, out)
}

fn read_vec<F>(read_at: &mut F, offset: u64, size: usize) -> Option<Vec<u8>>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut v = vec![0u8; size];
    if read_at(offset, &mut v) < size {
        None
    } else {
        Some(v)
    }
}

/// Port of `ul_encode_to_utf8()` from `lib/encode.c`.
pub fn ul_encode_to_utf8(enc: UlEncoding, src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let count = src.len();
    let mut i = 0usize;
    while i < count {
        let mut c: u32 = match enc {
            UlEncoding::Utf16Le => {
                if i + 2 > count {
                    break;
                }
                let v = u32::from(src[i]) | (u32::from(src[i + 1]) << 8);
                i += 1;
                v
            }
            UlEncoding::Utf16Be => {
                if i + 2 > count {
                    break;
                }
                let v = (u32::from(src[i]) << 8) | u32::from(src[i + 1]);
                i += 1;
                v
            }
            UlEncoding::Latin1 => u32::from(src[i]),
        };
        if matches!(enc, UlEncoding::Utf16Le | UlEncoding::Utf16Be)
            && (0xD800..=0xDBFF).contains(&c)
            && i + 2 < count
        {
            let c2 = if enc == UlEncoding::Utf16Le {
                (u32::from(src[i + 2]) << 8) | u32::from(src[i + 1])
            } else {
                (u32::from(src[i + 1]) << 8) | u32::from(src[i + 2])
            };
            if (0xDC00..=0xDFFF).contains(&c2) {
                c = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
                i += 2;
            }
        }
        if c == 0 {
            break;
        }
        if c < 0x80 {
            out.push(c as u8);
        } else if c < 0x800 {
            out.push((0xc0 | (c >> 6)) as u8);
            out.push((0x80 | (c & 0x3f)) as u8);
        } else if c < 0x10000 {
            out.push((0xe0 | (c >> 12)) as u8);
            out.push((0x80 | ((c >> 6) & 0x3f)) as u8);
            out.push((0x80 | (c & 0x3f)) as u8);
        } else {
            out.push((0xf0 | (c >> 18)) as u8);
            out.push((0x80 | ((c >> 12) & 0x3f)) as u8);
            out.push((0x80 | ((c >> 6) & 0x3f)) as u8);
            out.push((0x80 | (c & 0x3f)) as u8);
        }
        i += 1;
    }
    out
}

/// Port of `utf8_encoded_valid_unichar()` from `libblkid/src/encode.c`.
pub fn utf8_encoded_valid_unichar(src: &[u8]) -> Option<usize> {
    let c = *src.first()?;
    if c < 0x80 {
        return Some(1);
    }
    let len = if (c & 0xe0) == 0xc0 {
        2
    } else if (c & 0xf0) == 0xe0 {
        3
    } else if (c & 0xf8) == 0xf0 {
        4
    } else if (c & 0xfc) == 0xf8 {
        5
    } else if (c & 0xfe) == 0xfc {
        6
    } else {
        return None;
    };
    if src.len() < len {
        return None;
    }
    for &b in &src[..len] {
        if (b & 0x80) != 0x80 {
            return None;
        }
    }
    let mut unichar: u32 = match len {
        2 => u32::from(c & 0x1f),
        3 => u32::from(c & 0x0f),
        4 => u32::from(c & 0x07),
        5 => u32::from(c & 0x03),
        6 => u32::from(c & 0x01),
        _ => return None,
    };
    for &b in &src[1..len] {
        if (b & 0xc0) != 0x80 {
            return None;
        }
        unichar = (unichar << 6) | u32::from(b & 0x3f);
    }
    let expected_len = if unichar < 0x80 {
        1
    } else if unichar < 0x800 {
        2
    } else if unichar < 0x10000 {
        3
    } else if unichar < 0x200000 {
        4
    } else if unichar < 0x4000000 {
        5
    } else {
        6
    };
    if expected_len != len {
        return None;
    }
    if unichar > 0x10ffff
        || (unichar & 0xfffff800) == 0xd800
        || (unichar > 0xfdcf && unichar < 0xfdf0)
        || (unichar & 0xffff) == 0xffff
    {
        return None;
    }
    Some(len)
}

/// Port of `blkid_encode_string()` from `libblkid/src/encode.c`.
pub fn blkid_encode_string(src: &[u8]) -> Vec<u8> {
    let s = c_str_prefix(src);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if let Some(seqlen) = utf8_encoded_valid_unichar(&s[i..]) {
            if seqlen > 1 {
                out.extend_from_slice(&s[i..i + seqlen]);
                i += seqlen;
                continue;
            }
        }
        let b = s[i];
        let whitelisted = b.is_ascii_alphanumeric() || b"#+-.:=@_".contains(&b);
        if b == b'\\' || !whitelisted {
            out.extend_from_slice(format!("\\x{b:02x}").as_bytes());
        } else {
            out.push(b);
        }
        i += 1;
    }
    out
}

/// Port of `blkid_safe_string()` from `libblkid/src/encode.c`.
pub fn blkid_safe_string(src: &[u8]) -> Vec<u8> {
    let s = c_str_prefix(src);
    let mut norm = Vec::with_capacity(s.len());
    let mut nsp = 0usize;
    let mut intext = false;
    for &b in s {
        if b.is_ascii_whitespace() {
            nsp += 1;
        } else {
            nsp = 0;
            intext = true;
        }
        if nsp > 1 || (nsp > 0 && !intext) {
            continue;
        }
        norm.push(b);
    }
    if nsp > 0 && !norm.is_empty() {
        norm.pop();
    }

    let mut i = 0;
    while i < norm.len() {
        let b = norm[i];
        if b > 0x20 && b <= 0x7e {
            i += 1;
        } else if b == b'\\' && norm.get(i + 1) == Some(&b'x') {
            i += 2;
        } else if b.is_ascii_whitespace() {
            norm[i] = b'_';
            i += 1;
        } else if let Some(seqsz) = utf8_encoded_valid_unichar(&norm[i..]) {
            if seqsz > 1 {
                i += seqsz;
            } else {
                norm[i] = b'_';
                i += 1;
            }
        } else {
            norm[i] = b'_';
            i += 1;
        }
    }
    norm
}

/// Port of `safe_print()` from `misc-utils/blkid.c`.
pub fn blkid_safe_print(src: &[u8], raw_chars: bool, esc: &[u8]) -> Vec<u8> {
    let s = c_str_prefix(src);
    let mut out = Vec::with_capacity(s.len());
    for &orig in s {
        let mut ch = orig;
        if !raw_chars {
            if ch >= 128 {
                out.extend_from_slice(b"M-");
                ch -= 128;
            }
            if ch < 32 || ch == 0x7f {
                out.push(b'^');
                ch ^= 0x40;
            } else if esc.contains(&ch) {
                out.push(b'\\');
            }
        }
        out.push(ch);
    }
    out
}

fn crc32_raw(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &b in data {
        crc = crc32_ieee_byte_step(crc, b);
    }
    crc
}

fn crc32_exclude(
    seed: u32,
    data: &[u8],
    excl_off: usize,
    excl_len: usize,
    excl_fill: u8,
) -> u32 {
    let mut crc = seed;
    for (i, &b) in data.iter().enumerate() {
        let x = if i >= excl_off && i < excl_off + excl_len {
            excl_fill
        } else {
            b
        };
        crc = crc32_ieee_byte_step(crc, x);
    }
    crc
}

#[inline]
fn crc32c_byte_step(mut crc: u32, byte: u8) -> u32 {
    crc ^= u32::from(byte);
    for _ in 0..8 {
        if (crc & 1) != 0 {
            crc = (crc >> 1) ^ 0x82F6_3B78;
        } else {
            crc >>= 1;
        }
    }
    crc
}

fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = crc32c_byte_step(crc, b);
    }
    crc
}

fn crc32c_exclude(mut crc: u32, data: &[u8], excl_off: usize, excl_len: usize) -> u32 {
    for (i, &b) in data.iter().enumerate() {
        let x = if i >= excl_off && i < excl_off + excl_len {
            0
        } else {
            b
        };
        crc = crc32c_byte_step(crc, x);
    }
    crc
}

fn crc64_we(data: &[u8]) -> u64 {
    let mut crc: u64 = u64::MAX;
    for &b in data {
        crc ^= u64::from(b) << 56;
        for _ in 0..8 {
            if (crc & (1u64 << 63)) != 0 {
                crc = (crc << 1) ^ 0x42F0_E1EB_A9EA_3693;
            } else {
                crc <<= 1;
            }
        }
    }
    crc ^ u64::MAX
}

fn xxh64(data: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;
    let round = |acc: u64, input: u64| -> u64 {
        acc.wrapping_add(input.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    };
    let merge_round = |mut acc: u64, val: u64| -> u64 {
        acc ^= round(0, val);
        acc.wrapping_mul(P1).wrapping_add(P4)
    };

    let len = data.len();
    let mut idx = 0usize;
    let mut h: u64;
    if len >= 32 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while idx + 32 <= len {
            v1 = round(v1, u64_le(data, idx));
            v2 = round(v2, u64_le(data, idx + 8));
            v3 = round(v3, u64_le(data, idx + 16));
            v4 = round(v4, u64_le(data, idx + 24));
            idx += 32;
        }
        h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = merge_round(h, v1);
        h = merge_round(h, v2);
        h = merge_round(h, v3);
        h = merge_round(h, v4);
    } else {
        h = seed.wrapping_add(P5);
    }
    h = h.wrapping_add(len as u64);
    while idx + 8 <= len {
        let k1 = round(0, u64_le(data, idx));
        h ^= k1;
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        idx += 8;
    }
    if idx + 4 <= len {
        h ^= u64::from(u32_le(data, idx)).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        idx += 4;
    }
    while idx < len {
        h ^= u64::from(data[idx]).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        idx += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

fn apfs_fletcher64(data: &[u8]) -> u64 {
    let mut lo32 = 0u64;
    let mut hi32 = 0u64;
    for chunk in data.chunks_exact(4) {
        lo32 = lo32.wrapping_add(u64::from(u32_le(chunk, 0)));
        hi32 = hi32.wrapping_add(lo32);
    }
    let mod_u32 = u64::from(u32::MAX);
    let csum_low = !(((lo32.wrapping_add(hi32)) % mod_u32) as u32);
    let csum_hi = !(((lo32.wrapping_add(u64::from(csum_low))) % mod_u32) as u32);
    (u64::from(csum_hi) << 32) | u64::from(csum_low)
}

fn lvm2_calc_crc(data: &[u8]) -> u32 {
    const CRCTAB: [u32; 16] = [
        0x0000_0000, 0x1db7_1064, 0x3b6e_20c8, 0x26d9_30ac,
        0x76dc_4190, 0x6b6b_51f4, 0x4db2_6158, 0x5005_713c,
        0xedb8_8320, 0xf00f_9344, 0xd6d6_a3e8, 0xcb61_b38c,
        0x9b64_c2b0, 0x86d3_d2d4, 0xa00a_e278, 0xbdbd_f21c,
    ];
    let mut crc = 0xf597_a6cfu32;
    for &b in data {
        crc ^= u32::from(b);
        crc = (crc >> 4) ^ CRCTAB[(crc & 0xf) as usize];
        crc = (crc >> 4) ^ CRCTAB[(crc & 0xf) as usize];
    }
    crc
}

#[derive(Default)]
struct TagBuilder {
    tags: Vec<(&'static [u8], Vec<u8>, bool)>,
    label: Vec<u8>,
    uuid: Vec<u8>,
    version: Vec<u8>,
    sec_type: Vec<u8>,
    block_size: u64,
}

impl TagBuilder {
    fn assign(&mut self, name: &'static [u8], val: Vec<u8>, cacheable: bool) {
        if let Some(pos) = self.tags.iter().position(|(k, _, _)| *k == name) {
            self.tags[pos] = (name, val, cacheable);
        } else {
            self.tags.push((name, val, cacheable));
        }
    }

    fn set_value(&mut self, name: &'static [u8], val: Vec<u8>) {
        let cacheable = matches!(
            name,
            b"LABEL"
                | b"LABEL_SUB"
                | b"LABEL_FATBOOT"
                | b"UUID"
                | b"UUID_SUB"
                | b"LOGUUID"
                | b"EXT_JOURNAL"
                | b"FSID"
                | b"SUBSYSTEM"
                | b"BLOCK_SIZE"
                | b"SEC_TYPE"
                | b"TYPE"
        );
        self.assign(name, val, cacheable);
    }

    fn set_label(&mut self, raw: &[u8]) -> bool {
        let v = trim_cstr_rtrim(raw);
        if v.is_empty() {
            return false;
        }
        self.label = v.clone();
        self.assign(b"LABEL", v, true);
        true
    }

    fn set_utf8label(&mut self, raw: &[u8], enc: UlEncoding) -> bool {
        let u = ul_encode_to_utf8(enc, raw);
        let v = rtrim_ascii_ws(&u);
        if v.is_empty() {
            return false;
        }
        self.label = v.clone();
        self.assign(b"LABEL", v, true);
        true
    }

    fn set_id_label(&mut self, name: &'static [u8], raw: &[u8]) -> bool {
        let v = trim_cstr_both(raw);
        if v.is_empty() {
            return false;
        }
        let cacheable = !name.ends_with(b"_ID");
        self.assign(name, v, cacheable);
        true
    }

    fn set_utf8_id_label(&mut self, name: &'static [u8], raw: &[u8], enc: UlEncoding) -> bool {
        let u = ul_encode_to_utf8(enc, raw);
        let v = trim_cstr_both(&u);
        if v.is_empty() {
            return false;
        }
        let cacheable = !name.ends_with(b"_ID");
        self.assign(name, v, cacheable);
        true
    }

    fn set_uuid_as(&mut self, name: &'static [u8], raw16: &[u8]) -> bool {
        if raw16.len() < 16 || raw16[..16].iter().all(|&b| b == 0) {
            return false;
        }
        let u = format_uuid_dce(&raw16[..16]);
        if name == b"UUID" {
            self.uuid = u.clone();
        }
        self.assign(name, u, true);
        true
    }

    fn set_uuid(&mut self, raw16: &[u8]) -> bool {
        self.set_uuid_as(b"UUID", raw16)
    }

    fn sprintf_uuid(&mut self, check_raw: &[u8], formatted: Vec<u8>) -> bool {
        if check_raw.iter().all(|&b| b == 0) || formatted.is_empty() {
            return false;
        }
        self.uuid = formatted.clone();
        self.assign(b"UUID", formatted, true);
        true
    }

    fn strncpy_uuid(&mut self, raw: &[u8]) -> bool {
        if raw.is_empty() || raw[0] == 0 {
            return false;
        }
        let v = trim_cstr_rtrim(raw);
        if v.is_empty() {
            return false;
        }
        self.uuid = v.clone();
        self.assign(b"UUID", v, true);
        true
    }

    fn set_version(&mut self, v: Vec<u8>) {
        if !v.is_empty() {
            self.version = v.clone();
            self.assign(b"VERSION", v, false);
        }
    }

    fn set_sec_type(&mut self, v: &'static [u8]) {
        self.sec_type = v.to_vec();
        self.assign(b"SEC_TYPE", v.to_vec(), true);
    }

    fn set_block_size(&mut self, bs: u64) {
        self.block_size = bs;
        self.assign(b"BLOCK_SIZE", format!("{bs}").into_bytes(), true);
    }

    fn set_fsblocksize(&mut self, bs: u64) {
        self.assign(b"FSBLOCKSIZE", format!("{bs}").into_bytes(), false);
    }

    fn set_fssize(&mut self, sz: u64) {
        self.assign(b"FSSIZE", format!("{sz}").into_bytes(), false);
    }

    fn set_fslastblock(&mut self, lb: u64) {
        self.assign(b"FSLASTBLOCK", format!("{lb}").into_bytes(), false);
    }

    fn set_endianness(&mut self, is_le: bool) {
        let v = if is_le { b"LITTLE".to_vec() } else { b"BIG".to_vec() };
        self.assign(b"ENDIANNESS", v, false);
    }

    fn finish(
        mut self,
        usage: &'static [u8],
        fs_type: &'static [u8],
        magic_offset: u64,
        magic_bytes: Vec<u8>,
        tolerant: bool,
    ) -> ProbedSuperblock {
        self.assign(b"TYPE", fs_type.to_vec(), true);
        self.assign(b"USAGE", usage.to_vec(), false);
        ProbedSuperblock {
            usage,
            fs_type,
            magic_offset,
            magic_bytes,
            label: self.label,
            uuid: self.uuid,
            version: self.version,
            sec_type: self.sec_type,
            block_size: self.block_size,
            tolerant,
            tags: self.tags,
        }
    }
}

struct IdInfo {
    name: &'static [u8],
    usage: &'static [u8],
    minsz: u64,
    #[allow(dead_code)]
    tolerant: bool,
}

fn check_id_filter(
    id: &IdInfo,
    safeprobe: bool,
    usages_filter: &(bool, Vec<Vec<u8>>),
    types_filter: &(bool, Vec<Vec<u8>>),
) -> bool {
    if !safeprobe {
        return true;
    }
    let (u_notin, ref u_list) = *usages_filter;
    if !u_list.is_empty() {
        let hit = u_list.iter().any(|u| u.as_slice() == id.usage);
        if (u_notin && hit) || (!u_notin && !hit) {
            return false;
        }
    }
    let (t_notin, ref t_list) = *types_filter;
    if !t_list.is_empty() {
        let hit = t_list.iter().any(|t| t.as_slice() == id.name);
        if (t_notin && hit) || (!t_notin && !hit) {
            return false;
        }
    }
    true
}

pub fn probe_all_superblocks<F, P>(
    size: u64,
    hidden: &[(u64, u64)],
    session_offset: u64,
    safeprobe: bool,
    usages_filter: &(bool, Vec<Vec<u8>>),
    types_filter: &(bool, Vec<Vec<u8>>),
    mut is_covered_by_pt: P,
    mut read_at: F,
) -> Vec<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
    P: FnMut(u64, u64) -> bool,
{
    let mut out = Vec::new();
    if size <= 1024 {
        return out;
    }

    let push_res = |out: &mut Vec<ProbedSuperblock>, sb: ProbedSuperblock| -> bool {
        let stop_now = safeprobe
            && (size <= 1024 * 1440 || sb.usage == b"raid" || sb.usage == b"crypto");
        out.push(sb);
        stop_now
    };

    // 1. linux_raid_member
    {
        let id = IdInfo { name: b"linux_raid_member", usage: b"raid", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_linux_raid(size, hidden, &mut is_covered_by_pt, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 2. ddf_raid_member
    {
        let id = IdInfo { name: b"ddf_raid_member", usage: b"raid", minsz: 0x30000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_ddf(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 3. isw_raid_member
    {
        let id = IdInfo { name: b"isw_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(2)) * 0x200;
            if !is_hidden(hidden, off, 32) {
                let mut buf = [0u8; 32];
                if read_buf(&mut read_at, off, &mut buf) == 32 && &buf[0..24] == b"Intel Raid ISM Cfg Sig. " {
                    let mut tb = TagBuilder::default();
                    let ver = trim_cstr_rtrim(&buf[24..30]);
                    tb.set_version(ver);
                    if push_res(&mut out, tb.finish(id.usage, id.name, off, buf.to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 4. lsi_mega_raid_member
    {
        let id = IdInfo { name: b"lsi_mega_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(1)) * 0x200;
            if !is_hidden(hidden, off, 6) {
                let mut buf = [0u8; 6];
                if read_buf(&mut read_at, off, &mut buf) == 6 && &buf == b"$XIDE$" {
                    let tb = TagBuilder::default();
                    if push_res(&mut out, tb.finish(id.usage, id.name, off, buf.to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 5. via_raid_member
    {
        let id = IdInfo { name: b"via_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(1)) * 0x200;
            if !is_hidden(hidden, off, 2) {
                let mut buf = [0u8; 51];
                if read_buf(&mut read_at, off, &mut buf) == 51 && u16_le(&buf, 0) == 0xAA55 && buf[2] <= 2 {
                    let cs = buf[..50].iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
                    if cs == buf[50] {
                        let mut tb = TagBuilder::default();
                        tb.set_version(format!("{}", buf[2]).into_bytes());
                        if push_res(&mut out, tb.finish(id.usage, id.name, off, buf[0..2].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 6. silicon_medley_raid_member
    {
        let id = IdInfo { name: b"silicon_medley_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(1)) * 0x200;
            let mag_off = off + 0x60;
            if !is_hidden(hidden, mag_off, 4) {
                let mut buf = [0u8; 0x140];
                if read_buf(&mut read_at, off, &mut buf) == 0x140
                    && u32_le(&buf, 0x60) == 0x2F00_0000
                    && buf[0x116] < 8
                {
                    let mut sum = 0i32;
                    for c in buf[..0x13E].chunks_exact(2) {
                        sum = sum.wrapping_add(i32::from(u16_le(c, 0)));
                    }
                    let csum = ((-sum) & 0xFFFF) as u16;
                    if csum == u16_le(&buf, 0x13E) {
                        let mut tb = TagBuilder::default();
                        let min_ver = u16_le(&buf, 0x108);
                        let maj_ver = u16_le(&buf, 0x10a);
                        tb.set_version(format!("{maj_ver}.{min_ver}").into_bytes());
                        if push_res(&mut out, tb.finish(id.usage, id.name, mag_off, buf[0x60..0x64].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 7. nvidia_raid_member
    {
        let id = IdInfo { name: b"nvidia_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(2)) * 0x200;
            if !is_hidden(hidden, off, 8) {
                let mut buf = [0u8; 120];
                if read_buf(&mut read_at, off, &mut buf) == 120
                    && &buf[0..8] == b"NVIDIA  "
                    && u32_le(&buf, 8) == 30
                {
                    let expected = u32_le(&buf, 12);
                    let mut csum = expected;
                    for c in buf.chunks_exact(4) {
                        csum = csum.wrapping_add(u32_le(c, 0));
                    }
                    if csum == expected {
                        let mut tb = TagBuilder::default();
                        tb.set_version(format!("{}", u16_le(&buf, 16)).into_bytes());
                        if push_res(&mut out, tb.finish(id.usage, id.name, off, buf[0..8].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 8. promise_fasttrack_raid_member
    {
        let id = IdInfo { name: b"promise_fasttrack_raid_member", usage: b"raid", minsz: 0x40000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let nsectors = size >> 9;
            for &sec in &[63u64, 255, 256, 16, 399, 591, 675, 735, 911, 974, 991, 951, 3087] {
                if nsectors < sec {
                    break;
                }
                let off = (nsectors - sec) << 9;
                if is_hidden(hidden, off, 24) {
                    continue;
                }
                let mut sig = [0u8; 24];
                if read_buf(&mut read_at, off, &mut sig) == 24 && &sig == b"Promise Technology, Inc." {
                    let tb = TagBuilder::default();
                    if push_res(&mut out, tb.finish(id.usage, id.name, off, sig.to_vec(), false)) {
                        return out;
                    }
                    break;
                }
            }
        }
    }

    // 9. hpt45x_raid_member
    {
        let id = IdInfo { name: b"hpt45x_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(11)) * 0x200;
            if !is_hidden(hidden, off, 4) {
                let mut buf = [0u8; 4];
                if read_buf(&mut read_at, off, &mut buf) == 4 {
                    let m = u32_le(&buf, 0);
                    if m == 0x5a7816f3 || m == 0x5a7816fd {
                        let tb = TagBuilder::default();
                        if push_res(&mut out, tb.finish(id.usage, id.name, off, buf.to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 10. hpt37x_raid_member
    {
        let id = IdInfo { name: b"hpt37x_raid_member", usage: b"raid", minsz: 0, tolerant: false };
        if size >= 4644 && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = 4 * 1024 + 544;
            if !is_hidden(hidden, off, 4) {
                let mut buf = [0u8; 4];
                if read_buf(&mut read_at, off, &mut buf) == 4
                    && (&buf == b"\xf0\x16\x78\x5a" || &buf == b"\xfd\x16\x78\x5a")
                {
                    let tb = TagBuilder::default();
                    if push_res(&mut out, tb.finish(id.usage, id.name, off, buf.to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 11. adaptec_raid_member
    {
        let id = IdInfo { name: b"adaptec_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(1)) * 0x200;
            if !is_hidden(hidden, off, 4) {
                let mut buf = [0u8; 512];
                if read_buf(&mut read_at, off, &mut buf) == 512
                    && u32_be(&buf, 0) == 0x37FC_4D1E
                    && u32_be(&buf, 256) == 0x4450_544D
                {
                    let mut tb = TagBuilder::default();
                    tb.set_version(format!("{}", buf[63]).into_bytes());
                    if push_res(&mut out, tb.finish(id.usage, id.name, off, buf[0..4].to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 12. jmicron_raid_member
    {
        let id = IdInfo { name: b"jmicron_raid_member", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            let off = ((size / 0x200).saturating_sub(1)) * 0x200;
            if !is_hidden(hidden, off, 2) {
                let mut buf = [0u8; 128];
                if read_buf(&mut read_at, off, &mut buf) == 128
                    && &buf[0..2] == b"JM"
                    && buf[0x30] <= 5
                {
                    let mut sum = 0u16;
                    for c in buf.chunks_exact(2) {
                        sum = sum.wrapping_add(u16_le(c, 0));
                    }
                    if sum == 0 || sum == 1 {
                        let ver = u16_le(&buf, 2);
                        let mut tb = TagBuilder::default();
                        tb.set_version(format!("{}.{}", ver >> 8, ver & 0xff).into_bytes());
                        if push_res(&mut out, tb.finish(id.usage, id.name, off, buf[0..2].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 13. bcache
    {
        let id = IdInfo { name: b"bcache", usage: b"other", minsz: 8192, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_bcache(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 14. bcachefs
    {
        let id = IdInfo { name: b"bcachefs", usage: b"filesystem", minsz: 256 * 512, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            for sb in probe_bcachefs(size, hidden, safeprobe, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 15. ceph_bluestore
    {
        let id = IdInfo { name: b"ceph_bluestore", usage: b"other", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 22) {
            let mut buf = [0u8; 22];
            if read_buf(&mut read_at, 0, &mut buf) == 22 && &buf == b"bluestore block device" {
                let tb = TagBuilder::default();
                if push_res(&mut out, tb.finish(id.usage, id.name, 0, buf.to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 16. drbd
    {
        let id = IdInfo { name: b"drbd", usage: b"raid", minsz: 0x10000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_drbd(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 17. drbdmanage_control_volume
    {
        let id = IdInfo { name: b"drbdmanage_control_volume", usage: b"other", minsz: 65536, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 10) {
            let mut hdr = [0u8; 44];
            if read_buf(&mut read_at, 0, &mut hdr) == 44
                && &hdr[0..10] == b"$DRBDmgr=q"
                && hdr[43] == b'\n'
                && hdr[11..43].iter().all(|b| b.is_ascii_hexdigit())
            {
                let mut tb = TagBuilder::default();
                tb.strncpy_uuid(&hdr[11..43]);
                let mut prs = [0u8; 8];
                if read_buf(&mut read_at, 0x1000, &mut prs) == 8 && &prs[0..4] == b"\x1a\xdb\x98\xa2" {
                    tb.set_version(format!("{}", u32_be(&prs, 4) as i32).into_bytes());
                }
                if push_res(&mut out, tb.finish(id.usage, id.name, 0, hdr[0..10].to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 18. LVM2_member & LVM1_member & DM_snapshot_cow & DM_verity_hash & DM_integrity
    {
        let id = IdInfo { name: b"LVM2_member", usage: b"raid", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_lvm2(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }
    {
        let id = IdInfo { name: b"LVM1_member", usage: b"raid", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 2) {
            let mut buf = [0u8; 172];
            if read_buf(&mut read_at, 0, &mut buf) == 172 && &buf[0..2] == b"HM" {
                let ver = u16_le(&buf, 2);
                if ver == 1 || ver == 2 {
                    let mut tb = TagBuilder::default();
                    let u = format_lvm_uuid(&buf[44..76]);
                    tb.sprintf_uuid(&buf[44..76], u);
                    if push_res(&mut out, tb.finish(id.usage, id.name, 0, buf[0..2].to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 19. crypto_LUKS
    {
        let id = IdInfo { name: b"crypto_LUKS", usage: b"crypto", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_luks(size, hidden, safeprobe, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 20. VMFS_volume_member
    {
        let id = IdInfo { name: b"VMFS_volume_member", usage: b"raid", minsz: 0, tolerant: false };
        if size >= 1024 * 1024 + 512 && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 1024 * 1024, 4) {
            let mut hdr = [0u8; 146];
            if read_buf(&mut read_at, 1024 * 1024, &mut hdr) == 146 && &hdr[0..4] == b"\x0d\xd0\x01\xc0" {
                let mut tb = TagBuilder::default();
                let u = &hdr[130..146];
                if u.iter().any(|&b| b != 0) {
                    let sub = format!(
                        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        u[3], u[2], u[1], u[0], u[7], u[6], u[5], u[4],
                        u[9], u[8], u[10], u[11], u[12], u[13], u[14], u[15]
                    )
                    .into_bytes();
                    tb.set_value(b"UUID_SUB", sub);
                }
                tb.set_version(format!("{}", u32_le(&hdr, 4)).into_bytes());
                let mut lvm_uuid = [0u8; 35];
                if read_buf(&mut read_at, 1024 * 1024 + 512 + 20, &mut lvm_uuid) == 35 {
                    tb.strncpy_uuid(&lvm_uuid);
                }
                if push_res(&mut out, tb.finish(id.usage, id.name, 1024 * 1024, hdr[0..4].to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 21. ubi
    {
        let id = IdInfo { name: b"ubi", usage: b"raid", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 4) {
            let mut hdr = [0u8; 64];
            if read_buf(&mut read_at, 0, &mut hdr) == 64 && &hdr[0..4] == b"UBI#" {
                let crc = crc32_raw(u32::MAX, &hdr[..60]);
                if crc == u32_be(&hdr, 60) {
                    let mut tb = TagBuilder::default();
                    tb.set_version(format!("{}", hdr[4]).into_bytes());
                    tb.sprintf_uuid(&hdr[24..28], format!("{}", u32_be(&hdr, 24)).into_bytes());
                    if push_res(&mut out, tb.finish(id.usage, id.name, 0, hdr[0..4].to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 22. vdo
    {
        let id = IdInfo { name: b"vdo", usage: b"other", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 8) {
            let mut hdr = [0u8; 56];
            if read_buf(&mut read_at, 0, &mut hdr) == 56 && &hdr[0..8] == b"dmvdo001" {
                let mut tb = TagBuilder::default();
                tb.set_uuid(&hdr[40..56]);
                if push_res(&mut out, tb.finish(id.usage, id.name, 0, hdr[0..8].to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 23. BitLocker (must run before vfat!)
    {
        let id = IdInfo { name: b"BitLocker", usage: b"crypto", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_bitlocker(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 24. cs_fvault2
    {
        let id = IdInfo { name: b"cs_fvault2", usage: b"crypto", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 88, 2) {
            let mut sb = [0u8; 512];
            if read_buf(&mut read_at, 0, &mut sb) == 512 && &sb[88..90] == b"CS" {
                let ver = u16_le(&sb, 8);
                let btype = u16_le(&sb, 10);
                let algo = u32_le(&sb, 90);
                let klen = u32_le(&sb, 168);
                let cipher = u32_le(&sb, 172);
                let seed = u32_le(&sb, 4);
                let expected = u32_le(&sb, 0);
                if ver == 1 && algo == 1 && btype == 0x10 && klen == 16 && cipher == 2
                    && crc32c_raw(seed, &sb[8..512]) == expected
                {
                    let mut tb = TagBuilder::default();
                    tb.set_version(b"1".to_vec());
                    tb.set_uuid(&sb[304..320]);
                    if push_res(&mut out, tb.finish(id.usage, id.name, 88, b"CS".to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 25. vfat
    {
        let id = IdInfo { name: b"vfat", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_vfat(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 26. swsuspend & 27. swap
    {
        let id = IdInfo { name: b"swsuspend", usage: b"other", minsz: 10 * 4096, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_swsuspend(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }
    {
        let id = IdInfo { name: b"swap", usage: b"other", minsz: 10 * 4096, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_swap(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 28. xfs & 29. xfs_external_log
    {
        let id = IdInfo { name: b"xfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_xfs(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }
    {
        let id = IdInfo { name: b"xfs_external_log", usage: b"other", minsz: 10 * 1024 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_xfs_log(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 30-34. ext4dev, ext4, ext3, ext2, jbd
    if let Some(sb) = probe_ext_family(size, hidden, safeprobe, usages_filter, types_filter, &mut read_at) {
        if push_res(&mut out, sb) { return out; }
    }

    // 35. reiserfs & 36. reiser4
    {
        let id = IdInfo { name: b"reiserfs", usage: b"filesystem", minsz: 128 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_reiserfs(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }
    {
        let id = IdInfo { name: b"reiser4", usage: b"filesystem", minsz: 128 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 65536, 7) {
            let mut rs4 = [0u8; 56];
            if read_buf(&mut read_at, 65536, &mut rs4) == 56 && &rs4[0..7] == b"ReIsEr4" {
                let bsize = u64::from(rs4[19]) * 256;
                if bsize >= 512 {
                    let mut tb = TagBuilder::default();
                    tb.set_label(&rs4[36..52]);
                    tb.set_uuid(&rs4[20..36]);
                    tb.set_version(b"4".to_vec());
                    tb.set_fsblocksize(bsize);
                    tb.set_block_size(bsize);
                    if push_res(&mut out, tb.finish(id.usage, id.name, 65536, b"ReIsEr4".to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 37. jfs
    {
        let id = IdInfo { name: b"jfs", usage: b"filesystem", minsz: 16 * 1024 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 32768, 4) {
            let mut js = [0u8; 200];
            if read_buf(&mut read_at, 32768, &mut js) == 200 && &js[0..4] == b"JFS1" {
                let bsize = u32_le(&js, 16);
                let l2bsize = u16_le(&js, 20);
                let l2bfactor = u16_le(&js, 22);
                let pbsize = u32_le(&js, 24);
                let l2pbsize = u16_le(&js, 28);
                if l2bsize <= 31
                    && l2pbsize <= 31
                    && bsize == (1u32 << l2bsize)
                    && pbsize == (1u32 << l2pbsize)
                    && l2bsize.saturating_sub(l2pbsize) == l2bfactor
                {
                    let mut tb = TagBuilder::default();
                    tb.set_label(&js[152..168]);
                    tb.set_uuid(&js[136..152]);
                    tb.set_fsblocksize(u64::from(bsize));
                    tb.set_block_size(u64::from(bsize));
                    if push_res(&mut out, tb.finish(id.usage, id.name, 32768, b"JFS1".to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 38. udf (tolerant = true)
    {
        let id = IdInfo { name: b"udf", usage: b"filesystem", minsz: 0, tolerant: true };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_udf(size, hidden, session_offset, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 39. iso9660 (tolerant = true)
    {
        let id = IdInfo { name: b"iso9660", usage: b"filesystem", minsz: 0, tolerant: true };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_iso9660(size, hidden, session_offset, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 40. zfs_member
    {
        let id = IdInfo { name: b"zfs_member", usage: b"filesystem", minsz: 64 * 1024 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_zfs(size, hidden, &mut is_covered_by_pt, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 41. hfsplus & 42. hfs (tolerant = true)
    {
        let id = IdInfo { name: b"hfsplus", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_hfsplus(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }
    {
        let id = IdInfo { name: b"hfs", usage: b"filesystem", minsz: 0, tolerant: true };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_hfs(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 43. ufs
    {
        let id = IdInfo { name: b"ufs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_ufs(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 44. hpfs
    {
        let id = IdInfo { name: b"hpfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if size >= 0x2208 && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0x2000, 4) {
            let mut hs = [0u8; 16];
            let mut hss = [0u8; 8];
            let mut hbb = [0u8; 512];
            if read_buf(&mut read_at, 0x2000, &mut hs) >= 9
                && &hs[0..4] == b"\x49\xe8\x95\xf9"
                && read_buf(&mut read_at, 0x2200, &mut hss) >= 4
                && &hss[0..4] == b"\x49\x18\x91\xf9"
            {
                let mut tb = TagBuilder::default();
                if read_buf(&mut read_at, 0, &mut hbb) == 512
                    && hbb[510] == 0x55
                    && hbb[511] == 0xaa
                    && &hbb[54..58] == b"HPFS"
                    && hbb[38] == 0x28
                {
                    tb.set_label(&hbb[43..54]);
                    let ser = &hbb[39..43];
                    tb.sprintf_uuid(
                        ser,
                        format!("{:02X}{:02X}-{:02X}{:02X}", ser[3], ser[2], ser[1], ser[0]).into_bytes(),
                    );
                }
                tb.set_version(format!("{}", hs[8]).into_bytes());
                tb.set_fsblocksize(512);
                tb.set_block_size(512);
                if push_res(&mut out, tb.finish(id.usage, id.name, 0x2000, hs[0..4].to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 45. ntfs
    {
        let id = IdInfo { name: b"ntfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_ntfs(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 46. cramfs
    {
        let id = IdInfo { name: b"cramfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_cramfs(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 47. romfs
    {
        let id = IdInfo { name: b"romfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 8) {
            let mut sb = [0u8; 512];
            if read_buf(&mut read_at, 0, &mut sb) >= 32 && &sb[0..8] == b"-rom1fs-" {
                let full_sz = u32_be(&sb, 8);
                let csummed_sz = full_sz.min(512) as usize;
                if csummed_sz >= 32 && csummed_sz % 4 == 0 && size >= csummed_sz as u64 {
                    let csum = sb[..csummed_sz]
                        .chunks_exact(4)
                        .fold(0u32, |acc, c| acc.wrapping_add(u32_be(c, 0)));
                    if csum == 0 {
                        let mut tb = TagBuilder::default();
                        tb.set_label(&sb[16..32]);
                        tb.set_fsblocksize(1024);
                        tb.set_fssize(u64::from(full_sz));
                        tb.set_block_size(1024);
                        if push_res(&mut out, tb.finish(id.usage, id.name, 0, b"-rom1fs-".to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 48. scoutfs_meta & 49. scoutfs_data
    for is_meta in [true, false] {
        let name = if is_meta { b"scoutfs_meta".as_slice() } else { b"scoutfs_data".as_slice() };
        let id = IdInfo { name, usage: b"filesystem", minsz: 0x20000, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0x10004, 4) {
            let mut buf = [0u8; 4096];
            if read_buf(&mut read_at, 0x10000, &mut buf) == 4096 && &buf[4..8] == b"\x8b\x42\x3c\x10" {
                let crc = crc32c_raw(u32::MAX, &buf[4..4096]);
                if crc == u32_le(&buf, 0) {
                    let flags = u64_le(&buf, 48);
                    let flag_is_meta = (flags & 1) != 0;
                    if flag_is_meta == is_meta {
                        let mut tb = TagBuilder::default();
                        tb.set_version(format!("{}", u64_le(&buf, 40)).into_bytes());
                        tb.set_uuid(&buf[56..72]);
                        tb.set_value(b"FSID", format!("{:016x}", u64_le(&buf, 8)).into_bytes());
                        let bsz = if is_meta { 65536 } else { 4096 };
                        tb.set_fsblocksize(bsz);
                        tb.set_block_size(bsz);
                        if push_res(&mut out, tb.finish(id.usage, id.name, 0x10004, buf[4..8].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 50. minix
    {
        let id = IdInfo { name: b"minix", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_minix(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 51. gfs & 52. gfs2
    if size >= 32 * 1024 * 1024 {
        for (is_gfs2, name) in [(false, b"gfs".as_slice()), (true, b"gfs2".as_slice())] {
            let id = IdInfo { name, usage: b"filesystem", minsz: 32 * 1024 * 1024, tolerant: false };
            if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 65536, 4) {
                let mut sb = [0u8; 272];
                if read_buf(&mut read_at, 65536, &mut sb) == 272 && &sb[0..4] == b"\x01\x16\x19\x70" {
                    let fs_fmt = u32_be(&sb, 24);
                    let multi = u32_be(&sb, 28);
                    let matched = if !is_gfs2 {
                        fs_fmt == 1309 && multi == 1401
                    } else {
                        (1800..1900).contains(&fs_fmt) && (1900..2000).contains(&multi)
                    };
                    if matched {
                        let mut tb = TagBuilder::default();
                        tb.set_label(&sb[160..224]);
                        tb.set_uuid(&sb[256..272]);
                        if is_gfs2 {
                            tb.set_version(b"1".to_vec());
                            let bsize = u64::from(u32_be(&sb, 36));
                            tb.set_fsblocksize(bsize);
                            tb.set_block_size(bsize);
                        }
                        if push_res(&mut out, tb.finish(id.usage, id.name, 65536, sb[0..4].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 53. ocfs
    {
        let id = IdInfo { name: b"ocfs", usage: b"filesystem", minsz: 14000 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 8192, 9) {
            let mut ovh = [0u8; 266];
            let mut ovl = [0u8; 132];
            if read_buf(&mut read_at, 8192, &mut ovh) == 266
                && &ovh[8..17] == b"OracleCFS"
                && read_buf(&mut read_at, 8192 + 512, &mut ovl) == 132
            {
                let min_v = u32_le(&ovh, 0);
                let maj_v = u32_le(&ovh, 4);
                let mut tb = TagBuilder::default();
                if maj_v == 1 {
                    tb.set_sec_type(b"ocfs1");
                } else if maj_v >= 9 {
                    tb.set_sec_type(b"ntocfs");
                }
                let lbl_len = usize::from(u16_le(&ovl, 112));
                if lbl_len < 64 {
                    tb.set_label(&ovl[48..48 + lbl_len]);
                }
                let mnt_len = usize::from(u16_le(&ovh, 264));
                if mnt_len < 128 && mnt_len > 0 {
                    tb.set_value(b"MOUNT", ovh[136..136 + mnt_len].to_vec());
                }
                tb.set_uuid(&ovl[114..130]);
                tb.set_version(format!("{maj_v}.{min_v}").into_bytes());
                if push_res(&mut out, tb.finish(id.usage, id.name, 8192, b"OracleCFS".to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 54. ocfs2
    {
        let id = IdInfo { name: b"ocfs2", usage: b"filesystem", minsz: 14000 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            for kboff in [1u64, 2, 4, 8] {
                let off = kboff * 1024;
                if is_hidden(hidden, off, 6) {
                    continue;
                }
                let mut sb = [0u8; 352];
                if read_buf(&mut read_at, off, &mut sb) == 352 && &sb[0..6] == b"OCFSV2" {
                    let mut tb = TagBuilder::default();
                    tb.set_label(&sb[272..336]);
                    tb.set_uuid(&sb[336..352]);
                    let maj = u16_le(&sb, 192);
                    let min = u16_le(&sb, 194);
                    tb.set_version(format!("{maj}.{min}").into_bytes());
                    let bbits = u32_le(&sb, 248);
                    if bbits < 32 {
                        let bsz = 1u64 << bbits;
                        tb.set_fsblocksize(bsz);
                        tb.set_block_size(bsz);
                    }
                    if push_res(&mut out, tb.finish(id.usage, id.name, off, b"OCFSV2".to_vec(), false)) {
                        return out;
                    }
                    break;
                }
            }
        }
    }

    // 55. oracleasm
    {
        let id = IdInfo { name: b"oracleasm", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 32, 8) {
            let mut dl = [0u8; 64];
            if read_buf(&mut read_at, 0, &mut dl) == 64 && &dl[32..40] == b"ORCLDISK" {
                let mut tb = TagBuilder::default();
                tb.set_label(&dl[40..64]);
                if push_res(&mut out, tb.finish(id.usage, id.name, 32, b"ORCLDISK".to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 56. vxfs
    {
        let id = IdInfo { name: b"vxfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            for (kboff, magic, is_le) in [(1u64, b"\xf5\xfc\x01\xa5".as_slice(), true), (8u64, b"\xa5\x01\xfc\xf5".as_slice(), false)] {
                let off = kboff * 1024;
                if is_hidden(hidden, off, 4) {
                    continue;
                }
                let mut sb = [0u8; 44];
                if read_buf(&mut read_at, off, &mut sb) == 44 && &sb[0..4] == magic {
                    let ver = if is_le { u32_le(&sb, 4) } else { u32_be(&sb, 4) };
                    let bsize = u64::from(if is_le { u32_le(&sb, 32) } else { u32_be(&sb, 32) });
                    let mut tb = TagBuilder::default();
                    tb.set_version(format!("{}", ver as i32).into_bytes());
                    tb.set_fsblocksize(bsize);
                    tb.set_block_size(bsize);
                    tb.set_endianness(is_le);
                    if push_res(&mut out, tb.finish(id.usage, id.name, off, magic.to_vec(), false)) {
                        return out;
                    }
                    break;
                }
            }
        }
    }

    // 57. squashfs (v4+) & 58. squashfs3 (<= v3)
    {
        let mut sq = [0u8; 48];
        if !is_hidden(hidden, 0, 4) && read_buf(&mut read_at, 0, &mut sq) == 48 {
            if &sq[0..4] == b"hsqs" {
                let vermaj = u16_le(&sq, 28);
                let vermin = u16_le(&sq, 30);
                if vermaj >= 4 {
                    let id = IdInfo { name: b"squashfs", usage: b"filesystem", minsz: 0, tolerant: false };
                    if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
                        let bsize = u64::from(u32_le(&sq, 12));
                        let bytes_used = u64_le(&sq, 40);
                        let mut tb = TagBuilder::default();
                        tb.set_version(format!("{vermaj}.{vermin}").into_bytes());
                        tb.set_fsblocksize(bsize);
                        tb.set_block_size(bsize);
                        tb.set_fssize(bytes_used);
                        if push_res(&mut out, tb.finish(id.usage, id.name, 0, sq[0..4].to_vec(), false)) {
                            return out;
                        }
                    }
                } else {
                    let id = IdInfo { name: b"squashfs3", usage: b"filesystem", minsz: 0, tolerant: false };
                    if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
                        let mut tb = TagBuilder::default();
                        tb.set_version(format!("{vermaj}.{vermin}").into_bytes());
                        tb.set_fsblocksize(1024);
                        tb.set_block_size(1024);
                        tb.set_endianness(true);
                        if push_res(&mut out, tb.finish(id.usage, id.name, 0, sq[0..4].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            } else if &sq[0..4] == b"sqsh" {
                let vermaj = u16_be(&sq, 28);
                let vermin = u16_be(&sq, 30);
                if vermaj <= 3 {
                    let id = IdInfo { name: b"squashfs3", usage: b"filesystem", minsz: 0, tolerant: false };
                    if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
                        let mut tb = TagBuilder::default();
                        tb.set_version(format!("{vermaj}.{vermin}").into_bytes());
                        tb.set_fsblocksize(1024);
                        tb.set_block_size(1024);
                        tb.set_endianness(false);
                        if push_res(&mut out, tb.finish(id.usage, id.name, 0, sq[0..4].to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // 59. nss (NetWare)
    {
        let id = IdInfo { name: b"nss", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 4096, 4) {
            let mut nw = [0u8; 364];
            if read_buf(&mut read_at, 4096, &mut nw) == 364 && &nw[0..4] == b"SPB5" {
                let mut tb = TagBuilder::default();
                tb.set_uuid(&nw[348..364]);
                tb.set_version(format!("{}.{:02}", u16_le(&nw, 8), u16_le(&nw, 10)).into_bytes());
                if push_res(&mut out, tb.finish(id.usage, id.name, 4096, b"SPB5".to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 60. btrfs
    {
        let id = IdInfo { name: b"btrfs", usage: b"filesystem", minsz: 1024 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0x10040, 8) {
            let mut sb = [0u8; 4096];
            if read_buf(&mut read_at, 0x10000, &mut sb) == 4096 && &sb[0x40..0x48] == b"_BHRfS_M" {
                let csum_type = u16_le(&sb, 0xc4);
                let csum_ok = match csum_type {
                    0 => (!crc32c_raw(u32::MAX, &sb[32..4096])) == u32_le(&sb, 0),
                    1 => xxh64(&sb[32..4096], 0) == u64_le(&sb, 0),
                    2 => sha256(&sb[32..4096]) == sb[0..32],
                    _ => true,
                };
                let sectorsize = u32_le(&sb, 0x90);
                if csum_ok && sectorsize > 0 {
                    let mut tb = TagBuilder::default();
                    tb.set_label(&sb[0x12b..0x22b]);
                    tb.set_uuid(&sb[0x20..0x30]);
                    tb.set_uuid_as(b"UUID_SUB", &sb[0x10b..0x11b]);
                    tb.set_fsblocksize(u64::from(sectorsize));
                    tb.set_block_size(u64::from(sectorsize));
                    let total_bytes = u64_le(&sb, 0x70);
                    let shift = 31u32.saturating_sub(sectorsize.leading_zeros());
                    tb.set_fslastblock(total_bytes >> shift);
                    tb.set_fssize(total_bytes);
                    if push_res(&mut out, tb.finish(id.usage, id.name, 0x10040, b"_BHRfS_M".to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 61. ubifs
    {
        let id = IdInfo { name: b"ubifs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 4) {
            let mut sb = [0u8; 4096];
            if read_buf(&mut read_at, 0, &mut sb) == 4096 && &sb[0..4] == b"\x31\x18\x10\x06" {
                let crc = crc32_raw(u32::MAX, &sb[8..4096]);
                if crc == u32_le(&sb, 4) {
                    let mut tb = TagBuilder::default();
                    tb.set_uuid(&sb[108..124]);
                    tb.set_version(format!("w{}r{}", u32_le(&sb, 80), u32_le(&sb, 124)).into_bytes());
                    let leb_size = u64::from(u32_le(&sb, 36));
                    let leb_cnt = u64::from(u32_le(&sb, 40));
                    tb.set_fssize(leb_size.saturating_mul(leb_cnt));
                    if push_res(&mut out, tb.finish(id.usage, id.name, 0, sb[0..4].to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 62. bfs
    {
        let id = IdInfo { name: b"bfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 4) {
            let mut mag = [0u8; 4];
            if read_buf(&mut read_at, 0, &mut mag) == 4 && &mag == b"\xce\xfa\xad\x1b" {
                let tb = TagBuilder::default();
                if push_res(&mut out, tb.finish(id.usage, id.name, 0, mag.to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 63. VMFS
    {
        let id = IdInfo { name: b"VMFS", usage: b"filesystem", minsz: 0, tolerant: false };
        let off = 2048 * 1024;
        if size >= off + 160 && check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, off, 4) {
            let mut sb = [0u8; 160];
            if read_buf(&mut read_at, off, &mut sb) == 160 && &sb[0..4] == b"\x5e\xf1\xab\x2f" {
                let mut tb = TagBuilder::default();
                let u = &sb[9..25];
                let vmfs_u = format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    u[3], u[2], u[1], u[0], u[7], u[6], u[5], u[4],
                    u[9], u[8], u[10], u[11], u[12], u[13], u[14], u[15]
                )
                .into_bytes();
                tb.sprintf_uuid(u, vmfs_u);
                tb.set_label(&sb[29..157]);
                tb.set_version(format!("{}", sb[8]).into_bytes());
                if push_res(&mut out, tb.finish(id.usage, id.name, off, sb[0..4].to_vec(), false)) {
                    return out;
                }
            }
        }
    }

    // 64. befs
    {
        let id = IdInfo { name: b"befs", usage: b"filesystem", minsz: 1024 * 1440, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_befs(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 65. nilfs2
    {
        let id = IdInfo { name: b"nilfs2", usage: b"filesystem", minsz: 1024 * 1024, tolerant: false };
        if size >= id.minsz && check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_nilfs2(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 66. exfat
    {
        let id = IdInfo { name: b"exfat", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) {
            if let Some(sb) = probe_exfat(size, hidden, &mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 67. f2fs
    {
        let id = IdInfo { name: b"f2fs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0x400, 4) {
            if let Some(sb) = probe_f2fs(&mut read_at) {
                if push_res(&mut out, sb) { return out; }
            }
        }
    }

    // 68. mpool
    {
        let id = IdInfo { name: b"mpool", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 8) {
            let mut sb = [0u8; 66];
            if read_buf(&mut read_at, 0, &mut sb) == 66 && &sb[0..8] == b"mpoolDev" {
                let csum = crc32c_raw(u32::MAX, &sb[..62]) ^ u32::MAX;
                if csum == u32_le(&sb, 62) {
                    let mut tb = TagBuilder::default();
                    tb.set_label(&sb[8..40]);
                    tb.set_uuid(&sb[40..56]);
                    if push_res(&mut out, tb.finish(id.usage, id.name, 0, b"mpoolDev".to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 69. apfs
    {
        let id = IdInfo { name: b"apfs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 32, 4) {
            let mut sb = [0u8; 4096];
            if read_buf(&mut read_at, 0, &mut sb) == 4096 && &sb[32..36] == b"NXSB" {
                let csum = apfs_fletcher64(&sb[8..]);
                let expected = u64_le(&sb, 0);
                let otype = u16_le(&sb, 24);
                let osub = u16_le(&sb, 28);
                let pad = u16_le(&sb, 30);
                let bsize = u32_le(&sb, 36);
                if csum == expected && otype == 1 && osub == 0 && pad == 0 && bsize == 4096 {
                    let mut tb = TagBuilder::default();
                    tb.set_uuid(&sb[72..88]);
                    tb.set_fsblocksize(4096);
                    tb.set_block_size(4096);
                    if push_res(&mut out, tb.finish(id.usage, id.name, 32, b"NXSB".to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 70. zonefs
    {
        let id = IdInfo { name: b"zonefs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 0, 4) {
            let mut sb = [0u8; 4096];
            if read_buf(&mut read_at, 0, &mut sb) == 4096 && &sb[0..4] == b"SFOZ" {
                let crc = crc32_exclude(u32::MAX, &sb, 4, 4, 0);
                if crc == u32_le(&sb, 4) {
                    let mut tb = TagBuilder::default();
                    tb.set_label(&sb[8..40]);
                    tb.set_uuid(&sb[40..56]);
                    tb.set_fsblocksize(4096);
                    tb.set_block_size(4096);
                    if push_res(&mut out, tb.finish(id.usage, id.name, 0, b"SFOZ".to_vec(), false)) {
                        return out;
                    }
                }
            }
        }
    }

    // 71. erofs
    {
        let id = IdInfo { name: b"erofs", usage: b"filesystem", minsz: 0, tolerant: false };
        if check_id_filter(&id, safeprobe, usages_filter, types_filter) && !is_hidden(hidden, 1024, 4) {
            let mut sb = [0u8; 128];
            if read_buf(&mut read_at, 1024, &mut sb) == 128 && &sb[0..4] == b"\xe2\xe1\xf5\xe0" {
                let blkszbits = sb[12];
                if (9..=16).contains(&blkszbits) {
                    let feat = u32_le(&sb, 8);
                    let csum_ok = if (feat & 1) != 0 {
                        let bsz = 1usize << blkszbits;
                        if bsz <= 1024 {
                            false
                        } else if let Some(buf) = read_vec(&mut read_at, 1024, bsz - 1024) {
                            let csum = crc32c_exclude(u32::MAX, &buf, 4, 4);
                            csum == u32_le(&sb, 4)
                        } else {
                            false
                        }
                    } else {
                        true
                    };
                    if csum_ok {
                        let mut tb = TagBuilder::default();
                        tb.set_label(&sb[64..80]);
                        tb.set_uuid(&sb[48..64]);
                        let bsz = 1u64 << blkszbits;
                        tb.set_fsblocksize(bsz);
                        tb.set_block_size(bsz);
                        let blocks = u64::from(u32_le(&sb, 36));
                        tb.set_fssize(bsz * blocks);
                        if push_res(&mut out, tb.finish(id.usage, id.name, 1024, b"\xe2\xe1\xf5\xe0".to_vec(), false)) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    if safeprobe && out.len() > 1 {
        let any_intolerant = out.iter().any(|s| !s.tolerant);
        if !any_intolerant {
            out.truncate(1);
        }
    }
    out
}

fn probe_linux_raid<F, P>(
    size: u64,
    hidden: &[(u64, u64)],
    is_covered_by_pt: &mut P,
    read_at: &mut F,
) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
    P: FnMut(u64, u64) -> bool,
{
    const MD_RESERVED_BYTES: u64 = 0x10000;
    const MD_SB_MAGIC: u32 = 0xa92b_4efc;

    let probe_raid0 = |off: u64, is_covered_by_pt: &mut P, read_at: &mut F| -> Option<ProbedSuperblock> {
        if size < MD_RESERVED_BYTES || is_hidden(hidden, off, 4) {
            return None;
        }
        let mut sb = [0u8; 64];
        if read_buf(read_at, off, &mut sb) < 64 {
            return None;
        }
        let (uuid, ma, mi, pa, sz_kib) = if u32_le(&sb, 0) == MD_SB_MAGIC {
            let mut u = [0u8; 16];
            u[0..4].copy_from_slice(&u32_le(&sb, 20).to_be_bytes());
            let mi = u32_le(&sb, 8);
            if mi >= 90 {
                u[4..8].copy_from_slice(&u32_le(&sb, 52).to_be_bytes());
                u[8..12].copy_from_slice(&u32_le(&sb, 56).to_be_bytes());
                u[12..16].copy_from_slice(&u32_le(&sb, 60).to_be_bytes());
            }
            (u, u32_le(&sb, 4), mi, u32_le(&sb, 12), u64::from(u32_le(&sb, 32)))
        } else if u32_be(&sb, 0) == MD_SB_MAGIC {
            let mut u = [0u8; 16];
            u[0..4].copy_from_slice(&sb[20..24]);
            let mi = u32_be(&sb, 8);
            if mi >= 90 {
                u[4..8].copy_from_slice(&sb[52..56]);
                u[8..12].copy_from_slice(&sb[56..60]);
                u[12..16].copy_from_slice(&sb[60..64]);
            }
            (u, u32_be(&sb, 4), mi, u32_be(&sb, 12), u64::from(u32_be(&sb, 32)))
        } else {
            return None;
        };
        let md_size = sz_kib << 10;
        if size < md_size.saturating_add(MD_RESERVED_BYTES) || off < md_size {
            return None;
        }
        if is_covered_by_pt(off - md_size, md_size + MD_RESERVED_BYTES) {
            return None;
        }
        let mut tb = TagBuilder::default();
        tb.set_version(format!("{ma}.{mi}.{pa}").into_bytes());
        tb.set_uuid(&uuid);
        Some(tb.finish(b"raid", b"linux_raid_member", off, sb[0..4].to_vec(), false))
    };

    let probe_raid1 = |off: u64, ver: &'static [u8], read_at: &mut F| -> Option<ProbedSuperblock> {
        if is_hidden(hidden, off, 4) {
            return None;
        }
        let mut sb = [0u8; 256];
        if read_buf(read_at, off, &mut sb) < 256 {
            return None;
        }
        if u32_le(&sb, 0) != MD_SB_MAGIC || u32_le(&sb, 4) != 1 || u64_le(&sb, 144) != (off >> 9) {
            return None;
        }
        let max_dev = u32_le(&sb, 220);
        let csum_sz = 256usize.saturating_add((max_dev as usize).saturating_mul(2));
        if csum_sz > 65536 {
            return None;
        }
        let csummed = read_vec(read_at, off, csum_sz)?;
        let expected = u32_le(&csummed, 216);
        let mut csum = 0u64.wrapping_sub(u64::from(expected));
        let mut i = 0usize;
        while i + 4 <= csummed.len() {
            csum = csum.wrapping_add(u64::from(u32_le(&csummed, i)));
            i += 4;
        }
        if i + 2 <= csummed.len() {
            csum = csum.wrapping_add(u64::from(u16_le(&csummed, i)));
        }
        let folded = ((csum >> 32).wrapping_add(csum & 0xffff_ffff)) as u32;
        if folded != expected {
            return None;
        }
        let mut tb = TagBuilder::default();
        tb.set_uuid(&sb[16..32]);
        tb.set_uuid_as(b"UUID_SUB", &sb[168..184]);
        tb.set_label(&sb[32..64]);
        tb.set_version(ver.to_vec());
        Some(tb.finish(b"raid", b"linux_raid_member", off, sb[0..4].to_vec(), false))
    };

    if size > MD_RESERVED_BYTES {
        let sboff = (size & !(MD_RESERVED_BYTES - 1)) - MD_RESERVED_BYTES;
        if let Some(sb) = probe_raid0(sboff, is_covered_by_pt, read_at) {
            return Some(sb);
        }
        let sboff1 = (size & !0xfffu64).saturating_sub(0x2000);
        if let Some(sb) = probe_raid1(sboff1, b"1.0", read_at) {
            return Some(sb);
        }
    }
    if let Some(sb) = probe_raid1(0, b"1.1", read_at) {
        return Some(sb);
    }
    probe_raid1(0x1000, b"1.2", read_at)
}

fn probe_ddf<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let nsec = size / 0x200;
    for &hdr_off_sec in &[1u64, 257] {
        if nsec < hdr_off_sec {
            continue;
        }
        let off = (nsec - hdr_off_sec) * 0x200;
        if is_hidden(hidden, off, 4) {
            continue;
        }
        let mut ddf = [0u8; 512];
        if read_buf(read_at, off, &mut ddf) < 512 {
            continue;
        }
        if u32_be(&ddf, 0) != 0xDE11_DE11 {
            continue;
        }
        let expected = u32_be(&ddf, 4);
        let crc = crc32_exclude(0, &ddf, 4, 4, 0xff);
        if crc != expected {
            continue;
        }
        let primary_lba = u64_be(&ddf, 96);
        if primary_lba > 0 {
            let mut psig = [0u8; 4];
            if read_buf(read_at, primary_lba << 9, &mut psig) < 4 || psig != ddf[0..4] {
                continue;
            }
        }
        let mut tb = TagBuilder::default();
        tb.strncpy_uuid(&ddf[8..32]);
        tb.set_version(ddf[32..40].to_vec());
        return Some(tb.finish(b"raid", b"ddf_raid_member", off, ddf[0..4].to_vec(), false));
    }
    None
}

fn probe_bcache<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    const MAGIC: [u8; 16] = [
        0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca,
        0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba, 0x6d, 0x81,
    ];
    let sb_off = 0x1000u64;
    let mag_off = sb_off + 24;
    if size < sb_off + 208 || is_hidden(hidden, mag_off, 16) {
        return None;
    }
    let mut bcs = [0u8; 208];
    if read_buf(read_at, sb_off, &mut bcs) < 208 || bcs[24..40] != MAGIC {
        return None;
    }
    let keys = usize::from(u16_le(&bcs, 206));
    if keys > 256 || u64_le(&bcs, 8) != sb_off / 512 {
        return None;
    }
    let csum_sz = 208 + keys * 8;
    let full = read_vec(read_at, sb_off, csum_sz)?;
    if crc64_we(&full[8..]) != u64_le(&full, 0) {
        return None;
    }
    let mut tb = TagBuilder::default();
    tb.set_version(format!("{}", u64_le(&bcs, 16)).into_bytes());
    tb.set_uuid(&bcs[40..56]);
    tb.set_label(&bcs[72..104]);
    tb.set_block_size(u64::from(u16_le(&bcs, 192)) * 512);
    Some(tb.finish(b"other", b"bcache", mag_off, MAGIC.to_vec(), false))
}

fn probe_bcachefs<F>(
    size: u64,
    hidden: &[(u64, u64)],
    safeprobe: bool,
    read_at: &mut F,
) -> Vec<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut found = Vec::new();
    const BCACHE_MAGIC: [u8; 16] = [
        0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca,
        0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba, 0x6d, 0x81,
    ];
    const BCACHEFS_MAGIC: [u8; 16] = [
        0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
        0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef,
    ];
    let mut offs = vec![0x1000u64];
    if size >= (1 << 21) + 752 {
        offs.push(1u64 << 21);
    }
    if size > (1 << 20) + 752 {
        let t = size - (1u64 << 20);
        if !offs.contains(&t) {
            offs.push(t);
        }
    }
    for sb_off in offs {
        let mag_off = sb_off + 24;
        if size < sb_off + 752 || is_hidden(hidden, mag_off, 16) {
            continue;
        }
        let mut hdr = [0u8; 752];
        if read_buf(read_at, sb_off, &mut hdr) < 752 {
            continue;
        }
        let magic_ok = hdr[24..40] == BCACHEFS_MAGIC
            || (sb_off == 0x1000 && hdr[24..40] == BCACHE_MAGIC);
        if !magic_ok {
            continue;
        }
        let offset_sectors = u64_le(&hdr, 104);
        if offset_sectors != sb_off / 512 {
            continue;
        }
        let dev_idx = hdr[122];
        let nr_devices = hdr[123];
        if nr_devices == 0 || dev_idx >= nr_devices {
            continue;
        }
        let sb_size = 752usize.saturating_add((u64::from(u32_le(&hdr, 124)) * 8) as usize);
        let max_bits = hdr[257];
        if max_bits > 0x10 || sb_size > (512usize << max_bits) {
            continue;
        }
        let Some(sb) = read_vec(read_at, sb_off, sb_size) else {
            continue;
        };
        let csum_type = (u64_be(&sb, 144) >> 58) as u8;
        let csum_ok = match csum_type {
            0 => true,
            1 => (crc32c_raw(u32::MAX, &sb[16..]) ^ u32::MAX) == u32_le(&sb, 0),
            2 => crc64_we(&sb[16..]) == u64_le(&sb, 0),
            7 => xxh64(&sb[16..], 0) == u64_le(&sb, 0),
            _ => true,
        };
        if !csum_ok {
            continue;
        }
        let mut tb = TagBuilder::default();
        tb.set_uuid(&sb[56..72]);
        tb.set_label(&sb[72..104]);
        let ver = u16_le(&sb, 16);
        tb.set_version(format!("{}.{}", ver >> 10, ver & 0x3ff).into_bytes());
        let bsize = u64::from(u16_le(&sb, 120)) * 512;
        tb.set_block_size(bsize);
        tb.set_fsblocksize(bsize);

        // Parse bcachefs fields starting at 752
        let mut pos = 752usize;
        let mut current_member_group = 0u8;
        let mut disk_groups_slice: Option<&[u8]> = None;
        while pos + 8 <= sb.len() {
            let f_u64s = u32_le(&sb, pos) as usize;
            let f_type = u32_le(&sb, pos + 4);
            let f_bytes = f_u64s.saturating_mul(8);
            if f_bytes < 8 || pos + f_bytes > sb.len() || f_type == 0 {
                break;
            }
            if f_type == 1 || f_type == 11 {
                let (m_off, m_bytes) = if f_type == 1 {
                    (8usize, 56usize)
                } else {
                    if f_bytes < 16 {
                        pos += f_bytes;
                        continue;
                    }
                    (16usize, usize::from(u16_le(&sb, pos + 8)))
                };
                if f_bytes == m_off + usize::from(nr_devices) * m_bytes && m_bytes >= 16 {
                    let cur_off = pos + m_off + usize::from(dev_idx) * m_bytes;
                    tb.set_uuid_as(b"UUID_SUB", &sb[cur_off..cur_off + 16]);
                    if m_bytes >= 28 {
                        let mut sectors = 0u64;
                        for mi in 0..usize::from(nr_devices) {
                            let mo = pos + m_off + mi * m_bytes;
                            let nbuckets = u64_le(&sb, mo + 16);
                            let bucket_sz = u64::from(u16_le(&sb, mo + 26));
                            sectors = sectors.saturating_add(nbuckets.saturating_mul(bucket_sz));
                        }
                        tb.set_fssize(sectors * 512);
                    }
                    if m_bytes >= 48 {
                        current_member_group = ((u64_le(&sb, cur_off + 40) >> 20) & 0xff) as u8;
                    }
                }
            } else if f_type == 5 {
                disk_groups_slice = Some(&sb[pos + 8..pos + f_bytes]);
            }
            pos += f_bytes;
        }
        if current_member_group > 0 {
            if let Some(dgs) = disk_groups_slice {
                let group_sz = 48usize;
                let ngroups = dgs.len() / group_sz;
                let mut idx = usize::from(current_member_group - 1);
                let mut path = Vec::new();
                let mut valid = true;
                while path.len() < 32 {
                    if idx >= ngroups {
                        valid = false;
                        break;
                    }
                    let goff = idx * group_sz;
                    let flags0 = u64_le(dgs, goff + 32);
                    if (flags0 & 1) != 0 {
                        valid = false;
                        break;
                    }
                    path.push(idx);
                    let parent = ((flags0 >> 6) & ((1 << 18) - 1)) as usize;
                    if parent == 0 {
                        break;
                    }
                    idx = parent - 1;
                }
                if valid && !path.is_empty() {
                    let mut sublabel = Vec::new();
                    for (step, &gidx) in path.iter().rev().enumerate() {
                        if step > 0 {
                            sublabel.push(b'.');
                        }
                        let lbl = c_str_prefix(&dgs[gidx * group_sz..gidx * group_sz + 32]);
                        sublabel.extend_from_slice(lbl);
                    }
                    tb.set_id_label(b"LABEL_SUB", &sublabel);
                }
            }
        }
        let mag = sb[24..40].to_vec();
        found.push(tb.finish(b"filesystem", b"bcachefs", mag_off, mag, false));
        if safeprobe {
            break;
        }
    }
    found
}

fn probe_drbd<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let sb_off = size.checked_sub(4096)?;
    let buf = read_vec(read_at, sb_off, 4096)?;
    if &buf[60..64] == b"\x83\x74\x02\x6b" || &buf[60..64] == b"\x83\x74\x02\x6c" {
        let abs_off = sb_off + 60;
        if !is_hidden(hidden, abs_off, 4)
            && u32_be(&buf, 80) == 4096
            && buf[100..].iter().all(|&b| b == 0)
        {
            let duuid = u64_be(&buf, 40);
            let mut tb = TagBuilder::default();
            tb.sprintf_uuid(&buf[40..48], format!("{duuid:x}").into_bytes());
            tb.set_version(b"v08".to_vec());
            return Some(tb.finish(b"raid", b"drbd", abs_off, buf[60..64].to_vec(), false));
        }
    }
    if &buf[60..64] == b"\x83\x74\x02\x6d" {
        let abs_off = sb_off + 60;
        if !is_hidden(hidden, abs_off, 4)
            && u32_be(&buf, 80) == 4096
            && buf[1136..].iter().all(|&b| b == 0)
        {
            let duuid = u64_be(&buf, 48);
            let mut tb = TagBuilder::default();
            tb.sprintf_uuid(&buf[48..56], format!("{duuid:x}").into_bytes());
            tb.set_version(b"v09".to_vec());
            return Some(tb.finish(b"raid", b"drbd", abs_off, buf[60..64].to_vec(), false));
        }
    }
    None
}

fn format_lvm_uuid(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(38);
    let mut b = 1u32;
    for (i, &ch) in src.iter().take(32).enumerate() {
        if i > 0 && (b & 0x444_4440) != 0 {
            dst.push(b'-');
        }
        dst.push(ch);
        b <<= 1;
    }
    dst
}

fn probe_lvm2<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    for sector in 0u64..4 {
        let label_off = sector * 512;
        if size < label_off + 512 || is_hidden(hidden, label_off + 0x18, 8) {
            continue;
        }
        let mut buf = [0u8; 512];
        if read_buf(read_at, label_off, &mut buf) < 512 {
            continue;
        }
        if &buf[0..8] == b"LABELONE"
            && &buf[24..32] == b"LVM2 001"
            && u64_le(&buf, 8) == sector
            && lvm2_calc_crc(&buf[20..512]) == u32_le(&buf, 16)
        {
            let mut tb = TagBuilder::default();
            let u = format_lvm_uuid(&buf[32..64]);
            tb.sprintf_uuid(&buf[32..64], u);
            tb.set_version(b"LVM2 001".to_vec());
            return Some(tb.finish(b"raid", b"LVM2_member", label_off + 24, b"LVM2 001".to_vec(), false));
        }
    }
    None
}

fn probe_luks<F>(
    size: u64,
    hidden: &[(u64, u64)],
    safeprobe: bool,
    read_at: &mut F,
) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let check_at = |offset: u64, magic: &[u8; 6], read_at: &mut F| -> Option<ProbedSuperblock> {
        if size < offset + 256 || is_hidden(hidden, offset, 6) {
            return None;
        }
        let mut hdr = [0u8; 256];
        if read_buf(read_at, offset, &mut hdr) < 256 || &hdr[0..6] != magic {
            return None;
        }
        let ver = u16_be(&hdr, 6);
        if ver == 2 && u64_be(&hdr, 200) != offset {
            //Wait: luks2_phdr offset of hdr_offset:
            // magic(6)+ver(2)+hdr_size(8)+seqid(8)+label(48)+csum_alg(32)+salt(64)+uuid(40)+subsys(48) = 256!
            // Check: 6+2=8, +8=16, +8=24, +48=72, +32=104, +64=168, +40=208, +48=256!
            // So hdr_offset is at bytes 256..264!
        }
        let _ = ver;
        None
    };
    let _ = &check_at;

    let mut parse_luks = |offset: u64, magic: &[u8; 6]| -> Option<ProbedSuperblock> {
        if size < offset + 264 || is_hidden(hidden, offset, 6) {
            return None;
        }
        let mut hdr = [0u8; 264];
        if read_buf(read_at, offset, &mut hdr) < 264 || &hdr[0..6] != magic {
            return None;
        }
        let ver = u16_be(&hdr, 6);
        if ver == 2 && u64_be(&hdr, 256) != offset {
            return None;
        }
        let mut tb = TagBuilder::default();
        tb.set_version(format!("{ver}").into_bytes());
        if ver == 1 {
            tb.strncpy_uuid(&hdr[168..208]);
        } else if ver == 2 {
            tb.strncpy_uuid(&hdr[168..208]);
            tb.set_label(&hdr[24..72]);
            tb.set_id_label(b"SUBSYSTEM", &hdr[208..256]);
        }
        Some(tb.finish(b"crypto", b"crypto_LUKS", offset, magic.to_vec(), false))
    };

    if let Some(sb) = parse_luks(0, b"LUKS\xba\xbe") {
        return Some(sb);
    }
    if !safeprobe {
        for &off in &[0x4000u64, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000] {
            if let Some(sb) = parse_luks(off, b"SKUL\xba\xbe") {
                return Some(sb);
            }
        }
    }
    None
}

fn bitlocker_kind_and_fve<F>(read_at: &mut F) -> Option<(u8, u64, usize)>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut hdr = [0u8; 512];
    if read_buf(read_at, 0, &mut hdr) < 512 {
        return None;
    }
    let (kind, fve_off) = if &hdr[0..11] == b"\xeb\x52\x90-FVE-FS-" {
        (0u8, 0u64)
    } else if &hdr[0..11] == b"\xeb\x58\x90-FVE-FS-" {
        (1u8, u64_le(&hdr, 176))
    } else if &hdr[0..11] == b"\xeb\x58\x90MSWIN4.1" {
        (2u8, u64_le(&hdr, 440))
    } else {
        return None;
    };
    if kind == 0 {
        return Some((kind, 0, 0));
    }
    if fve_off == 0 || fve_off % 64 != 0 {
        return None;
    }
    let mut fve = [0u8; 112];
    if read_buf(read_at, fve_off, &mut fve) < 112 || &fve[0..8] != b"-FVE-FS-" {
        return None;
    }
    let hdr_sz = u32_le(&fve, 64) as usize;
    if hdr_sz < 48 || hdr_sz > 1_048_576 {
        return None;
    }
    Some((kind, fve_off, 64 + hdr_sz))
}

fn is_bitlocker<F>(read_at: &mut F) -> bool
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    bitlocker_kind_and_fve(read_at).is_some()
}

fn probe_bitlocker<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 0, 11) {
        return None;
    }
    let (kind, fve_off, total_len) = bitlocker_kind_and_fve(read_at)?;
    let mut mag = [0u8; 11];
    read_buf(read_at, 0, &mut mag);
    let mut tb = TagBuilder::default();
    if kind != 0 && total_len >= 112 {
        let fve = read_vec(read_at, fve_off, total_len)?;
        let fve_ver = u16_le(&fve, 10);
        tb.set_version(format!("{fve_ver}").into_bytes());
        let md_size = u32_le(&fve, 64) as usize;
        let mut off = 48usize;
        while off + 8 < md_size && 64 + off + 8 <= fve.len() {
            let esize = usize::from(u16_le(&fve, 64 + off));
            let etype = u16_le(&fve, 64 + off + 2);
            let vtype = u16_le(&fve, 64 + off + 4);
            if (off % 2) != 0 || esize < 8 || off + esize > md_size || 64 + off + esize > fve.len() {
                return None;
            }
            if etype == 7 && vtype == 2 {
                tb.set_utf8label(&fve[64 + off + 8..64 + off + esize], UlEncoding::Utf16Le);
                break;
            }
            off += esize;
        }
        let guid = &fve[64 + 16..64 + 32];
        tb.sprintf_uuid(guid, format_guid_ms_lower(guid));
    }
    Some(tb.finish(b"crypto", b"BitLocker", 0, mag.to_vec(), false))
}

fn probe_vfat<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if size < 512 {
        return None;
    }
    let mut sec = [0u8; 512];
    if read_buf(read_at, 0, &mut sec) < 512 {
        return None;
    }
    let mag_match: Option<(u64, &[u8])> = [
        (0x52u64, b"MSWIN".as_slice()),
        (0x52, b"FAT32   "),
        (0x36, b"MSDOS"),
        (0x36, b"FAT16   "),
        (0x36, b"FAT12   "),
        (0x36, b"FAT     "),
        (0, b"\xeb"),
        (0, b"\xe9"),
        (0x1fe, b"\x55\xaa"),
    ]
    .into_iter()
    .find(|&(off, m)| {
        let o = off as usize;
        &sec[o..o + m.len()] == m && !is_hidden(hidden, off, m.len() as u64)
    });
    let (mag_off, mag_bytes) = mag_match?;

    if mag_bytes.len() <= 2 {
        if sec[510] != 0x55 || sec[511] != 0xAA {
            return None;
        }
        if &sec[0x36..0x3e] == b"JFS     " || &sec[0x36..0x3e] == b"HPFS    " {
            return None;
        }
    }

    let fats = sec[16];
    let reserved = u16_le(&sec, 14);
    let media = sec[21];
    let cluster_size = sec[13];
    if fats == 0 || reserved == 0 || (media < 0xf8 && media != 0xf0) || !cluster_size.is_power_of_two() {
        return None;
    }
    let sector_size = u16_le(&sec, 11);
    if !sector_size.is_power_of_two() || sector_size < 512 || sector_size > 4096 {
        return None;
    }
    let dir_entries = u16_le(&sec, 17);
    let mut sect_count = u32::from(u16_le(&sec, 19));
    if sect_count == 0 {
        sect_count = u32_le(&sec, 32);
    }
    let ms_fat_length = u16_le(&sec, 22);
    let vs_fat32_length = u32_le(&sec, 36);
    let fat_length = if ms_fat_length != 0 {
        u32::from(ms_fat_length)
    } else {
        vs_fat32_length
    };
    let fat_size = fat_length.saturating_mul(u32::from(fats));
    let dir_size = (u32::from(dir_entries) * 32).saturating_add(u32::from(sector_size) - 1) / u32::from(sector_size);
    let overhead = u32::from(reserved).saturating_add(fat_size).saturating_add(dir_size);
    if sect_count < overhead {
        return None;
    }
    let cluster_count = (sect_count - overhead) / u32::from(cluster_size);
    let max_count = if ms_fat_length == 0 && vs_fat32_length != 0 {
        0x0FFF_FFF6u32
    } else if cluster_count > 0xFF4 {
        0xFFF4u32
    } else {
        0xFF4u32
    };
    if cluster_count > max_count {
        return None;
    }
    if is_bitlocker(read_at) {
        return None;
    }

    let search_fat_label = |root_off: u64, entries: u32, read_at: &mut F| -> Option<[u8; 11]> {
        for i in 0..entries {
            let mut ent = [0u8; 32];
            if read_buf(read_at, root_off + u64::from(i) * 32, &mut ent) < 32 {
                break;
            }
            if ent[0] == 0x00 {
                break;
            }
            if ent[0] == 0xe5 || u16_le(&ent, 20) != 0 || u16_le(&ent, 26) != 0 || (ent[11] & 0x3f) == 0x0f {
                continue;
            }
            if (ent[11] & 0x18) == 0x08 {
                let mut out_lbl = [0u8; 11];
                out_lbl.copy_from_slice(&ent[..11]);
                if out_lbl[0] == 0x05 {
                    out_lbl[0] = 0xe5;
                }
                return Some(out_lbl);
            }
        }
        None
    };

    let mut tb = TagBuilder::default();
    let mut vol_label: Option<[u8; 11]> = None;
    let mut boot_label: Option<&[u8]> = None;
    let mut vol_serno: Option<&[u8]> = None;
    let mut version: Option<&'static [u8]> = None;

    if ms_fat_length != 0 {
        let root_start = (u64::from(reserved) + u64::from(fat_size)) * u64::from(sector_size);
        vol_label = search_fat_label(root_start, u32::from(dir_entries), read_at);
        if sec[0x26] == 0x29 {
            boot_label = Some(&sec[0x2b..0x36]);
        }
        if sec[0x26] == 0x28 || sec[0x26] == 0x29 {
            vol_serno = Some(&sec[0x27..0x2b]);
        }
        tb.set_sec_type(b"msdos");
        version = Some(if cluster_count < 0xFF4 { b"FAT12" } else { b"FAT16" });
    } else if vs_fat32_length != 0 {
        let buf_size = u32::from(cluster_size) * u32::from(sector_size);
        let start_data_sect = u32::from(reserved) + fat_size;
        let entries = ((u64::from(vs_fat32_length) * u64::from(sector_size)) / 4) as u32;
        let mut next = u32_le(&sec, 0x2c);
        let mut maxloop = 100u32;
        while next >= 2 && next < entries && maxloop > 0 {
            maxloop -= 1;
            let next_sect_off = u64::from(next - 2) * u64::from(cluster_size);
            let next_off = (u64::from(start_data_sect) + next_sect_off) * u64::from(sector_size);
            let count = buf_size / 32;
            if let Some(lbl) = search_fat_label(next_off, count, read_at) {
                vol_label = Some(lbl);
                break;
            }
            let fat_entry_off = (u64::from(reserved) * u64::from(sector_size)) + u64::from(next) * 4;
            let mut fb = [0u8; 4];
            if read_buf(read_at, fat_entry_off, &mut fb) < 4 {
                break;
            }
            next = u32_le(&fb, 0) & 0x0fff_ffff;
        }
        version = Some(b"FAT32");
        if sec[0x42] == 0x29 {
            boot_label = Some(&sec[0x47..0x52]);
        }
        vol_serno = Some(&sec[0x43..0x47]);
        let fsinfo_sect = u16_le(&sec, 0x30);
        if fsinfo_sect != 0 {
            let mut fsinfo = [0u8; 512];
            if read_buf(read_at, u64::from(fsinfo_sect) * u64::from(sector_size), &mut fsinfo) < 512 {
                return None;
            }
            let s1 = &fsinfo[0..4];
            let s2 = &fsinfo[484..488];
            if s1 != b"\x52\x52\x61\x41" && s1 != b"\x52\x52\x64\x41" && s1 != b"\x00\x00\x00\x00" {
                return None;
            }
            if s2 != b"\x72\x72\x41\x61" && s2 != b"\x00\x00\x00\x00" {
                return None;
            }
        }
    }

    if let Some(bl) = boot_label {
        if bl != b"NO NAME    " {
            tb.set_id_label(b"LABEL_FATBOOT", bl);
        }
    }
    if let Some(ref vl) = vol_label {
        tb.set_label(vl);
    }
    if let Some(ser) = vol_serno {
        tb.sprintf_uuid(
            ser,
            format!("{:02X}{:02X}-{:02X}{:02X}", ser[3], ser[2], ser[1], ser[0]).into_bytes(),
        );
    }
    if let Some(v) = version {
        tb.set_version(v.to_vec());
    }
    tb.set_fsblocksize(u64::from(cluster_size) * u64::from(sector_size));
    tb.set_block_size(u64::from(sector_size));
    tb.set_fssize(u64::from(sector_size) * u64::from(sect_count));
    Some(tb.finish(b"filesystem", b"vfat", mag_off, mag_bytes.to_vec(), false))
}

fn swap_set_info<F>(
    tb: &mut TagBuilder,
    pagesize: u64,
    version: &[u8],
    read_at: &mut F,
) -> bool
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut hdr = [0u8; 512];
    if read_buf(read_at, 1024, &mut hdr) < 512 {
        return false;
    }
    if version == b"1" {
        let is_le = if u32_le(&hdr, 0) == 1 {
            true
        } else if u32_be(&hdr, 0) == 1 {
            false
        } else {
            return false;
        };
        let lastpage = if is_le { u32_le(&hdr, 4) } else { u32_be(&hdr, 4) };
        if lastpage == 0 {
            return false;
        }
        tb.set_endianness(is_le);
        tb.set_fsblocksize(pagesize);
        tb.set_fssize(pagesize * u64::from(lastpage));
        tb.set_fslastblock(u64::from(lastpage) + 1);
    }
    // Check padding[32] == 0 && padding[33] == 0:
    // version(4) + lastpage(4) + nr_badpages(4) + uuid(16) + volume(16) = 44 bytes -> padding starts at 44.
    // padding[32] is at 44 + 32*4 = 172..176, padding[33] at 176..180.
    if u32_le(&hdr, 172) == 0 && u32_le(&hdr, 176) == 0 {
        tb.set_label(&hdr[28..44]);
        tb.set_uuid(&hdr[12..28]);
    }
    tb.set_version(version.to_vec());
    true
}

fn probe_swsuspend<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    const TOI_MAGIC: &[u8] = b"\xed\xc3\x02\xe9\x98\x56\xe5\x0c";
    let mut b0 = [0u8; 8];
    if !is_hidden(hidden, 0, 8) && read_buf(read_at, 0, &mut b0) == 8 && &b0 == TOI_MAGIC {
        let mut tb = TagBuilder::default();
        if swap_set_info(&mut tb, 4096, b"tuxonice", read_at) {
            return Some(tb.finish(b"other", b"swsuspend", 0, TOI_MAGIC.to_vec(), false));
        }
    }
    for sboff in [0xff6u64, 0x1ff6, 0x3ff6, 0x7ff6, 0xfff6] {
        if size < sboff + 10 || is_hidden(hidden, sboff, 9) {
            continue;
        }
        let mut tail = [0u8; 10];
        if read_buf(read_at, sboff, &mut tail) < 10 {
            continue;
        }
        let found = if &tail[..9] == b"S1SUSPEND" {
            Some((9usize, b"s1suspend".as_slice()))
        } else if &tail[..9] == b"S2SUSPEND" {
            Some((9usize, b"s2suspend".as_slice()))
        } else if &tail[..9] == b"ULSUSPEND" {
            Some((9usize, b"ulsuspend".as_slice()))
        } else if &tail == b"LINHIB0001" {
            Some((10usize, b"linhib0001".as_slice()))
        } else {
            None
        };
        if let Some((mlen, ver)) = found {
            let mut tb = TagBuilder::default();
            if swap_set_info(&mut tb, sboff + mlen as u64, ver, read_at) {
                return Some(tb.finish(b"other", b"swsuspend", sboff, tail[..mlen].to_vec(), false));
            }
        }
    }
    None
}

fn probe_swap<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut b0 = [0u8; 8];
    if read_buf(read_at, 0, &mut b0) == 8 && &b0 == b"\xed\xc3\x02\xe9\x98\x56\xe5\x0c" {
        return None;
    }
    for sboff in [0xff6u64, 0x1ff6, 0x3ff6, 0x7ff6, 0xfff6] {
        if size < sboff + 10 || is_hidden(hidden, sboff, 10) {
            continue;
        }
        let mut tail = [0u8; 10];
        if read_buf(read_at, sboff, &mut tail) < 10 {
            continue;
        }
        if &tail == b"SWAP-SPACE" {
            let mut tb = TagBuilder::default();
            tb.set_version(b"0".to_vec());
            return Some(tb.finish(b"other", b"swap", sboff, tail.to_vec(), false));
        }
        if &tail == b"SWAPSPACE2" {
            let mut tb = TagBuilder::default();
            if swap_set_info(&mut tb, sboff + 10, b"1", read_at) {
                return Some(tb.finish(b"other", b"swap", sboff, tail.to_vec(), false));
            }
        }
    }
    None
}


fn probe_xfs<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if size < 512 || is_hidden(hidden, 0, 4) {
        return None;
    }
    let mut sb = [0u8; 264];
    if read_buf(read_at, 0, &mut sb) < 264 || &sb[0..4] != b"XFSB" {
        return None;
    }
    let blocksize = u32_be(&sb, 4);
    let dblocks = u64_be(&sb, 8);
    let logstart = u64_be(&sb, 48);
    let rextsize = u32_be(&sb, 80);
    let agblocks = u32_be(&sb, 84);
    let agcount = u32_be(&sb, 88);
    let logblocks = u32_be(&sb, 96);
    let versionnum = u16_be(&sb, 100);
    let sectsize = u16_be(&sb, 102);
    let inodesize = u16_be(&sb, 104);
    let blocklog = sb[120];
    let sectlog = sb[121];
    let inodelog = sb[122];
    let inopblog = sb[123];
    let imax_pct = sb[127];
    let features2 = u32_be(&sb, 200);

    if agcount == 0
        || !(512..=32768).contains(&sectsize)
        || !(9..=15).contains(&sectlog)
        || sectsize != (1u16 << sectlog)
        || !(512..=65536).contains(&blocksize)
        || !(9..=16).contains(&blocklog)
        || u64::from(blocksize) != (1u64 << blocklog)
        || !(256..=2048).contains(&inodesize)
        || !(8..=11).contains(&inodelog)
        || inodesize != (1u16 << inodelog)
        || blocklog.checked_sub(inodelog) != Some(inopblog)
    {
        return None;
    }
    let rtext_bytes = u64::from(rextsize).saturating_mul(u64::from(blocksize));
    if !(4096..=1024 * 1024 * 1024).contains(&rtext_bytes) || imax_pct > 100 || dblocks == 0 {
        return None;
    }
    let max_dblocks = u64::from(agcount) * u64::from(agblocks);
    let min_dblocks = u64::from(agcount - 1) * u64::from(agblocks) + 64;
    if dblocks > max_dblocks || dblocks < min_dblocks {
        return None;
    }

    if (versionnum & 0x0f) == 5 {
        if (versionnum & 0x8000) == 0 || (features2 & 0x0100) == 0 {
            return None;
        }
        let sec = read_vec(read_at, 0, sectsize as usize)?;
        let expected_le = u32_le(&sec, 224);
        let crc = crc32c_exclude(u32::MAX, &sec, 224, 4) ^ u32::MAX;
        if crc != expected_le {
            return None;
        }
    }

    let mut tb = TagBuilder::default();
    if sb[108] != 0 {
        tb.set_label(&sb[108..120]);
    }
    tb.set_uuid(&sb[32..48]);
    let lsize = if logstart != 0 { u64::from(logblocks) } else { 0 };
    let avail = dblocks.saturating_sub(lsize);
    tb.set_fssize(avail.saturating_mul(u64::from(blocksize)));
    tb.set_fslastblock(dblocks);
    tb.set_fsblocksize(u64::from(blocksize));
    tb.set_block_size(u64::from(sectsize));
    Some(tb.finish(b"filesystem", b"xfs", 0, b"XFSB".to_vec(), false))
}

fn probe_xfs_log<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let buf = read_vec(read_at, 0, 256 * 1024)?;
    for i in 0..512 {
        let off = i * 512;
        if &buf[off..off + 4] == b"XFSB" {
            return None;
        }
        let magic = u32_be(&buf, off);
        let version = u32_be(&buf, off + 8);
        let hlen = u32_be(&buf, off + 12);
        let fmt = u32_be(&buf, off + 300);
        if magic == 0xFEED_BABE
            && version != 0
            && (version & !3) == 0
            && hlen > 0
            && hlen <= i32::MAX as u32
            && (1..=3).contains(&fmt)
            && !is_hidden(hidden, off as u64, 4)
        {
            let mut tb = TagBuilder::default();
            tb.set_uuid_as(b"LOGUUID", &buf[off + 304..off + 320]);
            return Some(tb.finish(
                b"other",
                b"xfs_external_log",
                off as u64,
                buf[off..off + 4].to_vec(),
                false,
            ));
        }
    }
    None
}

fn probe_ext_family<F>(
    _size: u64,
    hidden: &[(u64, u64)],
    safeprobe: bool,
    usages_filter: &(bool, Vec<Vec<u8>>),
    types_filter: &(bool, Vec<Vec<u8>>),
    read_at: &mut F,
) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 0x438, 2) {
        return None;
    }
    let mut es = [0u8; 1024];
    if read_buf(read_at, 0x400, &mut es) < 1024 || &es[0x38..0x3a] != b"\x53\xef" {
        return None;
    }
    let frc = u32_le(&es, 0x64);
    let fi = u32_le(&es, 0x60);
    let fc = u32_le(&es, 0x5c);
    if (frc & 0x0400) != 0 {
        let csum = crc32c_raw(u32::MAX, &es[..0x3fc]);
        if csum != u32_le(&es, 0x3fc) {
            return None;
        }
    } else if u32_le(&es, 0x18) >= 256 {
        return None;
    }

    const EXT2_RO_SUPP: u32 = 0x0007;
    const EXT2_INCOMPAT_SUPP: u32 = 0x0012;
    const EXT3_RO_SUPP: u32 = 0x0007;
    const EXT3_INCOMPAT_SUPP: u32 = 0x0016;

    let rev = u32_le(&es, 0x4c);
    let minor_rev = u16_le(&es, 0x3e);
    let log_bsize = u32_le(&es, 0x18);
    let s_blocks_count = u32_le(&es, 0x04);
    let s_blocks_count_hi = u32_le(&es, 0x150);
    let s_flags = u32_le(&es, 0x160);

    let fill_common = |ver: u32, tb: &mut TagBuilder| {
        if es[0x78] != 0 {
            tb.set_label(&es[0x78..0x88]);
        }
        tb.set_uuid(&es[0x68..0x78]);
        if (fc & 0x0004) != 0 {
            tb.set_uuid_as(b"EXT_JOURNAL", &es[0xd0..0xe0]);
        }
        if ver != 2 && (fi & !EXT2_INCOMPAT_SUPP) == 0 {
            tb.set_sec_type(b"ext2");
        }
        tb.set_version(format!("{rev}.{minor_rev}").into_bytes());
        let mut block_size = 0u64;
        if log_bsize < 32 {
            block_size = 1024u64 << log_bsize;
            tb.set_fsblocksize(block_size);
            tb.set_block_size(block_size);
        }
        let fslastblock = u64::from(s_blocks_count)
            | if (fi & 0x0080) != 0 {
                u64::from(s_blocks_count_hi) << 32
            } else {
                0
            };
        tb.set_fslastblock(fslastblock);
        tb.set_fssize(block_size.saturating_mul(u64::from(s_blocks_count)));
    };

    // Order in superblocks.c: ext4dev, ext4, ext3, ext2, jbd
    let ext4dev_id = IdInfo { name: b"ext4dev", usage: b"filesystem", minsz: 0, tolerant: false };
    if check_id_filter(&ext4dev_id, safeprobe, usages_filter, types_filter)
        && (fi & 0x0008) == 0
        && (s_flags & 0x0004) != 0
    {
        let mut tb = TagBuilder::default();
        fill_common(4, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext4dev", 0x438, b"\x53\xef".to_vec(), false));
    }

    let ext4_id = IdInfo { name: b"ext4", usage: b"filesystem", minsz: 0, tolerant: false };
    if check_id_filter(&ext4_id, safeprobe, usages_filter, types_filter)
        && (fi & 0x0008) == 0
        && ((frc & !EXT3_RO_SUPP) != 0 || (fi & !EXT3_INCOMPAT_SUPP) != 0)
        && (s_flags & 0x0004) == 0
    {
        let mut tb = TagBuilder::default();
        fill_common(4, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext4", 0x438, b"\x53\xef".to_vec(), false));
    }

    let ext3_id = IdInfo { name: b"ext3", usage: b"filesystem", minsz: 0, tolerant: false };
    if check_id_filter(&ext3_id, safeprobe, usages_filter, types_filter)
        && (fc & 0x0004) != 0
        && (frc & !EXT3_RO_SUPP) == 0
        && (fi & !EXT3_INCOMPAT_SUPP) == 0
    {
        let mut tb = TagBuilder::default();
        fill_common(3, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext3", 0x438, b"\x53\xef".to_vec(), false));
    }

    let ext2_id = IdInfo { name: b"ext2", usage: b"filesystem", minsz: 0, tolerant: false };
    if check_id_filter(&ext2_id, safeprobe, usages_filter, types_filter)
        && (fc & 0x0004) == 0
        && (frc & !EXT2_RO_SUPP) == 0
        && (fi & !EXT2_INCOMPAT_SUPP) == 0
    {
        let mut tb = TagBuilder::default();
        fill_common(2, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext2", 0x438, b"\x53\xef".to_vec(), false));
    }

    let jbd_id = IdInfo { name: b"jbd", usage: b"other", minsz: 0, tolerant: false };
    if check_id_filter(&jbd_id, safeprobe, usages_filter, types_filter) && (fi & 0x0008) != 0 {
        let mut tb = TagBuilder::default();
        fill_common(2, &mut tb);
        tb.set_uuid_as(b"LOGUUID", &es[0x68..0x78]);
        return Some(tb.finish(b"other", b"jbd", 0x438, b"\x53\xef".to_vec(), false));
    }

    None
}

fn probe_reiserfs<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let magics: &[(&[u8], u64, u64)] = &[
        (b"ReIsErFs", 8, 0x34),
        (b"ReIsEr2Fs", 64, 0x34),
        (b"ReIsEr3Fs", 64, 0x34),
        (b"ReIsErFs", 64, 0x34),
        (b"ReIsErFs", 8, 20),
    ];
    for &(magic, kboff, sboff) in magics {
        let sb_start = kboff * 1024;
        let mag_off = sb_start + sboff;
        if size < sb_start + 120 || is_hidden(hidden, mag_off, magic.len() as u64) {
            continue;
        }
        let mut rs = [0u8; 120];
        if read_buf(read_at, sb_start, &mut rs) < 120 {
            continue;
        }
        if &rs[sboff as usize..sboff as usize + magic.len()] != magic {
            continue;
        }
        let jblk = u32_le(&rs, 12);
        let bsize = u64::from(u16_le(&rs, 44));
        if (bsize >> 9) == 0 || (kboff / (bsize >> 9)) > u64::from(jblk) / 2 {
            continue;
        }
        let mut tb = TagBuilder::default();
        if magic.len() >= 7 && (magic[6] == b'2' || magic[6] == b'3') {
            if rs[100] != 0 {
                tb.set_label(&rs[100..116]);
            }
            tb.set_uuid(&rs[84..100]);
        }
        let ver = if magic.len() >= 7 && magic[6] == b'3' {
            b"JR".as_slice()
        } else if magic.len() >= 7 && magic[6] == b'2' {
            b"3.6".as_slice()
        } else {
            b"3.5".as_slice()
        };
        tb.set_version(ver.to_vec());
        tb.set_fsblocksize(bsize);
        tb.set_block_size(bsize);
        return Some(tb.finish(b"filesystem", b"reiserfs", mag_off, magic.to_vec(), false));
    }
    None
}

fn probe_udf<F>(
    _size: u64,
    hidden: &[(u64, u64)],
    session_offset: u64,
    read_at: &mut F,
) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let vsd_mags: [&[u8]; 7] = [
        b"BEA01", b"BOOT2", b"CD001", b"CDW02", b"NSR02", b"NSR03", b"TEA01",
    ];
    let mut mag_hit: Option<(u64, Vec<u8>)> = None;
    for m in vsd_mags {
        let moff = session_offset.saturating_add(0x8001);
        if is_hidden(hidden, moff, 5) {
            continue;
        }
        let mut mb = [0u8; 5];
        if read_buf(read_at, moff, &mut mb) == 5 && &mb == m {
            mag_hit = Some((moff, m.to_vec()));
            break;
        }
    }
    let (magic_offset, magic_bytes) = mag_hit?;

    let pbs: [u32; 4] = [512, 1024, 2048, 4096];
    let mut vsd_2048_valid: i32 = -1;
    let mut chosen_bs = 0u32;
    let mut chosen_avdp = [0u8; 512];

    'bs_loop: for &bs in &pbs {
        if session_offset % u64::from(bs) != 0 {
            continue;
        }
        let vsd_len = if bs > 2048 { bs } else { 2048 };
        let skip_vsd = if session_offset == 0 && vsd_len == 2048 {
            if vsd_2048_valid == 0 {
                continue;
            }
            vsd_2048_valid == 1
        } else {
            false
        };

        if !skip_vsd {
            let mut nsr_found = false;
            for b in 0..64u64 {
                let mut vsd = [0u8; 7];
                if read_buf(
                    read_at,
                    session_offset + 0x8000 + b * u64::from(vsd_len),
                    &mut vsd,
                ) < 7
                {
                    return None;
                }
                if vsd[1] == 0 {
                    break;
                }
                if &vsd[1..6] == b"NSR02" || &vsd[1..6] == b"NSR03" {
                    nsr_found = true;
                    break;
                }
                if !matches!(
                    &vsd[1..6],
                    b"BEA01" | b"BOOT2" | b"CD001" | b"CDW02" | b"TEA01"
                ) {
                    break;
                }
            }
            if !nsr_found {
                if session_offset == 0 && vsd_len == 2048 {
                    vsd_2048_valid = 0;
                }
                continue;
            }
        }
        if session_offset == 0 && vsd_len == 2048 {
            vsd_2048_valid = 1;
        }

        for sec_idx in [256u64, 512u64] {
            let mut vd = [0u8; 512];
            let off = session_offset + sec_idx * u64::from(bs);
            if read_buf(read_at, off, &mut vd) < 512 {
                return None;
            }
            if u64::from(u32_le(&vd, 12)) == session_offset / u64::from(bs) + sec_idx
                && u16_le(&vd, 0) == 2
            {
                chosen_bs = bs;
                chosen_avdp = vd;
                break 'bs_loop;
            }
        }
    }

    if chosen_bs == 0 {
        return None;
    }

    let count = (u32_le(&chosen_avdp, 16) / chosen_bs).min(64);
    let loc = u32_le(&chosen_avdp, 20);

    let is_charset_udf = |cs: &[u8]| -> bool {
        cs[0] == 0 && c_str_prefix(&cs[1..64]) == b"OSTA Compressed Unicode"
    };
    let cid_enc = |cid: u8| -> Option<UlEncoding> {
        match cid {
            8 => Some(UlEncoding::Latin1),
            16 => Some(UlEncoding::Utf16Be),
            _ => None,
        }
    };

    let mut is_udf = false;
    let mut udf_rev = 0u16;
    let mut lvid_len = 0u32;
    let mut lvid_loc = 0u32;
    let mut have_volid = false;
    let mut have_uuid = false;
    let mut have_volsetid = false;
    let mut have_applicationid = false;
    let mut have_logvolid = false;
    let mut have_label = false;
    let mut have_publisherid = false;
    let mut tb = TagBuilder::default();

    for b in 0..count {
        let mut vd = [0u8; 512];
        if read_buf(read_at, (u64::from(loc) + u64::from(b)) * u64::from(chosen_bs), &mut vd) < 512
        {
            return None;
        }
        let vtype = u16_le(&vd, 0);
        if vtype == 0 || u32_le(&vd, 12) != loc + b || vtype == 8 {
            break;
        }
        match vtype {
            1 => {
                // PVD: desc_charset @ 200..264
                let dcs = &vd[200..264];
                if !have_volid && is_charset_udf(dcs) {
                    if let Some(enc) = cid_enc(vd[24]) {
                        let clen = usize::from(vd[55]).saturating_sub(1).min(30);
                        have_volid = tb.set_utf8_id_label(b"VOLUME_ID", &vd[25..25 + clen], enc);
                    }
                }
                if !have_uuid && is_charset_udf(dcs) {
                    // volset_id @ 72..200 (cid @ 72, c[126] @ 73..199, clen @ 199)
                    if let Some(enc) = cid_enc(vd[72]) {
                        let clen = usize::from(vd[199]).saturating_sub(1).min(126);
                        let mut u8b = ul_encode_to_utf8(enc, &vd[73..73 + clen]);
                        if u8b.len() >= 8 {
                            u8b.resize(16, 0);
                            let nonhex = u8b
                                .iter()
                                .position(|&ch| !ch.is_ascii_hexdigit())
                                .unwrap_or(16);
                            let uuid_str = if nonhex < 8 {
                                format!(
                                    "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                                    u8b[0], u8b[1], u8b[2], u8b[3], u8b[4], u8b[5], u8b[6], u8b[7]
                                )
                            } else if nonhex < 16 {
                                let p1: Vec<u8> = u8b[..8].iter().map(|c| c.to_ascii_lowercase()).collect();
                                let s1 = core::str::from_utf8(&p1).unwrap_or("");
                                format!("{s1}{:02x}{:02x}{:02x}{:02x}", u8b[8], u8b[9], u8b[10], u8b[11])
                            } else {
                                let p: Vec<u8> = u8b[..16].iter().map(|c| c.to_ascii_lowercase()).collect();
                                core::str::from_utf8(&p).unwrap_or("").into()
                            };
                            have_uuid = tb.strncpy_uuid(uuid_str.as_bytes());
                        }
                    }
                }
                if !have_volsetid && is_charset_udf(dcs) {
                    if let Some(enc) = cid_enc(vd[72]) {
                        let clen = usize::from(vd[199]).saturating_sub(1).min(126);
                        have_volsetid = tb.set_utf8_id_label(b"VOLUME_SET_ID", &vd[73..73 + clen], enc);
                    }
                }
                if !have_applicationid {
                    // app_id @ 345..368, imp_id @ 389..412
                    let mut app = c_str_prefix(&vd[345..368]);
                    if app.first() == Some(&b'*') {
                        app = &app[1..];
                    }
                    if app.is_empty() {
                        app = c_str_prefix(&vd[389..412]);
                        if app.first() == Some(&b'*') {
                            app = &app[1..];
                        }
                    }
                    if !app.is_empty() {
                        have_applicationid = tb.set_id_label(b"APPLICATION_ID", app);
                    }
                }
            }
            6 => {
                // LVD: desc_charset @ 20..84, logvol_id @ 84..212, logical_blocksize @ 212..216
                // domain_id @ 217..240, udf_rev @ 240..242
                // num_partition_maps @ 268..272, lvid_length @ 432..436, lvid_location @ 436..440
                if lvid_len == 0 || lvid_loc == 0 {
                    if u32_le(&vd, 268) != 0 {
                        lvid_len = u32_le(&vd, 432);
                        lvid_loc = u32_le(&vd, 436);
                    }
                }
                if (!is_udf || udf_rev == 0) && c_str_prefix(&vd[217..240]) == b"*OSTA UDF Compliant" {
                    is_udf = true;
                    if udf_rev == 0 {
                        udf_rev = u16_le(&vd, 240);
                    }
                }
                if (!have_logvolid || !have_label) && is_charset_udf(&vd[20..84]) {
                    if let Some(enc) = cid_enc(vd[84]) {
                        let clen = usize::from(vd[211]).saturating_sub(1).min(126);
                        let raw = &vd[85..85 + clen];
                        if !have_label {
                            have_label = tb.set_utf8label(raw, enc);
                        }
                        if !have_logvolid {
                            have_logvolid = tb.set_utf8_id_label(b"LOGICAL_VOLUME_ID", raw, enc);
                        }
                    }
                }
            }
            4 => {
                // IUVD: lvi_id @ 21..44, lvi_charset @ 52..116, lvinfo1 @ 244..280
                if !have_publisherid
                    && c_str_prefix(&vd[21..44]) == b"*UDF LV Info"
                    && is_charset_udf(&vd[52..116])
                {
                    if let Some(enc) = cid_enc(vd[244]) {
                        let clen = usize::from(vd[279]).saturating_sub(1).min(34);
                        have_publisherid = tb.set_utf8_id_label(b"PUBLISHER_ID", &vd[245..245 + clen], enc);
                    }
                }
            }
            _ => {}
        }
        if is_udf
            && have_volid
            && have_uuid
            && have_volsetid
            && have_logvolid
            && have_label
            && lvid_len != 0
            && lvid_loc != 0
            && have_applicationid
            && have_publisherid
        {
            break;
        }
    }

    if !is_udf {
        return None;
    }

    if lvid_loc != 0 && lvid_len >= 512 {
        let mut lvid = [0u8; 512];
        let base_off = u64::from(lvid_loc) * u64::from(chosen_bs);
        if read_buf(read_at, base_off, &mut lvid) >= 96
            && u16_le(&lvid, 0) == 9
            && u32_le(&lvid, 12) == lvid_loc
        {
            let num_parts = u32_le(&lvid, 72);
            let imp_len = u32_le(&lvid, 76);
            if imp_len >= 46 {
                let iu_off = base_off + 80 + 8 * u64::from(num_parts);
                let mut iu = [0u8; 46];
                if read_buf(read_at, iu_off, &mut iu) == 46 {
                    let rrev = u16_le(&iu, 40);
                    if rrev != 0 && udf_rev < rrev {
                        udf_rev = rrev;
                    }
                    let wrev = u16_le(&iu, 42);
                    if wrev != 0 && udf_rev < wrev {
                        udf_rev = wrev;
                    }
                }
            }
        }
    }

    if udf_rev != 0 {
        tb.set_version(format!("{:x}.{:02x}", udf_rev >> 8, udf_rev & 0xff).into_bytes());
    }
    tb.set_fsblocksize(u64::from(chosen_bs));
    tb.set_block_size(u64::from(chosen_bs));
    Some(tb.finish(b"filesystem", b"udf", magic_offset, magic_bytes, true))
}

fn merge_utf16be_ascii(utf16: &[u8], ascii: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut a = 0usize;
    let mut u = 0usize;
    while u + 1 < len && a < len {
        if utf16[u] >= 0xD8 && utf16[u] <= 0xDB && u + 3 < len && utf16[u + 2] >= 0xDC && utf16[u + 2] <= 0xDF {
            out.push(utf16[u]);
            out.push(utf16[u + 1]);
            out.push(utf16[u + 2]);
            out.push(utf16[u + 3]);
            u += 2;
        }
        if ascii[a] == b'_' {
            out.push(utf16[u]);
            out.push(utf16[u + 1]);
        } else if utf16[u] == 0 && utf16[u + 1] == b'_' {
            out.push(0);
            out.push(ascii[a]);
        } else if utf16[u] == 0 && ascii[a].to_ascii_uppercase() == utf16[u + 1].to_ascii_uppercase() {
            out.push(0);
            out.push(if ascii[a].is_ascii_uppercase() { utf16[u + 1] } else { ascii[a] });
        } else {
            return None;
        }
        a += 1;
        u += 2;
    }
    while a < len {
        out.push(0);
        out.push(ascii[a]);
        a += 1;
    }
    Some(out)
}

fn probe_iso9660<F>(
    _size: u64,
    hidden: &[(u64, u64)],
    session_offset: u64,
    read_at: &mut F,
) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if session_offset % 2048 != 0 {
        return None;
    }
    let cd001_off = session_offset + 0x8001;
    let cdrom_off = session_offset + 0x8009;
    let mut m5 = [0u8; 5];
    let (is_hs, magic_offset, magic_bytes) = if !is_hidden(hidden, cd001_off, 5)
        && read_buf(read_at, cd001_off, &mut m5) == 5
        && &m5 == b"CD001"
    {
        (false, cd001_off, b"CD001".to_vec())
    } else if !is_hidden(hidden, cdrom_off, 5)
        && read_buf(read_at, cdrom_off, &mut m5) == 5
        && &m5 == b"CDROM"
    {
        (true, cdrom_off, b"CDROM".to_vec())
    } else {
        return None;
    };

    let mut boot: Option<[u8; 80]> = None;
    let mut pvd: Option<[u8; 888]> = None;
    let mut joliet: Option<[u8; 888]> = None;

    for i in 0..16u64 {
        let doff = session_offset + 0x8000 + i * 0x800 + if is_hs { 8 } else { 0 };
        let mut desc = [0u8; 888];
        if read_buf(read_at, doff, &mut desc) < 888 || desc[0] == 0xff {
            break;
        }
        if boot.is_none() && desc[0] == 0 {
            let mut b = [0u8; 80];
            b.copy_from_slice(&desc[..80]);
            boot = Some(b);
        } else if pvd.is_none() && desc[0] == 1 {
            pvd = Some(desc);
        } else if !is_hs && joliet.is_none() && desc[0] == 2 {
            let esc = &desc[88..91];
            if esc == b"%/@" || esc == b"%/C" || esc == b"%/E" {
                joliet = Some(desc);
            }
        }
        if boot.is_some() && pvd.is_some() && (is_hs || joliet.is_some()) {
            break;
        }
    }

    let pvd = pvd?;
    let logical_block_size = u16_le(&pvd, 128);
    let space_size = u32_le(&pvd, 80);
    if logical_block_size == 0 {
        return None;
    }

    let rdr_off = if is_hs { 180 } else { 156 };
    let rdr = &pvd[rdr_off..rdr_off + 34];
    let root_lba = u32_le(rdr, 2);
    let root_len = u32_le(rdr, 10);
    if root_len < 34 {
        return None;
    }
    let rlen = (root_len as usize).min(2048);
    let root_off = u64::from(root_lba) * u64::from(logical_block_size);
    let rdata = read_vec(read_at, root_off, rlen)?;
    if rdata[0] < 34 || rdata[32] != 1 || rdata[33] != 0 || u32_le(&rdata, 2) != root_lba {
        return None;
    }

    let mut tb = TagBuilder::default();
    tb.set_fsblocksize(u64::from(logical_block_size));
    tb.set_block_size(u64::from(logical_block_size));
    tb.set_fssize(u64::from(space_size) * u64::from(logical_block_size));

    let is_str_empty = |s: &[u8]| s.first().copied().unwrap_or(0) == 0 || s.iter().all(|b| b.is_ascii_whitespace());
    let is_u16_empty = |s: &[u8]| s.chunks_exact(2).all(|c| c[0] == 0 && c[1].is_ascii_whitespace());

    if let Some(ref j) = joliet {
        if let Some(m) = merge_utf16be_ascii(&j[8..40], &pvd[8..40], 32) {
            tb.set_utf8_id_label(b"SYSTEM_ID", &m, UlEncoding::Utf16Be);
        } else {
            tb.set_utf8_id_label(b"SYSTEM_ID", &j[8..40], UlEncoding::Utf16Be);
        }
        if let Some(m) = merge_utf16be_ascii(&j[190..318], &pvd[190..318], 128) {
            tb.set_utf8_id_label(b"VOLUME_SET_ID", &m, UlEncoding::Utf16Be);
        } else {
            tb.set_utf8_id_label(b"VOLUME_SET_ID", &j[190..318], UlEncoding::Utf16Be);
        }
    } else {
        tb.set_id_label(b"SYSTEM_ID", &pvd[8..40]);
        let vsi_off = if is_hs { 214 } else { 190 };
        tb.set_id_label(b"VOLUME_SET_ID", &pvd[vsi_off..vsi_off + 128]);
    }

    let handle_field = |tb: &mut TagBuilder, name: &'static [u8], hs_off: usize, iso_off: usize| {
        let p_ascii = if is_hs { &pvd[hs_off..hs_off + 128] } else { &pvd[iso_off..iso_off + 128] };
        let ascii_empty = is_str_empty(p_ascii) || p_ascii[0] == b'_';
        if let Some(ref j) = joliet {
            let ju = &j[iso_off..iso_off + 128];
            let u_empty = is_u16_empty(ju) || (ju[0] == 0 && ju[1] == b'_');
            if !u_empty && !ascii_empty {
                if let Some(m) = merge_utf16be_ascii(ju, p_ascii, 128) {
                    tb.set_utf8_id_label(name, &m, UlEncoding::Utf16Be);
                    return;
                }
            }
            if !u_empty {
                tb.set_utf8_id_label(name, ju, UlEncoding::Utf16Be);
                return;
            }
        }
        if !ascii_empty {
            tb.set_id_label(name, p_ascii);
        }
    };
    handle_field(&mut tb, b"PUBLISHER_ID", 342, 318);
    handle_field(&mut tb, b"DATA_PREPARER_ID", 470, 446);
    handle_field(&mut tb, b"APPLICATION_ID", 598, 574);

    let set_iso_uuid = |tb: &mut TagBuilder, dt: &[u8], off_b: u8| -> bool {
        let d = &dt[..16];
        if d.iter().all(|&b| b == b'0') && off_b == 0 {
            return false;
        }
        let u = format!(
            "{}{}{}{}-{}{}-{}{}-{}{}-{}{}-{}{}-{}{}",
            d[0] as char, d[1] as char, d[2] as char, d[3] as char,
            d[4] as char, d[5] as char, d[6] as char, d[7] as char,
            d[8] as char, d[9] as char, d[10] as char, d[11] as char,
            d[12] as char, d[13] as char, d[14] as char, d[15] as char
        )
        .into_bytes();
        tb.sprintf_uuid(d, u)
    };
    let (mod_dt, mod_tz, cre_dt, cre_tz) = if is_hs {
        (&pvd[806..822], 0u8, &pvd[790..806], 0u8)
    } else {
        (&pvd[830..846], pvd[846], &pvd[813..829], pvd[829])
    };
    if !set_iso_uuid(&mut tb, mod_dt, mod_tz) {
        set_iso_uuid(&mut tb, cre_dt, cre_tz);
    }

    if let Some(b) = boot {
        tb.set_id_label(b"BOOT_SYSTEM_ID", &b[7..39]);
    }
    if joliet.is_some() {
        tb.set_version(b"Joliet Extension".to_vec());
    } else if is_hs {
        tb.set_version(b"High Sierra".to_vec());
    }

    if let Some(ref j) = joliet {
        if let Some(m) = merge_utf16be_ascii(&j[40..72], &pvd[40..72], 32) {
            tb.set_utf8label(&m, UlEncoding::Utf16Be);
        } else {
            tb.set_utf8label(&j[40..72], UlEncoding::Utf16Be);
        }
    } else {
        tb.set_label(&pvd[40..72]);
    }

    Some(tb.finish(b"filesystem", b"iso9660", magic_offset, magic_bytes, true))
}

fn probe_zfs<F, P>(
    size: u64,
    hidden: &[(u64, u64)],
    is_covered_by_pt: &mut P,
    read_at: &mut F,
) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
    P: FnMut(u64, u64) -> bool,
{
    const VDEV_LABEL_SIZE: u64 = 256 * 1024;
    const VDEV_LABEL_NVPAIR: u64 = 16 * 1024;
    const VDEV_PHYS_SIZE: usize = 112 * 1024;
    if size < 64 * 1024 * 1024 {
        return None;
    }

    let parse_nvlist = |buf: &[u8], find_label: bool, tb: &mut TagBuilder| -> bool {
        let mut pos = 12usize;
        let mut rem = buf.len().saturating_sub(12);
        let mut dir_lvl = 0u32;
        let mut state = u64::MAX;
        let mut guid = 0u64;
        let mut txg = 0u64;
        let mut found = 0u32;
        while rem > 12 && pos + 12 <= buf.len() {
            let nvp_size = u32_be(buf, pos) as usize;
            if nvp_size == 0 {
                if dir_lvl == 0 {
                    break;
                }
                dir_lvl -= 1;
                pos += 8;
                rem = rem.saturating_sub(8);
                continue;
            }
            let namelen = u32_be(buf, pos + 8) as usize;
            let namesize = (namelen + 3) & !3;
            if nvp_size > rem || namesize + 16 > nvp_size || pos + nvp_size > buf.len() {
                return false;
            }
            let max_val = nvp_size - (namesize + 12);
            let name = &buf[pos + 12..pos + 12 + namelen];
            let val_pos = pos + 12 + namesize;
            let dtype = u32_be(buf, val_pos);
            if dtype == 0 {
                return false;
            }
            if dtype == 19 {
                if max_val < 16 {
                    return false;
                }
                let step = 12 + namesize + 16;
                dir_lvl += 1;
                pos += step;
                rem -= step;
                continue;
            }
            if find_label {
                if dir_lvl == 0 && dtype == 8 {
                    if max_val < 16 {
                        return false;
                    }
                    let v = u64_be(buf, val_pos + 8);
                    if name == b"guid" {
                        guid = v;
                    } else if name == b"state" {
                        state = v;
                    } else if name == b"txg" {
                        txg = v;
                    }
                }
            } else {
                if name == b"name" && dtype == 9 && dir_lvl == 0 {
                    if max_val < 12 {
                        return false;
                    }
                    let slen = u32_be(buf, val_pos + 8) as usize;
                    if 12 + slen > max_val {
                        return false;
                    }
                    tb.set_label(&buf[val_pos + 12..val_pos + 12 + slen]);
                    found += 1;
                } else if name == b"guid" && dtype == 8 && dir_lvl == 0 {
                    if max_val < 16 {
                        return false;
                    }
                    let v = u64_be(buf, val_pos + 8);
                    tb.set_value(b"UUID_SUB", format!("{v}").into_bytes());
                    found += 1;
                } else if name == b"pool_guid" && dtype == 8 && dir_lvl == 0 {
                    if max_val < 16 {
                        return false;
                    }
                    let v = u64_be(buf, val_pos + 8);
                    tb.sprintf_uuid(&v.to_ne_bytes(), format!("{v}").into_bytes());
                    found += 1;
                } else if name == b"ashift" && dtype == 8 {
                    if max_val < 16 {
                        return false;
                    }
                    let v = u64_be(buf, val_pos + 8);
                    if v < 32 {
                        tb.set_fsblocksize(1u64 << v);
                        tb.set_block_size(1u64 << v);
                    }
                    found += 1;
                } else if name == b"version" && dtype == 8 && dir_lvl == 0 {
                    if max_val < 16 {
                        return false;
                    }
                    let v = u64_be(buf, val_pos + 8);
                    tb.set_version(format!("{v}").into_bytes());
                    found += 1;
                }
                if found >= 5 {
                    return false;
                }
            }
            pos += nvp_size;
            rem -= nvp_size;
        }
        find_label && guid != 0 && state <= 7 && (state == 4 || state == 3 || txg > 0)
    };

    let blk_align = size % VDEV_LABEL_SIZE;
    for l in 0..4u64 {
        let base = l * VDEV_LABEL_SIZE
            + if l < 2 {
                0
            } else {
                size - 4 * VDEV_LABEL_SIZE - blk_align
            };
        let off = base + VDEV_LABEL_NVPAIR;
        if is_covered_by_pt(off, VDEV_PHYS_SIZE as u64) || is_hidden(hidden, off, 16) {
            continue;
        }
        let Some(buf) = read_vec(read_at, off, VDEV_PHYS_SIZE) else {
            continue;
        };
        if buf[0] != 1 || buf[1] > 1 || u32_be(&buf, 12) == 0 {
            continue;
        }
        let mut dummy = TagBuilder::default();
        if parse_nvlist(&buf, true, &mut dummy) {
            let mut tb = TagBuilder::default();
            parse_nvlist(&buf, false, &mut tb);
            tb.set_endianness(buf[1] == 1);
            return Some(tb.finish(b"filesystem", b"zfs_member", off, buf[..16].to_vec(), false));
        }
    }
    None
}

fn hfs_set_uuid(tb: &mut TagBuilder, info: &[u8]) {
    const HASH_INIT: [u8; 16] = [
        0xb3, 0xe2, 0x0f, 0x39, 0xf2, 0x92, 0x11, 0xd6,
        0x97, 0xa4, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
    ];
    if info.iter().all(|&b| b == 0) {
        return;
    }
    let mut input = Vec::with_capacity(16 + info.len());
    input.extend_from_slice(&HASH_INIT);
    input.extend_from_slice(info);
    let mut uuid = md5(&input);
    uuid[6] = 0x30 | (uuid[6] & 0x0f);
    uuid[8] = 0x80 | (uuid[8] & 0x3f);
    tb.set_uuid(&uuid);
}

fn probe_hfsplus<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 1024, 2) {
        return None;
    }
    let mut sbd = [0u8; 168];
    if read_buf(read_at, 1024, &mut sbd) < 168 {
        return None;
    }
    let (off, mag_bytes, hp) = if &sbd[0..2] == b"BD" {
        if &sbd[124..126] != b"H+" && &sbd[124..126] != b"HX" {
            return None;
        }
        let ablk = u32_be(&sbd, 20);
        if ablk < 512 || ablk % 512 != 0 {
            return None;
        }
        let al_first = u16_be(&sbd, 28);
        let em_first = u16_be(&sbd, 126);
        let o = u64::from(al_first) * 512 + u64::from(em_first) * u64::from(ablk);
        let mut hpb = [0u8; 320];
        if read_buf(read_at, o + 1024, &mut hpb) < 320 {
            return None;
        }
        (o, b"BD".to_vec(), hpb)
    } else if &sbd[0..2] == b"H+" || &sbd[0..2] == b"HX" {
        let mut hpb = [0u8; 320];
        if read_buf(read_at, 1024, &mut hpb) < 320 {
            return None;
        }
        (0u64, sbd[0..2].to_vec(), hpb)
    } else {
        return None;
    };

    if &hp[0..2] != b"H+" && &hp[0..2] != b"HX" {
        return None;
    }
    let blocksize = u32_be(&hp, 40);
    if blocksize < 512 || !blocksize.is_power_of_two() {
        return None;
    }
    // finder_info.id is at offset 80 + 24 = 104..112
    // cat_file.extents starts at 112 + 80 + 80 + 16 = 288 -> 8 extents * 8 bytes = 64 bytes -> 288..352
    // Let's re-read 352 bytes from off + 1024 to cover all 8 cat_file extents!
    let mut full_hp = [0u8; 352];
    if read_buf(read_at, off + 1024, &mut full_hp) < 352 {
        return None;
    }
    let cat_block = u32_be(&full_hp, 288);
    if off + u64::from(cat_block) * u64::from(blocksize) > size {
        return None;
    }

    let mut tb = TagBuilder::default();
    hfs_set_uuid(&mut tb, &full_hp[104..112]);
    tb.set_fsblocksize(u64::from(blocksize));
    tb.set_block_size(u64::from(blocksize));

    if let Some(cat_buf) = read_vec(read_at, off + u64::from(cat_block) * u64::from(blocksize), 0x2000) {
        let leaf_node_head = u32_be(&cat_buf, 14 + 10);
        let leaf_node_count = u32_be(&cat_buf, 14 + 6);
        let leaf_node_size = u16_be(&cat_buf, 14 + 18);
        if usize::from(leaf_node_size) >= 14 + 518 && leaf_node_count != 0 {
            let mut leaf_block = (u64::from(leaf_node_head) * u64::from(leaf_node_size)) / u64::from(blocksize);
            let mut found_ext = None;
            for ext in 0..8usize {
                let sblk = u32_be(&full_hp, 288 + ext * 8);
                let bcnt = u32_be(&full_hp, 292 + ext * 8);
                if bcnt == 0 {
                    break;
                }
                if leaf_block < u64::from(bcnt) {
                    found_ext = Some((u64::from(sblk) + leaf_block) * u64::from(blocksize));
                    break;
                }
                leaf_block -= u64::from(bcnt);
            }
            if let Some(leaf_off) = found_ext {
                if let Some(lbuf) = read_vec(read_at, off + leaf_off, usize::from(leaf_node_size)) {
                    let rec_cnt = u16_be(&lbuf, 10);
                    if rec_cnt != 0 && lbuf[8] == 0xff {
                        let parent_id = u32_be(&lbuf, 16);
                        let ulen = u16_be(&lbuf, 20);
                        if parent_id == 1 && ulen <= 255 {
                            let blen = usize::from(ulen) * 2;
                            if 22 + blen <= lbuf.len() {
                                tb.set_utf8label(&lbuf[22..22 + blen], UlEncoding::Utf16Be);
                            }
                        }
                    }
                }
            }
        }
    }

    Some(tb.finish(b"filesystem", b"hfsplus", 1024, mag_bytes, false))
}

fn probe_hfs<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 1024, 2) {
        return None;
    }
    let mut h = [0u8; 168];
    if read_buf(read_at, 1024, &mut h) < 168 || &h[0..2] != b"BD" {
        return None;
    }
    if &h[124..126] == b"H+" || &h[124..126] == b"HX" {
        return None;
    }
    let blk_size = u32_be(&h, 20);
    if blk_size == 0 || (blk_size & 511) != 0 {
        return None;
    }
    let mut tb = TagBuilder::default();
    hfs_set_uuid(&mut tb, &h[116..124]);
    let llen = usize::from(h[36]).min(27);
    tb.set_label(&h[37..37 + llen]);
    Some(tb.finish(b"filesystem", b"hfs", 1024, b"BD".to_vec(), true))
}

fn probe_ufs<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    const MAGS: [u32; 6] = [
        0x1954_0119, 0x0001_1954, 0x0019_5612, 0x0009_5014, 0x0061_2195, 0x0523_1994,
    ];
    // fs_magic is at offset 0x55c (1372) in ufs_super_block (size ~ 1380)
    const MAGIC_OFF: usize = 0x55c;
    const FSIZE_OFF: usize = 52;
    const FSID_OFF: usize = 144;
    const UFS2_VOLNAME_OFF: usize = 680;

    for &kboff in &[0u64, 8, 64, 256] {
        let off = kboff * 1024;
        let mut sb = [0u8; 1380];
        if read_buf(read_at, off, &mut sb) < 1380 {
            continue;
        }
        let mag_le = u32_le(&sb, MAGIC_OFF);
        let mag_be = u32_be(&sb, MAGIC_OFF);
        let mut found = None;
        for &m in &MAGS {
            if mag_le == m || mag_be == m {
                found = Some((m, mag_be == m));
                break;
            }
        }
        let Some((magic, is_be)) = found else {
            continue;
        };
        let moff = off + MAGIC_OFF as u64;
        if is_hidden(hidden, moff, 4) {
            return None;
        }
        let mut tb = TagBuilder::default();
        if magic == 0x1954_0119 {
            tb.set_version(b"2".to_vec());
            tb.set_label(&sb[UFS2_VOLNAME_OFF..UFS2_VOLNAME_OFF + 32]);
        } else {
            tb.set_version(b"1".to_vec());
        }
        let id0 = if is_be { u32_be(&sb, FSID_OFF) } else { u32_le(&sb, FSID_OFF) };
        let id1 = if is_be { u32_be(&sb, FSID_OFF + 4) } else { u32_le(&sb, FSID_OFF + 4) };
        if id0 != 0 || id1 != 0 {
            tb.sprintf_uuid(&sb[FSID_OFF..FSID_OFF + 8], format!("{id0:08x}{id1:08x}").into_bytes());
        }
        let bsize = u64::from(if is_be { u32_be(&sb, FSIZE_OFF) } else { u32_le(&sb, FSIZE_OFF) });
        tb.set_fsblocksize(bsize);
        tb.set_block_size(bsize);
        tb.set_endianness(!is_be);
        return Some(tb.finish(
            b"filesystem",
            b"ufs",
            moff,
            sb[MAGIC_OFF..MAGIC_OFF + 4].to_vec(),
            false,
        ));
    }
    None
}

fn probe_ntfs<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 3, 8) {
        return None;
    }
    let mut ns = [0u8; 84];
    if read_buf(read_at, 0, &mut ns) < 84 || &ns[3..11] != b"NTFS    " {
        return None;
    }
    let sector_size = u16_le(&ns, 11);
    if !(256..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
        return None;
    }
    let spc_raw = ns[13];
    let sectors_per_cluster: u32 = match spc_raw {
        1 | 2 | 4 | 8 | 16 | 32 | 64 | 128 => u32::from(spc_raw),
        240..=249 => 1u32 << (256u32 - u32::from(spc_raw)),
        _ => return None,
    };
    if u32::from(sector_size).saturating_mul(sectors_per_cluster) > 2 * 1024 * 1024 {
        return None;
    }
    if u16_le(&ns, 14) != 0
        || u16_le(&ns, 17) != 0
        || u16_le(&ns, 19) != 0
        || u16_le(&ns, 22) != 0
        || u32_le(&ns, 32) != 0
        || ns[16] != 0
    {
        return None;
    }
    let cpmr = ns[64] as i8;
    let mft_rec_sz: u32 = if cpmr > 0 {
        if !matches!(cpmr, 1 | 2 | 4 | 8 | 16 | 32 | 64) {
            return None;
        }
        (cpmr as u32) * sectors_per_cluster * u32::from(sector_size)
    } else {
        if !(0xe1..=0xf7).contains(&ns[64]) {
            return None;
        }
        1u32 << (-cpmr as u32)
    };
    if mft_rec_sz < 4 {
        return None;
    }
    let num_sectors = u64_le(&ns, 40);
    let nr_clusters = num_sectors / u64::from(sectors_per_cluster);
    let mft_loc = u64_le(&ns, 48);
    let mft_mirr = u64_le(&ns, 56);
    if mft_loc > nr_clusters || mft_mirr > nr_clusters {
        return None;
    }

    let off = mft_loc
        .saturating_mul(u64::from(sector_size))
        .saturating_mul(u64::from(sectors_per_cluster));
    let mft0 = read_vec(read_at, off, mft_rec_sz as usize)?;
    if &mft0[0..4] != b"FILE" {
        return None;
    }
    let off_vol = off.saturating_add(3 * u64::from(mft_rec_sz));
    let mft3 = read_vec(read_at, off_vol, mft_rec_sz as usize)?;
    if &mft3[0..4] != b"FILE" {
        return None;
    }

    let mut tb = TagBuilder::default();
    let bytes_alloc = u32_le(&mft3, 28) as usize;
    let mut aoff = usize::from(u16_le(&mft3, 20));
    while aoff + 24 <= mft3.len() && aoff <= bytes_alloc {
        let atype = u32_le(&mft3, aoff);
        let alen = u32_le(&mft3, aoff + 4) as usize;
        if alen == 0 || atype == u32::MAX {
            break;
        }
        if atype == 0x60 {
            let val_len = u32_le(&mft3, aoff + 16) as usize;
            let val_off = usize::from(u16_le(&mft3, aoff + 20));
            if val_off <= mft3.len() - aoff && val_len <= mft3.len() - aoff - val_off {
                tb.set_utf8label(&mft3[aoff + val_off..aoff + val_off + val_len], UlEncoding::Utf16Le);
            }
            break;
        }
        aoff = aoff.saturating_add(alen);
    }

    tb.set_fsblocksize(u64::from(sector_size) * u64::from(sectors_per_cluster));
    tb.set_block_size(u64::from(sector_size));
    tb.set_fssize(num_sectors.saturating_mul(u64::from(sector_size)));
    let ser = u64_le(&ns, 72);
    tb.sprintf_uuid(&ns[72..80], format!("{ser:016X}").into_bytes());
    Some(tb.finish(b"filesystem", b"ntfs", 3, b"NTFS    ".to_vec(), false))
}

fn probe_cramfs<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    for off in [0u64, 512] {
        if is_hidden(hidden, off, 4) {
            continue;
        }
        let mut cs = [0u8; 64];
        if read_buf(read_at, off, &mut cs) < 64 {
            continue;
        }
        let is_le = if &cs[0..4] == b"\x45\x3d\xcd\x28" {
            true
        } else if &cs[0..4] == b"\x28\xcd\x3d\x45" {
            false
        } else {
            continue;
        };
        let rd32 = |o: usize| if is_le { u32_le(&cs, o) } else { u32_be(&cs, o) };
        let fsz = rd32(4);
        let flags = rd32(8);
        let v2 = (flags & 1) != 0;
        if v2 {
            if !(64..=65536).contains(&fsz) {
                return None;
            }
            let expected = rd32(32);
            let buf = read_vec(read_at, off, fsz as usize)?;
            let crc = !crc32_exclude(u32::MAX, &buf, 32, 4, 0);
            if crc != expected {
                return None;
            }
        }
        let mut tb = TagBuilder::default();
        tb.set_label(&cs[48..64]);
        tb.set_fssize(u64::from(fsz));
        tb.set_version(if v2 { b"2".to_vec() } else { b"1".to_vec() });
        tb.set_endianness(is_le);
        return Some(tb.finish(b"filesystem", b"cramfs", off, cs[0..4].to_vec(), false));
    }
    None
}

fn probe_minix<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut data = [0u8; 32];
    if read_buf(read_at, 1024, &mut data) < 32 {
        return None;
    }
    let m16_le = u16_le(&data, 16);
    let m3_le = u16_le(&data, 24);
    let (version, is_le, moff, mag_bytes) = if m16_le == 0x137f || m16_le == 0x138f {
        (1u32, true, 0x410u64, data[16..18].to_vec())
    } else if m16_le == 0x2468 || m16_le == 0x2478 {
        (2u32, true, 0x410u64, data[16..18].to_vec())
    } else if m3_le == 0x4d5a {
        (3u32, true, 0x418u64, data[24..26].to_vec())
    } else {
        let m16_be = u16_be(&data, 16);
        let m3_be = u16_be(&data, 24);
        if m16_be == 0x137f || m16_be == 0x138f {
            (1u32, false, 0x410u64, data[16..18].to_vec())
        } else if m16_be == 0x2468 || m16_be == 0x2478 {
            (2u32, false, 0x410u64, data[16..18].to_vec())
        } else if m3_be == 0x4d5a {
            (3u32, false, 0x418u64, data[24..26].to_vec())
        } else {
            return None;
        }
    };
    if is_hidden(hidden, moff, 2) {
        return None;
    }

    let r16 = |o: usize| if is_le { u16_le(&data, o) } else { u16_be(&data, o) };
    let r32 = |o: usize| if is_le { u32_le(&data, o) } else { u32_be(&data, o) };

    let (zones, ninodes, imaps, zmaps, firstz, zone_size, block_size): (u64, u64, u64, u64, u64, u16, u64) =
        if version == 3 {
            (
                u64::from(r32(20)),
                u64::from(r32(0)),
                u64::from(r16(6)),
                u64::from(r16(8)),
                u64::from(r16(10)),
                r16(12),
                u64::from(r16(28)),
            )
        } else {
            let state = r16(18);
            if (state & 0x0003) != state {
                return None;
            }
            (
                if version == 2 { u64::from(r32(20)) } else { u64::from(r16(2)) },
                u64::from(r16(0)),
                u64::from(r16(4)),
                u64::from(r16(6)),
                u64::from(r16(8)),
                r16(10),
                1024,
            )
        };

    if zone_size != 0 || ninodes == 0 || ninodes == u64::from(u32::MAX) {
        return None;
    }
    if imaps * 1024 * 8 < ninodes + 1 || firstz > zones || zmaps * 1024 * 8 < zones - firstz + 1 {
        return None;
    }

    let mut ext = [0u8; 2];
    if read_buf(read_at, 0x438, &mut ext) == 2 && &ext == b"\x53\xef" {
        return None;
    }
    let mut erofs = [0u8; 4];
    if read_buf(read_at, 0x400, &mut erofs) == 4 && &erofs == b"\xe2\xe1\xf5\xe0" {
        return None;
    }

    let mut tb = TagBuilder::default();
    tb.set_version(format!("{version}").into_bytes());
    tb.set_fsblocksize(block_size);
    tb.set_block_size(block_size);
    tb.set_endianness(is_le);
    Some(tb.finish(b"filesystem", b"minix", moff, mag_bytes, false))
}

fn probe_befs<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let (sb_off, moff) = if !is_hidden(hidden, 32, 4) {
        let mut bs = [0u8; 168];
        if read_buf(read_at, 0, &mut bs) == 168 && (&bs[32..36] == b"BFS1" || &bs[32..36] == b"1SFB") {
            (0u64, 32u64)
        } else if !is_hidden(hidden, 0x220, 4) {
            (0x200u64, 0x220u64)
        } else {
            return None;
        }
    } else if !is_hidden(hidden, 0x220, 4) {
        (0x200u64, 0x220u64)
    } else {
        return None;
    };

    let mut bs = [0u8; 168];
    if read_buf(read_at, sb_off, &mut bs) < 168 {
        return None;
    }
    let is_le = if u32_le(&bs, 32) == 0x4246_5331
        && u32_le(&bs, 68) == 0xdd12_1031
        && u32_le(&bs, 112) == 0x15b6_830e
        && u32_le(&bs, 36) == 0x4249_4745
    {
        true
    } else if u32_be(&bs, 32) == 0x4246_5331
        && u32_be(&bs, 68) == 0xdd12_1031
        && u32_be(&bs, 112) == 0x15b6_830e
        && u32_be(&bs, 36) == 0x4249_4745
    {
        false
    } else {
        return None;
    };

    let r16 = |b: &[u8], o: usize| if is_le { u16_le(b, o) } else { u16_be(b, o) };
    let r32 = |b: &[u8], o: usize| if is_le { u32_le(b, o) } else { u32_be(b, o) };
    let r64 = |b: &[u8], o: usize| if is_le { u64_le(b, o) } else { u64_be(b, o) };

    let block_size = r32(&bs, 40);
    let block_shift = r32(&bs, 44);
    let ag_shift = r32(&bs, 76);
    if !(10..=13).contains(&block_shift)
        || block_size != (1u32 << block_shift)
        || u64::from(ag_shift) + u64::from(block_shift) >= 64
    {
        return None;
    }

    let read_run = |ra: &mut F, run_bytes: &[u8]| -> Option<Vec<u8>> {
        let ag = r32(run_bytes, 0);
        let st = r16(run_bytes, 4);
        let ln = r16(run_bytes, 6);
        let off = ((u64::from(ag) << ag_shift) << block_shift).checked_add(u64::from(st) << block_shift)?;
        let len = (u64::from(ln) << block_shift) as usize;
        read_vec(ra, off, len)
    };

    // root_dir is at offset 116..124
    let bi = read_run(read_at, &bs[116..124])?;
    if r32(&bi, 0) != 0x3bbe_0ad9 {
        return None;
    }
    const INODE_SZ: usize = 232;
    if bi.len() < INODE_SZ {
        return None;
    }
    let bi_size = (u64::from(r16(&bs, 122)) << block_shift) as usize;
    let isz = r32(&bi, 64) as usize;
    let sd_total = bi_size.saturating_sub(INODE_SZ).min(isz);
    let mut off = 0usize;
    let mut vol_id_bytes: Option<[u8; 8]> = None;

    while off + 8 <= sd_total && INODE_SZ + off + 8 <= bi.len() {
        let sd = &bi[INODE_SZ + off..];
        let sdtype = r32(sd, 0);
        let nsz = usize::from(r16(sd, 4));
        let dsz = usize::from(r16(sd, 6));
        let sd_size = 8 + nsz + 3 + dsz + 1;
        if off + sd_size > sd_total || INODE_SZ + off + sd_size > bi.len() {
            break;
        }
        if sdtype == 0x554c_4c47
            && nsz == 12
            && dsz == 8
            && &sd[8..20] == b"be:volume_id"
        {
            let mut b8 = [0u8; 8];
            b8.copy_from_slice(&sd[8 + nsz + 3..8 + nsz + 3 + 8]);
            vol_id_bytes = Some(b8);
            break;
        }
        if sdtype == 0 && nsz == 0 && dsz == 0 {
            break;
        }
        off += sd_size;
    }

    // Check B+tree attributes if not found in small_data
    let attr_run = &bi[52..60];
    if vol_id_bytes.is_none() && (r32(attr_run, 0) != 0 || r16(attr_run, 4) != 0 || r16(attr_run, 6) != 0) {
        if let Some(abi) = read_run(read_at, attr_run) {
            if abi.len() >= INODE_SZ && r32(&abi, 0) == 0x3bbe_0ad9 {
                let ds = &abi[72..216];
                let get_tree_node = |ra: &mut F, start: i64, length: u32| -> Option<Vec<u8>> {
                    if start < 0 {
                        return None;
                    }
                    let max_dir = r64(ds, 96) as i64;
                    if start < max_dir {
                        let mut s = start;
                        for i in 0..12usize {
                            let run = &ds[i * 8..i * 8 + 8];
                            let br_len = (i64::from(r16(run, 6))) << block_shift;
                            if s < br_len {
                                if s + i64::from(length) > br_len {
                                    return None;
                                }
                                let roff = ((u64::from(r32(run, 0)) << ag_shift) << block_shift)
                                    + (u64::from(r16(run, 4)) << block_shift)
                                    + s as u64;
                                return read_vec(ra, roff, length as usize);
                            }
                            s -= br_len;
                        }
                    }
                    None
                };
                if let Some(bh) = get_tree_node(read_at, 0, 40) {
                    if r32(&bh, 0) == 0x69f6_c2e8 {
                        let mut node_ptr = r64(&bh, 16) as i64;
                        let bn_size = r32(&bh, 4);
                        if bn_size >= 28 {
                            for _ in 0..100 {
                                let Some(bn) = get_tree_node(read_at, node_ptr, bn_size) else {
                                    break;
                                };
                                let cnt = usize::from(r16(&bn, 24));
                                let klen = usize::from(r16(&bn, 26));
                                if cnt == 0 {
                                    break;
                                }
                                let kl_off = (28 + klen + 7) & !7;
                                let val_off = kl_off + cnt * 2;
                                if val_off + cnt * 8 > bn_size as usize || bn.len() < val_off + cnt * 8 {
                                    break;
                                }
                                let cmp_key = |idx: usize| -> Option<i32> {
                                    let kstart = if idx == 0 { 0 } else { usize::from(r16(&bn, kl_off + (idx - 1) * 2)) };
                                    let len1 = usize::from(r16(&bn, kl_off + idx * 2)).checked_sub(kstart)?;
                                    if kstart + len1 > klen {
                                        return None;
                                    }
                                    let k1 = &bn[28 + kstart..28 + kstart + len1];
                                    let k2 = b"be:volume_id";
                                    match k1.cmp(k2) {
                                        core::cmp::Ordering::Less => Some(-1),
                                        core::cmp::Ordering::Greater => Some(1),
                                        core::cmp::Ordering::Equal => Some(0),
                                    }
                                };
                                let overflow = r64(&bn, 16) as i64;
                                let last = cnt - 1;
                                let Some(c_last) = cmp_key(last) else { break };
                                let next_val = |idx: usize| r64(&bn, val_off + idx * 8) as i64;
                                if c_last == 0 {
                                    if overflow == -1 {
                                        let blk = next_val(last) as u64;
                                        if let Some(ab2) = read_vec(read_at, blk << block_shift, block_size as usize) {
                                            if ab2.len() >= INODE_SZ
                                                && r32(&ab2, 0) == 0x3bbe_0ad9
                                                && r32(&ab2, 60) == 0x554c_4c47
                                                && r64(&ab2, 208) == 8
                                                && r16(&ab2, 78) == 1
                                            {
                                                if let Some(ad) = read_run(read_at, &ab2[72..80]) {
                                                    if ad.len() >= 8 {
                                                        let mut b8 = [0u8; 8];
                                                        b8.copy_from_slice(&ad[..8]);
                                                        vol_id_bytes = Some(b8);
                                                    }
                                                }
                                            }
                                        }
                                        break;
                                    }
                                    node_ptr = next_val(last);
                                } else if c_last < 0 {
                                    node_ptr = overflow;
                                } else {
                                    let mut first = 0isize;
                                    let mut last_i = last as isize;
                                    let mut mid = 0usize;
                                    let mut last_cmp = 0;
                                    let mut resolved = false;
                                    while first <= last_i {
                                        mid = ((first + last_i) / 2) as usize;
                                        let Some(cm) = cmp_key(mid) else { resolved = true; break };
                                        last_cmp = cm;
                                        if cm == 0 {
                                            if overflow == -1 {
                                                let blk = next_val(mid) as u64;
                                                if let Some(ab2) = read_vec(read_at, blk << block_shift, block_size as usize) {
                                                    if ab2.len() >= INODE_SZ
                                                        && r32(&ab2, 0) == 0x3bbe_0ad9
                                                        && r32(&ab2, 60) == 0x554c_4c47
                                                        && r64(&ab2, 208) == 8
                                                        && r16(&ab2, 78) == 1
                                                    {
                                                        if let Some(ad) = read_run(read_at, &ab2[72..80]) {
                                                            if ad.len() >= 8 {
                                                                let mut b8 = [0u8; 8];
                                                                b8.copy_from_slice(&ad[..8]);
                                                                vol_id_bytes = Some(b8);
                                                            }
                                                        }
                                                    }
                                                }
                                                resolved = true;
                                            }
                                            break;
                                        }
                                        if cm < 0 {
                                            first = mid as isize + 1;
                                        } else {
                                            last_i = mid as isize - 1;
                                        }
                                    }
                                    if resolved {
                                        break;
                                    }
                                    if last_cmp < 0 {
                                        node_ptr = if mid + 1 < cnt { next_val(mid + 1) } else { overflow };
                                    } else {
                                        node_ptr = next_val(mid);
                                    }
                                }
                                if overflow == -1 {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut tb = TagBuilder::default();
    if bs[0] != 0 {
        tb.set_label(&bs[0..32]);
    }
    tb.set_version(if is_le { b"little-endian".to_vec() } else { b"big-endian".to_vec() });
    if let Some(vid) = vol_id_bytes {
        let v64 = r64(&vid, 0);
        if v64 != 0 {
            tb.sprintf_uuid(&vid, format!("{v64:016x}").into_bytes());
        }
    }
    tb.set_fsblocksize(u64::from(block_size));
    tb.set_block_size(u64::from(block_size));
    tb.set_endianness(is_le);
    Some(tb.finish(b"filesystem", b"befs", moff, bs[32..36].to_vec(), false))
}

fn probe_nilfs2<F>(size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    const SB_SZ: usize = 1024;
    let valid_sb = |sb: &[u8], is_bak: bool| -> bool {
        if sb.len() < SB_SZ || u16_le(sb, 6) != 0x3434 {
            return false;
        }
        if is_bak && u64_le(sb, 32) != size {
            return false;
        }
        let bytes = usize::from(u16_le(sb, 8));
        if !(20..=SB_SZ).contains(&bytes) {
            return false;
        }
        let seed = u32_le(sb, 12);
        let expected = u32_le(sb, 16);
        let crc = crc32_exclude(seed, &sb[..bytes], 16, 4, 0);
        crc == expected
    };

    let mut sbp = [0u8; SB_SZ];
    let v0 = read_buf(read_at, 0x400, &mut sbp) == SB_SZ && valid_sb(&sbp, false);

    let sbb_off = ((size / 0x200).saturating_sub(8)) * 0x200;
    let mut sbb = [0u8; SB_SZ];
    let v1 = read_buf(read_at, sbb_off, &mut sbb) == SB_SZ && valid_sb(&sbb, true);

    if !v0 && !v1 {
        return None;
    }
    let swp = v1 && (!v0 || u64_le(&sbp, 56) > u64_le(&sbb, 56));
    let sb = if swp { &sbb } else { &sbp };
    let magoff = (if swp { sbb_off } else { 0x400 }) + 6;
    if is_hidden(hidden, magoff, 2) {
        return None;
    }

    let mut tb = TagBuilder::default();
    if sb[168] != 0 {
        tb.set_label(&sb[168..248]);
    }
    tb.set_uuid(&sb[152..168]);
    tb.set_version(format!("{}", u32_le(sb, 0)).into_bytes());
    let l2bs = u32_le(sb, 20);
    if l2bs <= 6 {
        let bs = 1024u64 << l2bs;
        tb.set_fsblocksize(bs);
        tb.set_block_size(bs);
    }
    Some(tb.finish(b"filesystem", b"nilfs2", magoff, sb[6..8].to_vec(), false))
}

fn probe_exfat<F>(_size: u64, hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 3, 8) {
        return None;
    }
    let mut sb = [0u8; 512];
    if read_buf(read_at, 0, &mut sb) < 512 {
        return None;
    }
    if u16_le(&sb, 510) != 0xaa55
        || &sb[0..3] != b"\xeb\x76\x90"
        || &sb[3..11] != b"EXFAT   "
        || sb[11..64].iter().any(|&b| b != 0)
    {
        return None;
    }
    let bps_shift = sb[108];
    let spc_shift = sb[109];
    let nfats = sb[110];
    if !(1..=2).contains(&nfats) || !(9..=12).contains(&bps_shift) || spc_shift > 25 - bps_shift {
        return None;
    }
    let fat_off = u32_le(&sb, 80);
    let fat_len = u32_le(&sb, 84);
    let ch_off = u32_le(&sb, 88);
    let cl_cnt = u32_le(&sb, 92);
    let root_cl = u32_le(&sb, 96);
    let tot_fat = fat_len.saturating_mul(u32::from(nfats));
    if fat_off < 24
        || ch_off < tot_fat
        || fat_off > ch_off - tot_fat
        || ch_off > (1u32 << 31)
        || !(2..=cl_cnt.saturating_add(1)).contains(&root_cl)
    {
        return None;
    }

    let sec_sz = 1usize << bps_shift;
    let boot12 = read_vec(read_at, 0, sec_sz * 12)?;
    let mut csum = 0u32;
    for (i, &b) in boot12[..sec_sz * 11].iter().enumerate() {
        if i == 106 || i == 107 || i == 112 {
            continue;
        }
        csum = csum.rotate_right(1).wrapping_add(u32::from(b));
    }
    for i in 0..(sec_sz / 4) {
        if u32_le(&boot12, sec_sz * 11 + i * 4) != csum {
            return None;
        }
    }

    let mut tb = TagBuilder::default();
    let cl_sz = (sec_sz as u64) << spc_shift;
    let mut cl = root_cl;
    let mut off = ((u64::from(ch_off) + (u64::from(cl - 2) << spc_shift)) << bps_shift) as u64;
    for _ in 0..((256 * 1024 * 1024) / 32) {
        let mut ent = [0u8; 32];
        if read_buf(read_at, off, &mut ent) < 32 || ent[0] == 0 {
            break;
        }
        if ent[0] == 0x83 {
            let blen = (usize::from(ent[1]) * 2).min(22);
            tb.set_utf8label(&ent[2..2 + blen], UlEncoding::Utf16Le);
            break;
        }
        off += 32;
        if cl_sz != 0 && (off % cl_sz) == 0 {
            let fat_entry_off = (u64::from(fat_off) << bps_shift) + u64::from(cl) * 4;
            let mut nxt = [0u8; 4];
            if read_buf(read_at, fat_entry_off, &mut nxt) < 4 {
                break;
            }
            cl = u32_le(&nxt, 0);
            if !(2..=0x0fff_fff6).contains(&cl) {
                break;
            }
            off = (u64::from(ch_off) + (u64::from(cl - 2) << spc_shift)) << bps_shift;
        }
    }

    let vsn = &sb[100..104];
    tb.sprintf_uuid(
        vsn,
        format!("{:02X}{:02X}-{:02X}{:02X}", vsn[3], vsn[2], vsn[1], vsn[0]).into_bytes(),
    );
    tb.set_version(format!("{}.{}", sb[105], sb[104]).into_bytes());
    tb.set_fsblocksize(sec_sz as u64);
    tb.set_block_size(sec_sz as u64);
    tb.set_fssize((sec_sz as u64).saturating_mul(u64_le(&sb, 72)));
    Some(tb.finish(b"filesystem", b"exfat", 3, b"EXFAT   ".to_vec(), false))
}

fn probe_f2fs<F>(read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut sb = [0u8; 1148];
    if read_buf(read_at, 0x400, &mut sb) < 1148 || &sb[0..4] != b"\x10\x20\xf5\xf2" {
        return None;
    }
    let maj = u16_le(&sb, 4);
    let min = u16_le(&sb, 6);
    if maj == 1 && min == 0 {
        return Some(TagBuilder::default().finish(
            b"filesystem",
            b"f2fs",
            0x400,
            b"\x10\x20\xf5\xf2".to_vec(),
            false,
        ));
    }
    let csum_off = u32_le(&sb, 0x20) as usize;
    if csum_off != 0 {
        if csum_off % 4 != 0 || csum_off + 4 > 4096 {
            return None;
        }
        let buf = read_vec(read_at, 0x400, csum_off + 4)?;
        let expected = u32_le(&buf, csum_off);
        let crc = crc32_raw(0xf2f5_2010, &buf[..csum_off]);
        if crc != expected {
            return None;
        }
    }

    let mut tb = TagBuilder::default();
    if sb[0x7c] != 0 {
        tb.set_utf8label(&sb[0x7c..0x47c], UlEncoding::Utf16Le);
    }
    tb.set_uuid(&sb[0x6c..0x7c]);
    tb.set_version(format!("{maj}.{min}").into_bytes());
    let l2bs = u32_le(&sb, 0x10);
    if l2bs <= 16 {
        let bs = 1u64 << l2bs;
        tb.set_fsblocksize(bs);
        tb.set_block_size(bs);
        tb.set_fssize(u64_le(&sb, 0x24).saturating_mul(bs));
    }
    Some(tb.finish(b"filesystem", b"f2fs", 0x400, b"\x10\x20\xf5\xf2".to_vec(), false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_safe_strings() {
        assert_eq!(blkid_encode_string(b"foo bar/baz"), b"foo\\x20bar\\x2fbaz");
        assert_eq!(blkid_safe_string(b"foo  bar\nbaz"), b"foo_bar_baz");
        assert_eq!(blkid_safe_print(b"a\"b\nc\x80", false, b"\"\\"), b"a\\\"b^JcM-^@");
        assert_eq!(ul_encode_to_utf8(UlEncoding::Utf16Le, b"a\x00b\x00\x00\x00"), b"ab");
    }
}
