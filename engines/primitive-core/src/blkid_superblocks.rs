// SPDX-License-Identifier: GPL-3.0-or-later

//! Filesystem signature, label and UUID probes for file(1).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::byte_io::{
    read_u16_be as u16_be, read_u16_le as u16_le, read_u32_be as u32_be, read_u32_le as u32_le,
    read_u64_be as u64_be, read_u64_le as u64_le,
};
fn sha256(data: &[u8]) -> [u8; 32] {
    sha2_const::Sha256::new().update(data).finalize()
}
fn raw(crc: &crc::Crc<u32>, seed: u32, data: &[u8]) -> u32 {
    let mut d = crc.digest_with_initial(seed.reverse_bits());
    d.update(data);
    !d.finalize()
}
fn crc32_raw(seed: u32, data: &[u8]) -> u32 {
    static C: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);
    raw(&C, seed, data)
}
fn crc32c_raw(seed: u32, data: &[u8]) -> u32 {
    static C: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISCSI);
    raw(&C, seed, data)
}
pub fn crc32c_exclude(mut crc: u32, data: &[u8], excl_off: usize, excl_len: usize) -> u32 {
    for (i, &b) in data.iter().enumerate() {
        let x = if i >= excl_off && i < excl_off + excl_len {
            0
        } else {
            b
        };
        crc = crc32c_raw(crc, &[x]);
    }
    crc
}

pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    use crate::byte_io::{read_u32_le, read_u64_le};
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
    let mut h = if len >= 32 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while idx + 32 <= len {
            v1 = round(v1, read_u64_le(data, idx));
            v2 = round(v2, read_u64_le(data, idx + 8));
            v3 = round(v3, read_u64_le(data, idx + 16));
            v4 = round(v4, read_u64_le(data, idx + 24));
            idx += 32;
        }
        let mut acc = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        acc = merge_round(acc, v1);
        acc = merge_round(acc, v2);
        acc = merge_round(acc, v3);
        merge_round(acc, v4)
    } else {
        seed.wrapping_add(P5)
    };
    h = h.wrapping_add(len as u64);
    while idx + 8 <= len {
        h ^= round(0, read_u64_le(data, idx));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        idx += 8;
    }
    if idx + 4 <= len {
        h ^= u64::from(read_u32_le(data, idx)).wrapping_mul(P1);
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
    h ^ (h >> 32)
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

fn merge_utf16be_ascii(utf16: &[u8], ascii: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut a = 0usize;
    let mut u = 0usize;
    while u + 1 < len && a < len {
        if (0xD8..=0xDB).contains(&utf16[u]) && u + 3 < len && (0xDC..=0xDF).contains(&utf16[u + 2]) {
            out.extend_from_slice(&utf16[u..u + 4]);
            u += 2;
        }
        if ascii[a] == b'_' {
            out.push(utf16[u]);
            out.push(utf16[u + 1]);
        } else if utf16[u] == 0 && utf16[u + 1] == b'_' {
            out.push(0);
            out.push(ascii[a]);
        } else if utf16[u] == 0 && ascii[a].eq_ignore_ascii_case(&utf16[u + 1]) {
            out.push(0);
            out.push(if ascii[a].is_ascii_uppercase() {
                utf16[u + 1]
            } else {
                ascii[a]
            });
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

fn lvm2_calc_crc(data: &[u8]) -> u32 {
    const CRCTAB: [u32; 16] = [
        0x0000_0000,
        0x1db7_1064,
        0x3b6e_20c8,
        0x26d9_30ac,
        0x76dc_4190,
        0x6b6b_51f4,
        0x4db2_6158,
        0x5005_713c,
        0xedb8_8320,
        0xf00f_9344,
        0xd6d6_a3e8,
        0xcb61_b38c,
        0x9b64_c2b0,
        0x86d3_d2d4,
        0xa00a_e278,
        0xbdbd_f21c,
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
        let v = if is_le {
            b"LITTLE".to_vec()
        } else {
            b"BIG".to_vec()
        };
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

#[derive(Clone, Copy)]
struct IdInfo {
    name: &'static [u8],
    usage: &'static [u8],
    minsz: u64,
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

#[derive(Clone, Copy)]
enum CustomProbe {
    LinuxRaid,
    Lvm2,
    Luks,
    Vfat,
    Swap,
    Xfs,
    ExtFamily,
    Iso9660,
    Zfs,
    Ntfs,
    SquashFsPair,
    Btrfs,
    Exfat,
    F2fs,
    Erofs,
}

#[derive(Clone, Copy)]
struct SuperblockSpec {
    id: IdInfo,
    probe: CustomProbe,
}

impl SuperblockSpec {
    const fn custom(
        name: &'static [u8],
        usage: &'static [u8],
        minsz: u64,
        _tolerant: bool,
        probe: CustomProbe,
    ) -> Self {
        Self {
            id: IdInfo { name, usage, minsz },
            probe,
        }
    }
}

/// First-principles modern Linux superblock probe table (16 active filesystems & volume containers).
const SUPERBLOCK_SPECS: &[SuperblockSpec] = &[
    SuperblockSpec::custom(b"linux_raid_member", b"raid", 0, false, CustomProbe::LinuxRaid),
    SuperblockSpec::custom(b"LVM2_member", b"raid", 0, false, CustomProbe::Lvm2),
    SuperblockSpec::custom(b"crypto_LUKS", b"crypto", 0, false, CustomProbe::Luks),
    SuperblockSpec::custom(b"vfat", b"filesystem", 0, false, CustomProbe::Vfat),
    SuperblockSpec::custom(b"swap", b"other", 10 * 4096, false, CustomProbe::Swap),
    SuperblockSpec::custom(b"xfs", b"filesystem", 0, false, CustomProbe::Xfs),
    SuperblockSpec::custom(b"", b"", 0, false, CustomProbe::ExtFamily),
    SuperblockSpec::custom(b"iso9660", b"filesystem", 0, true, CustomProbe::Iso9660),
    SuperblockSpec::custom(
        b"zfs_member",
        b"filesystem",
        64 * 1024 * 1024,
        false,
        CustomProbe::Zfs,
    ),
    SuperblockSpec::custom(b"ntfs", b"filesystem", 0, false, CustomProbe::Ntfs),
    SuperblockSpec::custom(b"", b"", 0, false, CustomProbe::SquashFsPair),
    SuperblockSpec::custom(b"btrfs", b"filesystem", 1024 * 1024, false, CustomProbe::Btrfs),
    SuperblockSpec::custom(b"exfat", b"filesystem", 0, false, CustomProbe::Exfat),
    SuperblockSpec::custom(b"f2fs", b"filesystem", 0, false, CustomProbe::F2fs),
    SuperblockSpec::custom(b"erofs", b"filesystem", 0, false, CustomProbe::Erofs),
];

fn probe_btrfs<F>(hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    const OFF: u64 = 0x10000;
    if is_hidden(hidden, OFF + 0x40, 8) {
        return None;
    }
    let mut buf = [0u8; 4096];
    if read_buf(read_at, OFF, &mut buf) < 4096 || &buf[0x40..0x48] != b"_BHRfS_M" {
        return None;
    }
    let csum_ok = match u16_le(&buf, 0xc4) {
        0 => (!crc32c_raw(u32::MAX, &buf[32..4096])) == u32_le(&buf, 0),
        1 => xxh64(&buf[32..4096], 0) == u64_le(&buf, 0),
        2 => sha256(&buf[32..4096]) == buf[0..32],
        _ => true,
    };
    let sectorsize = u32_le(&buf, 0x90);
    if !csum_ok || sectorsize == 0 {
        return None;
    }
    let mut tb = TagBuilder::default();
    tb.set_label(&buf[0x12b..0x22b]);
    tb.set_uuid(&buf[0x20..0x30]);
    tb.set_uuid_as(b"UUID_SUB", &buf[0x10b..0x11b]);
    tb.set_fsblocksize(u64::from(sectorsize));
    tb.set_block_size(u64::from(sectorsize));
    let total_bytes = u64_le(&buf, 0x70);
    let shift = 31u32.saturating_sub(sectorsize.leading_zeros());
    tb.set_fslastblock(total_bytes >> shift);
    tb.set_fssize(total_bytes);
    Some(tb.finish(b"filesystem", b"btrfs", OFF + 0x40, b"_BHRfS_M".to_vec(), false))
}

fn probe_squashfs_pair<F>(
    hidden: &[(u64, u64)],
    safeprobe: bool,
    usages_filter: &(bool, Vec<Vec<u8>>),
    types_filter: &(bool, Vec<Vec<u8>>),
    read_at: &mut F,
) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 0, 4) {
        return None;
    }
    let mut sq = [0u8; 48];
    if read_buf(read_at, 0, &mut sq) != 48 {
        return None;
    }
    let (name, vermaj, vermin, is_le, is_v4) = if &sq[0..4] == b"hsqs" {
        let ma = u16_le(&sq, 28);
        let mi = u16_le(&sq, 30);
        if ma >= 4 {
            (b"squashfs".as_slice(), ma, mi, true, true)
        } else {
            (b"squashfs3".as_slice(), ma, mi, true, false)
        }
    } else if &sq[0..4] == b"sqsh" && u16_be(&sq, 28) <= 3 {
        (
            b"squashfs3".as_slice(),
            u16_be(&sq, 28),
            u16_be(&sq, 30),
            false,
            false,
        )
    } else {
        return None;
    };
    let id = IdInfo {
        name,
        usage: b"filesystem",
        minsz: 0,
    };
    if !check_id_filter(&id, safeprobe, usages_filter, types_filter) {
        return None;
    }
    let mut tb = TagBuilder::default();
    tb.set_version(format!("{vermaj}.{vermin}").into_bytes());
    let bsize = if is_v4 { u64::from(u32_le(&sq, 12)) } else { 1024 };
    tb.set_fsblocksize(bsize);
    tb.set_block_size(bsize);
    if is_v4 {
        tb.set_fssize(u64_le(&sq, 40));
    } else {
        tb.set_endianness(is_le);
    }
    Some(tb.finish(id.usage, id.name, 0, sq[0..4].to_vec(), false))
}

fn probe_erofs<F>(hidden: &[(u64, u64)], read_at: &mut F) -> Option<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if is_hidden(hidden, 1024, 4) {
        return None;
    }
    let mut sb = [0u8; 128];
    if read_buf(read_at, 1024, &mut sb) != 128 || &sb[0..4] != b"\xe2\xe1\xf5\xe0" {
        return None;
    }
    let blkszbits = sb[12];
    if !(9..=16).contains(&blkszbits) {
        return None;
    }
    if (u32_le(&sb, 8) & 1) != 0 {
        let bsz = 1usize << blkszbits;
        if bsz <= 1024 {
            return None;
        }
        let buf = read_vec(read_at, 1024, bsz - 1024)?;
        if crc32c_exclude(u32::MAX, &buf, 4, 4) != u32_le(&sb, 4) {
            return None;
        }
    }
    let mut tb = TagBuilder::default();
    tb.set_label(&sb[64..80]);
    tb.set_uuid(&sb[48..64]);
    let bsz = 1u64 << blkszbits;
    tb.set_fsblocksize(bsz);
    tb.set_block_size(bsz);
    tb.set_fssize(bsz * u64::from(u32_le(&sb, 36)));
    Some(tb.finish(b"filesystem", b"erofs", 1024, b"\xe2\xe1\xf5\xe0".to_vec(), false))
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
    read_superblocks(
        size,
        hidden,
        session_offset,
        safeprobe,
        usages_filter,
        types_filter,
        &mut is_covered_by_pt,
        &mut read_at,
    )
}

fn read_superblocks(
    size: u64,
    hidden: &[(u64, u64)],
    session_offset: u64,
    safeprobe: bool,
    usages_filter: &(bool, Vec<Vec<u8>>),
    types_filter: &(bool, Vec<Vec<u8>>),
    mut is_covered_by_pt: &mut dyn FnMut(u64, u64) -> bool,
    mut read_at: &mut dyn FnMut(u64, &mut [u8]) -> usize,
) -> Vec<ProbedSuperblock> {
    let mut out = Vec::new();
    if size <= 1024 {
        return out;
    }
    let push_res = |out: &mut Vec<ProbedSuperblock>, sb: ProbedSuperblock| -> bool {
        let stop_now = safeprobe && (size <= 1024 * 1440 || sb.usage == b"raid" || sb.usage == b"crypto");
        out.push(sb);
        stop_now
    };

    for spec in SUPERBLOCK_SPECS {
        match spec.probe {
            CustomProbe::ExtFamily => {
                if let Some(sb) =
                    probe_ext_family(size, hidden, safeprobe, usages_filter, types_filter, &mut read_at)
                {
                    if push_res(&mut out, sb) {
                        return out;
                    }
                }
                continue;
            }
            CustomProbe::SquashFsPair => {
                if let Some(sb) =
                    probe_squashfs_pair(hidden, safeprobe, usages_filter, types_filter, &mut read_at)
                {
                    if push_res(&mut out, sb) {
                        return out;
                    }
                }
                continue;
            }
            _ => {}
        }
        if size < spec.id.minsz || !check_id_filter(&spec.id, safeprobe, usages_filter, types_filter) {
            continue;
        }
        let found = match spec.probe {
            CustomProbe::LinuxRaid => probe_linux_raid(size, hidden, &mut is_covered_by_pt, &mut read_at),
            CustomProbe::Lvm2 => probe_lvm2(size, hidden, &mut read_at),
            CustomProbe::Luks => probe_luks(size, hidden, safeprobe, &mut read_at),
            CustomProbe::Vfat => probe_vfat(size, hidden, &mut read_at),
            CustomProbe::Swap => probe_swap(size, hidden, &mut read_at),
            CustomProbe::Xfs => probe_xfs(size, hidden, &mut read_at),
            CustomProbe::Iso9660 => probe_iso9660(size, hidden, session_offset, &mut read_at),
            CustomProbe::Zfs => probe_zfs(size, hidden, &mut is_covered_by_pt, &mut read_at),
            CustomProbe::Ntfs => probe_ntfs(size, hidden, &mut read_at),
            CustomProbe::Btrfs => probe_btrfs(hidden, &mut read_at),
            CustomProbe::Exfat => probe_exfat(size, hidden, &mut read_at),
            CustomProbe::F2fs => {
                if is_hidden(hidden, 0x400, 4) {
                    None
                } else {
                    probe_f2fs(&mut read_at)
                }
            }
            CustomProbe::Erofs => probe_erofs(hidden, &mut read_at),
            CustomProbe::ExtFamily | CustomProbe::SquashFsPair => None,
        };
        if let Some(sb) = found {
            if push_res(&mut out, sb) {
                return out;
            }
        }
    }

    if safeprobe && out.len() > 1 {
        if !out.iter().any(|s| !s.tolerant) {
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
            return Some(tb.finish(
                b"raid",
                b"LVM2_member",
                label_off + 24,
                b"LVM2 001".to_vec(),
                false,
            ));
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
        for &off in &[
            0x4000u64, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000,
        ] {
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
    let fat_size = fat_length.checked_mul(u32::from(fats))?;
    let dir_size =
        (u32::from(dir_entries) * 32).saturating_add(u32::from(sector_size) - 1) / u32::from(sector_size);
    let start_data_sect = u32::from(reserved).checked_add(fat_size)?;
    let overhead = start_data_sect.checked_add(dir_size)?;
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
        let entries = u64::from(vs_fat32_length) * u64::from(sector_size) / 4;
        let mut next = u32_le(&sec, 0x2c);
        let mut maxloop = 100u32;
        while next >= 2 && u64::from(next) < entries && maxloop > 0 {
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
            if read_buf(
                read_at,
                u64::from(fsinfo_sect) * u64::from(sector_size),
                &mut fsinfo,
            ) < 512
            {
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

fn swap_set_info<F>(tb: &mut TagBuilder, pagesize: u64, version: &[u8], read_at: &mut F) -> bool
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
        tb.set_fssize(block_size.saturating_mul(fslastblock));
    };

    // Order in superblocks.c: ext4dev, ext4, ext3, ext2, jbd
    let ext4dev_id = IdInfo {
        name: b"ext4dev",
        usage: b"filesystem",
        minsz: 0,
    };
    if check_id_filter(&ext4dev_id, safeprobe, usages_filter, types_filter)
        && (fi & 0x0008) == 0
        && (s_flags & 0x0004) != 0
    {
        let mut tb = TagBuilder::default();
        fill_common(4, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext4dev", 0x438, b"\x53\xef".to_vec(), false));
    }

    let ext4_id = IdInfo {
        name: b"ext4",
        usage: b"filesystem",
        minsz: 0,
    };
    if check_id_filter(&ext4_id, safeprobe, usages_filter, types_filter)
        && (fi & 0x0008) == 0
        && ((frc & !EXT3_RO_SUPP) != 0 || (fi & !EXT3_INCOMPAT_SUPP) != 0)
        && (s_flags & 0x0004) == 0
    {
        let mut tb = TagBuilder::default();
        fill_common(4, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext4", 0x438, b"\x53\xef".to_vec(), false));
    }

    let ext3_id = IdInfo {
        name: b"ext3",
        usage: b"filesystem",
        minsz: 0,
    };
    if check_id_filter(&ext3_id, safeprobe, usages_filter, types_filter)
        && (fc & 0x0004) != 0
        && (frc & !EXT3_RO_SUPP) == 0
        && (fi & !EXT3_INCOMPAT_SUPP) == 0
    {
        let mut tb = TagBuilder::default();
        fill_common(3, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext3", 0x438, b"\x53\xef".to_vec(), false));
    }

    let ext2_id = IdInfo {
        name: b"ext2",
        usage: b"filesystem",
        minsz: 0,
    };
    if check_id_filter(&ext2_id, safeprobe, usages_filter, types_filter)
        && (fc & 0x0004) == 0
        && (frc & !EXT2_RO_SUPP) == 0
        && (fi & !EXT2_INCOMPAT_SUPP) == 0
    {
        let mut tb = TagBuilder::default();
        fill_common(2, &mut tb);
        return Some(tb.finish(b"filesystem", b"ext2", 0x438, b"\x53\xef".to_vec(), false));
    }

    let jbd_id = IdInfo {
        name: b"jbd",
        usage: b"other",
        minsz: 0,
    };
    if check_id_filter(&jbd_id, safeprobe, usages_filter, types_filter) && (fi & 0x0008) != 0 {
        let mut tb = TagBuilder::default();
        fill_common(2, &mut tb);
        tb.set_uuid_as(b"LOGUUID", &es[0x68..0x78]);
        return Some(tb.finish(b"other", b"jbd", 0x438, b"\x53\xef".to_vec(), false));
    }

    None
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

    let is_str_empty =
        |s: &[u8]| s.first().copied().unwrap_or(0) == 0 || s.iter().all(|b| b.is_ascii_whitespace());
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
        let p_ascii = if is_hs {
            &pvd[hs_off..hs_off + 128]
        } else {
            &pvd[iso_off..iso_off + 128]
        };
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
            d[0] as char,
            d[1] as char,
            d[2] as char,
            d[3] as char,
            d[4] as char,
            d[5] as char,
            d[6] as char,
            d[7] as char,
            d[8] as char,
            d[9] as char,
            d[10] as char,
            d[11] as char,
            d[12] as char,
            d[13] as char,
            d[14] as char,
            d[15] as char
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
                tb.set_utf8label(
                    &mft3[aoff + val_off..aoff + val_off + val_len],
                    UlEncoding::Utf16Le,
                );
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
    // Count from the cluster heap, which need not be cluster-aligned.
    // Brent's cycle check needs one saved cluster and no extra FAT reads.
    let mut anchor = cl;
    let mut buf = [0u8; 4096];
    'chain: for step in 1..=(256 << 20) / cl_sz {
        let base = (u64::from(ch_off) << bps_shift) + u64::from(cl - 2) * cl_sz;
        let mut pos = 0;
        while pos < cl_sz {
            let len = (cl_sz - pos).min(buf.len() as u64) as usize;
            let n = read_buf(read_at, base + pos, &mut buf[..len]);
            for ent in buf[..n].chunks_exact(32) {
                if ent[0] == 0 { break 'chain; }
                if ent[0] == 0x83 {
                    let blen = (usize::from(ent[1]) * 2).min(22);
                    tb.set_utf8label(&ent[2..2 + blen], UlEncoding::Utf16Le);
                    break 'chain;
                }
            }
            if n < len { break 'chain; }
            pos += len as u64;
        }
        let index = u64::from(cl) * 4;
        if index >= u64::from(fat_len) << bps_shift { break; }
        let mut next = [0; 4];
        if read_buf(read_at, (u64::from(fat_off) << bps_shift) + index, &mut next) != 4 { break; }
        cl = u32::from_le_bytes(next);
        if cl < 2 || cl - 2 >= cl_cnt || cl >= 0xffff_fff7 || cl == root_cl || cl == anchor { break; }
        if (step + 1).is_power_of_two() { anchor = cl; }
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
mod fat_tests {
    use super::*;

    #[test]
    fn unaligned_heap_label_and_cycle() {
        let mut disk = vec![0u8; 29 * 512];
        disk[..11].copy_from_slice(b"\xeb\x76\x90EXFAT   ");
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        disk[108..111].copy_from_slice(&[9, 1, 1]);
        for (at, v) in [(80, 24u32), (84, 1), (88, 25), (92, 2), (96, 2),
                        (24 * 512 + 8, 3), (24 * 512 + 12, 2)] {
            disk[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        let mut sum = 0u32;
        for (i, &byte) in disk[..11 * 512].iter().enumerate() {
            if matches!(i, 106 | 107 | 112) { continue; }
            sum = sum.rotate_right(1).wrapping_add(u32::from(byte));
        }
        for bytes in disk[11 * 512..12 * 512].chunks_exact_mut(4) {
            bytes.copy_from_slice(&sum.to_le_bytes());
        }
        disk[25 * 512..].fill(0x85);
        for at in [None, Some(26 * 512), Some(28 * 512)] {
            if let Some(i) = at {
                disk[i..i + 4].copy_from_slice(&[0x83, 1, b'Q', 0]);
            }
            let mut reads = 0;
            let result = probe_exfat(disk.len() as u64, &[], &mut |off, out| {
                reads += 1;
                assert!(reads <= 8);
                out.copy_from_slice(&disk[off as usize..off as usize + out.len()]);
                out.len()
            }).unwrap();
            if let Some(i) = at {
                assert_eq!(result.label, b"Q");
                disk[i..i + 4].fill(0x85);
            } else {
                assert!(result.label.is_empty());
            }
        }
    }

    #[test]
    fn fat32_overhead_must_fit() {
        let mut boot = [0; 512];
        boot[11..17].copy_from_slice(&[0, 2, 1, 1, 0, 1]);
        boot[21] = 0xf8;
        boot[32..40].fill(0xff);
        boot[82..90].copy_from_slice(b"FAT32   ");
        assert!(probe_vfat(512, &[], &mut |offset, out| {
            assert_eq!(offset, 0);
            out.copy_from_slice(&boot);
            out.len()
        }).is_none());
    }
}
