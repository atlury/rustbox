// SPDX-License-Identifier: GPL-3.0-or-later

//! Filesystem signature, label, and UUID probes for `blkid`, `wipefs`, and `file`.

use alloc::{format, vec, vec::Vec};

use crate::byte_io::{
    read_u16_be as u16_be, read_u16_le as u16_le, read_u32_be as u32_be, read_u32_le as u32_le,
    read_u64_be as u64_be, read_u64_le as u64_le,
};
use crate::crc::{crc32_ieee_raw as crc32_raw, crc32c_raw};
pub use crate::digest::xxh64;

fn sha256(data: &[u8]) -> [u8; 32] {
    crate::digest::Sha256::new().update(data).finalize()
}

pub fn crc32c_exclude(mut crc: u32, data: &[u8], excl_off: usize, excl_len: usize) -> u32 {
    const ZEROS: [u8; 64] = [0u8; 64];
    let pre_end = excl_off.min(data.len());
    let excl_end = excl_off.saturating_add(excl_len).min(data.len());
    crc = crc32c_raw(crc, &data[..pre_end]);
    let mut rem = excl_end.saturating_sub(pre_end);
    while rem > 0 {
        let step = rem.min(ZEROS.len());
        crc = crc32c_raw(crc, &ZEROS[..step]);
        rem -= step;
    }
    crc32c_raw(crc, &data[excl_end..])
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
    let (mut a, mut u) = (0usize, 0usize);
    while u + 1 < len && a < len {
        if (0xD8..=0xDB).contains(&utf16[u]) && u + 3 < len && (0xDC..=0xDF).contains(&utf16[u + 2]) {
            if ascii[a] != b'_' {
                return None;
            }
            out.extend_from_slice(&utf16[u..u + 4]);
            a += 1;
            u += 4;
            continue;
        }
        if ascii[a] == b'_' {
            out.extend_from_slice(&utf16[u..u + 2]);
        } else if utf16[u] == 0 && utf16[u + 1] == b'_' {
            out.extend_from_slice(&[0, ascii[a]]);
        } else if utf16[u] == 0 && ascii[a].eq_ignore_ascii_case(&utf16[u + 1]) {
            let lo = if ascii[a].is_ascii_uppercase() { utf16[u + 1] } else { ascii[a] };
            out.extend_from_slice(&[0, lo]);
        } else {
            return None;
        }
        a += 1;
        u += 2;
    }
    while a < len {
        out.extend_from_slice(&[0, ascii[a]]);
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
    pub block_size: u64,
    pub tolerant: bool,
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

#[inline]
fn c_str_prefix(raw: &[u8]) -> &[u8] {
    raw.split(|&b| b == 0).next().unwrap_or(raw)
}

#[inline]
fn rtrim_ascii_ws(mut raw: &[u8]) -> Vec<u8> {
    while let [rest @ .., b] = raw {
        if !b.is_ascii_whitespace() {
            break;
        }
        raw = rest;
    }
    raw.to_vec()
}

fn trim_cstr_rtrim(raw: &[u8]) -> Vec<u8> {
    rtrim_ascii_ws(c_str_prefix(raw))
}

fn trim_cstr_both(raw: &[u8]) -> Vec<u8> {
    let mut s = c_str_prefix(raw);
    while let [b, rest @ ..] = s {
        if !b.is_ascii_whitespace() {
            break;
        }
        s = rest;
    }
    rtrim_ascii_ws(s)
}

fn format_uuid_dce(u: &[u8]) -> Vec<u8> {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
    .into_bytes()
}

fn read_buf<F: FnMut(u64, &mut [u8]) -> usize + ?Sized>(read_at: &mut F, offset: u64, out: &mut [u8]) -> usize {
    out.fill(0);
    read_at(offset, out)
}

fn read_vec<F: FnMut(u64, &mut [u8]) -> usize + ?Sized>(read_at: &mut F, offset: u64, size: usize) -> Option<Vec<u8>> {
    let mut v = vec![0u8; size];
    (read_at(offset, &mut v) >= size).then_some(v)
}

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
                i += 1;
                u32::from(src[i - 1]) | (u32::from(src[i]) << 8)
            }
            UlEncoding::Utf16Be => {
                if i + 2 > count {
                    break;
                }
                i += 1;
                (u32::from(src[i - 1]) << 8) | u32::from(src[i])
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
        if let Some(ch) = char::from_u32(c) {
            let mut tmp = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
        }
        i += 1;
    }
    out
}

#[derive(Default)]
struct TagBuilder {
    tags: Vec<(&'static [u8], Vec<u8>, bool)>,
    label: Vec<u8>,
    uuid: Vec<u8>,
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
        let v = rtrim_ascii_ws(&ul_encode_to_utf8(enc, raw));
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
        self.assign(name, v, !name.ends_with(b"_ID"));
        true
    }

    fn set_utf8_id_label(&mut self, name: &'static [u8], raw: &[u8], enc: UlEncoding) -> bool {
        let v = trim_cstr_both(&ul_encode_to_utf8(enc, raw));
        if v.is_empty() {
            return false;
        }
        self.assign(name, v, !name.ends_with(b"_ID"));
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
        if raw.first().copied().unwrap_or(0) == 0 {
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
            self.assign(b"VERSION", v, false);
        }
    }

    fn set_sec_type(&mut self, v: &'static [u8]) {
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
        self.assign(b"ENDIANNESS", if is_le { b"LITTLE".as_slice() } else { b"BIG" }.to_vec(), false);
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
            block_size: self.block_size,
            tolerant,
            tags: self.tags,
        }
    }
}

type ReadFn<'a> = &'a mut dyn FnMut(u64, &mut [u8]) -> usize;

pub fn probe_all_superblocks<F>(size: u64, safeprobe: bool, mut read_at: F) -> Vec<ProbedSuperblock>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let cache_cap = (size.min(4096)) as usize;
    let mut head_cache = [0u8; 4096];
    let mut head_got: Option<usize> = None;
    let mut cached = |offset: u64, dst: &mut [u8]| -> usize {
        if let Some(end) = offset.checked_add(dst.len() as u64)
            && end <= cache_cap as u64
            && !dst.is_empty()
        {
            let valid = *head_got.get_or_insert_with(|| read_at(0, &mut head_cache[..cache_cap]));
            let start = offset as usize;
            if start >= valid {
                return 0;
            }
            let n = dst.len().min(valid - start);
            dst[..n].copy_from_slice(&head_cache[start..start + n]);
            return n;
        }
        read_at(offset, dst)
    };
    read_superblocks(size, safeprobe, &mut cached)
}

fn read_superblocks(size: u64, safeprobe: bool, read_at: ReadFn<'_>) -> Vec<ProbedSuperblock> {
    let mut out = Vec::new();
    if size <= 1024 {
        return out;
    }
    let probes: &[(u64, fn(u64, bool, ReadFn<'_>) -> Option<ProbedSuperblock>)] = &[
        (0, |sz, _, r| probe_linux_raid(sz, r)),
        (0, |sz, _, r| probe_lvm2(sz, r)),
        (0, probe_luks),
        (0, |sz, _, r| probe_vfat(sz, r)),
        (10 * 4096, |sz, _, r| probe_swap(sz, r)),
        (0, |sz, _, r| probe_xfs(sz, r)),
        (0, |_, _, r| probe_ext_family(r)),
        (0, |_, _, r| probe_iso9660(r)),
        (64 << 20, |sz, _, r| probe_zfs(sz, r)),
        (0, |_, _, r| probe_ntfs(r)),
        (0, |_, _, r| probe_squashfs_pair(r)),
        (1 << 20, |_, _, r| probe_btrfs(r)),
        (0, |_, _, r| probe_exfat(r)),
        (0, |_, _, r| probe_f2fs(r)),
        (0, |_, _, r| probe_erofs(r)),
    ];
    for &(minsz, f) in probes {
        if size < minsz {
            continue;
        }
        if let Some(sb) = f(size, safeprobe, read_at) {
            let stop = safeprobe && (size <= 1024 * 1440 || sb.usage == b"raid" || sb.usage == b"crypto");
            out.push(sb);
            if stop {
                return out;
            }
        }
    }
    if safeprobe && out.len() > 1 && !out.iter().any(|s| !s.tolerant) {
        out.truncate(1);
    }
    out
}

fn probe_btrfs(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    const OFF: u64 = 0x10000;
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

fn probe_squashfs_pair(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut sq = [0u8; 48];
    if read_buf(read_at, 0, &mut sq) != 48 {
        return None;
    }
    let (name, vermaj, vermin, is_le, is_v4) = if &sq[0..4] == b"hsqs" {
        let (ma, mi) = (u16_le(&sq, 28), u16_le(&sq, 30));
        if ma >= 4 {
            (b"squashfs".as_slice(), ma, mi, true, true)
        } else {
            (b"squashfs3".as_slice(), ma, mi, true, false)
        }
    } else if &sq[0..4] == b"sqsh" && u16_be(&sq, 28) <= 3 {
        (b"squashfs3".as_slice(), u16_be(&sq, 28), u16_be(&sq, 30), false, false)
    } else {
        return None;
    };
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
    Some(tb.finish(b"filesystem", name, 0, sq[0..4].to_vec(), false))
}

fn probe_erofs(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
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

fn probe_linux_raid(size: u64, read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    const MD_RESERVED_BYTES: u64 = 0x10000;
    const MD_SB_MAGIC: u32 = 0xa92b_4efc;

    let probe_raid0 = |off: u64, read_at: ReadFn<'_>| -> Option<ProbedSuperblock> {
        if size < MD_RESERVED_BYTES {
            return None;
        }
        let mut sb = [0u8; 64];
        if read_buf(read_at, off, &mut sb) < 64 {
            return None;
        }
        let is_le = if u32_le(&sb, 0) == MD_SB_MAGIC {
            true
        } else if u32_be(&sb, 0) == MD_SB_MAGIC {
            false
        } else {
            return None;
        };
        let r32 = |o| if is_le { u32_le(&sb, o) } else { u32_be(&sb, o) };
        let mut uuid = [0u8; 16];
        uuid[0..4].copy_from_slice(&r32(20).to_be_bytes());
        let mi = r32(8);
        if mi >= 90 {
            for (k, o) in [(4, 52), (8, 56), (12, 60)] {
                uuid[k..k + 4].copy_from_slice(&r32(o).to_be_bytes());
            }
        }
        let md_size = u64::from(r32(32)) << 10;
        if size < md_size.saturating_add(MD_RESERVED_BYTES) || off < md_size {
            return None;
        }
        let mut tb = TagBuilder::default();
        tb.set_version(format!("{}.{mi}.{}", r32(4), r32(12)).into_bytes());
        tb.set_uuid(&uuid);
        Some(tb.finish(b"raid", b"linux_raid_member", off, sb[0..4].to_vec(), false))
    };

    let probe_raid1 = |off: u64, ver: &'static [u8], read_at: ReadFn<'_>| -> Option<ProbedSuperblock> {
        let mut sb = [0u8; 256];
        if read_buf(read_at, off, &mut sb) < 256
            || u32_le(&sb, 0) != MD_SB_MAGIC
            || u32_le(&sb, 4) != 1
            || u64_le(&sb, 144) != (off >> 9)
        {
            return None;
        }
        let csum_sz = 256usize.saturating_add((u32_le(&sb, 220) as usize).saturating_mul(2));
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
        if ((csum >> 32).wrapping_add(csum & 0xffff_ffff)) as u32 != expected {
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
        if let Some(sb) = probe_raid0(sboff, read_at) {
            return Some(sb);
        }
        if let Some(sb) = probe_raid1((size & !0xfffu64).saturating_sub(0x2000), b"1.0", read_at) {
            return Some(sb);
        }
    }
    probe_raid1(0, b"1.1", read_at).or_else(|| probe_raid1(0x1000, b"1.2", read_at))
}

fn probe_lvm2(size: u64, read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    for sector in 0u64..4 {
        let label_off = sector * 512;
        if size < label_off + 512 {
            continue;
        }
        let mut buf = [0u8; 512];
        if read_buf(read_at, label_off, &mut buf) < 512 {
            continue;
        }
        if &buf[0..8] == b"LABELONE"
            && &buf[24..32] == b"LVM2 001"
            && u64_le(&buf, 8) == sector
            && crc32_raw(0xf597_a6cf, &buf[20..512]) == u32_le(&buf, 16)
        {
            let mut tb = TagBuilder::default();
            tb.sprintf_uuid(&buf[32..64], format_lvm_uuid(&buf[32..64]));
            tb.set_version(b"LVM2 001".to_vec());
            return Some(tb.finish(b"raid", b"LVM2_member", label_off + 24, b"LVM2 001".to_vec(), false));
        }
    }
    None
}

fn probe_luks(size: u64, safeprobe: bool, read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut parse_luks = |offset: u64, magic: &[u8; 6]| -> Option<ProbedSuperblock> {
        if size < offset + 264 {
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
        if ver == 1 || ver == 2 {
            tb.strncpy_uuid(&hdr[168..208]);
        }
        if ver == 2 {
            tb.set_label(&hdr[24..72]);
            tb.set_id_label(b"SUBSYSTEM", &hdr[208..256]);
        }
        Some(tb.finish(b"crypto", b"crypto_LUKS", offset, magic.to_vec(), false))
    };

    if let Some(sb) = parse_luks(0, b"LUKS\xba\xbe") {
        return Some(sb);
    }
    if !safeprobe {
        for off in [0x4000u64, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000] {
            if let Some(sb) = parse_luks(off, b"SKUL\xba\xbe") {
                return Some(sb);
            }
        }
    }
    None
}

fn is_bitlocker(read_at: ReadFn<'_>) -> bool {
    let mut hdr = [0u8; 512];
    if read_buf(read_at, 0, &mut hdr) < 512 {
        return false;
    }
    if &hdr[0..11] == b"\xeb\x52\x90-FVE-FS-" {
        return true;
    }
    let fve_off = if &hdr[0..11] == b"\xeb\x58\x90-FVE-FS-" {
        u64_le(&hdr, 176)
    } else if &hdr[0..11] == b"\xeb\x58\x90MSWIN4.1" {
        u64_le(&hdr, 440)
    } else {
        return false;
    };
    if fve_off == 0 || fve_off % 64 != 0 {
        return false;
    }
    let mut fve = [0u8; 112];
    if read_buf(read_at, fve_off, &mut fve) < 112 || &fve[0..8] != b"-FVE-FS-" {
        return false;
    }
    (48..=1_048_576).contains(&(u32_le(&fve, 64) as usize))
}

fn probe_vfat(size: u64, read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    if size < 512 {
        return None;
    }
    let mut sec = [0u8; 512];
    if read_buf(read_at, 0, &mut sec) < 512 {
        return None;
    }
    let (mag_off, mag_bytes) = [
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
    .find(|&(off, m)| &sec[off as usize..off as usize + m.len()] == m)?;

    if mag_bytes.len() <= 2
        && (sec[510] != 0x55
            || sec[511] != 0xAA
            || &sec[0x36..0x3e] == b"JFS     "
            || &sec[0x36..0x3e] == b"HPFS    ")
    {
        return None;
    }

    let (fats, reserved, media, cluster_size) = (sec[16], u16_le(&sec, 14), sec[21], sec[13]);
    let sector_size = u16_le(&sec, 11);
    if fats == 0
        || reserved == 0
        || (media < 0xf8 && media != 0xf0)
        || !cluster_size.is_power_of_two()
        || !sector_size.is_power_of_two()
        || !(512..=4096).contains(&sector_size)
    {
        return None;
    }
    let dir_entries = u16_le(&sec, 17);
    let mut sect_count = u32::from(u16_le(&sec, 19));
    if sect_count == 0 {
        sect_count = u32_le(&sec, 32);
    }
    let (ms_fat_length, vs_fat32_length) = (u16_le(&sec, 22), u32_le(&sec, 36));
    let fat_length = if ms_fat_length != 0 { u32::from(ms_fat_length) } else { vs_fat32_length };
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
    if cluster_count > max_count || is_bitlocker(read_at) {
        return None;
    }

    let search_fat_label = |root_off: u64, entries: u32, read_at: ReadFn<'_>| -> Option<[u8; 11]> {
        for i in 0..entries {
            let mut ent = [0u8; 32];
            if read_buf(read_at, root_off + u64::from(i) * 32, &mut ent) < 32 || ent[0] == 0x00 {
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
            let next_off =
                (u64::from(start_data_sect) + u64::from(next - 2) * u64::from(cluster_size)) * u64::from(sector_size);
            if let Some(lbl) = search_fat_label(next_off, buf_size / 32, read_at) {
                vol_label = Some(lbl);
                break;
            }
            let fat_entry_off = u64::from(reserved) * u64::from(sector_size) + u64::from(next) * 4;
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
            let (s1, s2) = (&fsinfo[0..4], &fsinfo[484..488]);
            if (s1 != b"RRaA" && s1 != b"RRdA" && s1 != b"\0\0\0\0") || (s2 != b"rrAa" && s2 != b"\0\0\0\0") {
                return None;
            }
        }
    }

    if let Some(bl) = boot_label.filter(|&b| b != b"NO NAME    ") {
        tb.set_id_label(b"LABEL_FATBOOT", bl);
    }
    if let Some(ref vl) = vol_label {
        tb.set_label(vl);
    }
    if let Some(ser) = vol_serno {
        tb.sprintf_uuid(ser, format!("{:02X}{:02X}-{:02X}{:02X}", ser[3], ser[2], ser[1], ser[0]).into_bytes());
    }
    if let Some(v) = version {
        tb.set_version(v.to_vec());
    }
    tb.set_fsblocksize(u64::from(cluster_size) * u64::from(sector_size));
    tb.set_block_size(u64::from(sector_size));
    tb.set_fssize(u64::from(sector_size) * u64::from(sect_count));
    Some(tb.finish(b"filesystem", b"vfat", mag_off, mag_bytes.to_vec(), false))
}

fn probe_swap(size: u64, read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut b0 = [0u8; 8];
    if read_buf(read_at, 0, &mut b0) == 8 && &b0 == b"\xed\xc3\x02\xe9\x98\x56\xe5\x0c" {
        return None;
    }
    for sboff in [0xff6u64, 0x1ff6, 0x3ff6, 0x7ff6, 0xfff6] {
        if size < sboff + 10 {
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
            let mut hdr = [0u8; 512];
            if read_buf(read_at, 1024, &mut hdr) < 512 {
                continue;
            }
            let is_le = if u32_le(&hdr, 0) == 1 {
                true
            } else if u32_be(&hdr, 0) == 1 {
                false
            } else {
                continue;
            };
            let lastpage = if is_le { u32_le(&hdr, 4) } else { u32_be(&hdr, 4) };
            if lastpage == 0 {
                continue;
            }
            let pagesize = sboff + 10;
            let mut tb = TagBuilder::default();
            tb.set_endianness(is_le);
            tb.set_fsblocksize(pagesize);
            tb.set_fssize(pagesize * u64::from(lastpage));
            tb.set_fslastblock(u64::from(lastpage) + 1);
            if u32_le(&hdr, 172) == 0 && u32_le(&hdr, 176) == 0 {
                tb.set_label(&hdr[28..44]);
                tb.set_uuid(&hdr[12..28]);
            }
            tb.set_version(b"1".to_vec());
            return Some(tb.finish(b"other", b"swap", sboff, tail.to_vec(), false));
        }
    }
    None
}

fn probe_xfs(size: u64, read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    if size < 512 {
        return None;
    }
    let mut sb = [0u8; 264];
    if read_buf(read_at, 0, &mut sb) < 264 || &sb[0..4] != b"XFSB" {
        return None;
    }
    let (blocksize, dblocks, logstart) = (u32_be(&sb, 4), u64_be(&sb, 8), u64_be(&sb, 48));
    let (rextsize, agblocks, agcount, logblocks) =
        (u32_be(&sb, 80), u32_be(&sb, 84), u32_be(&sb, 88), u32_be(&sb, 96));
    let (versionnum, sectsize, inodesize) = (u16_be(&sb, 100), u16_be(&sb, 102), u16_be(&sb, 104));
    let (blocklog, sectlog, inodelog, inopblog, imax_pct) = (sb[120], sb[121], sb[122], sb[123], sb[127]);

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
    let max_dblocks = u64::from(agcount) * u64::from(agblocks);
    let min_dblocks = u64::from(agcount - 1) * u64::from(agblocks) + 64;
    if !(4096..=1024 * 1024 * 1024).contains(&rtext_bytes)
        || imax_pct > 100
        || dblocks == 0
        || dblocks > max_dblocks
        || dblocks < min_dblocks
    {
        return None;
    }
    if (versionnum & 0x0f) == 5 {
        if (versionnum & 0x8000) == 0 || (u32_be(&sb, 200) & 0x0100) == 0 {
            return None;
        }
        let sec = read_vec(read_at, 0, sectsize as usize)?;
        if (crc32c_exclude(u32::MAX, &sec, 224, 4) ^ u32::MAX) != u32_le(&sec, 224) {
            return None;
        }
    }

    let mut tb = TagBuilder::default();
    if sb[108] != 0 {
        tb.set_label(&sb[108..120]);
    }
    tb.set_uuid(&sb[32..48]);
    let avail = dblocks.saturating_sub(if logstart != 0 { u64::from(logblocks) } else { 0 });
    tb.set_fssize(avail.saturating_mul(u64::from(blocksize)));
    tb.set_fslastblock(dblocks);
    tb.set_fsblocksize(u64::from(blocksize));
    tb.set_block_size(u64::from(sectsize));
    Some(tb.finish(b"filesystem", b"xfs", 0, b"XFSB".to_vec(), false))
}

fn probe_ext_family(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut es = [0u8; 1024];
    if read_buf(read_at, 0x400, &mut es) < 1024 || &es[0x38..0x3a] != b"\x53\xef" {
        return None;
    }
    let (frc, fi, fc) = (u32_le(&es, 0x64), u32_le(&es, 0x60), u32_le(&es, 0x5c));
    if (frc & 0x0400) != 0 {
        if crc32c_raw(u32::MAX, &es[..0x3fc]) != u32_le(&es, 0x3fc) {
            return None;
        }
    } else if u32_le(&es, 0x18) >= 256 {
        return None;
    }

    const EXT2_RO: u32 = 0x0007;
    const EXT2_INC: u32 = 0x0012;
    const EXT3_RO: u32 = 0x0007;
    const EXT3_INC: u32 = 0x0016;
    let s_flags = u32_le(&es, 0x160);

    let (ver, usage, name): (u32, &'static [u8], &'static [u8]) =
        if (fi & 0x0008) == 0 && (s_flags & 0x0004) != 0 {
            (4, b"filesystem", b"ext4dev")
        } else if (fi & 0x0008) == 0 && ((frc & !EXT3_RO) != 0 || (fi & !EXT3_INC) != 0) && (s_flags & 0x0004) == 0 {
            (4, b"filesystem", b"ext4")
        } else if (fc & 0x0004) != 0 && (frc & !EXT3_RO) == 0 && (fi & !EXT3_INC) == 0 {
            (3, b"filesystem", b"ext3")
        } else if (fc & 0x0004) == 0 && (frc & !EXT2_RO) == 0 && (fi & !EXT2_INC) == 0 {
            (2, b"filesystem", b"ext2")
        } else if (fi & 0x0008) != 0 {
            (2, b"other", b"jbd")
        } else {
            return None;
        };

    let mut tb = TagBuilder::default();
    if es[0x78] != 0 {
        tb.set_label(&es[0x78..0x88]);
    }
    tb.set_uuid(&es[0x68..0x78]);
    if (fc & 0x0004) != 0 {
        tb.set_uuid_as(b"EXT_JOURNAL", &es[0xd0..0xe0]);
    }
    if ver != 2 && (fi & !EXT2_INC) == 0 {
        tb.set_sec_type(b"ext2");
    }
    tb.set_version(format!("{}.{}", u32_le(&es, 0x4c), u16_le(&es, 0x3e)).into_bytes());
    let log_bsize = u32_le(&es, 0x18);
    let mut block_size = 0u64;
    if log_bsize < 32 {
        block_size = 1024u64 << log_bsize;
        tb.set_fsblocksize(block_size);
        tb.set_block_size(block_size);
    }
    let fslastblock = u64::from(u32_le(&es, 0x04))
        | if (fi & 0x0080) != 0 { u64::from(u32_le(&es, 0x150)) << 32 } else { 0 };
    tb.set_fslastblock(fslastblock);
    tb.set_fssize(block_size.saturating_mul(fslastblock));
    if name == b"jbd" {
        tb.set_uuid_as(b"LOGUUID", &es[0x68..0x78]);
    }
    Some(tb.finish(usage, name, 0x438, b"\x53\xef".to_vec(), false))
}

fn probe_iso9660(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut m5 = [0u8; 5];
    let (is_hs, magic_offset, magic_bytes) = if read_buf(read_at, 0x8001, &mut m5) == 5 && &m5 == b"CD001" {
        (false, 0x8001u64, b"CD001".to_vec())
    } else if read_buf(read_at, 0x8009, &mut m5) == 5 && &m5 == b"CDROM" {
        (true, 0x8009u64, b"CDROM".to_vec())
    } else {
        return None;
    };

    let mut boot: Option<[u8; 80]> = None;
    let mut pvd: Option<[u8; 888]> = None;
    let mut joliet: Option<[u8; 888]> = None;
    for i in 0..16u64 {
        let doff = 0x8000 + i * 0x800 + if is_hs { 8 } else { 0 };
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
        } else if !is_hs && joliet.is_none() && desc[0] == 2 && matches!(&desc[88..91], b"%/@" | b"%/C" | b"%/E") {
            joliet = Some(desc);
        }
        if boot.is_some() && pvd.is_some() && (is_hs || joliet.is_some()) {
            break;
        }
    }

    let pvd = pvd?;
    let logical_block_size = u16_le(&pvd, 128);
    if logical_block_size == 0 {
        return None;
    }
    let rdr = &pvd[if is_hs { 180..214 } else { 156..190 }];
    let (root_lba, root_len) = (u32_le(rdr, 2), u32_le(rdr, 10));
    if root_len < 34 {
        return None;
    }
    let rdata = read_vec(
        read_at,
        u64::from(root_lba) * u64::from(logical_block_size),
        (root_len as usize).min(2048),
    )?;
    if rdata[0] < 34 || rdata[32] != 1 || rdata[33] != 0 || u32_le(&rdata, 2) != root_lba {
        return None;
    }

    let mut tb = TagBuilder::default();
    tb.set_fsblocksize(u64::from(logical_block_size));
    tb.set_block_size(u64::from(logical_block_size));
    tb.set_fssize(u64::from(u32_le(&pvd, 80)) * u64::from(logical_block_size));

    let is_str_empty = |s: &[u8]| s.first().copied().unwrap_or(0) == 0 || s.iter().all(u8::is_ascii_whitespace);
    let is_u16_empty = |s: &[u8]| s.chunks_exact(2).all(|c| c[0] == 0 && c[1].is_ascii_whitespace());

    if let Some(ref j) = joliet {
        for (tag, range) in [(b"SYSTEM_ID".as_slice(), 8..40), (b"VOLUME_SET_ID", 190..318)] {
            let len = range.len();
            if let Some(m) = merge_utf16be_ascii(&j[range.clone()], &pvd[range.clone()], len) {
                tb.set_utf8_id_label(tag, &m, UlEncoding::Utf16Be);
            } else {
                tb.set_utf8_id_label(tag, &j[range], UlEncoding::Utf16Be);
            }
        }
    } else {
        tb.set_id_label(b"SYSTEM_ID", &pvd[8..40]);
        let vsi = if is_hs { 214 } else { 190 };
        tb.set_id_label(b"VOLUME_SET_ID", &pvd[vsi..vsi + 128]);
    }

    for (name, hs_off, iso_off) in [
        (b"PUBLISHER_ID".as_slice(), 342, 318),
        (b"DATA_PREPARER_ID", 470, 446),
        (b"APPLICATION_ID", 598, 574),
    ] {
        let p_ascii = &pvd[if is_hs { hs_off..hs_off + 128 } else { iso_off..iso_off + 128 }];
        let ascii_empty = is_str_empty(p_ascii) || p_ascii[0] == b'_';
        if let Some(ref j) = joliet {
            let ju = &j[iso_off..iso_off + 128];
            let u_empty = is_u16_empty(ju) || (ju[0] == 0 && ju[1] == b'_');
            if !u_empty && !ascii_empty {
                if let Some(m) = merge_utf16be_ascii(ju, p_ascii, 128) {
                    tb.set_utf8_id_label(name, &m, UlEncoding::Utf16Be);
                    continue;
                }
            }
            if !u_empty {
                tb.set_utf8_id_label(name, ju, UlEncoding::Utf16Be);
                continue;
            }
        }
        if !ascii_empty {
            tb.set_id_label(name, p_ascii);
        }
    }

    let set_iso_uuid = |tb: &mut TagBuilder, dt: &[u8], off_b: u8| -> bool {
        let d = &dt[..16];
        if d.iter().all(|&b| b == b'0') && off_b == 0 {
            return false;
        }
        let mut u = Vec::with_capacity(22);
        for (idx, &ch) in d.iter().enumerate() {
            if matches!(idx, 4 | 6 | 8 | 10 | 12 | 14) {
                u.push(b'-');
            }
            u.push(ch);
        }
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

fn probe_zfs(size: u64, read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    const VDEV_LABEL_SIZE: u64 = 256 * 1024;
    const VDEV_LABEL_NVPAIR: u64 = 16 * 1024;
    const VDEV_PHYS_SIZE: usize = 112 * 1024;
    if size < 64 * 1024 * 1024 {
        return None;
    }

    let parse_nvlist = |buf: &[u8], find_label: bool, tb: &mut TagBuilder| -> bool {
        let (mut pos, mut rem, mut dir_lvl) = (12usize, buf.len().saturating_sub(12), 0u32);
        let (mut state, mut guid, mut txg, mut found) = (u64::MAX, 0u64, 0u64, 0u32);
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
                    match name {
                        b"guid" => guid = v,
                        b"state" => state = v,
                        b"txg" => txg = v,
                        _ => {}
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
                } else if dtype == 8 {
                    if max_val < 16 {
                        return false;
                    }
                    let v = u64_be(buf, val_pos + 8);
                    match name {
                        b"guid" if dir_lvl == 0 => {
                            tb.assign(b"UUID_SUB", format!("{v}").into_bytes(), true);
                            found += 1;
                        }
                        b"pool_guid" if dir_lvl == 0 => {
                            tb.sprintf_uuid(&v.to_ne_bytes(), format!("{v}").into_bytes());
                            found += 1;
                        }
                        b"ashift" => {
                            if v < 32 {
                                tb.set_fsblocksize(1u64 << v);
                                tb.set_block_size(1u64 << v);
                            }
                            found += 1;
                        }
                        b"version" if dir_lvl == 0 => {
                            tb.set_version(format!("{v}").into_bytes());
                            found += 1;
                        }
                        _ => {}
                    }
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
        let base = l * VDEV_LABEL_SIZE + if l < 2 { 0 } else { size - 4 * VDEV_LABEL_SIZE - blk_align };
        let off = base + VDEV_LABEL_NVPAIR;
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

fn probe_ntfs(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut ns = [0u8; 84];
    if read_buf(read_at, 0, &mut ns) < 84 || &ns[3..11] != b"NTFS    " {
        return None;
    }
    let sector_size = u16_le(&ns, 11);
    if !(256..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
        return None;
    }
    let sectors_per_cluster: u32 = match ns[13] {
        s @ (1 | 2 | 4 | 8 | 16 | 32 | 64 | 128) => u32::from(s),
        s @ 240..=249 => 1u32 << (256u32 - u32::from(s)),
        _ => return None,
    };
    if u32::from(sector_size).saturating_mul(sectors_per_cluster) > 2 * 1024 * 1024
        || u16_le(&ns, 14) != 0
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
    } else if (0xe1..=0xf7).contains(&ns[64]) {
        1u32 << (-cpmr as u32)
    } else {
        return None;
    };
    let num_sectors = u64_le(&ns, 40);
    let nr_clusters = num_sectors / u64::from(sectors_per_cluster);
    let mft_loc = u64_le(&ns, 48);
    if mft_rec_sz < 4 || mft_loc > nr_clusters || u64_le(&ns, 56) > nr_clusters {
        return None;
    }

    let off = mft_loc
        .saturating_mul(u64::from(sector_size))
        .saturating_mul(u64::from(sectors_per_cluster));
    let mft0 = read_vec(read_at, off, mft_rec_sz as usize)?;
    if &mft0[0..4] != b"FILE" {
        return None;
    }
    let mft3 = read_vec(read_at, off.saturating_add(3 * u64::from(mft_rec_sz)), mft_rec_sz as usize)?;
    if &mft3[0..4] != b"FILE" {
        return None;
    }

    let mut tb = TagBuilder::default();
    let bytes_alloc = u32_le(&mft3, 28) as usize;
    let mut aoff = usize::from(u16_le(&mft3, 20));
    while aoff + 24 <= mft3.len() && aoff <= bytes_alloc {
        let (atype, alen) = (u32_le(&mft3, aoff), u32_le(&mft3, aoff + 4) as usize);
        if alen == 0 || atype == u32::MAX {
            break;
        }
        if atype == 0x60 {
            let (val_len, val_off) = (u32_le(&mft3, aoff + 16) as usize, usize::from(u16_le(&mft3, aoff + 20)));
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
    tb.sprintf_uuid(&ns[72..80], format!("{:016X}", u64_le(&ns, 72)).into_bytes());
    Some(tb.finish(b"filesystem", b"ntfs", 3, b"NTFS    ".to_vec(), false))
}

fn probe_exfat(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut sb = [0u8; 512];
    if read_buf(read_at, 0, &mut sb) < 512
        || u16_le(&sb, 510) != 0xaa55
        || &sb[0..11] != b"\xeb\x76\x90EXFAT   "
        || sb[11..64].iter().any(|&b| b != 0)
    {
        return None;
    }
    let (bps_shift, spc_shift, nfats) = (sb[108], sb[109], sb[110]);
    if !(1..=2).contains(&nfats) || !(9..=12).contains(&bps_shift) || spc_shift > 25 - bps_shift {
        return None;
    }
    let (fat_off, fat_len, ch_off, cl_cnt, root_cl) = (
        u32_le(&sb, 80),
        u32_le(&sb, 84),
        u32_le(&sb, 88),
        u32_le(&sb, 92),
        u32_le(&sb, 96),
    );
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
        if !matches!(i, 106 | 107 | 112) {
            csum = csum.rotate_right(1).wrapping_add(u32::from(b));
        }
    }
    if (0..sec_sz / 4).any(|i| u32_le(&boot12, sec_sz * 11 + i * 4) != csum) {
        return None;
    }

    let mut tb = TagBuilder::default();
    let cl_sz = (sec_sz as u64) << spc_shift;
    let (mut cl, mut anchor) = (root_cl, root_cl);
    let mut buf = [0u8; 4096];
    'chain: for step in 1..=(256 << 20) / cl_sz {
        let base = (u64::from(ch_off) << bps_shift) + u64::from(cl - 2) * cl_sz;
        let mut pos = 0;
        while pos < cl_sz {
            let len = (cl_sz - pos).min(buf.len() as u64) as usize;
            let n = read_buf(read_at, base + pos, &mut buf[..len]);
            for ent in buf[..n].chunks_exact(32) {
                if ent[0] == 0 {
                    break 'chain;
                }
                if ent[0] == 0x83 {
                    let blen = (usize::from(ent[1]) * 2).min(22);
                    tb.set_utf8label(&ent[2..2 + blen], UlEncoding::Utf16Le);
                    break 'chain;
                }
            }
            if n < len {
                break 'chain;
            }
            pos += len as u64;
        }
        let index = u64::from(cl) * 4;
        if index >= u64::from(fat_len) << bps_shift {
            break;
        }
        let mut next = [0; 4];
        if read_buf(read_at, (u64::from(fat_off) << bps_shift) + index, &mut next) != 4 {
            break;
        }
        cl = u32::from_le_bytes(next);
        if cl < 2 || cl - 2 >= cl_cnt || cl >= 0xffff_fff7 || cl == root_cl || cl == anchor {
            break;
        }
        if (step + 1).is_power_of_two() {
            anchor = cl;
        }
    }

    let vsn = &sb[100..104];
    tb.sprintf_uuid(vsn, format!("{:02X}{:02X}-{:02X}{:02X}", vsn[3], vsn[2], vsn[1], vsn[0]).into_bytes());
    tb.set_version(format!("{}.{}", sb[105], sb[104]).into_bytes());
    tb.set_fsblocksize(sec_sz as u64);
    tb.set_block_size(sec_sz as u64);
    tb.set_fssize((sec_sz as u64).saturating_mul(u64_le(&sb, 72)));
    Some(tb.finish(b"filesystem", b"exfat", 3, b"EXFAT   ".to_vec(), false))
}

fn probe_f2fs(read_at: ReadFn<'_>) -> Option<ProbedSuperblock> {
    let mut sb = [0u8; 1148];
    if read_buf(read_at, 0x400, &mut sb) < 1148 || &sb[0..4] != b"\x10\x20\xf5\xf2" {
        return None;
    }
    let (maj, min) = (u16_le(&sb, 4), u16_le(&sb, 6));
    if maj == 1 && min == 0 {
        return Some(TagBuilder::default().finish(b"filesystem", b"f2fs", 0x400, b"\x10\x20\xf5\xf2".to_vec(), false));
    }
    let csum_off = u32_le(&sb, 0x20) as usize;
    if csum_off != 0 {
        if csum_off % 4 != 0 || csum_off + 4 > 4096 {
            return None;
        }
        let buf = read_vec(read_at, 0x400, csum_off + 4)?;
        if crc32_raw(0xf2f5_2010, &buf[..csum_off]) != u32_le(&buf, csum_off) {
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
            let result = probe_exfat(&mut |off, out| {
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
        assert!(probe_vfat(512, &mut |offset, out| {
            assert_eq!(offset, 0);
            out.copy_from_slice(&boot);
            out.len()
        }).is_none());
    }
}
