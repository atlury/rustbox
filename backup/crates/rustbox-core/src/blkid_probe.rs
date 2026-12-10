// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(clippy::too_many_arguments)]

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkid_superblocks::{UlEncoding, ul_encode_to_utf8};
use crate::byte_io::{read_u16_be, read_u16_le, read_u32_be, read_u32_le, read_u64_le};
use crate::digest::crc32_ieee_update;
use crate::disklabel::{gpt_header_crc, is_bsd_dos_type, is_extended_dos_type};
use crate::limits::{MAX_PART_ENTRIES, ResourceBudget};
use crate::util_linux::{hex_nibble_val, uuid_parse, uuid_unparse_lower};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuperblockSig {
    pub usage: &'static [u8],
    pub fs_type: &'static [u8],
    pub magic_offset: u64,
    pub magic_bytes: Vec<u8>,
    pub label: Vec<u8>,
    pub uuid: Vec<u8>,
    pub version: Vec<u8>,
    pub sec_type: Vec<u8>,
    pub block_size: u64,
    pub tags: Vec<(&'static [u8], Vec<u8>, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartEntry {
    pub nr: u32,
    pub start_sec: u64,
    pub nr_sectors: u64,
    pub part_type: Vec<u8>,
    pub name: Vec<u8>,
    pub uuid: Vec<u8>,
    pub flags: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartTable {
    pub scheme: &'static [u8],
    pub magic_offset: u64,
    pub magic_bytes: Vec<u8>,
    pub pt_uuid: Vec<u8>,
    pub parts: Vec<PartEntry>,
}

// The first three GUID fields use little-endian order on GPT media.
// The same permutation converts between on-disk and UUID display order.
fn gpt_guid_byte_order(u: &[u8; 16]) -> [u8; 16] {
    [
        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15],
    ]
}

fn format_guid_le(u: &[u8; 16]) -> Vec<u8> {
    uuid_unparse_lower(&gpt_guid_byte_order(u)).to_vec()
}

fn is_hidden(hidden: &[(u64, u64)], off: u64, len: u64) -> bool {
    let end = off.saturating_add(len);
    hidden
        .iter()
        .any(|&(ho, hl)| off < ho.saturating_add(hl) && end > ho)
}

fn read_exact_at<F>(read_at: &mut F, offset: u64, out: &mut [u8]) -> usize
where
    F: FnMut(u64, &mut [u8]) -> usize + ?Sized,
{
    out.fill(0);
    read_at(offset, out)
}

pub fn probe_superblocks_with_opts<F>(
    size: u64,
    hidden: &[(u64, u64)],
    session_offset: u64,
    safeprobe: bool,
    usages_filter: &(bool, Vec<Vec<u8>>),
    types_filter: &(bool, Vec<Vec<u8>>),
    mut read_at: F,
) -> Vec<SuperblockSig>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let pt = probe_partition_table(size, 512, hidden, None, &mut read_at);
    let is_covered_by_pt = |off: u64, len: u64| -> bool {
        let Some(ref ptab) = pt else {
            return false;
        };
        if ptab.parts.is_empty() {
            return false;
        }
        let dev_secs = size >> 9;
        if ptab.parts.iter().any(|p| p.start_sec.saturating_add(p.nr_sectors) > dev_secs) {
            return false;
        }
        let start = off >> 9;
        let end = off.saturating_add(len) >> 9;
        ptab.parts.iter().any(|p| {
            let p_end = p.start_sec.saturating_add(p.nr_sectors);
            start < p_end && end > p.start_sec
        })
    };

    crate::blkid_superblocks::probe_all_superblocks(
        size,
        hidden,
        session_offset,
        safeprobe,
        usages_filter,
        types_filter,
        is_covered_by_pt,
        read_at,
    )
    .into_iter()
    .map(|sb| SuperblockSig {
        usage: sb.usage,
        fs_type: sb.fs_type,
        magic_offset: sb.magic_offset,
        magic_bytes: sb.magic_bytes,
        label: sb.label,
        uuid: sb.uuid,
        version: sb.version,
        sec_type: sb.sec_type,
        block_size: sb.block_size,
        tags: sb.tags,
    })
    .collect()
}

pub fn probe_superblocks<F>(
    size: u64,
    hidden: &[(u64, u64)],
    read_at: F,
) -> Vec<SuperblockSig>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    probe_superblocks_with_opts(
        size,
        hidden,
        0,
        false,
        &(false, Vec::new()),
        &(false, Vec::new()),
        read_at,
    )
}

pub fn probe_partition_table<F>(
    size: u64,
    sector_size: u64,
    hidden: &[(u64, u64)],
    filter_type: Option<&[u8]>,
    mut read_at: F,
) -> Option<PartTable>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    read_partition_table(size, sector_size, hidden, filter_type,
        Some(&ResourceBudget::archive_default()), false, &mut read_at).ok().flatten()
}

type ReadAt<'a> = dyn FnMut(u64, &mut [u8]) -> usize + 'a;

/// Read label metadata without requiring GPT partition data to be accessible.
pub fn probe_partition_signature(
    size: u64,
    sector_size: u64,
    hidden: &[(u64, u64)],
    read_at: &mut ReadAt<'_>,
) -> Option<PartTable> {
    read_partition_table(size, sector_size, hidden, None, None, false, read_at).ok().flatten()
}

/// A recognized GPT whose entry array cannot be read within the budget is an error.
pub fn probe_partition_table_with_budget(
    size: u64,
    sector_size: u64,
    hidden: &[(u64, u64)],
    filter_type: Option<&[u8]>,
    budget: &ResourceBudget,
    read_at: &mut ReadAt<'_>,
) -> Result<Option<PartTable>, &'static str> {
    read_partition_table(size, sector_size, hidden, filter_type, Some(budget), true, read_at)
}

enum GptReadError {
    Invalid(&'static str),
    Limit(&'static str),
}

fn read_gpt_table(
    hdr: &[u8],
    magic_off: u64,
    size: u64,
    ssz: u64,
    gpt_budget: Option<&ResourceBudget>,
    verify_crc: bool,
    read_at: &mut ReadAt<'_>,
    next_lba: &mut Option<u64>,
) -> Result<PartTable, GptReadError> {
    use GptReadError::{Invalid, Limit};

    let mut dguid = [0u8; 16];
    dguid.copy_from_slice(&hdr[56..72]);
    let ent_lba = read_u64_le(hdr, 72);
    let count = read_u32_le(hdr, 80);
    let stride = read_u32_le(hdr, 84) as usize;
    if count == 0 || !(128..=512).contains(&stride) {
        return Err(Invalid("invalid GPT entry geometry"));
    }
    let mut parts = Vec::new();
    if u64::from(count) > gpt_budget.map_or(MAX_PART_ENTRIES, |b| b.max_entries.min(MAX_PART_ENTRIES)) {
        return Err(Limit("GPT partition table exceeds entry limit"));
    }
    if let Some(budget) = gpt_budget {
        let bytes = u64::from(count) * stride as u64;
        if bytes > budget.max_item_bytes {
            return Err(Limit("GPT partition table exceeds byte limit"));
        }
        let mut block = [0; 4096];
        if verify_crc {
            let header_len = read_u32_le(hdr, 12) as usize;
            if header_len < 92 || header_len as u64 > ssz || read_u64_le(hdr, 24) != magic_off / ssz {
                return Err(Invalid("invalid GPT header"));
            }
            let mut consumed = header_len.min(hdr.len());
            let mut crc = gpt_header_crc(&hdr[..consumed]);
            if header_len as u64 > budget.max_item_bytes {
                return Err(Limit("GPT header exceeds byte limit"));
            }
            while consumed < header_len {
                let len = block.len().min(header_len - consumed);
                if read_at(magic_off + consumed as u64, &mut block[..len]) != len {
                    return Err(Invalid("failed to read GPT header"));
                }
                crc = crc32_ieee_update(crc, &block[..len]);
                consumed += len;
            }
            if crc != read_u32_le(hdr, 16) {
                return Err(Invalid("invalid GPT header checksum"));
            }
            let alternate = read_u64_le(hdr, 32);
            if magic_off == ssz {
                if alternate > 1 && alternate < size / ssz {
                    *next_lba = Some(alternate);
                }
            } else if alternate != 1 {
                return Err(Invalid("invalid GPT alternate LBA"));
            }
        }
        let mut offset = ent_lba.checked_mul(ssz).ok_or(Invalid("invalid GPT entry offset"))?;
        if offset > size || bytes > size - offset {
            return Err(Invalid("GPT partition table extends beyond device"));
        }

        let mut array_crc = 0;
        let per_block = (block.len() / stride) as u32;
        for first in (0..count).step_by(per_block as usize) {
            let slots = (count - first).min(per_block) as usize;
            let data = &mut block[..slots * stride];
            if read_at(offset, data) != data.len() {
                return Err(Invalid("failed to read GPT partition entries"));
            }
            if verify_crc {
                array_crc = crc32_ieee_update(array_crc, data);
            }
            offset += data.len() as u64;
            for (idx, ebuf) in data.chunks_exact(stride).enumerate() {
                let mut tguid = [0u8; 16];
                tguid.copy_from_slice(&ebuf[0..16]);
                if tguid == [0u8; 16] {
                    continue;
                }
                let mut pguid = [0u8; 16];
                pguid.copy_from_slice(&ebuf[16..32]);
                let first_lba = read_u64_le(ebuf, 32);
                let last_lba = read_u64_le(ebuf, 40);
                if last_lba == u64::MAX {
                    return Err(Invalid("invalid GPT partition end"));
                }
                if last_lba < first_lba {
                    continue;
                }
                let attr = read_u64_le(ebuf, 48);
                parts.push(PartEntry {
                    nr: first + idx as u32 + 1,
                    start_sec: first_lba,
                    nr_sectors: last_lba - first_lba + 1,
                    part_type: format_guid_le(&tguid),
                    name: ul_encode_to_utf8(UlEncoding::Utf16Le, &ebuf[56..128]),
                    uuid: format_guid_le(&pguid),
                    flags: format!("0x{attr:x}").into_bytes(),
                });
            }
        }
        if verify_crc && array_crc != read_u32_le(hdr, 88) {
            return Err(Invalid("invalid GPT entry checksum"));
        }
    }
    Ok(PartTable {
        scheme: b"gpt",
        magic_offset: magic_off,
        magic_bytes: b"EFI PART".to_vec(),
        pt_uuid: format_guid_le(&dguid),
        parts,
    })
}

fn read_partition_table(
    size: u64,
    sector_size: u64,
    hidden: &[(u64, u64)],
    filter_type: Option<&[u8]>,
    gpt_budget: Option<&ResourceBudget>,
    verify_crc: bool,
    read_at: &mut ReadAt<'_>,
) -> Result<Option<PartTable>, &'static str> {
    let ssz = if sector_size >= 512 && sector_size.is_power_of_two() {
        sector_size
    } else {
        512
    };
    if size / ssz < 2 {
        return Ok(None);
    }

    let allow = |scheme: &[u8]| -> bool {
        match filter_type {
            None => true,
            Some(ft) => ft.eq_ignore_ascii_case(scheme),
        }
    };

    if allow(b"gpt") {
        let mut hdr = [0u8; 512];
        let mut primary_error = None;
        let last = size / ssz - 1;
        let mut candidate = Some(1);
        while let Some(lba) = candidate {
            candidate = (lba == 1 && last > 1).then_some(last);
            let off = lba * ssz;
            if is_hidden(hidden, off, 8) {
                continue;
            }
            let len = read_exact_at(read_at, off, &mut hdr).min(hdr.len());
            if len < 8 || &hdr[..8] != b"EFI PART" {
                continue;
            }
            if len < 92 {
                primary_error.get_or_insert("failed to read GPT header");
                continue;
            }
            match read_gpt_table(&hdr[..len], off, size, ssz, gpt_budget, verify_crc, read_at, &mut candidate) {
                Ok(table) => return Ok(Some(table)),
                Err(GptReadError::Invalid(reason)) if !verify_crc => return Err(reason),
                Err(GptReadError::Limit(reason)) => return Err(reason),
                Err(GptReadError::Invalid(reason)) => { primary_error.get_or_insert(reason); }
            }
        }
        if let Some(reason) = primary_error {
            return Err(reason);
        }
    }

    let probe_bsd_at = |read_at: &mut ReadAt<'_>, base_off: u64, parent_info: Option<(u8, u64, u64)>, next_nr: &mut u32| -> Option<(u64, Vec<PartEntry>)> {
        for rel_off in [512u64, 64, 128] {
            let label_off = base_off.saturating_add(rel_off);
            if label_off.saturating_add(404) > size {
                continue;
            }
            if parent_info.is_none() && is_hidden(hidden, label_off, 4) {
                continue;
            }
            let mut lbuf = [0u8; 404];
            if read_exact_at(read_at, label_off, &mut lbuf) < 404 {
                continue;
            }
            if read_u32_le(&lbuf, 0) != 0x8256_4557 || read_u32_le(&lbuf, 132) != 0x8256_4557 {
                continue;
            }
            let xsum = lbuf.chunks_exact(2).fold(0u16, |acc, ch| acc ^ read_u16_le(ch, 0));
            if xsum != 0 {
                continue;
            }
            let nparts = usize::from(read_u16_le(&lbuf, 138)).min(16);
            let mut out = Vec::new();
            let freebsd_rel = if let Some((ptype, parent_start, _)) = parent_info {
                if ptype == 0xa5 && nparts >= 3 && read_u32_le(&lbuf, 148 + 2 * 16 + 4) == 0 {
                    parent_start
                } else {
                    0
                }
            } else {
                0
            };
            for i in 0..nparts {
                let po = 148 + i * 16;
                let p_size = read_u32_le(&lbuf, po);
                let p_offset = read_u32_le(&lbuf, po + 4);
                let p_fstype = lbuf[po + 12];
                if p_fstype == 0 {
                    continue;
                }
                let start = u64::from(p_offset).saturating_add(freebsd_rel);
                let sz = u64::from(p_size);
                if let Some((_, p_start, p_sz)) = parent_info {
                    if start == p_start && sz == p_sz {
                        continue;
                    }
                    if start < p_start || start.saturating_add(sz) > p_start.saturating_add(p_sz) {
                        continue;
                    }
                }
                out.push(PartEntry {
                    nr: *next_nr,
                    start_sec: start,
                    nr_sectors: sz,
                    part_type: format!("0x{p_fstype:x}").into_bytes(),
                    name: Vec::new(),
                    uuid: Vec::new(),
                    flags: Vec::new(),
                });
                *next_nr += 1;
            }
            return Some((label_off, out));
        }
        None
    };

    // Check MBR/DOS at offset 0 (magic 0x55aa at 510)
    if allow(b"dos") && !is_hidden(hidden, 510, 2) {
        let mut mbr = [0u8; 512];
        if read_exact_at(read_at, 0, &mut mbr) == 512 && mbr[510] == 0x55 && mbr[511] == 0xaa {
            let disk_id = read_u32_le(&mbr, 440);
            let mut parts = Vec::new();
            let mut saw_nonzero = false;
            let mut ext_base = 0u64;
            let mut bsd_parents: Vec<(u8, u64, u64)> = Vec::new();
            for idx in 0..4u32 {
                let off = 446 + (idx as usize) * 16;
                let boot = mbr[off];
                let ptype = mbr[off + 4];
                let start = read_u32_le(&mbr, off + 8);
                let count = read_u32_le(&mbr, off + 12);
                if ptype == 0 || count == 0 {
                    continue;
                }
                saw_nonzero = true;
                if is_extended_dos_type(ptype) && ext_base == 0 {
                    ext_base = u64::from(start);
                }
                if is_bsd_dos_type(ptype) {
                    bsd_parents.push((ptype, u64::from(start), u64::from(count)));
                }
                let uuid = if disk_id != 0 {
                    format!("{disk_id:08x}-{:02}", idx + 1).into_bytes()
                } else {
                    Vec::new()
                };
                parts.push(PartEntry {
                    nr: idx + 1,
                    start_sec: u64::from(start),
                    nr_sectors: u64::from(count),
                    part_type: format!("0x{ptype:02x}").into_bytes(),
                    name: Vec::new(),
                    uuid,
                    flags: format!("0x{boot:02x}").into_bytes(),
                });
            }

            let mut lnr = 5u32;
            if ext_base != 0 {
                let mut cur_ebr = ext_base;
                let mut visited: Vec<u64> = Vec::new();
                let mut ebr = [0u8; 512];
                for _ in 0..64 {
                    if visited.contains(&cur_ebr) {
                        break;
                    }
                    visited.push(cur_ebr);
                    let byte_off = cur_ebr.saturating_mul(ssz);
                    if byte_off + 512 > size || read_exact_at(read_at, byte_off, &mut ebr) < 512 {
                        break;
                    }
                    if ebr[510] != 0x55 || ebr[511] != 0xaa {
                        break;
                    }
                    let e1_type = ebr[450];
                    let e1_start = read_u32_le(&ebr, 454);
                    let e1_cnt = read_u32_le(&ebr, 458);
                    if e1_type != 0 && e1_cnt != 0 {
                        let uuid = if disk_id != 0 {
                            format!("{disk_id:08x}-{lnr:02}").into_bytes()
                        } else {
                            Vec::new()
                        };
                        parts.push(PartEntry {
                            nr: lnr,
                            start_sec: cur_ebr.saturating_add(u64::from(e1_start)),
                            nr_sectors: u64::from(e1_cnt),
                            part_type: format!("0x{e1_type:02x}").into_bytes(),
                            name: Vec::new(),
                            uuid,
                            flags: format!("0x{:02x}", ebr[446]).into_bytes(),
                        });
                        lnr += 1;
                    }
                    let e2_type = ebr[466];
                    let e2_start = read_u32_le(&ebr, 470);
                    if e2_type == 0 || e2_start == 0 {
                        break;
                    }
                    let next_ebr = ext_base.saturating_add(u64::from(e2_start));
                    if next_ebr < ext_base || visited.contains(&next_ebr) {
                        break;
                    }
                    cur_ebr = next_ebr;
                }
            }

            if filter_type.is_none() {
                for (ptype, pstart, psize) in bsd_parents {
                    if let Some((_, nested)) = probe_bsd_at(
                        read_at,
                        pstart.saturating_mul(ssz),
                        Some((ptype, pstart, psize)),
                        &mut lnr,
                    ) {
                        parts.extend(nested);
                    }
                }
            }

            if saw_nonzero || disk_id != 0 {
                return Ok(Some(PartTable {
                    scheme: b"dos",
                    magic_offset: 510,
                    magic_bytes: vec![0x55, 0xaa],
                    pt_uuid: if disk_id != 0 {
                        format!("{disk_id:08x}").into_bytes()
                    } else {
                        Vec::new()
                    },
                    parts,
                }));
            }
        }
    }

    // Standalone BSD disklabel
    if allow(b"bsd") {
        let mut next_nr = 1u32;
        if let Some((magic_off, parts)) = probe_bsd_at(read_at, 0, None, &mut next_nr) {
            return Ok(Some(PartTable {
                scheme: b"bsd",
                magic_offset: magic_off,
                magic_bytes: vec![0x57, 0x45, 0x56, 0x82],
                pt_uuid: Vec::new(),
                parts,
            }));
        }
    }

    // SGI disklabel at 0
    if allow(b"sgi") && !is_hidden(hidden, 0, 4) && size >= 512 {
        let mut sgi = [0u8; 512];
        if read_exact_at(read_at, 0, &mut sgi) == 512 && sgi[0..4] == [0x0b, 0xe5, 0xa9, 0x41] {
            let sum = sgi.chunks_exact(4).fold(0u32, |acc, ch| acc.wrapping_add(read_u32_be(ch, 0)));
            if sum == 0 {
                let mut parts = Vec::new();
                for i in 0..16usize {
                    let off = 312 + i * 12;
                    let num_blocks = read_u32_be(&sgi, off);
                    let first_block = read_u32_be(&sgi, off + 4);
                    let ptype = read_u32_be(&sgi, off + 8);
                    if num_blocks == 0 {
                        continue;
                    }
                    parts.push(PartEntry {
                        nr: (i + 1) as u32,
                        start_sec: u64::from(first_block),
                        nr_sectors: u64::from(num_blocks),
                        part_type: format!("0x{ptype:x}").into_bytes(),
                        name: Vec::new(),
                        uuid: Vec::new(),
                        flags: Vec::new(),
                    });
                }
                return Ok(Some(PartTable {
                    scheme: b"sgi",
                    magic_offset: 0,
                    magic_bytes: vec![0x0b, 0xe5, 0xa9, 0x41],
                    pt_uuid: Vec::new(),
                    parts,
                }));
            }
        }
    }

    // Sun disklabel at 0 (magic 0xDABE at 508)
    if allow(b"sun") && !is_hidden(hidden, 508, 2) && size >= 512 {
        let mut sun = [0u8; 512];
        if read_exact_at(read_at, 0, &mut sun) == 512 && sun[508] == 0xda && sun[509] == 0xbe {
            let xsum = sun.chunks_exact(2).fold(0u16, |acc, ch| acc ^ read_u16_be(ch, 0));
            if xsum == 0 {
                let spc = u64::from(read_u16_be(&sun, 436)).saturating_mul(u64::from(read_u16_be(&sun, 438)));
                let vtoc_ver = read_u32_be(&sun, 128);
                let vtoc_nparts = read_u16_be(&sun, 140);
                let vtoc_sanity = read_u32_be(&sun, 188);
                let valid_vtoc = vtoc_sanity == 0x600d_deee && vtoc_ver == 1 && vtoc_nparts <= 8;
                let nparts = if valid_vtoc { usize::from(vtoc_nparts) } else { 8 };
                let use_vtoc = valid_vtoc || (vtoc_sanity == 0 && vtoc_ver == 0 && vtoc_nparts == 0);
                let mut parts = Vec::new();
                for i in 0..nparts {
                    let poff = 444 + i * 8;
                    let start_cyl = u64::from(read_u32_be(&sun, poff));
                    let num_sec = u64::from(read_u32_be(&sun, poff + 4));
                    let (ptype, pflags) = if use_vtoc {
                        let ioff = 142 + i * 4;
                        (read_u16_be(&sun, ioff), read_u16_be(&sun, ioff + 2))
                    } else {
                        (0, 0)
                    };
                    if ptype == 0x05 || num_sec == 0 {
                        continue;
                    }
                    parts.push(PartEntry {
                        nr: (i + 1) as u32,
                        start_sec: start_cyl.saturating_mul(spc),
                        nr_sectors: num_sec,
                        part_type: if ptype != 0 { format!("0x{ptype:x}").into_bytes() } else { Vec::new() },
                        name: Vec::new(),
                        uuid: Vec::new(),
                        flags: if pflags != 0 { format!("0x{pflags:x}").into_bytes() } else { Vec::new() },
                    });
                }
                return Ok(Some(PartTable {
                    scheme: b"sun",
                    magic_offset: 508,
                    magic_bytes: vec![0xda, 0xbe],
                    pt_uuid: Vec::new(),
                    parts,
                }));
            }
        }
    }

    // Atari rootsector at 0 (512-byte sectors only)
    if allow(b"atari") && ssz == 512 && size / 512 <= i32::MAX as u64 {
        let mut rs = [0u8; 512];
        if read_exact_at(read_at, 0, &mut rs) == 512 {
            let disk_sectors = size / 512;
            let rssize = read_u32_be(&rs, 0x1c2);
            let is_linux_alnum = |b: u8| -> bool {
                b.is_ascii_alphanumeric()
                    || matches!(b, 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0xff)
            };
            let is_valid_dim = |st: u32, sz: u32, maxoff: u32| -> bool {
                let end = u64::from(st) + u64::from(sz);
                st > 0 && st <= maxoff && sz > 0 && sz <= maxoff && end <= u64::from(maxoff)
            };
            let bsl_start = read_u32_be(&rs, 0x1f6);
            let bsl_len = read_u32_be(&rs, 0x1fa);
            let bsl_ok = (bsl_start == 0 && bsl_len == 0) || is_valid_dim(bsl_start, bsl_len, rssize);
            if rssize >= 2 && u64::from(rssize) <= disk_sectors && bsl_ok {
                let mut first_magic = None;
                for i in 0..4usize {
                    let off = 0x1c6 + i * 12;
                    let flags = rs[off];
                    let id = &rs[off + 1..off + 4];
                    let st = read_u32_be(&rs, off + 4);
                    let sz = read_u32_be(&rs, off + 8);
                    if (flags & 1) != 0
                        && is_linux_alnum(id[0])
                        && is_linux_alnum(id[1])
                        && is_linux_alnum(id[2])
                        && is_valid_dim(st, sz, rssize)
                        && !is_hidden(hidden, off as u64, 4)
                    {
                        first_magic = Some((off as u64, rs[off..off + 4].to_vec()));
                        break;
                    }
                }
                if let Some((magic_off, magic_bytes)) = first_magic {
                    let mut parts: Vec<PartEntry> = Vec::new();
                    let mut next_nr = 1u32;
                    let mut has_xgm = false;
                    let push_atari = |parts: &mut Vec<PartEntry>, nr: &mut u32, start: u32, psize: u32, id: &[u8], is_ext: bool| {
                        let start64 = u64::from(start);
                        if parts.iter().any(|p| p.start_sec == start64) {
                            if !is_ext {
                                *nr += 1;
                            }
                            return;
                        }
                        parts.push(PartEntry {
                            nr: *nr,
                            start_sec: start64,
                            nr_sectors: u64::from(psize),
                            part_type: id[..3].to_vec(),
                            name: Vec::new(),
                            uuid: Vec::new(),
                            flags: Vec::new(),
                        });
                        *nr += 1;
                    };
                    for i in 0..4usize {
                        let off = 0x1c6 + i * 12;
                        if (rs[off] & 1) == 0 {
                            next_nr += 1;
                            continue;
                        }
                        let id = &rs[off + 1..off + 4];
                        let st = read_u32_be(&rs, off + 4);
                        let sz = read_u32_be(&rs, off + 8);
                        if id == b"XGM" {
                            has_xgm = true;
                            let x0start = st;
                            let mut xstart = st;
                            let mut xrs = [0u8; 512];
                            for _ in 0..100 {
                                let xoff = u64::from(xstart) * 512;
                                if xoff + 512 > size || read_exact_at(read_at, xoff, &mut xrs) < 512 {
                                    break;
                                }
                                let mut found_j = None;
                                for j in 0..3usize {
                                    if (xrs[0x1c6 + j * 12] & 1) != 0 {
                                        found_j = Some(j);
                                        break;
                                    }
                                }
                                let Some(j) = found_j else { break };
                                let joff = 0x1c6 + j * 12;
                                let jid = &xrs[joff + 1..joff + 4];
                                if jid == b"XGM" {
                                    break;
                                }
                                let jst = read_u32_be(&xrs, joff + 4);
                                let jsz = read_u32_be(&xrs, joff + 8);
                                push_atari(&mut parts, &mut next_nr, xstart.wrapping_add(jst), jsz, jid, true);
                                let noff = 0x1c6 + (j + 1) * 12;
                                if (xrs[noff] & 1) == 0 || &xrs[noff + 1..noff + 4] != b"XGM" {
                                    break;
                                }
                                xstart = x0start.wrapping_add(read_u32_be(&xrs, noff + 4));
                            }
                        } else {
                            push_atari(&mut parts, &mut next_nr, st, sz, id, false);
                        }
                    }
                    let is_common_id = |id: &[u8]| -> bool {
                        matches!(id, b"GEM" | b"BGM" | b"LNX" | b"SWP" | b"RAW")
                    };
                    if !has_xgm && is_common_id(&rs[0x157..0x15a]) {
                        for i in 0..8usize {
                            let off = 0x156 + i * 12;
                            let id = &rs[off + 1..off + 4];
                            if (rs[off] & 1) == 0 || !is_common_id(id) {
                                next_nr += 1;
                                continue;
                            }
                            push_atari(&mut parts, &mut next_nr, read_u32_be(&rs, off + 4), read_u32_be(&rs, off + 8), id, false);
                        }
                    }
                    return Ok(Some(PartTable {
                        scheme: b"atari",
                        magic_offset: magic_off,
                        magic_bytes,
                        pt_uuid: Vec::new(),
                        parts,
                    }));
                }
            }
        }
    }

    Ok(None)
}

// Keep sequence order while avoiding a pointer and length for every type name.
macro_rules! gpt_part_types {
    ($(($guid:literal, $name:literal)),+ $(,)?) => {
        const GPT_TYPE_IDS: &[u128] = &[$($guid),+];
        const GPT_TYPE_NAMES: &[u8] = concat!($($name),+).as_bytes();
        const GPT_NAME_OFFSETS: [u16; GPT_TYPE_IDS.len() + 1] = {
            assert!(GPT_TYPE_NAMES.len() <= u16::MAX as usize);
            let lengths = [$($name.len() as u16),+];
            let mut offsets = [0; GPT_TYPE_IDS.len() + 1];
            let mut i = 0;
            while i < lengths.len() {
                offsets[i + 1] = offsets[i] + lengths[i];
                i += 1;
            }
            offsets
        };
        #[cfg(test)]
        const EXPECTED_GPT_NAMES: &[&str] = &[$($name),+];
    };
}

gpt_part_types! {
    (0xc12a7328_f81f_11d2_ba4b_00a0c93ec93b, "EFI System"),
    (0x024dee41_33e7_11d3_9d69_0008c781f39f, "MBR partition scheme"),
    (0xd3bfe2de_3daf_11df_ba40_e3a556d89593, "Intel Fast Flash"),
    (0x21686148_6449_6e6f_744e_656564454649, "BIOS boot"),
    (0xf4019732_066e_4e12_8273_346c5641494f, "Sony boot partition"),
    (0xbfbfafe7_a34f_448a_9a5b_6213eb736c22, "Lenovo boot partition"),
    (0x9e1a2d38_c612_4316_aa26_8b49521e5a8b, "PowerPC PReP boot"),
    (0x7412f7d5_a156_4b13_81dc_867174929325, "ONIE boot"),
    (0xd4e6e2cd_4469_46f3_b5cb_1bff57afc149, "ONIE config"),
    (0xe3c9e316_0b5c_4db8_817d_f92df00215ae, "Microsoft reserved"),
    (0xebd0a0a2_b9e5_4433_87c0_68b6b72699c7, "Microsoft basic data"),
    (0x5808c8aa_7e8f_42e0_85d2_e1e90434cfb3, "Microsoft LDM metadata"),
    (0xaf9b60a0_1431_4f62_bc68_3311714a69ad, "Microsoft LDM data"),
    (0xde94bba4_06d1_4d40_a16a_bfd50179d6ac, "Windows recovery environment"),
    (0x37affc90_ef7d_4e96_91c3_2d7ae055b174, "IBM General Parallel Fs"),
    (0xe75caf8f_f680_4cee_afa3_b001e56efc2d, "Microsoft Storage Spaces"),
    (0x75894c1e_3aeb_11d3_b7c1_7b03a0000000, "HP-UX data"),
    (0xe2a1e728_32e3_11d6_a682_7b03a0000000, "HP-UX service"),
    (0x0657fd6d_a4ab_43c4_84e5_0933c84b4f4f, "Linux swap"),
    (0x0fc63daf_8483_4772_8e79_3d69d8477de4, "Linux filesystem"),
    (0x3b8f8425_20e0_4f3b_907f_1a25a76f98e8, "Linux server data"),
    (0x44479540_f297_41b2_9af7_d131d5f0458a, "Linux root (x86)"),
    (0x4f68bce3_e8cd_4db1_96e7_fbcaf984b709, "Linux root (x86-64)"),
    (0x6523f8ae_3eb1_4e2a_a05a_18b695ae656f, "Linux root (Alpha)"),
    (0xd27f46ed_2919_4cb8_bd25_9531f3c16534, "Linux root (ARC)"),
    (0x69dad710_2ce4_4e3c_b16c_21a1d49abed3, "Linux root (ARM)"),
    (0xb921b045_1df0_41c3_af44_4c6f280d3fae, "Linux root (ARM-64)"),
    (0x993d8d3d_f80e_4225_855a_9daf8ed7ea97, "Linux root (IA-64)"),
    (0x77055800_792c_4f94_b39a_98c91b762bb6, "Linux root (LoongArch-64)"),
    (0x37c58c8a_d913_4156_a25f_48b1b64e07f0, "Linux root (MIPS-32 LE)"),
    (0x700bda43_7a34_4507_b179_eeb93d7a7ca3, "Linux root (MIPS-64 LE)"),
    (0x1aacdb3b_5444_4138_bd9e_e5c2239b2346, "Linux root (HPPA/PARISC)"),
    (0x1de3f1ef_fa98_47b5_8dcd_4a860a654d78, "Linux root (PPC)"),
    (0x912ade1d_a839_4913_8964_a10eee08fbd2, "Linux root (PPC64)"),
    (0xc31c45e6_3f39_412e_80fb_4809c4980599, "Linux root (PPC64LE)"),
    (0x60d5a7fe_8e7d_435c_b714_3dd8162144e1, "Linux root (RISC-V-32)"),
    (0x72ec70a6_cf74_40e6_bd49_4bda08e8f224, "Linux root (RISC-V-64)"),
    (0x08a7acea_624c_4a20_91e8_6e0fa67d23f9, "Linux root (S390)"),
    (0x5eead9a9_fe09_4a1e_a1d7_520d00531306, "Linux root (S390X)"),
    (0xc50cdd70_3862_4cc3_90e1_809a8c93ee2c, "Linux root (TILE-Gx)"),
    (0x8da63339_0007_60c0_c436_083ac8230908, "Linux reserved"),
    (0x933ac7e1_2eb4_4f13_b844_0e14e2aef915, "Linux home"),
    (0xa19d880f_05fc_4d3b_a006_743f0f84911e, "Linux RAID"),
    (0xe6d6d379_f507_44c2_a23c_238f2a3df928, "Linux LVM"),
    (0x4d21b016_b534_45c2_a9fb_5c16e091fd2d, "Linux variable data"),
    (0x7ec6f557_3bc5_4aca_b293_16ef5df639d1, "Linux temporary data"),
    (0x75250d76_8cc6_458e_bd66_bd47cc81a812, "Linux /usr (x86)"),
    (0x8484680c_9521_48c6_9c11_b0720656f69e, "Linux /usr (x86-64)"),
    (0xe18cf08c_33ec_4c0d_8246_c6c6fb3da024, "Linux /usr (Alpha)"),
    (0x7978a683_6316_4922_bbee_38bff5a2fecc, "Linux /usr (ARC)"),
    (0x7d0359a3_02b3_4f0a_865c_654403e70625, "Linux /usr (ARM)"),
    (0xb0e01050_ee5f_4390_949a_9101b17104e9, "Linux /usr (ARM-64)"),
    (0x4301d2a6_4e3b_4b2a_bb94_9e0b2c4225ea, "Linux /usr (IA-64)"),
    (0xe611c702_575c_4cbe_9a46_434fa0bf7e3f, "Linux /usr (LoongArch-64)"),
    (0x0f4868e9_9952_4706_979f_3ed3a473e947, "Linux /usr (MIPS-32 LE)"),
    (0xc97c1f32_ba06_40b4_9f22_236061b08aa8, "Linux /usr (MIPS-64 LE)"),
    (0xdc4a4480_6917_4262_a4ec_db9384949f25, "Linux /usr (HPPA/PARISC)"),
    (0x7d14fec5_cc71_415d_9d6c_06bf0b3c3eaf, "Linux /usr (PPC)"),
    (0x2c9739e2_f068_46b3_9fd0_01c5a9afbcca, "Linux /usr (PPC64)"),
    (0x15bb03af_77e7_4d4a_b12b_c0d084f7491c, "Linux /usr (PPC64LE)"),
    (0xb933fb22_5c3f_4f91_af90_e2bb0fa50702, "Linux /usr (RISC-V-32)"),
    (0xbeaec34b_8442_439b_a40b_984381ed097d, "Linux /usr (RISC-V-64)"),
    (0xcd0f869b_d0fb_4ca0_b141_9ea87cc78d66, "Linux /usr (S390)"),
    (0x8a4f5770_50aa_4ed3_874a_99b710db6fea, "Linux /usr (S390X)"),
    (0x55497029_c7c1_44cc_aa39_815ed1558630, "Linux /usr (TILE-Gx)"),
    (0xd13c5d3b_b5d1_422a_b29f_9454fdc89d76, "Linux root verity (x86)"),
    (0x2c7357ed_ebd2_46d9_aec1_23d437ec2bf5, "Linux root verity (x86-64)"),
    (0xfc56d9e9_e6e5_4c06_be32_e74407ce09a5, "Linux root verity (Alpha)"),
    (0x24b2d975_0f97_4521_afa1_cd531e421b8d, "Linux root verity (ARC)"),
    (0x7386cdf2_203c_47a9_a498_f2ecce45a2d6, "Linux root verity (ARM)"),
    (0xdf3300ce_d69f_4c92_978c_9bfb0f38d820, "Linux root verity (ARM-64)"),
    (0x86ed10d5_b607_45bb_8957_d350f23d0571, "Linux root verity (IA-64)"),
    (0xf3393b22_e9af_4613_a948_9d3bfbd0c535, "Linux root verity (LoongArch-64)"),
    (0xd7d150d2_2a04_4a33_8f12_16651205ff7b, "Linux root verity (MIPS-32 LE)"),
    (0x16b417f8_3e06_4f57_8dd2_9b5232f41aa6, "Linux root verity (MIPS-64 LE)"),
    (0xd212a430_fbc5_49f9_a983_a7feef2b8d0e, "Linux root verity (HPPA/PARISC)"),
    (0x98cfe649_1588_46dc_b2f0_add147424925, "Linux root verity (PPC)"),
    (0x9225a9a3_3c19_4d89_b4f6_eeff88f17631, "Linux root verity (PPC64)"),
    (0x906bd944_4589_4aae_a4e4_dd983917446a, "Linux root verity (PPC64LE)"),
    (0xae0253be_1167_4007_ac68_43926c14c5de, "Linux root verity (RISC-V-32)"),
    (0xb6ed5582_440b_4209_b8da_5ff7c419ea3d, "Linux root verity (RISC-V-64)"),
    (0x7ac63b47_b25c_463b_8df8_b4a94e6c90e1, "Linux root verity (S390)"),
    (0xb325bfbe_c7be_4ab8_8357_139e652d2f6b, "Linux root verity (S390X)"),
    (0x966061ec_28e4_4b2e_b4a5_1f0a825a1d84, "Linux root verity (TILE-Gx)"),
    (0x8f461b0d_14ee_4e81_9aa9_049b6fb97abd, "Linux /usr verity (x86)"),
    (0x77ff5f63_e7b6_4633_acf4_1565b864c0e6, "Linux /usr verity (x86-64)"),
    (0x8cce0d25_c0d0_4a44_bd87_46331bf1df67, "Linux /usr verity (Alpha)"),
    (0xfca0598c_d880_4591_8c16_4eda05c7347c, "Linux /usr verity (ARC)"),
    (0xc215d751_7bcd_4649_be90_6627490a4c05, "Linux /usr verity (ARM)"),
    (0x6e11a4e7_fbca_4ded_b9e9_e1a512bb664e, "Linux /usr verity (ARM-64)"),
    (0x6a491e03_3be7_4545_8e38_83320e0ea880, "Linux /usr verity (IA-64)"),
    (0xf46b2c26_59ae_48f0_9106_c50ed47f673d, "Linux /usr verity (LoongArch-64)"),
    (0x46b98d8d_b55c_4e8f_aab3_37fca7f80752, "Linux /usr verity (MIPS-32 LE)"),
    (0x3c3d61fe_b5f3_414d_bb71_8739a694a4ef, "Linux /usr verity (MIPS-64 LE)"),
    (0x5843d618_ec37_48d7_9f12_cea8e08768b2, "Linux /usr verity (HPPA/PARISC)"),
    (0xdf765d00_270e_49e5_bc75_f47bb2118b09, "Linux /usr verity (PPC)"),
    (0xbdb528a5_a259_475f_a87d_da53fa736a07, "Linux /usr verity (PPC64)"),
    (0xee2b9983_21e8_4153_86d9_b6901a54d1ce, "Linux /usr verity (PPC64LE)"),
    (0xcb1ee4e3_8cd0_4136_a0a4_aa61a32e8730, "Linux /usr verity (RISC-V-32)"),
    (0x8f1056be_9b05_47c4_81d6_be53128e5b54, "Linux /usr verity (RISC-V-64)"),
    (0xb663c618_e7bc_4d6d_90aa_11b756bb1797, "Linux /usr verity (S390)"),
    (0x31741cc4_1a2a_4111_a581_e00b447d2d06, "Linux /usr verity (S390X)"),
    (0x2fb4bf56_07fa_42da_8132_6b139f2026ae, "Linux /usr verity (TILE-Gx)"),
    (0xbc13c2ff_59e6_4262_a352_b275fd6f7172, "Linux extended boot"),
    (0x773f91ef_66d4_49b5_bd83_d683bf40ad16, "Linux user's home"),
    (0x516e7cb4_6ecf_11d6_8ff8_00022d09712b, "FreeBSD data"),
    (0x83bd6b9d_7f41_11dc_be0b_001560b84f0f, "FreeBSD boot"),
    (0x516e7cb5_6ecf_11d6_8ff8_00022d09712b, "FreeBSD swap"),
    (0x516e7cb6_6ecf_11d6_8ff8_00022d09712b, "FreeBSD UFS"),
    (0x516e7cba_6ecf_11d6_8ff8_00022d09712b, "FreeBSD ZFS"),
    (0x516e7cb8_6ecf_11d6_8ff8_00022d09712b, "FreeBSD Vinum"),
    (0x48465300_0000_11aa_aa11_00306543ecac, "Apple HFS/HFS+"),
    (0x7c3457ef_0000_11aa_aa11_00306543ecac, "Apple APFS"),
    (0x55465300_0000_11aa_aa11_00306543ecac, "Apple UFS"),
    (0x52414944_0000_11aa_aa11_00306543ecac, "Apple RAID"),
    (0x52414944_5f4f_11aa_aa11_00306543ecac, "Apple RAID offline"),
    (0x426f6f74_0000_11aa_aa11_00306543ecac, "Apple boot"),
    (0x4c616265_6c00_11aa_aa11_00306543ecac, "Apple label"),
    (0x5265636f_7665_11aa_aa11_00306543ecac, "Apple TV recovery"),
    (0x53746f72_6167_11aa_aa11_00306543ecac, "Apple Core storage"),
    (0x69646961_6700_11aa_aa11_00306543ecac, "Apple Silicon boot"),
    (0x52637672_7900_11aa_aa11_00306543ecac, "Apple Silicon recovery"),
    (0x6a82cb45_1dd2_11b2_99a6_080020736631, "Solaris boot"),
    (0x6a85cf4d_1dd2_11b2_99a6_080020736631, "Solaris root"),
    (0x6a898cc3_1dd2_11b2_99a6_080020736631, "ZFS pool member"),
    (0x6a87c46f_1dd2_11b2_99a6_080020736631, "Solaris swap"),
    (0x6a8b642b_1dd2_11b2_99a6_080020736631, "Solaris backup"),
    (0x6a8ef2e9_1dd2_11b2_99a6_080020736631, "Solaris /var"),
    (0x6a90ba39_1dd2_11b2_99a6_080020736631, "Solaris /home"),
    (0x6a9283a5_1dd2_11b2_99a6_080020736631, "Solaris alternate sector"),
    (0x6a945a3b_1dd2_11b2_99a6_080020736631, "Solaris reserved 1"),
    (0x6a9630d1_1dd2_11b2_99a6_080020736631, "Solaris reserved 2"),
    (0x6a980767_1dd2_11b2_99a6_080020736631, "Solaris reserved 3"),
    (0x6a96237f_1dd2_11b2_99a6_080020736631, "Solaris reserved 4"),
    (0x6a8d2ac7_1dd2_11b2_99a6_080020736631, "Solaris reserved 5"),
    (0x49f48d32_b10e_11dc_b99b_0019d1879648, "NetBSD swap"),
    (0x49f48d5a_b10e_11dc_b99b_0019d1879648, "NetBSD FFS"),
    (0x49f48d82_b10e_11dc_b99b_0019d1879648, "NetBSD LFS"),
    (0x2db519c4_b10f_11dc_b99b_0019d1879648, "NetBSD concatenated"),
    (0x2db519ec_b10f_11dc_b99b_0019d1879648, "NetBSD encrypted"),
    (0x49f48daa_b10e_11dc_b99b_0019d1879648, "NetBSD RAID"),
    (0xfe3a2a5d_4f32_41a7_b725_accc3285a309, "ChromeOS kernel"),
    (0x3cb8e202_3b7e_47dd_8a3c_7ff2a13cfcec, "ChromeOS root fs"),
    (0x2e0a753d_9e48_43b0_8337_b15192cb1b5e, "ChromeOS reserved"),
    (0xcab6e88e_abf3_4102_a07a_d4bb9be3c1d3, "ChromeOS firmware"),
    (0x09845860_705f_4bb5_b16c_8a8a099caf52, "ChromeOS miniOS"),
    (0x3f0f8318_f146_4e6b_8222_c28c8f02e0d5, "ChromeOS hibernate"),
    (0x85d5e45a_237c_11e1_b4b3_e89a8f7fc3a7, "MidnightBSD data"),
    (0x85d5e45e_237c_11e1_b4b3_e89a8f7fc3a7, "MidnightBSD boot"),
    (0x85d5e45b_237c_11e1_b4b3_e89a8f7fc3a7, "MidnightBSD swap"),
    (0x0394ef8b_237e_11e1_b4b3_e89a8f7fc3a7, "MidnightBSD UFS"),
    (0x85d5e45d_237c_11e1_b4b3_e89a8f7fc3a7, "MidnightBSD ZFS"),
    (0x85d5e45c_237c_11e1_b4b3_e89a8f7fc3a7, "MidnightBSD Vinum"),
    (0x45b0969e_9b03_4f30_b4c6_b4b80ceff106, "Ceph Journal"),
    (0x45b0969e_9b03_4f30_b4c6_5ec00ceff106, "Ceph Encrypted Journal"),
    (0x4fbd7e29_9d25_41b8_afd0_062c0ceff05d, "Ceph OSD"),
    (0x4fbd7e29_9d25_41b8_afd0_5ec00ceff05d, "Ceph crypt OSD"),
    (0x89c57f98_2fe5_4dc0_89c1_f3ad0ceff2be, "Ceph disk in creation"),
    (0x89c57f98_2fe5_4dc0_89c1_5ec00ceff2be, "Ceph crypt disk in creation"),
    (0xaa31e02a_400f_11db_9590_000c2911d1b8, "VMware VMFS"),
    (0x9d275380_40ad_11db_bf97_000c2911d1b8, "VMware Diagnostic"),
    (0x381cfccc_7288_11e0_92ee_000c2911d0b2, "VMware Virtual SAN"),
    (0x77719a0c_a4a0_11e3_a47e_000c29745a24, "VMware Virsto"),
    (0x9198effc_31c0_11db_8f78_000c2911d1b8, "VMware Reserved"),
    (0x824cc7a0_36a8_11e3_890a_952519ad3f61, "OpenBSD data"),
    (0xcef5a9ad_73bc_4601_89f3_cdeeeee321a1, "QNX6 file system"),
    (0xc91818f9_8025_47af_89d2_f030d7000c2c, "Plan 9 partition"),
    (0x5b193300_fc78_40cd_8002_e86c45580b47, "HiFive FSBL"),
    (0x2e54b353_1271_4842_806f_e436d6af6985, "HiFive BBL"),
    (0x42465331_3ba3_10f1_802a_4861696b7521, "Haiku BFS"),
    (0x6828311a_ba55_42a4_bcde_a89bb5edecae, "Marvell Armada 3700 Boot partition"),
    (0x9d087404_1ca5_11dc_8817_01301bb8a9f5, "DragonFlyBSD Label32"),
    (0x9d58fdbd_1ca5_11dc_8817_01301bb8a9f5, "DragonFlyBSD Swap"),
    (0x9d94ce7c_1ca5_11dc_8817_01301bb8a9f5, "DragonFlyBSD UFS1"),
    (0x9dd4478f_1ca5_11dc_8817_01301bb8a9f5, "DragonFlyBSD Vinum"),
    (0xdbd5211b_1ca5_11dc_8817_01301bb8a9f5, "DragonFlyBSD CCD"),
    (0x3d48ce54_1d16_11dc_8696_01301bb8a9f5, "DragonFlyBSD Label64"),
    (0xbd215ab2_1d16_11dc_8696_01301bb8a9f5, "DragonFlyBSD Legacy"),
    (0x61dc63ac_6e38_11dc_8513_01301bb8a9f5, "DragonFlyBSD HAMMER"),
    (0x5cbb9ad1_862d_11dc_a94d_01301bb8a9f5, "DragonFlyBSD HAMMER2"),
    (0x3de21764_95bd_54bd_a5c3_4abe786f38a8, "U-Boot environment"),
    (0x734e5afe_f61a_11e6_bc64_92361f002671, "Atari TOS basic data"),
    (0x35540011_b055_499f_842d_c69aeca357b7, "Atari TOS raw data (XHDI)"),
    (0x481b2a38_0561_420b_b72a_f1c4988efc16, "Minix filesystem"),
}

pub fn gpt_part_type_guid_by_seq(seq: usize) -> Option<[u8; 16]> {
    let guid = GPT_TYPE_IDS.get(seq.checked_sub(1)?)?;
    Some(gpt_guid_byte_order(&guid.to_be_bytes()))
}

pub fn gpt_part_type_name(guid: &[u8]) -> &[u8] {
    if let Some(bytes) = uuid_parse(guid) {
        let key = u128::from_be_bytes(bytes);
        if let Some(i) = GPT_TYPE_IDS.iter().position(|&id| id == key) {
            return &GPT_TYPE_NAMES[GPT_NAME_OFFSETS[i] as usize..GPT_NAME_OFFSETS[i + 1] as usize];
        }
    }
    guid
}

pub fn parse_gpt_guid(text: &[u8]) -> Option<[u8; 16]> {
    let mut digits = text.iter().copied().filter(|&b| b != b'-');
    let mut uuid = [0; 16];
    for byte in &mut uuid {
        let hi = hex_nibble_val(digits.next()?)?;
        let lo = hex_nibble_val(digits.next()?)?;
        *byte = (hi << 4) | lo;
    }
    digits.next().is_none().then(|| gpt_guid_byte_order(&uuid))
}

pub fn format_gpt_guid_upper(u: &[u8; 16]) -> Vec<u8> {
    let mut text = format_guid_le(u);
    text.make_ascii_uppercase();
    text
}

pub fn resolve_gpt_part_type_guid(spec: &[u8]) -> Option<[u8; 16]> {
    const ALIASES: &[(&str, &str, &[u8])] = &[
        ("L", "linux", b"0FC63DAF-8483-4772-8E79-3D69D8477DE4"),
        ("S", "swap", b"0657FD6D-A4AB-43C4-84E5-0933C84B4F4F"),
        ("H", "home", b"933AC7E1-2EB4-4F13-B844-0E14E2AEF915"),
        ("U", "uefi", b"C12A7328-F81F-11D2-BA4B-00A0C93EC93B"),
        ("R", "raid", b"A19D880F-05FC-4D3B-A006-743F0F84911E"),
        ("V", "lvm", b"E6D6D379-F507-44C2-A23C-238F2A3DF928"),
        ("X", "xbootldr", b"BC13C2FF-59E6-4262-A352-B275FD6F7172"),
    ];
    let s = core::str::from_utf8(spec).ok()?.trim();
    for &(short, long, guid) in ALIASES {
        if s.eq_ignore_ascii_case(short) || s.eq_ignore_ascii_case(long) {
            return parse_gpt_guid(guid);
        }
    }
    parse_gpt_guid(s.as_bytes())
}

#[test]
fn gpt_type_numbers_and_byte_order() {
    let efi = [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
               0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b];
    let compact = b"c12a7328f81f11d2ba4b00a0c93ec93b";
    assert_eq!(gpt_part_type_guid_by_seq(0), None);
    assert_eq!(gpt_part_type_guid_by_seq(1), Some(efi));
    assert_eq!(parse_gpt_guid(compact), Some(efi));
    assert_eq!(resolve_gpt_part_type_guid(b"uEfI"), Some(efi));
    assert_eq!(gpt_part_type_name(compact), compact);
    assert_eq!(gpt_part_type_name(b"\xff"), b"\xff");
    for (i, name) in EXPECTED_GPT_NAMES.iter().enumerate() {
        let guid = gpt_part_type_guid_by_seq(i + 1).unwrap();
        let text = format_gpt_guid_upper(&guid);
        assert_eq!(parse_gpt_guid(&text), Some(guid));
        assert_eq!(gpt_part_type_name(&text), name.as_bytes());
        assert_eq!(gpt_part_type_name(&format_guid_le(&guid)), name.as_bytes());
    }
    assert_eq!(gpt_part_type_guid_by_seq(GPT_TYPE_IDS.len() + 1), None);
}

#[test]
fn short_gpt_header_does_not_expose_protective_mbr_as_dos() {
    let mut primary = [0u8; 48];
    primary[..8].copy_from_slice(b"EFI PART");
    let mbr = crate::disklabel::build_protective_mbr(128);
    let result = probe_partition_table_with_budget(
        128 * 512, 512, &[], None, &ResourceBudget::archive_default(), &mut |off, dst| {
            let data: &[u8] = match off {
                0 => &mbr,
                512 => &primary,
                _ => &[],
            };
            let len = data.len().min(dst.len());
            dst[..len].copy_from_slice(&data[..len]);
            len
        },
    );
    assert_eq!(result, Err("failed to read GPT header"));
}
