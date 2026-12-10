// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared `#![no_std]` DOS (MBR) and GPT disklabel geometry, CHS, attribute, and CRC32 engine.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::byte_io::{read_u32_le, read_u64_le, write_u32_le, write_u64_le};
use crate::digest::{crc32_ieee_update, crc32b_ieee};
use crate::limits::{MAX_PART_ENTRIES, checked_alloc_bytes};

pub const GPT_HEADER_SIG: &[u8; 8] = b"EFI PART";
pub const GPT_DEFAULT_TYPE: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";

pub const DOS_TYPES: [(&str, &str); 101] = [
    (" 0", "Empty"),
    (" 1", "FAT12"),
    (" 2", "XENIX root"),
    (" 3", "XENIX usr"),
    (" 4", "FAT16 <32M"),
    (" 5", "Extended"),
    (" 6", "FAT16"),
    (" 7", "HPFS/NTFS/exFAT"),
    (" 8", "AIX"),
    (" 9", "AIX bootable"),
    (" a", "OS/2 Boot Manager"),
    (" b", "W95 FAT32"),
    (" c", "W95 FAT32 (LBA)"),
    (" e", "W95 FAT16 (LBA)"),
    (" f", "W95 Ext'd (LBA)"),
    ("10", "OPUS"),
    ("11", "Hidden FAT12"),
    ("12", "Compaq diagnostics"),
    ("14", "Hidden FAT16 <32M"),
    ("16", "Hidden FAT16"),
    ("17", "Hidden HPFS/NTFS"),
    ("18", "AST SmartSleep"),
    ("1b", "Hidden W95 FAT32"),
    ("1c", "Hidden W95 FAT32 (LBA)"),
    ("1e", "Hidden W95 FAT16 (LBA)"),
    ("24", "NEC DOS"),
    ("27", "Hidden NTFS WinRE"),
    ("39", "Plan 9"),
    ("3c", "PartitionMagic recovery"),
    ("40", "Venix 80286"),
    ("41", "PPC PReP Boot"),
    ("42", "SFS"),
    ("4d", "QNX4.x"),
    ("4e", "QNX4.x 2nd part"),
    ("4f", "QNX4.x 3rd part"),
    ("50", "OnTrack DM"),
    ("51", "OnTrack DM6 Aux1"),
    ("52", "CP/M"),
    ("53", "OnTrack DM6 Aux3"),
    ("54", "OnTrackDM6"),
    ("55", "EZ-Drive"),
    ("56", "Golden Bow"),
    ("5c", "Priam Edisk"),
    ("61", "SpeedStor"),
    ("63", "GNU HURD or SysV"),
    ("64", "Novell Netware 286"),
    ("65", "Novell Netware 386"),
    ("70", "DiskSecure Multi-Boot"),
    ("75", "PC/IX"),
    ("80", "Old Minix"),
    ("81", "Minix / old Linux"),
    ("82", "Linux swap / Solaris"),
    ("83", "Linux"),
    ("84", "OS/2 hidden or Intel hibernation"),
    ("85", "Linux extended"),
    ("86", "NTFS volume set"),
    ("87", "NTFS volume set"),
    ("88", "Linux plaintext"),
    ("8e", "Linux LVM"),
    ("93", "Amoeba"),
    ("94", "Amoeba BBT"),
    ("9f", "BSD/OS"),
    ("a0", "IBM Thinkpad hibernation"),
    ("a5", "FreeBSD"),
    ("a6", "OpenBSD"),
    ("a7", "NeXTSTEP"),
    ("a8", "Darwin UFS"),
    ("a9", "NetBSD"),
    ("ab", "Darwin boot"),
    ("af", "HFS / HFS+"),
    ("b7", "BSDI fs"),
    ("b8", "BSDI swap"),
    ("bb", "Boot Wizard hidden"),
    ("bc", "Acronis FAT32 LBA"),
    ("be", "Solaris boot"),
    ("bf", "Solaris"),
    ("c1", "DRDOS/sec (FAT-12)"),
    ("c4", "DRDOS/sec (FAT-16 < 32M)"),
    ("c6", "DRDOS/sec (FAT-16)"),
    ("c7", "Syrinx"),
    ("da", "Non-FS data"),
    ("db", "CP/M / CTOS / ..."),
    ("de", "Dell Utility"),
    ("df", "BootIt"),
    ("e1", "DOS access"),
    ("e3", "DOS R/O"),
    ("e4", "SpeedStor"),
    ("ea", "Linux extended boot"),
    ("eb", "BeOS fs"),
    ("ee", "GPT"),
    ("ef", "EFI (FAT-12/16/32)"),
    ("f0", "Linux/PA-RISC boot"),
    ("f1", "SpeedStor"),
    ("f4", "SpeedStor"),
    ("f2", "DOS secondary"),
    ("f8", "EBBR protective"),
    ("fb", "VMware VMFS"),
    ("fc", "VMware VMKCORE"),
    ("fd", "Linux raid autodetect"),
    ("fe", "LANstep"),
    ("ff", "BBT"),
];

pub fn fdisk_partname(dev: &str, nr: u32) -> String {
    if dev.as_bytes().last().is_some_and(u8::is_ascii_digit) {
        format!("{dev}p{nr}")
    } else {
        format!("{dev}{nr}")
    }
}

pub fn dos_type_name(id: u8) -> &'static str {
    let key = if id < 16 {
        format!(" {id:x}")
    } else {
        format!("{id:02x}")
    };
    for &(code, name) in &DOS_TYPES {
        if code == key {
            return name;
        }
    }
    "unknown"
}

pub fn parse_dos_type_byte(s: &str) -> Option<u8> {
    match s.to_ascii_uppercase().as_str() {
        "L" | "LINUX" => Some(0x83),
        "S" | "SWAP" => Some(0x82),
        "E" | "EXTENDED" => Some(0x05),
        "U" | "UEFI" => Some(0xef),
        _ => {
            let hs = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .unwrap_or(s);
            u8::from_str_radix(hs, 16).ok().filter(|&b| b != 0)
        }
    }
}

#[inline]
pub fn is_extended_dos_type(t: u8) -> bool {
    matches!(t, 0x05 | 0x0f | 0x85)
}

#[inline]
pub fn is_bsd_dos_type(t: u8) -> bool {
    matches!(t, 0xa5 | 0xb5 | 0xa6 | 0xb6 | 0xa9 | 0xb9)
}

#[inline]
pub fn dos_entry_is_used(e: &[u8]) -> bool {
    e[4] != 0 || read_u32_le(e, 12) != 0
}

pub fn mbr_sync_chs(entry: &mut [u8], part_offset: u64, sectors: u64, heads: u64) {
    let rel_start = u64::from(read_u32_le(entry, 8));
    let nr = u64::from(read_u32_le(entry, 12));
    if nr == 0 || sectors == 0 || heads == 0 {
        return;
    }
    let spc = heads * sectors;
    let mut start = part_offset.saturating_add(rel_start);
    let mut stop = start.saturating_add(nr - 1);
    if start / spc > 1023 {
        start = spc * 1024 - 1;
    }
    if stop / spc > 1023 {
        stop = spc * 1024 - 1;
    }
    let sc = start / spc;
    let sh = (start / sectors) % heads;
    let ss = (start % sectors) + 1;
    let ec = stop / spc;
    let eh = (stop / sectors) % heads;
    let es = (stop % sectors) + 1;

    entry[1] = sh as u8;
    entry[2] = ((ss as u8) & 0x3f) | (((sc >> 2) as u8) & 0xc0);
    entry[3] = (sc & 0xff) as u8;
    entry[5] = eh as u8;
    entry[6] = ((es as u8) & 0x3f) | (((ec >> 2) as u8) & 0xc0);
    entry[7] = (ec & 0xff) as u8;
}

pub fn make_mbr_entry(
    boot: u8,
    sys_ind: u8,
    rel_start: u32,
    nr: u32,
    chs_off: u64,
    sectors: u64,
    heads: u64,
) -> [u8; 16] {
    let mut e = [0u8; 16];
    e[0] = boot;
    e[4] = sys_ind;
    write_u32_le(&mut e, 8, rel_start);
    write_u32_le(&mut e, 12, nr);
    mbr_sync_chs(&mut e, chs_off, sectors, heads);
    e
}

pub fn format_chs(h_byte: u8, s_byte: u8, c_byte: u8) -> String {
    let c = ((u32::from(s_byte) & 0xc0) << 2) | u32::from(c_byte);
    let h = u32::from(h_byte);
    let s = u32::from(s_byte & 0x3f);
    format!("{c}/{h}/{s}")
}

pub fn build_protective_mbr(total_sectors: u64) -> [u8; 512] {
    let mut pmbr = [0u8; 512];
    pmbr[446 + 1] = 0x00;
    pmbr[446 + 2] = 0x02;
    pmbr[446 + 3] = 0x00;
    pmbr[446 + 4] = 0xee;
    pmbr[446 + 5] = 0xff;
    pmbr[446 + 6] = 0xff;
    pmbr[446 + 7] = 0xff;
    write_u32_le(&mut pmbr, 446 + 8, 1);
    let pmbr_sz = total_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    write_u32_le(&mut pmbr, 446 + 12, pmbr_sz);
    pmbr[510] = 0x55;
    pmbr[511] = 0xaa;
    pmbr
}

#[inline]
pub fn gpt_entry_array_sectors(sector_size: u64) -> u64 {
    (128u64 * 128).div_ceil(sector_size.max(512))
}

pub fn gpt_sign_header(hdr: &mut [u8], hdr_sz: usize, ents_crc: u32) {
    let hsz = hdr_sz.clamp(92, hdr.len());
    write_u32_le(hdr, 88, ents_crc);
    write_u32_le(hdr, 16, 0);
    let crc = crc32b_ieee(&hdr[..hsz]);
    write_u32_le(hdr, 16, crc);
}

#[allow(clippy::too_many_arguments)]
pub fn gpt_sync_headers(
    pri_hdr: &mut Vec<u8>,
    bak_hdr: &mut Vec<u8>,
    ents: &[u8],
    num_entries: usize,
    entry_size: usize,
    first_usable: u64,
    last_usable: u64,
    total_sectors: u64,
    sector_size: u64,
) {
    let arysz = num_entries * entry_size;
    let entry_secs = (arysz as u64).div_ceil(sector_size);
    let bak_hdr_lba = total_sectors.saturating_sub(1);
    let bak_ent_lba = bak_hdr_lba.saturating_sub(entry_secs);

    let ent_crc = crc32b_ieee(&ents[..arysz]);
    write_u64_le(pri_hdr, 24, 1);
    write_u64_le(pri_hdr, 32, bak_hdr_lba);
    write_u64_le(pri_hdr, 40, first_usable);
    write_u64_le(pri_hdr, 48, last_usable);
    write_u64_le(pri_hdr, 72, 2);
    write_u32_le(pri_hdr, 80, num_entries as u32);
    write_u32_le(pri_hdr, 84, entry_size as u32);
    let hsz = (read_u32_le(pri_hdr, 12) as usize).clamp(92, pri_hdr.len());
    gpt_sign_header(pri_hdr, hsz, ent_crc);

    if bak_hdr.len() != pri_hdr.len() {
        *bak_hdr = pri_hdr.clone();
    } else {
        bak_hdr[..hsz].copy_from_slice(&pri_hdr[..hsz]);
    }
    write_u64_le(bak_hdr, 24, bak_hdr_lba);
    write_u64_le(bak_hdr, 32, 1);
    write_u64_le(bak_hdr, 72, bak_ent_lba);
    gpt_sign_header(bak_hdr, hsz, ent_crc);
}

/// Compute the header CRC with the on-disk checksum field treated as zero.
pub(crate) fn gpt_header_crc(header: &[u8]) -> u32 {
    let prefix_crc = crc32_ieee_update(crc32b_ieee(&header[..16]), &[0; 4]);
    crc32_ieee_update(prefix_crc, &header[20..])
}

/// Validate the header and bound the entry geometry before reading the array.
pub fn gpt_header_geometry(
    hdr: &[u8],
    expected_lba: u64,
) -> Option<(usize, usize, u64, u64)> {
    if hdr.len() < 92 || &hdr[0..8] != GPT_HEADER_SIG {
        return None;
    }
    let hsz = read_u32_le(hdr, 12) as usize;
    if hsz < 92 || hsz > hdr.len() || read_u64_le(hdr, 24) != expected_lba {
        return None;
    }
    let stored_crc = read_u32_le(hdr, 16);
    if gpt_header_crc(&hdr[..hsz]) != stored_crc {
        return None;
    }
    let nents = read_u32_le(hdr, 80) as usize;
    let esz = read_u32_le(hdr, 84) as usize;
    if nents == 0 || (nents as u64) > MAX_PART_ENTRIES {
        return None;
    }
    let arysz = checked_alloc_bytes(nents, esz, 16 * 1024 * 1024).ok()?;
    if esz < 128 || arysz == 0 {
        return None;
    }
    Some((nents, esz, read_u64_le(hdr, 40), read_u64_le(hdr, 48)))
}

pub fn check_gpt_header(
    hdr: &[u8],
    ents: &[u8],
    expected_lba: u64,
) -> Option<(usize, usize, u64, u64)> {
    let meta = gpt_header_geometry(hdr, expected_lba)?;
    let data = ents.get(..meta.0 * meta.1)?;
    (crc32b_ieee(data) == read_u32_le(hdr, 88)).then_some(meta)
}

pub fn format_gpt_attrs(attrs: u64) -> String {
    if attrs == 0 {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    if (attrs & (1u64 << 0)) != 0 {
        parts.push(String::from("RequiredPartition"));
    }
    if (attrs & (1u64 << 1)) != 0 {
        parts.push(String::from("NoBlockIOProtocol"));
    }
    if (attrs & (1u64 << 2)) != 0 {
        parts.push(String::from("LegacyBIOSBootable"));
    }
    let mut guid_bits: Vec<String> = Vec::new();
    for bit in 48..64u32 {
        if (attrs & (1u64 << bit)) != 0 {
            guid_bits.push(format!("{bit}"));
        }
    }
    if !guid_bits.is_empty() {
        parts.push(format!("GUID:{}", guid_bits.join(",")));
    }
    parts.join(" ")
}

pub fn parse_gpt_attrs(s: &str) -> Result<u64, String> {
    let mut attrs = 0u64;
    let mut p = s.trim();
    while !p.is_empty() {
        p = p.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if p.is_empty() {
            break;
        }
        let end = p
            .find(|c: char| c == ',' || c.is_ascii_whitespace())
            .unwrap_or(p.len());
        let tok = &p[..end];
        p = &p[end..];
        let bit = if tok == "RequiredPartition" || tok == "RequiredPartiton" {
            0
        } else if tok == "NoBlockIOProtocol" {
            1
        } else if tok == "LegacyBIOSBootable" {
            2
        } else {
            let num_s = tok.strip_prefix("GUID:").unwrap_or(tok);
            let b = num_s
                .parse::<u32>()
                .map_err(|_| format!("unsupported GPT attribute bit '{tok}'"))?;
            if !(48..64).contains(&b) {
                return Err(format!("unsupported GPT attribute bit '{tok}'"));
            }
            b
        };
        attrs |= 1u64 << bit;
    }
    Ok(attrs)
}

pub fn encode_gpt_utf16_name(name: &str) -> Vec<u16> {
    name.encode_utf16().take(36).collect()
}

pub fn decode_gpt_utf16_name(entry: &[u8]) -> Vec<u16> {
    entry
        .get(56..128)
        .unwrap_or(&[])
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect()
}
